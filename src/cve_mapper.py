import requests
import json
import logging
import re
from database import DatabaseManager

class CVEMapper:
    def __init__(self, cache_ttl_days=None):
        # Updated to CIRCL's new Vulnerability-Lookup API
        self.api_base_url = "https://vulnerability.circl.lu/api/search/"
        
        # Connect to our new local SQLite database manager
        self.db = DatabaseManager(cache_ttl_days=cache_ttl_days)
        
        logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    @staticmethod
    def _extract_cvss(cve_record: dict) -> dict:
        """Defensively pull CVSS score/severity/vector from an NVD-style record.

        CIRCL's Vulnerability-Lookup API nests metrics in several possible
        shapes depending on the source and schema version. Handles:
          1. NVD 5.x nested: containers.*.metrics -> [{"cvssV4_0"|"cvssV3_1"|...: {...}}]
          2. NVD/FKIE 1.x flat: metrics -> {"cvssMetricV31"|"cvssMetricV30"|...: [{cvssData: {...}, type: "Primary"}]}
          3. Legacy top-level baseMetricV3/baseMetricV2
        Prefers the newest CVSS version, and the "Primary" vector on ties.
        """
        cvss = {"cvss_score": None, "severity": None, "cvss_vector": None}

        if not isinstance(cve_record, dict):
            return cvss

        # Candidate tuples: (version_priority, secondary_penalty, score, severity, vector)
        candidates = []

        def _add_leaf(leaf, is_primary):
            if not isinstance(leaf, dict):
                return
            cvss_data = leaf.get("cvssData")
            src = cvss_data if isinstance(cvss_data, dict) else leaf
            score = src.get("baseScore") or src.get("score")
            severity = src.get("baseSeverity") or src.get("severity")
            vector = src.get("vectorString") or src.get("vector")
            if score is None and severity is None:
                return
            version = str(src.get("version") or leaf.get("version") or "")
            if version.startswith("4"):
                prio = 0
            elif version.startswith("3.1"):
                prio = 1
            elif version.startswith("3"):
                prio = 2
            elif version.startswith("2"):
                prio = 3
            else:
                prio = 9
            # is_primary=True sorts first (0) among equal priorities.
            candidates.append((prio, 0 if is_primary else 1, score, severity, vector))

        def _add_nested_metric(metric):
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                inner = metric.get(key)
                if isinstance(inner, dict):
                    _add_leaf(inner, True)

        # 5.x: containers.*.metrics lists.
        containers_obj = cve_record.get("containers", {})
        if isinstance(containers_obj, dict):
            for container in containers_obj.values():
                if not isinstance(container, dict):
                    continue
                metrics = container.get("metrics", [])
                if isinstance(metrics, list):
                    for m in metrics:
                        if isinstance(m, dict):
                            _add_nested_metric(m)

        # 1.x / FKIE: top-level metrics dict keyed by "cvssMetricV*".
        metrics = cve_record.get("metrics", {})
        if isinstance(metrics, dict):
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                value = metrics.get(key)
                items = (
                    value if isinstance(value, list)
                    else [value] if isinstance(value, dict)
                    else []
                )
                for m in items:
                    if isinstance(m, dict):
                        _add_leaf(m, is_primary=(m.get("type") == "Primary"))

        # Legacy NVD 1.x top-level baseMetricV3/baseMetricV2.
        for legacy, inner_key in (("baseMetricV3", "cvssV3"), ("baseMetricV2", "cvssV2")):
            legacy_obj = cve_record.get(legacy)
            if isinstance(legacy_obj, dict):
                inner = legacy_obj.get(inner_key)
                if isinstance(inner, dict):
                    _add_leaf(inner, True)

        if candidates:
            best = min(candidates, key=lambda c: (c[0], c[1]))
            cvss["cvss_score"] = best[2]
            cvss["severity"] = best[3]
            cvss["cvss_vector"] = best[4]
            return cvss

        # Last-resort top-level fields some feeds expose directly.
        cvss["severity"] = cve_record.get("severity") or cve_record.get("baseSeverity")
        cvss["cvss_score"] = (
            cve_record.get("cvss_score")
            or cve_record.get("cvss")
            or cve_record.get("baseScore")
        )
        cvss["cvss_vector"] = cve_record.get("cvss_vector") or cve_record.get("vectorString")
        return cvss

    def _query_cve_api(self, vendor_product: str) -> list:
        """Hits the external API or pulls from the local DB cache to fetch CVEs."""

        cached_data = self.db.get_cached_cve(vendor_product)
        if cached_data:
            logging.info(f"Database cache hit for {vendor_product}. Skipping API call.")
            return cached_data

        try:
            logging.info(f"[*] Reaching out to CIRCL API for: {vendor_product}")
            response = requests.get(f"{self.api_base_url}{vendor_product}", timeout=15)

            if response.status_code != 200:
                logging.warning(f"[!] API returned status {response.status_code} for {vendor_product}")
                return []

            data = response.json()
            cves = self._parse_circl_response(data)

            if cves:
                logging.info(f"[+] Successfully extracted {len(cves)} CVEs for {vendor_product}.")
                self.db.save_cve_cache(vendor_product, cves)
            else:
                logging.warning(f"[-] 200 OK, but NO CVEs parsed for {vendor_product}.")
                logging.warning(f"[-] RAW JSON SNIPPET: {json.dumps(data)[:300]}")

            return cves

        except requests.exceptions.RequestException as e:
            logging.error(f"[!] Network error querying CVE API: {e}")
            return []

    def _parse_circl_response(self, data) -> list:
        """Aggregate CVEs from every CIRCL source and dedupe by CVE ID.

        The current Vulnerability-Lookup API returns:
            {"results": {"fkie_nvd": [...], "nvd": [...], "cvelistv5": [...]}}
        where each source uses a different entry shape:
            - fkie_nvd:  ['fkie_cve-...', {flat NVD 1.x record}]
            - nvd:       ['cve-...', {NVD 5.2 CVE_RECORD}]
            - cvelistv5: ['cve-...', {NVD 5.x CVE_RECORD}]
        Duplicates across sources are merged, keeping the richer CVSS metadata.
        Falls back to a fuzzy parser if the API changes shape again.
        """
        cves_by_id = {}

        results = data.get("results") if isinstance(data, dict) else None
        if isinstance(results, dict):
            for source, entries in results.items():
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    record = None
                    fallback_id = None
                    if isinstance(entry, list) and len(entry) >= 2 and isinstance(entry[1], dict):
                        record = entry[1]
                        fallback_id = entry[0]
                    elif isinstance(entry, dict):
                        record = entry
                    if record is None:
                        continue

                    cve_id, summary = self._extract_cve_fields(record, fallback_id)
                    if not cve_id:
                        continue

                    cvss = self._extract_cvss(record)
                    existing = cves_by_id.get(cve_id)
                    if existing is None:
                        cves_by_id[cve_id] = {"id": cve_id, "summary": summary, **cvss}
                    else:
                        # Merge richer metadata from a duplicate source.
                        for k, v in cvss.items():
                            if existing.get(k) is None and v is not None:
                                existing[k] = v
                        if existing.get("summary") == "Details available in NVD database." and summary != existing["summary"]:
                            existing["summary"] = summary

        if cves_by_id:
            return list(cves_by_id.values())

        # ---- Fallback: aggressive fuzzy parsing (legacy CIRCL shapes) ----
        items = []
        if isinstance(data, dict):
            for key in ["data", "vulnerabilities", "items", "vulns", "cves", "entries"]:
                if key in data and isinstance(data[key], list):
                    items.extend(data[key])
        for item in items:
            if isinstance(item, dict):
                cve_id = item.get("id") or item.get("cve_id") or item.get("CVE") or item.get("name")
                summary = item.get("summary") or item.get("description") or "No description provided."
                if cve_id:
                    entry = {"id": str(cve_id).upper(), "summary": summary}
                    entry.update(self._extract_cvss(item))
                    cves_by_id[entry["id"]] = entry
        return list(cves_by_id.values())

    @staticmethod
    def _extract_cve_fields(record: dict, fallback_id) -> tuple:
        """Return (cve_id, summary) from an NVD record across schema versions."""
        meta = record.get("cveMetadata")
        meta_id = meta.get("cveId") if isinstance(meta, dict) else None
        raw_id = record.get("id") or meta_id or fallback_id

        cve_id = None
        if isinstance(raw_id, str):
            m = re.search(r"CVE-\d{4}-\d{4,}", raw_id.upper())
            if m:
                cve_id = m.group(0)

        summary = None
        # 5.x nested: containers.<name>.descriptions[].value
        containers = record.get("containers", {})
        if isinstance(containers, dict):
            for container in containers.values():
                if not isinstance(container, dict):
                    continue
                for desc in container.get("descriptions", []) or []:
                    if isinstance(desc, dict) and desc.get("value"):
                        summary = desc["value"]
                        break
                if summary:
                    break
        # 1.x flat: descriptions[].value
        if not summary:
            for desc in record.get("descriptions", []) or []:
                if isinstance(desc, dict) and desc.get("value"):
                    summary = desc["value"]
                    break

        return cve_id, summary or "Details available in NVD database."

    @staticmethod
    def _cpe_to_vendor_product(cpe: str):
        """Convert a CPE URI to a 'vendor/product' lookup string for CIRCL.

        Handles both CPE 2.2 URIs (cpe:/a:vendor:product:...) and CPE 2.3
        formatted strings (cpe:2.3:a:vendor:product:...). Returns None when the
        input is malformed or has wildcard vendor/product components.
        """
        if not isinstance(cpe, str) or not cpe:
            return None
        parts = cpe.split(':')
        vendor = product = None
        # 2.2: ['cpe', '/a', vendor, product, ...]  (part[1] is '/a', '/o', '/h')
        if len(parts) >= 4 and parts[0] == 'cpe' and parts[1].startswith('/'):
            vendor, product = parts[2], parts[3]
        # 2.3: ['cpe', '2.3', part, vendor, product, ...]
        elif len(parts) >= 5 and parts[0] == 'cpe' and parts[1] == '2.3':
            vendor, product = parts[3], parts[4]
        if not vendor or not product or vendor in ('*', '-') or product in ('*', '-'):
            return None
        return f"{vendor}/{product}"

    def enrich_scan_results(self, parsed_scan_data: dict) -> dict:
        """
        Iterates through the Nmap parsed results and attaches CVEs 
        to matching services using CPEs and fallback dictionaries.
        """
        # Defensive: handle non-dict or error-dict input gracefully
        if not isinstance(parsed_scan_data, dict):
            logging.error(f"enrich_scan_results received non-dict: {type(parsed_scan_data).__name__}")
            return {"error": "Invalid scan data format"}

        if "error" in parsed_scan_data:
            logging.warning(f"enrich_scan_results received error payload: {parsed_scan_data['error']}")
            return parsed_scan_data

        enriched_data = parsed_scan_data.copy()

        for ip, host_data in enriched_data.items():
            # host_data must be a dict; skip non-dict entries
            if not isinstance(host_data, dict):
                logging.warning(f"Skipping non-dict host entry for IP {ip}: {type(host_data).__name__}")
                continue

            for port_info in host_data.get("ports", []):
                # port_info must be a dict; skip non-dict entries
                if not isinstance(port_info, dict):
                    logging.warning(f"Skipping non-dict port entry: {type(port_info).__name__}")
                    continue
                
                product = port_info.get("product", "")
                version = port_info.get("version", "")
                cpe = port_info.get("cpe", "")  # Official CPE string(s) from Nmap

                # Nmap may return CPE as a list, or a space-separated string of
                # several CPE URIs. Normalize to a single token.
                if isinstance(cpe, list) and len(cpe) > 0:
                    cpe = cpe[0]
                if isinstance(cpe, str):
                    cpe = cpe.split()[0] if cpe.split() else ""

                # Layer 1: If Nmap provided a strict CPE (e.g., cpe:/a:apache:http_server:2.4.49)
                search_query = self._cpe_to_vendor_product(cpe)
                if search_query:
                    logging.info(f"[*] CPE Match Found! Querying API for: {search_query} {version}")
                    port_info["vulnerabilities"] = self._query_cve_api(search_query)
                    continue  # Skip to the next port if we got a CPE hit

                # Layer 2: If no CPE exists, fall back to our translation dictionary
                if product and product.lower() not in ["", "unknown"]:
                    raw_product = product.lower()
                    
                    # Nmap to CIRCL Translation Dictionary (Fallback)
                    product_map = {
                        "apache httpd": "apache/http_server",
                        "mikrotik routeros sshd": "mikrotik/routeros",
                        "mikrotik router ftpd": "mikrotik/routeros",
                        "openssh": "openbsd/openssh",
                        "vsftpd": "vsftpd",
                        "lighttpd": "lighttpd/lighttpd",
                        "nginx": "f5/nginx"
                    }
                    
                    search_query = product_map.get(raw_product, raw_product.replace(" ", "_"))
                    
                    logging.info(f"[*] Fallback Dictionary Query for: {search_query} {version}")
                    port_info["vulnerabilities"] = self._query_cve_api(search_query)
                else:
                    port_info["vulnerabilities"] = []

        return enriched_data

# Local Verification Block
if __name__ == "__main__":
    mapper = CVEMapper()
    
    mock_nmap_data = {
        "192.168.1.100": {
            "os_match": "Linux",
            "ports": [
                {
                    "port": 80,
                    "service": "http",
                    "product": "Apache httpd",
                    "version": "2.4.49",
                    "cpe": "cpe:/a:apache:http_server:2.4.49" # Added mock CPE to test new logic
                }
            ]
        }
    }
    
    print("[*] Starting database-backed CVE mapping test...")
    enriched_results = mapper.enrich_scan_results(mock_nmap_data)
    print(json.dumps(enriched_results, indent=4))