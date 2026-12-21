import customtkinter as ctk
import threading
import asyncio
import os
import socket  # <-- NEW: Used for network discovery
from datetime import datetime
from tkinter import filedialog
from dotenv import load_dotenv

# Import our backend engines
from scanner import OmniScanner
from cve_mapper import CVEMapper
from ai_engine import AIEngine
from export import PDFExportEngine
from database import DatabaseManager
from code_analyzer import CodeAnalyzer
from dependency_scanner import DependencyScanner

# Load environment variables (.env)
load_dotenv()

# Force the "Stormtrooper" high-contrast aesthetic
ctk.set_appearance_mode("Dark")  
ctk.set_default_color_theme("dark-blue") 

class OmniScanGUI(ctk.CTk):
    # Severity -> foreground color used in the enriched-data (CVE) viewer.
    SEVERITY_COLORS = {
        "CRITICAL": "#FF5252",
        "HIGH": "#FF9E40",
        "MEDIUM": "#FFD740",
        "LOW": "#69F0AE",
        "UNKNOWN": "#9E9E9E",
    }

    def __init__(self):
        super().__init__()

        self.title("OmniScan - Vulnerability Intelligence Platform")
        self.geometry("1200x760")

        # Root layout: row 0 = persistent nav header, row 1 = active view
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Initialize backend modules
        self.scanner = OmniScanner()
        self.mapper = CVEMapper()
        self.ai = AIEngine()
        self.exporter = PDFExportEngine()
        self.db = DatabaseManager()
        self.code_analyzer = CodeAnalyzer()
        self.dependency_scanner = DependencyScanner()

        # State variables to hold data for the PDF and re-analysis
        self.current_ip = ""
        self.current_report = ""
        self.current_enriched_data = None  # Stored for mode-switch re-analysis
        
        # Map to track dropdown strings to database IDs
        self.history_map = {}

        # -Pn (Assume Online) toggle variable
        self.pn_switch_var = ctk.BooleanVar(value=False)

        # NSE Script Category & Custom Flags variables
        self.nse_category_var = ctk.StringVar(value="None")
        self.custom_flags_var = ctk.StringVar(value="")

        # Scan profile definitions: "Display Name" -> "flags"
        self.scan_profiles = {
            "Ping Sweep (-sn)":                "-sn",
            "Quick Scan (-F -T4)":             "-F -T4",
            "Standard SYN Scan (-sS -T4)":     "-sS -T4",
            "Service Detection (-sS -sV -T4)": "-sS -sV -T4",
            "Full Port Scan (-p- -T4)":        "-p- -T4",
            "Aggressive Scan (-A -T4)":        "-A -T4",
            "UDP Quick Scan (-sU -F -T4)":     "-sU -F -T4",
            "Intense Scan, No Ping (-Pn -A -T4)": "-Pn -A -T4",
            "Top 100 Ports (--top-ports 100 -T4)": "--top-ports 100 -T4",
            "Stealth SYN (-sS -T4 -f)":        "-sS -T4 -f",
        }

        # --- Codebase (SAST) state ---
        self.codebase_path_var = ctk.StringVar(value="")
        self.codebase_target = None          # selected directory or single file path
        self.codebase_payload = None         # structured payload from CodeAnalyzer
        self.codebase_report = ""            # latest SAST AI report
        self.codebase_red_var = ctk.BooleanVar(value=False)
        self.codebase_file_widgets = []      # file-tree labels for easy clearing
        self.codebase_finding_widgets = []   # deterministic-finding rows for easy clearing
        self.nav_buttons = {}                # key -> navigation header button

        # Scan cancellation + timeout state (Event is reset on each scan start)
        self.scan_cancel_event = threading.Event()

        # Build all three views plus the persistent navigation header
        self._build_nav_header()
        self._build_landing_frame()
        self._build_network_frame()
        self._build_codebase_frame()

        # Launch into the hero landing screen
        self.show_landing()

    def _build_nav_header(self):
        """Persistent top navigation bar (always visible, mode-agnostic)."""
        self.nav_frame = ctk.CTkFrame(self, height=56, corner_radius=0, fg_color="#111111")
        self.nav_frame.grid(row=0, column=0, sticky="ew")
        self.nav_frame.grid_columnconfigure(0, weight=1)

        nav_logo = ctk.CTkLabel(
            self.nav_frame,
            text="OmniScan",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#FFFFFF",
        )
        nav_logo.grid(row=0, column=0, padx=20, pady=12, sticky="w")

        def _mk_nav(key, text, command):
            btn = ctk.CTkButton(
                self.nav_frame,
                text=text,
                command=command,
                fg_color="transparent",
                text_color="#AAAAAA",
                hover_color="#222222",
                font=ctk.CTkFont(size=13, weight="bold"),
                height=32,
            )
            self.nav_buttons[key] = btn
            return btn

        _mk_nav("home", "🏠 Home", self.show_landing).grid(row=0, column=1, padx=4)
        _mk_nav("network", "🌐 Network Security Analysis", self.show_network).grid(row=0, column=2, padx=4)
        _mk_nav("codebase", "📁 Codebase Security Analysis", self.show_codebase).grid(row=0, column=3, padx=(4, 20))

    def _build_landing_frame(self):
        """Modern hero landing screen with two interactive card buttons."""
        self.landing_frame = ctk.CTkFrame(self, fg_color="#181818")
        self.landing_frame.grid(row=1, column=0, sticky="nsew")
        self.landing_frame.grid_columnconfigure(0, weight=1)
        self.landing_frame.grid_rowconfigure(0, weight=1)

        hero = ctk.CTkFrame(self.landing_frame, fg_color="transparent")
        hero.grid(row=0, column=0, padx=80, pady=80, sticky="nsew")
        hero.grid_columnconfigure(0, weight=1)

        title = ctk.CTkLabel(
            hero,
            text="OmniScan",
            font=ctk.CTkFont(size=52, weight="bold"),
            text_color="#FFFFFF",
        )
        title.grid(row=0, column=0, pady=(0, 8))

        subtitle = ctk.CTkLabel(
            hero,
            text="Vulnerability Intelligence Platform — choose your analysis mode",
            font=ctk.CTkFont(size=16),
            text_color="#AAAAAA",
        )
        subtitle.grid(row=1, column=0, pady=(0, 48))

        cards = ctk.CTkFrame(hero, fg_color="transparent")
        cards.grid(row=2, column=0, sticky="nsew")
        cards.grid_columnconfigure((0, 1), weight=1, uniform="cards")

        network_card = ctk.CTkButton(
            cards,
            text="🌐  Network Security Analysis\n\nNmap scanning, CVE mapping\nand AI-powered intelligence.",
            command=self.show_network,
            height=220,
            corner_radius=16,
            fg_color="#1E3A5F",
            hover_color="#2A4F7F",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#FFFFFF",
        )
        network_card.grid(row=0, column=0, padx=12, pady=12, sticky="nsew")

        codebase_card = ctk.CTkButton(
            cards,
            text="📁  Codebase Security Analysis\n\nStatic source-code audit\npowered by DeepSeek SAST.",
            command=self.show_codebase,
            height=220,
            corner_radius=16,
            fg_color="#1F3D2B",
            hover_color="#2C543D",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#FFFFFF",
        )
        codebase_card.grid(row=0, column=1, padx=12, pady=12, sticky="nsew")

    def _build_network_frame(self):
        # Configure grid layout (1 row, 2 columns)
        self.network_frame = ctk.CTkFrame(self, fg_color="#181818")
        self.network_frame.grid(row=1, column=0, sticky="nsew")
        self.network_frame.grid_columnconfigure(1, weight=1)
        self.network_frame.grid_rowconfigure(0, weight=1)

        # ================= Sidebar =================
        self.sidebar_frame = ctk.CTkFrame(self.network_frame, width=250, corner_radius=0, fg_color="#111111")
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew")
        
        # Extra vertical space (row 18) keeps the sidebar controls top-packed.
        self.sidebar_frame.grid_rowconfigure(18, weight=1) 

        self.logo_label = ctk.CTkLabel(
            self.sidebar_frame, 
            text="OmniScan", 
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color="#FFFFFF"
        )
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        self.ip_entry = ctk.CTkEntry(
            self.sidebar_frame, 
            placeholder_text="Target IP (e.g., 192.168.1.50)",
            fg_color="#222222",
            border_color="#555555"
        )
        self.ip_entry.grid(row=1, column=0, padx=20, pady=10, sticky="ew")

        # --- Auto-Scan Network Button ---
        self.auto_scan_button = ctk.CTkButton(
            self.sidebar_frame,
            text="Scan Current Network",
            command=self.start_auto_network_scan,
            fg_color="#444444", 
            text_color="#FFFFFF",
            hover_color="#555555",
            font=ctk.CTkFont(weight="bold")
        )
        self.auto_scan_button.grid(row=2, column=0, padx=20, pady=(0, 10), sticky="ew")

        # --- Scan Profile Dropdown ---
        profile_names = list(self.scan_profiles.keys())
        default_profile = "Service Detection (-sS -sV -T4)"
        self.scan_profile_dropdown = ctk.CTkOptionMenu(
            self.sidebar_frame,
            values=profile_names,
            fg_color="#222222",
            button_color="#333333",
            button_hover_color="#555555"
        )
        self.scan_profile_dropdown.set(default_profile)
        self.scan_profile_dropdown.grid(row=3, column=0, padx=20, pady=(10, 0), sticky="ew")

        # --- Custom Port Entry ---
        self.port_entry = ctk.CTkEntry(
            self.sidebar_frame,
            placeholder_text="Custom Ports (e.g., 80,443 or 1-1000)",
            fg_color="#222222",
            border_color="#555555"
        )
        self.port_entry.grid(row=4, column=0, padx=20, pady=(0, 10), sticky="ew")

        # --- NSE Script Category Selector ---
        self.nse_label = ctk.CTkLabel(
            self.sidebar_frame,
            text="NSE Scripts Category",
            text_color="#AAAAAA",
            font=ctk.CTkFont(size=12)
        )
        self.nse_label.grid(row=5, column=0, padx=20, pady=(5, 0), sticky="w")

        nse_categories = ["None", "default", "vuln", "safe", "discovery", "exploit", "auth", "brute"]
        self.nse_dropdown = ctk.CTkOptionMenu(
            self.sidebar_frame,
            values=nse_categories,
            variable=self.nse_category_var,
            fg_color="#222222",
            button_color="#333333",
            button_hover_color="#555555"
        )
        self.nse_dropdown.grid(row=6, column=0, padx=20, pady=(0, 10), sticky="ew")

        # --- Custom Nmap Flags Entry ---
        self.custom_flags_label = ctk.CTkLabel(
            self.sidebar_frame,
            text="Custom Nmap Flags",
            text_color="#AAAAAA",
            font=ctk.CTkFont(size=12)
        )
        self.custom_flags_label.grid(row=7, column=0, padx=20, pady=(5, 0), sticky="w")

        self.custom_flags_entry = ctk.CTkEntry(
            self.sidebar_frame,
            placeholder_text="e.g., -sV -p 80 --script=http-enum  (OVERRIDES profile)",
            textvariable=self.custom_flags_var,
            fg_color="#222222",
            border_color="#555555"
        )
        self.custom_flags_entry.grid(row=8, column=0, padx=20, pady=(0, 10), sticky="ew")

        # --- Assume Online (-Pn) Toggle ---
        self.pn_switch = ctk.CTkSwitch(
            self.sidebar_frame,
            text="Assume Online (-Pn)",
            variable=self.pn_switch_var,
            onvalue=True,
            offvalue=False,
            fg_color="#222222",
            progress_color="#555555",
            button_color="#FFFFFF",
            button_hover_color="#CCCCCC",
            font=ctk.CTkFont(size=12)
        )
        self.pn_switch.grid(row=9, column=0, padx=20, pady=(0, 5), sticky="w")

        self.scan_buttons_frame = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        self.scan_buttons_frame.grid(row=10, column=0, padx=20, pady=10, sticky="ew")
        self.scan_buttons_frame.grid_columnconfigure((0, 1), weight=1)

        self.scan_button = ctk.CTkButton(
            self.scan_buttons_frame, 
            text="Initiate Scan", 
            command=self.start_scan_thread,
            fg_color="#FFFFFF",
            text_color="#000000",
            hover_color="#CCCCCC",
            font=ctk.CTkFont(weight="bold")
        )
        self.scan_button.grid(row=0, column=0, padx=(0, 4), sticky="ew")

        self.cancel_button = ctk.CTkButton(
            self.scan_buttons_frame,
            text="Cancel",
            command=self.cancel_scan,
            fg_color="#8B0000",
            text_color="#FFFFFF",
            hover_color="#A52A2A",
            font=ctk.CTkFont(weight="bold"),
        )
        self.cancel_button.grid(row=0, column=1, padx=(4, 0), sticky="ew")
        self.cancel_button.grid_remove()  # Hidden until a scan is running

        # --- Indeterminate Progress Bar (hidden until scan starts) ---
        self.progress_bar = ctk.CTkProgressBar(
            self.sidebar_frame,
            mode="indeterminate",
            height=12,
            fg_color="#222222",
            progress_color="#FFFFFF",
            corner_radius=6
        )
        self.progress_bar.grid(row=11, column=0, padx=20, pady=(0, 10), sticky="ew")
        self.progress_bar.grid_remove()  # Hidden by default

        # --- Red Team / Blue Team Mode Switch ---
        self.mode_switch_frame = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        self.mode_switch_frame.grid(row=12, column=0, padx=20, pady=(5, 0), sticky="ew")
        self.mode_switch_frame.grid_columnconfigure(0, weight=1)

        self.mode_switch_var = ctk.BooleanVar(value=False)
        self.mode_switch = ctk.CTkSwitch(
            self.mode_switch_frame,
            text="🔵 Blue Team Mode",
            variable=self.mode_switch_var,
            command=self._on_mode_switch_toggle,
            onvalue=True,
            offvalue=False,
            fg_color="#1E3A5F",        # Blue when off (Blue Team)
            progress_color="#8B0000",   # Dark red when on (Red Team)
            button_color="#FFFFFF",
            button_hover_color="#CCCCCC",
            font=ctk.CTkFont(size=13, weight="bold")
        )
        self.mode_switch.grid(row=0, column=0, sticky="w")

        # Re-analyze button (hidden until scan data is available)
        self.reanalyze_button = ctk.CTkButton(
            self.mode_switch_frame,
            text="🔄 Re-analyze with AI",
            command=self._reanalyze_with_current_mode,
            fg_color="#444444",
            text_color="#FFFFFF",
            hover_color="#666666",
            font=ctk.CTkFont(size=11),
            state="disabled"
        )
        self.reanalyze_button.grid(row=1, column=0, pady=(5, 0), sticky="ew")

        self.export_button = ctk.CTkButton(
            self.sidebar_frame, 
            text="Generate PDF Report", 
            command=self.export_pdf,
            fg_color="#333333",  
            text_color="#FFFFFF",
            hover_color="#555555",
            font=ctk.CTkFont(weight="bold"),
            state="disabled"
        )
        self.export_button.grid(row=13, column=0, padx=20, pady=10, sticky="ew")

        self.status_label = ctk.CTkLabel(self.sidebar_frame, text="Status: Idle", text_color="#888888")
        self.status_label.grid(row=14, column=0, padx=20, pady=5)

        self.history_label = ctk.CTkLabel(
            self.sidebar_frame, 
            text="Scan History", 
            text_color="#FFFFFF", 
            font=ctk.CTkFont(weight="bold")
        )
        self.history_label.grid(row=15, column=0, padx=20, pady=(20, 0), sticky="w")

        self.history_dropdown = ctk.CTkOptionMenu(
            self.sidebar_frame,
            values=["No history found"],
            command=self.load_historical_scan,
            fg_color="#222222",
            button_color="#333333",
            button_hover_color="#555555"
        )
        self.history_dropdown.grid(row=16, column=0, padx=20, pady=10, sticky="ew")

        # --- CVE Cache TTL Setting ---
        self.ttl_frame = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        self.ttl_frame.grid(row=17, column=0, padx=20, pady=(0, 15), sticky="ew")
        self.ttl_frame.grid_columnconfigure(1, weight=1)

        self.ttl_label = ctk.CTkLabel(
            self.ttl_frame,
            text="CVE Cache TTL (days)",
            text_color="#AAAAAA",
            font=ctk.CTkFont(size=12),
        )
        self.ttl_label.grid(row=0, column=0, padx=(0, 8), sticky="w")

        self.ttl_entry = ctk.CTkEntry(
            self.ttl_frame,
            width=70,
            fg_color="#222222",
            border_color="#555555",
        )
        self.ttl_entry.insert(0, str(DatabaseManager.DEFAULT_CACHE_TTL_DAYS))
        self.ttl_entry.grid(row=0, column=1, sticky="ew")

        self.timeout_label = ctk.CTkLabel(
            self.ttl_frame,
            text="Scan Timeout (s)",
            text_color="#AAAAAA",
            font=ctk.CTkFont(size=12),
        )
        self.timeout_label.grid(row=1, column=0, padx=(0, 8), pady=(8, 0), sticky="w")

        self.timeout_entry = ctk.CTkEntry(
            self.ttl_frame,
            width=70,
            fg_color="#222222",
            border_color="#555555",
        )
        self.timeout_entry.insert(0, "600")  # 0 = no timeout
        self.timeout_entry.grid(row=1, column=1, pady=(8, 0), sticky="ew")
        
        # Populate history on launch
        self.refresh_history_dropdown()

        # ================= Main View =================
        self.tabview = ctk.CTkTabview(self.network_frame, fg_color="#181818", segmented_button_selected_color="#333333")
        self.tabview.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
        
        self.tabview.add("Terminal Logs")
        self.tabview.add("Enriched Data (CVEs)")
        self.tabview.add("Nmap Output")
        self.tabview.add("AI Intelligence")

        self.terminal_box = ctk.CTkTextbox(self.tabview.tab("Terminal Logs"), font=("Consolas", 14), fg_color="#000000", text_color="#00FF00")
        self.terminal_box.pack(expand=True, fill="both", padx=10, pady=10)

        self.cve_box = ctk.CTkTextbox(self.tabview.tab("Enriched Data (CVEs)"), font=("Consolas", 13), fg_color="#111111", text_color="#FFFFFF")
        self.cve_box.pack(expand=True, fill="both", padx=10, pady=10)

        self.nmap_box = ctk.CTkTextbox(self.tabview.tab("Nmap Output"), font=("Consolas", 13), fg_color="#111111", text_color="#E0E0E0")
        self.nmap_box.pack(expand=True, fill="both", padx=10, pady=10)

        self.ai_box = ctk.CTkTextbox(self.tabview.tab("AI Intelligence"), font=("Consolas", 14), fg_color="#111111", text_color="#FFFFFF", wrap="word")
        self.ai_box.pack(expand=True, fill="both", padx=10, pady=10)

        # Allow highlighting and copying, but block manual text modification
        self.terminal_box.bind("<Key>", self._block_edit_keys)
        self.cve_box.bind("<Key>", self._block_edit_keys)
        self.nmap_box.bind("<Key>", self._block_edit_keys)
        self.ai_box.bind("<Key>", self._block_edit_keys)

        # Configure severity color tags for the enriched-data viewer
        self._configure_cve_tags()

    # ================= Navigation / View Switching =================
    def show_landing(self):
        self.network_frame.grid_remove()
        self.codebase_frame.grid_remove()
        self.landing_frame.grid(row=1, column=0, sticky="nsew")
        self._set_active_nav("home")

    def show_network(self):
        self.landing_frame.grid_remove()
        self.codebase_frame.grid_remove()
        self.network_frame.grid(row=1, column=0, sticky="nsew")
        self._set_active_nav("network")

    def show_codebase(self):
        self.landing_frame.grid_remove()
        self.network_frame.grid_remove()
        self.codebase_frame.grid(row=1, column=0, sticky="nsew")
        self._set_active_nav("codebase")

    def _set_active_nav(self, active: str):
        """Highlights the active nav button; leaves others dimmed."""
        for key, btn in self.nav_buttons.items():
            if key == active:
                btn.configure(fg_color="#1E3A5F", text_color="#FFFFFF")
            else:
                btn.configure(fg_color="transparent", text_color="#AAAAAA")

    # ================= Codebase (SAST) View =================
    def _build_codebase_frame(self):
        """New SAST interface: target selector, file tree, scan controls, output viewer."""
        self.codebase_frame = ctk.CTkFrame(self, fg_color="#181818")
        self.codebase_frame.grid(row=1, column=0, sticky="nsew")
        self.codebase_frame.grid_columnconfigure(1, weight=1)
        self.codebase_frame.grid_rowconfigure(0, weight=1)

        # ---------------- Left control panel ----------------
        self.code_panel = ctk.CTkFrame(self.codebase_frame, width=380, corner_radius=0, fg_color="#111111")
        self.code_panel.grid(row=0, column=0, sticky="nsew")
        self.code_panel.grid_columnconfigure(0, weight=1)
        self.code_panel.grid_rowconfigure(8, weight=1)  # file tree expands

        ctk.CTkLabel(
            self.code_panel,
            text="Target Selector",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#FFFFFF",
        ).grid(row=0, column=0, padx=20, pady=(20, 5), sticky="w")

        self.codebase_path_entry = ctk.CTkEntry(
            self.code_panel,
            textvariable=self.codebase_path_var,
            placeholder_text="Select a folder or single source file...",
            fg_color="#222222",
            border_color="#555555",
        )
        self.codebase_path_entry.grid(row=1, column=0, padx=20, pady=(0, 8), sticky="ew")

        browse_row = ctk.CTkFrame(self.code_panel, fg_color="transparent")
        browse_row.grid(row=2, column=0, padx=20, pady=(0, 8), sticky="ew")
        browse_row.grid_columnconfigure((0, 1), weight=1)

        self.code_browse_folder_btn = ctk.CTkButton(
            browse_row,
            text="📂 Browse Folder",
            command=self.browse_codebase_folder,
            fg_color="#333333",
            hover_color="#555555",
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.code_browse_folder_btn.grid(row=0, column=0, padx=(0, 4), sticky="ew")

        self.code_browse_file_btn = ctk.CTkButton(
            browse_row,
            text="📄 Browse File",
            command=self.browse_codebase_file,
            fg_color="#333333",
            hover_color="#555555",
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.code_browse_file_btn.grid(row=0, column=1, padx=(4, 0), sticky="ew")

        # ---------------- Scan controls ----------------
        action_row = ctk.CTkFrame(self.code_panel, fg_color="transparent")
        action_row.grid(row=3, column=0, padx=20, pady=(10, 8), sticky="ew")
        action_row.grid_columnconfigure((0, 1), weight=1)

        self.code_start_button = ctk.CTkButton(
            action_row,
            text="Start Analysis",
            command=self.start_code_analysis_thread,
            fg_color="#FFFFFF",
            text_color="#000000",
            hover_color="#CCCCCC",
            font=ctk.CTkFont(weight="bold"),
        )
        self.code_start_button.grid(row=0, column=0, padx=(0, 4), sticky="ew")

        self.code_export_button = ctk.CTkButton(
            action_row,
            text="Export PDF",
            command=self.export_codebase_pdf,
            fg_color="#333333",
            text_color="#FFFFFF",
            hover_color="#555555",
            font=ctk.CTkFont(weight="bold"),
            state="disabled",
        )
        self.code_export_button.grid(row=0, column=1, padx=(4, 0), sticky="ew")

        self.code_deps_button = ctk.CTkButton(
            action_row,
            text="🔗 Scan Dependencies",
            command=self.start_dependency_scan_thread,
            fg_color="#333333",
            text_color="#FFFFFF",
            hover_color="#555555",
            font=ctk.CTkFont(weight="bold"),
        )
        self.code_deps_button.grid(row=1, column=0, columnspan=2, padx=0, pady=(8, 0), sticky="ew")

        self.code_red_switch = ctk.CTkSwitch(
            self.code_panel,
            text="🔵 Blue Team Mode",
            variable=self.codebase_red_var,
            command=self._on_code_red_toggle,
            onvalue=True,
            offvalue=False,
            fg_color="#1E3A5F",
            progress_color="#8B0000",
            button_color="#FFFFFF",
            button_hover_color="#CCCCCC",
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.code_red_switch.grid(row=4, column=0, padx=20, pady=(0, 8), sticky="w")

        self.code_progress = ctk.CTkProgressBar(
            self.code_panel,
            mode="indeterminate",
            height=12,
            fg_color="#222222",
            progress_color="#FFFFFF",
            corner_radius=6,
        )
        self.code_progress.grid(row=5, column=0, padx=20, pady=(0, 8), sticky="ew")
        self.code_progress.grid_remove()

        self.code_status_label = ctk.CTkLabel(
            self.code_panel,
            text="Status: Idle",
            text_color="#888888",
            font=ctk.CTkFont(size=12),
        )
        self.code_status_label.grid(row=6, column=0, padx=20, pady=(0, 5), sticky="w")

        # ---------------- File tree / inspector ----------------
        ctk.CTkLabel(
            self.code_panel,
            text="File Inspector",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#FFFFFF",
        ).grid(row=7, column=0, padx=20, pady=(10, 5), sticky="w")

        self.file_tree = ctk.CTkScrollableFrame(
            self.code_panel,
            fg_color="#181818",
            corner_radius=8,
        )
        self.file_tree.grid(row=8, column=0, padx=20, pady=(0, 20), sticky="nsew")

        # ---------------- Right: output viewer (tabs) ----------------
        self.code_tabview = ctk.CTkTabview(
            self.codebase_frame,
            fg_color="#181818",
            segmented_button_selected_color="#333333",
        )
        self.code_tabview.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")

        self.code_tabview.add("AI Report")
        self.code_tabview.add("Code Viewer")
        self.code_tabview.add("Findings")

        self.code_findings_summary = ctk.CTkLabel(
            self.code_tabview.tab("Findings"),
            text="No deterministic findings yet.",
            text_color="#AAAAAA",
            font=ctk.CTkFont(size=12),
        )
        self.code_findings_summary.pack(fill="x", padx=10, pady=(10, 2))

        self.code_findings_frame = ctk.CTkScrollableFrame(
            self.code_tabview.tab("Findings"),
            fg_color="#181818",
            corner_radius=8,
        )
        self.code_findings_frame.pack(expand=True, fill="both", padx=10, pady=(0, 10))

        self.code_tabview.add("Dependencies")

        self.code_deps_summary = ctk.CTkLabel(
            self.code_tabview.tab("Dependencies"),
            text="Run a dependency scan to check third-party packages.",
            text_color="#AAAAAA",
            font=ctk.CTkFont(size=12),
        )
        self.code_deps_summary.pack(fill="x", padx=10, pady=(10, 2))

        self.code_deps_box = ctk.CTkTextbox(
            self.code_tabview.tab("Dependencies"),
            font=("Consolas", 13),
            fg_color="#111111",
            text_color="#FFFFFF",
            wrap="word",
        )
        self.code_deps_box.pack(expand=True, fill="both", padx=10, pady=(0, 10))
        self.code_deps_box.bind("<Key>", self._block_edit_keys)
        self._configure_deps_tags()

        self.code_output_box = ctk.CTkTextbox(
            self.code_tabview.tab("AI Report"),
            font=("Consolas", 13),
            fg_color="#111111",
            text_color="#FFFFFF",
            wrap="word",
        )
        self.code_output_box.pack(expand=True, fill="both", padx=5, pady=5)
        self.code_output_box.bind("<Key>", self._block_edit_keys)

        self.code_viewer_box = ctk.CTkTextbox(
            self.code_tabview.tab("Code Viewer"),
            font=("Consolas", 13),
            fg_color="#111111",
            text_color="#FFFFFF",
            wrap="none",
        )
        self.code_viewer_box.pack(expand=True, fill="both", padx=5, pady=5)
        self.code_viewer_box.bind("<Key>", self._block_edit_keys)
        self.code_viewer_box.tag_config("highlight", background="#4A3B00")
        self.code_viewer_box.insert(ctk.END, "Select a file in the File Inspector to view its source code here.")

    def browse_codebase_folder(self):
        path = filedialog.askdirectory(title="Select Codebase Directory")
        if path:
            self._set_codebase_target(path)

    def browse_codebase_file(self):
        path = filedialog.askopenfilename(
            title="Select Source File",
            filetypes=[("Source Files", "*.*"), ("All Files", "*.*")],
        )
        if path:
            self._set_codebase_target(path)

    def _set_codebase_target(self, path: str):
        """Indexes the selected target and populates the file inspector."""
        self.codebase_target = path
        self.codebase_path_var.set(path)
        self.code_status_label.configure(text="Status: Indexing files...")

        payload = self.code_analyzer.scan_target(path)
        if "error" in payload:
            self.code_status_label.configure(text="Status: Error")
            self.code_output_box.delete("1.0", ctk.END)
            self.code_output_box.insert(ctk.END, f"[!] {payload['error']}\n")
            self._clear_file_tree()
            self.codebase_payload = None
            return

        self.codebase_payload = payload
        self._populate_file_tree(payload)
        self._display_findings(payload)
        total_findings = payload.get("findings_summary", {}).get("total", 0)
        self.code_status_label.configure(
            text=f"Status: Ready — {payload['file_count']} file(s), {payload['total_lines']} lines, {total_findings} finding(s)"
        )

        # A new target invalidates the previous report/export
        self.codebase_report = ""
        self.code_export_button.configure(state="disabled", fg_color="#333333", text_color="#FFFFFF")
        self.code_output_box.delete("1.0", ctk.END)
        self.code_viewer_box.delete("1.0", ctk.END)
        self.code_deps_box.delete("1.0", ctk.END)
        self.code_deps_summary.configure(
            text="Run a dependency scan to check third-party packages.",
            text_color="#AAAAAA",
        )
        self.code_tabview.set("AI Report")

    def _clear_file_tree(self):
        for widget in self.codebase_file_widgets:
            widget.destroy()
        self.codebase_file_widgets.clear()

    def _populate_file_tree(self, payload: dict):
        """Renders the discovered source files as a visual list."""
        self._clear_file_tree()
        target = payload.get("target", "")

        # Per-file deterministic finding counts for the inspector badges.
        finding_counts = {}
        for finding in payload.get("findings", []):
            path = finding.get("path")
            if path:
                finding_counts[path] = finding_counts.get(path, 0) + 1

        for f in payload.get("files", []):
            rel = f["path"]
            if target:
                try:
                    rel = os.path.relpath(f["path"], target)
                except ValueError:
                    rel = f["path"]

            marker = " ✂" if f.get("truncated") else ""
            count = finding_counts.get(f["path"], 0)
            badge = f"  ⚠{count}" if count else ""
            file_btn = ctk.CTkButton(
                self.file_tree,
                text=f"📄 {rel}  ({f['lines']} lines){badge}{marker}",
                anchor="w",
                command=lambda p=f["path"]: self._view_code_file(p),
                fg_color="transparent",
                hover_color="#2A2A2A",
                text_color="#DDDDDD",
                font=ctk.CTkFont(size=12),
                height=24,
                corner_radius=4,
            )
            file_btn.pack(fill="x", padx=4, pady=1)
            self.codebase_file_widgets.append(file_btn)

    def _view_code_file(self, path: str, line: int = None):
        """Loads the full source of the selected file into the Code Viewer tab.

        When `line` is provided, scrolls to it and highlights the line.
        """
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError as exc:
            content = f"[!] Could not read file: {exc}"

        self.code_viewer_box.delete("1.0", ctk.END)
        self.code_viewer_box.insert(ctk.END, content)
        if line:
            self.code_viewer_box.tag_remove("highlight", "1.0", ctk.END)
            start = f"{line}.0"
            end = f"{line}.end"
            self.code_viewer_box.tag_add("highlight", start, end)
            self.code_viewer_box.see(start)
        self.code_tabview.set("Code Viewer")

    def _display_findings(self, payload: dict):
        """Renders deterministic pre-scan findings as clickable, color-coded rows."""
        for widget in self.codebase_finding_widgets:
            widget.destroy()
        self.codebase_finding_widgets.clear()

        findings = payload.get("findings", [])
        summary = payload.get("findings_summary", {})
        target = payload.get("target", "")

        if not findings:
            self.code_findings_summary.configure(
                text="No deterministic findings detected. ✓",
                text_color="#69F0AE",
            )
            return

        parts = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            count = summary.get(sev, 0)
            if count:
                parts.append(f"{count} {sev}")
        self.code_findings_summary.configure(
            text=f"Deterministic pre-scan: {summary.get('total', 0)} finding(s) — " + ", ".join(parts),
            text_color="#FFFFFF",
        )

        severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings = sorted(
            findings,
            key=lambda f: (
                severity_rank.get(str(f.get("severity") or "").upper(), 9),
                str(f.get("path", "")),
                int(f.get("line", 0) or 0),
            ),
        )

        for finding in findings:
            sev = str(finding.get("severity") or "UNKNOWN").upper()
            color = self.SEVERITY_COLORS.get(sev, self.SEVERITY_COLORS["UNKNOWN"])
            path = finding.get("path", "")
            rel = path
            if target:
                try:
                    rel = os.path.relpath(path, target)
                except ValueError:
                    rel = path
            line = finding.get("line", 0)
            name = finding.get("name", "Finding")
            cwe = finding.get("cwe", "")
            match_text = str(finding.get("match", ""))
            if len(match_text) > 160:
                match_text = match_text[:160] + "..."

            label = f"[{sev}] {name}" + (f" ({cwe})" if cwe else "")
            btn = ctk.CTkButton(
                self.code_findings_frame,
                text=label,
                anchor="w",
                command=lambda p=path, l=line: self._view_code_file(p, l),
                fg_color="#222222",
                hover_color="#333333",
                text_color=color,
                font=ctk.CTkFont(size=12, weight="bold"),
                height=26,
                corner_radius=4,
            )
            btn.pack(fill="x", padx=4, pady=1)
            self.codebase_finding_widgets.append(btn)

            sub = ctk.CTkLabel(
                self.code_findings_frame,
                text=f"    {rel}:{line}   {match_text}",
                anchor="w",
                justify="left",
                text_color="#9E9E9E",
                font=ctk.CTkFont(size=11),
            )
            sub.pack(fill="x", padx=4, pady=(0, 2))
            self.codebase_finding_widgets.append(sub)

    def _on_code_red_toggle(self):
        if self.codebase_red_var.get():
            self.code_red_switch.configure(text="🔴 Red Team Mode")
        else:
            self.code_red_switch.configure(text="🔵 Blue Team Mode")

    def start_code_analysis_thread(self):
        if not self.codebase_payload:
            self.code_output_box.delete("1.0", ctk.END)
            self.code_output_box.insert(ctk.END, "[!] No codebase selected. Browse for a folder or file first.\n")
            return

        red_team = self.codebase_red_var.get()
        self.code_start_button.configure(state="disabled", text="Analyzing...")
        self.code_status_label.configure(text="Status: Analyzing with DeepSeek...")
        self.code_progress.grid()
        self.code_progress.start()
        self.code_output_box.delete("1.0", ctk.END)
        self.code_tabview.set("AI Report")

        threading.Thread(target=self._code_analysis_target, args=(red_team,), daemon=True).start()

    def _code_analysis_target(self, red_team: bool):
        """Runs the SAST AI analysis off the UI thread; defers updates via self.after()."""
        try:
            report = self.ai.analyze_codebase(self.codebase_payload, red_team_mode=red_team)
            self.after(0, self._on_code_analysis_complete, report, red_team)
        except Exception as e:
            self.after(0, self._on_code_analysis_error, str(e), red_team)

    def _on_code_analysis_complete(self, report: str, red_team: bool):
        self.code_progress.stop()
        self.code_progress.grid_remove()
        self.code_output_box.insert(ctk.END, report)
        self.codebase_report = report
        self.code_start_button.configure(state="normal", text="Start Analysis")
        self.code_export_button.configure(state="normal", fg_color="#FFFFFF", text_color="#000000")
        mode_label = "RED TEAM" if red_team else "BLUE TEAM"
        self.code_status_label.configure(text=f"Status: Analysis complete ({mode_label} mode)")

    def _on_code_analysis_error(self, error_msg: str, red_team: bool):
        self.code_progress.stop()
        self.code_progress.grid_remove()
        self.code_output_box.insert(ctk.END, f"[!] Codebase Analysis Error: {error_msg}\n")
        self.code_start_button.configure(state="normal", text="Start Analysis")
        self.code_status_label.configure(text="Status: Analysis Failed")

    def start_dependency_scan_thread(self):
        """Kicks off a dependency vulnerability scan in the background."""
        if not self.codebase_target:
            self.code_status_label.configure(text="Status: No codebase selected")
            return

        self.code_deps_button.configure(state="disabled", text="Scanning...")
        self.code_status_label.configure(text="Status: Scanning dependencies via OSV...")
        self.code_deps_summary.configure(text="Scanning dependencies via OSV...", text_color="#AAAAAA")
        self.code_deps_box.delete("1.0", ctk.END)
        self.code_tabview.set("Dependencies")

        threading.Thread(target=self._dependency_scan_target, daemon=True).start()

    def _dependency_scan_target(self):
        try:
            report = self.dependency_scanner.scan_target(self.codebase_target)
            self.after(0, self._on_dependency_scan_complete, report)
        except Exception as e:
            self.after(0, self._on_dependency_scan_error, str(e))

    def _on_dependency_scan_complete(self, report: dict):
        self.code_deps_button.configure(state="normal", text="🔗 Scan Dependencies")
        self._display_dependencies(report)
        summary = report.get("summary", {})
        self.code_status_label.configure(
            text=f"Status: {summary.get('packages_scanned', 0)} package(s), {summary.get('total_vulns', 0)} vuln(s)"
        )

    def _on_dependency_scan_error(self, error_msg: str):
        self.code_deps_button.configure(state="normal", text="🔗 Scan Dependencies")
        self.code_deps_summary.configure(text=f"Dependency scan failed: {error_msg}", text_color="#FF5252")
        self.code_status_label.configure(text="Status: Dependency scan failed")

    def _display_dependencies(self, report: dict):
        """Renders dependency scan results with severity color-coding."""
        self.code_deps_box.delete("1.0", ctk.END)

        summary = report.get("summary", {})
        packages = report.get("packages", [])
        total_vulns = summary.get("total_vulns", 0)

        if not packages:
            self.code_deps_summary.configure(
                text="No supported dependency manifest files found in the target.",
                text_color="#AAAAAA",
            )
            self.code_deps_box.insert(ctk.END, "No dependency manifest files detected.\n")
            return

        if total_vulns == 0:
            self.code_deps_summary.configure(
                text=f"No known vulnerabilities in {summary.get('packages_scanned', 0)} scanned package(s). ✓",
                text_color="#69F0AE",
            )
        else:
            self.code_deps_summary.configure(
                text=(
                    f"Dependency scan: {summary.get('packages_scanned', 0)} package(s) scanned, "
                    f"{summary.get('vulnerable', 0)} vulnerable, {total_vulns} vuln(s)"
                ),
                text_color="#FFFFFF",
            )

        for pkg in packages:
            vulns = pkg.get("vulns", [])
            if not vulns:
                continue

            name = pkg.get("name", "?")
            version = pkg.get("version", "?")
            ecosystem = pkg.get("ecosystem", "?")
            source = pkg.get("source", "")

            self.code_deps_box.insert(ctk.END, f"\n📦 {name}@{version}", "pkg")
            self.code_deps_box.insert(ctk.END, f"  ({ecosystem})", "muted")
            if source:
                self.code_deps_box.insert(ctk.END, f"  [{source}]", "muted")
            self.code_deps_box.insert(ctk.END, "\n")

            for v in vulns:
                sev = str(v.get("severity") or "").upper()
                if sev not in self.SEVERITY_COLORS:
                    sev = "UNKNOWN"
                vid = v.get("id", "?")
                fixed = v.get("fixed")
                fixed_str = f"  (fixed in {fixed})" if fixed else ""
                self.code_deps_box.insert(ctk.END, f"    {sev:<8}", sev)
                self.code_deps_box.insert(ctk.END, f"{vid}{fixed_str}\n", "cve")
                summary_text = v.get("summary", "")
                if summary_text:
                    self.code_deps_box.insert(ctk.END, f"      {summary_text}\n", "muted")

    def export_codebase_pdf(self):
        """Exports the current codebase SAST report to a professional PDF."""
        if not self.codebase_report:
            self.code_status_label.configure(text="Status: No report to export")
            self.code_output_box.insert(ctk.END, "\n[!] No codebase analysis to export. Run an analysis first.\n")
            return

        # Build a smart default filename from the target name and mode
        safe = os.path.basename(os.path.abspath(self.codebase_target or "codebase"))
        for ch in ['\\', '/', ':', '.', ' ', '*', '?', '"', '<', '>', '|']:
            safe = safe.replace(ch, '_')
        mode_label = "RedTeam" if self.codebase_red_var.get() else "BlueTeam"
        date_str = datetime.now().strftime("%Y%m%d")
        default_filename = f"OmniScan_Codebase_{safe}_{mode_label}_{date_str}.pdf"

        file_path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF Files", "*.pdf"), ("All Files", "*.*")],
            initialfile=default_filename,
            title="Export Codebase Analysis Report",
        )

        if not file_path:
            self.code_status_label.configure(text="Status: Export Cancelled")
            return

        self.code_status_label.configure(text="Status: Generating PDF...")
        try:
            filepath = self.exporter.generate_codebase_pdf(
                self.codebase_payload or {},
                self.codebase_report,
                red_team_mode=self.codebase_red_var.get(),
                file_path=file_path,
            )
            self.code_status_label.configure(text="Status: PDF Saved")
            self.code_output_box.insert(ctk.END, f"\n[+] PDF report saved to -> {filepath}\n")
        except Exception as e:
            import traceback
            self.code_status_label.configure(text="Status: Export Failed")
            self.code_output_box.insert(
                ctk.END,
                f"\n[!] PDF Generation Error: {str(e)}\n"
                f"[!] Full traceback:\n{traceback.format_exc()}\n",
            )

    def _block_edit_keys(self, event):
        """Block editing keystrokes but allow copy, select-all, and navigation."""
        # Always allow navigation keys (arrows, home, end, page up/down)
        if event.keysym in (
            "Up", "Down", "Left", "Right",
            "Home", "End", "Prior", "Next",  # Prior=PageUp, Next=PageDown
        ):
            return
        # Allow Ctrl+C (copy), Ctrl+Insert (copy), Ctrl+A (select all)
        if event.state & 0x4:  # Ctrl is held
            if event.keysym.lower() in ("c", "a", "insert"):
                return
        # Block everything else (typing, delete, backspace, paste, etc.)
        return "break"

    def _configure_cve_tags(self):
        """Configures text tags used to color-code the enriched CVE view."""
        box = self.cve_box
        box.tag_config("host", foreground="#FFFFFF")
        box.tag_config("port", foreground="#4FC3F7")
        box.tag_config("muted", foreground="#9E9E9E")
        box.tag_config("cve", foreground="#E0E0E0")
        for severity, color in self.SEVERITY_COLORS.items():
            box.tag_config(severity, foreground=color)

    def _configure_deps_tags(self):
        """Configures text tags used to color-code the dependency view."""
        box = self.code_deps_box
        box.tag_config("pkg", foreground="#FFFFFF")
        box.tag_config("muted", foreground="#9E9E9E")
        box.tag_config("cve", foreground="#E0E0E0")
        for severity, color in self.SEVERITY_COLORS.items():
            box.tag_config(severity, foreground=color)

    def _display_enriched_data(self, data: dict):
        """Renders enriched scan data into the CVE view with severity colors."""
        self.cve_box.delete("1.0", ctk.END)

        if not isinstance(data, dict):
            self.cve_box.insert(ctk.END, "[!] No data to display.\n")
            return

        if "error" in data:
            self.cve_box.insert(ctk.END, f"[!] {data['error']}\n")
            return

        for ip, host in data.items():
            if not isinstance(host, dict):
                continue
            os_match = host.get("os_match") or "Unknown OS"
            self.cve_box.insert(ctk.END, f"\nHost: {ip}   ({os_match})\n", "host")

            ports = host.get("ports", [])
            if not ports:
                self.cve_box.insert(ctk.END, "    (no open ports recorded)\n", "muted")
                continue

            for port_info in ports:
                if not isinstance(port_info, dict):
                    continue
                port = port_info.get("port", "?")
                proto = port_info.get("protocol", "")
                service = port_info.get("service", "")
                product = port_info.get("product", "")
                version = port_info.get("version", "")
                state = port_info.get("state", "")

                self.cve_box.insert(ctk.END, f"  {port}/{proto}  {service}", "port")
                if product:
                    detail = f"  {product} {version}".rstrip()
                    if state:
                        detail += f"  [{state}]"
                    self.cve_box.insert(ctk.END, detail + "\n", "muted")
                else:
                    self.cve_box.insert(ctk.END, "\n")

                # --- NSE script output (parsed by scanner.parse_results) ---
                nse_outputs = port_info.get("nse_outputs", {})
                if nse_outputs and isinstance(nse_outputs, dict):
                    self.cve_box.insert(ctk.END, "      ── NSE Script Output ──\n", "muted")
                    for script_name, output in nse_outputs.items():
                        self.cve_box.insert(ctk.END, f"      [{script_name}]\n", "port")
                        if isinstance(output, list):
                            output = "\n".join(str(x) for x in output)
                        elif not isinstance(output, str):
                            output = str(output)
                        for line in output.splitlines():
                            self.cve_box.insert(ctk.END, f"        {line}\n", "muted")

                vulns = port_info.get("vulnerabilities", [])
                if not vulns:
                    self.cve_box.insert(ctk.END, "      (no CVEs found)\n", "muted")
                    continue

                for v in vulns:
                    if not isinstance(v, dict):
                        continue
                    severity = str(v.get("severity") or "").upper().strip()
                    if severity not in self.SEVERITY_COLORS:
                        severity = "UNKNOWN"
                    score = v.get("cvss_score")
                    score_str = f" [{score}]" if score is not None else ""
                    cve_id = v.get("id", "?")
                    summary = v.get("summary", "")

                    self.cve_box.insert(ctk.END, f"      {severity:<8}", severity)
                    self.cve_box.insert(ctk.END, f"{cve_id}{score_str}\n", "cve")
                    if summary:
                        self.cve_box.insert(ctk.END, f"        {summary}\n", "muted")

    def _format_nmap_output(self, data: dict) -> str:
        """Builds a classic, nmap-style text report from scan data.

        Accepts either the raw python-nmap result dict (with a ``scan`` key)
        or the parsed/enriched format (``ip -> host`` with a ``ports`` list).
        """
        if not isinstance(data, dict):
            return ""

        lines = []
        scan = data.get("scan")
        if isinstance(scan, dict):
            # Raw python-nmap result: {"scan": {ip: {tcp: {...}, ...}}}
            for ip, host in scan.items():
                if isinstance(host, dict):
                    lines.extend(self._format_raw_host(ip, host))
        else:
            # Parsed/enriched format: {ip: {"hostnames": [...], "ports": [...]}}
            for ip, host in data.items():
                if isinstance(host, dict):
                    lines.extend(self._format_parsed_host(ip, host))

        return "\n".join(lines)

    def _format_raw_host(self, ip: str, host: dict) -> list:
        """Formats a single host from the raw python-nmap result dict."""
        lines = []

        hostname = ""
        hostnames = host.get("hostnames", [])
        if hostnames:
            for entry in hostnames:
                if isinstance(entry, dict):
                    hostname = entry.get("name", "")
                elif entry:
                    hostname = str(entry)
                if hostname:
                    break

        target = f"{hostname} ({ip})" if hostname else ip
        lines.append(f"Nmap scan report for {target}")

        status = host.get("status", {})
        reason = ""
        if isinstance(status, dict):
            reason = status.get("reason", "")

        times = host.get("times", {})
        if isinstance(times, dict) and times.get("srtt"):
            try:
                latency_s = int(times["srtt"]) / 1_000_000
                lines.append(f"Host is up ({latency_s:.3f}s latency).")
            except (ValueError, TypeError):
                lines.append("Host is up.")
        elif reason:
            lines.append(f"Host is up ({reason}).")
        else:
            lines.append("Host is up.")

        ports = []
        for proto in ("tcp", "udp"):
            proto_data = host.get(proto)
            if isinstance(proto_data, dict):
                for port, port_data in proto_data.items():
                    if isinstance(port_data, dict):
                        ports.append((proto, str(port), port_data))

        if not ports:
            lines.append("All scanned ports are closed.")
        else:
            lines.append("")
            lines.append("PORT       STATE    SERVICE      VERSION")
            for proto, port, pd in ports:
                state = str(pd.get("state", "?"))
                service = str(pd.get("name", ""))
                version = " ".join(
                    str(x) for x in (pd.get("product", ""), pd.get("version", "")) if x
                )
                extra = pd.get("extrainfo", "")
                if extra:
                    extra = str(extra).strip()
                    if extra.startswith("(") and extra.endswith(")"):
                        extra = extra[1:-1].strip()
                    version = f"{version} ({extra})" if version else f"({extra})"
                lines.append(
                    f"{port}/{proto}".ljust(10)
                    + f"{state}".ljust(9)
                    + f"{service}".ljust(13)
                    + version
                )
        lines.append("")
        return lines

    def _format_parsed_host(self, ip: str, host: dict) -> list:
        """Formats a single host from the parsed/enriched data structure."""
        lines = []

        hostname = ""
        hostnames = host.get("hostnames", [])
        if hostnames:
            for entry in hostnames:
                if isinstance(entry, dict):
                    hostname = entry.get("name", "")
                elif entry:
                    hostname = str(entry)
                if hostname:
                    break

        target = f"{hostname} ({ip})" if hostname else ip
        lines.append(f"Nmap scan report for {target}")
        lines.append(f"OS: {host.get('os_match') or 'Unknown OS'}")

        ports = host.get("ports", [])
        if not ports:
            lines.append("All scanned ports are closed.")
        else:
            lines.append("")
            lines.append("PORT       STATE    SERVICE      VERSION")
            for p in ports:
                if not isinstance(p, dict):
                    continue
                port = str(p.get("port", "?"))
                proto = str(p.get("protocol", ""))
                state = str(p.get("state", "?"))
                service = str(p.get("service", ""))
                version = " ".join(
                    str(x) for x in (p.get("product", ""), p.get("version", "")) if x
                )
                extra = p.get("extrainfo", "")
                if extra:
                    extra = str(extra).strip()
                    if extra.startswith("(") and extra.endswith(")"):
                        extra = extra[1:-1].strip()
                    version = f"{version} ({extra})" if version else f"({extra})"
                lines.append(
                    f"{port}/{proto}".ljust(10)
                    + f"{state}".ljust(9)
                    + f"{service}".ljust(13)
                    + version
                )
        lines.append("")
        return lines

    def _display_nmap_output(self, raw_result=None, fallback_data=None):
        """Renders the classic nmap-style report into the Nmap tab."""
        self.nmap_box.delete("1.0", ctk.END)

        formatted = self._format_nmap_output(raw_result)
        if not formatted and fallback_data is not None:
            formatted = self._format_nmap_output(fallback_data)

        if formatted:
            self.nmap_box.insert(ctk.END, formatted)
        else:
            self.nmap_box.insert(ctk.END, "[!] No Nmap output available.\n")

        self.nmap_box.see("1.0")

    def _on_mode_switch_toggle(self):
        """Updates the switch label and style when toggled between Blue/Red Team."""
        if self.mode_switch_var.get():
            self.mode_switch.configure(text="🔴 Red Team Mode")
            self.status_label.configure(text="Status: Red Team Mode Active")
        else:
            self.mode_switch.configure(text="🔵 Blue Team Mode")
            self.status_label.configure(text="Status: Blue Team Mode Active")

    def _reanalyze_with_current_mode(self):
        """Re-runs only the AI analysis on the stored scan data using the current mode switch setting."""
        if self.current_enriched_data is None:
            self.log_terminal("[!] No scan data available for re-analysis. Run a scan first.")
            return

        red_team = self.mode_switch_var.get()
        mode_label = "RED TEAM" if red_team else "BLUE TEAM"
        self.status_label.configure(text=f"Status: Re-analyzing ({mode_label})...")
        self.reanalyze_button.configure(state="disabled", text="⏳ Analyzing...")
        self.ai_box.delete("1.0", ctk.END)

        # --- Show progress bar during re-analysis ---
        self.progress_bar.grid()
        self.progress_bar.start()

        self.log_terminal(f"\n[*] Re-analyzing with DeepSeek in {mode_label} mode...")

        def _run_reanalysis():
            try:
                ai_report = self.ai.analyze_vulnerabilities(
                    self.current_enriched_data, red_team_mode=red_team
                )
                # Defer all UI updates to the main thread
                self.after(0, self._on_reanalysis_complete, ai_report, mode_label, red_team)
            except Exception as e:
                self.after(0, self._on_reanalysis_error, str(e), mode_label)

        threading.Thread(target=_run_reanalysis, daemon=True).start()

    def _on_reanalysis_complete(self, ai_report: str, mode_label: str, red_team: bool):
        """Thread-safe callback for successful re-analysis."""
        self.progress_bar.stop()
        self.progress_bar.grid_remove()

        self.ai_box.insert(ctk.END, ai_report)
        self.current_report = ai_report
        self.log_terminal(f"[+] AI Re-analysis complete ({mode_label} mode).")

        # Update DB with new report
        if self.current_ip:
            self.db.save_scan(self.current_ip, self.current_enriched_data, ai_report)
            self.refresh_history_dropdown()

        self.export_button.configure(state="normal", fg_color="#FFFFFF", text_color="#000000")
        self.reanalyze_button.configure(state="normal", text="🔄 Re-analyze with AI")
        self.status_label.configure(text=f"Status: Idle ({mode_label} mode)")

    def _on_reanalysis_error(self, error_msg: str, mode_label: str):
        """Thread-safe callback for failed re-analysis."""
        self.progress_bar.stop()
        self.progress_bar.grid_remove()

        self.log_terminal(f"\n[!] Re-analysis Error: {error_msg}")
        self.reanalyze_button.configure(state="normal", text="🔄 Re-analyze with AI")
        self.status_label.configure(text=f"Status: Idle ({mode_label} mode)")

    def _update_ui_with_results(self, results: dict):
        """Thread-safe UI callback — runs on the MAIN thread via self.after().
        
        This is the ONLY method permitted to mutate UI widgets after a scan
        completes. It receives a results dictionary from the background thread.
        """
        # --- 1. Stop and hide the progress bar ---
        self.progress_bar.stop()
        self.progress_bar.grid_remove()

        # --- 2. Re-enable interactive controls and hide the cancel button ---
        self.scan_button.configure(state="normal", text="Initiate Scan")
        self.auto_scan_button.configure(state="normal")
        self.cancel_button.configure(state="normal", text="Cancel")
        self.cancel_button.grid_remove()

        # --- 3. Dump all accumulated logs into the terminal box ---
        for line in results.get("logs", []):
            self.log_terminal(line)

        # --- 4. Handle cancellation and error cases ---
        if results.get("cancelled"):
            self.status_label.configure(text="Status: Scan Cancelled")
            return
        if not results.get("success", False):
            self.status_label.configure(text="Status: Scan Failed")
            return

        # --- 5. Populate the raw Nmap output view ---
        enriched_data = results.get("enriched_data")
        self._display_nmap_output(
            results.get("raw_scan_result"),
            fallback_data=enriched_data,
        )

        # --- 6. Populate the CVE / enriched-data view ---
        if enriched_data:
            self._display_enriched_data(enriched_data)

        # --- 7. Populate the AI Intelligence view ---
        ai_report = results.get("ai_report")
        if ai_report:
            self.ai_box.insert(ctk.END, ai_report)

        # --- 8. Stash results for PDF export and re-analysis ---
        target_ip = results.get("target_ip", "")
        self.current_ip = target_ip
        self.current_report = ai_report or ""
        self.current_enriched_data = enriched_data

        # --- 8. Enable post-scan buttons ---
        self.export_button.configure(state="normal", fg_color="#FFFFFF", text_color="#000000")
        self.reanalyze_button.configure(state="normal")

        # --- 9. Persist to database ---
        if enriched_data and ai_report:
            self.log_terminal("\n[*] Saving scan to local SQLite database...")
            self.db.save_scan(target_ip, enriched_data, ai_report)
            self.log_terminal("[+] Scan archived successfully.")
            self.refresh_history_dropdown()

        # --- 10. Final status ---
        mode_label = "RED TEAM" if results.get("red_team") else "BLUE TEAM"
        self.status_label.configure(text=f"Status: Idle ({mode_label} mode)")

    # --- NEW: Network Detection Logic ---
    def get_local_network(self) -> str:
        """Dynamically determines the local IP and assumes a /24 subnet mask."""
        try:
            # Connect a dummy UDP socket to Google's DNS to force the OS to pick an interface
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            # Drop the last octet and append .0/24 (e.g., 192.168.88.32 -> 192.168.88.0/24)
            subnet_prefix = ".".join(local_ip.split('.')[:3])
            return f"{subnet_prefix}.0/24"
        except Exception as e:
            self.log_terminal(f"[!] Network detection failed: {str(e)}")
            return ""

    def start_auto_network_scan(self):
        """Finds the network, populates the UI, and triggers the standard scan."""
        network_cidr = self.get_local_network()
        
        if not network_cidr:
            self.log_terminal("[!] Error: Could not determine local network routing.")
            return

        self.log_terminal(f"\n[*] Auto-detected local network: {network_cidr}")
        
        # Visually update the text box so you can see what is being scanned
        self.ip_entry.delete(0, ctk.END)
        self.ip_entry.insert(0, network_cidr)
        
        # Disable the auto-scan button while it runs to prevent double-clicks
        self.auto_scan_button.configure(state="disabled")
        
        # Fire the standard background threading process
        self.start_scan_thread()


    # --- Database Interaction Methods ---
    def refresh_history_dropdown(self):
        """Fetches history from DB and updates the UI dropdown."""
        scans = self.db.get_all_scans()
        if not scans:
            self.history_dropdown.configure(values=["No history found"])
            self.history_dropdown.set("No history found")
            return

        dropdown_values = []
        self.history_map.clear()
        for scan in scans:
            scan_id, ip, date = scan
            # Format: [ID] IP_Address - YYYY-MM-DD
            display_str = f"[{scan_id}] {ip} - {date.split(' ')[0]}" 
            dropdown_values.append(display_str)
            self.history_map[display_str] = scan_id

        self.history_dropdown.configure(values=dropdown_values)
        self.history_dropdown.set("Select a past scan...")

    def load_historical_scan(self, selected_str):
        """Fires when the user clicks a past scan in the dropdown."""
        if selected_str not in self.history_map:
            return

        scan_id = self.history_map[selected_str]
        scan_data = self.db.get_scan_by_id(scan_id)
        
        if not scan_data:
            return

        self.terminal_box.delete("1.0", ctk.END)
        self.cve_box.delete("1.0", ctk.END)
        self.nmap_box.delete("1.0", ctk.END)
        self.ai_box.delete("1.0", ctk.END)

        self.log_terminal(f"[*] Loading historical scan ID {scan_id} from database...")
        
        # Populate UI
        self.current_ip = scan_data["target_ip"]
        self.current_report = scan_data["ai_report"]
        self.current_enriched_data = scan_data["raw_data"]  # Store for re-analysis

        self.log_terminal(f"[+] Successfully loaded data for IP: {self.current_ip}")
        self._display_enriched_data(scan_data["raw_data"])
        self._display_nmap_output(None, fallback_data=scan_data["raw_data"])
        self.ai_box.insert(ctk.END, self.current_report)

        # Re-enable the PDF button and re-analyze button for the loaded history
        self.export_button.configure(state="normal", fg_color="#FFFFFF", text_color="#000000")
        self.reanalyze_button.configure(state="normal")
        self.status_label.configure(text="Status: History Loaded")


    # --- Existing Methods ---
    def log_terminal(self, message: str):
        self.terminal_box.insert(ctk.END, message + "\n")
        self.terminal_box.see(ctk.END)

    def export_pdf(self):
        if not self.current_ip or not self.current_report:
            self.log_terminal("[!] Error: No scan data available to export.")
            return

        # --- Build a smart default filename ---
        # Strip characters that may cause filesystem issues from the IP
        safe_ip = self.current_ip.replace('.', '_').replace('/', '_').replace(':', '_')
        mode_label = "RedTeam" if self.mode_switch_var.get() else "BlueTeam"
        date_str = datetime.now().strftime("%Y%m%d")
        default_filename = f"OmniScan_{safe_ip}_{mode_label}_{date_str}.pdf"

        # --- Show native "Save As" file dialog ---
        file_path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF Files", "*.pdf"), ("All Files", "*.*")],
            initialfile=default_filename,
            title="Export Scan Report"
        )

        # --- Handle user cancellation ---
        if not file_path:
            self.log_terminal("[*] PDF export cancelled by user.")
            self.status_label.configure(text="Status: Export Cancelled")
            return

        self.status_label.configure(text="Status: Generating PDF...")
        try:
            filepath = self.exporter.generate_pdf(
                self.current_ip, self.current_report,
                enriched_data=self.current_enriched_data,
                file_path=file_path,
            )
            self.log_terminal(f"\n[+] SUCCESS: PDF Report saved to -> {filepath}")
            self.status_label.configure(text="Status: PDF Saved")
        except Exception as e:
            import traceback
            self.log_terminal(f"\n[!] PDF Generation Error: {str(e)}")
            self.log_terminal(f"[!] Full traceback:\n{traceback.format_exc()}")
            self.status_label.configure(text="Status: Export Failed")

    def _apply_ttl_setting(self) -> int:
        """Reads and validates the CVE cache TTL from the sidebar entry.

        Invalid input falls back to the default and resets the field.
        The value is applied to the CVEMapper's backing database.
        """
        raw = self.ttl_entry.get().strip()
        try:
            days = int(raw)
            if days < 0:
                raise ValueError
        except ValueError:
            days = DatabaseManager.DEFAULT_CACHE_TTL_DAYS
            self.ttl_entry.delete(0, ctk.END)
            self.ttl_entry.insert(0, str(days))

        self.mapper.db.cache_ttl_days = days
        return days

    def start_scan_thread(self):
        target_ip = self.ip_entry.get()
        if not target_ip:
            self.log_terminal("[!] Error: No target IP provided.")
            return

        ttl_days = self._apply_ttl_setting()
        self.log_terminal(f"[*] CVE cache TTL set to {ttl_days} day(s).")

        # --- Capture ALL UI state on the main thread before spawning the worker.
        # Tk variables must never be read from a background thread.
        scan_options = {
            "custom_flags": self.custom_flags_var.get().strip(),
            "profile": self.scan_profile_dropdown.get(),
            "ports": self.port_entry.get().strip(),
            "nse_category": self.nse_category_var.get(),
            "pn": bool(self.pn_switch_var.get()),
            "red_team": bool(self.mode_switch_var.get()),
            "timeout": self._read_scan_timeout(),
        }

        # Reset the cancellation flag and surface the Cancel button.
        self.scan_cancel_event.clear()
        self.cancel_button.grid()

        # --- Disable all interactive controls during scan ---
        self.scan_button.configure(state="disabled", text="Scanning...")
        self.auto_scan_button.configure(state="disabled")
        self.export_button.configure(state="disabled", fg_color="#333333", text_color="#FFFFFF")
        self.reanalyze_button.configure(state="disabled")
        self.status_label.configure(text="Status: Running Nmap...")

        # --- Clear previous results from all views ---
        self.terminal_box.delete("1.0", ctk.END)
        self.cve_box.delete("1.0", ctk.END)
        self.nmap_box.delete("1.0", ctk.END)
        self.ai_box.delete("1.0", ctk.END)

        # --- Show and start the indeterminate progress bar ---
        self.progress_bar.grid()
        self.progress_bar.start()

        # --- Offload the blocking pipeline to a daemon thread ---
        threading.Thread(
            target=self._scan_thread_target,
            args=(target_ip, scan_options),
            daemon=True,
        ).start()

    def _read_scan_timeout(self) -> int:
        """Reads and validates the Nmap scan timeout (seconds) from the sidebar.

        0 means no timeout. Invalid or negative input resets the field to 0.
        """
        raw = self.timeout_entry.get().strip()
        try:
            seconds = int(raw)
            if seconds < 0:
                raise ValueError
        except ValueError:
            seconds = 0
            self.timeout_entry.delete(0, ctk.END)
            self.timeout_entry.insert(0, "0")
        return seconds

    def cancel_scan(self):
        """Requests cancellation of the running scan (checked between phases)."""
        self.scan_cancel_event.set()
        self.log_terminal("\n[!] Cancellation requested — stopping after the current phase...")
        self.status_label.configure(text="Status: Cancelling...")
        self.cancel_button.configure(state="disabled", text="Cancelling...")

    def _scan_thread_target(self, target_ip, scan_options):
        """Runs the FULL pipeline (flag-building → Nmap → CVE → AI) in a background thread.

        IMPORTANT: This method MUST NOT touch any tkinter/CustomTkinter widget directly.
        All UI state was captured into `scan_options` on the main thread; all UI
        updates are deferred to _update_ui_with_results() via self.after().
        """
        # --- Accumulators for results (NO UI calls here) ---
        logs = []
        enriched_data = None
        ai_report = None
        error_msg = None
        raw_scan_result = None
        cancelled = False
        red_team = scan_options["red_team"]

        def add_log(msg: str):
            logs.append(msg)

        def finish():
            self.after(0, self._update_ui_with_results, {
                "success": error_msg is None and not cancelled,
                "target_ip": target_ip,
                "logs": logs,
                "enriched_data": enriched_data,
                "ai_report": ai_report,
                "raw_scan_result": raw_scan_result,
                "error": error_msg,
                "red_team": red_team,
                "cancelled": cancelled,
            })

        try:
            # ============================================================
            # Phase 0: Build the Nmap flag string
            # ============================================================
            custom_flags = scan_options["custom_flags"]

            if custom_flags:
                dangerous_chars = [';', '|', '&', '$', '`', '(', ')', '{', '}', '<', '>', '\n', '\r']
                for ch in dangerous_chars:
                    if ch in custom_flags:
                        error_msg = (f"Custom flags contain prohibited character '{ch}'. "
                                     "Shell metacharacters are not allowed for security reasons.")
                        finish()
                        return
                flags = custom_flags
                add_log("[*] Custom flags override active — ignoring scan profile, "
                        "custom ports, and NSE selection.")
            else:
                flags = self.scan_profiles.get(scan_options["profile"], "-sS -sV -T4")

                custom_ports = scan_options["ports"]
                if custom_ports:
                    parts = flags.split()
                    cleaned = []
                    skip = False
                    for p in parts:
                        if skip:
                            skip = False
                            continue
                        if p.startswith('-p'):
                            if p == '-p':
                                skip = True
                            continue
                        cleaned.append(p)
                    flags = ' '.join(cleaned)
                    flags += f" -p {custom_ports}"

                nse_category = scan_options["nse_category"]
                if nse_category and nse_category != "None":
                    parts = flags.split()
                    cleaned = []
                    skip = 0
                    for p in parts:
                        if skip > 0:
                            skip -= 1
                            continue
                        if p.startswith('--script'):
                            if p == '--script':
                                skip = 1
                            continue
                        cleaned.append(p)
                    flags = ' '.join(cleaned)
                    flags += f" --script={nse_category}"

            if scan_options["pn"]:
                if "-Pn" not in flags.split():
                    flags += " -Pn"

            # ============================================================
            # Phase 1: Nmap Scan
            # ============================================================
            add_log(f"[*] Initiating Nmap scan against {target_ip} with flags: {flags}")
            timeout = scan_options.get("timeout", 0)
            if timeout:
                add_log(f"[*] Scan timeout set to {timeout} second(s).")
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            raw_scan_data = loop.run_until_complete(
                self.scanner.run_scan_async(target_ip, flags, timeout=timeout)
            )
            raw_scan_result = getattr(self.scanner, "last_scan_result", None)

            if isinstance(raw_scan_data, dict) and "error" in raw_scan_data:
                error_msg = raw_scan_data["error"]
                add_log(f"\n[!] Scan Error: {error_msg}")
                finish()
                return

            if self.scan_cancel_event.is_set():
                cancelled = True
                add_log("\n[!] Scan cancelled by user.")
                finish()
                return

            add_log("[+] Nmap scan complete. Parsing data...")

            # ============================================================
            # Phase 2: CVE Mapping
            # ============================================================
            add_log("\n[*] Cross-referencing identified services with CIRCL database...")
            enriched_data = self.mapper.enrich_scan_results(raw_scan_data)

            if self.scan_cancel_event.is_set():
                cancelled = True
                add_log("\n[!] Scan cancelled by user.")
                finish()
                return

            add_log("[+] CVE Mapping complete. Data forwarded to AI engine.")

            # ============================================================
            # Phase 3: AI Intelligence
            # ============================================================
            mode_label = "RED TEAM" if red_team else "BLUE TEAM"
            add_log(f"\n[*] Waking up DeepSeek engine for {mode_label} analysis...")
            ai_report = self.ai.analyze_vulnerabilities(enriched_data, red_team_mode=red_team)
            add_log(f"[+] AI Analysis complete ({mode_label} mode).")

        except Exception as e:
            error_msg = str(e)
            add_log(f"\n[!] Pipeline Error: {error_msg}")

        finish()

if __name__ == "__main__":
    app = OmniScanGUI()
    app.mainloop()