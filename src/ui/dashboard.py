import os
import queue
import hashlib
import threading
from pathlib import Path
from datetime import datetime
from tkinter import filedialog
import customtkinter as ctk

from src.analyzers.ai_triage import MODEL_NAME
from src.analyzers.yara_scanner import YaraEngine
from src.core.batch_scanner import scan_directory_batch
from src.core.quarantine import QuarantineVault

# 1. Global Theme Configuration
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# Palette matching approved RequiOn Zer0 UI mockup
BG_MAIN = "#060B14"
BG_SIDEBAR = "#0D1321"
BG_CARD = "#161E2E"
BG_CARD_BORDER = "#243047"
BG_INNER = "#0E1422"
BG_INNER_BORDER = "#1F2A3F"

TEXT_PRIMARY = "#F8FAFC"
TEXT_MUTED = "#94A3B8"
TEXT_DIM = "#64748B"

ACCENT_CYAN = "#38BDF8"
ACCENT_CYAN_HOVER = "#0EA5E9"

COLOR_RED = "#EF4444"
COLOR_RED_BG = "#3B1820"
COLOR_RED_TXT = "#FCA5A5"

COLOR_AMBER = "#F59E0B"
COLOR_AMBER_BG = "#382A14"
COLOR_AMBER_TXT = "#FCD34D"

COLOR_GREEN = "#10B981"
COLOR_GREEN_BG = "#0D2F26"
COLOR_GREEN_TXT = "#34D399"

MAX_FEED_CARDS = 25


def _quick_sha256(file_path: str) -> str:
    """Compute SHA-256 on demand if a card came from batch scan without a precomputed hash."""
    sha256 = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return ""


class ThreatCard(ctk.CTkFrame):
    """Visual card component matching the flat left-accent RequiOn Zer0 design."""

    def __init__(self, master, file_info: dict, on_quarantine=None, **kwargs):
        super().__init__(
            master,
            height=0,
            corner_radius=10,
            fg_color=BG_CARD,
            border_width=1,
            border_color=BG_CARD_BORDER,
            **kwargs
        )

        self.file_info = file_info
        self.on_quarantine = on_quarantine
        self.filepath = file_info.get("path", "Unknown File")
        self.filename = os.path.basename(self.filepath)
        if not self.filename:
            self.filename = self.filepath

        entropy = float(file_info.get("entropy", 0.0))
        is_masquerade = bool(file_info.get("is_masquerade", False))
        verdict = str(file_info.get("ai_verdict", "CLEAN")).upper()
        confidence = int(file_info.get("ai_confidence", 0))
        reasoning = str(file_info.get("ai_reason", "No anomalies detected."))
        yara_rules = file_info.get("yara_rules", [])
        yara_ms = file_info.get("yara_ms", None)
        files_count = file_info.get("files_count", None)
        is_dir = bool(file_info.get("is_dir", False))

        # Determine severity theme (relying on verified engine verdict, NOT stale >7.0 override)
        if verdict == "MALICIOUS" or is_masquerade:
            severity = "CRITICAL"
            accent = COLOR_RED
            badge_bg = COLOR_RED_BG
            badge_fg = COLOR_RED_TXT
            badge_text = f"  CRITICAL • {confidence}/100  "
        elif verdict == "SUSPICIOUS":
            severity = "SUSPICIOUS"
            accent = COLOR_AMBER
            badge_bg = COLOR_AMBER_BG
            badge_fg = COLOR_AMBER_TXT
            badge_text = f"  SUSPICIOUS • {confidence}/100  "
        else:
            severity = "CLEAN"
            accent = COLOR_GREEN
            badge_bg = COLOR_GREEN_BG
            badge_fg = COLOR_GREEN_TXT
            if files_count is not None:
                badge_text = f"  CLEAN • {files_count} FILES  "
            else:
                badge_text = "  CLEAN  "

        self.grid_columnconfigure(1, weight=1)

        # Left 4px Colored Accent Bar
        accent_bar = ctk.CTkFrame(self, width=4, height=0, corner_radius=2, fg_color=accent)
        accent_bar.grid(row=0, column=0, sticky="ns", padx=(4, 0), pady=4)

        # Main Card Content Container
        body = ctk.CTkFrame(self, height=0, fg_color="transparent")
        body.grid(row=0, column=1, sticky="nsew", padx=(12, 14), pady=10)
        body.grid_columnconfigure(0, weight=1)

        # Row 0: Icon + Filename on left, Severity Pill on right
        top_row = ctk.CTkFrame(body, height=0, fg_color="transparent")
        top_row.grid(row=0, column=0, sticky="ew")

        if is_dir:
            icon_prefix = "📁  "
        else:
            icon_prefix = "📄  "

        ctk.CTkLabel(
            top_row,
            text=f"{icon_prefix}{self.filename}",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w"
        ).pack(side="left")

        ctk.CTkLabel(
            top_row,
            text=badge_text,
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color=badge_bg,
            text_color=badge_fg,
            corner_radius=6
        ).pack(side="right")

        # CLEAN Card — Compact Single-Line Layout (matches bottom mockup card)
        if severity == "CLEAN":
            ctk.CTkLabel(
                body,
                text=reasoning,
                font=ctk.CTkFont(size=12),
                text_color=TEXT_MUTED,
                anchor="w",
                justify="left",
                wraplength=680
            ).grid(row=1, column=0, sticky="ew", pady=(6, 0))
            return

        # THREAT / SUSPICIOUS Card — Telemetry Strip (YARA-X OR Shannon Entropy)
        strip = ctk.CTkFrame(
            body,
            height=0,
            fg_color=BG_INNER,
            border_width=1,
            border_color=BG_INNER_BORDER,
            corner_radius=6
        )
        strip.grid(row=1, column=0, sticky="ew", pady=(8, 8))

        if yara_rules:
            rules_joined = ", ".join(yara_rules)
            if yara_ms is not None:
                ms_str = f" ({yara_ms:.2f}ms)"
            else:
                ms_str = ""
            ctk.CTkLabel(
                strip,
                text="YARA-X: ",
                font=ctk.CTkFont(family="Consolas", size=11),
                text_color=TEXT_MUTED
            ).pack(side="left", padx=(10, 0), pady=6)
            ctk.CTkLabel(
                strip,
                text=rules_joined,
                font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
                text_color=COLOR_RED_TXT
            ).pack(side="left", pady=6)
            if ms_str:
                ctk.CTkLabel(
                    strip,
                    text=ms_str,
                    font=ctk.CTkFont(family="Consolas", size=11),
                    text_color=TEXT_DIM
                ).pack(side="left", pady=6)
        else:
            ctk.CTkLabel(
                strip,
                text="Shannon entropy",
                font=ctk.CTkFont(family="Consolas", size=11),
                text_color=TEXT_MUTED
            ).pack(side="left", padx=(10, 10), pady=6)

            ent_gauge = ctk.CTkProgressBar(
                strip,
                width=220,
                height=7,
                corner_radius=4,
                fg_color="#1E293B",
                progress_color=accent
            )
            ent_gauge.set(min(entropy / 8.0, 1.0))
            ent_gauge.pack(side="left", padx=(0, 12), pady=6)

            ctk.CTkLabel(
                strip,
                text=f"{entropy:.2f} / 8.0",
                font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
                text_color=badge_fg
            ).pack(side="left", pady=6)

        # Row 2: Italic AI Reasoning on left + Quarantine Action Button on right
        bottom_row = ctk.CTkFrame(body, height=0, fg_color="transparent")
        bottom_row.grid(row=2, column=0, sticky="ew")
        bottom_row.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            bottom_row,
            text=f'"{reasoning}"',
            font=ctk.CTkFont(size=12, slant="italic"),
            text_color=TEXT_MUTED,
            wraplength=540,
            justify="left",
            anchor="w"
        ).grid(row=0, column=0, sticky="w", padx=(0, 12))

        if severity == "CRITICAL":
            self.btn_quarantine = ctk.CTkButton(
                bottom_row,
                text="Quarantine",
                width=98,
                height=30,
                corner_radius=6,
                fg_color=COLOR_RED,
                hover_color="#DC2626",
                text_color="#FFFFFF",
                font=ctk.CTkFont(size=12, weight="bold"),
                command=self._handle_quarantine
            )
        else:
            self.btn_quarantine = ctk.CTkButton(
                bottom_row,
                text="Quarantine",
                width=98,
                height=30,
                corner_radius=6,
                fg_color="transparent",
                hover_color=COLOR_AMBER_BG,
                border_width=1,
                border_color=COLOR_AMBER,
                text_color=COLOR_AMBER_TXT,
                font=ctk.CTkFont(size=12, weight="bold"),
                command=self._handle_quarantine
            )
        self.btn_quarantine.grid(row=0, column=1, sticky="e")

    def _handle_quarantine(self):
        if self.on_quarantine is None:
            return
        success, message = self.on_quarantine(self.file_info)
        if success:
            self.btn_quarantine.configure(
                text="✓ Quarantined",
                state="disabled",
                fg_color=COLOR_GREEN_BG,
                border_color=COLOR_GREEN,
                text_color=COLOR_GREEN_TXT
            )
        else:
            self.btn_quarantine.configure(
                text="Unavailable",
                state="disabled",
                fg_color="#1E293B",
                border_color=BG_CARD_BORDER,
                text_color=TEXT_DIM
            )


class QuarantineVaultModal(ctk.CTkToplevel):
    """Popup viewer listing quarantined files with 1-click Restore."""

    def __init__(self, master, vault: QuarantineVault, on_change=None):
        super().__init__(master)
        self.vault = vault
        self.on_change = on_change

        self.title("RequiOn Zer0 — Quarantine Vault")
        self.geometry("680x440")
        self.minsize(560, 360)
        self.configure(fg_color=BG_MAIN)
        self.transient(master)
        self.grab_set()

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=20, pady=(18, 10))
        ctk.CTkLabel(
            header,
            text="Quarantine Vault",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=TEXT_PRIMARY
        ).pack(side="left")
        ctk.CTkLabel(
            header,
            text="Files are disarmed as <sha256>.quarantined",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_DIM
        ).pack(side="right")

        self.list_scroll = ctk.CTkScrollableFrame(
            self, fg_color=BG_INNER, corner_radius=10,
            border_width=1, border_color=BG_INNER_BORDER
        )
        self.list_scroll.pack(fill="both", expand=True, padx=20, pady=(0, 18))

        self._render_entries()

    def _render_entries(self):
        for child in self.list_scroll.winfo_children():
            child.destroy()

        entries = self.vault.list_quarantined()
        if not entries:
            ctk.CTkLabel(
                self.list_scroll,
                text="Vault is empty — no quarantined threats.",
                font=ctk.CTkFont(size=13),
                text_color=TEXT_DIM
            ).pack(pady=40)
            return

        for sha256, meta in entries.items():
            row = ctk.CTkFrame(
                self.list_scroll, fg_color=BG_CARD,
                border_width=1, border_color=BG_CARD_BORDER, corner_radius=8
            )
            row.pack(fill="x", padx=8, pady=5)
            row.grid_columnconfigure(0, weight=1)

            orig = meta.get("original_path", "Unknown")
            reason = meta.get("reason", "Quarantined threat")
            fname = os.path.basename(orig)

            info_col = ctk.CTkFrame(row, fg_color="transparent")
            info_col.grid(row=0, column=0, sticky="w", padx=12, pady=10)

            ctk.CTkLabel(
                info_col, text=fname,
                font=ctk.CTkFont(size=13, weight="bold"), text_color=TEXT_PRIMARY, anchor="w"
            ).pack(anchor="w")
            ctk.CTkLabel(
                info_col, text=orig,
                font=ctk.CTkFont(family="Consolas", size=10), text_color=TEXT_DIM, anchor="w"
            ).pack(anchor="w")
            ctk.CTkLabel(
                info_col, text=f"Reason: {reason}",
                font=ctk.CTkFont(size=11, slant="italic"), text_color=TEXT_MUTED, anchor="w"
            ).pack(anchor="w", pady=(2, 0))

            ctk.CTkButton(
                row,
                text="Restore",
                width=82,
                height=28,
                corner_radius=6,
                fg_color="transparent",
                hover_color=COLOR_GREEN_BG,
                border_width=1,
                border_color=COLOR_GREEN,
                text_color=COLOR_GREEN_TXT,
                font=ctk.CTkFont(size=11, weight="bold"),
                command=lambda h=sha256: self._restore(h)
            ).grid(row=0, column=1, padx=12, pady=10)

    def _restore(self, sha256: str):
        self.vault.restore_file(sha256)
        self._render_entries()
        if self.on_change is not None:
            self.on_change()


class SentinelDashboard(ctk.CTk):
    """Main Desktop EDR Window for RequiOn Zer0"""

    def __init__(self, event_queue: queue.Queue = None, monitored_path: str = None):
        super().__init__()
        if event_queue is not None:
            self.event_queue = event_queue
        else:
            self.event_queue = queue.Queue()

        if monitored_path is not None:
            self.monitored_path = monitored_path
        else:
            self.monitored_path = str(Path.home() / "Downloads")

        self.vault = QuarantineVault("quarantine")
        self.yara_engine = YaraEngine("rules")
        self.rule_count = len(list(Path("rules").glob("*.yar")))

        # Window Metadata & Dimensions
        self.title("REQUION ZER0 — Autonomous Windows EDR")
        self.geometry("1120x680")
        self.minsize(920, 560)
        self.configure(fg_color=BG_MAIN)

        # Configure Responsive 2-Column Grid
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Live Telemetry State & Card Cap Tracking
        self.total_scanned = 0
        self.total_threats = 0
        self.cards = []

        # Build UI Sections
        self._build_sidebar()
        self._build_main_feed()
        self._refresh_quarantine_count()

        # Start non-blocking queue listener (checks every 100ms)
        self._poll_queue()

    def _create_stat_tile(self, parent, row_idx: int, label_text: str, value_color: str):
        tile = ctk.CTkFrame(
            parent, fg_color=BG_CARD, corner_radius=8,
            border_width=1, border_color=BG_CARD_BORDER
        )
        tile.grid(row=row_idx, column=0, padx=18, pady=(0, 8), sticky="ew")
        tile.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            tile, text=label_text,
            font=ctk.CTkFont(size=10, weight="bold"), text_color=TEXT_MUTED, anchor="w"
        ).grid(row=0, column=0, padx=(12, 6), pady=11, sticky="w")

        val_lbl = ctk.CTkLabel(
            tile, text="0",
            font=ctk.CTkFont(size=17, weight="bold"), text_color=value_color, anchor="e"
        )
        val_lbl.grid(row=0, column=1, padx=(6, 12), pady=11, sticky="e")
        return val_lbl

    def _build_sidebar(self):
        """Constructs the left-hand telemetry, actions, and engine status sidebar."""
        self.sidebar = ctk.CTkFrame(
            self, width=240, corner_radius=0, fg_color=BG_SIDEBAR,
            border_width=0
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        self.sidebar.grid_columnconfigure(0, weight=1)
        self.sidebar.grid_rowconfigure(8, weight=1)

        # 1. Brand Header
        ctk.CTkLabel(
            self.sidebar, text="REQUION ZER0",
            font=ctk.CTkFont(size=19, weight="bold"), text_color=ACCENT_CYAN
        ).grid(row=0, column=0, padx=18, pady=(22, 1), sticky="w")
        ctk.CTkLabel(
            self.sidebar, text="Autonomous Windows EDR",
            font=ctk.CTkFont(size=11), text_color=TEXT_DIM
        ).grid(row=1, column=0, padx=18, pady=(0, 14), sticky="w")

        # 2. Active Protection Status Pill
        self.pill_status = ctk.CTkLabel(
            self.sidebar, text="  ● ACTIVE PROTECTION  ",
            font=ctk.CTkFont(size=10, weight="bold"),
            fg_color=COLOR_GREEN_BG, text_color=COLOR_GREEN_TXT, corner_radius=12
        )
        self.pill_status.grid(row=2, column=0, padx=18, pady=(0, 18), sticky="w")

        # 3. Three Horizontal Metric Tiles
        self.lbl_scanned_count = self._create_stat_tile(self.sidebar, 3, "FILES SCANNED", TEXT_PRIMARY)
        self.lbl_threat_count = self._create_stat_tile(self.sidebar, 4, "THREATS BLOCKED", COLOR_RED)
        self.lbl_quarantine_count = self._create_stat_tile(self.sidebar, 5, "IN QUARANTINE", COLOR_AMBER)

        # 4. Primary Action Buttons
        self.btn_scan_folder = ctk.CTkButton(
            self.sidebar,
            text="Scan Folder...",
            height=38,
            corner_radius=8,
            fg_color=ACCENT_CYAN,
            hover_color=ACCENT_CYAN_HOVER,
            text_color=BG_MAIN,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_scan_folder_clicked
        )
        self.btn_scan_folder.grid(row=6, column=0, padx=18, pady=(10, 8), sticky="ew")

        self.btn_vault = ctk.CTkButton(
            self.sidebar,
            text="Quarantine Vault",
            height=36,
            corner_radius=8,
            fg_color="transparent",
            hover_color=BG_CARD,
            border_width=1,
            border_color=BG_CARD_BORDER,
            text_color=TEXT_PRIMARY,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._open_quarantine_vault
        )
        self.btn_vault.grid(row=7, column=0, padx=18, pady=(0, 14), sticky="ew")

        # 5. Bottom Engine Info Box
        engine_box = ctk.CTkFrame(
            self.sidebar, fg_color=BG_INNER, corner_radius=8,
            border_width=1, border_color=BG_INNER_BORDER
        )
        engine_box.grid(row=9, column=0, padx=18, pady=(10, 18), sticky="ew")

        r1 = ctk.CTkFrame(engine_box, fg_color="transparent")
        r1.pack(fill="x", padx=10, pady=(8, 2))
        ctk.CTkLabel(r1, text="Engine", font=ctk.CTkFont(size=10), text_color=TEXT_DIM).pack(side="left")
        ctk.CTkLabel(
            r1, text=f"YARA-X ({self.rule_count} Rules)",
            font=ctk.CTkFont(size=10, weight="bold"), text_color=TEXT_PRIMARY
        ).pack(side="right")

        r2 = ctk.CTkFrame(engine_box, fg_color="transparent")
        r2.pack(fill="x", padx=10, pady=(0, 8))
        ctk.CTkLabel(r2, text="AI", font=ctk.CTkFont(size=10), text_color=TEXT_DIM).pack(side="left")
        ctk.CTkLabel(
            r2, text=f"{MODEL_NAME} • Offline",
            font=ctk.CTkFont(size=10, weight="bold"), text_color=ACCENT_CYAN
        ).pack(side="right")

    def _build_main_feed(self):
        """Constructs the right-hand scrollable live threat stream."""
        self.main_area = ctk.CTkFrame(self, corner_radius=0, fg_color=BG_MAIN)
        self.main_area.grid(row=0, column=1, sticky="nsew")
        self.main_area.grid_columnconfigure(0, weight=1)
        self.main_area.grid_rowconfigure(1, weight=1)

        # Header Bar
        header_bar = ctk.CTkFrame(self.main_area, fg_color="transparent")
        header_bar.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 12))
        header_bar.grid_columnconfigure(0, weight=1)

        title_col = ctk.CTkFrame(header_bar, fg_color="transparent")
        title_col.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            title_col, text="Real-Time Threat Stream",
            font=ctk.CTkFont(size=19, weight="bold"), text_color=TEXT_PRIMARY
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_col, text=f"Monitoring: {self.monitored_path}",
            font=ctk.CTkFont(family="Consolas", size=11), text_color=TEXT_DIM
        ).pack(anchor="w", pady=(2, 0))

        self.btn_clear = ctk.CTkButton(
            header_bar,
            text="Clear Feed",
            width=92,
            height=32,
            corner_radius=8,
            fg_color="transparent",
            hover_color=BG_CARD,
            border_width=1,
            border_color=BG_CARD_BORDER,
            text_color=TEXT_MUTED,
            font=ctk.CTkFont(size=12),
            command=self._clear_feed
        )
        self.btn_clear.grid(row=0, column=1, sticky="e")

        # Scrollable Container for Threat Cards
        self.feed_scroll = ctk.CTkScrollableFrame(
            self.main_area, fg_color="transparent", corner_radius=0
        )
        self.feed_scroll.grid(row=1, column=0, sticky="nsew", padx=18, pady=(0, 16))

    def _refresh_quarantine_count(self):
        count = len(self.vault.list_quarantined())
        self.lbl_quarantine_count.configure(text=str(count))

    def _quarantine_from_card(self, file_info: dict):
        target_path = file_info.get("path", "")
        sha256 = file_info.get("sha256", "")
        if len(sha256) != 64:
            sha256 = _quick_sha256(target_path)

        reason = file_info.get("ai_reason", "Flagged by RequiOn Zer0")
        res = self.vault.quarantine_file(target_path, sha256, reason)
        self._refresh_quarantine_count()
        if res.get("ok"):
            return True, "Quarantined"
        else:
            return False, res.get("error", "Failed")

    def _open_quarantine_vault(self):
        QuarantineVaultModal(self, self.vault, on_change=self._refresh_quarantine_count)

    def _clear_feed(self):
        for card in self.cards:
            card.destroy()
        self.cards.clear()
        self.pill_status.configure(
            text="  ● ACTIVE PROTECTION  ",
            fg_color=COLOR_GREEN_BG, text_color=COLOR_GREEN_TXT
        )

    def _on_scan_folder_clicked(self):
        folder = filedialog.askdirectory(title="Select Folder to Scan — RequiOn Zer0")
        if not folder:
            return
        self.btn_scan_folder.configure(text="Scanning...", state="disabled")
        worker = threading.Thread(
            target=self._run_on_demand_scan, args=(folder,), daemon=True
        )
        worker.start()

    def _run_on_demand_scan(self, folder: str):
        try:
            report = scan_directory_batch(folder, yara_engine=self.yara_engine)
            ai_report = report.get("ai_report", {})
            ai_summary = ai_report.get("summary", "Batch scan complete.")
            confirmed = set(ai_report.get("confirmed_threats", []))
            overall = str(ai_report.get("overall_verdict", "")).upper()

            if report["critical_count"] > 0:
                for item in report["critical_files"]:
                    rules = item.get("yara_rules", [])
                    fname = item["file_name"]
                    if rules or fname in confirmed or overall == "MALICIOUS":
                        verdict = "MALICIOUS"
                    elif overall == "BENIGN":
                        verdict = "SUSPICIOUS"
                    else:
                        verdict = "MALICIOUS"

                    self.event_queue.put({
                        "path": item["file_path"],
                        "entropy": 0.0,
                        "is_masquerade": False,
                        "ai_verdict": verdict,
                        "ai_confidence": item["risk_score"],
                        "ai_reason": ai_summary,
                        "yara_rules": rules,
                        "files_count": report["total_scanned"]
                    })
            else:
                self.event_queue.put({
                    "path": folder,
                    "entropy": 0.0,
                    "is_masquerade": False,
                    "ai_verdict": "CLEAN",
                    "ai_confidence": 100,
                    "ai_reason": f"All {report['total_scanned']} files verified benign — 0 threats detected.",
                    "files_count": report["total_scanned"],
                    "is_dir": True
                })
        finally:
            self.after(0, self._reset_scan_button)

    def _reset_scan_button(self):
        self.btn_scan_folder.configure(text="Scan Folder...", state="normal")

    def add_threat_event(self, file_info: dict):
        """Inserts a new ThreatCard at the top of the stream with a 25-card memory cap."""
        files_count = file_info.get("files_count", None)
        is_dir = bool(file_info.get("is_dir", False))
        if is_dir and files_count is not None:
            self.total_scanned += int(files_count)
        else:
            self.total_scanned += 1
        self.lbl_scanned_count.configure(text=str(self.total_scanned))

        verdict = str(file_info.get("ai_verdict", "CLEAN")).upper()
        is_masquerade = bool(file_info.get("is_masquerade", False))
        if verdict == "MALICIOUS" or is_masquerade:
            self.total_threats += 1
            self.lbl_threat_count.configure(text=str(self.total_threats))
            self.pill_status.configure(
                text="  ● THREAT DETECTED  ",
                fg_color=COLOR_RED_BG, text_color=COLOR_RED_TXT
            )

        card = ThreatCard(self.feed_scroll, file_info, on_quarantine=self._quarantine_from_card)
        if self.cards:
            card.pack(fill="x", padx=6, pady=6, before=self.cards[0])
        else:
            card.pack(fill="x", padx=6, pady=6)

        self.cards.insert(0, card)

        # Enforce strict 25-card cap to prevent UI lag/memory growth
        while len(self.cards) > MAX_FEED_CARDS:
            oldest = self.cards.pop()
            oldest.destroy()

    def _poll_queue(self):
        """Periodically drains the thread-safe queue without blocking the GUI loop."""
        try:
            while True:
                file_info = self.event_queue.get_nowait()
                self.add_threat_event(file_info)
        except queue.Empty:
            pass
        finally:
            self.after(100, self._poll_queue)
