import os
import queue 
from datetime import datetime
import customtkinter as ctk

# 1. Global Theme Configuration
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class ThreatCard(ctk.CTkFrame):
    """Visual card component displaying a single analyzed file event."""
    def __init__(self, master, file_info: dict, **kwargs):
        super().__init__(
            master, corner_radius=10, fg_color="#1E293B",
            border_width=1, border_color="#334155", **kwargs
        )

        # Extract telemetry from dictionary
        filepath = file_info.get("path", "Unknown File")
        filename = os.path.basename(filepath)
        timestamp = file_info.get("timestamp", datetime.now().strftime("%H:%M:%S"))
        entropy = file_info.get("entropy", 0.0)
        is_masquerade = file_info.get("is_masquerade", False)
        verdict = file_info.get("ai_verdict", "CLEAN").upper()
        confidence = file_info.get("ai_confidence", 0)
        reasoning = file_info.get("ai_reason", "No anomalies detected.")
        # Determine Threat Severity Color
        if verdict == "MALICIOUS" or entropy > 7.0 or is_masquerade:
            accent_color = "#EF4444"  # Red
            badge_text = "THREAT INTERCEPTED"
        elif verdict == "SUSPICIOUS" or entropy > 6.0:
            accent_color = "#F59E0B"  # Amber
            badge_text = "SUSPICIOUS"
        else:
            accent_color = "#10B981"  # Emerald
            badge_text = "CLEAN"

        # 1. Card Top Row (Timestamp + Verdict Badge)
        top_row = ctk.CTkFrame(self, fg_color="transparent")
        top_row.pack(fill="x", padx=14, pady=(10, 4))
        ctk.CTkLabel(
            top_row, text=f"Time: {timestamp}",
            font=ctk.CTkFont(size=11), text_color="#94A3B8"
        ).pack(side="left")
        ctk.CTkLabel(
            top_row, text=f"  {badge_text}  ",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color=accent_color, text_color="#FFFFFF", corner_radius=6
        ).pack(side="right")

        # 2. File Name & Full Path
        ctk.CTkLabel(
            self, text=filename,
            font=ctk.CTkFont(size=15, weight="bold"), text_color="#F8FAFC", anchor="w"
        ).pack(fill="x", padx=14, pady=(0, 2))
        ctk.CTkLabel(
            self, text=filepath,
            font=ctk.CTkFont(size=11), text_color="#64748B", anchor="w"
        ).pack(fill="x", padx=14, pady=(0, 8))

        # 3. Telemetry Bar (Shannon Entropy Gauge + AI Confidence)
        telemetry_bar = ctk.CTkFrame(self, fg_color="#0F172A", corner_radius=8)
        telemetry_bar.pack(fill="x", padx=14, pady=(0, 8))
        ctk.CTkLabel(
            telemetry_bar, text=f"Shannon Entropy: {entropy:.2f} / 8.0",
            font=ctk.CTkFont(size=11, weight="bold"), text_color="#E2E8F0"
        ).pack(side="left", padx=10, pady=6)
        ent_gauge = ctk.CTkProgressBar(
            telemetry_bar, width=130, height=8,
            corner_radius=4, progress_color=accent_color
        )
        ent_gauge.set(min(entropy / 8.0, 1.0))
        ent_gauge.pack(side="left", padx=(0, 14), pady=6)
        ctk.CTkLabel(
            telemetry_bar, text=f"AI Confidence: {confidence}%",
            font=ctk.CTkFont(size=11), text_color="#94A3B8"
        ).pack(side="right", padx=10, pady=6)

        # 4. Local AI Triage Reasoning
        ctk.CTkLabel(
            self, text=f"AI Triage: {reasoning}",
            font=ctk.CTkFont(size=11, slant="italic"),
            text_color="#CBD5E1", wraplength=580, justify="left", anchor="w"
        ).pack(fill="x", padx=14, pady=(0, 12))

class SentinelDashboard(ctk.CTk):
    """Main Desktop EDR Window for RequiOn Zer0"""

    def __init__(self, event_queue: queue.Queue = None):
        super().__init__()
        if event_queue is not None:
            self.event_queue = event_queue
        else:
            self.event_queue = queue.Queue()
        
        # Window Metadata & Dimensions
        self.title("Project RequiOn Zer0 — Endpoint Threat Guardian")
        self.geometry("950x620")
        self.minsize(800, 500)
        
        # Configure Responsive 2-Column Grid
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Live Telemetry Counters
        self.total_scanned = 0
        self.total_threats = 0
        
        # Build UI Sections
        self._build_sidebar()
        self._build_main_feed()

        # Start non-blocking queue listener (checks every 100ms)
        self._poll_queue()

    def _build_sidebar(self):
        """Constructs the left-hand telemetry and engine status panel."""
        self.sidebar = ctk.CTkFrame(self, width=230, corner_radius=0, fg_color="#0F172A")
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        
        # Row 6 acts as an expanding vertical spacer to push the AI box to the bottom
        self.sidebar.grid_rowconfigure(6, weight=1)

        # 1. Brand Header
        lbl_logo = ctk.CTkLabel(
            self.sidebar, text="REQUION ZER0",
            font=ctk.CTkFont(size=20, weight="bold"), text_color="#38BDF8"
        )
        lbl_logo.grid(row=0, column=0, padx=20, pady=(24, 2), sticky="w")
        lbl_sub = ctk.CTkLabel(
            self.sidebar, text="Autonomous EDR Agent",
            font=ctk.CTkFont(size=11), text_color="#64748B"
        )
        lbl_sub.grid(row=1, column=0, padx=20, pady=(0, 20), sticky="w")

        # 2. System Status Pill
        self.pill_status = ctk.CTkLabel(
            self.sidebar, text="  ● SYSTEM SECURED  ",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#064E3B", text_color="#34D399", corner_radius=12
        )
        self.pill_status.grid(row=2, column=0, padx=20, pady=(0, 28), sticky="w")

        # 3. Metric: Files Analyzed
        ctk.CTkLabel(
            self.sidebar, text="FILES ANALYZED",
            font=ctk.CTkFont(size=10, weight="bold"), text_color="#94A3B8"
        ).grid(row=3, column=0, padx=20, pady=(0, 2), sticky="w")
        self.lbl_scanned_count = ctk.CTkLabel(
            self.sidebar, text="0",
            font=ctk.CTkFont(size=26, weight="bold"), text_color="#F8FAFC"
        )
        self.lbl_scanned_count.grid(row=4, column=0, padx=20, pady=(0, 18), sticky="w")

        # 4. Metric: Threats Intercepted
        ctk.CTkLabel(
            self.sidebar, text="THREATS INTERCEPTED",
            font=ctk.CTkFont(size=10, weight="bold"), text_color="#94A3B8"
        ).grid(row=5, column=0, padx=20, pady=(0, 2), sticky="w")
        self.lbl_threat_count = ctk.CTkLabel(
            self.sidebar, text="0",
            font=ctk.CTkFont(size=26, weight="bold"), text_color="#EF4444"
        )
        self.lbl_threat_count.grid(row=6, column=0, padx=20, pady=(0, 20), sticky="nw")

        # 5. Bottom Local AI Engine Status Box
        engine_box = ctk.CTkFrame(self.sidebar, fg_color="#1E293B", corner_radius=8)
        engine_box.grid(row=7, column=0, padx=16, pady=20, sticky="ew")
        ctk.CTkLabel(
            engine_box, text="AI Engine: qwen2.5:7b",
            font=ctk.CTkFont(size=11, weight="bold"), text_color="#38BDF8"
        ).pack(anchor="w", padx=12, pady=(8, 2))
        ctk.CTkLabel(
            engine_box, text="Mode: 100% Offline Local IPC",
            font=ctk.CTkFont(size=10), text_color="#94A3B8"
        ).pack(anchor="w", padx=12, pady=(0, 8))

    def _build_main_feed(self):
        """Constructs the right-hand scrollable live event feed."""
        self.main_area = ctk.CTkFrame(self, corner_radius=0, fg_color="#020617")
        self.main_area.grid(row=0, column=1, sticky="nsew")
        self.main_area.grid_columnconfigure(0, weight=1)
        self.main_area.grid_rowconfigure(1, weight=1)
        # Feed Header Bar
        header_bar = ctk.CTkFrame(self.main_area, fg_color="transparent")
        header_bar.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 10))
        ctk.CTkLabel(
            header_bar, text="Real-Time Threat Stream",
            font=ctk.CTkFont(size=18, weight="bold"), text_color="#F8FAFC"
        ).pack(side="left")
        # Scrollable Container for Threat Cards
        self.feed_scroll = ctk.CTkScrollableFrame(
            self.main_area, fg_color="#090D16", corner_radius=10
        )
        self.feed_scroll.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 20))

    def add_threat_event(self, file_info: dict):
        """Appends a new ThreatCard to the stream and updates telemetry counters."""
        self.total_scanned += 1
        self.lbl_scanned_count.configure(text=str(self.total_scanned))
        verdict = file_info.get("ai_verdict", "CLEAN").upper()
        entropy = file_info.get("entropy", 0.0)
        is_masquerade = file_info.get("is_masquerade", False)
        if verdict == "MALICIOUS" or entropy > 7.0 or is_masquerade:
            self.total_threats += 1
            self.lbl_threat_count.configure(text=str(self.total_threats))
            self.pill_status.configure(
                text="  ● THREAT INTERCEPTED  ",
                fg_color="#7F1D1D", text_color="#FCA5A5"
            )
        card = ThreatCard(self.feed_scroll, file_info)
        card.pack(fill="x", padx=8, pady=6)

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