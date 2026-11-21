import os
import time
import hashlib
from src.analyzers.pe_analyzer import PEAnalyzer
from src.analyzers.ai_triage import triage_threat
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from rich.console import Console
from rich.panel import Panel

console = Console()

#Extensions that can execute code on Windows
HIGH_RISK_EXTENSIONS = {".exe", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".ps1", ".scr", ".jar", ".pif","hta","iso","img"}

#Innocent looking files which attackers pretend to be
DECEPTIVE_PREFIXES = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".avi", ".mkv"}

def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError) as e:
        return "LOCKED BY SYSTEM"
    except Exception as e:
        return f"ERROR: {str(e)}"

class ThreatHunterHandler(FileSystemEventHandler):
    """Listens for file creation and rename events in real-time"""

    def __init__(self, event_queue=None):
        super().__init__()
        self.event_queue = event_queue

    def on_created(self, event):
        if event.is_directory:
            return
        self.analyze_file(Path(event.src_path), "CREATED")

    def on_moved(self, event):
        if event.is_directory:
            return
        # In watchdog, renaming or downloading via Chrome triggers on_moved to the final name
        self.analyze_file(Path(event.dest_path), "RENAMED/DROPPED")

    def analyze_file(self, file_path: Path, event_type: str):
        # 1. Grace period: Wait 0.5s for the OS/browser to release write locks
        time.sleep(0.5)

        if not file_path.exists():
            return

        file_name = file_path.name
        file_suffix = file_path.suffix.lower()
        file_size = file_path.stat().st_size

        # 2. Check for double extension masquerading (e.g. invoice.pdf.exe)
        is_masquerading = False
        parts = file_name.lower().split('.')
        if len(parts) > 2:
            second_last_part = f".{parts[-2]}"
            if second_last_part in DECEPTIVE_PREFIXES and file_suffix in HIGH_RISK_EXTENSIONS:
                is_masquerading = True
        
        # 3. Check for direct high-risk extension
        is_executable = file_suffix in HIGH_RISK_EXTENSIONS

        # 4. Compute cryptographic signature (SHA-256 hash)
        sha256_hash = calculate_sha256(file_path)

        # 5. Tier 2: Deep PE Static Inspection
        pe_telemetry = None
        if is_executable or is_masquerading:
            analyzer = PEAnalyzer(str(file_path))
            if analyzer.is_pe():
                pe_telemetry = analyzer.analyze()

        # 6. Tier 3: Local AI Threat Triage
        ai_verdict = None
        if pe_telemetry:
            console.print("[dim cyan][*] Engaging Local AI Triager (Qwen 2.5)...[/]")
            ai_verdict = triage_threat(pe_telemetry)

        # 7. Dispatch Alerts & Escalate Severity if Packed
        if is_masquerading:
            self.alert_threat("CRITICAL", "MASQUERADING DOUBLE EXTENSION", file_name, file_path, file_size, sha256_hash, event_type, pe_telemetry, ai_verdict)
        elif is_executable:
            # If the PE engine flags packing OR the AI flags it as MALICIOUS, escalate to CRITICAL!
            is_malicious = ai_verdict and ai_verdict.get("verdict") == "MALICIOUS"
            severity = "CRITICAL" if (pe_telemetry and pe_telemetry.get("is_packed")) or is_malicious else "WARNING"
            self.alert_threat(severity, "EXECUTABLE FILE DETECTED", file_name, file_path, file_size, sha256_hash, event_type, pe_telemetry, ai_verdict)
        else:
            # Benign file (like a normal image or homework doc)
            console.print(f"[dim green][+] Benign file:[/] {file_name} ({file_size:,} bytes)")

        # 8. Send results to the GUI Queue
        if self.event_queue is not None:
            max_entropy = 0.0
            if pe_telemetry and pe_telemetry.get("sections"):
                max_entropy = max(sec["entropy"] for sec in pe_telemetry["sections"])
            self.event_queue.put({
                "path": str(file_path),
                "entropy": max_entropy,
                "is_masquerade": is_masquerading,
                "ai_verdict": ai_verdict.get("verdict", "CLEAN") if ai_verdict else ("MALICIOUS" if is_masquerading else "CLEAN"),
                "ai_confidence": ai_verdict.get("confidence", 0) if ai_verdict else (95 if is_masquerading else 100),
                "ai_reason": ai_verdict.get("reasoning", "No anomalies detected.") if ai_verdict else (
                    "Deceptive double-extension masquerade detected." if is_masquerading else "Standard non-executable file."
                )
            })

    def alert_threat(self, level: str, threat_type: str, file_name: str, path: Path, size: int, sha256: str, event_type: str, pe_data: dict = None, ai_verdict: dict = None):
        border_style = "bold red" if level == "CRITICAL" else "bold yellow"
        title = f"[bold white on red] THREAT DETECTED: {threat_type} [/]" if level == "CRITICAL" else f"[bold black on yellow] ALERT: {threat_type} [/]"

        # 1. Base Alert Text
        alert_body = (
            f"[bold cyan]Action:[/]     {event_type}\n"
            f"[bold cyan]Severity:[/]   [{border_style}]{level}[/]\n"
            f"[bold cyan]Filename:[/]   {file_name}\n"
            f"[bold cyan]Full Path:[/]  {path}\n"   
            f"[bold cyan]Size:[/]       {size:,} bytes\n"
            f"[bold cyan]SHA-256:[/]    [bold green]{sha256}[/]"
        )

        # 2. Append Tier 2 PE Telemetry if available
        if pe_data:
            packed_str = "[bold red]YES (Entropy > 7.0)[/]" if pe_data.get("is_packed") else "[green]No[/]"
            alert_body += (
                f"\n\n[bold yellow]--- Static PE Analysis ---[/]\n"
                f"[bold cyan]Compiled:[/]   {pe_data.get('compile_time', 'Unknown')}\n"
                f"[bold cyan]Packed:[/]     {packed_str}\n"
                f"[bold cyan]Sections:[/]   {len(pe_data.get('sections', []))} sections parsed"
            )

            apis = pe_data.get("suspicious_apis", [])
            if apis:
                alert_body += f"\n[bold red]Suspicious APIs Detected ({len(apis)}):[/]"
                for item in apis:
                    alert_body += f"\n  [red]•[/] [bold]{item['api']}[/] ({item['dll']})\n    [dim]└─► {item['threat']}[/]"
            else:
                alert_body += f"\n[bold green]Suspicious APIs:[/] None flagged in IAT"

        panel = Panel(alert_body, title=title, border_style=border_style, expand=False)
        console.print()
        console.print(panel)

        # 3. Print Tier 3 AI Assessment Panel if available
        if ai_verdict:
            verdict = ai_verdict.get("verdict", "UNKNOWN")
            verdict_color = "bold red" if verdict == "MALICIOUS" else "bold yellow" if verdict == "SUSPICIOUS" else "bold green"
            
            ai_body = (
                f"[bold cyan]AI Verdict:[/]     [{verdict_color}]{verdict}[/]\n"
                f"[bold cyan]Confidence:[/]     {ai_verdict.get('confidence', 0)}%\n"
                f"[bold cyan]Risk Level:[/]     {ai_verdict.get('risk_level', 'UNKNOWN')}\n"
                f"[bold cyan]Analysis:[/]       [italic]{ai_verdict.get('reasoning', '')}[/]"
            )
            ai_panel = Panel(ai_body, title="[bold white on magenta] AI THREAT ASSESSMENT [/]", border_style="magenta", expand=False)
            console.print(ai_panel)

def start_sentinel(target_path: Path, event_queue=None):
    """Start the real-time watchdog background listener"""
    console.print(Panel.fit(f"[bold green]Project SentinelAI - Active File Hunter[/]\n"f"[cyan]Target Directory:[/] {target_path}\n"
    f"[yellow]Monitoring:[/] Real-time drops, double_extension masquerading, executable files, SHA-256 auditing\n"
    f"[dim]Press Ctrl+C to stop the sentinel[/]", border_style="green"))

    #1. Instantiate the event handler and observer
    event_handler = ThreatHunterHandler(event_queue=event_queue)
    observer = Observer()

    #2. Schedule the target directory for monitoring 
    observer.schedule(event_handler, path=str(target_path), recursive=False)

    #3. Start the background OS thread 
    observer.start()    

    #4. Keep the main thread alive to listen for CTRL+C to stop the sentinel
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        console.print("\n[bold red]Stopping the sentinel...[/]")
        observer.stop()

    #5. Wait for the background thread to shutdown cleanly
    observer.join()