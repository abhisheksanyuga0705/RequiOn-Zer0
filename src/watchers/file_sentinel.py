import time
import hashlib
from src.analyzers.pe_analyzer import PEAnalyzer
from src.analyzers.yara_scanner import YaraEngine
from src.analyzers.ai_triage import triage_threat
from src.analyzers.script_analyzer import analyze_script
from src.core.batch_scanner import scan_directory_batch, check_masquerading
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from rich.console import Console
from rich.panel import Panel

console = Console()

BANNER = r"""
  ____                  _  ___          __________ ____   ___  
 |  _ \ ___  __ _ _   _(_)/ _ \ _ __   |__  / ____|  _ \ / _ \ 
 | |_) / _ \/ _` | | | | | | | | '_ \    / /|  _| | |_) | | | |
 |  _ <  __/ (_| | |_| | | |_| | | | |  / /_| |___|  _ <| |_| |
 |_| \_\___|\__, |\__,_|_|\___/|_| |_| /____|_____|_| \_\\___/ 
               |_|                                             
"""

#Extensions that can execute code on Windows
HIGH_RISK_EXTENSIONS = {".exe", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".ps1", ".scr", ".jar", ".pif",".hta", ".iso", ".img", ".dll", ".sys", ".msi", ".lnk", ".cpl", ".ocx", ".vbe", ".jse", ".chm", ".vhd", ".reg", ".docm", ".xlsm", ".pptm", ".xlam", ".xll", ".xla", ".xltm", ".xltx", ".xlt", ".xlw", ".xlr", ".xla"}

#Temporary files which must be ignored
IGNORED_EXTENSIONS = {".tmp", ".crdownload", ".part"}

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
        self.recent_scans = dict() # To track recently scanned files and avoid duplicates
        self.recent_dirs = dict()
        self.yara_engine = YaraEngine("rules")

    def _is_under_recent_dir(self, path: Path):
        for parent in path.parents:
            if(parent in self.recent_dirs and (time.time() - self.recent_dirs[parent]) < 10):
                return True

        return False

    def on_created(self, event):
        if event.is_directory:
            self.scan_directory(Path(event.src_path), "CREATED")
            return
        self.analyze_file(Path(event.src_path), "CREATED")

    def on_moved(self, event):
        if event.is_directory:
            self.scan_directory(Path(event.dest_path), "RENAMED/DROPPED")
            return
        # In watchdog, renaming or downloading via Chrome triggers on_moved to the final name
        self.analyze_file(Path(event.dest_path), "RENAMED/DROPPED")

    def scan_directory(self, folder_path: Path, event_type: str):
        if self._is_under_recent_dir(folder_path):
            return 

        self.recent_dirs[folder_path] = time.time()

        prev_count = -1

        for _ in range(20):  # wait up to 10s for Windows copy/extract to finish
            time.sleep(0.5)
            curr_count = sum(1 for p in folder_path.rglob("*") if p.is_file())
            if curr_count == prev_count and curr_count > 0:
                break
            prev_count = curr_count  

        if not folder_path.exists() or not folder_path.is_dir():
            return

        self.recent_dirs[folder_path] = time.time()

        report = scan_directory_batch(str(folder_path), yara_engine=self.yara_engine)
        ai_report = report.get("ai_report", {})
        ai_summary = ai_report.get("summary", "No AI summary available.")
        confirmed = set(ai_report.get("confirmed_threats", []))
        overall = str(ai_report.get("overall_verdict", "")).upper()

        if report["critical_count"] > 0:
            border_style = "bold red"
            title = "[bold white on red] DIRECTORY SCAN: CRITICAL THREATS FOUND [/]"
        else:
            border_style = "bold green"
            title = "[bold black on green] DIRECTORY SCAN: CLEAN [/]"

        summary_body = (
            f"[bold cyan]Action:[/]           {event_type}\n"
            f"[bold cyan]Directory:[/]        {folder_path}\n"
            f"[bold cyan]Total Scanned:[/]    {report['total_scanned']}\n"
            f"[bold green]Benign / Cleared:[/] {report['benign_count']}\n"
            f"[bold red]Critical Threats:[/] {report['critical_count']}"
        )

        if report["critical_count"] > 0:
            summary_body += "\n\n[bold red]Flagged Critical Files:[/]"
            for item in report["critical_files"]:
                rules_list = item.get("yara_rules", [])
                if rules_list:
                    rules_str = ", ".join(rules_list)
                else:
                    rules_str = "Heuristic/Score"
                summary_body += (
                    f"\n  [red]•[/] [bold]{item['file_name']}[/] "
                    f"(Score: {item['risk_score']}/100 | {rules_str})"
                )

        summary_body += f"\n\n[bold magenta]AI Batch Assessment:[/] [italic]{ai_summary}[/]"

        console.print()
        console.print(Panel(summary_body, title=title, border_style=border_style, expand=False))

        # Push ONLY critical threats to GUI (or 1 clean summary card if folder is clean)
        if self.event_queue is not None:
            if report["critical_count"] > 0:
                for item in report["critical_files"]:
                    rules = item.get("yara_rules", [])
                    fname = item["file_name"]
                    if rules or fname in confirmed or overall == "MALICIOUS":
                        card_verdict = "MALICIOUS"
                    elif overall == "BENIGN":
                        card_verdict = "SUSPICIOUS"
                    else:
                        card_verdict = "MALICIOUS"

                    self.event_queue.put({
                        "path": item["file_path"],
                        "entropy": 0.0,
                        "is_masquerade": False,
                        "ai_verdict": card_verdict,
                        "ai_confidence": item["risk_score"],
                        "ai_reason": ai_summary,
                        "yara_rules": rules
                    })
            else:
                self.event_queue.put({
                    "path": str(folder_path),
                    "entropy": 0.0,
                    "is_masquerade": False,
                    "ai_verdict": "CLEAN",
                    "ai_confidence": 100,
                    "ai_reason": f"All {report['total_scanned']} files verified benign — 0 threats detected.",
                    "files_count": report["total_scanned"],
                    "is_dir": True
                })

    def analyze_file(self, file_path: Path, event_type: str):
        if (self._is_under_recent_dir(file_path)): return

        # 1. Grace period: Wait 0.5s for the OS/browser to release write locks
        time.sleep(0.5)
        
        if not file_path.exists():
            return

        file_name = file_path.name
        file_suffix = file_path.suffix.lower()
        
        # Ignore temporary or partial files   
        if file_suffix in IGNORED_EXTENSIONS:
            print(f"Skipping scan for {file_path} due to being a temporary file.")
            return

        stat = file_path.stat()
        file_size = stat.st_size
        scan_key = (str(file_path), file_size, stat.st_mtime_ns)
        
        current_time = time.time()

        if scan_key in self.recent_scans and (current_time - self.recent_scans[scan_key]) < 30:
            print(f"Skipping scan for {file_path} due to duplicate scan within 30 seconds.")
            return
        
        self.recent_scans[scan_key] = current_time

        # 2. Check for double extension masquerading (e.g. invoice.pdf.exe)
        is_masquerading = check_masquerading(file_path)
        
        # 3. Check for direct high-risk extension
        is_executable = file_suffix in HIGH_RISK_EXTENSIONS or PEAnalyzer(str(file_path)).is_pe()


        # 4. Check if the file goes against setup YARA rules
        yara_result = self.yara_engine.scan_file(str(file_path))

        if is_executable or is_masquerading or yara_result.get("matched"):
            # 4. Compute cryptographic signature (SHA-256 hash)
            sha256_hash = calculate_sha256(file_path)
        else:
            sha256_hash = "N/A (Benign)"

        # 5. Tier 2: Deep PE Static Inspection
        pe_telemetry = None
        script_telementary = None
        if is_executable or is_masquerading:
            analyzer = PEAnalyzer(str(file_path))
            if analyzer.is_pe():
                pe_telemetry = analyzer.analyze()

            if(pe_telemetry == None):
                result = analyze_script(str(file_path))
                                        
                if (result.get("is_script")):
                    script_telementary= result
        

        # 6. Tier 3: Local AI Threat Triage (Bypass LLM for verified signed binaries)
        ai_verdict = None

        if yara_result.get("matched") and yara_result.get("severity") == "CRITICAL":
            matched_str = ", ".join(yara_result["rules"])
            scan_ms = yara_result["scan_ms"]
            console.print(f"[bold red][!] YARA CRITICAL HIT ({matched_str}) in {scan_ms}ms. Bypassing LLM triage.[/]")
            ai_verdict = {
                "verdict": "MALICIOUS",
                "confidence": 100,
                "risk_level": "CRITICAL",
                "reasoning": f"Deterministic YARA-X signature match ({matched_str}) in {scan_ms}ms."
            }

        elif pe_telemetry:
            if pe_telemetry.get("is_signed") and not is_masquerading:
                publisher = pe_telemetry.get("publisher", "Trusted Publisher")
                console.print(f"[bold green][✓] Verified Signed Binary ({publisher}). Bypassing LLM triage.[/]")
                ai_verdict = {
                    "verdict": "BENIGN",
                    "confidence": 99,
                    "risk_level": "LOW",
                    "reasoning": f"Verified Authenticode signature ({publisher}). Bypassed LLM triage."
                }
            else:
                console.print("[dim cyan][*] Engaging Local AI Triager (Qwen 2.5)...[/]")
                ai_verdict = triage_threat(pe_telemetry)

        elif script_telementary:
            if(script_telementary.get("risk_level") in ("SUSPICIOUS", "CRITICAL") or is_masquerading):
                console.print("[dim cyan][*] Engaging Local AI Triager (Qwen 2.5)...[/]")
                ai_verdict = triage_threat(script_telementary)
            else:
                ai_verdict = {
                    "verdict": "BENIGN",
                    "confidence": 95,
                    "risk_level": "LOW",
                    "reasoning": f"Clean script with zero LOTL/obfuscation indicators."
                }

        is_signed = False
        if pe_telemetry and pe_telemetry.get("is_signed"):
            is_signed = True

        # 7. Dispatch Alerts & Escalate Severity if Packed
        if is_masquerading:
            self.alert_threat(
                "CRITICAL",
                "MASQUERADING DOUBLE EXTENSION",
                file_name,
                file_path,
                file_size,
                sha256_hash,
                event_type,
                pe_telemetry,
                ai_verdict
            )
        elif (is_executable and not is_signed) or yara_result.get("matched"):
            # If the PE engine flags packing, AI flags MALICIOUS, or YARA hits CRITICAL, escalate to CRITICAL
            is_packed = False
            if pe_telemetry and pe_telemetry.get("is_packed"):
                is_packed = True

            is_malicious = False
            if ai_verdict and ai_verdict.get("verdict") == "MALICIOUS":
                is_malicious = True

            is_yara_critical = False
            if yara_result.get("matched") and yara_result.get("severity") == "CRITICAL":
                is_yara_critical = True

            if is_packed or is_malicious or is_yara_critical:
                severity = "CRITICAL"
            else:
                severity = "WARNING"

            is_critical_script = script_telementary

            if is_critical_script is not None and is_critical_script.get("risk_level") == "CRITICAL":
                severity = "CRITICAL"

            if yara_result.get("matched"):
                threat_label = "YARA SIGNATURE MATCH"
            else:
                threat_label = "EXECUTABLE FILE DETECTED"

            self.alert_threat(
                severity,
                threat_label,
                file_name,
                file_path,
                file_size,
                sha256_hash,
                event_type,
                pe_telemetry,
                ai_verdict
            )
        else:
            # Benign file (like a normal image or homework doc)
            console.print(f"[dim green][+] Benign file:[/] {file_name} ({file_size:,} bytes)")

        # 8. Send results to the GUI Queue
        if self.event_queue is not None:
            max_entropy = 0.0
            if pe_telemetry and pe_telemetry.get("sections"):
                for sec in pe_telemetry["sections"]:
                    if sec["entropy"] > max_entropy:
                        max_entropy = sec["entropy"]

            if ai_verdict:
                final_verdict = ai_verdict.get("verdict", "CLEAN")
                final_confidence = ai_verdict.get("confidence", 0)
                final_reason = ai_verdict.get("reasoning", "No anomalies detected.")
            elif is_masquerading:
                final_verdict = "MALICIOUS"
                final_confidence = 95
                final_reason = "Deceptive double-extension masquerade detected."
            else:
                final_verdict = "CLEAN"
                final_confidence = 100
                final_reason = "Standard non-executable file."

            self.event_queue.put({
                "path": str(file_path),
                "sha256": sha256_hash,
                "entropy": max_entropy,
                "is_masquerade": is_masquerading,
                "ai_verdict": final_verdict,
                "ai_confidence": final_confidence,
                "ai_reason": final_reason,
                "yara_rules": yara_result.get("rules", []),
                "yara_ms": yara_result.get("scan_ms", None)
            })

    def alert_threat(
        self,
        level: str,
        threat_type: str,
        file_name: str,
        path: Path,
        size: int,
        sha256: str,
        event_type: str,
        pe_data: dict = None,
        ai_verdict: dict = None
    ):
        if level == "CRITICAL":
            border_style = "bold red"
            title = f"[bold white on red] THREAT DETECTED: {threat_type} [/]"
        else:
            border_style = "bold yellow"
            title = f"[bold black on yellow] ALERT: {threat_type} [/]"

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
            if pe_data.get("is_packed"):
                packed_str = "[bold red]YES (Entropy > 7.0)[/]"
            else:
                packed_str = "[green]No[/]"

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
                alert_body += "\n[bold green]Suspicious APIs:[/] None flagged in IAT"

        panel = Panel(alert_body, title=title, border_style=border_style, expand=False)
        console.print()
        console.print(panel)

        # 3. Print Tier 3 AI Assessment Panel if available
        if ai_verdict:
            verdict = ai_verdict.get("verdict", "UNKNOWN")

            if verdict == "MALICIOUS":
                verdict_color = "bold red"
            elif verdict == "SUSPICIOUS":
                verdict_color = "bold yellow"
            else:
                verdict_color = "bold green"

            ai_body = (
                f"[bold cyan]AI Verdict:[/]     [{verdict_color}]{verdict}[/]\n"
                f"[bold cyan]Confidence:[/]     {ai_verdict.get('confidence', 0)}%\n"
                f"[bold cyan]Risk Level:[/]     {ai_verdict.get('risk_level', 'UNKNOWN')}\n"
                f"[bold cyan]Analysis:[/]       [italic]{ai_verdict.get('reasoning', '')}[/]"
            )
            ai_panel = Panel(
                ai_body,
                title="[bold white on magenta] AI THREAT ASSESSMENT [/]",
                border_style="magenta",
                expand=False
            )
            console.print(ai_panel)

def start_sentinel(target_path: Path, event_queue=None):
    """Start the real-time watchdog background listener"""
    banner_text = (
        f"[bold green]RequiOn Zer0 - Active File Hunter[/]\n"
        f"[cyan]Target Directory:[/] {target_path}\n"
        f"[yellow]Monitoring:[/] Real-time drops, double_extension masquerading, executable files, SHA-256 auditing\n"
        f"[dim]Press Ctrl+C to stop the sentinel[/]"
    )

    console.print(BANNER, style="bold green", highlight=False)

    console.print(Panel.fit(banner_text, border_style="green"))

    #1. Instantiate the event handler and observer
    event_handler = ThreatHunterHandler(event_queue=event_queue)
    observer = Observer()

    #2. Schedule the target directory for monitoring 
    observer.schedule(event_handler, path=str(target_path), recursive=True)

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