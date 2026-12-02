import math
import pefile
from src.analyzers.forensics import read_motw, check_signature
from pathlib import Path
from datetime import datetime, timezone

# Windows APIs heavily abused by malware and infostealers
SUSPICIOUS_APIS = {
    # 1. Process Injection & Memory Tampering (used by Trojans/Shellcode)
    "VirtualAlloc": "Memory Allocation (Shellcode Prep)",
    "VirtualAllocEx": "Remote Process Memory Allocation (Injection)",
    "WriteProcessMemory": "Cross-Process Memory Write (Process Hollowing)",
    "CreateRemoteThread": "Remote Thread Execution (Process Injection)",
    "NtUnmapViewOfSection": "Process Hollowing / Evasion",
    "QueueUserAPC": "Early Bird Injection Technique",
    # 2. Defense Evasion & Memory Unhooking
    "VirtualProtect": "Altering Memory Permissions (RWX Exploit)",
    "VirtualProtectEx": "Altering Remote Memory Permissions",
    # 3. Keyloggers & Surveillance
    "GetAsyncKeyState": "Hardware Keylogger / Keystroke Logging",
    "GetKeyState": "Keystroke Polling",
    "SetWindowsHookExA": "Global Keyboard/Mouse Hooking",
    "SetWindowsHookExW": "Global Keyboard/Mouse Hooking",
    # 4. Covert Network Communication / C2 Exfiltration
    "InternetOpenA": "Outbound HTTP Connection (C2 Beaconing)",
    "InternetOpenUrlA": "Outbound HTTP URL Request",
    "HttpSendRequestA": "Data Exfiltration via HTTP POST",
    "URLDownloadToFileA": "Dropper Function (Downloads 2nd-stage payload)"
}

def calculate_entropy(data: bytes) -> float:
    """
    Calculates the Shannon Entropy of a given byte array.
    Returns a score between 0.0 (uniform) and 8.0 (pure randomness / encrypted).
    Scores > 7.0 indicate packing, compression, or encrypted payloads.
    """
    if not data:
        return 0.0

    entropy = 0.0
    length = len(data)
    
    # 1. Count occurrences of each byte value (0 to 255)
    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1

    # 2. Apply Shannon formula: H = -sum(p * log2(p))
    for count in byte_counts:
        if count > 0:
            probability = count / length
            entropy -= probability * math.log2(probability)

    return round(entropy, 2)

class PEAnalyzer:
    def __init__(self, file_path: str):
        self.file_path = Path(file_path)
        
    def is_pe(self) -> bool:
        """Checks if the file has the 'MZ' magic bytes of a Windows executable."""
        try:
            with open(self.file_path, "rb") as f:
                magic = f.read(2)
                return magic == b"MZ"
        except Exception:
            return False

    def analyze(self) -> dict | None:
        """Parses PE headers, sections, entropy, and suspicious API imports."""
        if not self.is_pe():
            return None

        if self.file_path.stat().st_size > 100_000_000:
            return None
        
        try:
            pe = pefile.PE(str(self.file_path))
        except Exception:
            return None

        # 1. Extract Compilation Timestamp
        try:
            timestamp = pe.FILE_HEADER.TimeDateStamp
            compile_time = datetime.fromtimestamp(timestamp, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        except Exception:
            compile_time = "Unknown"

        # 2. Base Telemetry Structure
        telemetry = {
            "file_name": self.file_path.name,
            "file_size_bytes": self.file_path.stat().st_size,
            "compile_time": compile_time,
            "sections": [],
            "suspicious_apis": [],
            "is_packed": False
        }

        # 3. Inspect Sections & Calculate Per-Section Entropy
        for section in pe.sections:
            try:
                # Section names are 8-byte null-padded ASCII (e.g. b'.text\x00\x00\x00')
                sec_name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
            except Exception:
                sec_name = "Unknown"

            sec_entropy = calculate_entropy(section.get_data())
            is_exec = bool(section.Characteristics & 0x20000000)  # IMAGE_SCN_MEM_EXECUTE
            
            # If any section entropy exceeds 7.0, flag as packed/encrypted
            if is_exec and sec_entropy > 7.2:
                telemetry["is_packed"] = True
            telemetry["sections"].append({
                "name": sec_name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": sec_entropy,
                "is_executable": is_exec
            })

        # 4. Parse Import Address Table (IAT) for Suspicious APIs
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                try:
                    dll_name = entry.dll.decode('utf-8', errors='ignore')
                except Exception:
                    dll_name = "Unknown"
                for imp in entry.imports:
                    if imp.name:
                        try:
                            func_name = imp.name.decode('utf-8', errors='ignore')
                        except Exception:
                            continue
                        # Match against our catalog of dangerous Windows APIs
                        if func_name in SUSPICIOUS_APIS:
                            telemetry["suspicious_apis"].append({
                                "api": func_name,
                                "dll": dll_name,
                                "threat": SUSPICIOUS_APIS[func_name]
                            })

        pe.close()

        motw_info: dict = read_motw(str(self.file_path))
        
        needs_sig_check = (
            telemetry["is_packed"]
            or len(telemetry["suspicious_apis"]) >= 2
        )
        
        if needs_sig_check:
            sig_info: dict = check_signature(str(self.file_path))
        else:
            sig_info = {"is_signed": False, "status": "Skipped (Clean)", "publisher": "N/A"}

        telemetry["is_signed"] = sig_info["is_signed"]
        telemetry["signature_status"] = sig_info["status"]
        telemetry["publisher"] = sig_info["publisher"]
        telemetry["has_motw"] = motw_info["has_motw"]
        telemetry["zone_id"] = motw_info["zone_id"]
        telemetry["download_url"] = motw_info["host_url"]

        return telemetry

if __name__ == "__main__":
    test_target = r"C:\Windows\System32\cmd.exe"
    analyzer = PEAnalyzer(test_target)
    
    print(f"\n--- Testing PE Analyzer on: {test_target} ---")
    print(f"Is Valid PE: {analyzer.is_pe()}")
    
    results = analyzer.analyze()
    if results:
        print(f"File Name:        {results['file_name']}")
        print(f"Compile Time:     {results['compile_time']}")
        print(f"Is Packed:        {results['is_packed']}")
        print(f"Total Sections:   {len(results['sections'])}")
        print("\nSections & Entropy:")
        for s in results['sections']:
            print(f"  - {s['name']:<10} | Entropy: {s['entropy']} | Raw Size: {s['raw_size']} bytes")
        print(f"\nSuspicious APIs Flagged: {len(results['suspicious_apis'])}")
        for api in results['suspicious_apis']:
            print(f"  [!] {api['api']} ({api['dll']}) -> {api['threat']}")