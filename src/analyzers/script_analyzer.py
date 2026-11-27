import re
from pathlib import Path

SCRIPT_EXTENSIONS: set = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta"}
LOTL_PATTERNS: dict = {
    "encoded_powershell":r"-enc(odedcommand)?\b", 
    "in_memory_exec": r"\b(iex|invoke-expression)\b", 
    "remote_download": r"(downloadstring|downloadfile|invoke-webrequest|\biwr\b)",
    "base64_decoded": r"frombase64string",
    "hidden_window": r"-(w|windowstyle)\s+hidden",
    "shell_spawn": r"(wscript\.shell|cmd\.exe\s+/c|powershell\.exe)"
}

def analyze_script(file_path: str) -> dict:
    extension = Path(file_path).suffix.lower()  
    if(extension in(SCRIPT_EXTENSIONS)):
        matched_indicators: list = []

        try:
            file_size = Path(file_path).stat().st_size

            if(file_size > 1_000_000 and extension != ".js"):
                matched_indicators.append("Oversized Padded Script")

            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read(1_000_000)

                for name, pattern in LOTL_PATTERNS.items():
                    if(re.search(pattern, content, re.IGNORECASE)):
                        matched_indicators.append(name)

            totalIndicators = len(matched_indicators)

            if(totalIndicators >= 2):
                return {"is_script": True, "extension": extension, "risk_level":"CRITICAL", "matched_indicators": matched_indicators, "snippet": (content[:800])}
            elif(totalIndicators == 1):
                return {"is_script": True, "extension": extension, "risk_level":"SUSPICIOUS", "matched_indicators": matched_indicators, "snippet": (content[:800])}
            else:
                return {"is_script": True, "extension": extension, "risk_level":"CLEAN", "matched_indicators": matched_indicators, "snippet": (content[:800])}

        except OSError:
            return {"is_script": True, "extension": extension, "risk_level":"UNKNOWN", "matched_indicators": [], "snippet": ""}
    else:
        return {"is_script": False, "risk_level":None, "matched_indicators": [], "snippet": ""}