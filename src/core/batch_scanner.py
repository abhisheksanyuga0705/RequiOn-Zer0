from src.analyzers.ai_triage import triage_batch
from src.analyzers.yara_scanner import YaraEngine
from src.analyzers.pe_analyzer import PEAnalyzer
from src.analyzers.script_analyzer import analyze_script
from pathlib import Path
import json

def calculate_risk_score(yara_res: dict, pe_data: dict | None, script_data: dict | None, is_masquerading: bool = False) -> int:

    risk_score: int = 0
    
    if(pe_data is not None):
        if(pe_data.get("is_signed") and not is_masquerading):
            return 0

        if(pe_data.get("is_packed")):
            risk_score += 20

        api_count = len(pe_data.get("suspicious_apis"))
                    
        if(api_count >=  3):
            risk_score += 40
        elif(api_count >= 1):
            risk_score += 15

        if(pe_data.get("has_motw") and pe_data.get("zone_id") == 3):
            risk_score += 15

    yara_sev = yara_res.get("severity")
            
    if(yara_sev == "CRITICAL"):
        risk_score += 100
    elif(yara_sev == "SUSPICIOUS"):
        risk_score += 45

    if(is_masquerading):
        risk_score += 50   

    if(script_data is not None):
        script_sev = script_data.get("risk_level")

        if(script_sev == "CRITICAL"):
            risk_score += 70
        elif(script_sev == "SUSPICIOUS"):
            risk_score += 40

    if(risk_score >= 100):
        risk_score = 100

    return risk_score

def check_masquerading(file_path: Path) -> bool:
    #Extensions that can execute code on Windows
    HIGH_RISK_EXTENSIONS = {".exe", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".ps1", ".scr", ".jar", ".pif",".hta", ".iso", ".img", ".dll", ".sys", ".msi", ".lnk", ".cpl", ".ocx", ".vbe", ".jse", ".chm", ".vhd", ".reg", ".docm", ".xlsm", ".pptm", ".xlam", ".xll", ".xla", ".xltm", ".xltx", ".xlt", ".xlw", ".xlr", ".xla"}

    #Innocent looking files which attackers pretend to be
    DECEPTIVE_PREFIXES = {".txt", ".csv", ".rtf", ".zip", ".rar", ".7z", ".webp", ".mov", ".wav", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".avi", ".mkv", ".flv", ".wmv", ".m4a", ".aac", ".ogg", ".epub", ".mobi", ".azw3", ".fb2", ".djvu", ".psd", ".ai", ".indd", ".sketch", ".xd", ".fla", ".swf", ".blend", ".3ds", ".obj", ".stl", ".gltf", ".glb", ".fbx", ".dae", ".x3d", ".svg", ".eps", ".tiff", ".bmp", ".ico", ".icns", ".raw", ".arw", ".cr2", ".nef", ".orf", ".sr2", ".dng", ".heic", ".heif", ".avif", ".webm", ".m4v", ".flac", ".alac", ".wavpack", ".ape", ".tta", ".wv", ".shn", ".tak", ".dff", ".dsf", ".mpc", ".spx", ".opus"}

    is_masquerading = False

    if(file_path.is_file()):
    
        file_name = str(file_path.name)
        file_suffix = str(file_path.suffix).lower()       

        parts = file_name.lower().split('.')
        if len(parts) > 2:
            second_last_part = f".{parts[-2]}"
            if second_last_part in DECEPTIVE_PREFIXES and (file_suffix in HIGH_RISK_EXTENSIONS or PEAnalyzer(str(file_path)).is_pe()):
                is_masquerading = True

    return is_masquerading

def scan_directory_batch(folder_path: str) -> dict:
    yara_engine = YaraEngine("rules")

    total_scanned = 0
    benign_count = 0
    critical_files = []

    for file_path in Path(folder_path).rglob("*"):
        if not file_path.is_file():
            continue

        yara_data = yara_engine.scan_file(str(file_path))
        pe_data = PEAnalyzer(str(file_path)).analyze()

        script_data = None

        if(pe_data == None):
            script_data = analyze_script(str(file_path))

        is_masquerading = check_masquerading(file_path)

        risk_score:int = calculate_risk_score(yara_data, pe_data, script_data, is_masquerading)

        total_scanned += 1 
        
        if(risk_score >= 60):
            critical_files.append({"file_name": file_path.name, "file_path": str(file_path), "risk_score": risk_score, "yara_rules": yara_data.get("rules")})
        else:
            benign_count += 1

    scn_drt_result = {"total_scanned":total_scanned, "benign_count":benign_count, "critical_count":len(critical_files), "critical_files": critical_files[:10]}

    scn_drt_result["ai_report"] = triage_batch(scn_drt_result)
    
    return scn_drt_result

            