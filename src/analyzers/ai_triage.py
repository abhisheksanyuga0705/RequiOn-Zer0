import os
import json
import urllib.request
from typing import Dict, Any

# Local Ollama daemon endpoint and default model
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = os.getenv("REQUION_MODEL", "qwen2.5:7b")

SYSTEM_PROMPT = """You are a Tier-2 SOC Analyst specializing in static Windows endpoint threat triage.
Analyze ONLY the exact JSON telemetry provided for a single file.

STRICT GROUNDING & CALIBRATION RULES:
1. ZERO HALLUCINATION: ONLY cite fields, API names, entropy values, and indicators explicitly present in the input JSON. NEVER invent malware family names, CVEs, IP addresses, or behaviors not shown in the data.
2. BENIGN BASELINE (AVOID FALSE POSITIVES):
   - A verified signed binary without double-extension masquerading is BENIGN.
   - Standard Windows programs, installers, and Python/C++ tools commonly import 1-2 memory/loader APIs (e.g., VirtualAlloc, VirtualProtect) on their own. Single common APIs without packing, injection triads, or obfuscation are BENIGN (risk_level: LOW).
   - High entropy in NON-executable resource sections (is_executable: false, e.g., .rsrc) is normal compression, NOT malware.
3. REAL THREAT SIGNALS:
   - SUSPICIOUS (MEDIUM/HIGH): Unsigned internet download (has_motw: true, zone_id: 3) combined with packed executable code (is_packed: true) or 2+ suspicious APIs or script obfuscation.
   - MALICIOUS (CRITICAL): Full process injection triad (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread), double-extension masquerading (e.g., .pdf.exe), or multi-indicator LOTL dropper scripts (encoded PowerShell + remote download + IEX).

Respond STRICTLY in valid JSON with NO markdown, NO backticks, and NO extra text using this exact schema:
{
    "verdict": "BENIGN" | "SUSPICIOUS" | "MALICIOUS",
    "confidence": 0-100,
    "risk_level": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
    "reasoning": "2-sentence plain-English explanation citing ONLY facts from the input JSON."
}"""

BATCH_SYSTEM_PROMPT = """You are a Tier-2 SOC Analyst performing batch triage on a JSON list of flagged files from a single Windows directory.
STRICT GROUNDING RULES (DO NOT VIOLATE):
1. ONLY reference filenames, YARA rules, and risk scores that explicitly appear in the input JSON. NEVER invent filenames, hashes, IP addresses, CVEs, or malware family names.
2. FALSE-POSITIVE FILTERING: Security source code, documentation, or rule files (.py, .yar, .md, .txt) that match YARA text strings because they define detection rules or regexes are likely BENIGN false positives. Do NOT list them in "confirmed_threats" unless strong malicious execution indicators exist.
3. REAL THREATS: Confirm threats when files show high-confidence indicators such as PROCESS_INJECTION_TRIAD, UPX packing + injection APIs, double-extension masquerading (e.g. .pdf.exe), EICAR test signatures, or obfuscated PowerShell/HTA droppers.
4. CROSS-FILE CORRELATION: If multiple confirmed threats appear in the same folder (e.g. a dropper script alongside a packed binary), briefly mention the potential multi-stage chain in "summary".
5. If every file in the input is a likely false positive, set "overall_verdict" to "BENIGN" and "confirmed_threats" to [].
Respond STRICTLY in valid JSON with NO markdown, NO backticks, and NO extra text using this exact schema:
{
    "overall_verdict": "BENIGN" | "SUSPICIOUS" | "MALICIOUS",
    "summary": "2-sentence plain-English assessment grounded strictly in the input JSON.",
    "confirmed_threats": ["exact_filename_from_input_1"]
}"""

def triage_threat(telemetry: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sends file telemetry to local Ollama LLM for expert threat assessment.
    Returns structured JSON with verdict, confidence, risk level, and reasoning.
    """
    # 1. Package the request for Ollama API
    payload = {
        "model": MODEL_NAME,
        "prompt": f"File Telemetry:\n{json.dumps(telemetry, indent=2)}",
        "system": SYSTEM_PROMPT,
        "stream": False,
        "format": "json"
    }

    try:
        # 2. Encode payload into bytes and prepare HTTP POST request
        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            OLLAMA_URL,
            data=data_bytes,
            headers={"Content-Type": "application/json"}
        )

        # 3. Send request to local Ollama daemon (timeout after 15s)
        with urllib.request.urlopen(req, timeout=15) as response:
            result = json.loads(response.read().decode("utf-8"))
            ai_response_text = result.get("response", "{}")
            return json.loads(ai_response_text)

    except urllib.error.URLError:
        return {
            "verdict": "UNKNOWN",
            "confidence": 0,
            "risk_level": "UNKNOWN",
            "reasoning": "Ollama daemon is offline. Please start Ollama to enable AI triage."
        }
    except Exception as e:
        return {
            "verdict": "ERROR",
            "confidence": 0,
            "risk_level": "ERROR",
            "reasoning": f"AI Triage failed: {str(e)}"
        }

def triage_batch(batch_summary: dict) -> dict:
    if(batch_summary.get("critical_count", 0) == 0):
        return {"overall_verdict": "BENIGN", "summary": "No critical threats detected in directory.", "confirmed_threats": []}
    
    # 1. Package the request for Ollama API
    payload = {
        "model": MODEL_NAME,
        "prompt": f"File Telemetry:\n{json.dumps(batch_summary, indent=2)}",
        "system": BATCH_SYSTEM_PROMPT,
        "stream": False,
        "format": "json"
    }

    try:
        # 2. Encode payload into bytes and prepare HTTP POST request
        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            OLLAMA_URL,
            data=data_bytes,
            headers={"Content-Type": "application/json"}
        )

        # 3. Send request to local Ollama daemon (timeout after 15s)
        with urllib.request.urlopen(req, timeout=35) as response:
            result = json.loads(response.read().decode("utf-8"))
            ai_response_text = result.get("response", "{}")
            return json.loads(ai_response_text)

    except urllib.error.URLError:
        return {
            "overall_verdict": "UNKNOWN",
            "summary": "Ollama daemon is offline. Please start Ollama to enable AI triage.", 
            "confirmed_threats": []
        }
    except Exception as e:
        return {
            "overall_verdict": "ERROR",
            "summary": f"AI Triage failed: {str(e)}", 
            "confirmed_threats": []
        }    
    

if __name__ == "__main__":
    # Synthetic High-Severity Telemetry (Non-malicious test fixture)
    synthetic_threat_telemetry = {
        "file_name": "payroll_update.pdf.exe",
        "file_size_bytes": 142300,
        "compile_time": "1970-01-01 00:00:00",
        "is_packed": True,
        "sections": [
            {"name": ".upx0", "entropy": 7.85, "raw_size": 0, "virtual_size": 250000},
            {"name": ".upx1", "entropy": 7.92, "raw_size": 140000, "virtual_size": 140000}
        ],
        "suspicious_apis": [
            {
                "api": "VirtualAllocEx",
                "dll": "KERNEL32.dll",
                "threat": "Remote Process Memory Allocation (Injection)"
            },
            {
                "api": "WriteProcessMemory",
                "dll": "KERNEL32.dll",
                "threat": "Cross-Process Memory Write (Process Hollowing)"
            },
            {
                "api": "CreateRemoteThread",
                "dll": "KERNEL32.dll",
                "threat": "Remote Thread Execution (Process Injection)"
            },
            {
                "api": "GetAsyncKeyState",
                "dll": "USER32.dll",
                "threat": "Hardware Keylogger / Keystroke Logging"
            }
        ]
    }

    print("\n--- Testing High-Severity Synthetic Telemetry ---")
    verdict = triage_threat(synthetic_threat_telemetry)
    print(json.dumps(verdict, indent=2))