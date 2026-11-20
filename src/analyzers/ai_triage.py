import json
import urllib.request
from typing import Dict, Any

# Local Ollama daemon endpoint and default model
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "qwen2.5:7b"

SYSTEM_PROMPT = """You are an elite Tier-2 SOC Analyst and Malware Reverse Engineer specializing in Windows endpoint threat triage.
Analyze the provided JSON telemetry extracted from a newly dropped file.

You MUST respond strictly in valid JSON format with no markdown, no backticks, and no conversation.
Use this exact JSON schema:
{
    "verdict": "BENIGN" | "SUSPICIOUS" | "MALICIOUS",
    "confidence": 0-100,
    "risk_level": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
    "reasoning": "2-sentence clear explanation of your findings and the primary threat vector."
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