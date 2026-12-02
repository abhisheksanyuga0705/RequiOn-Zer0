# RequiOn Zer0

**Autonomous, 100% Offline Windows Endpoint Detection & Response (EDR) + Local AI Threat Triager**

![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square)
![Engine](https://img.shields.io/badge/Signatures-YARA--X%20(Rust)-EF4444?style=flat-square)
![AI](https://img.shields.io/badge/Local%20AI-Ollama%20(qwen2.5%3A3b)-38BDF8?style=flat-square)
![License](https://img.shields.io/badge/License-GPL--3.0-10B981?style=flat-square)

RequiOn Zer0 is a lightweight, privacy-first Windows endpoint security agent built from scratch in Python. Instead of blindly sending every downloaded file to a slow cloud API or local LLM, it uses a **multi-tier static-first detection pipeline** — combining **sub-millisecond Rust-based YARA-X**, **PE executable-section entropy & IAT inspection**, **NTFS Mark-of-the-Web (MOTW) & Authenticode forensics**, **LOTL script analysis**, a **0–100 weighted risk engine**, and a **reversible SHA-256 quarantine vault** — calling a local Ollama model (`qwen2.5:3b` default) **only** for batch correlation or gray-zone triage.

---

## Architecture (4-Tier Static-First Pipeline)

```mermaid
flowchart LR
    A["Tier 1: Real-Time Watchdog<br/>& On-Demand Folder Scan"] --> B["Tier 1.5: YARA-X (Rust)<br/>5 Custom Rules (0.33-0.40ms)"]
    B -->|CRITICAL Hit| F["Instant Alert + 1-Click<br/>SHA-256 Quarantine Vault"]
    B -->|No Critical Hit| C["Tier 2: Static Forensics<br/>PE Exec-Entropy / IAT / MOTW / LOTL Scripts"]
    C --> D["0-100 Weighted Risk Engine<br/>& Lazy Authenticode Check"]
    D -->|Score < 60 or Signed| G["Benign / Cleared<br/>(0ms LLM Bypass)"]
    D -->|Score >= 60| E["Tier 3: Local Ollama AI<br/>Single-JSON Batch Triage"]
    E --> F
```

---

## Key Features

* **Sub-Millisecond YARA-X Signature Engine (`src/analyzers/yara_scanner.py`):** Compiles custom `.yar` rules once at startup using VirusTotal's Rust-powered `yara-x`. Confirmed `CRITICAL` hits fire in **0.33–0.40 ms** and bypass the LLM completely.
* **PE Static Analyzer with Executable-Section Entropy (`src/analyzers/pe_analyzer.py`):**
  * Inspects Import Address Tables (IAT) for process injection, keylogging, and C2 APIs (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, etc.).
  * Checks Shannon entropy **strictly on executable code sections** (`IMAGE_SCN_MEM_EXECUTE / 0x20000000` > `7.2`) to avoid false positives on compressed `.rsrc` icons and installers.
  * Includes a `>100 MB` OOM guard and **Lazy Authenticode Verification** (only verifies signatures when static risk signals actually fire).
* **Windows Forensics (`src/analyzers/forensics.py`):** Extracts NTFS `Zone.Identifier` Mark-of-the-Web (`ZoneId`, `HostUrl`) and verifies Authenticode signatures safely via isolated environment variables (`$env:REQUION_TARGET`).
* **LOTL Script & File-Pumping Hunter (`src/analyzers/script_analyzer.py`):** Scans `.ps1`, `.bat`, `.cmd`, `.vbs`, `.vbe`, `.js`, `.jse`, and `.hta` scripts for encoded PowerShell, `IEX`, remote downloaders, hidden windows, and `>1 MB` junk-padding evasion (excluding `.js` bundles to prevent false positives).
* **Single-JSON Batch Directory Scanner (`src/core/batch_scanner.py`):** Scans an entire folder statically, folds harmless/noisy files cleanly into `Benign`, caps flagged payloads to the top 10 high-risk files, and invokes Ollama **once** per directory for cross-file attack chain correlation.
* **Reversible SHA-256 Quarantine Vault (`src/core/quarantine.py`):** Moves confirmed threats cross-drive into `quarantine/<sha256>.quarantined` (stripping executable extensions so Windows cannot accidentally run them) and logs original paths in `manifest.json` for 1-click GUI restoration.
* **Modern CustomTkinter Desktop GUI (`src/ui/dashboard.py`):** Real-time dark-mode threat stream with a 25-card memory cap, on-demand **Scan Folder...** background worker, 1-click **Quarantine**, and a **Quarantine Vault** modal with 1-click **Restore**.

---

## Custom YARA-X Detection Rules (`rules/`)

| Rule File | Target Behavior | Severity |
| :--- | :--- | :--- |
| `eicar_test.yar` | Standard EICAR antivirus verification signature | `CRITICAL` |
| `upx_packer.yar` | Windows PE (`MZ` at offset 0) with UPX packer section signatures | `SUSPICIOUS` |
| `process_injection_triad.yar` | Windows PE importing `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` | `CRITICAL` |
| `powershell_obfuscated_dropper.yar` | Case-insensitive PowerShell combined with `-enc`/`-encodedcommand`, `DownloadString`, `Invoke-WebRequest`, or `IEX` | `CRITICAL` |
| `suspicious_hta_script.yar` | HTML Applications (`<hta:application`) spawning `WScript.Shell`, `ActiveXObject`, `cmd.exe`, or `powershell` | `CRITICAL` |

---

## Measured Benchmarks & Pre-Release Security Hardening

* **YARA-X Critical Detection Speed:** `0.33–0.40 ms` (deterministic, 0 ms LLM wait).
* **Large Real-World Directory Stress Test (`1,519 files / 1.83 GB`, 245 Windows PE binaries):**
  * Before Lazy Authenticode & executable-section filtering: `~210s` (spawning PowerShell on every `.dll`).
  * After optimization: **`58.64s`** (**3.6x faster**, ~31 MB/s sustained throughput, **0 false positives** — dotted `.NET`/Unity DLLs such as `Unity.ProBuilder.Stl.dll` cleanly cleared).
* **Self-Audit & Red-Team Verification (`8 / 8 PASS`):**
  1. **Command Injection Defense:** Eliminated PowerShell quote-breakout RCE in `check_signature()` by passing paths strictly via `$env:REQUION_TARGET` instead of string interpolation.
  2. **Path Traversal Defense:** Enforced strict 64-character hex SHA-256 validation in `QuarantineVault` to block `../` vault escape attempts.
  3. **OS Event-Storm & Async Copy Hardening:** Added parent-directory debounce (`recent_dirs`) and a folder stabilization loop so large copied/extracted folders wait until Windows finishes writing before scanning once cleanly.

---

## Quickstart (Windows 10 / 11)

### 1. Clone & Set Up Virtual Environment
```powershell
git clone https://github.com/abhisheksanyuga0705/RequiOn-Zer0.git
cd RequiOn-Zer0
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Install & Pull the Local AI Model (Optional — Static & YARA Work Even Offline)
Install [Ollama](https://ollama.com/) and pull the lightweight default model (`~1.9 GB`, runs smoothly on standard 8 GB RAM laptops):
```powershell
ollama pull qwen2.5:3b
```
*(Have a dedicated GPU or 16 GB+ RAM? Override the model anytime with `$env:REQUION_MODEL = "qwen2.5:7b"` before launching.)*

### 3. Launch RequiOn Zer0
```powershell
python main.py
```
RequiOn Zer0 automatically monitors your `Downloads` folder in real time and provides on-demand directory scanning and reversible quarantine controls right from the desktop GUI.

---

## Project Structure

```text
RequiOn-Zer0/
├── main.py                         # Entry point (spawns watcher daemon + CustomTkinter GUI)
├── requirements.txt                # Pinned dependencies (yara-x, pefile, watchdog, customtkinter, rich)
├── rules/                          # 5 custom YARA-X (.yar) detection rules
└── src/
    ├── analyzers/
    │   ├── yara_scanner.py         # Sub-millisecond Rust YARA-X engine
    │   ├── pe_analyzer.py          # PE header, exec-section Shannon entropy & IAT inspector
    │   ├── forensics.py            # NTFS Zone.Identifier MOTW & injection-safe Authenticode verifier
    │   ├── script_analyzer.py      # LOTL script & >1 MB file-pumping detector
    │   └── ai_triage.py            # Local Ollama JSON triage (single-file & single-JSON batch)
    ├── core/
    │   ├── batch_scanner.py        # 0-100 weighted risk engine & recursive batch folder scanner
    │   └── quarantine.py           # Cross-drive reversible SHA-256 quarantine vault
    ├── watchers/
    │   └── file_sentinel.py        # Real-time Watchdog listener, stabilization loop & CLI panels
    └── ui/
        └── dashboard.py            # Dark-mode CustomTkinter EDR dashboard & Quarantine Vault modal
```

---

## Disclaimer

RequiOn Zer0 is an open-source defensive security engineering project built for learning, malware triage research, and local threat visibility. It is **not** intended to replace enterprise antivirus or Windows Defender.

## Author

Built by **Abhishek Perera** — Cyber Security Undergraduate (SLIIT).
