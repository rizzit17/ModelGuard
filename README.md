# 🛡️ ModelGuard : AI Model Supply Chain Security Scanner

A Streamlit-based security tool that scans AI model files (`.pkl`, `.pt`, `.pth`, `.bin`) for malicious payloads, dangerous pickle opcodes, network indicators, and shell patterns — locally or directly from HuggingFace repositories.

---

## ✨ Features

| Feature | Tech Used |
|---|---|
| Pickle bytecode disassembly | `pickletools` |
| Unsafe pickle detection | `fickling` (Trail of Bits) |
| YARA rule-based scanning | `yara-python` (8 custom rules) |
| Network IOC extraction | `re` (regex) - IPs, URLs, domains |
| Shell pattern detection | Custom regex patterns |
| Entropy analysis | Shannon entropy (obfuscation detection) |
| HuggingFace repo scanning | `huggingface_hub` |
| Risk scoring engine | Weighted multi-factor scoring |
| Interactive dark UI | Custom Streamlit CSS + Plotly |

---

## 🚀 Setup & Run

### 1. Clone / download the project
```bash
git clone https://github.com/yourusername/modelguard
cd modelguard
```

### 2. Create a virtual environment (recommended)
```bash
python -m venv venv
venv\Scripts\activate       # Windows
source venv/bin/activate    # Mac/Linux
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Run the app
```bash
streamlit run app.py
```

---

## 🗂️ Project Structure
```
modelguard/
├── app.py              # Main Streamlit application
├── requirements.txt    # Python dependencies
└── README.md
```

---

## 🧠 How It Works

### 1. Pickle Disassembly (pickletools + fickling)
Pickle files are disassembled opcode-by-opcode. Dangerous opcodes like `REDUCE`, `GLOBAL`, and `STACK_GLOBAL` — which are the primary vectors for arbitrary code execution in pickle exploits - are flagged immediately. Trail of Bits' `fickling` library provides a second opinion on whether the file is likely safe.

### 2. YARA Rule Engine (8 Custom Rules)
Eight hand-written YARA rules scan the raw file bytes for known malicious patterns, including reverse shell indicators, OS command execution strings, data exfiltration patterns, encoding/obfuscation techniques, persistence mechanisms, and cryptomining payloads.

### 3. Network IOC Extraction
Regex-based extraction pulls hardcoded IPv4 addresses (public and private), URLs (HTTP/HTTPS/FTP), and suspicious domain names from raw bytes — common indicators of C2 callback infrastructure or data exfiltration.

### 4. Shell Pattern Detection
Twelve regex patterns scan for embedded shell commands — `cmd.exe`, `/bin/bash`, PowerShell invocations, `wget`/`curl` downloads, `eval`/`exec` calls, Netcat listeners, and Metasploit signatures.

### 5. Entropy Analysis
Shannon entropy is calculated on the entire file. Values above 7.2 bits/byte suggest the payload may be packed or obfuscated to evade signature-based detection.

### 6. Weighted Risk Scoring
All findings feed into a scoring engine that produces a 0–100 risk score and a final verdict of **Safe**, **Suspicious**, or **Critical**, with a full breakdown of every point added.

### 7. HuggingFace Repository Scanner
Paste any HuggingFace model URL or `owner/model` ID - ModelGuard fetches the full file list, downloads every scannable file (`.pkl`, `.pt`, `.pth`, `.bin`), runs the complete analysis pipeline on each, and produces both a per-file breakdown and an overall repository verdict.

---

## 🔬 Detection Coverage

| Threat | Detection Method |
|---|---|
| Pickle RCE payload | Opcode analysis + fickling + YARA |
| Reverse shell | YARA + shell pattern regex |
| C2 callback / data exfiltration | Network IOC extraction + YARA |
| Obfuscated/packed payload | Entropy analysis + YARA |
| Persistence mechanism | YARA |
| Cryptominer | YARA |
| Dynamic import abuse | Module analysis (`importlib`, `builtins`) |

---


## ⚠️ Disclaimer
ModelGuard is a static analysis tool for educational and research purposes. It does **not** execute or sandbox model files. Always exercise caution when loading model files from untrusted sources, regardless of scan results.

---

## 🛡️ Safety
- All file processing is **100% local** - no data is sent externally (except HuggingFace downloads you explicitly initiate)
- Model files are **never executed or loaded** - only raw bytes are read and analyzed
- YARA rules are compiled once at startup and cached for performance

---

*Built with ❤️ using Streamlit, yara-python, fickling, pickletools, Plotly, and huggingface_hub*
