import streamlit as st
import pickletools
import pickle
import io
import os
import math
import collections
import tempfile
import re
import yara
import fickling
import plotly.graph_objects as go
import plotly.express as px
from huggingface_hub import list_repo_files, hf_hub_download

# ─────────────────────────────────────────────
#  PAGE CONFIG
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="ModelGuard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ─────────────────────────────────────────────
#  STYLING
# ─────────────────────────────────────────────
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
    * { font-family: 'Inter', sans-serif; }
    .stApp { background-color: #0a0e1a; color: #e2e8f0; }

    .main-header { text-align: center; padding: 2rem 0 1rem 0; }
    .main-header h1 {
        font-size: 2.6rem; font-weight: 700;
        background: linear-gradient(135deg, #60a5fa, #a78bfa, #34d399);
        -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        margin-bottom: 0.3rem;
    }
    .main-header p { color: #94a3b8; font-size: 1rem; }

    .verdict-safe {
        background: linear-gradient(135deg, #052e16, #064e3b);
        border: 1px solid #34d399; border-radius: 12px;
        padding: 1.5rem 2rem; text-align: center;
    }
    .verdict-suspicious {
        background: linear-gradient(135deg, #1c1400, #2d2000);
        border: 1px solid #f59e0b; border-radius: 12px;
        padding: 1.5rem 2rem; text-align: center;
    }
    .verdict-critical {
        background: linear-gradient(135deg, #2d0000, #3d0000);
        border: 1px solid #ef4444; border-radius: 12px;
        padding: 1.5rem 2rem; text-align: center;
    }

    .metric-card {
        background: #111827; border: 1px solid #1e293b;
        border-radius: 10px; padding: 1.2rem; text-align: center;
    }
    .metric-value { font-size: 2rem; font-weight: 700; color: #60a5fa; }
    .metric-label {
        font-size: 0.8rem; color: #64748b;
        text-transform: uppercase; letter-spacing: 0.05em; margin-top: 0.2rem;
    }

    .finding-card {
        background: #111827; border-left: 4px solid #ef4444;
        border-radius: 0 8px 8px 0; padding: 1rem 1.2rem; margin: 0.5rem 0;
    }
    .finding-card.warning { border-left-color: #f59e0b; }
    .finding-card.info    { border-left-color: #60a5fa; }
    .finding-card.safe    { border-left-color: #34d399; }
    .finding-card.purple  { border-left-color: #a78bfa; }
    .finding-title { font-weight: 600; font-size: 0.95rem; color: #f1f5f9; }
    .finding-desc  { font-size: 0.82rem; color: #94a3b8; margin-top: 0.2rem; }

    .section-header {
        font-size: 1.1rem; font-weight: 600; color: #e2e8f0;
        border-bottom: 1px solid #1e293b;
        padding-bottom: 0.5rem; margin: 1.5rem 0 1rem 0;
    }

    .stButton > button {
        background: linear-gradient(135deg, #2563eb, #7c3aed);
        color: white; border: none; border-radius: 8px;
        padding: 0.6rem 2rem; font-weight: 600; width: 100%;
    }
    .stButton > button:hover { opacity: 0.9; }

    .info-box {
        background: #0f172a; border: 1px solid #1e3a5f;
        border-radius: 8px; padding: 1rem 1.2rem; margin: 0.5rem 0;
        font-size: 0.85rem; color: #94a3b8;
    }

    .score-bar-wrap {
        background: #1e293b; border-radius: 99px;
        height: 10px; margin: 0.5rem 0; overflow: hidden;
    }

    .stTabs [data-baseweb="tab-list"] {
        background: #111827; border-radius: 10px; padding: 0.3rem; gap: 0.3rem;
    }
    .stTabs [data-baseweb="tab"] {
        background: transparent; color: #64748b;
        border-radius: 8px; padding: 0.5rem 1.5rem; font-weight: 500;
    }
    .stTabs [aria-selected="true"] {
        background: #1e293b !important; color: #e2e8f0 !important;
    }

    .ioc-tag {
        display: inline-block;
        background: #1a0a2e; color: #c084fc;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem; padding: 0.2rem 0.6rem;
        border-radius: 4px; margin: 0.15rem;
        border: 1px solid #4c1d95;
    }
    .ioc-tag.ip   { background:#1a1000; color:#fbbf24; border-color:#78350f; }
    .ioc-tag.url  { background:#0a1a2e; color:#60a5fa; border-color:#1e3a5f; }
    .ioc-tag.shell{ background:#1a0000; color:#f87171; border-color:#7f1d1d; }

    .score-reason {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.78rem; color: #64748b; padding: 0.15rem 0;
    }
    .score-reason.red  { color: #f87171; }
    .score-reason.yellow { color: #fbbf24; }
    .score-reason.purple { color: #c084fc; }
    .score-reason.blue  { color: #60a5fa; }

    .file-row {
        display: flex; align-items: center; justify-content: space-between;
        background: #111827; border: 1px solid #1e293b;
        border-radius: 8px; padding: 0.7rem 1rem; margin: 0.3rem 0;
    }
    .file-name { font-family: 'JetBrains Mono', monospace; font-size: 0.82rem; color: #94a3b8; }
    .badge {
        font-size: 0.72rem; font-weight: 600; padding: 0.2rem 0.6rem;
        border-radius: 20px; white-space: nowrap;
    }
    .badge-critical   { background:#3d0000; color:#ef4444; border:1px solid #ef4444; }
    .badge-suspicious { background:#2d2000; color:#f59e0b; border:1px solid #f59e0b; }
    .badge-safe       { background:#052e16; color:#34d399; border:1px solid #34d399; }
    .badge-skip       { background:#1e293b; color:#64748b; border:1px solid #334155; }

    div[data-testid="stTextInput"] input {
        background: #111827 !important; border: 1px solid #334155 !important;
        color: #e2e8f0 !important; border-radius: 8px !important;
        font-family: 'JetBrains Mono', monospace;
    }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────
#  CONSTANTS
# ─────────────────────────────────────────────

DANGEROUS_OPCODES = {
    "REDUCE":      ("Critical", "Calls a callable with args — primary code execution vector in pickle exploits"),
    "GLOBAL":      ("Critical", "Imports an arbitrary Python module — allows loading os, subprocess, socket etc."),
    "INST":        ("Critical", "Creates a class instance using a global — older but equally dangerous execution path"),
    "BUILD":       ("High",     "Calls __setstate__ on an object — can trigger arbitrary code in custom classes"),
    "NEWOBJ":      ("High",     "Creates a new object using __new__ — can be chained into code execution"),
    "NEWOBJ_EX":   ("High",     "Extended NEWOBJ with kwargs — same risk profile"),
    "STACK_GLOBAL":("Critical", "Newer GLOBAL form — pushes module + attribute onto stack for execution"),
}

DANGEROUS_MODULES = {
    "os":          "Can execute shell commands (os.system, os.popen)",
    "subprocess":  "Can spawn arbitrary processes",
    "socket":      "Can open network connections — reverse shell indicator",
    "requests":    "Can make outbound HTTP calls — data exfiltration indicator",
    "urllib":      "Can make outbound HTTP calls",
    "shutil":      "Can delete or move files",
    "builtins":    "Access to eval, exec, compile — direct code execution",
    "ctypes":      "Can call native system libraries",
    "importlib":   "Can dynamically import and execute any module",
    "__builtin__": "Python 2 builtins — eval/exec access",
}

SAFE_OPCODES = {
    "PROTO","FRAME","EMPTY_DICT","EMPTY_LIST","EMPTY_TUPLE","MARK","DICT","LIST",
    "TUPLE","TUPLE1","TUPLE2","TUPLE3","SETITEM","SETITEMS","APPENDS","APPEND",
    "STOP","PUT","GET","BINPUT","BINGET","LONG_BINPUT","LONG_BINGET","MEMOIZE",
    "INT","BININT","BININT1","BININT2","LONG","LONG1","LONG4","FLOAT","BINFLOAT",
    "STRING","BINSTRING","SHORT_BINSTRING","BINUNICODE","BINUNICODE8",
    "SHORT_BINUNICODE","UNICODE","NONE","NEWTRUE","NEWFALSE","BINBYTES",
    "SHORT_BINBYTES","BINBYTES8","BYTEARRAY8","NEXT_BUFFER","READONLY_BUFFER",
    "EMPTY_SET","FROZENSET","ADDITEMS","POP","POP_MARK","DUP",
}

SCANNABLE_EXTENSIONS = {".pkl", ".pt", ".pth", ".bin", ".pickle"}
SKIP_EXTENSIONS = {
    ".safetensors",".json",".txt",".md",".py",".yaml",".yml",
    ".png",".jpg",".jpeg",".gif",".svg",".h5",".onnx",".msgpack",
    ".model",".vocab",".gitattributes",
}

# Shell command patterns to detect in extracted strings
SHELL_PATTERNS = [
    (rb"cmd\.exe\s*/[cCkK]",              "Windows cmd.exe execution"),
    (rb"/bin/(?:sh|bash|zsh|ash)",         "Unix shell invocation"),
    (rb"powershell\s+-",                   "PowerShell execution"),
    (rb"(?:wget|curl)\s+https?://",        "Remote payload download"),
    (rb"(?:b64decode|base64\.b64)",        "Base64 decode — possible obfuscation"),
    (rb"exec\s*\(",                        "exec() call — arbitrary code execution"),
    (rb"eval\s*\(",                        "eval() call — arbitrary code execution"),
    (rb"__import__\s*\(",                  "Dynamic import — __import__() call"),
    (rb"nc\s+-[el]",                       "Netcat listener — reverse shell indicator"),
    (rb"msfvenom|meterpreter",             "Metasploit payload detected"),
]

# Private / reserved IP ranges to flag
PRIVATE_IP_RE = re.compile(
    r"^(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|127\.\d+\.\d+\.\d+)$"
)


# ─────────────────────────────────────────────
#  WEEK 3 — YARA RULES  (compiled once at startup)
# ─────────────────────────────────────────────

YARA_RULES_SOURCE = r"""
rule pickle_reverse_shell {
    meta:
        description = "Pickle payload attempting to open a reverse shell"
        severity    = "Critical"
        author      = "ModelGuard"
    strings:
        $s1 = "socket" ascii
        $s2 = "connect" ascii
        $s3 = "subprocess" ascii
        $s4 = "REDUCE" ascii
    condition:
        ($s1 and $s2) or ($s3 and $s4)
}

rule pickle_os_execution {
    meta:
        description = "Pickle payload using os module for command execution"
        severity    = "Critical"
        author      = "ModelGuard"
    strings:
        $os1 = "os.system"   ascii
        $os2 = "os.popen"    ascii
        $os3 = "os.execve"   ascii
        $os4 = "os.execvp"   ascii
        $os5 = "os.spawn"    ascii
    condition:
        any of them
}

rule pickle_shell_commands {
    meta:
        description = "Shell command strings embedded in pickle file"
        severity    = "Critical"
        author      = "ModelGuard"
    strings:
        $cmd1 = "cmd.exe"   ascii nocase
        $cmd2 = "/bin/sh"   ascii
        $cmd3 = "/bin/bash" ascii
        $cmd4 = "powershell" ascii nocase
        $cmd5 = "msfvenom"  ascii nocase
        $cmd6 = "meterpreter" ascii nocase
    condition:
        any of them
}

rule pickle_network_callback {
    meta:
        description = "Pickle file contains hardcoded network callback indicators"
        severity    = "High"
        author      = "ModelGuard"
    strings:
        $u1 = "http://"  ascii
        $u2 = "https://" ascii
        $u3 = "ftp://"   ascii
        $ip = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/
    condition:
        ($u1 or $u2 or $u3) or $ip
}

rule pickle_data_exfiltration {
    meta:
        description = "Pickle payload showing data exfiltration patterns"
        severity    = "High"
        author      = "ModelGuard"
    strings:
        $e1 = "requests.post" ascii
        $e2 = "urllib.request" ascii
        $e3 = "http.client"   ascii
        $e4 = "ftplib"        ascii
        $e5 = "smtplib"       ascii
    condition:
        any of them
}

rule pickle_encoding_obfuscation {
    meta:
        description = "Pickle payload using base64 or other encoding — possible obfuscation"
        severity    = "High"
        author      = "ModelGuard"
    strings:
        $b1 = "b64decode"  ascii
        $b2 = "base64"     ascii
        $b3 = "codecs"     ascii
        $b4 = "zlib.decompress" ascii
        $b5 = "marshal.loads"   ascii
    condition:
        any of them
}

rule pickle_persistence_mechanism {
    meta:
        description = "Pickle payload attempting to establish persistence"
        severity    = "High"
        author      = "ModelGuard"
    strings:
        $p1 = "crontab"         ascii
        $p2 = "HKCU\\Software"  ascii nocase
        $p3 = "HKLM\\Software"  ascii nocase
        $p4 = "startup"         ascii nocase
        $p5 = "autorun"         ascii nocase
        $p6 = "rc.local"        ascii
        $p7 = "bashrc"          ascii
        $p8 = "profile"         ascii
    condition:
        any of them
}

rule pickle_crypto_miner {
    meta:
        description = "Pickle payload with cryptomining indicators"
        severity    = "High"
        author      = "ModelGuard"
    strings:
        $m1 = "stratum+tcp" ascii
        $m2 = "xmrig"       ascii nocase
        $m3 = "monero"      ascii nocase
        $m4 = "mining"      ascii nocase
        $m5 = "hashrate"    ascii nocase
    condition:
        2 of them
}
"""

@st.cache_resource
def compile_yara_rules():
    """Compile YARA rules once and cache them."""
    try:
        return yara.compile(source=YARA_RULES_SOURCE), None
    except Exception as e:
        return None, str(e)


# ─────────────────────────────────────────────
#  WEEK 3 — ANALYSIS FUNCTIONS
# ─────────────────────────────────────────────

def run_yara_scan(data: bytes) -> list:
    """Run all YARA rules against raw file bytes."""
    rules, err = compile_yara_rules()
    if err or rules is None:
        return []
    try:
        matches = rules.match(data=data)
        results = []
        for m in matches:
            results.append({
                "rule":        m.rule,
                "severity":    m.meta.get("severity", "Medium"),
                "description": m.meta.get("description", ""),
            })
        return results
    except Exception:
        return []


def extract_network_indicators(data: bytes) -> dict:
    """Extract hardcoded IPs, URLs, and suspicious domains from raw bytes."""
    indicators = {"ips": [], "urls": [], "domains": [], "private_ips": []}

    # URLs
    urls = re.findall(rb"https?://[^\s\x00-\x1f\"'<>{}\[\]\\]{4,100}", data)
    indicators["urls"] = list({u.decode(errors="ignore") for u in urls})

    # IPv4 addresses
    ips = re.findall(rb"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b", data)
    all_ips = list({ip.decode(errors="ignore") for ip in ips})

    # Separate private vs public
    for ip in all_ips:
        if PRIVATE_IP_RE.match(ip):
            indicators["private_ips"].append(ip)
        else:
            indicators["ips"].append(ip)

    # Suspicious domains (not already in URLs)
    domains = re.findall(
        rb"\b(?:[a-zA-Z0-9\-]{2,63}\.)+(?:com|net|org|io|xyz|ru|cn|tk|top|pw|cc|su|to)\b",
        data
    )
    found_domains = {d.decode(errors="ignore") for d in domains}
    # Remove domains already captured in URLs
    url_domains = {re.search(r"://([^/:]+)", u).group(1)
                   for u in indicators["urls"] if re.search(r"://([^/:]+)", u)}
    indicators["domains"] = list(found_domains - url_domains)

    return indicators


def extract_shell_patterns(data: bytes) -> list:
    """Detect shell command patterns in raw bytes."""
    findings = []
    seen = set()
    for pattern, description in SHELL_PATTERNS:
        match = re.search(pattern, data, re.IGNORECASE)
        if match and description not in seen:
            snippet = data[max(0, match.start()-10):match.end()+20]
            findings.append({
                "description": description,
                "snippet":     snippet.decode(errors="ignore").strip(),
            })
            seen.add(description)
    return findings


def extract_printable_strings(data: bytes, min_len: int = 6) -> list:
    """Extract printable ASCII strings (like the Unix 'strings' utility)."""
    pattern = rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}"
    found = re.findall(pattern, data)
    return [s.decode(errors="ignore") for s in found[:150]]


# ─────────────────────────────────────────────
#  CORE ANALYSIS FUNCTIONS  (Week 1 + 2)
# ─────────────────────────────────────────────

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = collections.Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def disassemble_pickle(data: bytes) -> list:
    opcodes = []
    try:
        output = io.StringIO()
        pickletools.dis(data, output)
        for line in output.getvalue().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if parts:
                opcodes.append({"raw_line": line,
                                "opcode": parts[1] if len(parts) > 1 else parts[0]})
    except Exception:
        pass
    return opcodes


def find_dangerous_opcodes(opcodes: list) -> list:
    findings, seen = [], set()
    for item in opcodes:
        op = item["opcode"]
        if op in DANGEROUS_OPCODES and op not in seen:
            severity, desc = DANGEROUS_OPCODES[op]
            findings.append({"opcode": op, "severity": severity, "description": desc})
            seen.add(op)
    return findings


def find_dangerous_modules(opcodes: list) -> list:
    findings, seen = [], set()
    raw_text = " ".join(i["raw_line"] for i in opcodes)
    for mod, reason in DANGEROUS_MODULES.items():
        if mod in raw_text and mod not in seen:
            findings.append({"module": mod, "reason": reason})
            seen.add(mod)
    return findings


def run_fickling(data: bytes) -> dict:
    result = {"is_likely_safe": True, "has_calls": False, "error": None}
    try:
        with tempfile.NamedTemporaryFile(suffix=".pkl", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        is_safe = fickling.is_likely_safe(tmp_path)
        os.unlink(tmp_path)
        result["is_likely_safe"] = is_safe
        result["has_calls"] = not is_safe
    except Exception as e:
        result["error"] = str(e)
    return result


def count_opcode_types(opcodes: list) -> dict:
    return dict(collections.Counter(i["opcode"] for i in opcodes).most_common(20))


# ─────────────────────────────────────────────
#  WEEK 3 — IMPROVED SCORING ENGINE
# ─────────────────────────────────────────────

def compute_risk_score(dangerous_ops, dangerous_mods, fickling_result,
                       entropy, yara_matches=None, network_indicators=None,
                       shell_patterns=None) -> tuple:
    """
    Weighted scoring engine.
    Returns (score, verdict, icon, reasons_list)
    """
    score   = 0
    reasons = []

    yara_matches       = yara_matches       or []
    network_indicators = network_indicators or {}
    shell_patterns     = shell_patterns     or []

    # ── Pickle opcodes ────────────────────────
    for op in dangerous_ops:
        pts = 40 if op["severity"] == "Critical" else 25
        score += pts
        reasons.append(("red", f"+{pts}  {op['opcode']} opcode ({op['severity']})"))

    # ── Dangerous module imports ──────────────
    for mod in dangerous_mods:
        score += 15
        reasons.append(("yellow", f"+15  suspicious import: {mod['module']}"))

    # ── fickling verdict ──────────────────────
    if not fickling_result.get("is_likely_safe", True):
        score += 30
        reasons.append(("red", "+30  fickling: unsafe pickle confirmed"))

    # ── Entropy ───────────────────────────────
    if entropy > 7.5:
        score += 20
        reasons.append(("yellow", f"+20  very high entropy ({entropy:.2f}) — likely obfuscated"))
    elif entropy > 7.2:
        score += 10
        reasons.append(("yellow", f"+10  high entropy ({entropy:.2f}) — possible packing"))

    # ── YARA matches ──────────────────────────
    for match in yara_matches:
        sev = match.get("severity", "Medium")
        pts = 35 if sev == "Critical" else 20 if sev == "High" else 10
        score += pts
        reasons.append(("purple", f"+{pts}  YARA: {match['rule']} ({sev})"))

    # ── Network indicators ────────────────────
    if network_indicators.get("urls"):
        score += 25
        reasons.append(("red", f"+25  hardcoded URLs found ({len(network_indicators['urls'])} total)"))
    if network_indicators.get("ips"):
        score += 15
        reasons.append(("yellow", f"+15  hardcoded public IPs found"))
    if network_indicators.get("private_ips"):
        score += 10
        reasons.append(("yellow", f"+10  private/internal IPs found — C2 indicator"))

    # ── Shell command patterns ────────────────
    for shell in shell_patterns:
        score += 30
        reasons.append(("red", f"+30  shell pattern: {shell['description']}"))

    score = min(score, 100)

    if   score >= 60: return score, "Critical",   "🚨", reasons
    elif score >= 25: return score, "Suspicious",  "⚠️",  reasons
    else:             return score, "Safe",        "✅", reasons


# ─────────────────────────────────────────────
#  MASTER ANALYZE FUNCTION
# ─────────────────────────────────────────────

def analyze_file(file_bytes: bytes, filename: str) -> dict:
    results = {
        "filename":          filename,
        "size_bytes":        len(file_bytes),
        "entropy":           shannon_entropy(file_bytes),
        "opcodes":           [],
        "dangerous_opcodes": [],
        "dangerous_modules": [],
        "fickling":          {},
        "opcode_counts":     {},
        # Week 3
        "yara_matches":      [],
        "network_indicators":{},
        "shell_patterns":    [],
        "strings":           [],
        "score_reasons":     [],
        # Final
        "risk_score":        0,
        "verdict":           "Safe",
        "verdict_icon":      "✅",
    }

    # Find pickle data inside file
    pickle_data = None
    try:
        pickle.loads(file_bytes)
        pickle_data = file_bytes
    except Exception:
        pass
    if pickle_data is None:
        for proto_byte in [b'\x80\x05', b'\x80\x04', b'\x80\x03', b'\x80\x02']:
            idx = file_bytes.find(proto_byte)
            if idx != -1:
                pickle_data = file_bytes[idx:]
                break
    if pickle_data is None:
        pickle_data = file_bytes

    # Week 1 analysis
    results["opcodes"]           = disassemble_pickle(pickle_data)
    results["dangerous_opcodes"] = find_dangerous_opcodes(results["opcodes"])
    results["dangerous_modules"] = find_dangerous_modules(results["opcodes"])
    results["fickling"]          = run_fickling(pickle_data)
    results["opcode_counts"]     = count_opcode_types(results["opcodes"])

    # Week 3 analysis — run on full file bytes for widest coverage
    results["yara_matches"]       = run_yara_scan(file_bytes)
    results["network_indicators"] = extract_network_indicators(file_bytes)
    results["shell_patterns"]     = extract_shell_patterns(file_bytes)
    results["strings"]            = extract_printable_strings(file_bytes)

    score, verdict, icon, reasons = compute_risk_score(
        results["dangerous_opcodes"],
        results["dangerous_modules"],
        results["fickling"],
        results["entropy"],
        results["yara_matches"],
        results["network_indicators"],
        results["shell_patterns"],
    )
    results["risk_score"]    = score
    results["verdict"]       = verdict
    results["verdict_icon"]  = icon
    results["score_reasons"] = reasons
    return results


# ─────────────────────────────────────────────
#  HF HELPER FUNCTIONS
# ─────────────────────────────────────────────

def parse_hf_repo_id(url_or_id: str) -> str | None:
    url_or_id = url_or_id.strip()
    match = re.search(r"huggingface\.co/([^?\s]+)", url_or_id)
    if match:
        path = match.group(1).rstrip("/")
        path = re.sub(r"/(tree|blob|resolve)/.*", "", path)
        return path
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.\-]+$", url_or_id):
        return url_or_id
    if re.match(r"^[A-Za-z0-9_.\-]+$", url_or_id):
        return url_or_id
    return None


def get_repo_files(repo_id: str) -> tuple:
    try:
        return list(list_repo_files(repo_id)), None
    except Exception as e:
        return [], str(e)


def download_and_scan(repo_id: str, filename: str) -> dict:
    try:
        local_path = hf_hub_download(repo_id=repo_id, filename=filename)
        with open(local_path, "rb") as f:
            file_bytes = f.read()
        return analyze_file(file_bytes, filename)
    except Exception as e:
        return {"filename": filename, "error": str(e),
                "verdict": "Error", "verdict_icon": "❓", "risk_score": 0}


def get_file_extension(filename: str) -> str:
    _, ext = os.path.splitext(filename.lower())
    return ext


def repo_overall_verdict(scan_results: list) -> tuple:
    if any(r.get("verdict") == "Critical" for r in scan_results):
        return "Critical", "🚨", "#ef4444"
    if any(r.get("verdict") == "Suspicious" for r in scan_results):
        return "Suspicious", "⚠️", "#f59e0b"
    return "Safe", "✅", "#34d399"


# ─────────────────────────────────────────────
#  UI RENDERERS
# ─────────────────────────────────────────────

def render_verdict(results: dict):
    verdict = results["verdict"]
    score   = results["risk_score"]
    icon    = results["verdict_icon"]
    css_class = {"Safe":"verdict-safe","Suspicious":"verdict-suspicious",
                 "Critical":"verdict-critical"}.get(verdict,"verdict-suspicious")
    color = {"Safe":"#34d399","Suspicious":"#f59e0b","Critical":"#ef4444"}.get(verdict,"#94a3b8")
    bar_color = color
    st.markdown(f"""
    <div class="{css_class}">
        <div style="font-size:2.5rem;">{icon}</div>
        <div style="font-size:1.8rem;font-weight:700;color:{color};margin:0.3rem 0;">{verdict}</div>
        <div style="color:#94a3b8;font-size:0.9rem;margin-bottom:0.6rem;">
            Risk Score: <span style="color:{color};font-weight:600;">{score}/100</span>
        </div>
        <div class="score-bar-wrap">
            <div style="height:100%;width:{score}%;background:{bar_color};border-radius:99px;
                        transition:width 0.5s ease;"></div>
        </div>
    </div>
    """, unsafe_allow_html=True)


def render_metrics(results: dict):
    yara_count    = len(results.get("yara_matches", []))
    network_count = (len(results.get("network_indicators", {}).get("urls", [])) +
                     len(results.get("network_indicators", {}).get("ips",  [])))
    cols = st.columns(4)
    metrics = [
        (str(results["risk_score"]),                  "Risk Score",       "#60a5fa"),
        (str(len(results["dangerous_opcodes"])),       "Dangerous Opcodes","#ef4444"),
        (str(yara_count),                              "YARA Matches",     "#a78bfa"),
        (str(network_count),                           "Network IOCs",     "#f59e0b"),
    ]
    for col, (val, label, color) in zip(cols, metrics):
        with col:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-value" style="color:{color};">{val}</div>
                <div class="metric-label">{label}</div>
            </div>
            """, unsafe_allow_html=True)


def render_score_breakdown(results: dict):
    reasons = results.get("score_reasons", [])
    if not reasons:
        return
    st.markdown('<div class="section-header">📐 Score Breakdown</div>', unsafe_allow_html=True)
    color_map = {"red":"#f87171","yellow":"#fbbf24","purple":"#c084fc","blue":"#60a5fa"}
    lines = ""
    for color_key, text in reasons:
        color = color_map.get(color_key, "#94a3b8")
        lines += f'<div class="score-reason {color_key}" style="color:{color};">{text}</div>'
    st.markdown(f'<div class="info-box" style="font-family:\'JetBrains Mono\',monospace;">{lines}</div>',
                unsafe_allow_html=True)


def render_findings(results: dict):
    st.markdown('<div class="section-header">🔍 Findings</div>', unsafe_allow_html=True)

    has_anything = (results["dangerous_opcodes"] or results["dangerous_modules"] or
                    not results["fickling"].get("is_likely_safe", True) or
                    results.get("yara_matches") or
                    results.get("shell_patterns") or
                    results.get("network_indicators", {}).get("urls") or
                    results.get("network_indicators", {}).get("ips"))

    if not has_anything:
        st.markdown("""
        <div class="finding-card safe">
            <div class="finding-title">✅ No dangerous patterns detected</div>
            <div class="finding-desc">No dangerous opcodes, suspicious imports, YARA matches, network indicators, or shell patterns found.</div>
        </div>
        """, unsafe_allow_html=True)
        return

    # fickling
    if not results["fickling"].get("is_likely_safe", True):
        st.markdown("""
        <div class="finding-card">
            <div class="finding-title">🚨 fickling: Unsafe Pickle Detected</div>
            <div class="finding-desc">Trail of Bits' fickling flagged this file. The bytecode contains patterns consistent with a code execution payload.</div>
        </div>
        """, unsafe_allow_html=True)

    # Opcodes
    for op in results["dangerous_opcodes"]:
        css   = "finding-card" if op["severity"] == "Critical" else "finding-card warning"
        color = "#ef4444"      if op["severity"] == "Critical" else "#f59e0b"
        st.markdown(f"""
        <div class="{css}">
            <div class="finding-title">
                <span style="font-family:'JetBrains Mono',monospace;background:#1e293b;
                      padding:0.1rem 0.5rem;border-radius:4px;margin-right:0.5rem;">{op['opcode']}</span>
                <span style="color:{color};font-size:0.8rem;">{op['severity']}</span>
            </div>
            <div class="finding-desc">{op['description']}</div>
        </div>
        """, unsafe_allow_html=True)

    # Modules
    for mod in results["dangerous_modules"]:
        st.markdown(f"""
        <div class="finding-card warning">
            <div class="finding-title">⚠️ Suspicious Import:
                <span style="font-family:'JetBrains Mono',monospace;color:#fbbf24;">{mod['module']}</span>
            </div>
            <div class="finding-desc">{mod['reason']}</div>
        </div>
        """, unsafe_allow_html=True)

    # YARA matches
    for match in results.get("yara_matches", []):
        sev   = match.get("severity", "Medium")
        css   = "finding-card" if sev == "Critical" else "finding-card warning" if sev == "High" else "finding-card purple"
        color = "#ef4444" if sev == "Critical" else "#f59e0b" if sev == "High" else "#a78bfa"
        st.markdown(f"""
        <div class="{css}">
            <div class="finding-title">
                <span style="color:#a78bfa;margin-right:0.4rem;">YARA</span>
                {match['rule']}
                <span style="color:{color};font-size:0.8rem;margin-left:0.5rem;">{sev}</span>
            </div>
            <div class="finding-desc">{match['description']}</div>
        </div>
        """, unsafe_allow_html=True)

    # Shell patterns
    for shell in results.get("shell_patterns", []):
        st.markdown(f"""
        <div class="finding-card">
            <div class="finding-title">🐚 Shell Pattern: {shell['description']}</div>
            <div class="finding-desc">
                Snippet: <span style="font-family:'JetBrains Mono',monospace;color:#f87171;
                font-size:0.8rem;">{shell['snippet'][:80]}</span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    # Entropy
    if results.get("entropy", 0) > 7.2:
        st.markdown(f"""
        <div class="finding-card warning">
            <div class="finding-title">⚠️ High Entropy ({results['entropy']:.2f} bits/byte)</div>
            <div class="finding-desc">Entropy above 7.2 suggests the payload may be packed or obfuscated to evade detection.</div>
        </div>
        """, unsafe_allow_html=True)


def render_network_indicators(results: dict):
    """Dedicated section for all extracted network IOCs."""
    ni = results.get("network_indicators", {})
    urls    = ni.get("urls", [])
    ips     = ni.get("ips", [])
    p_ips   = ni.get("private_ips", [])
    domains = ni.get("domains", [])

    if not (urls or ips or p_ips or domains):
        return

    st.markdown('<div class="section-header">🌐 Network Indicators (IOCs)</div>', unsafe_allow_html=True)

    if urls:
        st.markdown("**Hardcoded URLs**")
        tags = "".join(f'<span class="ioc-tag url">{u[:80]}</span>' for u in urls[:10])
        st.markdown(f'<div style="margin-bottom:0.8rem;">{tags}</div>', unsafe_allow_html=True)

    if ips:
        st.markdown("**Public IP Addresses**")
        tags = "".join(f'<span class="ioc-tag ip">{ip}</span>' for ip in ips[:10])
        st.markdown(f'<div style="margin-bottom:0.8rem;">{tags}</div>', unsafe_allow_html=True)

    if p_ips:
        st.markdown("**Private / Internal IPs** *(C2 infrastructure indicator)*")
        tags = "".join(f'<span class="ioc-tag ip">{ip}</span>' for ip in p_ips[:10])
        st.markdown(f'<div style="margin-bottom:0.8rem;">{tags}</div>', unsafe_allow_html=True)

    if domains:
        st.markdown("**Suspicious Domains**")
        tags = "".join(f'<span class="ioc-tag">{d}</span>' for d in domains[:10])
        st.markdown(f'<div style="margin-bottom:0.8rem;">{tags}</div>', unsafe_allow_html=True)


def render_opcode_chart(results: dict):
    if not results.get("opcode_counts"):
        return
    st.markdown('<div class="section-header">📊 Opcode Distribution</div>', unsafe_allow_html=True)
    labels = list(results["opcode_counts"].keys())
    values = list(results["opcode_counts"].values())
    colors = []
    for label in labels:
        if label in DANGEROUS_OPCODES:
            colors.append("#ef4444" if DANGEROUS_OPCODES[label][0] == "Critical" else "#f59e0b")
        elif label in SAFE_OPCODES:
            colors.append("#34d399")
        else:
            colors.append("#60a5fa")
    fig = go.Figure(go.Bar(
        x=labels, y=values, marker_color=colors,
        text=values, textposition="outside",
        textfont=dict(color="#94a3b8", size=11)
    ))
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#94a3b8", family="Inter"),
        xaxis=dict(tickfont=dict(family="JetBrains Mono", size=11), gridcolor="#1e293b"),
        yaxis=dict(gridcolor="#1e293b"),
        margin=dict(l=0, r=0, t=10, b=0), height=280, showlegend=False,
    )
    st.plotly_chart(fig, use_container_width=True)
    st.markdown("""
    <div style="display:flex;gap:1.5rem;font-size:0.8rem;color:#64748b;margin-top:-0.5rem;">
        <span><span style="color:#ef4444;">■</span> Critical</span>
        <span><span style="color:#f59e0b;">■</span> High Risk</span>
        <span><span style="color:#34d399;">■</span> Safe</span>
        <span><span style="color:#60a5fa;">■</span> Other</span>
    </div>
    """, unsafe_allow_html=True)


def render_strings_section(results: dict):
    strings = results.get("strings", [])
    if not strings:
        return
    st.markdown('<div class="section-header">🔤 Extracted Strings</div>', unsafe_allow_html=True)
    with st.expander(f"View {len(strings)} extracted printable strings"):
        st.code("\n".join(strings), language="text")


def render_raw_disassembly(results: dict):
    if not results.get("opcodes"):
        return
    st.markdown('<div class="section-header">🔬 Raw Pickle Disassembly</div>', unsafe_allow_html=True)
    with st.expander("View full disassembly output"):
        raw_lines = "\n".join(i["raw_line"] for i in results["opcodes"][:200])
        if len(results["opcodes"]) > 200:
            raw_lines += f"\n\n... ({len(results['opcodes']) - 200} more opcodes truncated)"
        st.code(raw_lines, language="text")


def render_single_file_results(results: dict):
    st.markdown("<br>", unsafe_allow_html=True)
    left, right = st.columns([1, 2])

    with left:
        render_verdict(results)
        st.markdown("<br>", unsafe_allow_html=True)

        st.markdown('<div class="section-header">📁 File Info</div>', unsafe_allow_html=True)
        size_kb = results["size_bytes"] / 1024
        st.markdown(f"""
        <div class="info-box">
            <div><strong>Name:</strong> {results['filename']}</div>
            <div><strong>Size:</strong> {size_kb:.1f} KB</div>
            <div><strong>Entropy:</strong> {results['entropy']:.4f} bits/byte</div>
            <div><strong>Total Opcodes:</strong> {len(results['opcodes'])}</div>
            <div><strong>fickling:</strong> {'⛔ Unsafe' if not results['fickling'].get('is_likely_safe', True) else '✅ Likely Safe'}</div>
            <div><strong>YARA Matches:</strong> {len(results.get('yara_matches', []))}</div>
            <div><strong>Network IOCs:</strong> {
                len(results.get('network_indicators',{}).get('urls',[]))+
                len(results.get('network_indicators',{}).get('ips',[]))
            }</div>
        </div>
        """, unsafe_allow_html=True)

        render_score_breakdown(results)

    with right:
        render_metrics(results)
        st.markdown("<br>", unsafe_allow_html=True)
        render_findings(results)

    render_network_indicators(results)
    st.markdown("<br>", unsafe_allow_html=True)
    render_opcode_chart(results)
    render_strings_section(results)
    render_raw_disassembly(results)


# ─────────────────────────────────────────────
#  HF REPO UI
# ─────────────────────────────────────────────

def render_hf_file_list(all_files: list):
    scannable = [f for f in all_files if get_file_extension(f) in SCANNABLE_EXTENSIONS]
    skipped   = [f for f in all_files if get_file_extension(f) not in SCANNABLE_EXTENSIONS]
    st.markdown(f"""
    <div class="info-box">
        Found <strong style="color:#e2e8f0;">{len(all_files)}</strong> files —
        <strong style="color:#60a5fa;">{len(scannable)}</strong> scannable,
        <strong style="color:#64748b;">{len(skipped)}</strong> skipped
    </div>
    """, unsafe_allow_html=True)
    with st.expander(f"📂 View all {len(all_files)} repo files"):
        for f in all_files:
            ext   = get_file_extension(f)
            badge = ('<span class="badge badge-safe">Will Scan</span>'
                     if ext in SCANNABLE_EXTENSIONS
                     else '<span class="badge badge-skip">Skip</span>')
            st.markdown(f'<div class="file-row"><span class="file-name">{f}</span>{badge}</div>',
                        unsafe_allow_html=True)
    return scannable


def render_repo_summary(scan_results: list, repo_id: str):
    verdict, icon, color = repo_overall_verdict(scan_results)
    critical_count   = sum(1 for r in scan_results if r.get("verdict") == "Critical")
    suspicious_count = sum(1 for r in scan_results if r.get("verdict") == "Suspicious")
    safe_count       = sum(1 for r in scan_results if r.get("verdict") == "Safe")
    error_count      = sum(1 for r in scan_results if r.get("verdict") == "Error")
    verdict_css = {"Safe":"verdict-safe","Suspicious":"verdict-suspicious",
                   "Critical":"verdict-critical"}.get(verdict,"verdict-suspicious")
    st.markdown(f"""
    <div class="{verdict_css}" style="margin:1rem 0;">
        <div style="font-size:2rem;">{icon}</div>
        <div style="font-size:1.5rem;font-weight:700;color:{color};margin:0.3rem 0;">Repository: {verdict}</div>
        <div style="color:#94a3b8;font-size:0.85rem;font-family:'JetBrains Mono',monospace;">{repo_id}</div>
    </div>
    """, unsafe_allow_html=True)
    cols = st.columns(4)
    for col, (val, label, clr) in zip(cols, [
        (critical_count,"Critical Files","#ef4444"),
        (suspicious_count,"Suspicious Files","#f59e0b"),
        (safe_count,"Clean Files","#34d399"),
        (error_count,"Errors","#64748b"),
    ]):
        with col:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-value" style="color:{clr};">{val}</div>
                <div class="metric-label">{label}</div>
            </div>
            """, unsafe_allow_html=True)
    st.markdown('<div class="section-header">📋 Per-File Results</div>', unsafe_allow_html=True)
    for r in scan_results:
        if r.get("verdict") == "Error":
            badge = f'<span class="badge badge-skip">Error</span>'
        else:
            badge_class = {"Critical":"badge-critical","Suspicious":"badge-suspicious",
                           "Safe":"badge-safe"}.get(r["verdict"],"badge-skip")
            badge = f'<span class="badge {badge_class}">{r["verdict_icon"]} {r["verdict"]} — {r["risk_score"]}/100</span>'
        st.markdown(f'<div class="file-row"><span class="file-name">{r["filename"]}</span>{badge}</div>',
                    unsafe_allow_html=True)


# ─────────────────────────────────────────────
#  MAIN APP
# ─────────────────────────────────────────────

def main():
    st.markdown("""
    <div class="main-header">
        <h1>🛡️ ModelGuard</h1>
        <p>AI Model Supply Chain Security Scanner : YARA rules · Network IOC extraction · Shell pattern detection</p>
    </div>
    """, unsafe_allow_html=True)
    st.markdown("---")

    tab1, tab2 = st.tabs(["📁  Upload File", "🤗  HuggingFace URL Scanner"])

    # ═══════ TAB 1 — UPLOAD ═══════
    with tab1:
        st.markdown("""
        <div class="info-box" style="margin-top:1rem;">
            <strong style="color:#60a5fa;">⚡ Week 3 upgrades:</strong>
            In addition to pickle disassembly and fickling analysis, ModelGuard now runs
            <strong style="color:#a78bfa;">8 YARA rules</strong> against the file,
            extracts <strong style="color:#60a5fa;">network IOCs</strong> (IPs, URLs, domains),
            detects <strong style="color:#f87171;">shell command patterns</strong>, and shows a
            <strong style="color:#34d399;">full score breakdown</strong> explaining every point added.
        </div>
        """, unsafe_allow_html=True)
        st.markdown("<br>", unsafe_allow_html=True)

        col1, col2, col3 = st.columns([1, 2, 1])
        with col2:
            uploaded_file = st.file_uploader(
                "Upload a model file to scan",
                type=["pkl", "pt", "pth", "bin", "pickle", "npy"],
                key="file_upload"
            )
            if uploaded_file:
                st.markdown("<br>", unsafe_allow_html=True)
                scan_btn = st.button("🔍 Run Security Scan", key="scan_file")

        if uploaded_file and scan_btn:
            file_bytes = uploaded_file.read()
            with st.spinner("Running YARA rules, extracting IOCs, disassembling bytecode..."):
                results = analyze_file(file_bytes, uploaded_file.name)
            st.markdown("---")
            render_single_file_results(results)
        elif not uploaded_file:
            st.markdown("""
            <div style="text-align:center;color:#475569;padding:3rem 0;font-size:0.9rem;">
                Upload a <code style="color:#60a5fa;">.pkl</code>,
                <code style="color:#60a5fa;">.pt</code>, or
                <code style="color:#60a5fa;">.pth</code> file to begin scanning
            </div>
            """, unsafe_allow_html=True)

    # ═══════ TAB 2 — HUGGINGFACE ═══════
    with tab2:
        st.markdown("""
        <div class="info-box" style="margin-top:1rem;">
            <strong style="color:#60a5fa;">🤗 HuggingFace Repo Scanner:</strong>
            Paste any HuggingFace model URL or <code>owner/model</code> ID.
            ModelGuard downloads every <code>.pkl / .pt / .pth / .bin</code> file,
            runs the full Week 3 analysis pipeline on each, and gives an overall
            repository risk verdict with per-file drill-downs.
        </div>
        """, unsafe_allow_html=True)
        st.markdown("<br>", unsafe_allow_html=True)

        col1, col2, col3 = st.columns([1, 2, 1])
        with col2:
            hf_input = st.text_input(
                "HuggingFace model URL or repo ID",
                placeholder="e.g.  openai/whisper-tiny  or  https://huggingface.co/bert-base-uncased",
                key="hf_url"
            )
            st.markdown("<br>", unsafe_allow_html=True)
            scan_hf_btn = st.button("🔍 Scan Repository", key="scan_hf")

        if scan_hf_btn and hf_input:
            repo_id = parse_hf_repo_id(hf_input)
            if not repo_id:
                st.error("❌ Could not parse that as a valid HuggingFace URL or repo ID.")
                st.stop()

            with st.spinner(f"Fetching file list for `{repo_id}`..."):
                all_files, err = get_repo_files(repo_id)

            if err:
                st.error(f"❌ Could not access `{repo_id}`.\n\n**Error:** {err}")
                st.stop()

            st.markdown("---")
            scannable_files = render_hf_file_list(all_files)

            if not scannable_files:
                st.warning("⚠️ No scannable pickle files found. This repo may only use `.safetensors` - safe by design.")
                st.stop()

            st.markdown('<div class="section-header">⚙️ Scanning Files...</div>', unsafe_allow_html=True)
            progress_bar = st.progress(0)
            status_text  = st.empty()
            scan_results = []

            for i, filename in enumerate(scannable_files):
                status_text.markdown(
                    f'<div style="color:#64748b;font-size:0.85rem;">Scanning <code>{filename}</code> ({i+1}/{len(scannable_files)})</div>',
                    unsafe_allow_html=True
                )
                result = download_and_scan(repo_id, filename)
                scan_results.append(result)
                progress_bar.progress((i + 1) / len(scannable_files))

            status_text.empty()
            progress_bar.empty()

            st.markdown("---")
            render_repo_summary(scan_results, repo_id)

            st.markdown('<div class="section-header">🔬 Detailed File Analysis</div>', unsafe_allow_html=True)
            for r in scan_results:
                if r.get("verdict") == "Error":
                    continue
                color = {"Safe":"#34d399","Suspicious":"#f59e0b","Critical":"#ef4444"}.get(r["verdict"],"#94a3b8")
                with st.expander(f"{r['verdict_icon']} {r['filename']}  —  Risk Score: {r['risk_score']}/100"):
                    render_single_file_results(r)

        elif scan_hf_btn and not hf_input:
            st.warning("Please enter a HuggingFace URL or repo ID first.")
        elif not hf_input:
            st.markdown("""
            <div style="text-align:center;color:#475569;padding:3rem 0;font-size:0.9rem;">
                Enter a HuggingFace model URL above to begin scanning
            </div>
            """, unsafe_allow_html=True)


if __name__ == "__main__":
    main()