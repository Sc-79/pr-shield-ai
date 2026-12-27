import re
from typing import List, Dict

SECRET_PATTERNS = {
    "OpenAI API Key": r"sk-[a-zA-Z0-9]{20,}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "GitHub Token": r"ghp_[a-zA-Z0-9]{36}",
    "Hardcoded Password/Secret": r"(?i)(password|secret|api_key|token)\s*=\s*['\"][^'\"]{6,}['\"]",
}

VULN_PATTERNS = [
    {
        "name": "Command Injection Risk",
        "pattern": r"subprocess\.(Popen|run|call)\(.*shell\s*=\s*True",
        "severity": "HIGH",
        "score": 30,
        "fix": "Avoid shell=True. Pass command arguments as a list instead."
    },
    {
        "name": "Unsafe eval()/exec()",
        "pattern": r"\b(eval|exec)\s*\(",
        "severity": "CRITICAL",
        "score": 40,
        "fix": "Replace eval/exec with ast.literal_eval() or explicit parsing."
    },
    {
        "name": "Possible SQL Injection",
        "pattern": r"(?i)(SELECT|INSERT|UPDATE|DELETE).*f['\"].*\{",
        "severity": "HIGH",
        "score": 35,
        "fix": "Use parameterized queries (e.g., cursor.execute('... %s', (val,)))."
    },
    {
        "name": "Insecure Pickle Deserialization",
        "pattern": r"pickle\.loads?\(",
        "severity": "HIGH",
        "score": 25,
        "fix": "Use JSON or validated schemas instead of pickle for untrusted data."
    },
    {
        "name": "Debug Mode Enabled",
        "pattern": r"debug\s*=\s*True",
        "severity": "MEDIUM",
        "score": 15,
        "fix": "Control debug mode using an environment variable defaulting to False."
    }
]

def extract_added_lines(diff_text: str) -> List[Dict]:
    lines = []
    for idx, line in enumerate(diff_text.splitlines(), start=1):
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            lines.append({"line_no": idx, "code": line[1:]})
    # যদি raw code পেস্ট করা হয় (diff চিহ্ন ছাড়া)
    if not lines:
        for idx, line in enumerate(diff_text.splitlines(), start=1):
            if line.strip():
                lines.append({"line_no": idx, "code": line})
    return lines

def scan_secrets(lines: List[Dict]) -> List[Dict]:
    findings = []
    for item in lines:
        for label, pattern in SECRET_PATTERNS.items():
            if re.search(pattern, item["code"]):
                findings.append({
                    "category": "SECRET_LEAK",
                    "title": label,
                    "severity": "CRITICAL",
                    "score": 60,
                    "line_no": item["line_no"],
                    "snippet": item["code"].strip(),
                    "recommendation": "Remove hardcoded secret immediately, rotate the key, and load via os.getenv() from .env."
                })
    return findings

def scan_vulnerabilities(lines: List[Dict]) -> List[Dict]:
    findings = []
    for item in lines:
        for rule in VULN_PATTERNS:
            if re.search(rule["pattern"], item["code"]):
                findings.append({
                    "category": "VULNERABILITY",
                    "title": rule["name"],
                    "severity": rule["severity"],
                    "score": rule["score"],
                    "line_no": item["line_no"],
                    "snippet": item["code"].strip(),
                    "recommendation": rule["fix"]
                })
    return findings
