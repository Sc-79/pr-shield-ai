import time
from typing import Dict, Any, List
import requests
from src.config import settings
from src.tools import extract_added_lines, scan_secrets, scan_vulnerabilities

class PRShieldAgent:
    def __init__(self):
        self.api_key = settings.OPENAI_API_KEY
        self.model = settings.LLM_MODEL

    def _call_llm_summary(self, diff_text: str, findings: List[Dict]) -> str:
        if not self.api_key:
            if not findings:
                return "No critical secrets or known vulnerability patterns detected. Code appears clean and ready to merge."
            top_issues = ", ".join(sorted(set(f["title"] for f in findings)))
            return (
                f"Static + Heuristic Agent detected {len(findings)} issue(s): {top_issues}. "
                "Please apply the recommended fixes below before merging to production."
            )
        try:
            url = "https://api.openai.com/v1/chat/completions"
            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"
            }
            payload = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": "You are a senior security code reviewer. Give a concise 2-sentence PR review summary."},
                    {"role": "user", "content": f"Findings: {findings}\n\nDiff:\n{diff_text[:2500]}"}
                ],
                "temperature": 0.2
            }
            resp = requests.post(url, headers=headers, json=payload, timeout=12)
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"].strip()
        except Exception as e:
            return f"LLM summary unavailable ({str(e)}). Showing deterministic security agent analysis."

    def review(self, pr_title: str, diff_text: str) -> Dict[str, Any]:
        start = time.perf_counter()
        lines = extract_added_lines(diff_text)
        secret_findings = scan_secrets(lines)
        vuln_findings = scan_vulnerabilities(lines)
        all_findings = secret_findings + vuln_findings

        raw_score = sum(item["score"] for item in all_findings)
        risk_score = min(100, raw_score)

        if risk_score >= 60 or any(f["category"] == "SECRET_LEAK" for f in all_findings):
            decision = "BLOCK_MERGE"
        elif risk_score >= 25:
            decision = "REQUEST_CHANGES"
        else:
            decision = "APPROVE"

        summary = self._call_llm_summary(diff_text, all_findings)
        latency_ms = round((time.perf_counter() - start) * 1000, 2)

        return {
            "pr_title": pr_title,
            "decision": decision,
            "risk_score": risk_score,
            "lines_scanned": len(lines),
            "issue_count": len(all_findings),
            "summary": summary,
            "findings": all_findings,
            "latency_ms": latency_ms,
            "mode": "LLM_HYBRID" if self.api_key else "DETERMINISTIC_GUARD"
        }
