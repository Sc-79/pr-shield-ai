from pydantic import BaseModel, Field
from typing import List

class PRReviewRequest(BaseModel):
    pr_title: str = Field(..., example="Add user login query endpoint")
    diff_text: str = Field(..., example='+ query = f"SELECT * FROM users WHERE email = {email}"')

class FindingItem(BaseModel):
    category: str
    title: str
    severity: str
    score: int
    line_no: int
    snippet: str
    recommendation: str

class PRReviewResponse(BaseModel):
    pr_title: str
    decision: str
    risk_score: int
    lines_scanned: int
    issue_count: int
    summary: str
    findings: List[FindingItem]
    latency_ms: float
    mode: str
