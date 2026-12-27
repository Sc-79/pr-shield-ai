from fastapi import FastAPI
from api.schemas import PRReviewRequest, PRReviewResponse
from src.agent import PRShieldAgent
from src.config import settings

app = FastAPI(title=settings.APP_NAME, version=settings.VERSION)
agent = PRShieldAgent()

@app.get("/health")
def health_check():
    return {"status": "ok", "service": settings.APP_NAME, "version": settings.VERSION}

@app.post("/api/v1/review", response_model=PRReviewResponse)
def review_pr(payload: PRReviewRequest):
    return agent.review(pr_title=payload.pr_title, diff_text=payload.diff_text)
