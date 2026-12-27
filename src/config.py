import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    APP_NAME: str = "PR-Shield AI"
    VERSION: str = "1.0.0"
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "").strip()
    LLM_MODEL: str = os.getenv("LLM_MODEL", "gpt-4o-mini")

settings = Settings()
