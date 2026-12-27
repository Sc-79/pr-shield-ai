@"
# PR-Shield AI

Autonomous Pull Request security and code review AI agent built with **FastAPI**, **Streamlit**, **Plotly**, and a **Hybrid Static + LLM Reasoning Pipeline**.

## Features
- Detects hardcoded secrets (OpenAI, AWS, GitHub, Google API keys) before push/merge.
- Flags common security vulnerabilities (SQLi, Command Injection, unsafe `eval`, insecure `pickle`).
- Computes a 0–100 Risk Score and outputs `APPROVE`, `REQUEST_CHANGES`, or `BLOCK_MERGE`.
- Interactive Streamlit + Plotly gauge dashboard.

## Run Locally (Windows PowerShell)
\`\`\`powershell
.\venv\Scripts\Activate.ps1
uvicorn api.main:app --reload --port 8000
\`\`\`
In a second terminal:
\`\`\`powershell
.\venv\Scripts\Activate.ps1
streamlit run frontend\app.py
\`\`\`
"@ | Out-File -FilePath "README.md" -Encoding utf8