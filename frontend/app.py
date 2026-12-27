import os
import requests
import streamlit as st
import plotly.graph_objects as go

API_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="PR-Shield AI", page_icon="🛡️", layout="wide")
st.title("🛡️ PR-Shield AI — Autonomous Code & Secret Review Agent")
st.caption("Real-time Pull Request security gatekeeper powered by FastAPI, Deterministic Guards & Hybrid LLM Agent.")

SAMPLE_DIFF = '''+ api_key = "sk-1234567890abcdefghijklmnop"
+ query = f"SELECT * FROM users WHERE id = {user_id}"
+ subprocess.run(cmd, shell=True)
+ debug = True'''

col1, col2 = st.columns([1.2, 1])

with col1:
    pr_title = st.text_input("PR Title", value="feat: add dynamic user lookup & runner")
    diff_text = st.text_area("Paste Git Diff or Python Code", value=SAMPLE_DIFF, height=260)
    run_btn = st.button("🚀 Run AI Security Review", type="primary", use_container_width=True)

with col2:
    if run_btn:
        try:
            with st.spinner("Scanning diff & evaluating risk..."):
                resp = requests.post(
                    f"{API_URL}/api/v1/review",
                    json={"pr_title": pr_title, "diff_text": diff_text},
                    timeout=15
                )
                resp.raise_for_status()
                data = resp.json()

            color = "red" if data["decision"] == "BLOCK_MERGE" else "orange" if data["decision"] == "REQUEST_CHANGES" else "green"
            fig = go.Figure(go.Indicator(
                mode="gauge+number",
                value=data["risk_score"],
                title={"text": f"Risk Score — {data['decision']}"},
                gauge={
                    "axis": {"range": [0, 100]},
                    "bar": {"color": color},
                    "steps": [
                        {"range": [0, 25], "color": "#d4edda"},
                        {"range": [25, 60], "color": "#fff3cd"},
                        {"range": [60, 100], "color": "#f8d7da"},
                    ]
                }
            ))
            fig.update_layout(height=280, margin=dict(l=20, r=20, t=50, b=10))
            st.plotly_chart(fig, use_container_width=True)

            st.info(f"**Agent Summary ({data['mode']} | {data['latency_ms']} ms):** {data['summary']}")
            st.session_state["last_findings"] = data["findings"]
        except Exception as e:
            st.error(f"Could not connect to FastAPI backend at {API_URL}: {e}")

if "last_findings" in st.session_state and st.session_state["last_findings"]:
    st.subheader("🔍 Detected Issues & Remediation")
    for f in st.session_state["last_findings"]:
        with st.expander(f"[{f['severity']}] {f['title']} (Line {f['line_no']})"):
            st.code(f["snippet"], language="python")
            st.success(f"**Fix:** {f['recommendation']}")
