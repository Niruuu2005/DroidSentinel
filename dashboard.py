"""
BOI Cybersecurity APK Analysis Dashboard — Sprints 43-44
Streamlit UI: Upload portal, scan status tracker, severity badges, risk score
breakdown charts, IOC tables, and findings viewer.
"""

import io
import time
import requests
import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from typing import Optional, Dict, Any

# ─── Configuration ────────────────────────────────────────────────────────────

API_BASE = "http://localhost:8000"

st.set_page_config(
    page_title="BOI CyberSec · APK Analyzer",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Custom CSS ───────────────────────────────────────────────────────────────

st.markdown("""
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;700&display=swap');

  html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
  }

  /* Dark header */
  .main-header {
    background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
    border-radius: 14px;
    padding: 28px 36px;
    margin-bottom: 24px;
    color: white;
    box-shadow: 0 8px 32px rgba(0,0,0,0.35);
  }

  .main-header h1 { margin: 0; font-size: 2rem; font-weight: 700; }
  .main-header p  { margin: 6px 0 0; opacity: 0.75; font-size: 0.9rem; }

  /* Severity badge */
  .badge-critical { background:#FF1744; color:white; border-radius:6px; padding:4px 12px; font-weight:700; font-size:0.85rem; }
  .badge-high     { background:#FF6D00; color:white; border-radius:6px; padding:4px 12px; font-weight:700; font-size:0.85rem; }
  .badge-medium   { background:#FFD600; color:#333;  border-radius:6px; padding:4px 12px; font-weight:700; font-size:0.85rem; }
  .badge-low      { background:#00C853; color:white; border-radius:6px; padding:4px 12px; font-weight:700; font-size:0.85rem; }
  .badge-clean    { background:#69F0AE; color:#111;  border-radius:6px; padding:4px 12px; font-weight:700; font-size:0.85rem; }

  /* Metric card */
  .metric-card {
    background: #1e1e2e;
    border-radius: 12px;
    padding: 20px;
    text-align: center;
    border: 1px solid rgba(255,255,255,0.06);
    color: white;
  }
  .metric-card .val  { font-size: 2.4rem; font-weight: 700; }
  .metric-card .lbl  { font-size: 0.8rem; opacity: 0.65; margin-top: 4px; }

  /* Upload zone */
  .upload-card {
    background: linear-gradient(135deg, #1a1a2e, #16213e);
    border: 2px dashed rgba(120,120,255,0.4);
    border-radius: 14px;
    padding: 32px;
    text-align: center;
    color: #aaa;
  }

  /* Table */
  .dataframe { font-size: 0.82rem !important; }

  stButton > button {
    background: linear-gradient(135deg, #6c63ff, #4ecdc4);
    color: white;
    border: none;
    border-radius: 8px;
    padding: 10px 28px;
    font-weight: 600;
    font-size: 0.95rem;
    cursor: pointer;
  }
</style>
""", unsafe_allow_html=True)


# ─── Helpers ─────────────────────────────────────────────────────────────────

def severity_badge(severity: Optional[str]) -> str:
    if not severity:
        return ""
    cls = f"badge-{severity.lower()}"
    icons = {
        "Critical": "🔴", "High": "🟠", "Medium": "🟡",
        "Low": "🟢", "Clean": "✅", "Unknown": "❓"
    }
    icon = icons.get(severity, "❓")
    return f'<span class="{cls}">{icon} {severity}</span>'


def score_gauge(score: float, title: str = "Risk Score") -> go.Figure:
    color = (
        "#FF1744" if score >= 75 else
        "#FF6D00" if score >= 50 else
        "#FFD600" if score >= 25 else
        "#00C853"
    )
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        title={"text": title, "font": {"size": 16, "color": "#ccc"}},
        number={"font": {"size": 36, "color": color}},
        gauge={
            "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#555"},
            "bar": {"color": color},
            "bgcolor": "#1e1e2e",
            "borderwidth": 2,
            "bordercolor": "#333",
            "steps": [
                {"range": [0,   25], "color": "#1a2e1a"},
                {"range": [25,  50], "color": "#2e2a10"},
                {"range": [50,  75], "color": "#2e1f10"},
                {"range": [75, 100], "color": "#2e1010"},
            ],
            "threshold": {
                "line": {"color": color, "width": 4},
                "thickness": 0.75,
                "value": score
            }
        }
    ))
    fig.update_layout(
        paper_bgcolor="#0f0f1a",
        plot_bgcolor="#0f0f1a",
        height=220,
        margin=dict(t=40, b=10, l=20, r=20),
    )
    return fig


def category_bar_chart(category_scores: Dict[str, float]) -> go.Figure:
    cats = list(category_scores.keys())
    caps = {"permissions": 20, "components": 15, "code": 25,
            "network": 20, "obfuscation": 10, "impersonation": 10}
    vals = [category_scores.get(c, 0) for c in cats]
    cap_vals = [caps.get(c, 10) for c in cats]
    pcts = [v / cap * 100 if cap else 0 for v, cap in zip(vals, cap_vals)]

    colors = ["#FF1744" if p >= 80 else "#FF6D00" if p >= 50 else "#FFD600" if p >= 25 else "#4CAF50"
              for p in pcts]

    fig = go.Figure()
    fig.add_trace(go.Bar(
        x=[c.capitalize() for c in cats],
        y=vals,
        marker_color=colors,
        text=[f"{v:.0f}/{cap}" for v, cap in zip(vals, cap_vals)],
        textposition="outside",
        textfont=dict(color="white", size=12),
    ))
    fig.update_layout(
        paper_bgcolor="#0f0f1a",
        plot_bgcolor="#1e1e2e",
        font=dict(color="white"),
        title=dict(text="Score by Category", font=dict(color="#ccc", size=14)),
        xaxis=dict(showgrid=False),
        yaxis=dict(showgrid=True, gridcolor="#333", range=[0, 30]),
        height=280,
        margin=dict(t=50, b=20, l=20, r=20),
        showlegend=False,
    )
    return fig


def api_health() -> bool:
    try:
        r = requests.get(f"{API_BASE}/", timeout=3)
        return r.status_code == 200
    except Exception:
        return False


# ─── Sidebar ─────────────────────────────────────────────────────────────────

with st.sidebar:
    st.image("https://via.placeholder.com/200x60/0f0c29/ffffff?text=BOI+CyberSec", use_column_width=True)
    st.markdown("---")
    page = st.radio(
        "Navigation",
        ["🔍 Upload & Analyze", "📊 Results Viewer", "📋 Report Viewer"],
        label_visibility="collapsed"
    )
    st.markdown("---")
    health = api_health()
    status_color = "🟢" if health else "🔴"
    st.markdown(f"**API Status:** {status_color} {'Online' if health else 'Offline'}")
    st.caption(f"API: `{API_BASE}`")


# ─── Header ───────────────────────────────────────────────────────────────────

st.markdown("""
<div class="main-header">
  <h1>🔐 APK Static Analysis Platform</h1>
  <p>Bank of India Cybersecurity — Fraud & Malware Detection System · Iteration 1</p>
</div>
""", unsafe_allow_html=True)


# ═══════════════════════════════════════════════════════════════════════════════
# PAGE: Upload & Analyze — Sprint 43
# ═══════════════════════════════════════════════════════════════════════════════

if "Upload" in page:
    st.subheader("📤 Upload APK for Analysis")

    col1, col2 = st.columns([3, 2])

    with col1:
        uploaded_file = st.file_uploader(
            "Drop an APK file here",
            type=["apk"],
            help="Maximum file size: 50MB",
            label_visibility="visible"
        )

        with st.expander("⚙️ Analysis Options", expanded=False):
            source_url = st.text_input("Source URL (optional)", placeholder="https://whatsapp.link/...")
            source_channel = st.selectbox(
                "Source Channel",
                ["WhatsApp", "SMS", "Email", "Telegram", "Play Store", "Third-party", "Unknown"],
                index=6
            )
            suspected_brand = st.text_input("Suspected Impersonated Brand", placeholder="SBI, HDFC, PayTM...")
            complaint_id = st.text_input("Complaint ID (optional)", placeholder="CMP-2024-XXXXX")

        if st.button("🚀 Run Analysis", type="primary", use_container_width=True):
            if uploaded_file is None:
                st.error("Please upload an APK file first.")
            elif not health:
                st.error("⚠️ API server is offline. Please start the server with `uvicorn src.main:app --reload`.")
            else:
                with st.spinner("Uploading and queuing analysis..."):
                    try:
                        files = {"file": (uploaded_file.name, uploaded_file.getvalue(), "application/octet-stream")}
                        data = {
                            "source_url": source_url or "",
                            "source_channel": source_channel,
                            "suspected_brand": suspected_brand or "",
                            "complaint_id": complaint_id or "",
                            "analysis_profile": "static_only"
                        }
                        r = requests.post(f"{API_BASE}/api/v1/apks", files=files, data=data, timeout=30)
                        if r.status_code == 200:
                            result = r.json()
                            st.session_state["last_analysis_id"] = result["analysis_id"]
                            st.session_state["last_sample_id"]   = result["sample_id"]

                            st.success(f"✅ APK uploaded! Analysis ID: `{result['analysis_id']}`")
                            if result.get("duplicate"):
                                st.info("ℹ️ Duplicate sample detected — reusing existing hash entry.")

                            # Live polling for completion
                            status_placeholder = st.empty()
                            for _ in range(60):    # max 60s
                                status_r = requests.get(
                                    f"{API_BASE}/api/v1/analyses/{result['analysis_id']}", timeout=10
                                )
                                status_data = status_r.json()
                                current = status_data.get("status", "unknown")
                                status_placeholder.info(f"⏳ Status: **{current}** — refreshing...")
                                if current in ("completed", "failed"):
                                    break
                                time.sleep(2)

                            if current == "completed":
                                status_placeholder.success("✅ Analysis complete! Switch to **Results Viewer** to see findings.")
                            else:
                                status_placeholder.warning(f"⚠️ Analysis status: {current}")
                        else:
                            st.error(f"API Error {r.status_code}: {r.text[:300]}")
                    except requests.ConnectionError:
                        st.error("Cannot connect to API server. Start it with: `uvicorn src.main:app --reload`")
                    except Exception as e:
                        st.error(f"Unexpected error: {e}")

    with col2:
        st.markdown("### ℹ️ What We Detect")
        st.markdown("""
        | Category | Examples |
        |----------|---------|
        | 🔒 Permissions | SMS read/send, accessibility, overlay |
        | 📦 Components | Exported receivers, boot persistence |
        | ⚙️ DEX APIs | DexClassLoader, sendTextMessage |
        | 🌐 IOCs | C2 URLs, IPs, Telegram bots |
        | 🏦 Impersonation | SBI, HDFC, PayTM keywords |
        | 🔐 Obfuscation | High-entropy strings, short names |
        """)

        st.markdown("### 🎯 Severity Bands")
        for sev, color, rng in [
            ("Critical", "#FF1744", "75-100"),
            ("High",     "#FF6D00", "50-74"),
            ("Medium",   "#FFD600", "25-49"),
            ("Low",      "#00C853", "1-24"),
            ("Clean",    "#69F0AE", "0"),
        ]:
            st.markdown(
                f'<div style="display:flex;align-items:center;gap:10px;margin:4px 0">'
                f'<div style="width:14px;height:14px;background:{color};border-radius:3px"></div>'
                f'<b>{sev}</b> — Score {rng}</div>',
                unsafe_allow_html=True
            )


# ═══════════════════════════════════════════════════════════════════════════════
# PAGE: Results Viewer — Sprint 44
# ═══════════════════════════════════════════════════════════════════════════════

elif "Results" in page:
    st.subheader("📊 Analysis Results")

    # Analysis ID input
    default_id = st.session_state.get("last_analysis_id", "")
    analysis_id = st.text_input("Enter Analysis ID", value=default_id, placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")

    if not analysis_id:
        st.info("Enter an Analysis ID above, or upload an APK on the Upload page.")
        st.stop()

    if not health:
        st.error("API server is offline.")
        st.stop()

    try:
        r = requests.get(f"{API_BASE}/api/v1/analyses/{analysis_id}", timeout=10)
        fr = requests.get(f"{API_BASE}/api/v1/analyses/{analysis_id}/findings", timeout=10)
    except requests.ConnectionError:
        st.error("Cannot connect to API server.")
        st.stop()

    if r.status_code == 404:
        st.error(f"Analysis ID not found: `{analysis_id}`")
        st.stop()

    data = r.json()
    findings_data = fr.json() if fr.status_code == 200 else {}
    status = data.get("status", "unknown")
    risk = data.get("risk") or {}
    meta = data.get("apk_metadata") or {}

    # Status banner
    if status == "completed":
        st.success(f"✅ Analysis completed")
    elif status == "running":
        st.info("⏳ Analysis is still running...")
        st.stop()
    elif status == "failed":
        st.error("❌ Analysis failed. Check server logs.")
        st.stop()
    else:
        st.warning(f"Status: {status}")
        st.stop()

    # ── Row 1: Top-level metrics ──────────────────────────────────────────────
    r1c1, r1c2, r1c3, r1c4, r1c5 = st.columns(5)

    score = risk.get("score", 0) or 0
    severity = risk.get("severity", "Unknown")
    classification = risk.get("classification", "Unknown")
    confidence = risk.get("confidence") or 0.0

    with r1c1:
        st.metric("Risk Score", f"{score}/100")
    with r1c2:
        st.metric("Severity", severity)
    with r1c3:
        st.metric("Classification", classification)
    with r1c4:
        st.metric("Confidence", f"{confidence:.0%}")
    with r1c5:
        st.metric("Status", status.capitalize())

    st.markdown("---")

    # ── Row 2: Gauge + Bar chart ──────────────────────────────────────────────
    col_gauge, col_bar = st.columns([1, 2])

    with col_gauge:
        st.plotly_chart(score_gauge(score), use_container_width=True)

    with col_bar:
        cat_scores = risk.get("category_scores") or {}
        if cat_scores:
            st.plotly_chart(category_bar_chart(cat_scores), use_container_width=True)
        else:
            st.info("Category scores not available.")

    # ── Row 3: App metadata + IOCs ────────────────────────────────────────────
    col_meta, col_ioc = st.columns(2)

    with col_meta:
        st.markdown("#### 📱 App Metadata")
        if meta:
            st.dataframe(pd.DataFrame([
                {"Field": k.replace("_", " ").title(), "Value": str(v) if v else "N/A"}
                for k, v in meta.items()
            ]), use_container_width=True, hide_index=True)
        else:
            st.info("No metadata available.")

    with col_ioc:
        st.markdown("#### 🕵️ Network IOCs")
        iocs = findings_data.get("iocs", [])
        if iocs:
            ioc_df = pd.DataFrame(iocs)
            st.dataframe(ioc_df, use_container_width=True, hide_index=True)
        else:
            st.success("No network IOCs detected.")

    # ── Row 4: Fired rules ────────────────────────────────────────────────────
    st.markdown("#### 📏 Fired Detection Rules")
    rules = findings_data.get("fired_rules", [])
    if rules:
        col_a, col_b, col_c = st.columns(3)
        for i, rule in enumerate(rules):
            [col_a, col_b, col_c][i % 3].markdown(f"- `{rule}`")
    else:
        st.success("No detection rules fired.")

    # ── Severity badge display ────────────────────────────────────────────────
    st.markdown("---")
    st.markdown(
        f"**Overall Verdict:** {severity_badge(severity)} &nbsp;&nbsp; "
        f"**Classification:** `{classification}`",
        unsafe_allow_html=True
    )


# ═══════════════════════════════════════════════════════════════════════════════
# PAGE: Report Viewer — Sprint 44 (report download)
# ═══════════════════════════════════════════════════════════════════════════════

elif "Report" in page:
    st.subheader("📋 Markdown Report Viewer")

    default_id = st.session_state.get("last_analysis_id", "")
    analysis_id = st.text_input("Analysis ID", value=default_id)

    if analysis_id and health:
        try:
            rr = requests.get(f"{API_BASE}/api/v1/analyses/{analysis_id}/report", timeout=15)
            if rr.status_code == 200:
                report_text = rr.text

                # Download button
                st.download_button(
                    label="⬇️ Download Markdown Report",
                    data=report_text,
                    file_name=f"report_{analysis_id[:8]}.md",
                    mime="text/markdown"
                )

                # Render the markdown
                st.markdown("---")
                st.markdown(report_text)

            elif rr.status_code == 202:
                st.info(rr.text)
            else:
                st.error(f"Error fetching report: {rr.status_code}")
        except requests.ConnectionError:
            st.error("Cannot connect to API server.")
    elif not health:
        st.error("API server is offline.")
    else:
        st.info("Enter an Analysis ID above.")
