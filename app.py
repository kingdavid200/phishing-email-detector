"""
Phishing Email Detector — Streamlit Interface
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

from src.email_parser import parse_eml_bytes, parse_eml_string
from src.feature_extraction import extract_content_features
from src.header_analyzer import parse_headers
from src.ml_model import predict
from src.preprocessing import extract_plain_text
from src.report_generator import generate_csv_report, generate_pdf_report
from src.risk_scoring import compute_risk_score
from src.url_analyzer import analyse_urls, detect_url_mismatches, extract_urls

# ── Page config ──────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="Phishing Email Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────

st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

    html, body, [class*="css"] { font-family: 'Inter', sans-serif; }

    .main-header {
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
        padding: 2rem 2.5rem;
        border-radius: 12px;
        margin-bottom: 1.5rem;
        color: white;
    }
    .main-header h1 { color: white; margin: 0; font-size: 2rem; font-weight: 700; }
    .main-header p  { color: #94a3b8; margin: 0.4rem 0 0; font-size: 0.95rem; }

    .verdict-card {
        padding: 1.5rem;
        border-radius: 10px;
        text-align: center;
        font-weight: 600;
    }
    .verdict-phishing  { background: #fef2f2; border: 2px solid #dc2626; color: #dc2626; }
    .verdict-suspicious { background: #fffbeb; border: 2px solid #d97706; color: #d97706; }
    .verdict-legitimate { background: #f0fdf4; border: 2px solid #16a34a; color: #16a34a; }

    .indicator-card {
        background: #f8fafc;
        border-left: 4px solid #dc2626;
        padding: 0.8rem 1rem;
        border-radius: 0 6px 6px 0;
        margin-bottom: 0.5rem;
        font-size: 0.88rem;
    }
    .metric-box {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 1rem;
        text-align: center;
    }
    .metric-box .val { font-size: 1.8rem; font-weight: 700; color: #1e293b; }
    .metric-box .lbl { font-size: 0.78rem; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; }

    div[data-testid="stExpander"] { border: 1px solid #e2e8f0; border-radius: 8px; }
    .stTextArea textarea { font-family: 'Courier New', monospace; font-size: 0.85rem; }
    .stButton button {
        background: #1e293b;
        color: white;
        border: none;
        border-radius: 8px;
        padding: 0.6rem 2rem;
        font-weight: 600;
        width: 100%;
    }
    .stButton button:hover { background: #334155; }
    .stAlert { border-radius: 8px; }
</style>
""", unsafe_allow_html=True)

# ── Header ────────────────────────────────────────────────────────────────────

st.markdown("""
<div class="main-header">
    <h1>🛡️ Phishing Email Detector</h1>
    <p>Multi-layer threat analysis: content heuristics · URL inspection · header authentication · ML classification</p>
</div>
""", unsafe_allow_html=True)

# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("### Analysis Settings")
    analyse_urls_flag = st.toggle("Analyse URLs (live requests)", value=False,
                                   help="Makes HTTP requests to each URL. Disable for offline/sandbox use.")
    url_timeout = st.slider("URL request timeout (s)", 2, 10, 5)

    st.markdown("---")
    st.markdown("### About")
    st.markdown("""
**Phishing Email Detector** demonstrates:
- NLP & text feature extraction
- Email header parsing (SPF/DKIM/DMARC)
- URL threat analysis
- ML classification (TF-IDF + LR)
- Risk score aggregation
- PDF/CSV reporting

*Portfolio project — educational use only.*
    """)

    st.markdown("---")
    model_path = ROOT / "models" / "phishing_classifier.joblib"
    if model_path.exists():
        st.success("ML model: loaded")
    else:
        st.warning("ML model: not found\nRun `python train_model.py`")

# ── Input section ─────────────────────────────────────────────────────────────

col_input, col_gap = st.columns([3, 1])

with col_input:
    st.markdown("### Email Input")
    input_tab1, input_tab2 = st.tabs(["Paste Email Content", "Upload .eml File"])

    with input_tab1:
        email_text = st.text_area(
            "Paste raw email content (headers + body)",
            height=300,
            placeholder="Paste the full email text here, including headers if available...",
            label_visibility="collapsed",
        )

    with input_tab2:
        uploaded_file = st.file_uploader(
            "Upload an .eml file",
            type=["eml"],
            label_visibility="collapsed",
        )

sample_col1, sample_col2, sample_col3 = st.columns(3)

with sample_col1:
    if st.button("Load Phishing Sample"):
        st.session_state["sample_email"] = (
            "From: security@paypa1-alert.xyz\n"
            "Reply-To: harvest@evil.tk\n"
            "Subject: URGENT: Your Account Has Been Compromised!\n"
            "To: victim@example.com\n\n"
            "Dear Valued Customer,\n\n"
            "URGENT ACTION REQUIRED! We detected suspicious activity on your PayPal account. "
            "Your account will be permanently suspended within 24 hours unless you verify your identity immediately.\n\n"
            "Click here to verify: http://bit.ly/paypal-verify-now\n"
            "Or visit our secure portal: http://192.168.0.1/paypal/login\n\n"
            "You MUST provide:\n"
            "- Username and password\n"
            "- Credit card number and CVV\n"
            "- Social Security Number\n"
            "- Date of birth\n\n"
            "Failure to comply within 24 hours will result in legal action and account termination.\n\n"
            "PayPal Security Team"
        )

with sample_col2:
    if st.button("Load Suspicious Sample"):
        st.session_state["sample_email"] = (
            "From: newsletter@deals-offers.com\n"
            "Subject: Exclusive offer just for you!\n\n"
            "Hi there,\n\n"
            "Congratulations! You have been selected for an exclusive offer. "
            "Get 90% off your next purchase. Limited time only!\n\n"
            "Click here to claim: http://tinyurl.com/claim-offer-now\n\n"
            "This offer expires soon. Act now!\n\n"
            "Best regards,\nThe Offers Team"
        )

with sample_col3:
    if st.button("Load Legitimate Sample"):
        st.session_state["sample_email"] = (
            "From: hr@company.com\n"
            "Reply-To: hr@company.com\n"
            "Subject: Interview Confirmation - Software Engineer Role\n"
            "Authentication-Results: spf=pass dkim=pass dmarc=pass\n\n"
            "Hi David,\n\n"
            "Thank you for your application to the Software Engineer position at Company Ltd.\n\n"
            "We'd like to invite you for an interview on Thursday 22 May at 2:00 PM GMT. "
            "The interview will be conducted via Google Meet.\n\n"
            "Please confirm your attendance by replying to this email.\n\n"
            "Best regards,\nSarah Johnson\nHR Manager, Company Ltd\nhr@company.com"
        )

if "sample_email" in st.session_state:
    email_text = st.session_state["sample_email"]

# ── Analyse button ────────────────────────────────────────────────────────────

st.markdown("")
run_analysis = st.button("Analyse Email", type="primary")

# ── Analysis pipeline ─────────────────────────────────────────────────────────

if run_analysis:
    raw_email = ""

    if uploaded_file is not None:
        parsed_eml = parse_eml_bytes(uploaded_file.read())
        raw_email = parsed_eml.get("raw_string", "")
        email_subject = parsed_eml.get("subject", "")
    elif email_text and email_text.strip():
        raw_email = email_text.strip()
        parsed_eml = parse_eml_string(raw_email)
        email_subject = parsed_eml.get("subject", "")
    else:
        st.warning("Please paste email content or upload a .eml file.")
        st.stop()

    with st.spinner("Running multi-layer threat analysis..."):
        body_text = extract_plain_text(raw_email)
        content_features = extract_content_features(raw_email)
        header_result = parse_headers(raw_email)
        urls = extract_urls(raw_email)
        content_features["url_mismatches"] = detect_url_mismatches(raw_email)

        if analyse_urls_flag and urls:
            url_results = analyse_urls(urls, timeout=url_timeout)
        else:
            url_results = [
                {
                    "url": u,
                    "domain": u.split("/")[2] if "://" in u else u,
                    "registered_domain": "",
                    "is_shortened": any(s in u for s in ["bit.ly", "tinyurl", "t.co", "goo.gl", "ow.ly"]),
                    "is_ip_based": bool(__import__("re").match(r"https?://(\d{1,3}\.){3}\d{1,3}", u)),
                    "has_suspicious_tld": any(t in u.lower() for t in [".xyz", ".tk", ".gq", ".ml", ".buzz", ".loan"]),
                    "ssl_valid": u.startswith("https://"),
                    "suspicious_chars": "@" in u.split("/")[2] if "://" in u else False,
                    "excessive_subdomains": False,
                    "risk_flags": [],
                    "risk_count": 0,
                }
                for u in urls
            ]
            # Populate risk flags for offline mode
            for r in url_results:
                if r["is_shortened"]:
                    r["risk_flags"].append("Shortened URL — real destination hidden")
                if r["is_ip_based"]:
                    r["risk_flags"].append("IP address used instead of domain name")
                if r["has_suspicious_tld"]:
                    r["risk_flags"].append("Suspicious TLD detected")
                if not r["ssl_valid"]:
                    r["risk_flags"].append("No HTTPS")
                r["risk_count"] = len(r["risk_flags"])

        ml_result = predict(body_text)
        risk = compute_risk_score(
            content_features, url_results, header_result,
            ml_result.phishing_probability, ml_result.model_available
        )

    # ── Results ───────────────────────────────────────────────────────────────

    st.markdown("---")
    st.markdown("## Analysis Results")

    # Verdict + gauge
    res_col1, res_col2 = st.columns([1, 2])

    with res_col1:
        css_class = f"verdict-{risk.verdict.lower()}"
        st.markdown(f"""
        <div class="verdict-card {css_class}">
            <div style="font-size:3rem;">{'🔴' if risk.verdict == 'Phishing' else '🟡' if risk.verdict == 'Suspicious' else '🟢'}</div>
            <div style="font-size:1.5rem; margin-top:0.5rem;">{risk.verdict}</div>
            <div style="font-size:3.5rem; font-weight:800;">{risk.score}<span style="font-size:1.2rem;">/100</span></div>
            <div style="font-size:0.85rem; opacity:0.8;">Risk Score</div>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("")
        c1, c2 = st.columns(2)
        c1.markdown(f"""<div class="metric-box"><div class="val">{len(risk.breakdown)}</div><div class="lbl">Indicators</div></div>""", unsafe_allow_html=True)
        c2.markdown(f"""<div class="metric-box"><div class="val">{len(urls)}</div><div class="lbl">URLs Found</div></div>""", unsafe_allow_html=True)

    with res_col2:
        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=risk.score,
            number={"suffix": "/100", "font": {"size": 28, "color": "#1e293b"}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#64748b"},
                "bar": {"color": "#dc2626" if risk.score > 60 else "#d97706" if risk.score > 30 else "#16a34a",
                        "thickness": 0.25},
                "bgcolor": "white",
                "borderwidth": 0,
                "steps": [
                    {"range": [0, 30], "color": "#dcfce7"},
                    {"range": [30, 60], "color": "#fef9c3"},
                    {"range": [60, 100], "color": "#fee2e2"},
                ],
                "threshold": {
                    "line": {"color": "#1e293b", "width": 3},
                    "thickness": 0.75,
                    "value": risk.score,
                },
            },
            title={"text": "Threat Level", "font": {"size": 14, "color": "#64748b"}},
        ))
        fig.update_layout(
            height=260,
            margin=dict(l=20, r=20, t=40, b=20),
            paper_bgcolor="white",
            font={"family": "Inter"},
        )
        st.plotly_chart(fig, use_container_width=True)

    # Triggered indicators
    st.markdown("### Triggered Indicators")
    if risk.breakdown:
        for item in risk.breakdown:
            icon = "🔴" if item["weight"] >= 12 else "🟡" if item["weight"] >= 8 else "⚪"
            st.markdown(f"""
            <div class="indicator-card">
                {icon} <b>{item['indicator']}</b> &nbsp;<span style="color:#64748b;font-size:0.82rem;">(+{item['weight']} pts)</span>
                <div style="color:#64748b; margin-top:0.25rem;">{item['detail']}</div>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.success("No threat indicators triggered.")

    # Tabs for detailed breakdown
    st.markdown("### Detailed Analysis")
    tab_header, tab_content, tab_urls, tab_ml = st.tabs(
        ["Email Headers", "Content Analysis", "URL Analysis", "ML Classifier"]
    )

    with tab_header:
        col_h1, col_h2 = st.columns(2)
        with col_h1:
            st.markdown("**Authentication Results**")
            auth_df = pd.DataFrame([
                {"Check": "SPF", "Result": header_result.get("spf", "unknown").upper()},
                {"Check": "DKIM", "Result": header_result.get("dkim", "unknown").upper()},
                {"Check": "DMARC", "Result": header_result.get("dmarc", "unknown").upper()},
            ])
            st.dataframe(auth_df, hide_index=True, use_container_width=True)

        with col_h2:
            st.markdown("**Sender Information**")
            sender_df = pd.DataFrame([
                {"Field": "From", "Value": header_result.get("from", "N/A")},
                {"Field": "Reply-To", "Value": header_result.get("reply_to", "N/A") or "N/A"},
                {"Field": "Return-Path", "Value": header_result.get("return_path", "N/A") or "N/A"},
                {"Field": "Sender Mismatch", "Value": "Yes" if header_result.get("sender_mismatch") else "No"},
            ])
            st.dataframe(sender_df, hide_index=True, use_container_width=True)

        if header_result.get("flags"):
            st.markdown("**Header Flags**")
            for flag in header_result["flags"]:
                st.warning(flag)

    with tab_content:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Word Count", content_features.get("word_count", 0))
        c2.metric("Exclamation Marks", content_features.get("exclamation_count", 0))
        c3.metric("Caps Ratio", f"{content_features.get('caps_ratio', 0):.1%}")
        c4.metric("Spelling Issues", content_features.get("spelling_errors", 0))

        if content_features.get("urgent_phrases"):
            with st.expander(f"Urgent language ({len(content_features['urgent_phrases'])} phrases)"):
                st.write(", ".join(f'`{p}`' for p in content_features["urgent_phrases"]))
        if content_features.get("credential_phrases"):
            with st.expander(f"Credential requests ({len(content_features['credential_phrases'])} phrases)"):
                st.write(", ".join(f'`{p}`' for p in content_features["credential_phrases"]))
        if content_features.get("threat_phrases"):
            with st.expander(f"Threat language ({len(content_features['threat_phrases'])} phrases)"):
                st.write(", ".join(f'`{p}`' for p in content_features["threat_phrases"]))
        if content_features.get("suspicious_keywords"):
            with st.expander(f"Suspicious keywords ({len(content_features['suspicious_keywords'])} found)"):
                st.write(", ".join(f'`{p}`' for p in content_features["suspicious_keywords"]))
        if content_features.get("url_mismatches"):
            with st.expander(f"URL display/href mismatches ({len(content_features['url_mismatches'])})"):
                mismatch_df = pd.DataFrame(content_features["url_mismatches"])
                st.dataframe(mismatch_df, hide_index=True, use_container_width=True)

    with tab_urls:
        if not urls:
            st.info("No URLs found in this email.")
        else:
            if not analyse_urls_flag:
                st.info("Live URL analysis is disabled. Enable it in the sidebar to fetch SSL and redirect data.")

            url_df = pd.DataFrame(url_results)
            display_cols = [c for c in ["url", "domain", "is_shortened", "is_ip_based",
                                         "has_suspicious_tld", "ssl_valid", "risk_count"] if c in url_df.columns]
            st.dataframe(url_df[display_cols], hide_index=True, use_container_width=True)

            risky = [u for u in url_results if u.get("risk_count", 0) > 0]
            if risky:
                st.markdown("**Flagged URLs**")
                for u in risky:
                    with st.expander(u["url"][:80]):
                        for flag in u.get("risk_flags", []):
                            st.warning(flag)

    with tab_ml:
        if ml_result.model_available:
            st.markdown("**Model Prediction**")
            pred_col1, pred_col2, pred_col3 = st.columns(3)
            pred_col1.metric("Prediction", ml_result.prediction.title())
            pred_col2.metric("Phishing Probability", f"{ml_result.phishing_probability:.1%}")
            pred_col3.metric("Confidence", f"{ml_result.confidence:.1%}")

            bar_fig = go.Figure(go.Bar(
                x=["Legitimate", "Phishing"],
                y=[ml_result.legitimate_probability, ml_result.phishing_probability],
                marker_color=["#16a34a", "#dc2626"],
                text=[f"{ml_result.legitimate_probability:.1%}", f"{ml_result.phishing_probability:.1%}"],
                textposition="outside",
            ))
            bar_fig.update_layout(
                title="Classification Probabilities",
                yaxis_range=[0, 1.1],
                yaxis_tickformat=".0%",
                height=300,
                margin=dict(t=40, b=20),
                paper_bgcolor="white",
                plot_bgcolor="white",
                font={"family": "Inter"},
            )
            st.plotly_chart(bar_fig, use_container_width=True)
        else:
            st.warning(
                "ML model not found. Run `python train_model.py` from the project root "
                "to train and save the model. The risk score is computed from heuristics only."
            )

    # Reports
    st.markdown("---")
    st.markdown("### Download Reports")
    rep_col1, rep_col2 = st.columns(2)

    with rep_col1:
        pdf_bytes = generate_pdf_report(
            risk, content_features, url_results, header_result, ml_result,
            email_subject=email_subject if 'email_subject' in dir() else "",
        )
        st.download_button(
            "Download PDF Report",
            data=pdf_bytes,
            file_name="phishing_analysis_report.pdf",
            mime="application/pdf",
        )

    with rep_col2:
        csv_str = generate_csv_report(risk, url_results, header_result, ml_result)
        st.download_button(
            "Download CSV Report",
            data=csv_str,
            file_name="phishing_analysis_report.csv",
            mime="text/csv",
        )

# ── Landing state ─────────────────────────────────────────────────────────────

else:
    st.markdown("""
    <div style="text-align:center; padding: 3rem; color: #94a3b8;">
        <div style="font-size: 4rem;">🛡️</div>
        <div style="font-size: 1.1rem; margin-top: 1rem;">
            Paste an email above or load a sample, then click <b>Analyse Email</b>.
        </div>
        <div style="font-size: 0.875rem; margin-top: 0.5rem;">
            Supports plain text, HTML email, and .eml file uploads.
        </div>
    </div>
    """, unsafe_allow_html=True)
