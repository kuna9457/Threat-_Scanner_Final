import streamlit as st
import requests
import pandas as pd
import os
import sys
import json
import io
from datetime import datetime

# Ensure local modules can be loaded
_front_dir = os.path.dirname(os.path.abspath(__file__))
if _front_dir not in sys.path:
    sys.path.insert(0, _front_dir)
import ipat_service
import url_classifier_service

st.set_page_config(
    page_title="ICICI Bank — Cyber Threat Intelligence Platform",
    page_icon="🏦",
    layout="wide",
)

# ── ICICI Bank Color Palette ──────────────────────────────────────────────────
# Primary  : #F37224  (ICICI Orange)
# Secondary: #1C3E73  (ICICI Navy)
# Accent   : #E8300B  (ICICI Red)
# BG       : #F7F8FA  (Light official background)

ICICI_ORANGE = "#F37224"
ICICI_NAVY   = "#1C3E73"
ICICI_RED    = "#E8300B"
ICICI_LIGHT  = "#FFF3EB"
ICICI_LOGO   = "https://www.icicibank.com/content/dam/icicibank/india/managed-assets/images/icici-bank-logo.png"

st.markdown(f"""
<style>
    /* ── Google Font ────────────────────────────────────────────────────── */
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');

    /* ── Root overrides ─────────────────────────────────────────────────── */
    html, body, [class*="css"] {{ font-family: 'Inter', sans-serif !important; }}
    .stApp {{ background-color: #F7F8FA !important; }}
    .main .block-container {{ padding-top: 0.5rem; max-width: 1200px; }}

    /* ── Sidebar ─────────────────────────────────────────────────────────── */
    [data-testid="stSidebar"] {{
        background: linear-gradient(180deg, {ICICI_NAVY} 0%, #142d5a 100%) !important;
    }}
    [data-testid="stSidebar"] * {{ color: #FFFFFF !important; }}
    [data-testid="stSidebar"] .stRadio label {{ color: #CBD5E1 !important; }}
    [data-testid="stSidebar"] .stRadio label:hover {{ color: {ICICI_ORANGE} !important; }}
    [data-testid="stSidebar"] input {{ background: rgba(255,255,255,0.1) !important; color: white !important; border: 1px solid rgba(255,255,255,0.2) !important; }}
    [data-testid="stSidebar"] hr {{ border-color: rgba(255,255,255,0.2) !important; }}

    /* ── Page Header Banner ──────────────────────────────────────────────── */
    .icici-header {{
        background: linear-gradient(135deg, {ICICI_NAVY} 0%, #2a5298 100%);
        padding: 18px 28px;
        border-radius: 14px;
        margin-bottom: 20px;
        display: flex;
        align-items: center;
        gap: 22px;
        box-shadow: 0 4px 20px rgba(28,62,115,0.25);
        border-left: 6px solid {ICICI_ORANGE};
    }}
    .icici-header-text {{ flex: 1; }}
    .icici-header-text h1 {{
        color: #FFFFFF !important;
        font-size: 1.45rem !important;
        font-weight: 800 !important;
        margin: 0 0 4px 0 !important;
        letter-spacing: 0.3px;
    }}
    .icici-header-text p {{
        color: rgba(255,255,255,0.75) !important;
        font-size: 0.82rem !important;
        margin: 0 !important;
    }}
    .icici-dept-tag {{
        background: {ICICI_ORANGE};
        color: #FFFFFF !important;
        font-size: 0.72rem;
        font-weight: 700;
        padding: 4px 12px;
        border-radius: 20px;
        letter-spacing: 0.5px;
        text-transform: uppercase;
        white-space: nowrap;
    }}

    /* ── Metric Cards ────────────────────────────────────────────────────── */
    div[data-testid="metric-container"] {{
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 12px;
        padding: 16px 20px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.06);
        border-top: 3px solid {ICICI_ORANGE};
    }}
    div[data-testid="metric-container"] label {{
        color: #64748B !important;
        font-size: 0.78rem !important;
        font-weight: 600 !important;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }}
    div[data-testid="metric-container"] [data-testid="metric-value"] {{
        color: {ICICI_NAVY} !important;
        font-size: 1.6rem !important;
        font-weight: 800 !important;
    }}

    /* ── Verdict Badges ──────────────────────────────────────────────────── */
    .badge {{
        display: inline-block; padding: 6px 20px;
        border-radius: 20px; font-weight: 700;
        font-size: 0.95rem; letter-spacing: 0.5px;
    }}
    .badge-allow  {{ background: #ECFDF5; color: #065F46; border: 1.5px solid #059669; }}
    .badge-review {{ background: #FFFBEB; color: #92400E; border: 1.5px solid #D97706; }}
    .badge-block  {{ background: #FEF2F2; color: #991B1B; border: 1.5px solid {ICICI_RED}; }}
    .badge-no-risk {{ background: #ECFDF5; color: #065F46; border: 1.5px solid #059669; }}
    .badge-low     {{ background: #EFF6FF; color: #1D4ED8; border: 1.5px solid #2563EB; }}
    .badge-medium  {{ background: #FFFBEB; color: #92400E; border: 1.5px solid #D97706; }}
    .badge-high    {{ background: #FEF2F2; color: #991B1B; border: 1.5px solid {ICICI_RED}; }}
    .badge-unknown {{ background: #F1F5F9; color: #475569; border: 1.5px solid #94A3B8; }}

    /* ── Section Heading Cards ───────────────────────────────────────────── */
    .section-card {{
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 14px;
        padding: 22px 26px;
        margin: 14px 0;
        box-shadow: 0 2px 10px rgba(0,0,0,0.05);
    }}
    .section-card h3, .section-card h4 {{
        color: {ICICI_NAVY} !important;
        font-weight: 700 !important;
    }}

    /* ── Grade Badges ────────────────────────────────────────────────────── */
    .grade-badge {{
        display: inline-block; padding: 8px 22px;
        border-radius: 10px; font-weight: 800; font-size: 1.8rem;
    }}
    .grade-a {{ background: #ECFDF5; color: #065F46; border: 2px solid #059669; }}
    .grade-b {{ background: #F0FDF4; color: #166534; border: 2px solid #16A34A; }}
    .grade-c {{ background: #FFFBEB; color: #92400E; border: 2px solid #D97706; }}
    .grade-d {{ background: #FFF7ED; color: #9A3412; border: 2px solid #EA580C; }}
    .grade-f {{ background: #FEF2F2; color: #991B1B; border: 2px solid {ICICI_RED}; }}

    /* ── Category Colors ─────────────────────────────────────────────────── */
    .cat-malicious  {{ color: {ICICI_RED}; font-weight: 600; }}
    .cat-suspicious {{ color: #D97706; font-weight: 600; }}
    .cat-harmless   {{ color: #059669; }}
    .cat-undetected {{ color: #94A3B8; }}

    /* ── Dividers ────────────────────────────────────────────────────────── */
    .section-divider {{
        border-top: 1px solid #E2E8F0;
        margin: 1.5rem 0;
    }}

    /* ── Email Qualification Banners ─────────────────────────────────────── */
    .email-qualify-banner {{
        padding: 16px 28px; border-radius: 12px; margin: 18px 0;
        text-align: center; font-size: 1.1rem; font-weight: 800; letter-spacing: 1px;
    }}
    .email-qualify-pass  {{ background: #ECFDF5; color: #065F46; border: 2px solid #059669; }}
    .email-qualify-fail  {{ background: #FEF2F2; color: #991B1B; border: 2px solid {ICICI_RED}; }}
    .email-qualify-warn  {{ background: #FFFBEB; color: #92400E; border: 2px solid #D97706; }}

    /* ── SPF / DMARC / DKIM Policy Badges ───────────────────────────────── */
    .spf-badge, .dmarc-badge, .dkim-badge {{
        display: inline-block; padding: 4px 14px; border-radius: 8px;
        font-weight: 700; font-size: 0.9rem; margin-left: 8px;
    }}
    .policy-hard   {{ background:#ECFDF5; color:#065F46; border:1px solid #059669; }}
    .policy-soft   {{ background:#F0FDF4; color:#166534; border:1px solid #16A34A; }}
    .policy-none   {{ background:#FFFBEB; color:#92400E; border:1px solid #D97706; }}
    .policy-miss   {{ background:#FEF2F2; color:#991B1B; border:1px solid {ICICI_RED}; }}
    .policy-reject {{ background:#ECFDF5; color:#065F46; border:1px solid #059669; }}
    .policy-quar   {{ background:#F0FDF4; color:#166534; border:1px solid #16A34A; }}

    /* ── Check Cards ─────────────────────────────────────────────────────── */
    .check-card {{
        background: #FFFFFF; border: 1px solid #E2E8F0;
        border-radius: 12px; padding: 18px 22px; margin-bottom: 14px;
        box-shadow: 0 1px 4px rgba(0,0,0,0.04);
    }}
    .check-title {{ font-size: 1rem; font-weight: 700; color: {ICICI_NAVY}; margin-bottom: 6px; }}
    .amber-notice {{
        background: #FFFBEB; border: 1px solid #D97706;
        border-radius: 10px; padding: 12px 18px; color: #92400E;
        font-size: 0.93rem; margin-top: 8px;
    }}

    /* ── Security Pass/Fail ──────────────────────────────────────────────── */
    .security-pass {{ color: #059669; }} 
    .security-fail {{ color: {ICICI_RED}; }}
    .security-warn {{ color: #D97706; }}

    /* ── Headings ────────────────────────────────────────────────────────── */
    h1, h2, h3 {{ color: {ICICI_NAVY} !important; }}
    h4, h5 {{ color: #334155 !important; }}

    /* ── Buttons ─────────────────────────────────────────────────────────── */
    .stButton > button {{
        background: linear-gradient(135deg, {ICICI_ORANGE}, #e05f0f) !important;
        color: white !important; border: none !important;
        font-weight: 700 !important; border-radius: 10px !important;
        transition: all 0.2s ease !important;
        box-shadow: 0 2px 8px rgba(243,114,36,0.35) !important;
    }}
    .stButton > button:hover {{
        transform: translateY(-1px) !important;
        box-shadow: 0 4px 14px rgba(243,114,36,0.5) !important;
    }}

    /* ── Form Submit Buttons ─────────────────────────────────────────────── */
    .stFormSubmitButton > button {{
        background: linear-gradient(135deg, {ICICI_NAVY}, #2a5298) !important;
        color: white !important; border: none !important;
        font-weight: 700 !important; border-radius: 10px !important;
        box-shadow: 0 2px 8px rgba(28,62,115,0.35) !important;
    }}

    /* ── Footer ──────────────────────────────────────────────────────────── */
    .icici-footer {{
        background: {ICICI_NAVY};
        color: rgba(255,255,255,0.7);
        font-size: 0.72rem;
        padding: 14px 24px;
        border-radius: 10px;
        text-align: center;
        margin-top: 30px;
        letter-spacing: 0.3px;
    }}
    .icici-footer span {{ color: {ICICI_ORANGE}; font-weight: 700; }}

    /* ── Tabs ────────────────────────────────────────────────────────────── */
    .stTabs [data-baseweb="tab"] {{
        color: #64748B !important; font-weight: 600;
    }}
    .stTabs [aria-selected="true"] {{
        color: {ICICI_NAVY} !important; border-bottom-color: {ICICI_ORANGE} !important;
    }}

    /* ── Download Buttons ────────────────────────────────────────────────── */
    .stDownloadButton > button {{
        background: #FFFFFF !important; color: {ICICI_NAVY} !important;
        border: 2px solid {ICICI_NAVY} !important;
        font-weight: 600 !important; border-radius: 10px !important;
    }}
    .stDownloadButton > button:hover {{
        background: {ICICI_NAVY} !important; color: white !important;
    }}

    /* ── Confidential Banner ─────────────────────────────────────────────── */
    .confidential-banner {{
        background: linear-gradient(90deg, {ICICI_ORANGE}22, {ICICI_ORANGE}11);
        border: 1px solid {ICICI_ORANGE}66;
        border-left: 4px solid {ICICI_ORANGE};
        border-radius: 8px;
        padding: 8px 16px;
        font-size: 0.78rem;
        font-weight: 700;
        color: #92400E;
        text-transform: uppercase;
        letter-spacing: 0.8px;
        margin-bottom: 16px;
    }}

    /* ── Dataframe header ────────────────────────────────────────────────── */
    [data-testid="stDataFrame"] thead th {{
        background: {ICICI_NAVY} !important;
        color: white !important;
    }}
</style>
""", unsafe_allow_html=True)


# ── ICICI Header Component ────────────────────────────────────────────────────
def render_icici_header(page_subtitle: str = "Cyber Threat Intelligence Platform"):
    st.markdown(f"""
    <div class="icici-header">
        <div class="icici-header-text">
            <h1>ICICI Bank &mdash; {page_subtitle}</h1>
            <p>Information Security Group &nbsp;&bull;&nbsp; Cyber Risk &amp; Intelligence Unit</p>
        </div>
        <div class="icici-dept-tag">🔒 Internal Use Only</div>
    </div>
    <div class="confidential-banner">
        🔐 &nbsp; STRICTLY CONFIDENTIAL — FOR AUTHORISED ICICI BANK PERSONNEL ONLY
    </div>
    """, unsafe_allow_html=True)


# ── ICICI Footer ──────────────────────────────────────────────────────────────
def render_icici_footer():
    now = datetime.now().strftime("%d %B %Y, %I:%M %p IST")
    st.markdown(f"""
    <div class="icici-footer">
        <span>ICICI Bank Limited</span> &nbsp;|&nbsp; Information Security Group &nbsp;|&nbsp;
        Cyber Risk &amp; Intelligence Unit &nbsp;|&nbsp; Confidential &mdash; For Internal Use Only<br>
        <span style="color:rgba(255,255,255,0.4); font-size:0.68rem;">
            Report generated on {now} &nbsp;&bull;&nbsp; Powered by VirusTotal · SSL Labs · URLScan · AbuseIPDB
        </span>
    </div>
    """, unsafe_allow_html=True)


# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown(f"""
    <div style="text-align:center; padding:12px 0 8px 0;">
        <div style="color:{ICICI_ORANGE}; font-weight:800; font-size:1.35rem; letter-spacing:0.8px;">
            ICICI Bank
        </div>
        <div style="color:rgba(255,255,255,0.7); font-size:0.75rem; letter-spacing:0.4px; margin-top:2px;">
            Information Security Group
        </div>
    </div>
    <hr style="border-color:rgba(255,255,255,0.15); margin: 10px 0;">
    """, unsafe_allow_html=True)

    st.markdown("### 🧭 Navigation")
    app_mode = st.radio(
        "Select Module",
        [
            "Threat Scanner",
            "API vs Web URL Classifier",
            "Enterprise Risk Assessment",
            "Email Assessment",
            "IPAT Exception",
        ]
    )
    st.markdown("---")
    st.markdown("### ⚙️ Settings")
    try:
        _secret_api = st.secrets.get("BACKEND_API_URL")
    except Exception:
        _secret_api = None
    default_api = _secret_api or os.getenv("BACKEND_API_URL") or "http://localhost:8001/api/v1"
    api_url = st.text_input("Backend API URL", value=default_api)
    st.info("Ensure the ICICI Bank backend service is running.")
    st.markdown("---")
    st.markdown("**Intelligence Sources**")
    st.markdown(
        "- 🔬 VirusTotal (90+ engines)\n"
        "- 🔍 WHOIS / Domain Age\n"
        "- 🛡️ Google Safe Browsing\n"
        "- 🌐 URLScan.io\n"
        "- 🚫 AbuseIPDB\n"
        "- 🔒 SSL Labs (Qualys)\n"
        "- 📧 MX / DNS Analysis"
    )
    st.markdown("---")
    st.markdown(
        f"<div style='color:rgba(255,255,255,0.4); font-size:0.68rem; text-align:center;'>"
        f"ICICI Bank Ltd. &copy; {datetime.now().year}<br>For Authorised Personnel Only</div>",
        unsafe_allow_html=True
    )


# ══════════════════════════════════════════════════════════════════════════════
# ENTERPRISE RISK ASSESSMENT PAGE
# ══════════════════════════════════════════════════════════════════════════════
if app_mode == "Enterprise Risk Assessment":
    render_icici_header("Enterprise Risk Exception Assessment")

    st.markdown(
        "<p style='color:#64748B; margin-top:-10px;'>"
        "Assess security risk for requested URL exceptions and generate a formal enterprise risk report "
        "in accordance with ICICI Bank Information Security Policy.</p>",
        unsafe_allow_html=True
    )
    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

    with st.form("risk_assessment_form"):
        assess_url = st.text_input(
            "🌐 URL to Assess", placeholder="https://example.com",
            help="Enter the full URL requiring exception approval"
        )

        req_col, ctrl_col = st.columns(2)

        with req_col:
            st.markdown(f"#### <span style='color:{ICICI_ORANGE}'>📝 Exception Requests</span>", unsafe_allow_html=True)
            req_opts = [
                "Allow Upload", "Allow Download", "Disable SSL Inspection",
                "Sandbox Bypass", "Remove Browser Isolation", "Allow External Sharing",
                "Allow Executable Download", "Allow Remote Access Tool", "Allow Browser Extension"
            ]
            selected_reqs = []
            for opt in req_opts:
                if st.checkbox(opt, key=f"req_{opt}"):
                    selected_reqs.append(opt)

            st.markdown(f"#### <span style='color:{ICICI_ORANGE}'>💬 Business Justification</span>", unsafe_allow_html=True)
            business_justification = st.text_area(
                "Why is this access required?", height=100,
                placeholder="Provide a clear business rationale for the security exception..."
            )

        with ctrl_col:
            st.markdown(f"#### <span style='color:{ICICI_ORANGE}'>🛡️ Existing Security Controls</span>", unsafe_allow_html=True)
            ctrl_opts = [
                "Endpoint AV", "EDR", "DLP", "CASB", "MFA", "Logging Enabled",
                "SIEM Monitoring", "DNS Security", "File Type Restriction",
                "URL Filtering", "SSL Inspection"
            ]
            selected_ctrls = []
            for opt in ctrl_opts:
                if st.checkbox(opt, key=f"ctrl_{opt}"):
                    selected_ctrls.append(opt)

        submit_risk = st.form_submit_button("📊 Generate Risk Assessment Report", width='stretch')

    if submit_risk:
        if not assess_url:
            st.error("Please enter a URL to assess.")
        elif not selected_reqs:
            st.error("Please select at least one Exception Request.")
        elif not business_justification:
            st.error("Please provide a business justification.")
        else:
            with st.spinner("Performing threat intelligence analysis and risk scoring…"):
                payload = {
                    "url": assess_url,
                    "request_types": selected_reqs,
                    "business_justification": business_justification,
                    "existing_controls": selected_ctrls
                }
                try:
                    resp = requests.post(f"{api_url}/assess-risk", json=payload, timeout=300)
                    resp.raise_for_status()
                    data = resp.json()

                    st.success("✅ Assessment Complete — Report Generated Successfully")

                    # Report Header
                    ref_no = f"ICICI-CIT-{datetime.now().strftime('%Y%m%d')}-{abs(hash(assess_url)) % 9000 + 1000}"
                    st.markdown(f"""
                    <div style="background:#FFFFFF; border:1px solid #E2E8F0; border-radius:14px; padding:20px 26px; margin:16px 0; box-shadow:0 2px 10px rgba(0,0,0,0.06);">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <div>
                                <div style="color:{ICICI_NAVY}; font-weight:800; font-size:1.15rem;">📋 Risk Assessment Report</div>
                                <div style="color:#64748B; font-size:0.8rem; margin-top:4px;">
                                    Reference: <b>{ref_no}</b> &nbsp;|&nbsp; 
                                    Generated: <b>{datetime.now().strftime('%d %b %Y, %I:%M %p IST')}</b>
                                </div>
                            </div>
                            <div style="background:{ICICI_ORANGE}; color:white; padding:8px 18px; border-radius:20px; font-size:0.75rem; font-weight:700; text-transform:uppercase;">
                                Official Assessment
                            </div>
                        </div>
                        <hr style="border-color:#E2E8F0; margin:14px 0 10px 0;">
                        <div style="color:#64748B; font-size:0.82rem;">
                            <b style="color:{ICICI_NAVY};">URL Under Assessment:</b> {assess_url}<br>
                            <b style="color:{ICICI_NAVY};">Business Justification:</b> {business_justification}
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                    # Risk Scores
                    st.markdown(f"#### <span style='color:{ICICI_NAVY}'>📊 Risk Assessment Results</span>", unsafe_allow_html=True)
                    c1, c2 = st.columns(2)
                    c1.metric("Inherent Risk Score", f"{data['inherent_risk_score']} / 100",
                              data['inherent_risk_classification'], delta_color="inverse")
                    c2.metric("Residual Risk Score", f"{data['residual_risk_score']} / 100",
                              data['residual_risk_classification'], delta_color="inverse")

                    st.markdown("---")
                    st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🛡️ Applied Compensating Controls</span>", unsafe_allow_html=True)
                    if data['applied_controls']:
                        for ac in data['applied_controls']:
                            st.markdown(
                                f"- **{ac['control']}** — reduces risk by `{ac['risk_reduction']}` points"
                            )
                    else:
                        st.info("No mapped compensating controls selected.")

                    st.markdown("---")
                    rc1, rc2 = st.columns(2)
                    with rc1:
                        st.markdown(f"#### <span style='color:{ICICI_RED}'>🚨 Threat Analysis</span>", unsafe_allow_html=True)
                        for t in data['threat_analysis']:
                            st.markdown(f"- {t}")
                    with rc2:
                        st.markdown(f"#### <span style='color:{ICICI_NAVY}'>💡 Mitigation Controls</span>", unsafe_allow_html=True)
                        for s in data['suggested_mitigation_controls']:
                            st.markdown(f"- {s}")

                    st.markdown("---")
                    st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🎯 Final Recommendation</span>", unsafe_allow_html=True)
                    rec = data['final_recommendation']
                    if "ALLOW" in rec and "BLOCK" not in rec:
                        rec_bg = "#ECFDF5"; rec_border = "#059669"; rec_text = "#065F46"
                    elif "COMPENSATING" in rec:
                        rec_bg = "#FFFBEB"; rec_border = "#D97706"; rec_text = "#92400E"
                    else:
                        rec_bg = "#FEF2F2"; rec_border = ICICI_RED; rec_text = "#991B1B"

                    st.markdown(
                        f"<div style='text-align:center; padding:22px; border-radius:12px; "
                        f"border:2px solid {rec_border}; background:{rec_bg}; margin:10px 0;'>"
                        f"<h2 style='color:{rec_text}; margin:0; font-size:1.5rem;'>{rec}</h2>"
                        f"<p style='color:{rec_text}; opacity:0.7; font-size:0.8rem; margin:8px 0 0 0;'>"
                        f"ICICI Bank Information Security Group — {datetime.now().strftime('%d %B %Y')}</p>"
                        f"</div>",
                        unsafe_allow_html=True
                    )

                except Exception as e:
                    st.error(f"❌ Assessment Failed: {e}")

    render_icici_footer()
    st.stop()


# ══════════════════════════════════════════════════════════════════════════════
# EMAIL ASSESSMENT PAGE
# ══════════════════════════════════════════════════════════════════════════════
if app_mode == "Email Assessment":
    render_icici_header("Email Security Posture Validator")
    st.markdown(
        "<p style='color:#64748B; margin-top:-10px;'>"
        "Validate <b>SPF</b>, <b>DKIM</b>, and <b>DMARC</b> records for any domain against the "
        "<b>Section 7 Qualification Standard</b> for automated counterparty whitelisting.</p>",
        unsafe_allow_html=True
    )
    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

    def _spf_badge(policy: str) -> str:
        cls = {"-all": "policy-hard", "~all": "policy-soft",
               "+all": "policy-miss", "?all": "policy-none",
               "missing": "policy-miss", "none": "policy-none"}.get(policy, "policy-none")
        return f"<span class='spf-badge {cls}'>{policy}</span>"

    def _dmarc_badge(policy: str) -> str:
        cls = {"reject": "policy-reject", "quarantine": "policy-quar",
               "none": "policy-none", "missing": "policy-miss"}.get(policy, "policy-none")
        return f"<span class='dmarc-badge {cls}'>{policy}</span>"

    def _check_icon(passed: bool, warn: bool = False) -> str:
        if passed: return "✅"
        if warn:   return "⚠️"
        return "❌"

    def _render_email_result(data: dict):
        domain_label = data.get("domain", "Unknown")
        meets = data.get("meets_qualification", False)
        spf   = data.get("spf", {})
        dmarc = data.get("dmarc", {})
        dkim  = data.get("dkim", {})
        header_parse = data.get("header_parse")

        if meets:
            banner_cls = "email-qualify-pass"
            banner_txt = "✅ PASSED — QUALIFIES FOR WHITELISTING"
        elif not spf.get("pass") and not dmarc.get("pass"):
            banner_cls = "email-qualify-fail"
            banner_txt = "❌ ACTION REQUIRED — SPF & DMARC POLICIES FAIL SECTION 7"
        elif not dkim.get("pass"):
            banner_cls = "email-qualify-warn"
            banner_txt = "⚠️ REVIEW REQUIRED — DKIM NOT VERIFIED"
        else:
            banner_cls = "email-qualify-fail"
            banner_txt = "❌ ACTION REQUIRED — DOES NOT MEET SECTION 7 CRITERIA"

        st.markdown(
            f"<div class='email-qualify-banner {banner_cls}'>{banner_txt}</div>",
            unsafe_allow_html=True,
        )

        m1, m2, m3 = st.columns(3)
        m1.metric("SPF",   _check_icon(spf.get("pass", False))   + " " + spf.get("policy", "missing"))
        m2.metric("DMARC", _check_icon(dmarc.get("pass", False)) + " " + dmarc.get("policy", "missing"))
        m3.metric("DKIM",  _check_icon(dkim.get("pass", False), warn=True) + " " +
                  ("Found" if dkim.get("pass") else "Not found"))

        st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

        st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🔒 SPF (Sender Policy Framework)</span>", unsafe_allow_html=True)
        st.markdown(
            f"**Policy badge:** {_spf_badge(spf.get('policy', 'missing'))} &nbsp;&nbsp;"
            f"**Pass:** {'Yes ✅' if spf.get('pass') else 'No ❌'}",
            unsafe_allow_html=True,
        )
        if spf.get("record"):
            st.code(spf["record"], language="")
        else:
            st.warning("No SPF TXT record found for this domain.")
        spf_guide = {
            "-all": "✅ HARD FAIL – Strong enforcement. Qualifies.",
            "~all": "✅ SOFT FAIL – Permissive enforcement. Qualifies.",
            "+all": "❌ PERMISSIVE – Any sender allowed. Fails Section 7.",
            "?all": "❌ NEUTRAL – No policy enforced. Fails Section 7.",
            "missing": "❌ MISSING – No SPF record found. Fails Section 7.",
            "none": "❌ NO MECHANISM – Policy unknown. Fails Section 7.",
        }
        st.caption(spf_guide.get(spf.get("policy", "missing"), ""))

        st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

        st.markdown(f"#### <span style='color:{ICICI_NAVY}'>📋 DMARC (Domain-based Message Authentication)</span>", unsafe_allow_html=True)
        st.markdown(
            f"**Policy badge:** {_dmarc_badge(dmarc.get('policy', 'missing'))} &nbsp;&nbsp;"
            f"**Pass:** {'Yes ✅' if dmarc.get('pass') else 'No ❌'}",
            unsafe_allow_html=True,
        )
        if dmarc.get("record"):
            st.code(dmarc["record"], language="")
            dcol1, dcol2 = st.columns(2)
            if dmarc.get("rua"):
                dcol1.markdown(f"**Report Recipient (rua):** `{dmarc['rua']}`")
            if dmarc.get("ruf"):
                dcol2.markdown(f"**Forensic Reports (ruf):** `{dmarc['ruf']}`")
            if dmarc.get("sp"):
                st.markdown(f"**Subdomain Policy (sp):** `{dmarc['sp']}`")
            if dmarc.get("pct"):
                st.markdown(f"**PCT (applies to):** `{dmarc['pct']}%`")
        else:
            st.warning("No DMARC record found at `_dmarc.<domain>`.")
        dmarc_guide = {
            "reject":     "✅ REJECT – Unauthenticated mail is rejected. Qualifies.",
            "quarantine": "✅ QUARANTINE – Unauthenticated mail goes to spam. Qualifies.",
            "none":       "❌ NONE – Monitoring only, no enforcement. Fails Section 7.",
            "missing":    "❌ MISSING – No DMARC record found. Fails Section 7.",
        }
        st.caption(dmarc_guide.get(dmarc.get("policy", "missing"), ""))

        st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

        st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🔑 DKIM (DomainKeys Identified Mail)</span>", unsafe_allow_html=True)
        if dkim.get("pass"):
            selectors_list = dkim.get("selectors_found", [])
            st.success(f"✅ DKIM verified — selectors found: **{', '.join(selectors_list)}**")
            with st.expander("🔍 DKIM Key Records"):
                for sel, rec in dkim.get("records", {}).items():
                    st.markdown(f"**`{sel}._domainkey`**")
                    st.code(rec, language="")
        else:
            st.markdown(
                "<div class='amber-notice'>⚠️ "
                + (dkim.get("disclaimer") or "No DKIM selectors found.")
                + "</div>",
                unsafe_allow_html=True,
            )

        if header_parse and (header_parse.get("domain") or header_parse.get("selectors")):
            st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
            st.markdown(f"#### <span style='color:{ICICI_NAVY}'>📨 Extracted from Email Header</span>", unsafe_allow_html=True)
            hc1, hc2 = st.columns(2)
            hc1.markdown(f"**Signing Domain (d=):** `{header_parse.get('domain', '—')}`")
            hc2.markdown(f"**Selector(s) (s=):** `{', '.join(header_parse.get('selectors', [])) or '—'}`")

    # Input Tabs
    email_tab1, email_tab2 = st.tabs(["🔎 Single Domain", "📋 Batch Domains"])

    with email_tab1:
        with st.form("email_single_form", clear_on_submit=False):
            st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🌐 Domain to Validate</span>", unsafe_allow_html=True)
            e_domain = st.text_input(
                "Domain", placeholder="e.g. company.com",
                help="Enter the domain only — no https:// prefix needed.",
            )
            st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🔑 Custom DKIM Selectors *(optional)*</span>", unsafe_allow_html=True)
            e_selectors = st.text_input(
                "Selectors (comma-separated)", placeholder="e.g. k1, pps1, 2024mail",
                help="DKIM selectors cannot be discovered automatically if non-standard.",
            )
            with st.expander("📨 Extract from Email Header (paste raw headers)"):
                st.caption(
                    "Paste the full raw email headers here. The backend will "
                    "automatically extract the `d=` (domain) and `s=` (selector) "
                    "tags from the DKIM-Signature header."
                )
                e_raw_header = st.text_area(
                    "Raw Email Headers", height=200,
                    placeholder="Paste raw email headers here…",
                    label_visibility="collapsed",
                )
            st.markdown(f"#### <span style='color:{ICICI_NAVY}'>⚙️ DNS Resolver</span>", unsafe_allow_html=True)
            e_resolver = st.selectbox(
                "Resolver", options=["default", "google", "quad9"],
                format_func=lambda x: {
                    "default": "Default (Cloudflare 1.1.1.1)",
                    "google":  "Google (8.8.8.8)",
                    "quad9":   "Quad9 (9.9.9.9) — privacy-first",
                }[x],
            )
            e_submit = st.form_submit_button("🔍 Validate Domain", width='stretch')

        if e_submit:
            target_domain = e_domain.strip()
            raw_header_val = e_raw_header.strip() if "e_raw_header" in dir() else ""
            if not target_domain and not raw_header_val:
                st.error("Please enter a domain or paste raw email headers.")
            else:
                custom_sel_list = [
                    s.strip() for s in e_selectors.split(",") if s.strip()
                ] if e_selectors else []
                payload = {
                    "domain":     target_domain,
                    "selectors":  custom_sel_list or None,
                    "raw_header": raw_header_val or None,
                    "resolver":   e_resolver,
                }
                with st.spinner(f"Validating `{target_domain or '(from header)'}` — querying SPF, DMARC & DKIM…"):
                    try:
                        resp = requests.post(
                            f"{api_url}/validate-domain", json=payload, timeout=30,
                        )
                        resp.raise_for_status()
                        result_data = resp.json()
                    except Exception as exc:
                        st.error(f"❌ Backend error: {exc}")
                        st.stop()

                st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
                st.markdown(f"### Results for `{result_data.get('domain', target_domain)}`")
                _render_email_result(result_data)

                st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
                st.markdown(f"#### <span style='color:{ICICI_NAVY}'>📤 Export Governance Audit Trail</span>", unsafe_allow_html=True)
                exp_c1, exp_c2 = st.columns(2)
                with exp_c1:
                    json_str = json.dumps(result_data, indent=2)
                    st.download_button(
                        label="📋 Download JSON",
                        data=json_str,
                        file_name=f"ICICI_Email_Assessment_{result_data.get('domain','domain')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                        mime="application/json",
                        width='stretch',
                    )
                with exp_c2:
                    csv_rows = [{
                        "domain":              result_data.get("domain"),
                        "meets_qualification": result_data.get("meets_qualification"),
                        "spf_policy":          result_data.get("spf", {}).get("policy"),
                        "spf_record":          result_data.get("spf", {}).get("record"),
                        "dmarc_policy":        result_data.get("dmarc", {}).get("policy"),
                        "dmarc_rua":           result_data.get("dmarc", {}).get("rua"),
                        "dmarc_record":        result_data.get("dmarc", {}).get("record"),
                        "dkim_found":          result_data.get("dkim", {}).get("pass"),
                        "dkim_selectors":      ", ".join(result_data.get("dkim", {}).get("selectors_found", [])),
                        "resolver_used":       result_data.get("resolver_used"),
                        "assessed_at":         datetime.now().isoformat(),
                    }]
                    csv_buf = io.StringIO()
                    import csv as _csv
                    writer = _csv.DictWriter(csv_buf, fieldnames=csv_rows[0].keys())
                    writer.writeheader()
                    writer.writerows(csv_rows)
                    st.download_button(
                        label="📊 Download CSV",
                        data=csv_buf.getvalue(),
                        file_name=f"ICICI_Email_Assessment_{result_data.get('domain','domain')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                        mime="text/csv",
                        width='stretch',
                    )

    with email_tab2:
        st.markdown(
            "Enter one domain per line. All domains are validated concurrently "
            "and results are shown in a summary table."
        )
        with st.form("email_batch_form", clear_on_submit=False):
            e_batch_domains = st.text_area(
                "Domains (one per line)",
                placeholder="google.com\nmicrosoft.com\ngithub.com",
                height=140,
            )
            b_col1, b_col2 = st.columns(2)
            with b_col1:
                e_batch_selectors = st.text_input(
                    "Shared Custom Selectors *(optional)*", placeholder="k1, pps1",
                )
            with b_col2:
                e_batch_resolver = st.selectbox(
                    "DNS Resolver",
                    options=["default", "google", "quad9"],
                    format_func=lambda x: {
                        "default": "Cloudflare 1.1.1.1",
                        "google":  "Google 8.8.8.8",
                        "quad9":   "Quad9 9.9.9.9",
                    }[x],
                    key="batch_resolver",
                )
            b_submit = st.form_submit_button("🔍 Validate All", width='stretch')

        if b_submit:
            domains_list = [d.strip() for d in e_batch_domains.strip().splitlines() if d.strip()]
            if not domains_list:
                st.error("Please enter at least one domain.")
            else:
                batch_sel = [
                    s.strip() for s in e_batch_selectors.split(",") if s.strip()
                ] if e_batch_selectors else None
                batch_payload = {
                    "domains":  domains_list,
                    "selectors": batch_sel,
                    "resolver": e_batch_resolver,
                }
                with st.spinner(f"Validating {len(domains_list)} domain(s) concurrently…"):
                    try:
                        resp = requests.post(
                            f"{api_url}/validate-batch", json=batch_payload, timeout=60,
                        )
                        resp.raise_for_status()
                        batch_data = resp.json()
                    except Exception as exc:
                        st.error(f"❌ Backend error: {exc}")
                        st.stop()

                results = batch_data.get("results", [])
                total   = batch_data.get("total", len(results))
                q_count = batch_data.get("qualified_count", 0)
                u_count = batch_data.get("unqualified_count", total)

                sm1, sm2, sm3 = st.columns(3)
                sm1.metric("Total Domains",   total)
                sm2.metric("✅ Qualified",     q_count)
                sm3.metric("❌ Action Needed", u_count)

                st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

                table_rows = []
                for r in results:
                    spf_p   = r.get("spf", {}).get("policy", "—")
                    dmarc_p = r.get("dmarc", {}).get("policy", "—")
                    dkim_ok = r.get("dkim", {}).get("pass", False)
                    table_rows.append({
                        "Domain":         r.get("domain", "—"),
                        "Qualifies":      "✅ Yes" if r.get("meets_qualification") else "❌ No",
                        "SPF Policy":     spf_p,
                        "DMARC Policy":   dmarc_p,
                        "DKIM":           "✅ Found" if dkim_ok else "⚠️ Not found",
                        "DKIM Selectors": ", ".join(r.get("dkim", {}).get("selectors_found", [])) or "—",
                    })

                st.dataframe(pd.DataFrame(table_rows), width='stretch', hide_index=True)

                st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🔍 Detailed Results</span>", unsafe_allow_html=True)
                for r in results:
                    qual = r.get("meets_qualification", False)
                    icon = "✅" if qual else "❌"
                    with st.expander(f"{icon} {r.get('domain', '—')}"):
                        _render_email_result(r)

                st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
                st.markdown(f"#### <span style='color:{ICICI_NAVY}'>📤 Export Full Batch Report</span>", unsafe_allow_html=True)
                bc1, bc2 = st.columns(2)
                with bc1:
                    st.download_button(
                        label="📋 Download JSON",
                        data=json.dumps(batch_data, indent=2),
                        file_name=f"ICICI_Email_Batch_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                        mime="application/json",
                        width='stretch',
                    )
                with bc2:
                    csv_buf2 = io.StringIO()
                    import csv as _csv2
                    if table_rows:
                        writer2 = _csv2.DictWriter(csv_buf2, fieldnames=table_rows[0].keys())
                        writer2.writeheader()
                        writer2.writerows(table_rows)
                    st.download_button(
                        label="📊 Download CSV",
                        data=csv_buf2.getvalue(),
                        file_name=f"ICICI_Email_Batch_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                        mime="text/csv",
                        width='stretch',
                    )

    render_icici_footer()
    st.stop()


# ══════════════════════════════════════════════════════════════════════════════
# IPAT EXCEPTION SECTION
# ══════════════════════════════════════════════════════════════════════════════
if app_mode == "IPAT Exception":
    render_icici_header("IPAT Exception & Security Control Management")
    st.markdown(
        "<p style='color:#64748B; margin-top:-10px;'>"
        "Manage, track, and audit <b>Monthly IPAT Security Exceptions</b> across CAN IDs, Server Assets, "
        "Antivirus Compliance, ARCOS Privileged Access Management (PAM), XSIAM/EDR, and Backup Policies.</p>",
        unsafe_allow_html=True
    )
    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
    
    # ── Monthly Dataset Management & File Upload ───────────────────────────────
    available_datasets = ipat_service.list_available_datasets()
    
    # Session state for selected dataset
    if "selected_ipat_dataset" not in st.session_state:
        st.session_state["selected_ipat_dataset"] = available_datasets[0]["filename"] if available_datasets else None
    
    # Upload & Version selector bar
    up_col1, up_col2 = st.columns([3, 2])
    with up_col1:
        st.markdown(f"#### <span style='color:{ICICI_NAVY}'>📅 Active Monthly Dataset</span>", unsafe_allow_html=True)
        ds_options = {d["filename"]: d["label"] for d in available_datasets}
        if ds_options:
            current_choice = st.session_state.get("selected_ipat_dataset")
            if current_choice not in ds_options:
                current_choice = list(ds_options.keys())[0]
            
            selected_ds = st.selectbox(
                "Select Monthly Dataset",
                options=list(ds_options.keys()),
                index=list(ds_options.keys()).index(current_choice),
                format_func=lambda x: ds_options.get(x, x),
                label_visibility="collapsed"
            )
            st.session_state["selected_ipat_dataset"] = selected_ds
        else:
            st.warning("No IPAT datasets found.")
            selected_ds = None

    with up_col2:
        st.markdown(f"#### <span style='color:{ICICI_ORANGE}'>📤 Upload New Monthly Sheet</span>", unsafe_allow_html=True)
        with st.popover("➕ Upload Monthly Excel (.xlsx)", use_container_width=True):
            st.markdown("<b>Upload updated monthly IPAT Exception Excel sheet:</b>", unsafe_allow_html=True)
            st.caption("The sheet will be saved with the current date/time stamp and indexed for instant analysis.")
            new_file = st.file_uploader(
                "Upload File",
                type=["xlsx", "xls"],
                key="ipat_new_file_uploader",
                label_visibility="collapsed"
            )
            if new_file is not None:
                if st.button("💾 Save & Ingest Monthly Dataset", use_container_width=True):
                    with st.spinner("Saving and validating monthly dataset..."):
                        try:
                            saved_meta = ipat_service.save_new_monthly_sheet(new_file.getvalue(), new_file.name)
                            st.session_state["selected_ipat_dataset"] = saved_meta["filename"]
                            st.success(f"✅ Successfully saved as `{saved_meta['filename']}`! Loaded {saved_meta['row_count']} server records across {saved_meta['can_count']} CAN IDs.")
                            st.rerun()
                        except Exception as e:
                            st.error(f"❌ Upload failed: {e}")

    # Load the selected dataset
    df, meta = ipat_service.load_ipat_dataframe(st.session_state.get("selected_ipat_dataset"))
    if df.empty:
        st.info("No records available in this dataset. Please upload a monthly IPAT Exception sheet.")
        render_icici_footer()
        st.stop()

    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

    # ── High-Level Metric Cards ────────────────────────────────────────────────
    total_records = len(df)
    unique_cans = df["CAN ID"].nunique() if "CAN ID" in df.columns else 0
    unique_apps = df["APPLICATION NAME"].nunique() if "APPLICATION NAME" in df.columns else 0
    prod_servers = len(df[df["ENVIRONMENT"].astype(str).str.upper() == "PRODUCTION"]) if "ENVIRONMENT" in df.columns else 0
    cloud_servers = len(df[df["CLOUD"].astype(str).str.upper() == "YES"]) if "CLOUD" in df.columns else 0

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Server Assets", total_records)
    m2.metric("Unique CAN IDs", unique_cans)
    m3.metric("Applications", unique_apps)
    m4.metric("Production Assets", prod_servers)
    m5.metric("Cloud Hosted", cloud_servers)

    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

    # ── CAN ID Selection & Mapped Data Section ─────────────────────────────────
    st.markdown(f"### <span style='color:{ICICI_NAVY}'>🎯 CAN ID Deep-Dive & Mapped Data</span>", unsafe_allow_html=True)
    st.markdown(
        "<p style='color:#64748B; font-size:0.85rem; margin-top:-6px;'>"
        "Select a specific <b>CAN ID</b> to instantly view all mapped servers, environments, zones, and security control audit statuses.</p>",
        unsafe_allow_html=True
    )

    all_cans = sorted(list(df["CAN ID"].dropna().unique()), key=lambda x: int(x) if str(x).isdigit() else str(x))
    can_choices = ["All CAN IDs"] + all_cans

    selected_can_choice = st.selectbox(
        "Select CAN ID",
        options=can_choices,
        help="Select a CAN ID to focus on its mapped servers and security controls",
        label_visibility="collapsed"
    )

    if selected_can_choice != "All CAN IDs":
        can_detail = ipat_service.get_can_mapped_data(df, selected_can_choice)
        if can_detail:
            # Card: CAN & App Info
            st.markdown(f"""
            <div style="background:#FFFFFF; border:1px solid #E2E8F0; border-radius:14px; padding:22px 26px; margin:14px 0; box-shadow:0 2px 10px rgba(0,0,0,0.05); border-top:4px solid {ICICI_ORANGE};">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
                    <div>
                        <span style="background:{ICICI_NAVY}; color:white; padding:4px 12px; border-radius:20px; font-weight:800; font-size:0.85rem; letter-spacing:0.5px;">CAN ID: {can_detail['can_id']}</span>
                        <h2 style="color:{ICICI_NAVY}; margin:10px 0 4px 0; font-size:1.35rem; font-weight:800;">{can_detail['app_name']}</h2>
                        <span style="color:#64748B; font-size:0.82rem;">Assigned User / Owner ID: <b>{can_detail['user_id']}</b> &nbsp;|&nbsp; Total Mapped Servers: <b>{can_detail['total_servers']}</b></span>
                    </div>
                    <div style="text-align:right;">
                        <span class="badge badge-low" style="font-size:0.82rem;">Mapped Asset Count: {can_detail['total_servers']}</span>
                    </div>
                </div>
                <hr style="border-color:#F1F5F9; margin:14px 0;">
                <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:14px;">
                    <div style="background:#F8FAFC; padding:10px 14px; border-radius:8px; border:1px solid #E2E8F0;">
                        <span style="font-size:0.72rem; color:#64748B; font-weight:700; text-transform:uppercase;">Environments</span>
                        <div style="font-weight:700; color:{ICICI_NAVY}; margin-top:2px;">{", ".join(can_detail['environments'])}</div>
                    </div>
                    <div style="background:#F8FAFC; padding:10px 14px; border-radius:8px; border:1px solid #E2E8F0;">
                        <span style="font-size:0.72rem; color:#64748B; font-weight:700; text-transform:uppercase;">Host Zones</span>
                        <div style="font-weight:700; color:{ICICI_NAVY}; margin-top:2px;">{", ".join(can_detail['zones'])}</div>
                    </div>
                    <div style="background:#F8FAFC; padding:10px 14px; border-radius:8px; border:1px solid #E2E8F0;">
                        <span style="font-size:0.72rem; color:#64748B; font-weight:700; text-transform:uppercase;">Cloud Hosted</span>
                        <div style="font-weight:700; color:{ICICI_NAVY}; margin-top:2px;">{", ".join(can_detail['cloud_vals'])}</div>
                    </div>
                    <div style="background:#F8FAFC; padding:10px 14px; border-radius:8px; border:1px solid #E2E8F0;">
                        <span style="font-size:0.72rem; color:#64748B; font-weight:700; text-transform:uppercase;">OS Architecture</span>
                        <div style="font-weight:700; color:{ICICI_NAVY}; margin-top:2px;">{", ".join(can_detail['os_types'])}</div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            # Security Controls Summary Grid
            st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🛡️ Security Control Compliance Status (CAN {can_detail['can_id']})</span>", unsafe_allow_html=True)
            ctrl_c1, ctrl_c2, ctrl_c3, ctrl_c4 = st.columns(4)
            
            ctrls = can_detail["controls"]
            with ctrl_c1:
                st.markdown(f"""
                <div class="check-card" style="border-top:3px solid #2563EB;">
                    <div class="check-title">🛡️ Control 1: Antivirus</div>
                    <p style="margin:4px 0; font-size:0.83rem;"><b>Type:</b> <span class="badge badge-low" style="padding:2px 8px; font-size:0.75rem;">{', '.join(ctrls['av_types'])}</span></p>
                    <p style="margin:4px 0; font-size:0.83rem;"><b>N-5 Status:</b> <span class="badge badge-medium" style="padding:2px 8px; font-size:0.75rem;">{', '.join(ctrls['av_updates'])}</span></p>
                    <p style="margin:4px 0; font-size:0.78rem; color:#64748B;">Last Comm: {', '.join(ctrls['av_last_comm'])}</p>
                </div>
                """, unsafe_allow_html=True)

            with ctrl_c2:
                st.markdown(f"""
                <div class="check-card" style="border-top:3px solid {ICICI_ORANGE};">
                    <div class="check-title">🔑 Control 2: ARCOS PAM</div>
                    <p style="margin:4px 0; font-size:0.83rem;"><b>Available in ARCOS:</b> <span class="badge badge-medium" style="padding:2px 8px; font-size:0.75rem;">{', '.join(ctrls['arcos_avail'])}</span></p>
                    <p style="margin:4px 0; font-size:0.83rem;"><b>Password Changed:</b> <span class="badge badge-medium" style="padding:2px 8px; font-size:0.75rem;">{', '.join(ctrls['arcos_pass'])}</span></p>
                </div>
                """, unsafe_allow_html=True)

            with ctrl_c3:
                st.markdown(f"""
                <div class="check-card" style="border-top:3px solid #7C3AED;">
                    <div class="check-title">🚨 Control 3: XSIAM / EDR</div>
                    <p style="margin:4px 0; font-size:0.83rem;"><b>EDR Enabled:</b> <span class="badge badge-medium" style="padding:2px 8px; font-size:0.75rem;">{', '.join(ctrls['edr_enabled'])}</span></p>
                    <p style="margin:4px 0; font-size:0.83rem;"><b>Policy:</b> <span class="badge badge-low" style="padding:2px 8px; font-size:0.75rem;">{', '.join(ctrls['prevention_policy'])}</span></p>
                </div>
                """, unsafe_allow_html=True)

            with ctrl_c4:
                st.markdown(f"""
                <div class="check-card" style="border-top:3px solid #059669;">
                    <div class="check-title">💾 Backup Policy</div>
                    <p style="margin:4px 0; font-size:0.83rem;"><b>Backup End Time:</b> <span class="badge badge-low" style="padding:2px 8px; font-size:0.75rem;">{', '.join(ctrls['backup_time'])}</span></p>
                    <p style="margin:4px 0; font-size:0.78rem; color:#64748B;">Audit Status: Active</p>
                </div>
                """, unsafe_allow_html=True)

            # Mapped Servers Under This CAN
            with st.expander(f"🖥️ View All {can_detail['total_servers']} Server Assets Mapped to CAN {can_detail['can_id']}", expanded=True):
                st.dataframe(can_detail['records'], use_container_width=True, hide_index=True)

    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

    # ── Multi-Column Filtering & Global View ───────────────────────────────────
    st.markdown(f"### <span style='color:{ICICI_NAVY}'>🔍 Multi-Column Dynamic Filter & Inventory</span>", unsafe_allow_html=True)
    st.markdown(
        "<p style='color:#64748B; font-size:0.85rem; margin-top:-6px;'>"
        "Filter records by any column or leave set to <b>All</b> to inspect the complete inventory.</p>",
        unsafe_allow_html=True
    )

    with st.expander("⚙️ Filter Options (Click to Expand / Collapse)", expanded=True):
        f_col1, f_col2, f_col3, f_col4 = st.columns(4)
        
        # 1. CAN ID Filter
        with f_col1:
            all_can_filter_opts = ["All"] + sorted([str(x) for x in df["CAN ID"].dropna().unique() if str(x) != "—"])
            sel_filter_can = st.selectbox("CAN ID", options=all_can_filter_opts, index=0)
            
        # 2. Application Name Filter
        with f_col2:
            all_app_opts = ["All"] + sorted([str(x) for x in df["APPLICATION NAME"].dropna().unique() if str(x) != "—"])
            sel_filter_app = st.selectbox("Application Name", options=all_app_opts, index=0)

        # 3. Environment Filter
        with f_col3:
            all_env_opts = ["All"] + sorted([str(x) for x in df["ENVIRONMENT"].dropna().unique() if str(x) != "—"]) if "ENVIRONMENT" in df.columns else ["All"]
            sel_filter_env = st.selectbox("Environment", options=all_env_opts, index=0)

        # 4. Host Zone Filter
        with f_col4:
            all_zone_opts = ["All"] + sorted([str(x) for x in df["HOST ZONE"].dropna().unique() if str(x) != "—"]) if "HOST ZONE" in df.columns else ["All"]
            sel_filter_zone = st.selectbox("Host Zone", options=all_zone_opts, index=0)

        f_col5, f_col6, f_col7, f_col8 = st.columns(4)
        # 5. OS Type
        with f_col5:
            all_os_opts = ["All"] + sorted([str(x) for x in df["OS_TYPE"].dropna().unique() if str(x) != "—"]) if "OS_TYPE" in df.columns else ["All"]
            sel_filter_os = st.selectbox("OS Type", options=all_os_opts, index=0)

        # 6. Cloud
        with f_col6:
            all_cloud_opts = ["All"] + sorted([str(x) for x in df["CLOUD"].dropna().unique() if str(x) != "—"]) if "CLOUD" in df.columns else ["All"]
            sel_filter_cloud = st.selectbox("Cloud Hosted", options=all_cloud_opts, index=0)

        # 7. Control 2 (ARCOS)
        with f_col7:
            all_arcos_opts = ["All"] + sorted([str(x) for x in df["Available in ARCOS"].dropna().unique() if str(x) != "—"]) if "Available in ARCOS" in df.columns else ["All"]
            sel_filter_arcos = st.selectbox("Available in ARCOS", options=all_arcos_opts, index=0)

        # 8. Control 3 (EDR)
        with f_col8:
            all_edr_opts = ["All"] + sorted([str(x) for x in df["Is EDR Enabled"].dropna().unique() if str(x) != "—"]) if "Is EDR Enabled" in df.columns else ["All"]
            sel_filter_edr = st.selectbox("Is EDR Enabled", options=all_edr_opts, index=0)

        search_kw = st.text_input("🔎 Search by Server IP or Host Name:", placeholder="e.g. 10.4.2.1 or HYDPORTAPP03...")

    # Apply filters
    filtered_df = df.copy()
    if sel_filter_can != "All":
        filtered_df = filtered_df[filtered_df["CAN ID"] == sel_filter_can]
    if sel_filter_app != "All":
        filtered_df = filtered_df[filtered_df["APPLICATION NAME"] == sel_filter_app]
    if sel_filter_env != "All":
        filtered_df = filtered_df[filtered_df["ENVIRONMENT"] == sel_filter_env]
    if sel_filter_zone != "All":
        filtered_df = filtered_df[filtered_df["HOST ZONE"] == sel_filter_zone]
    if sel_filter_os != "All":
        filtered_df = filtered_df[filtered_df["OS_TYPE"] == sel_filter_os]
    if sel_filter_cloud != "All":
        filtered_df = filtered_df[filtered_df["CLOUD"] == sel_filter_cloud]
    if sel_filter_arcos != "All":
        filtered_df = filtered_df[filtered_df["Available in ARCOS"] == sel_filter_arcos]
    if sel_filter_edr != "All":
        filtered_df = filtered_df[filtered_df["Is EDR Enabled"] == sel_filter_edr]

    if search_kw.strip():
        kw = search_kw.strip().lower()
        match_mask = (
            filtered_df["HOST NAME"].astype(str).str.lower().str.contains(kw) |
            filtered_df["SERVER IP"].astype(str).str.lower().str.contains(kw) |
            filtered_df["CAN ID"].astype(str).str.lower().str.contains(kw) |
            filtered_df["APPLICATION NAME"].astype(str).str.lower().str.contains(kw)
        )
        filtered_df = filtered_df[match_mask]

    st.markdown(
        f"<p style='color:#64748B; font-weight:600; font-size:0.85rem; margin-top:8px;'>"
        f"Showing <b>{len(filtered_df)}</b> of <b>{len(df)}</b> server records.</p>",
        unsafe_allow_html=True
    )

    st.dataframe(filtered_df, use_container_width=True, hide_index=True)

    # ── Export Filtered Results ────────────────────────────────────────────────
    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
    st.markdown(f"#### <span style='color:{ICICI_NAVY}'>📤 Export IPAT Exception Report</span>", unsafe_allow_html=True)
    exp_col1, exp_col2 = st.columns(2)
    with exp_col1:
        st.download_button(
            label="📊 Download Filtered Records as Excel (.xlsx)",
            data=ipat_service.export_to_excel(filtered_df),
            file_name=f"IPAT_Exception_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            use_container_width=True
        )
    with exp_col2:
        st.download_button(
            label="📋 Download Filtered Records as CSV",
            data=ipat_service.export_to_csv(filtered_df),
            file_name=f"IPAT_Exception_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            use_container_width=True
        )

    render_icici_footer()
    st.stop()


# ══════════════════════════════════════════════════════════════════════════════
# API vs WEB BROWSING URL CLASSIFIER PAGE
# ══════════════════════════════════════════════════════════════════════════════
if app_mode == "API vs Web URL Classifier":
    render_icici_header("API Calling vs. Web Browsing URL Classifier")
    st.markdown(
        "<p style='color:#64748B; margin-top:-10px;'>"
        "Inspect multiple URLs using static heuristics (hostname, path, extension, query, port) and "
        "live HTTP probing (Content-Type, DOM/JSON/SOAP body, gateway headers, status codes) to determine "
        "whether each URL is an <b>API Calling URL</b> (API Gateway) or a <b>Normal Web Browser URL</b> (Forward Proxy / SWG).</p>",
        unsafe_allow_html=True,
    )
    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

    in_col1, in_col2 = st.columns([2, 1])
    with in_col1:
        st.markdown(f"### <span style='color:{ICICI_NAVY}'>📝 Enter Multiple URLs</span>", unsafe_allow_html=True)
        raw_urls_input = st.text_area(
            "Enter URLs (one per line, or comma-separated)",
            placeholder=(
                "https://api.github.com/users/octocat\n"
                "https://www.icicibank.com/personal-banking\n"
                "https://esign.egov-nsdl.com/nsdl-esp/authenticate/esign-doc/resources/Aadhar_E-KYC_Form.pdf\n"
                "https://jsonplaceholder.typicode.com/posts/1"
            ),
            height=150,
            key="classifier_urls_text",
        )
    with in_col2:
        st.markdown(f"### <span style='color:{ICICI_NAVY}'>📂 Or Load From File</span>", unsafe_allow_html=True)
        uploaded_url_file = st.file_uploader(
            "Optional (.txt, .csv, .xlsx)",
            type=["txt", "csv", "xlsx", "xls"],
            key="classifier_url_file",
        )
        enable_live_probe = st.checkbox(
            "🌐 Enable Live Network Probe",
            value=True,
            help="Probes each URL over HTTP/HTTPS (SSL verification bypassed for corporate proxy) to inspect Content-Type, response payload, status code, and gateway headers.",
            key="classifier_live_probe",
        )
        probe_timeout = st.slider(
            "Probe Timeout (seconds)",
            min_value=2,
            max_value=15,
            value=6,
            disabled=not enable_live_probe,
            key="classifier_timeout",
        )

    btn_col1, btn_col2, btn_spacer = st.columns([1.4, 1, 3.6])
    with btn_col1:
        run_cls_clicked = st.button("🔍 Inspect & Classify URLs", use_container_width=True, key="btn_run_classifier")
    with btn_col2:
        clear_cls_clicked = st.button("🗑️ Clear Results", use_container_width=True, key="btn_clear_classifier")

    if clear_cls_clicked:
        st.session_state.pop("classifier_results", None)
        st.rerun()

    if run_cls_clicked:
        parsed_urls = url_classifier_service.parse_url_inputs(raw_urls_input, uploaded_url_file)
        if not parsed_urls:
            st.error("Please enter at least one URL or upload a file containing URLs.")
        else:
            with st.spinner(f"Inspecting {len(parsed_urls)} URL(s) ({'Static + Live Probe' if enable_live_probe else 'Static Analysis Only'})…"):
                cls_results = url_classifier_service.classify_batch(
                    parsed_urls,
                    probe=enable_live_probe,
                    timeout=probe_timeout,
                )
            st.session_state["classifier_results"] = cls_results
            st.success(f"✅ Inspection complete for {len(cls_results)} URL(s)!")

    cls_results = st.session_state.get("classifier_results")
    if cls_results:
        st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

        total_urls = len(cls_results)
        api_count = sum(1 for r in cls_results if r["short_label"] == "API Calling URL")
        web_count = sum(1 for r in cls_results if r["short_label"] == "Normal Web Browser URL")
        ambig_count = sum(1 for r in cls_results if r["short_label"] == "Ambiguous / Hybrid")

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total URLs Inspected", total_urls)
        m2.metric("🔌 API Calling URLs", api_count)
        m3.metric("🌐 Normal Web Browser URLs", web_count)
        m4.metric("⚖️ Ambiguous / Hybrid", ambig_count)

        # Filter controls
        f_col1, f_col2 = st.columns([1.5, 2.5])
        with f_col1:
            cls_filter = st.selectbox(
                "Filter by Classification",
                ["All", "API Calling URL", "Normal Web Browser URL", "Ambiguous / Hybrid"],
                key="cls_filter_type",
            )
        with f_col2:
            cls_search = st.text_input(
                "🔎 Search URL or Finding",
                placeholder="Type domain, path, or header keyword...",
                key="cls_search_kw",
            )

        filtered_results = cls_results
        if cls_filter != "All":
            filtered_results = [r for r in filtered_results if r["short_label"] == cls_filter]
        if cls_search.strip():
            kw = cls_search.strip().lower()
            filtered_results = [
                r for r in filtered_results
                if kw in r["url"].lower()
                or kw in r["category"].lower()
                or kw in r["routing"].lower()
                or any(kw in ev.lower() for ev in r.get("evidence", []))
            ]

        st.markdown(
            f"### <span style='color:{ICICI_NAVY}'>📊 Classification Results ({len(filtered_results)} of {total_urls})</span>",
            unsafe_allow_html=True,
        )

        summary_df = url_classifier_service.results_to_dataframe(filtered_results)
        if not summary_df.empty:
            def _style_classification(val):
                if val == "API Calling URL":
                    return "background-color:#EFF6FF; color:#1D4ED8; font-weight:700;"
                elif val == "Normal Web Browser URL":
                    return "background-color:#ECFDF5; color:#065F46; font-weight:700;"
                return "background-color:#FFFBEB; color:#92400E; font-weight:700;"

            display_cols = [
                "#", "Target URL", "Classification", "Confidence Score (/100)",
                "Recommended Routing", "Static Pts", "Dynamic Pts", "HTTP Status", "Content-Type"
            ]
            st.dataframe(
                summary_df[display_cols].style.map(_style_classification, subset=["Classification"]),
                use_container_width=True,
                hide_index=True,
            )

            # Detailed Cards
            st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
            st.markdown(f"### <span style='color:{ICICI_NAVY}'>🔬 Detailed URL Inspection Breakdown</span>", unsafe_allow_html=True)

            for idx, r in enumerate(filtered_results, 1):
                label = r["short_label"]
                if label == "API Calling URL":
                    border_col = "#2563EB"
                    badge_bg, badge_txt, badge_icon = "#EFF6FF", "#1D4ED8", "🔌"
                elif label == "Normal Web Browser URL":
                    border_col = "#059669"
                    badge_bg, badge_txt, badge_icon = "#ECFDF5", "#065F46", "🌐"
                else:
                    border_col = "#D97706"
                    badge_bg, badge_txt, badge_icon = "#FFFBEB", "#92400E", "⚖️"

                st.markdown(
                    f"""
                    <div style="background:#FFFFFF; border:1px solid #E2E8F0; border-left:6px solid {border_col};
                                border-radius:12px; padding:16px 22px; margin:10px 0; box-shadow:0 2px 8px rgba(0,0,0,0.04);">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                            <div style="flex:1; min-width:260px;">
                                <div style="color:#94A3B8; font-size:0.72rem; font-weight:700; letter-spacing:0.5px;">
                                    #{idx} &bull; {r['category']}
                                </div>
                                <div style="color:{ICICI_NAVY}; font-size:1.0rem; font-weight:700; word-break:break-all; margin-top:3px;">
                                    {r['url']}
                                </div>
                            </div>
                            <div style="display:flex; align-items:center; gap:14px;">
                                <span style="background:{badge_bg}; color:{badge_txt}; border:1.5px solid {border_col};
                                             padding:6px 16px; border-radius:20px; font-weight:800; font-size:0.88rem;">
                                    {badge_icon} {label}
                                </span>
                                <div style="text-align:right;">
                                    <div style="color:#94A3B8; font-size:0.68rem; font-weight:600;">API SCORE</div>
                                    <div style="color:{border_col}; font-size:1.35rem; font-weight:800; line-height:1.1;">
                                        {r['score']}/100
                                    </div>
                                </div>
                            </div>
                        </div>
                        <div style="margin-top:10px; padding-top:8px; border-top:1px solid #F1F5F9; font-size:0.84rem; color:#334155;">
                            <b>Recommended Routing:</b> <span style="color:{ICICI_NAVY}; font-weight:700;">{r['routing']}</span>
                            &nbsp;&bull;&nbsp; <b>Static:</b> {r['static_points']:+d} pts
                            &nbsp;&bull;&nbsp; <b>Dynamic:</b> {r['dynamic_points']:+d} pts
                            &nbsp;&bull;&nbsp; <b>HTTP:</b> {r['status_code'] if r['status_code'] is not None else '—'}
                            &nbsp;&bull;&nbsp; <b>Content-Type:</b> {r['content_type']}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                with st.expander(f"View Inspection Findings & Security Policy for #{idx} ({r['host'] or r['url']})", expanded=(len(filtered_results) <= 3)):
                    ev_col, pol_col = st.columns(2)
                    with ev_col:
                        st.markdown("**🔎 Evidence & Heuristic Checks:**")
                        for ev in r.get("evidence", []):
                            st.markdown(f"- `{ev}`")
                    with pol_col:
                        st.markdown("**🛡️ Recommended Security & Routing Policy:**")
                        for pol in r.get("policy", []):
                            st.markdown(f"- {pol}")

            # Export Section
            st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
            st.markdown(f"#### <span style='color:{ICICI_NAVY}'>📤 Export Classification Results</span>", unsafe_allow_html=True)
            exp1, exp2 = st.columns(2)
            with exp1:
                st.download_button(
                    label="📊 Download Classification Report as Excel (.xlsx)",
                    data=url_classifier_service.export_results_excel(summary_df),
                    file_name=f"URL_API_vs_Web_Classification_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    use_container_width=True,
                )
            with exp2:
                st.download_button(
                    label="📋 Download Classification Report as CSV (.csv)",
                    data=url_classifier_service.export_results_csv(summary_df),
                    file_name=f"URL_API_vs_Web_Classification_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
        else:
            st.info("No URLs match your current filter criteria.")

    render_icici_footer()
    st.stop()


# ══════════════════════════════════════════════════════════════════════════════
# THREAT SCANNER PAGE
# ══════════════════════════════════════════════════════════════════════════════
render_icici_header("URL Threat Intelligence Scanner")
st.markdown(
    "<p style='color:#64748B; margin-top:-10px;'>"
    "Analyze URLs across <b>90+ security engines</b>, <b>SSLyze TLS/SSL protocol checks</b>, "
    "and <b>mail-server analysis</b> in accordance with ICICI Bank Cybersecurity Framework.</p>",
    unsafe_allow_html=True
)
st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)

# Multi-URL Input
st.markdown(f"### <span style='color:{ICICI_NAVY}'>📝 Enter URLs to Scan</span>", unsafe_allow_html=True)
st.markdown("<p style='color:#64748B; font-size:0.85rem;'>Enter one URL per line for batch scanning.</p>", unsafe_allow_html=True)
urls_text = st.text_area(
    "URLs",
    placeholder="https://google.com\nhttps://example.com\nhttps://github.com",
    label_visibility="collapsed", height=120
)

col_btn1, col_spacer = st.columns([1, 5])
with col_btn1:
    scan_clicked = st.button("🔍 Scan All URLs", width='stretch')


def _render_sslyze_section(sslyze, risk_sources=None):
    if not sslyze or sslyze.get("error"):
        st.warning(sslyze.get("error", "SSLyze data not available") if sslyze else "No SSLyze data")
        return

    level = ((risk_sources or {}).get("SSLyze") or {}).get("level")
    if level:
        st.info(f"🛡️ SSLyze Risk Level: {level}")

    s1, s2 = st.columns(2)
    s1.metric("Host", sslyze.get("host", "—"))
    s2.metric("Port", sslyze.get("port", 443))

    protos = sslyze.get("protocols", [])
    if protos:
        st.markdown(f"**Accepted TLS/SSL Protocols ({len(protos)}):**")
        st.dataframe(pd.DataFrame(protos), width='stretch', hide_index=True)
    else:
        st.warning("No recognised TLS/SSL protocols detected.")


def _render_result(result, idx=None):
    data = result.get("data", {})
    vt = data.get("virustotal", {})
    abuseipdb_data = data.get("abuseipdb", {})
    sslyze = data.get("sslyze", {})

    verdict = result.get("verdict", "UNKNOWN")
    badge_class = f"badge-{verdict.lower()}"
    verdict_icon = {"ALLOW": "✅", "REVIEW": "⚠️", "BLOCK": "🚫"}.get(verdict, "❓")
    score = result.get("score", 0)
    score_color = "#059669" if score < 30 else ("#D97706" if score < 60 else ICICI_RED)

    final_level = result.get("final_risk_level", "Unknown")
    final_badge_class = f"badge-{final_level.lower().replace(' ', '-')}"
    final_level_color = {
        "No Risk": "#059669", "Low": "#2563EB", "Medium": "#D97706",
        "High": ICICI_RED, "Unknown": "#6B7280",
    }.get(final_level, "#6B7280")
    risk_sources = result.get("risk_sources", {})
    risk_remarks = result.get("risk_remarks", "")

    # URL Card Header
    st.markdown(f"""
    <div style="background:#FFFFFF; border:1px solid #E2E8F0; border-radius:14px;
                padding:20px 26px; margin:14px 0; box-shadow:0 2px 10px rgba(0,0,0,0.06);
                border-left:5px solid {ICICI_ORANGE};">
        <div style="display:flex; justify-content:space-between; align-items:flex-start;">
            <div style="flex:1;">
                <div style="color:#94A3B8; font-size:0.75rem; font-weight:600; text-transform:uppercase; letter-spacing:0.5px;">
                    {'#' + str(idx) + ' — URL ASSESSMENT' if idx else 'URL ASSESSMENT'}
                </div>
                <div style="color:{ICICI_NAVY}; font-weight:700; font-size:1.05rem; margin-top:4px; word-break:break-all;">
                    {result.get('url', '')}
                </div>
            </div>
            <div style="text-align:right; margin-left:20px;">
                <div style="color:#94A3B8; font-size:0.7rem;">Final Risk Level</div>
                <div style="color:{final_level_color}; font-size:1.7rem; font-weight:800; line-height:1.3;">{final_level}</div>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Risk Score (legacy)", f"{score} / 100")
    c2.metric("🔴 Malicious", vt.get("malicious", 0))
    c3.metric("🟡 Suspicious", vt.get("suspicious", 0))
    c4.metric("🟢 Harmless", vt.get("harmless", 0))
    c5.metric("⚪ Undetected", vt.get("undetected", 0))

    col_v, col_bd = st.columns([1, 2])
    with col_v:
        st.markdown(f"**Final Risk Level:** <span class='badge {final_badge_class}'>{final_level}</span>", unsafe_allow_html=True)
        st.markdown(f"**Legacy Verdict:** <span class='badge {badge_class}'>{verdict_icon} {verdict}</span>", unsafe_allow_html=True)

    if risk_sources:
        with col_bd:
            src_text = " &nbsp;&bull;&nbsp; ".join(
                f"{name}: {s.get('level') or 'N/A'}" for name, s in risk_sources.items()
            )
            st.markdown(
                f"<div style='text-align:right; color:#64748B; font-size:0.8rem; padding-top:6px;'>"
                f"<b>Risk Sources (VirusTotal, AbuseIPDB, SSLyze, WHOIS):</b><br>{src_text}"
                f"<br><i>{risk_remarks}</i></div>",
                unsafe_allow_html=True
            )

    breakdown = result.get("score_breakdown", {})
    if breakdown:
        with col_bd:
            bd_text = " &nbsp;&bull;&nbsp; ".join([f"{k}: +{v}" for k,v in breakdown.items()])
            st.markdown(f"<div style='text-align:right; color:#64748B; font-size:0.8rem; padding-top:6px;'><b>Score Breakdown:</b><br>{bd_text}</div>", unsafe_allow_html=True)

    tabs = st.tabs(["🔬 VirusTotal", "🔒 SSLyze", "🚫 AbuseIPDB", "📄 Raw JSON"])

    with tabs[0]:
        vt_level = (risk_sources.get("VirusTotal") or {}).get("level")
        if vt_level: st.info(f"🛡️ VirusTotal Risk Level: {vt_level}")
        whois_source = risk_sources.get("WHOIS") or {}
        whois_usable = whois_source.get("usable")
        whois_level = whois_source.get("level")
        # Failed/unknown WHOIS lookups (and bare-IP skips) are left out of
        # the UI entirely — not counted in the risk calculation, so not
        # shown here either.
        if whois_usable and whois_level:
            st.info(f"🛡️ WHOIS Risk Level: {whois_level} ({whois_source.get('detail','')})")
        st.markdown(f"### <span style='color:{ICICI_NAVY}'>🌐 URL Metadata</span>", unsafe_allow_html=True)
        m1, m2, m3 = st.columns(3)
        m1.metric("Domain Age (days)", data.get("whois", {}).get("age_days", "—") if whois_usable else "—")
        m2.metric("HTTP Response Code", vt.get("last_http_response_code") or "N/A")
        m3.metric("Times Submitted", vt.get("times_submitted", 0))
        for label, value in [("Final URL", vt.get("final_url") or result.get("url")),
                             ("Page Title", vt.get("title") or "—"),
                             ("Tags", ", ".join(vt.get("tags", [])) or "None"),
                             ("Google Phishing", "⚠️ YES" if data.get("phishing") else "✅ No"),
                             ("Reputation", vt.get("reputation", "N/A"))]:
            st.markdown(f"**{label}:** `{value}`")
        chain = vt.get("redirection_chain", [])
        if chain:
            with st.expander(f"🔀 Redirection Chain ({len(chain)})"):
                for i, hop in enumerate(chain, 1): st.markdown(f"`{i}.` {hop}")
        categories = vt.get("categories", {})
        if categories:
            st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🏷️ Categories</span>", unsafe_allow_html=True)
            st.dataframe(
                pd.DataFrame([{"Vendor": k, "Category": v} for k, v in categories.items()]),
                width='stretch', hide_index=True
            )
        analysis_results = vt.get("last_analysis_results", {})
        if analysis_results:
            st.markdown(f"#### <span style='color:{ICICI_NAVY}'>🔬 Engine Results ({len(analysis_results)})</span>", unsafe_allow_html=True)
            fc1, fc2 = st.columns([3, 1])
            with fc1: se = st.text_input("🔎 Search engine", key=f"eng_{idx}")
            with fc2: so = st.selectbox("Filter", ["All", "malicious", "suspicious", "harmless", "undetected"], key=f"cat_{idx}")
            rows = [{"Engine": e, "Category": d.get("category",""), "Result": d.get("result",""), "Method": d.get("method","")}
                    for e, d in analysis_results.items()]
            df = pd.DataFrame(rows).sort_values(by="Category",
                key=lambda s: s.map({"malicious":0,"suspicious":1,"harmless":2,"undetected":3}).fillna(4))
            if so != "All": df = df[df["Category"] == so]
            if se: df = df[df["Engine"].str.contains(se, case=False)]
            def cc(val):
                return {"malicious": f"color:{ICICI_RED};font-weight:600",
                        "suspicious": "color:#D97706;font-weight:600",
                        "harmless": "color:#059669",
                        "undetected": "color:#94A3B8"}.get(val, "")
            st.dataframe(df.style.map(cc, subset=["Category"]), width='stretch', hide_index=True)
            flagged = df[df["Category"].isin(["malicious","suspicious"])]
            if not flagged.empty:
                with st.expander(f"🚨 Flagging Engines ({len(flagged)})"):
                    for _, r in flagged.iterrows():
                        ic = "🔴" if r["Category"] == "malicious" else "🟡"
                        st.markdown(f"{ic} **{r['Engine']}** — `{r['Result']}`")
            else:
                st.success("✅ No engines flagged this URL.")

    with tabs[1]:
        _render_sslyze_section(sslyze, risk_sources)

    with tabs[2]:
        abuse_level = (risk_sources.get("AbuseIPDB") or {}).get("level")
        if abuse_level: st.info(f"🛡️ AbuseIPDB Risk Level: {abuse_level}")
        if "error" in abuseipdb_data:
            st.warning(abuseipdb_data["error"])
        else:
            a1, a2, a3 = st.columns(3)
            a1.metric("Abuse Confidence", f"{abuseipdb_data.get('abuseConfidenceScore',0)}%")
            a2.metric("Total Reports", abuseipdb_data.get("totalReports", 0))
            a3.metric("Usage Type", abuseipdb_data.get("usageType", "Unknown"))
            st.markdown(f"**IP:** `{abuseipdb_data.get('ip','')}` | **ISP:** {abuseipdb_data.get('isp','')} | **Country:** {abuseipdb_data.get('countryCode','')}")

    with tabs[3]:
        st.json(result)


# Handle Scan
if scan_clicked:
    urls = [u.strip() for u in urls_text.strip().split("\n") if u.strip()]
    if not urls:
        st.error("Please enter at least one URL.")
    else:
        progress_bar = st.progress(0)
        status_text = st.empty()
        results = []
        
        for i, url in enumerate(urls):
            status_text.text(f"Scanning ({i+1}/{len(urls)}): {url} …")
            try:
                resp = requests.post(f"{api_url}/scan-url", params={"url": url}, timeout=600)
                resp.raise_for_status()
                results.append(resp.json())
            except Exception as e:
                st.error(f"❌ Failed to reach backend for {url}: {e}")
            
            progress_bar.progress((i + 1) / len(urls))
        
        status_text.empty()
        st.session_state["last_results"] = results
        st.success(f"✅ Scanned {len(results)} URL(s) successfully!")

        for idx, res in enumerate(results, 1):
            st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
            _render_result(res, idx)

# Handle PDF Download Configuration & Button
if st.session_state.get("last_results"):
    st.markdown("<div class='section-divider'></div>", unsafe_allow_html=True)
    st.markdown(f"### <span style='color:{ICICI_NAVY}'>📄 Report Configuration</span>", unsafe_allow_html=True)
    
    results = st.session_state["last_results"]

    final_comment = st.text_area(
        "Final Comment (optional)",
        value="",
        placeholder="Add any additional comments here (optional)…",
        height=100,
    )

    st.markdown("#### <span style='color:#1C3E73'>Application Details (Optional)</span>", unsafe_allow_html=True)
    include_app_details = st.checkbox("Include Application Details in Report")
    
    app_name, can_id, server_ip, request_id = None, None, None, None
    if include_app_details:
        col1, col2, col3, col4 = st.columns(4)
        app_name = col1.text_input("App Name")
        can_id = col2.text_input("Can ID")
        server_ip = col3.text_input("Server IP")
        request_id = col4.text_input("Request Id", placeholder="e.g. SN1, SN2, SN3")

    download_pdf_clicked = st.button("⚙️ Generate PDF Report", width='stretch', key='gen_pdf')

    if download_pdf_clicked:
        urls = [r["url"] for r in results]
        with st.spinner("Generating ICICI Bank official PDF report…"):
            try:
                payload = {
                    "urls": urls,
                    "final_comment": final_comment
                }
                if include_app_details:
                    if app_name: payload["app_name"] = app_name
                    if can_id: payload["can_id"] = can_id
                    if server_ip: payload["server_ip"] = server_ip
                    if request_id: payload["request_id"] = request_id

                # Generous on purpose — same reasoning as the scan-batch call above.
                resp = requests.post(f"{api_url}/report/pdf", json=payload, timeout=3600)
                resp.raise_for_status()
                pdf_data = resp.content
                
                st.download_button(
                    label="⬇️ Download ICICI Bank URL Risk Assessment (PDF)",
                    data=pdf_data,
                    file_name=f"ICICI_URL_Risk_Assessment_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                    mime="application/pdf",
                    width='stretch',
                )
            except Exception as e:
                st.error(f"❌ Failed to generate PDF: {e}")


# Footer
render_icici_footer()
