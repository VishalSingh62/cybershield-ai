"""CyberShield AI — Enterprise SOC & Threat Intelligence Platform (Streamlit Cloud Edition).

Uses the existing trained ML pipelines (Random Forest, XGBoost, Logistic Regression,
Isolation Forest) and SHAP explainability from backend/ml/ without modifying or
replacing the React + FastAPI + MySQL application.
"""

from datetime import datetime, timezone
from pathlib import Path
import sys
import uuid

import httpx
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.inference.predictor import CyberShieldInferenceEngine  # noqa: E402
from ml.preprocessing.network_preprocessor import (  # noqa: E402
    CICIDS2017_NUMERIC_FEATURES,
    DEFENSIVE_RECOMMENDATIONS,
    UNSW_NB15_CATEGORICAL_FEATURES,
    UNSW_NB15_NUMERIC_FEATURES,
    clean_dataframe_columns,
    detect_dataset_profile,
)

DATASET_DIR = BACKEND_DIR / "ml" / "datasets"
SAMPLES_DIR = DATASET_DIR / "samples"

st.set_page_config(
    page_title="CYBERSHIELD AI — Enterprise SOC Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- Premium Dark SOC Styling ---
st.markdown(
    """
    <style>
    .stApp {
        background: radial-gradient(circle at 85% 10%, rgba(124, 58, 237, 0.14), transparent 40%),
                    radial-gradient(circle at 10% 90%, rgba(0, 255, 157, 0.08), transparent 40%),
                    #040711;
        color: #F1F5F9;
    }
    section[data-testid="stSidebar"] {
        background-color: #070D1D;
        border-right: 1px solid rgba(148, 163, 184, 0.14);
    }
    .soc-kpi {
        background: rgba(11, 19, 43, 0.78);
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-radius: 14px;
        padding: 16px 18px;
        backdrop-filter: blur(12px);
        box-shadow: 0 8px 28px rgba(2, 6, 23, 0.45);
    }
    .soc-kpi-label {
        font-size: 11px;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #94A3B8;
        margin-bottom: 6px;
    }
    .soc-kpi-value {
        font-size: 26px;
        font-weight: 700;
        color: #FFFFFF;
        line-height: 1.15;
    }
    .soc-kpi-sub {
        font-size: 11px;
        color: #00FF9D;
        margin-top: 6px;
    }
    .soc-banner {
        background: rgba(11, 19, 43, 0.85);
        border: 1px solid rgba(0, 255, 157, 0.28);
        border-radius: 12px;
        padding: 12px 16px;
        margin-bottom: 16px;
        font-size: 13px;
    }
    .soc-warn {
        background: rgba(245, 158, 11, 0.12);
        border: 1px solid rgba(245, 158, 11, 0.4);
        border-radius: 12px;
        padding: 12px 16px;
        font-size: 13px;
        color: #FDE68A;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource(show_spinner="Loading CyberShield AI ML models...")
def get_engine() -> CyberShieldInferenceEngine:
    engine = CyberShieldInferenceEngine()
    try:
        # Validate all 4 serialized pipelines (including SimpleImputer / ColumnTransformer)
        engine.predict_phishing_url("https://docs.python.org/3/", "xgboost")
        cicids_sample = pd.read_csv(SAMPLES_DIR / "sample_cicids2017.csv").head(2)
        engine.predict_network_intrusion(cicids_sample, "CICIDS2017", "xgboost")
        unsw_sample = pd.read_csv(SAMPLES_DIR / "sample_unsw_nb15.csv").head(2)
        engine.predict_network_intrusion(unsw_sample, "UNSW-NB15", "xgboost")
        anom_sample = pd.read_csv(SAMPLES_DIR / "sample_anomaly_traffic.csv").head(2)
        engine.detect_anomalies(anom_sample)
    except Exception:
        from ml.training.train_all import run_full_training

        run_full_training()
        engine = CyberShieldInferenceEngine()
    return engine


def _get_secret(key: str, default: str = "") -> str:
    try:
        return str(st.secrets.get(key, default) or default).strip()
    except Exception:
        return default


def _init_session_state(engine: CyberShieldInferenceEngine) -> None:
    if "initialized" in st.session_state:
        return

    st.session_state.events = []
    st.session_state.alerts = []
    st.session_state.history = []
    st.session_state.phishing_scans = []
    st.session_state.anomaly_events = []

    cicids_path = DATASET_DIR / "cicids2017_benchmark.csv"
    anom_path = DATASET_DIR / "anomaly_traffic_benchmark.csv"
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    if cicids_path.exists() and engine.get_loaded_status().get("cicids2017_nid"):
        df = pd.read_csv(cicids_path).sample(n=24, random_state=42).reset_index(drop=True)
        out = engine.predict_network_intrusion(df, "CICIDS2017", "xgboost")
        for idx, row in enumerate(out["results"]):
            raw = df.iloc[idx]
            ev = {
                "id": f"EV-{idx + 1:04d}",
                "timestamp": now_str,
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "dst_port": row["dst_port"],
                "protocol": row["protocol"],
                "predicted_label": row["predicted_label"],
                "attack_category": row["attack_category"],
                "confidence_score": row["confidence_score"],
                "risk_severity": row["risk_severity"],
                "model_used": out["model_used"],
                "packet_count": int(float(raw.get("Total Fwd Packets", 5)) + float(raw.get("Total Backward Packets", 2))),
                "data_source_type": "dataset_replay",
            }
            st.session_state.events.append(ev)
            st.session_state.history.append({
                "timestamp": now_str,
                "module": "network_intrusion",
                "target": f"{row['src_ip']} -> {row['dst_ip']}:{row['dst_port']}",
                "model": out["model_used"],
                "prediction": row["predicted_label"],
                "confidence": f"{(row['confidence_score'] or 0)*100:.1f}%",
                "severity": row["risk_severity"],
                "origin": "dataset_replay",
            })
            if row["attack_category"] not in {"Benign", "Normal"} and len(st.session_state.alerts) < 10:
                st.session_state.alerts.append({
                    "id": len(st.session_state.alerts) + 1,
                    "title": f"{row['attack_category']} Detected from {row['src_ip']}",
                    "category": row["attack_category"],
                    "severity": row["risk_severity"],
                    "status": "Resolved" if len(st.session_state.alerts) < 2 else ("Investigating" if len(st.session_state.alerts) < 4 else "New"),
                    "source_ip": row["src_ip"],
                    "target_asset": f"{row['dst_ip']}:{row['dst_port']}",
                    "description": f"[Dataset Replay] {out['model_used']} classified {row['attack_category']} ({(row['confidence_score'] or 0)*100:.1f}% confidence).",
                    "recommended_action": row["recommended_actions"][0],
                    "analyst_notes": "",
                    "origin": "dataset_replay",
                    "created_at": now_str,
                })

    if anom_path.exists() and engine.get_loaded_status().get("anomaly_isoforest"):
        adf = pd.read_csv(anom_path).sample(n=18, random_state=42).reset_index(drop=True)
        aout = engine.detect_anomalies(adf)
        st.session_state.anomaly_events = aout["results"]

    if engine.get_loaded_status().get("phishing_url"):
        for u in [
            "https://docs.python.org/3/library/urllib.parse.html",
            "http://paypal-verify.security-update-portal.tk/auth/login?session=481920",
        ]:
            res = engine.predict_phishing_url(u, "xgboost")
            st.session_state.phishing_scans.append(res)

    st.session_state.initialized = True


def _kpi_card(label: str, value: str, sub: str) -> None:
    st.markdown(
        f"""
        <div class="soc-kpi">
          <div class="soc-kpi-label">{label}</div>
          <div class="soc-kpi-value">{value}</div>
          <div class="soc-kpi-sub">{sub}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _plotly_dark_layout(fig: go.Figure, height: int = 340) -> go.Figure:
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(11, 19, 43, 0.35)",
        height=height,
        margin=dict(l=20, r=20, t=38, b=24),
        font=dict(color="#E2E8F0"),
    )
    return fig


def render_dashboard(engine: CyberShieldInferenceEngine) -> None:
    st.title("🛡️ CyberShield AI — SOC Command Center")
    st.caption("Real-time-style ML threat telemetry, replayed benchmark flows, and user-submitted security inspections.")

    col_btn1, col_btn2 = st.columns([1, 4])
    with col_btn1:
        if st.button("⚡ Replay 3 Dataset Flows", use_container_width=True):
            cicids_path = DATASET_DIR / "cicids2017_benchmark.csv"
            if cicids_path.exists():
                df = pd.read_csv(cicids_path).sample(n=3)
                out = engine.predict_network_intrusion(df, "CICIDS2017", "xgboost")
                now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                for row in out["results"]:
                    st.session_state.events.insert(0, {
                        "id": f"EV-{uuid.uuid4().hex[:6].upper()}",
                        "timestamp": now_str,
                        "src_ip": row["src_ip"],
                        "dst_ip": row["dst_ip"],
                        "dst_port": row["dst_port"],
                        "protocol": row["protocol"],
                        "predicted_label": row["predicted_label"],
                        "attack_category": row["attack_category"],
                        "confidence_score": row["confidence_score"],
                        "risk_severity": row["risk_severity"],
                        "model_used": out["model_used"],
                        "packet_count": 24,
                        "data_source_type": "dataset_replay",
                    })
                    st.session_state.history.insert(0, {
                        "timestamp": now_str,
                        "module": "network_intrusion",
                        "target": f"{row['src_ip']} -> {row['dst_ip']}:{row['dst_port']}",
                        "model": out["model_used"],
                        "prediction": row["predicted_label"],
                        "confidence": f"{(row['confidence_score'] or 0)*100:.1f}%",
                        "severity": row["risk_severity"],
                        "origin": "dataset_replay",
                    })
                    if row["attack_category"] not in {"Benign", "Normal"}:
                        st.session_state.alerts.insert(0, {
                            "id": len(st.session_state.alerts) + 1,
                            "title": f"Replayed {row['attack_category']} from {row['src_ip']}",
                            "category": row["attack_category"],
                            "severity": row["risk_severity"],
                            "status": "New",
                            "source_ip": row["src_ip"],
                            "target_asset": f"{row['dst_ip']}:{row['dst_port']}",
                            "description": f"[Dataset Replay] {out['model_used']} detected {row['attack_category']}.",
                            "recommended_action": row["recommended_actions"][0],
                            "analyst_notes": "",
                            "origin": "dataset_replay",
                            "created_at": now_str,
                        })
                st.toast("Replayed 3 CICIDS2017 flows through XGBoost.", icon="⚡")

    events_df = pd.DataFrame(st.session_state.events)
    alerts_df = pd.DataFrame(st.session_state.alerts)
    phish_df = pd.DataFrame(st.session_state.phishing_scans)
    anom_df = pd.DataFrame(st.session_state.anomaly_events)

    total_events = len(events_df)
    threats_cnt = int((~events_df["attack_category"].isin(["Benign", "Normal"])).sum()) if not events_df.empty else 0
    crit_cnt = int(((alerts_df["severity"] == "Critical") & (alerts_df["status"] != "Resolved")).sum()) if not alerts_df.empty else 0
    susp_ips = int(events_df.loc[~events_df["attack_category"].isin(["Benign", "Normal"]), "src_ip"].nunique()) if not events_df.empty else 0
    phish_cnt = int((phish_df["predicted_label"] == "Suspicious").sum()) if not phish_df.empty else 0
    anom_cnt = int((anom_df["is_anomaly"] == True).sum()) if not anom_df.empty else 0  # noqa: E712

    threat_ratio = (threats_cnt / total_events) if total_events else 0.0
    risk_score = round(min(max(threat_ratio * 45 + min(crit_cnt * 4.5, 30) + min(phish_cnt * 2.5, 15) + min(anom_cnt * 1.5, 10), 8.0), 99.0), 1)

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    with c1:
        _kpi_card("Network Events", str(total_events), f"{threat_ratio*100:.1f}% threat rate")
    with c2:
        _kpi_card("Threats Detected", str(threats_cnt), "ML-classified intrusions")
    with c3:
        _kpi_card("Critical Alerts", str(crit_cnt), "Unresolved critical")
    with c4:
        _kpi_card("Suspicious IPs", str(susp_ips), "Distinct threat sources")
    with c5:
        _kpi_card("Phishing URLs", str(phish_cnt), "Static lexical hits")
    with c6:
        _kpi_card("Risk Score", f"{risk_score}/100", f"{anom_cnt} anomalies flagged")

    st.markdown("---")

    ch1, ch2 = st.columns([3, 2])
    with ch1:
        if not events_df.empty:
            cat_counts = events_df["attack_category"].value_counts().reset_index()
            cat_counts.columns = ["Attack Category", "Count"]
            fig_cat = px.bar(
                cat_counts,
                x="Attack Category",
                y="Count",
                color="Attack Category",
                title="Attack Category Distribution",
                color_discrete_sequence=["#00FF9D", "#EF4444", "#7C3AED", "#3B82F6", "#F59E0B", "#06B6D4"],
            )
            st.plotly_chart(_plotly_dark_layout(fig_cat), use_container_width=True)
    with ch2:
        if not events_df.empty:
            sev_counts = events_df["risk_severity"].value_counts().reset_index()
            sev_counts.columns = ["Severity", "Count"]
            fig_sev = px.pie(
                sev_counts,
                names="Severity",
                values="Count",
                hole=0.55,
                title="Threat Severity Breakdown",
                color="Severity",
                color_discrete_map={"Critical": "#EF4444", "High": "#F59E0B", "Medium": "#3B82F6", "Low": "#00FF9D"},
            )
            st.plotly_chart(_plotly_dark_layout(fig_sev), use_container_width=True)

    st.subheader("Live / Replayed Telemetry Stream")
    if not events_df.empty:
        st.dataframe(
            events_df[["timestamp", "src_ip", "dst_ip", "dst_port", "attack_category", "confidence_score", "risk_severity", "data_source_type"]].head(12),
            use_container_width=True,
            hide_index=True,
        )


def render_network_intrusion(engine: CyberShieldInferenceEngine) -> None:
    st.title("🌐 Network Intrusion Detection")
    st.caption("Upload CICIDS2017 or UNSW-NB15 CSV flows, validate schemas, and classify attacks with Random Forest / XGBoost + SHAP.")

    col1, col2, col3 = st.columns([2, 1, 1])
    with col1:
        uploaded = st.file_uploader("Upload Network Traffic CSV", type=["csv"])
    with col2:
        sample_choice = st.selectbox("Or Load Built-in Sample", ["None", "CICIDS2017 Sample", "UNSW-NB15 Sample"])
    with col3:
        model_choice = st.selectbox("ML Classifier", ["xgboost", "random_forest"], format_func=lambda x: "XGBoost" if x == "xgboost" else "Random Forest")

    df = None
    source_tag = "uploaded_csv"
    if uploaded is not None:
        df = clean_dataframe_columns(pd.read_csv(uploaded, low_memory=False))
    elif sample_choice == "CICIDS2017 Sample":
        df = clean_dataframe_columns(pd.read_csv(SAMPLES_DIR / "sample_cicids2017.csv"))
        source_tag = "dataset_replay"
    elif sample_choice == "UNSW-NB15 Sample":
        df = clean_dataframe_columns(pd.read_csv(SAMPLES_DIR / "sample_unsw_nb15.csv"))
        source_tag = "dataset_replay"

    if df is not None and not df.empty:
        guessed_profile = detect_dataset_profile(list(df.columns))
        profile = st.radio("Dataset Schema Profile", ["CICIDS2017", "UNSW-NB15"], index=0 if guessed_profile == "CICIDS2017" else 1, horizontal=True)
        req_cols = UNSW_NB15_NUMERIC_FEATURES + UNSW_NB15_CATEGORICAL_FEATURES if profile == "UNSW-NB15" else CICIDS2017_NUMERIC_FEATURES
        col_set = {c.lower() for c in df.columns}
        missing = [c for c in req_cols if c.lower() not in col_set]

        if not missing:
            st.success(f"Schema validated for {profile} ({len(df)} rows, {len(df.columns)} columns).")
        else:
            st.warning(f"{len(missing)} expected {profile} columns missing (handled via pipeline median/mode imputation): {', '.join(missing[:6])}")

        with st.expander("Preview Uploaded Dataset (First 10 rows)", expanded=False):
            st.dataframe(df.head(10), use_container_width=True)

        if st.button("🚀 Start Threat Analysis", type="primary"):
            with st.spinner("Running preprocessing, ML inference, and SHAP attribution..."):
                res = engine.predict_network_intrusion(df.head(500), dataset_profile=profile, model_choice=model_choice)

            res_df = pd.DataFrame(res["results"])
            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            for row in res["results"][:40]:
                st.session_state.events.insert(0, {
                    "id": f"EV-{uuid.uuid4().hex[:6].upper()}",
                    "timestamp": now_str,
                    "src_ip": row["src_ip"],
                    "dst_ip": row["dst_ip"],
                    "dst_port": row["dst_port"],
                    "protocol": row["protocol"],
                    "predicted_label": row["predicted_label"],
                    "attack_category": row["attack_category"],
                    "confidence_score": row["confidence_score"],
                    "risk_severity": row["risk_severity"],
                    "model_used": res["model_used"],
                    "packet_count": 15,
                    "data_source_type": source_tag,
                })
                st.session_state.history.insert(0, {
                    "timestamp": now_str,
                    "module": "network_intrusion",
                    "target": f"{row['src_ip']} -> {row['dst_ip']}:{row['dst_port']}",
                    "model": res["model_used"],
                    "prediction": row["predicted_label"],
                    "confidence": f"{(row['confidence_score'] or 0)*100:.1f}%",
                    "severity": row["risk_severity"],
                    "origin": source_tag,
                })
            for row in res["results"]:
                if row["attack_category"] not in {"Benign", "Normal"}:
                    st.session_state.alerts.insert(0, {
                        "id": len(st.session_state.alerts) + 1,
                        "title": f"{row['attack_category']} Intrusion from {row['src_ip']}",
                        "category": row["attack_category"],
                        "severity": row["risk_severity"],
                        "status": "New",
                        "source_ip": row["src_ip"],
                        "target_asset": f"{row['dst_ip']}:{row['dst_port']}",
                        "description": f"{res['model_used']} detected {row['attack_category']} ({(row['confidence_score'] or 0)*100:.1f}% conf).",
                        "recommended_action": row["recommended_actions"][0],
                        "analyst_notes": "",
                        "origin": source_tag,
                        "created_at": now_str,
                    })
                    if len(st.session_state.alerts) > 120:
                        break

            m1, m2, m3, m4 = st.columns(4)
            with m1:
                _kpi_card("Model Used", res["model_used"], profile)
            with m2:
                _kpi_card("Total Analyzed", str(res["total_records"]), "Network flows")
            with m3:
                _kpi_card("Threats Detected", str(res["threats_detected"]), "Malicious flows")
            with m4:
                _kpi_card("Benign Traffic", str(res["benign_count"]), "Normal flows")

            st.session_state.last_nid_results = res

        if "last_nid_results" in st.session_state:
            res = st.session_state.last_nid_results
            res_df = pd.DataFrame(res["results"])

            f1, f2 = st.columns(2)
            with f1:
                cat_sel = st.multiselect("Filter by Attack Category", options=res["supported_categories"], default=[])
            with f2:
                sev_sel = st.multiselect("Filter by Severity", options=["Critical", "High", "Medium", "Low"], default=[])

            filtered = res_df.copy()
            if cat_sel:
                filtered = filtered[filtered["attack_category"].isin(cat_sel)]
            if sev_sel:
                filtered = filtered[filtered["risk_severity"].isin(sev_sel)]

            st.dataframe(
                filtered[["row_index", "src_ip", "dst_ip", "dst_port", "protocol", "predicted_label", "attack_category", "confidence_score", "risk_severity"]],
                use_container_width=True,
                hide_index=True,
            )

            st.download_button(
                "📥 Download Analysis Report (CSV)",
                data=filtered.drop(columns=["top_contributing_features", "recommended_actions"]).to_csv(index=False),
                file_name="cybershield_nid_report.csv",
                mime="text/csv",
            )

            if not filtered.empty:
                sel_idx = st.selectbox("Inspect Row SHAP Explanation & Mitigation", options=filtered["row_index"].tolist())
                chosen = next(r for r in res["results"] if r["row_index"] == sel_idx)
                c_left, c_right = st.columns(2)
                with c_left:
                    st.markdown("**Top Contributing Features (SHAP)**")
                    st.dataframe(pd.DataFrame(chosen["top_contributing_features"]), use_container_width=True, hide_index=True)
                with c_right:
                    st.markdown("**Recommended Defensive Actions**")
                    for act in chosen["recommended_actions"]:
                        st.info(act)


def render_phishing_scanner(engine: CyberShieldInferenceEngine) -> None:
    st.title("🔗 Static Phishing URL Scanner")
    st.caption("Zero-execution lexical & structural ML analysis. Submitted URLs are NEVER visited or fetched.")

    preset = st.selectbox(
        "Quick-Fill Test URL",
        [
            "Custom Input",
            "https://docs.python.org/3/library/urllib.parse.html",
            "http://paypal-verify.security-update-portal.tk/auth/login?session=481920&redirect=//verify",
            "http://198.51.100.42:8080/microsoft/verify_account.php?id=9912",
        ],
    )
    default_url = "" if preset == "Custom Input" else preset
    col1, col2 = st.columns([3, 1])
    with col1:
        url_input = st.text_input("Target URL", value=default_url, placeholder="https://example.com/login")
    with col2:
        model_choice = st.selectbox("Classifier", ["xgboost", "random_forest", "logistic_regression"])

    if st.button("🔍 Scan URL Statically", type="primary") and url_input.strip():
        res = engine.predict_phishing_url(url_input.strip(), model_choice=model_choice)
        st.session_state.phishing_scans.insert(0, res)
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        st.session_state.history.insert(0, {
            "timestamp": now_str,
            "module": "phishing_url",
            "target": res["url"][:120],
            "model": f"{model_choice} (Phishing URL)",
            "prediction": res["predicted_label"],
            "confidence": f"{res['confidence_score']*100:.1f}%",
            "severity": res["risk_level"],
            "origin": "user_input",
        })
        if res["predicted_label"] == "Suspicious":
            st.session_state.alerts.insert(0, {
                "id": len(st.session_state.alerts) + 1,
                "title": f"Suspicious Phishing URL: {res['domain']}",
                "category": "Phishing URL",
                "severity": res["risk_level"],
                "status": "New",
                "source_ip": None,
                "target_asset": res["domain"],
                "description": f"Static URL model ({model_choice}) flagged {res['url'][:120]} ({res['risk_score']}/100 risk).",
                "recommended_action": res["recommendations"][0],
                "analyst_notes": "",
                "origin": "user_input",
                "created_at": now_str,
            })

        st.markdown(f'<div class="soc-warn">⚠️ <b>Uncertainty Notice:</b> {res["uncertainty_notice"]}</div>', unsafe_allow_html=True)
        st.markdown("")

        c1, c2 = st.columns([1, 2])
        with c1:
            fig_gauge = go.Figure(go.Indicator(
                mode="gauge+number",
                value=res["risk_score"],
                title={"text": f"{res['predicted_label']} ({res['risk_level']})"},
                gauge={
                    "axis": {"range": [0, 100]},
                    "bar": {"color": "#EF4444" if res["predicted_label"] == "Suspicious" else "#00FF9D"},
                    "steps": [
                        {"range": [0, 35], "color": "rgba(0,255,157,0.15)"},
                        {"range": [35, 65], "color": "rgba(245,158,11,0.2)"},
                        {"range": [65, 100], "color": "rgba(239,68,68,0.25)"},
                    ],
                },
            ))
            st.plotly_chart(_plotly_dark_layout(fig_gauge, height=270), use_container_width=True)
            st.metric("Confidence", f"{res['confidence_score']*100:.1f}%")
        with c2:
            contrib_df = pd.DataFrame(res["feature_contributions"])
            fig_shap = px.bar(
                contrib_df,
                x="shap_impact",
                y="feature",
                orientation="h",
                title="Feature Contribution Breakdown (SHAP / Coefficients)",
                color=contrib_df["shap_impact"].apply(lambda v: "Increases Risk" if v >= 0 else "Reduces Risk"),
                color_discrete_map={"Increases Risk": "#EF4444", "Reduces Risk": "#00FF9D"},
            )
            st.plotly_chart(_plotly_dark_layout(fig_shap, height=340), use_container_width=True)

        st.subheader("Extracted Lexical Indicators & Security Recommendations")
        col_a, col_b = st.columns(2)
        with col_a:
            feat_items = pd.DataFrame(list(res["extracted_features"].items()), columns=["Feature", "Value"])
            st.dataframe(feat_items, use_container_width=True, height=280, hide_index=True)
        with col_b:
            for rec in res["recommendations"]:
                st.info(rec)


def render_anomaly_detection(engine: CyberShieldInferenceEngine) -> None:
    st.title("📡 Behavioral Anomaly Detection (Isolation Forest)")
    st.caption("Identify unusual packet rates, byte spikes, connection frequencies, and baseline statistical deviations.")

    c1, c2 = st.columns([2, 1])
    with c1:
        uploaded = st.file_uploader("Upload Behavioral Telemetry CSV", type=["csv"], key="anom_csv")
    with c2:
        run_sample = st.button("▶ Run on Built-in Sample Telemetry", use_container_width=True)

    df = None
    source_tag = "uploaded_csv"
    if uploaded is not None:
        df = clean_dataframe_columns(pd.read_csv(uploaded, low_memory=False))
    elif run_sample:
        df = clean_dataframe_columns(pd.read_csv(SAMPLES_DIR / "sample_anomaly_traffic.csv"))
        source_tag = "dataset_replay"

    if df is not None and not df.empty:
        out = engine.detect_anomalies(df.head(500))
        st.session_state.anomaly_events = out["results"]
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        for r in out["results"][:25]:
            st.session_state.history.insert(0, {
                "timestamp": now_str,
                "module": "anomaly_detection",
                "target": f"{r['source_ip']}:{r['destination_port']}",
                "model": "Isolation Forest",
                "prediction": r["activity_status"],
                "confidence": f"{r['anomaly_score']}/100",
                "severity": r["risk_level"],
                "origin": source_tag,
            })

    if st.session_state.anomaly_events:
        adf = pd.DataFrame(st.session_state.anomaly_events)
        anom_cnt = int((adf["is_anomaly"] == True).sum())  # noqa: E712
        norm_cnt = len(adf) - anom_cnt
        k1, k2, k3 = st.columns(3)
        with k1:
            _kpi_card("Total Records", str(len(adf)), "Evaluated flows")
        with k2:
            _kpi_card("Normal Activity", str(norm_cnt), "Within baseline")
        with k3:
            _kpi_card("Anomalous Activity", str(anom_cnt), f"{(anom_cnt/len(adf))*100:.1f}% rate")

        fig_sc = px.scatter(
            adf,
            x="row_index",
            y="anomaly_score",
            color="activity_status",
            hover_data=["source_ip", "destination_port", "packet_rate", "byte_volume", "risk_level"],
            title="Isolation Forest Anomaly Score Timeline",
            color_discrete_map={"Anomalous": "#EF4444", "Normal": "#00FF9D"},
        )
        st.plotly_chart(_plotly_dark_layout(fig_sc), use_container_width=True)

        st.dataframe(
            adf[["row_index", "source_ip", "destination_port", "packet_rate", "byte_volume", "anomaly_score", "activity_status", "risk_level"]],
            use_container_width=True,
            hide_index=True,
        )

        anom_rows = [r for r in st.session_state.anomaly_events if r["is_anomaly"]]
        if anom_rows:
            st.subheader("Top Anomalous Deviation Explanation")
            chosen_ip = st.selectbox("Select Anomalous Event", options=range(len(anom_rows)), format_func=lambda i: f"{anom_rows[i]['source_ip']} (Score {anom_rows[i]['anomaly_score']})")
            st.dataframe(pd.DataFrame(anom_rows[chosen_ip]["top_deviations"]), use_container_width=True, hide_index=True)


def render_threat_intelligence() -> None:
    st.title("🌍 Threat Intelligence")
    abuse_key = _get_secret("ABUSEIPDB_API_KEY")
    if abuse_key:
        st.success("External AbuseIPDB key configured in Streamlit Secrets.")
    else:
        st.info("No external threat feed API keys configured in Streamlit Secrets. Displaying dataset-derived and analyst-scanned intelligence only (zero fabricated live feeds).")

    events_df = pd.DataFrame(st.session_state.events)
    threats_df = events_df[~events_df["attack_category"].isin(["Benign", "Normal"])] if not events_df.empty else pd.DataFrame()

    if threats_df.empty:
        st.warning("No malicious events recorded yet in this session.")
        return

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Suspicious Source IPs (Dataset-Derived)")
        ip_agg = (
            threats_df.groupby("src_ip")
            .agg(events=("id", "count"), categories=("attack_category", lambda s: ", ".join(sorted(set(s)))), max_severity=("risk_severity", "first"))
            .reset_index()
            .sort_values("events", ascending=False)
        )
        st.dataframe(ip_agg, use_container_width=True, hide_index=True)
    with c2:
        st.subheader("Detected Threat Categories & Mitigations")
        for cat in threats_df["attack_category"].unique():
            with st.expander(f"🛡️ {cat}"):
                for rec in DEFENSIVE_RECOMMENDATIONS.get(cat, DEFENSIVE_RECOMMENDATIONS["Generic"]):
                    st.write(f"- {rec}")

    if abuse_key:
        st.subheader("Live AbuseIPDB Reputation Check")
        ip_query = st.text_input("IPv4 Address to Query")
        if st.button("Lookup IP") and ip_query.strip():
            r = httpx.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": abuse_key, "Accept": "application/json"},
                params={"ipAddress": ip_query.strip(), "maxAgeInDays": "90"},
                timeout=8.0,
            )
            st.json(r.json())


def render_security_alerts() -> None:
    st.title("🚨 Security Alerts Management")
    alerts = st.session_state.alerts
    if not alerts:
        st.info("No security alerts generated yet.")
        return

    f1, f2, f3 = st.columns(3)
    with f1:
        sev_f = st.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"])
    with f2:
        stat_f = st.selectbox("Status", ["All", "New", "Investigating", "Resolved"])
    with f3:
        search_q = st.text_input("Search Alerts", placeholder="IP, category, or title")

    filtered = [
        a for a in alerts
        if (sev_f == "All" or a["severity"] == sev_f)
        and (stat_f == "All" or a["status"] == stat_f)
        and (not search_q.strip() or search_q.lower() in (a["title"] + a["description"] + (a.get("source_ip") or "")).lower())
    ]

    st.dataframe(
        pd.DataFrame(filtered)[["id", "title", "category", "severity", "status", "source_ip", "origin", "created_at"]] if filtered else pd.DataFrame(),
        use_container_width=True,
        hide_index=True,
    )

    if filtered:
        st.subheader("Triage & Update Alert")
        sel_id = st.selectbox("Select Alert ID", options=[a["id"] for a in filtered])
        target = next(a for a in st.session_state.alerts if a["id"] == sel_id)
        st.write(f"**Description:** {target['description']}")
        st.write(f"**Recommended Action:** {target['recommended_action']}")
        new_status = st.selectbox("Update Status", ["New", "Investigating", "Resolved"], index=["New", "Investigating", "Resolved"].index(target["status"]))
        notes = st.text_area("Analyst Notes", value=target.get("analyst_notes", ""))
        if st.button("Save Alert Update", type="primary"):
            target["status"] = new_status
            target["analyst_notes"] = notes
            st.success(f"Alert #{sel_id} updated to {new_status}.")


def render_prediction_history() -> None:
    st.title("📜 Prediction History")
    hist_df = pd.DataFrame(st.session_state.history)
    if hist_df.empty:
        st.info("No predictions recorded yet.")
        return

    c1, c2 = st.columns(2)
    with c1:
        mod_f = st.selectbox("Module", ["All", "network_intrusion", "phishing_url", "anomaly_detection"])
    with c2:
        q = st.text_input("Search Target / Prediction")

    view = hist_df.copy()
    if mod_f != "All":
        view = view[view["module"] == mod_f]
    if q.strip():
        view = view[view["target"].str.contains(q, case=False, na=False) | view["prediction"].str.contains(q, case=False, na=False)]

    st.dataframe(view, use_container_width=True, hide_index=True)


def render_model_performance(engine: CyberShieldInferenceEngine) -> None:
    st.title("📊 ML Model Performance & SHAP Importances")
    st.caption("Real holdout evaluation metrics loaded from backend/ml/evaluation/evaluation_report.json (never hardcoded).")

    metrics = engine.load_evaluation_metrics()
    if not metrics:
        st.error("evaluation_report.json not found.")
        return

    summary_df = pd.DataFrame([
        {
            "Model": m["model_name"],
            "Task": m["task_type"],
            "Dataset": m["dataset_name"],
            "Rows": m["dataset_rows"],
            "Accuracy": f"{(m.get('accuracy') or 0)*100:.2f}%",
            "Precision": f"{(m.get('precision_score') or 0)*100:.2f}%",
            "Recall": f"{(m.get('recall_score') or 0)*100:.2f}%",
            "F1-Score": f"{(m.get('f1_score') or 0)*100:.2f}%",
            "ROC-AUC": m.get("roc_auc"),
            "FPR": f"{(m.get('false_positive_rate') or 0)*100:.2f}%",
            "Train Time (s)": m.get("training_time_sec"),
        }
        for m in metrics
    ])
    st.dataframe(summary_df, use_container_width=True, hide_index=True)

    comp_rows = [
        {"Model": m["model_name"], "Accuracy (%)": round((m.get("accuracy") or 0) * 100, 2), "F1-Score (%)": round((m.get("f1_score") or 0) * 100, 2)}
        for m in metrics
    ]
    fig_cmp = px.bar(
        pd.DataFrame(comp_rows).melt(id_vars="Model", var_name="Metric", value_name="Score"),
        x="Model",
        y="Score",
        color="Metric",
        barmode="group",
        title="Cross-Model Holdout Comparison (%)",
        color_discrete_sequence=["#00FF9D", "#7C3AED"],
    )
    st.plotly_chart(_plotly_dark_layout(fig_cmp, height=380), use_container_width=True)

    sel_name = st.selectbox("Inspect Model Confusion Matrix & SHAP Features", [m["model_name"] for m in metrics])
    chosen = next(m for m in metrics if m["model_name"] == sel_name)

    c1, c2 = st.columns(2)
    with c1:
        cm = chosen.get("confusion_matrix")
        if cm:
            fig_cm = px.imshow(
                cm["matrix"],
                x=cm["labels"],
                y=cm["labels"],
                text_auto=True,
                color_continuous_scale="Viridis",
                title="Confusion Matrix",
                labels=dict(x="Predicted", y="Actual"),
            )
            st.plotly_chart(_plotly_dark_layout(fig_cm, height=380), use_container_width=True)
    with c2:
        shap_items = chosen.get("shap_importance") or []
        if shap_items:
            sdf = pd.DataFrame(shap_items[:12])
            fig_sh = px.bar(
                sdf.iloc[::-1],
                x="normalized_pct",
                y="feature",
                orientation="h",
                title="Global SHAP Feature Importance (%)",
                color_discrete_sequence=["#00FF9D"],
            )
            st.plotly_chart(_plotly_dark_layout(fig_sh, height=380), use_container_width=True)


def main() -> None:
    engine = get_engine()
    _init_session_state(engine)

    api_base = _get_secret("API_BASE_URL")
    with st.sidebar:
        st.markdown("## 🛡️ CYBERSHIELD AI")
        st.caption("Enterprise SOC & ML Threat Platform")
        page = st.radio(
            "Navigation",
            [
                "Security Dashboard",
                "Network Intrusion Detection",
                "Phishing URL Scanner",
                "Anomaly Detection",
                "Threat Intelligence",
                "Security Alerts",
                "Prediction History",
                "Model Performance",
            ],
        )
        st.markdown("---")
        status = engine.get_loaded_status()
        st.markdown("**ML Bundles Ready:**")
        for k, ok in status.items():
            st.markdown(f"{'🟢' if ok else '🔴'} `{k}`")

        st.markdown("---")
        if api_base:
            st.success("Remote FastAPI Connected")
        else:
            st.info("Standalone Cloud ML Mode\n(FastAPI/MySQL not separately configured)")

    if not api_base:
        st.markdown(
            '<div class="soc-banner">⚡ <b>Deployment Mode:</b> Running live ML models (XGBoost, Random Forest, Logistic Regression, Isolation Forest + SHAP) directly in Streamlit Cloud. History &amp; alerts persist for your active session; connect a hosted FastAPI + MySQL backend via <code>API_BASE_URL</code> in Streamlit Secrets for multi-user database persistence.</div>',
            unsafe_allow_html=True,
        )

    pages = {
        "Security Dashboard": lambda: render_dashboard(engine),
        "Network Intrusion Detection": lambda: render_network_intrusion(engine),
        "Phishing URL Scanner": lambda: render_phishing_scanner(engine),
        "Anomaly Detection": lambda: render_anomaly_detection(engine),
        "Threat Intelligence": render_threat_intelligence,
        "Security Alerts": render_security_alerts,
        "Prediction History": render_prediction_history,
        "Model Performance": lambda: render_model_performance(engine),
    }
    pages[page]()


if __name__ == "__main__":
    main()
