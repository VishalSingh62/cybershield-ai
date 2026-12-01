"""Comprehensive end-to-end integration tests for CyberShield AI API & ML pipelines."""

import io
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Use isolated test SQLite DB for deterministic CI/local unit testing unless TEST_DATABASE_URL is set
TEST_DB_PATH = BACKEND_DIR / "tests" / "test_cybershield.db"
if TEST_DB_PATH.exists():
    TEST_DB_PATH.unlink()

TEST_DB_URL = os.environ.get("TEST_DATABASE_URL", f"sqlite:///{TEST_DB_PATH}")
os.environ["DATABASE_URL"] = TEST_DB_URL

from app.database.session import Base, engine as app_engine, get_db  # noqa: E402
from app.database.seed import seed_initial_data  # noqa: E402
from main import app  # noqa: E402
from ml.inference.predictor import inference_engine  # noqa: E402


engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False} if TEST_DB_URL.startswith("sqlite") else {},
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(scope="module")
def client():
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()

    with TestClient(app) as c:
        yield c

    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    app_engine.dispose()
    if TEST_DB_PATH.exists():
        try:
            TEST_DB_PATH.unlink()
        except PermissionError:
            pass


def test_ml_models_loaded():
    status = inference_engine.get_loaded_status()
    assert status["cicids2017_nid"] is True
    assert status["unsw_nb15_nid"] is True
    assert status["phishing_url"] is True
    assert status["anomaly_isoforest"] is True


def test_health_endpoint(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "operational"
    assert all(body["models_ready"].values())


def test_protected_endpoints_require_jwt(client: TestClient):
    assert client.get("/api/dashboard/stats").status_code == 401
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/history").status_code == 401


def test_register_login_and_full_soc_workflow(client: TestClient):
    # 1. Register new analyst
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "qa_analyst",
            "email": "qa_analyst@cybershield.ai",
            "full_name": "QA Security Analyst",
            "password": "StrongPassword!2026",
        },
    )
    assert reg.status_code == 201, reg.text
    reg_data = reg.json()
    assert reg_data["user"]["role"] == "Security Analyst"
    assert "access_token" in reg_data

    # 2. Login with newly registered user
    login = client.post(
        "/api/auth/login",
        json={"username_or_email": "qa_analyst", "password": "StrongPassword!2026"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 3. Dashboard stats & replay
    dash = client.get("/api/dashboard/stats", headers=headers)
    assert dash.status_code == 200
    assert dash.json()["kpis"]["total_network_events"] > 0

    replay = client.post("/api/dashboard/replay-event?count=2", headers=headers)
    assert replay.status_code == 200
    assert replay.json()["data_source_type"] == "dataset_replay"
    assert replay.json()["replayed_count"] == 2

    # 4. Reject non-CSV upload
    bad_up = client.post(
        "/api/network/upload",
        headers=headers,
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert bad_up.status_code == 400

    # 5. Upload sample CICIDS2017 CSV & run XGBoost analysis
    sample_csv_path = BACKEND_DIR / "ml" / "datasets" / "samples" / "sample_cicids2017.csv"
    with open(sample_csv_path, "rb") as f:
        up = client.post(
            "/api/network/upload",
            headers=headers,
            files={"file": ("sample_cicids2017.csv", f, "text/csv")},
        )
    assert up.status_code == 200, up.text
    up_body = up.json()
    assert up_body["validation_status"] == "valid"
    assert up_body["dataset_profile_guess"] == "CICIDS2017"

    analyze = client.post(
        "/api/network/analyze",
        headers=headers,
        json={
            "upload_id": up_body["upload_id"],
            "model_choice": "xgboost",
            "dataset_profile": "CICIDS2017",
            "create_alerts": True,
        },
    )
    assert analyze.status_code == 200, analyze.text
    an_body = analyze.json()
    assert an_body["total_records"] == up_body["row_count"]
    assert len(an_body["results"][0]["top_contributing_features"]) > 0
    for row in an_body["results"]:
        assert row["attack_category"] in an_body["supported_categories"]

    # 6. Upload sample UNSW-NB15 CSV & run Random Forest
    unsw_csv_path = BACKEND_DIR / "ml" / "datasets" / "samples" / "sample_unsw_nb15.csv"
    with open(unsw_csv_path, "rb") as f:
        up_unsw = client.post(
            "/api/network/upload",
            headers=headers,
            files={"file": ("sample_unsw_nb15.csv", f, "text/csv")},
        )
    assert up_unsw.status_code == 200
    assert up_unsw.json()["dataset_profile_guess"] == "UNSW-NB15"

    an_unsw = client.post(
        "/api/network/analyze",
        headers=headers,
        json={
            "upload_id": up_unsw.json()["upload_id"],
            "model_choice": "random_forest",
            "dataset_profile": "UNSW-NB15",
            "create_alerts": False,
        },
    )
    assert an_unsw.status_code == 200
    assert an_unsw.json()["dataset_profile"] == "UNSW-NB15"

    # 7. Phishing URL scanner across models + mandatory uncertainty notice
    for model_name in ["xgboost", "random_forest", "logistic_regression"]:
        phish = client.post(
            "/api/phishing/scan",
            headers=headers,
            json={
                "url": "http://paypal-verify.security-update-portal.tk/auth/login?session=481920",
                "model_choice": model_name,
            },
        )
        assert phish.status_code == 200
        p_body = phish.json()
        assert p_body["predicted_label"] == "Suspicious"
        assert "never visited or executed" in p_body["uncertainty_notice"]

    legit_phish = client.post(
        "/api/phishing/scan",
        headers=headers,
        json={"url": "https://docs.python.org/3/library/json.html", "model_choice": "xgboost"},
    )
    assert legit_phish.status_code == 200
    assert legit_phish.json()["predicted_label"] == "Legitimate"
    assert "does not guarantee" in legit_phish.json()["uncertainty_notice"]

    # 8. Anomaly detection CSV upload
    anom_csv_path = BACKEND_DIR / "ml" / "datasets" / "samples" / "sample_anomaly_traffic.csv"
    with open(anom_csv_path, "rb") as f:
        anom = client.post(
            "/api/anomaly/upload-detect",
            headers=headers,
            files={"file": ("sample_anomaly_traffic.csv", f, "text/csv")},
        )
    assert anom.status_code == 200, anom.text
    assert anom.json()["total_records"] > 0
    assert anom.json()["model_used"] == "Isolation Forest"

    # 9. Threat Intelligence
    intel = client.get("/api/threats", headers=headers)
    assert intel.status_code == 200
    assert intel.json()["feed_status"]["active_mode"] == "dataset_derived"
    assert len(intel.json()["suspicious_ips"]) > 0

    # 10. Alert Management (list + patch status)
    alerts = client.get("/api/alerts", headers=headers)
    assert alerts.status_code == 200
    alert_list = alerts.json()
    assert len(alert_list) > 0
    target_id = alert_list[0]["id"]
    patched = client.patch(
        f"/api/alerts/{target_id}",
        headers=headers,
        json={"status": "Resolved", "analyst_notes": "Verified & mitigated during QA test."},
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "Resolved"
    assert patched.json()["resolved_at"] is not None

    # 11. Prediction History, Model Metrics, Analytics, Audit Logs
    hist = client.get("/api/history", headers=headers)
    assert hist.status_code == 200
    assert len(hist.json()) > 0

    metrics = client.get("/api/models/metrics", headers=headers)
    assert metrics.status_code == 200
    assert len(metrics.json()["models"]) == 8

    analytics = client.get("/api/analytics", headers=headers)
    assert analytics.status_code == 200
    assert analytics.json()["summary"]["total_analyzed"] > 0

    audit = client.get("/api/audit-logs", headers=headers)
    assert audit.status_code == 200
    assert len(audit.json()) > 0
