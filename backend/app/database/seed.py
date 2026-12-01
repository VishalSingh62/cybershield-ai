"""Database schema bootstrap and initial ML-backed seed logic."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import pandas as pd
from sqlalchemy import create_engine, text
from sqlalchemy.engine.url import make_url
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging_config import logger
from app.core.security import hash_password
from app.database.session import Base, engine, SessionLocal
from app.models.db_models import (
    AnomalyEvent,
    ModelMetric,
    NetworkEvent,
    PhishingScan,
    Prediction,
    SecurityAlert,
    User,
)
from ml.inference.predictor import inference_engine
from ml.preprocessing.network_preprocessor import DEFENSIVE_RECOMMENDATIONS


def sync_model_metrics(db: Session) -> None:
    """Sync real evaluated model metrics from ml/evaluation/evaluation_report.json into MySQL."""
    eval_items = inference_engine.load_evaluation_metrics()
    for item in eval_items:
        existing = db.query(ModelMetric).filter(ModelMetric.model_key == item["model_key"]).first()
        trained_at = datetime.now(timezone.utc).replace(tzinfo=None)
        if existing:
            existing.model_name = item["model_name"]
            existing.task_type = item["task_type"]
            existing.dataset_name = item["dataset_name"]
            existing.dataset_rows = item["dataset_rows"]
            existing.accuracy = item.get("accuracy")
            existing.precision_score = item.get("precision_score")
            existing.recall_score = item.get("recall_score")
            existing.f1_score = item.get("f1_score")
            existing.roc_auc = item.get("roc_auc")
            existing.false_positive_rate = item.get("false_positive_rate")
            existing.training_time_sec = item.get("training_time_sec", 0.0)
            existing.confusion_matrix_json = item.get("confusion_matrix")
            existing.class_report_json = item.get("class_report")
            existing.shap_importance_json = item.get("shap_importance")
            existing.trained_at = trained_at
        else:
            db.add(
                ModelMetric(
                    model_key=item["model_key"],
                    model_name=item["model_name"],
                    task_type=item["task_type"],
                    dataset_name=item["dataset_name"],
                    dataset_rows=item["dataset_rows"],
                    accuracy=item.get("accuracy"),
                    precision_score=item.get("precision_score"),
                    recall_score=item.get("recall_score"),
                    f1_score=item.get("f1_score"),
                    roc_auc=item.get("roc_auc"),
                    false_positive_rate=item.get("false_positive_rate"),
                    training_time_sec=item.get("training_time_sec", 0.0),
                    confusion_matrix_json=item.get("confusion_matrix"),
                    class_report_json=item.get("class_report"),
                    shap_importance_json=item.get("shap_importance"),
                    trained_at=trained_at,
                )
            )
    db.commit()


def seed_initial_data(db: Session) -> None:
    """Create default SOC users and replay initial benchmark telemetry via real ML models."""
    # 1. Seed Admin & Security Analyst accounts if none exist
    if db.query(User).count() == 0:
        admin = User(
            username="admin",
            email="admin@cybershield.ai",
            full_name="SOC Administrator",
            hashed_password=hash_password("CyberAdmin@2026"),
            role="Admin",
            is_active=True,
        )
        analyst = User(
            username="analyst",
            email="analyst@cybershield.ai",
            full_name="Lead Threat Analyst",
            hashed_password=hash_password("Analyst@2026"),
            role="Security Analyst",
            is_active=True,
        )
        db.add_all([admin, analyst])
        db.commit()
        logger.info("Seeded default Admin and Security Analyst accounts.")

    # 2. Sync real evaluated ML metrics
    sync_model_metrics(db)

    # 3. Seed initial dataset_replay events through real ML inference if DB is fresh
    if db.query(NetworkEvent).count() == 0:
        settings = get_settings()
        cicids_path = Path(settings.DATASET_DIR) / "cicids2017_benchmark.csv"
        anom_path = Path(settings.DATASET_DIR) / "anomaly_traffic_benchmark.csv"
        if cicids_path.exists() and inference_engine.get_loaded_status()["cicids2017_nid"]:
            df = pd.read_csv(cicids_path).sample(n=48, random_state=42).reset_index(drop=True)
            pred_out = inference_engine.predict_network_intrusion(df, "CICIDS2017", "xgboost")
            base_time = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=4)

            for idx, row_pred in enumerate(pred_out["results"]):
                raw_row = df.iloc[idx]
                ev_time = base_time + timedelta(minutes=idx * 5)
                pkt_cnt = int(float(raw_row.get("Total Fwd Packets", 1)) + float(raw_row.get("Total Backward Packets", 0)))
                byte_cnt = int(float(raw_row.get("Total Length of Fwd Packets", 120)) + float(raw_row.get("Total Length of Bwd Packets", 0)))

                ev = NetworkEvent(
                    user_id=1,
                    batch_id="seed_cicids_replay",
                    src_ip=row_pred["src_ip"],
                    dst_ip=row_pred["dst_ip"],
                    dst_port=row_pred["dst_port"],
                    protocol=row_pred["protocol"],
                    duration=float(raw_row.get("Flow Duration", 1000.0)),
                    packet_count=pkt_cnt,
                    byte_count=byte_cnt,
                    predicted_label=row_pred["predicted_label"],
                    attack_category=row_pred["attack_category"],
                    confidence_score=row_pred["confidence_score"],
                    risk_severity=row_pred["risk_severity"],
                    model_used=pred_out["model_used"],
                    top_features_json=row_pred["top_contributing_features"],
                    recommended_action="; ".join(row_pred["recommended_actions"]),
                    data_source_type="dataset_replay",
                    event_timestamp=ev_time,
                )
                db.add(ev)

                pred = Prediction(
                    user_id=1,
                    prediction_type="network_intrusion",
                    model_name=pred_out["model_used"],
                    target_identifier=f"{row_pred['src_ip']} -> {row_pred['dst_ip']}:{row_pred['dst_port']}",
                    predicted_label=row_pred["predicted_label"],
                    attack_category=row_pred["attack_category"],
                    confidence_score=row_pred["confidence_score"],
                    risk_severity=row_pred["risk_severity"],
                    data_source_type="dataset_replay",
                    details_json={"batch_id": "seed_cicids_replay"},
                    created_at=ev_time,
                )
                db.add(pred)
                db.flush()

                if row_pred["attack_category"] not in {"Benign", "Normal"} and idx % 2 == 0:
                    recs = DEFENSIVE_RECOMMENDATIONS.get(row_pred["attack_category"], ["Investigate source traffic."])
                    alert_status = "Resolved" if idx < 10 else ("Investigating" if idx < 20 else "New")
                    db.add(
                        SecurityAlert(
                            user_id=1,
                            prediction_id=pred.id,
                            title=f"{row_pred['attack_category']} Detected from {row_pred['src_ip']}",
                            category=row_pred["attack_category"],
                            severity=row_pred["risk_severity"],
                            status=alert_status,
                            description=(
                                f"[Dataset Replay] {pred_out['model_used']} identified {row_pred['attack_category']} "
                                f"targeting {row_pred['dst_ip']}:{row_pred['dst_port']}."
                            ),
                            source_ip=row_pred["src_ip"],
                            target_asset=f"{row_pred['dst_ip']}:{row_pred['dst_port']}",
                            recommended_action=recs[0],
                            data_source_type="dataset_replay",
                            resolved_at=ev_time + timedelta(minutes=15) if alert_status == "Resolved" else None,
                            created_at=ev_time,
                        )
                    )
            db.commit()

        if anom_path.exists() and inference_engine.get_loaded_status()["anomaly_isoforest"]:
            adf = pd.read_csv(anom_path).sample(n=25, random_state=42).reset_index(drop=True)
            aout = inference_engine.detect_anomalies(adf)
            for item in aout["results"]:
                db.add(
                    AnomalyEvent(
                        user_id=1,
                        batch_id="seed_anomaly_replay",
                        source_ip=item["source_ip"],
                        destination_port=item["destination_port"],
                        packet_rate=item["packet_rate"],
                        byte_volume=item["byte_volume"],
                        anomaly_score=item["anomaly_score"],
                        is_anomaly=item["is_anomaly"],
                        risk_level=item["risk_level"],
                        explanation_json=item["top_deviations"],
                        data_source_type="dataset_replay",
                    )
                )
            db.commit()

        if inference_engine.get_loaded_status()["phishing_url"]:
            sample_urls = [
                "https://docs.python.org/3/library/urllib.parse.html",
                "http://paypal-verify.security-update-portal.tk/auth/login?session=481920",
                "http://198.51.100.42:8080/microsoft/verify_account.php?id=9912",
            ]
            for u in sample_urls:
                res = inference_engine.predict_phishing_url(u, "xgboost")
                db.add(
                    PhishingScan(
                        user_id=1,
                        url=res["url"],
                        domain=res["domain"],
                        predicted_label=res["predicted_label"],
                        confidence_score=res["confidence_score"],
                        risk_level=res["risk_level"],
                        risk_score=res["risk_score"],
                        model_used=res["model_used"],
                        features_json=res["extracted_features"],
                        explanation_json=res["feature_contributions"],
                        recommendations_json=res["recommendations"],
                        uncertainty_notice=res["uncertainty_notice"],
                    )
                )
            db.commit()


def ensure_mysql_database_exists() -> None:
    """Create the target MySQL database if it does not already exist."""
    settings = get_settings()
    url = make_url(settings.sqlalchemy_database_url)
    db_name = url.database or settings.MYSQL_DATABASE
    server_url = url.set(database=None)
    tmp_engine = create_engine(server_url, pool_pre_ping=True)
    try:
        with tmp_engine.connect() as conn:
            conn.execute(
                text(
                    f"CREATE DATABASE IF NOT EXISTS `{db_name}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                )
            )
            conn.commit()
    finally:
        tmp_engine.dispose()


def init_database() -> None:
    ensure_mysql_database_exists()
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()


if __name__ == "__main__":
    init_database()
    print("Database initialized and seeded successfully.")
