from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
import uuid
import pandas as pd
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.database.session import get_db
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


router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
def get_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total_network_events = db.query(func.count(NetworkEvent.id)).scalar() or 0
    threats_detected = (
        db.query(func.count(NetworkEvent.id))
        .filter(~NetworkEvent.attack_category.in_(["Benign", "Normal"]))
        .scalar()
        or 0
    )
    critical_threats = (
        db.query(func.count(SecurityAlert.id))
        .filter(SecurityAlert.severity == "Critical", SecurityAlert.status != "Resolved")
        .scalar()
        or 0
    )
    suspicious_ip_events = (
        db.query(func.count(func.distinct(NetworkEvent.src_ip)))
        .filter(~NetworkEvent.attack_category.in_(["Benign", "Normal"]))
        .scalar()
        or 0
    )
    phishing_urls_detected = (
        db.query(func.count(PhishingScan.id))
        .filter(PhishingScan.predicted_label == "Suspicious")
        .scalar()
        or 0
    )
    anomalies_detected = (
        db.query(func.count(AnomalyEvent.id))
        .filter(AnomalyEvent.is_anomaly == True)  # noqa: E712
        .scalar()
        or 0
    )

    # Compute Overall Security Risk Score dynamically from real threats, critical alerts, phishing, and anomalies
    threat_ratio = (threats_detected / total_network_events) if total_network_events > 0 else 0.0
    raw_risk = (
        threat_ratio * 45.0
        + min(critical_threats * 4.5, 30.0)
        + min(phishing_urls_detected * 2.5, 15.0)
        + min(anomalies_detected * 1.5, 10.0)
    )
    overall_risk_score = round(min(max(raw_risk, 8.0 if total_network_events else 0.0), 99.0), 1)

    # Category distribution
    cat_rows = (
        db.query(NetworkEvent.attack_category, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.attack_category)
        .all()
    )
    attack_category_distribution = [
        {"category": row[0], "count": int(row[1])} for row in cat_rows
    ]

    # Severity breakdown across network events + alerts
    sev_rows = (
        db.query(NetworkEvent.risk_severity, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.risk_severity)
        .all()
    )
    sev_map = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for sev, cnt in sev_rows:
        if sev in sev_map:
            sev_map[sev] += int(cnt)
    threat_severity_breakdown = [
        {"severity": k, "count": v} for k, v in sev_map.items()
    ]

    # Threat activity over time (grouped by hour or batch bucket from recent events)
    recent_events = (
        db.query(NetworkEvent)
        .order_by(desc(NetworkEvent.event_timestamp))
        .limit(200)
        .all()
    )
    buckets = defaultdict(lambda: {"benign": 0, "threats": 0, "packets": 0, "bytes_kb": 0.0})
    for ev in reversed(recent_events):
        label = ev.event_timestamp.strftime("%H:%M")
        if ev.attack_category in {"Benign", "Normal"}:
            buckets[label]["benign"] += 1
        else:
            buckets[label]["threats"] += 1
        buckets[label]["packets"] += int(ev.packet_count or 0)
        buckets[label]["bytes_kb"] += round((ev.byte_count or 0) / 1024.0, 2)

    threat_activity_timeline = [
        {
            "time": t,
            "threats": v["threats"],
            "benign": v["benign"],
            "packets": v["packets"],
            "traffic_kb": round(v["bytes_kb"], 1),
        }
        for t, v in buckets.items()
    ][-16:]

    # Data source breakdown so UI clearly distinguishes uploaded_csv vs dataset_replay vs user_input
    source_rows = (
        db.query(NetworkEvent.data_source_type, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.data_source_type)
        .all()
    )
    data_source_breakdown = {row[0]: int(row[1]) for row in source_rows}

    # Recent security incidents (alerts)
    recent_alerts = (
        db.query(SecurityAlert)
        .order_by(desc(SecurityAlert.created_at))
        .limit(8)
        .all()
    )
    recent_incidents = [
        {
            "id": a.id,
            "title": a.title,
            "category": a.category,
            "severity": a.severity,
            "status": a.status,
            "source_ip": a.source_ip,
            "data_source_type": a.data_source_type,
            "created_at": a.created_at.isoformat(),
        }
        for a in recent_alerts
    ]

    # Model prediction confidence summary from recent predictions + real model metrics
    recent_preds = (
        db.query(Prediction)
        .filter(Prediction.confidence_score.isnot(None))
        .order_by(desc(Prediction.created_at))
        .limit(60)
        .all()
    )
    conf_by_model = defaultdict(list)
    for p in recent_preds:
        conf_by_model[p.model_name].append(float(p.confidence_score or 0.0))

    model_confidence_summary = [
        {
            "model": m,
            "avg_confidence": round((sum(vals) / len(vals)) * 100.0, 1),
            "predictions": len(vals),
        }
        for m, vals in conf_by_model.items()
    ]

    # Live-style stream items (most recent 10 network events with source labels)
    live_feed = [
        {
            "id": ev.id,
            "src_ip": ev.src_ip,
            "dst_ip": ev.dst_ip,
            "dst_port": ev.dst_port,
            "protocol": ev.protocol,
            "attack_category": ev.attack_category,
            "predicted_label": ev.predicted_label,
            "confidence_score": ev.confidence_score,
            "risk_severity": ev.risk_severity,
            "model_used": ev.model_used,
            "data_source_type": ev.data_source_type,
            "timestamp": ev.event_timestamp.isoformat(),
        }
        for ev in recent_events[:10]
    ]

    # Top evaluated model info
    metrics_rows = db.query(ModelMetric).all()
    best_nid = max(
        [m for m in metrics_rows if m.task_type == "network_intrusion"],
        key=lambda x: x.f1_score or 0,
        default=None,
    )

    return {
        "kpis": {
            "total_network_events": total_network_events,
            "threats_detected": threats_detected,
            "critical_threats": critical_threats,
            "suspicious_ip_events": suspicious_ip_events,
            "phishing_urls_detected": phishing_urls_detected,
            "anomalies_detected": anomalies_detected,
            "overall_risk_score": overall_risk_score,
            "detection_rate_pct": round(threat_ratio * 100.0, 1),
        },
        "threat_activity_timeline": threat_activity_timeline,
        "attack_category_distribution": attack_category_distribution,
        "threat_severity_breakdown": threat_severity_breakdown,
        "recent_incidents": recent_incidents,
        "model_confidence_summary": model_confidence_summary,
        "live_feed": live_feed,
        "data_source_breakdown": data_source_breakdown,
        "integration_status": {
            "mode": "Dataset Replay + User Upload Telemetry",
            "live_siem_connected": False,
            "best_nid_model": best_nid.model_name if best_nid else "XGBoost (CICIDS2017)",
            "best_nid_f1": best_nid.f1_score if best_nid else None,
        },
    }


@router.post("/replay-event")
def replay_dataset_event(
    count: int = Query(default=3, ge=1, le=10),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Replay real records from the CICIDS2017 benchmark through the trained XGBoost model.

    All persisted events are explicitly labeled as `dataset_replay` so analysts
    can distinguish replayed traffic from uploaded CSV telemetry or live SIEM feeds.
    """
    settings = get_settings()
    csv_path = Path(settings.DATASET_DIR) / "cicids2017_benchmark.csv"
    if not csv_path.exists():
        raise HTTPException(status_code=404, detail="CICIDS2017 benchmark dataset not found.")

    df = pd.read_csv(csv_path).sample(n=count)
    output = inference_engine.predict_network_intrusion(
        df=df,
        dataset_profile="CICIDS2017",
        model_choice="xgboost",
    )

    batch_id = f"replay-{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    created_events = []

    for idx, row_pred in enumerate(output["results"]):
        raw_row = df.iloc[idx]
        pkt_cnt = int(float(raw_row.get("Total Fwd Packets", 1)) + float(raw_row.get("Total Backward Packets", 0)))
        byte_cnt = int(float(raw_row.get("Total Length of Fwd Packets", 120)) + float(raw_row.get("Total Length of Bwd Packets", 0)))
        dur = float(raw_row.get("Flow Duration", 1000.0))

        ev = NetworkEvent(
            user_id=current_user.id,
            batch_id=batch_id,
            src_ip=row_pred["src_ip"],
            dst_ip=row_pred["dst_ip"],
            dst_port=row_pred["dst_port"],
            protocol=row_pred["protocol"],
            duration=dur,
            packet_count=pkt_cnt,
            byte_count=byte_cnt,
            predicted_label=row_pred["predicted_label"],
            attack_category=row_pred["attack_category"],
            confidence_score=row_pred["confidence_score"],
            risk_severity=row_pred["risk_severity"],
            model_used=output["model_used"],
            top_features_json=row_pred["top_contributing_features"],
            recommended_action="; ".join(row_pred["recommended_actions"]),
            data_source_type="dataset_replay",
            event_timestamp=now,
        )
        db.add(ev)

        pred = Prediction(
            user_id=current_user.id,
            prediction_type="network_intrusion",
            model_name=output["model_used"],
            target_identifier=f"{row_pred['src_ip']} -> {row_pred['dst_ip']}:{row_pred['dst_port']}",
            predicted_label=row_pred["predicted_label"],
            attack_category=row_pred["attack_category"],
            confidence_score=row_pred["confidence_score"],
            risk_severity=row_pred["risk_severity"],
            data_source_type="dataset_replay",
            details_json={"batch_id": batch_id, "top_features": row_pred["top_contributing_features"]},
        )
        db.add(pred)
        db.flush()

        if row_pred["attack_category"] not in {"Benign", "Normal"}:
            recs = DEFENSIVE_RECOMMENDATIONS.get(row_pred["attack_category"], ["Investigate source traffic."])
            alert = SecurityAlert(
                user_id=current_user.id,
                prediction_id=pred.id,
                title=f"Replayed {row_pred['attack_category']} Event from {row_pred['src_ip']}",
                category=row_pred["attack_category"],
                severity=row_pred["risk_severity"],
                status="New",
                description=(
                    f"[Dataset Replay] ML classifier ({output['model_used']}) detected {row_pred['attack_category']} "
                    f"targeting {row_pred['dst_ip']}:{row_pred['dst_port']} with {round((row_pred['confidence_score'] or 0)*100, 1)}% confidence."
                ),
                source_ip=row_pred["src_ip"],
                target_asset=f"{row_pred['dst_ip']}:{row_pred['dst_port']}",
                recommended_action=recs[0],
                data_source_type="dataset_replay",
            )
            db.add(alert)

        created_events.append({
            **row_pred,
            "data_source_type": "dataset_replay",
            "timestamp": now.isoformat(),
        })

    db.commit()
    return {
        "batch_id": batch_id,
        "data_source_type": "dataset_replay",
        "replayed_count": len(created_events),
        "events": created_events,
    }
