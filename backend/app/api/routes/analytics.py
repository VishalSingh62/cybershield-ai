from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.db_models import AuditLog, ModelMetric, NetworkEvent, Prediction, SecurityAlert, User
from app.schemas.schemas import PredictionHistoryItem
from ml.inference.predictor import inference_engine


router = APIRouter(prefix="/api", tags=["Analytics, History & Models"])


@router.get("/history", response_model=List[PredictionHistoryItem])
def get_prediction_history(
    prediction_type: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(Prediction)
    if prediction_type:
        q = q.filter(Prediction.prediction_type == prediction_type)
    if severity:
        q = q.filter(Prediction.risk_severity == severity)
    if search:
        pat = f"%{search.strip()}%"
        q = q.filter(
            Prediction.target_identifier.ilike(pat) | Prediction.attack_category.ilike(pat)
        )
    rows = q.order_by(desc(Prediction.created_at)).limit(limit).all()
    return [PredictionHistoryItem.model_validate(r) for r in rows]


@router.get("/models/metrics")
def get_model_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = db.query(ModelMetric).order_by(ModelMetric.task_type, ModelMetric.model_name).all()
    if rows:
        return {
            "source": "database_evaluated_metrics",
            "models": [
                {
                    "model_key": r.model_key,
                    "model_name": r.model_name,
                    "task_type": r.task_type,
                    "dataset_name": r.dataset_name,
                    "dataset_rows": r.dataset_rows,
                    "accuracy": r.accuracy,
                    "precision_score": r.precision_score,
                    "recall_score": r.recall_score,
                    "f1_score": r.f1_score,
                    "roc_auc": r.roc_auc,
                    "false_positive_rate": r.false_positive_rate,
                    "training_time_sec": r.training_time_sec,
                    "confusion_matrix": r.confusion_matrix_json,
                    "class_report": r.class_report_json,
                    "shap_importance": r.shap_importance_json,
                    "trained_at": r.trained_at.isoformat() if r.trained_at else None,
                }
                for r in rows
            ],
        }

    # Fallback directly to evaluation_report.json written by real training run
    eval_data = inference_engine.load_evaluation_metrics()
    return {
        "source": "evaluation_report_json",
        "models": eval_data,
    }


@router.get("/analytics")
def get_security_analytics(
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    attack_category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    prediction_type: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    pred_q = db.query(Prediction)
    if start_date:
        try:
            pred_q = pred_q.filter(Prediction.created_at >= datetime.fromisoformat(start_date))
        except ValueError:
            pass
    if end_date:
        try:
            pred_q = pred_q.filter(Prediction.created_at <= datetime.fromisoformat(end_date))
        except ValueError:
            pass
    if attack_category:
        pred_q = pred_q.filter(Prediction.attack_category == attack_category)
    if severity:
        pred_q = pred_q.filter(Prediction.risk_severity == severity)
    if prediction_type:
        pred_q = pred_q.filter(Prediction.prediction_type == prediction_type)

    preds = pred_q.order_by(desc(Prediction.created_at)).limit(1000).all()

    cat_dist = defaultdict(int)
    trend_buckets = defaultdict(lambda: {"threats": 0, "benign": 0, "total": 0})
    sev_dist = defaultdict(int)
    type_dist = defaultdict(int)

    for p in preds:
        cat_dist[p.attack_category] += 1
        sev_dist[p.risk_severity] += 1
        type_dist[p.prediction_type] += 1
        day_key = p.created_at.strftime("%Y-%m-%d %H:00")
        trend_buckets[day_key]["total"] += 1
        if p.attack_category in {"Benign", "Normal", "Legitimate URL", "Normal Baseline"}:
            trend_buckets[day_key]["benign"] += 1
        else:
            trend_buckets[day_key]["threats"] += 1

    # Network activity patterns by protocol & destination port
    net_q = db.query(NetworkEvent)
    if attack_category:
        net_q = net_q.filter(NetworkEvent.attack_category == attack_category)
    if severity:
        net_q = net_q.filter(NetworkEvent.risk_severity == severity)
    net_events = net_q.order_by(desc(NetworkEvent.event_timestamp)).limit(500).all()

    protocol_counts = defaultdict(lambda: {"protocol": "", "events": 0, "bytes_kb": 0.0})
    for ev in net_events:
        proto = ev.protocol or "TCP"
        protocol_counts[proto]["protocol"] = proto
        protocol_counts[proto]["events"] += 1
        protocol_counts[proto]["bytes_kb"] = round(
            protocol_counts[proto]["bytes_kb"] + (ev.byte_count or 0) / 1024.0, 1
        )

    # Model comparison from real evaluated model metrics
    metrics_rows = db.query(ModelMetric).all()
    if metrics_rows:
        model_comparison = [
            {
                "model_name": m.model_name,
                "task_type": m.task_type,
                "accuracy": round((m.accuracy or 0) * 100.0, 2),
                "f1_score": round((m.f1_score or 0) * 100.0, 2),
                "false_positive_rate": round((m.false_positive_rate or 0) * 100.0, 2),
                "roc_auc": round((m.roc_auc or 0) * 100.0, 2),
            }
            for m in metrics_rows
        ]
    else:
        model_comparison = [
            {
                "model_name": m["model_name"],
                "task_type": m["task_type"],
                "accuracy": round((m.get("accuracy") or 0) * 100.0, 2),
                "f1_score": round((m.get("f1_score") or 0) * 100.0, 2),
                "false_positive_rate": round((m.get("false_positive_rate") or 0) * 100.0, 2),
                "roc_auc": round((m.get("roc_auc") or 0) * 100.0, 2),
            }
            for m in inference_engine.load_evaluation_metrics()
        ]

    # Historical incident statistics from alerts table
    alerts = db.query(SecurityAlert).all()
    alert_status_counts = defaultdict(int)
    for a in alerts:
        alert_status_counts[a.status] += 1

    total_preds = len(preds)
    threat_preds = sum(
        1 for p in preds if p.attack_category not in {"Benign", "Normal", "Legitimate URL", "Normal Baseline"}
    )

    return {
        "summary": {
            "total_analyzed": total_preds,
            "threats_detected": threat_preds,
            "detection_rate_pct": round((threat_preds / total_preds) * 100.0, 2) if total_preds else 0.0,
            "total_alerts": len(alerts),
            "resolved_alerts": alert_status_counts.get("Resolved", 0),
        },
        "attack_distribution": [{"category": k, "count": v} for k, v in sorted(cat_dist.items(), key=lambda x: -x[1])],
        "threat_trends": [{"bucket": k, **v} for k, v in sorted(trend_buckets.items())][-20:],
        "severity_distribution": [{"severity": k, "count": v} for k, v in sev_dist.items()],
        "prediction_type_distribution": [{"type": k, "count": v} for k, v in type_dist.items()],
        "network_activity_patterns": list(protocol_counts.values()),
        "model_comparison": model_comparison,
        "incident_status_breakdown": [{"status": k, "count": v} for k, v in alert_status_counts.items()],
    }


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    logs = db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit).all()
    return [
        {
            "id": l.id,
            "user_id": l.user_id,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "ip_address": l.ip_address,
            "status": l.status,
            "details": l.details_json,
            "created_at": l.created_at.isoformat(),
        }
        for l in logs
    ]
