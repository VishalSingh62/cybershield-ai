from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
import uuid
import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, log_audit_event
from app.core.config import get_settings
from app.database.session import get_db
from app.models.db_models import AnomalyEvent, Prediction, SecurityAlert, User
from app.schemas.schemas import AnomalyDetectRequest, AnomalyDetectResponse
from ml.inference.predictor import inference_engine
from ml.preprocessing.network_preprocessor import clean_dataframe_columns


router = APIRouter(prefix="/api/anomaly", tags=["Anomaly Detection"])


def _resolve_upload(upload_id: str) -> Path:
    settings = get_settings()
    clean_id = "".join(ch for ch in upload_id if ch.isalnum() or ch in {"-", "_"})
    return Path(settings.UPLOAD_DIR) / f"{clean_id}.csv"


@router.post("/detect", response_model=AnomalyDetectResponse)
def detect_anomalies(
    payload: AnomalyDetectRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if payload.upload_id:
        csv_path = _resolve_upload(payload.upload_id)
        if not csv_path.exists():
            raise HTTPException(status_code=404, detail="Uploaded dataset not found.")
        df = pd.read_csv(csv_path, low_memory=False)
        data_source_type = "uploaded_csv"
    elif payload.records:
        df = pd.DataFrame(payload.records)
        data_source_type = "user_input"
    else:
        # Run against sample telemetry file if explicitly requested via default sample? No—require input!
        raise HTTPException(status_code=400, detail="Provide either upload_id or behavioral telemetry records.")

    return _run_and_persist_anomaly(df, data_source_type, request, db, current_user)


@router.post("/upload-detect", response_model=AnomalyDetectResponse)
async def upload_and_detect_anomalies(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only .csv files are supported.")
    raw = await file.read()
    settings = get_settings()
    if len(raw) == 0 or len(raw) > settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Invalid or oversized CSV file.")

    upload_id = f"anom_{uuid.uuid4().hex[:12]}"
    dest = _resolve_upload(upload_id)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)
    df = clean_dataframe_columns(pd.read_csv(dest, low_memory=False))
    if df.empty:
        raise HTTPException(status_code=400, detail="Uploaded CSV contains no rows.")

    return _run_and_persist_anomaly(df, "uploaded_csv", request, db, current_user, batch_id=upload_id)


def _run_and_persist_anomaly(
    df: pd.DataFrame,
    data_source_type: str,
    request: Request,
    db: Session,
    current_user: User,
    batch_id: Optional[str] = None,
) -> AnomalyDetectResponse:
    if len(df) > 2000:
        df = df.head(2000)

    out = inference_engine.detect_anomalies(df)
    bid = batch_id or f"anom_{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    alerts_added = 0

    for item in out["results"]:
        ev = AnomalyEvent(
            user_id=current_user.id,
            batch_id=bid,
            source_ip=item["source_ip"],
            destination_port=item["destination_port"],
            packet_rate=item["packet_rate"],
            byte_volume=item["byte_volume"],
            anomaly_score=item["anomaly_score"],
            is_anomaly=item["is_anomaly"],
            risk_level=item["risk_level"],
            explanation_json=item["top_deviations"],
            data_source_type=data_source_type,
            event_timestamp=now,
        )
        db.add(ev)

        pred = Prediction(
            user_id=current_user.id,
            prediction_type="anomaly_detection",
            model_name="Isolation Forest",
            target_identifier=f"{item['source_ip']}:{item['destination_port']}",
            predicted_label=item["activity_status"],
            attack_category="Behavioral Anomaly" if item["is_anomaly"] else "Normal Baseline",
            confidence_score=round(item["anomaly_score"] / 100.0, 4),
            risk_severity=item["risk_level"],
            data_source_type=data_source_type,
            details_json={"batch_id": bid, "deviations": item["top_deviations"]},
        )
        db.add(pred)
        db.flush()

        if item["is_anomaly"] and item["risk_level"] in {"Critical", "High"} and alerts_added < 15:
            top_dev = item["top_deviations"][0] if item["top_deviations"] else {}
            alert = SecurityAlert(
                user_id=current_user.id,
                prediction_id=pred.id,
                title=f"Behavioral Anomaly Detected on {item['source_ip']}",
                category="Behavioral Anomaly",
                severity=item["risk_level"],
                status="New",
                description=(
                    f"Isolation Forest flagged anomalous traffic from {item['source_ip']} (port {item['destination_port']}) "
                    f"with score {item['anomaly_score']}/100. Primary deviation: {top_dev.get('feature', 'traffic')} "
                    f"(z-score {top_dev.get('z_score', 0)})."
                ),
                source_ip=item["source_ip"],
                target_asset=f"Port {item['destination_port']}",
                recommended_action="Inspect host egress volume and correlate with recent authentication/process logs.",
                data_source_type=data_source_type,
            )
            db.add(alert)
            alerts_added += 1

    db.commit()

    log_audit_event(
        db=db,
        action="ANOMALY_DETECTION_RUN",
        resource_type="anomaly_batch",
        user_id=current_user.id,
        resource_id=bid,
        request=request,
        details={"total": out["total_records"], "anomalies": out["anomalous_count"]},
    )

    return AnomalyDetectResponse(
        batch_id=bid,
        model_used=out["model_used"],
        total_records=out["total_records"],
        anomalous_count=out["anomalous_count"],
        normal_count=out["normal_count"],
        anomaly_rate=out["anomaly_rate"],
        results=out["results"],
    )
