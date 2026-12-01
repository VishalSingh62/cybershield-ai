from datetime import datetime, timezone
from pathlib import Path
import uuid
import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, log_audit_event
from app.core.config import get_settings
from app.database.session import get_db
from app.models.db_models import NetworkEvent, Prediction, SecurityAlert, User
from app.schemas.schemas import NetworkAnalysisRequest, NetworkAnalysisResponse, NetworkUploadResponse
from ml.inference.predictor import inference_engine
from ml.preprocessing.network_preprocessor import (
    CICIDS2017_NUMERIC_FEATURES,
    DEFENSIVE_RECOMMENDATIONS,
    UNSW_NB15_CATEGORICAL_FEATURES,
    UNSW_NB15_NUMERIC_FEATURES,
    clean_dataframe_columns,
    detect_dataset_profile,
)


router = APIRouter(prefix="/api/network", tags=["Network Intrusion Detection"])


def _safe_upload_path(upload_id: str) -> Path:
    settings = get_settings()
    upload_dir = Path(settings.UPLOAD_DIR)
    upload_dir.mkdir(parents=True, exist_ok=True)
    # Prevent path traversal by enforcing strict UUID-like hex + .csv
    clean_id = "".join(ch for ch in upload_id if ch.isalnum() or ch in {"-", "_"})
    return upload_dir / f"{clean_id}.csv"


@router.post("/upload", response_model=NetworkUploadResponse)
async def upload_network_csv(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only valid .csv network traffic files are accepted.",
        )

    settings = get_settings()
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    raw_bytes = await file.read()
    if len(raw_bytes) == 0:
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty.")
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB.",
        )

    upload_id = f"net_{uuid.uuid4().hex[:12]}"
    dest_path = _safe_upload_path(upload_id)
    dest_path.write_bytes(raw_bytes)

    try:
        df = clean_dataframe_columns(pd.read_csv(dest_path, low_memory=False))
    except Exception as exc:
        dest_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=f"Failed to parse CSV file: {exc}")

    if df.empty:
        dest_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="CSV file contains zero data rows.")

    profile_guess = detect_dataset_profile(list(df.columns))
    required_cols = (
        UNSW_NB15_NUMERIC_FEATURES + UNSW_NB15_CATEGORICAL_FEATURES
        if profile_guess == "UNSW-NB15"
        else CICIDS2017_NUMERIC_FEATURES
    )
    col_set = {c.lower() for c in df.columns}
    missing = [c for c in required_cols if c.lower() not in col_set]

    validation_status = "valid" if len(missing) == 0 else ("partial_schema" if len(missing) <= 5 else "missing_columns")
    preview_df = df.head(12).fillna("")

    log_audit_event(
        db=db,
        action="NETWORK_CSV_UPLOAD",
        resource_type="upload",
        user_id=current_user.id,
        resource_id=upload_id,
        request=request,
        details={"filename": file.filename, "rows": len(df), "profile_guess": profile_guess},
    )

    return NetworkUploadResponse(
        upload_id=upload_id,
        filename=file.filename,
        row_count=len(df),
        columns=list(df.columns),
        missing_required_columns=missing,
        validation_status=validation_status,
        dataset_profile_guess=profile_guess,
        preview_rows=preview_df.to_dict(orient="records"),
    )


@router.post("/analyze", response_model=NetworkAnalysisResponse)
def analyze_network_traffic(
    payload: NetworkAnalysisRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if payload.upload_id:
        csv_path = _safe_upload_path(payload.upload_id)
        if not csv_path.exists():
            raise HTTPException(status_code=404, detail="Uploaded dataset not found or expired.")
        df = pd.read_csv(csv_path, low_memory=False)
        data_source_type = "uploaded_csv"
    elif payload.records:
        df = pd.DataFrame(payload.records)
        data_source_type = "user_input"
    else:
        raise HTTPException(status_code=400, detail="Provide either upload_id or records to analyze.")

    if len(df) > 2000:
        df = df.head(2000)

    pred_out = inference_engine.predict_network_intrusion(
        df=df,
        dataset_profile=payload.dataset_profile,
        model_choice=payload.model_choice,
    )

    batch_id = payload.upload_id or f"batch_{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    alerts_created = 0

    for idx, row_pred in enumerate(pred_out["results"]):
        raw_row = df.iloc[idx]
        pkt_cnt = int(float(raw_row.get("Total Fwd Packets", raw_row.get("spkts", 1))) + float(raw_row.get("Total Backward Packets", raw_row.get("dpkts", 0))))
        byte_cnt = int(float(raw_row.get("Total Length of Fwd Packets", raw_row.get("sbytes", 120))) + float(raw_row.get("Total Length of Bwd Packets", raw_row.get("dbytes", 0))))
        dur = float(raw_row.get("Flow Duration", raw_row.get("dur", 100.0)))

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
            model_used=pred_out["model_used"],
            top_features_json=row_pred["top_contributing_features"],
            recommended_action="; ".join(row_pred["recommended_actions"]),
            data_source_type=data_source_type,
            event_timestamp=now,
        )
        db.add(ev)

        pred_rec = Prediction(
            user_id=current_user.id,
            prediction_type="network_intrusion",
            model_name=pred_out["model_used"],
            target_identifier=f"{row_pred['src_ip']} -> {row_pred['dst_ip']}:{row_pred['dst_port']}",
            predicted_label=row_pred["predicted_label"],
            attack_category=row_pred["attack_category"],
            confidence_score=row_pred["confidence_score"],
            risk_severity=row_pred["risk_severity"],
            data_source_type=data_source_type,
            details_json={"batch_id": batch_id, "top_features": row_pred["top_contributing_features"]},
        )
        db.add(pred_rec)
        db.flush()

        if payload.create_alerts and row_pred["attack_category"] not in {"Benign", "Normal"} and alerts_created < 25:
            recs = DEFENSIVE_RECOMMENDATIONS.get(row_pred["attack_category"], ["Investigate source traffic."])
            alert = SecurityAlert(
                user_id=current_user.id,
                prediction_id=pred_rec.id,
                title=f"{row_pred['attack_category']} Intrusion Detected from {row_pred['src_ip']}",
                category=row_pred["attack_category"],
                severity=row_pred["risk_severity"],
                status="New",
                description=(
                    f"Model {pred_out['model_used']} classified flow from {row_pred['src_ip']} to "
                    f"{row_pred['dst_ip']}:{row_pred['dst_port']} ({row_pred['protocol']}) as {row_pred['attack_category']} "
                    f"with {round((row_pred['confidence_score'] or 0) * 100, 1)}% confidence."
                ),
                source_ip=row_pred["src_ip"],
                target_asset=f"{row_pred['dst_ip']}:{row_pred['dst_port']}",
                recommended_action=recs[0],
                data_source_type=data_source_type,
            )
            db.add(alert)
            alerts_created += 1

    db.commit()

    log_audit_event(
        db=db,
        action="NETWORK_ANALYSIS_RUN",
        resource_type="prediction_batch",
        user_id=current_user.id,
        resource_id=batch_id,
        request=request,
        details={
            "model": pred_out["model_used"],
            "total": pred_out["total_records"],
            "threats": pred_out["threats_detected"],
        },
    )

    return NetworkAnalysisResponse(
        batch_id=batch_id,
        model_used=pred_out["model_used"],
        dataset_profile=pred_out["dataset_profile"],
        supported_categories=pred_out["supported_categories"],
        total_records=pred_out["total_records"],
        threats_detected=pred_out["threats_detected"],
        benign_count=pred_out["benign_count"],
        category_breakdown=pred_out["category_breakdown"],
        severity_breakdown=pred_out["severity_breakdown"],
        alerts_created=alerts_created,
        results=pred_out["results"],
    )


@router.get("/samples/{profile}")
def download_sample_csv(
    profile: str,
    current_user: User = Depends(get_current_user),
):
    settings = get_settings()
    samples_dir = Path(settings.DATASET_DIR) / "samples"
    mapping = {
        "cicids2017": samples_dir / "sample_cicids2017.csv",
        "unsw_nb15": samples_dir / "sample_unsw_nb15.csv",
        "anomaly": samples_dir / "sample_anomaly_traffic.csv",
    }
    target = mapping.get(profile.lower())
    if not target or not target.exists():
        raise HTTPException(status_code=404, detail="Sample CSV not found.")
    return FileResponse(path=target, media_type="text/csv", filename=target.name)
