from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, log_audit_event
from app.database.session import get_db
from app.models.db_models import PhishingScan, Prediction, SecurityAlert, User
from app.schemas.schemas import PhishingScanRequest, PhishingScanResponse
from ml.inference.predictor import inference_engine


router = APIRouter(prefix="/api/phishing", tags=["Phishing URL Detection"])


@router.post("/scan", response_model=PhishingScanResponse)
def scan_url(
    payload: PhishingScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    raw_url = payload.url.strip()
    if any(ch in raw_url for ch in ["\n", "\r", "\x00"]):
        raise HTTPException(status_code=400, detail="Invalid control characters in URL.")

    # Static ML analysis only (never visits or executes the URL)
    result = inference_engine.predict_phishing_url(url=raw_url, model_choice=payload.model_choice)

    scan = PhishingScan(
        user_id=current_user.id,
        url=result["url"],
        domain=result["domain"],
        predicted_label=result["predicted_label"],
        confidence_score=result["confidence_score"],
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        model_used=result["model_used"],
        features_json=result["extracted_features"],
        explanation_json=result["feature_contributions"],
        recommendations_json=result["recommendations"],
        uncertainty_notice=result["uncertainty_notice"],
    )
    db.add(scan)
    db.flush()

    pred = Prediction(
        user_id=current_user.id,
        prediction_type="phishing_url",
        model_name=f"{result['model_used']} (Phishing URL)",
        target_identifier=result["url"][:250],
        predicted_label=result["predicted_label"],
        attack_category="Phishing URL" if result["predicted_label"] == "Suspicious" else "Legitimate URL",
        confidence_score=result["confidence_score"],
        risk_severity=result["risk_level"],
        data_source_type="user_input",
        details_json={
            "domain": result["domain"],
            "risk_score": result["risk_score"],
            "top_features": result["feature_contributions"][:5],
        },
    )
    db.add(pred)
    db.flush()

    if result["predicted_label"] == "Suspicious":
        alert = SecurityAlert(
            user_id=current_user.id,
            prediction_id=pred.id,
            title=f"Suspicious Phishing URL Flagged: {result['domain']}",
            category="Phishing URL",
            severity=result["risk_level"],
            status="New",
            description=(
                f"Static URL classifier ({result['model_used']}) flagged '{result['url'][:160]}' as Suspicious "
                f"(risk score {result['risk_score']}/100, confidence {round(result['confidence_score']*100, 1)}%)."
            ),
            target_asset=result["domain"],
            recommended_action=result["recommendations"][0] if result["recommendations"] else "Block URL at proxy.",
            data_source_type="user_input",
        )
        db.add(alert)

    db.commit()
    db.refresh(scan)

    log_audit_event(
        db=db,
        action="PHISHING_URL_SCAN",
        resource_type="phishing_scan",
        user_id=current_user.id,
        resource_id=str(scan.id),
        request=request,
        details={"domain": result["domain"], "label": result["predicted_label"], "model": result["model_used"]},
    )

    return PhishingScanResponse(
        scan_id=scan.id,
        url=scan.url,
        domain=scan.domain,
        predicted_label=scan.predicted_label,
        confidence_score=scan.confidence_score,
        risk_level=scan.risk_level,
        risk_score=scan.risk_score,
        model_used=scan.model_used,
        extracted_features=scan.features_json,
        feature_contributions=scan.explanation_json,
        recommendations=scan.recommendations_json,
        uncertainty_notice=scan.uncertainty_notice,
        created_at=scan.created_at,
    )
