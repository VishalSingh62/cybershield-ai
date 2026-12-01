from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, log_audit_event
from app.database.session import get_db
from app.models.db_models import SecurityAlert, User
from app.schemas.schemas import AlertResponse, AlertUpdateRequest


router = APIRouter(prefix="/api/alerts", tags=["Alert Management"])


@router.get("", response_model=List[AlertResponse])
def list_alerts(
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    category: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(SecurityAlert)
    if severity:
        q = q.filter(SecurityAlert.severity == severity)
    if status_filter:
        q = q.filter(SecurityAlert.status == status_filter)
    if category:
        q = q.filter(SecurityAlert.category == category)
    if search:
        pattern = f"%{search.strip()}%"
        q = q.filter(
            or_(
                SecurityAlert.title.ilike(pattern),
                SecurityAlert.description.ilike(pattern),
                SecurityAlert.source_ip.ilike(pattern),
                SecurityAlert.category.ilike(pattern),
            )
        )
    alerts = q.order_by(desc(SecurityAlert.created_at)).limit(limit).all()
    return [AlertResponse.model_validate(a) for a in alerts]


@router.patch("/{alert_id}", response_model=AlertResponse)
def update_alert(
    alert_id: int,
    payload: AlertUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")

    if payload.status is not None:
        alert.status = payload.status
        if payload.status == "Resolved":
            alert.resolved_at = datetime.now(timezone.utc).replace(tzinfo=None)
        elif payload.status in {"New", "Investigating"}:
            alert.resolved_at = None

    if payload.analyst_notes is not None:
        alert.analyst_notes = payload.analyst_notes

    if payload.assigned_to is not None:
        alert.assigned_to = payload.assigned_to

    db.commit()
    db.refresh(alert)

    log_audit_event(
        db=db,
        action="ALERT_UPDATED",
        resource_type="security_alert",
        user_id=current_user.id,
        resource_id=str(alert.id),
        request=request,
        details={"status": alert.status},
    )

    return AlertResponse.model_validate(alert)
