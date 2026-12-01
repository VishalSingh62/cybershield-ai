from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, log_audit_event
from app.core.config import get_settings
from app.core.security import create_access_token, hash_password, verify_password
from app.database.session import get_db
from app.models.db_models import User
from app.schemas.schemas import (
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)


router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register_user(payload: UserRegisterRequest, request: Request, db: Session = Depends(get_db)):
    existing = (
        db.query(User)
        .filter(or_(User.username == payload.username, User.email == payload.email))
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with that username or email already exists.",
        )

    # Allow self-registration as Security Analyst; Admin role can be granted by Admin or initial bootstrap
    user_count = db.query(User).count()
    assigned_role = "Admin" if (user_count == 0 and payload.role == "Admin") else "Security Analyst"

    user = User(
        username=payload.username.strip(),
        email=payload.email.lower().strip(),
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role=assigned_role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    log_audit_event(
        db=db,
        action="USER_REGISTER",
        resource_type="user",
        user_id=user.id,
        resource_id=str(user.id),
        request=request,
        details={"role": user.role},
    )

    settings = get_settings()
    token = create_access_token(subject=user.username, role=user.role, extra_claims={"uid": user.id})
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserResponse.model_validate(user),
    )


@router.post("/login", response_model=TokenResponse)
def login_user(payload: UserLoginRequest, request: Request, db: Session = Depends(get_db)):
    identifier = payload.username_or_email.strip()
    user = (
        db.query(User)
        .filter(or_(User.username == identifier, User.email == identifier.lower()))
        .first()
    )
    if not user or not verify_password(payload.password, user.hashed_password):
        log_audit_event(
            db=db,
            action="USER_LOGIN_FAILED",
            resource_type="user",
            resource_id=identifier,
            request=request,
            status_text="failed",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    log_audit_event(
        db=db,
        action="USER_LOGIN",
        resource_type="user",
        user_id=user.id,
        resource_id=str(user.id),
        request=request,
    )

    settings = get_settings()
    token = create_access_token(subject=user.username, role=user.role, extra_claims={"uid": user.id})
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserResponse.model_validate(user),
    )


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    return UserResponse.model_validate(current_user)
