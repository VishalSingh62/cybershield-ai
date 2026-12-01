from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field


# --- Auth & Users ---
class UserRegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="Security Analyst")


class UserLoginRequest(BaseModel):
    username_or_email: str = Field(..., min_length=2, max_length=191)
    password: str = Field(..., min_length=1, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserResponse


# --- Network Intrusion Detection ---
class NetworkAnalysisRequest(BaseModel):
    upload_id: Optional[str] = None
    model_choice: str = Field(default="xgboost", pattern=r"^(xgboost|random_forest)$")
    dataset_profile: str = Field(default="CICIDS2017", pattern=r"^(CICIDS2017|UNSW-NB15)$")
    records: Optional[List[Dict[str, Any]]] = None
    create_alerts: bool = True


class NetworkUploadResponse(BaseModel):
    upload_id: str
    filename: str
    row_count: int
    columns: List[str]
    missing_required_columns: List[str]
    validation_status: str
    dataset_profile_guess: str
    preview_rows: List[Dict[str, Any]]


class NetworkPredictionRow(BaseModel):
    row_index: int
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    predicted_label: str
    attack_category: str
    confidence_score: Optional[float]
    risk_severity: str
    top_contributing_features: List[Dict[str, Any]]
    recommended_actions: List[str]


class NetworkAnalysisResponse(BaseModel):
    batch_id: str
    model_used: str
    dataset_profile: str
    supported_categories: List[str]
    total_records: int
    threats_detected: int
    benign_count: int
    category_breakdown: Dict[str, int]
    severity_breakdown: Dict[str, int]
    alerts_created: int
    results: List[NetworkPredictionRow]


# --- Phishing URL Detection ---
class PhishingScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    model_choice: str = Field(default="xgboost", pattern=r"^(xgboost|random_forest|logistic_regression)$")


class PhishingScanResponse(BaseModel):
    scan_id: int
    url: str
    domain: str
    predicted_label: str
    confidence_score: float
    risk_level: str
    risk_score: float
    model_used: str
    extracted_features: Dict[str, Any]
    feature_contributions: List[Dict[str, Any]]
    recommendations: List[str]
    uncertainty_notice: str
    created_at: datetime


# --- Anomaly Detection ---
class AnomalyDetectRequest(BaseModel):
    upload_id: Optional[str] = None
    records: Optional[List[Dict[str, Any]]] = None
    contamination: Optional[float] = Field(default=None, ge=0.01, le=0.35)


class AnomalyDetectResponse(BaseModel):
    batch_id: str
    model_used: str
    total_records: int
    anomalous_count: int
    normal_count: int
    anomaly_rate: float
    results: List[Dict[str, Any]]


# --- Alerts ---
class AlertUpdateRequest(BaseModel):
    status: Optional[str] = Field(default=None, pattern=r"^(New|Investigating|Resolved)$")
    analyst_notes: Optional[str] = Field(default=None, max_length=2000)
    assigned_to: Optional[int] = None


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    category: str
    severity: str
    status: str
    description: str
    source_ip: Optional[str]
    target_asset: Optional[str]
    recommended_action: Optional[str]
    analyst_notes: Optional[str]
    data_source_type: str
    resolved_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime


# --- History & Audit ---
class PredictionHistoryItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    prediction_type: str
    model_name: str
    target_identifier: str
    predicted_label: str
    attack_category: str
    confidence_score: Optional[float]
    risk_severity: str
    data_source_type: str
    details_json: Optional[Dict[str, Any]]
    created_at: datetime
