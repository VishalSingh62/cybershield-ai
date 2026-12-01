from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(191), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="Security Analyst")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    predictions = relationship("Prediction", back_populates="user")
    network_events = relationship("NetworkEvent", back_populates="user")
    phishing_scans = relationship("PhishingScan", back_populates="user")
    anomaly_events = relationship("AnomalyEvent", back_populates="user")
    audit_logs = relationship("AuditLog", back_populates="user")


class Prediction(Base):
    __tablename__ = "predictions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    prediction_type = Column(String(48), nullable=False, index=True)  # network_intrusion | phishing_url | anomaly_detection
    model_name = Column(String(64), nullable=False)
    target_identifier = Column(String(255), nullable=False)
    predicted_label = Column(String(64), nullable=False, index=True)
    attack_category = Column(String(64), nullable=False, index=True)
    confidence_score = Column(Float, nullable=True)
    risk_severity = Column(String(24), nullable=False, index=True)
    data_source_type = Column(String(32), nullable=False, default="user_input")  # uploaded_csv | user_input | dataset_replay
    details_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)

    user = relationship("User", back_populates="predictions")
    alerts = relationship("SecurityAlert", back_populates="prediction")


class NetworkEvent(Base):
    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    batch_id = Column(String(64), nullable=False, index=True)
    src_ip = Column(String(64), nullable=False, index=True)
    dst_ip = Column(String(64), nullable=False, index=True)
    dst_port = Column(Integer, nullable=False, default=0)
    protocol = Column(String(24), nullable=False, default="TCP")
    duration = Column(Float, nullable=False, default=0.0)
    packet_count = Column(Integer, nullable=False, default=0)
    byte_count = Column(Integer, nullable=False, default=0)
    predicted_label = Column(String(64), nullable=False, index=True)
    attack_category = Column(String(64), nullable=False, index=True)
    confidence_score = Column(Float, nullable=True)
    risk_severity = Column(String(24), nullable=False, index=True)
    model_used = Column(String(64), nullable=False)
    top_features_json = Column(JSON, nullable=True)
    recommended_action = Column(Text, nullable=True)
    data_source_type = Column(String(32), nullable=False, default="uploaded_csv")  # uploaded_csv | dataset_replay
    event_timestamp = Column(DateTime, nullable=False, default=utcnow, index=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    user = relationship("User", back_populates="network_events")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    assigned_to = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    prediction_id = Column(Integer, ForeignKey("predictions.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(180), nullable=False)
    category = Column(String(64), nullable=False, index=True)
    severity = Column(String(24), nullable=False, index=True)  # Critical | High | Medium | Low
    status = Column(String(24), nullable=False, default="New", index=True)  # New | Investigating | Resolved
    description = Column(Text, nullable=False)
    source_ip = Column(String(64), nullable=True)
    target_asset = Column(String(128), nullable=True)
    recommended_action = Column(Text, nullable=True)
    analyst_notes = Column(Text, nullable=True)
    data_source_type = Column(String(32), nullable=False, default="uploaded_csv")
    resolved_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    prediction = relationship("Prediction", back_populates="alerts")


class PhishingScan(Base):
    __tablename__ = "phishing_scans"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    url = Column(Text, nullable=False)
    domain = Column(String(255), nullable=False, index=True)
    predicted_label = Column(String(32), nullable=False, index=True)  # Legitimate | Suspicious
    confidence_score = Column(Float, nullable=False)
    risk_level = Column(String(24), nullable=False, index=True)
    risk_score = Column(Float, nullable=False)
    model_used = Column(String(64), nullable=False)
    features_json = Column(JSON, nullable=False)
    explanation_json = Column(JSON, nullable=False)
    recommendations_json = Column(JSON, nullable=False)
    uncertainty_notice = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)

    user = relationship("User", back_populates="phishing_scans")


class AnomalyEvent(Base):
    __tablename__ = "anomaly_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    batch_id = Column(String(64), nullable=False, index=True)
    source_ip = Column(String(64), nullable=False, index=True)
    destination_port = Column(Integer, nullable=False, default=0)
    packet_rate = Column(Float, nullable=False, default=0.0)
    byte_volume = Column(Float, nullable=False, default=0.0)
    anomaly_score = Column(Float, nullable=False)
    is_anomaly = Column(Boolean, nullable=False, default=False, index=True)
    risk_level = Column(String(24), nullable=False, index=True)
    explanation_json = Column(JSON, nullable=True)
    data_source_type = Column(String(32), nullable=False, default="uploaded_csv")
    event_timestamp = Column(DateTime, nullable=False, default=utcnow, index=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    user = relationship("User", back_populates="anomaly_events")


class ModelMetric(Base):
    __tablename__ = "model_metrics"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    model_key = Column(String(64), unique=True, nullable=False, index=True)
    model_name = Column(String(120), nullable=False)
    task_type = Column(String(48), nullable=False)  # network_intrusion | phishing_url | anomaly_detection
    dataset_name = Column(String(120), nullable=False)
    dataset_rows = Column(Integer, nullable=False, default=0)
    accuracy = Column(Float, nullable=True)
    precision_score = Column(Float, nullable=True)
    recall_score = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    roc_auc = Column(Float, nullable=True)
    false_positive_rate = Column(Float, nullable=True)
    training_time_sec = Column(Float, nullable=False, default=0.0)
    confusion_matrix_json = Column(JSON, nullable=True)
    class_report_json = Column(JSON, nullable=True)
    shap_importance_json = Column(JSON, nullable=True)
    trained_at = Column(DateTime, nullable=False, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(64), nullable=True)
    ip_address = Column(String(64), nullable=True)
    status = Column(String(24), nullable=False, default="success")
    details_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)

    user = relationship("User", back_populates="audit_logs")
