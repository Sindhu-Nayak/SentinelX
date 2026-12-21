"""Normalized 12-table 3NF SQLAlchemy 2.0 schema for SentinelX.

Compatible with both PostgreSQL (DATABASE_URL) and local SQLite fallback.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


# 1. roles
class Role(Base):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    level: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    user_roles: Mapped[list[UserRole]] = relationship(back_populates="role", cascade="all, delete-orphan")


# 2. users
class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    user_roles: Mapped[list[UserRole]] = relationship(back_populates="user", cascade="all, delete-orphan")
    assigned_incidents: Mapped[list[Incident]] = relationship(back_populates="assigned_to")


# 3. user_roles
class UserRole(Base):
    __tablename__ = "user_roles"
    __table_args__ = (UniqueConstraint("user_id", "role_id", name="uq_user_role"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    user: Mapped[User] = relationship(back_populates="user_roles")
    role: Mapped[Role] = relationship(back_populates="user_roles")


# 4. assets
class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(String(60), nullable=False, default="server")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    subnet: Mapped[str] = mapped_column(String(64), nullable=False, default="10.10.0.0/24")
    os_name: Mapped[str] = mapped_column(String(100), nullable=False, default="Linux")
    criticality: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    quarantined: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="HEALTHY")
    node_x: Mapped[float] = mapped_column(Float, nullable=False, default=500.0)
    node_y: Mapped[float] = mapped_column(Float, nullable=False, default=260.0)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    log_events: Mapped[list[LogEvent]] = relationship(back_populates="asset")
    detection_events: Mapped[list[DetectionEvent]] = relationship(back_populates="asset")
    incidents: Mapped[list[Incident]] = relationship(back_populates="asset")
    response_actions: Mapped[list[ResponseAction]] = relationship(back_populates="asset")


# 5. log_events
class LogEvent(Base):
    __tablename__ = "log_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(32), nullable=False, default="0", index=True)
    source: Mapped[str] = mapped_column(String(48), nullable=False, default="windows_security")
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    asset_hostname: Mapped[str] = mapped_column(String(100), nullable=False, default="UNKNOWN", index=True)
    source_ip: Mapped[str] = mapped_column(String(128), nullable=False, default="0.0.0.0", index=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    username: Mapped[str] = mapped_column(String(100), nullable=False, default="system")
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    privilege_escalation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    process_name: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    command_line: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ipv6_malformed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="low", index=True)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ingestion_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    raw_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    normalized_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    scenario_tag: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)

    asset: Mapped[Optional[Asset]] = relationship(back_populates="log_events")
    detections: Mapped[list[DetectionEvent]] = relationship(back_populates="log_event", cascade="all, delete-orphan")


# 6. detection_events
class DetectionEvent(Base):
    __tablename__ = "detection_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    log_event_id: Mapped[int] = mapped_column(ForeignKey("log_events.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    rule_name: Mapped[str] = mapped_column(String(160), nullable=False)
    detection_source: Mapped[str] = mapped_column(String(24), nullable=False, default="hybrid")
    technique_id: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    tactic: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    rule_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium", index=True)
    xai_attributions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, default="risk-v1")
    audit_tag: Mapped[str] = mapped_column(String(64), nullable=False, default="risk:low:0")
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    log_event: Mapped[LogEvent] = relationship(back_populates="detections")
    asset: Mapped[Optional[Asset]] = relationship(back_populates="detection_events")


# 7. incidents
class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    asset_hostname: Mapped[str] = mapped_column(String(100), nullable=False, default="UNKNOWN", index=True)
    source_ip: Mapped[str] = mapped_column(String(128), nullable=False, default="0.0.0.0")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Open", index=True)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium", index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requires_escalation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, default="risk-v1")
    audit_tag: Mapped[str] = mapped_column(String(64), nullable=False, default="risk:low:0")
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    primary_technique: Mapped[str] = mapped_column(String(24), nullable=False, default="T1078", index=True)
    primary_tactic: Mapped[str] = mapped_column(String(80), nullable=False, default="Initial Access")
    xai_attributions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    assigned_to_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    notes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    asset: Mapped[Optional[Asset]] = relationship(back_populates="incidents")
    assigned_to: Mapped[Optional[User]] = relationship(back_populates="assigned_incidents")
    event_links: Mapped[list[IncidentEvent]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    response_actions: Mapped[list[ResponseAction]] = relationship(back_populates="incident")


# 8. incident_events
class IncidentEvent(Base):
    __tablename__ = "incident_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    log_event_id: Mapped[Optional[int]] = mapped_column(ForeignKey("log_events.id", ondelete="SET NULL"), nullable=True, index=True)
    detection_event_id: Mapped[Optional[int]] = mapped_column(ForeignKey("detection_events.id", ondelete="SET NULL"), nullable=True, index=True)
    link_reason: Mapped[str] = mapped_column(String(120), nullable=False, default="detection_match")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped[Incident] = relationship(back_populates="event_links")


# 9. response_actions
class ResponseAction(Base):
    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING_APPROVAL", index=True)
    requested_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    requested_by_email: Mapped[str] = mapped_column(String(160), nullable=False, default="system@sentinelx.local")
    approved_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by_email: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    rolled_back_by_email: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    execution_log: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    asset: Mapped[Optional[Asset]] = relationship(back_populates="response_actions")
    incident: Mapped[Optional[Incident]] = relationship(back_populates="response_actions")


# 10. notifications
class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="info", index=True)
    category: Mapped[str] = mapped_column(String(48), nullable=False, default="alert")
    is_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 11. audit_logs (append-only SHA-256 hash-chained ledger)
class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sequence_no: Mapped[int] = mapped_column(Integer, unique=True, nullable=False, index=True)
    actor_email: Mapped[str] = mapped_column(String(160), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(50), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(100), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 12. model_versions
class ModelVersion(Base):
    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_name: Mapped[str] = mapped_column(String(80), nullable=False, default="SentinelX-IsolationForest")
    version: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False, default="IsolationForest")
    contamination: Mapped[float] = mapped_column(Float, nullable=False, default=0.10)
    n_estimators: Mapped[int] = mapped_column(Integer, nullable=False, default=200)
    training_samples: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    precision: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recall: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    fpr: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    threshold: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    drift_detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    drift_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    feature_means: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    feature_stds: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    score_histogram: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    trained_by: Mapped[str] = mapped_column(String(160), nullable=False, default="system@sentinelx.local")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
