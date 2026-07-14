from sqlalchemy import String, Text, JSON, DateTime, Enum as SAEnum, Boolean, ARRAY
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime
from app.database import Base
import uuid


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_number: Mapped[str] = mapped_column(String(20), unique=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(
        SAEnum("data_breach", "ransomware", "ddos", "insider_threat", "phishing",
               "malware", "unauthorized_access", "policy_violation", "other",
               name="incident_category"),
        nullable=False
    )
    severity: Mapped[str] = mapped_column(SAEnum("critical", "high", "medium", "low", name="incident_severity"), nullable=False)
    status: Mapped[str] = mapped_column(SAEnum("open", "investigating", "contained", "eradicated", "recovered", "closed", name="incident_status"), default="open")
    affected_assets: Mapped[list] = mapped_column(ARRAY(UUID(as_uuid=True)), default=list)
    affected_systems: Mapped[list] = mapped_column(ARRAY(String), default=list)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    incident_manager: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    team_members: Mapped[list] = mapped_column(ARRAY(UUID(as_uuid=True)), default=list)
    detection_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    containment_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    eradication_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    recovery_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closure_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    executive_summary: Mapped[str | None] = mapped_column(Text)
    root_cause: Mapped[str | None] = mapped_column(Text)
    attack_vector: Mapped[str | None] = mapped_column(Text)
    impact_assessment: Mapped[str | None] = mapped_column(Text)
    lessons_learned: Mapped[str | None] = mapped_column(Text)
    ioc_list: Mapped[list] = mapped_column(JSON, default=list)
    tags: Mapped[list] = mapped_column(ARRAY(String), default=list)
    extra_metadata: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    created_by: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow, onupdate=datetime.utcnow)


class IncidentComment(Base):
    __tablename__ = "incident_comments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False)
    is_internal: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow, onupdate=datetime.utcnow)


class IncidentTask(Base):
    __tablename__ = "incident_tasks"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    status: Mapped[str] = mapped_column(String(50), default="pending")
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)

