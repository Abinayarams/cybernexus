from sqlalchemy import String, Text, JSON, DateTime, Enum as SAEnum, Boolean, BigInteger, Integer, ARRAY
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.dialects.postgresql import UUID, INET
from datetime import datetime
from app.database import Base
import uuid


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    alert_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    evidence_type: Mapped[str] = mapped_column(
        SAEnum("screenshot", "log", "document", "report", "network_capture",
               "memory_dump", "disk_image", "other", name="evidence_type"),
        nullable=False
    )
    status: Mapped[str] = mapped_column(
        SAEnum("pending_review", "verified", "rejected", "archived", name="evidence_status"),
        default="pending_review"
    )
    file_name: Mapped[str | None] = mapped_column(String(500))
    file_path: Mapped[str | None] = mapped_column(Text)
    file_size: Mapped[int | None] = mapped_column(BigInteger)
    mime_type: Mapped[str | None] = mapped_column(String(100))
    sha256_hash: Mapped[str | None] = mapped_column(String(64))
    md5_hash: Mapped[str | None] = mapped_column(String(32))
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    verified_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    collected_by: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)
    source_system: Mapped[str | None] = mapped_column(String(255))
    source_ip: Mapped[str | None] = mapped_column(INET)
    chain_of_custody: Mapped[list] = mapped_column(JSON, default=list)
    tags: Mapped[list] = mapped_column(ARRAY(String), default=list)
    extra_metadata: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    retention_days: Mapped[int] = mapped_column(Integer, default=365)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow, onupdate=datetime.utcnow)


class EvidenceLog(Base):
    __tablename__ = "evidence_logs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    ip_address: Mapped[str | None] = mapped_column(INET)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)

