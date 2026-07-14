from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from typing import Optional
from datetime import datetime
from app.database import get_db
from app.models.audit import AuditLog
from app.middleware.auth_middleware import get_current_user, require_roles
from app.models.user import User
import uuid

router = APIRouter(prefix="/audit", tags=["Audit Trail"])


@router.get("/logs")
async def list_audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    user_id: Optional[uuid.UUID] = None,
    action: Optional[str] = None,
    resource_type: Optional[str] = None,
    from_date: Optional[datetime] = None,
    to_date: Optional[datetime] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "compliance_auditor")),
):
    query = select(AuditLog)
    if user_id:
        query = query.where(AuditLog.user_id == user_id)
    if action:
        query = query.where(AuditLog.action == action)
    if resource_type:
        query = query.where(AuditLog.resource_type == resource_type)
    if from_date:
        query = query.where(AuditLog.created_at >= from_date)
    if to_date:
        query = query.where(AuditLog.created_at <= to_date)

    count = await db.scalar(select(func.count()).select_from(query.subquery()))
    query = query.order_by(AuditLog.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    logs = result.scalars().all()

    return {
        "items": [_serialize_log(l) for l in logs],
        "total": count,
        "page": page,
    }


@router.get("/stats")
async def get_audit_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "compliance_auditor")),
):
    by_action = await db.execute(
        select(AuditLog.action, func.count(AuditLog.id))
        .group_by(AuditLog.action)
        .order_by(func.count(AuditLog.id).desc())
        .limit(10)
    )
    total = await db.scalar(select(func.count(AuditLog.id)))

    return {
        "total": total,
        "by_action": {row[0]: row[1] for row in by_action},
    }


def _serialize_log(l: AuditLog) -> dict:
    return {
        "id": str(l.id),
        "user_id": str(l.user_id) if l.user_id else None,
        "username": l.username,
        "user_role": l.user_role,
        "action": l.action,
        "resource_type": l.resource_type,
        "resource_id": str(l.resource_id) if l.resource_id else None,
        "description": l.description,
        "ip_address": str(l.ip_address) if l.ip_address else None,
        "severity": l.severity,
        "created_at": l.created_at.isoformat(),
    }
