from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
from app.database import get_db
from app.models.alert import Alert, AlertComment
from app.middleware.auth_middleware import get_current_user
from app.models.user import User
import uuid

router = APIRouter(prefix="/alerts", tags=["Alert Management"])


class AlertCreate(BaseModel):
    title: str
    description: str
    priority: str
    source: str = "manual"
    asset_id: Optional[uuid.UUID] = None
    threat_id: Optional[uuid.UUID] = None
    tags: List[str] = []


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None
    resolution_note: Optional[str] = None
    false_positive: Optional[bool] = None


class CommentCreate(BaseModel):
    comment: str


@router.get("")
async def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    priority: Optional[str] = None,
    status: Optional[str] = None,
    assigned_to: Optional[uuid.UUID] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(Alert)
    if priority:
        query = query.where(Alert.priority == priority)
    if status:
        query = query.where(Alert.status == status)
    if assigned_to:
        query = query.where(Alert.assigned_to == assigned_to)

    count = await db.scalar(select(func.count()).select_from(query.subquery()))
    query = query.order_by(Alert.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    alerts = result.scalars().all()

    return {
        "items": [_serialize_alert(a) for a in alerts],
        "total": count,
        "page": page,
    }


@router.get("/stats")
async def get_alert_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    by_priority = await db.execute(
        select(Alert.priority, func.count(Alert.id)).group_by(Alert.priority)
    )
    by_status = await db.execute(
        select(Alert.status, func.count(Alert.id)).group_by(Alert.status)
    )
    open_critical = await db.scalar(
        select(func.count(Alert.id)).where(Alert.priority == "critical", Alert.status == "open")
    )

    return {
        "total": await db.scalar(select(func.count(Alert.id))),
        "open_critical": open_critical,
        "by_priority": {row[0]: row[1] for row in by_priority},
        "by_status": {row[0]: row[1] for row in by_status},
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_alert(
    body: AlertCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = Alert(**body.model_dump(), created_by=current_user.id)
    db.add(alert)
    await db.commit()
    await db.refresh(alert)
    return _serialize_alert(alert)


@router.get("/{alert_id}")
async def get_alert(
    alert_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _serialize_alert(alert)


@router.put("/{alert_id}")
async def update_alert(
    alert_id: uuid.UUID,
    body: AlertUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    update_data = {k: v for k, v in body.model_dump().items() if v is not None}
    if update_data.get("status") == "acknowledged":
        update_data["acknowledged_at"] = datetime.utcnow()
        update_data["acknowledged_by"] = current_user.id
    elif update_data.get("status") == "resolved":
        update_data["resolved_at"] = datetime.utcnow()
        update_data["resolved_by"] = current_user.id

    await db.execute(update(Alert).where(Alert.id == alert_id).values(**update_data))
    await db.commit()
    return {"message": "Alert updated"}


@router.post("/{alert_id}/escalate")
async def escalate_alert(
    alert_id: uuid.UUID,
    escalate_to: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await db.execute(
        update(Alert).where(Alert.id == alert_id).values(
            escalated_to=escalate_to,
            escalated_at=datetime.utcnow(),
        )
    )
    await db.commit()
    return {"message": "Alert escalated"}


@router.post("/{alert_id}/comments")
async def add_comment(
    alert_id: uuid.UUID,
    body: CommentCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    comment = AlertComment(alert_id=alert_id, user_id=current_user.id, comment=body.comment)
    db.add(comment)
    await db.commit()
    return {"message": "Comment added"}


def _serialize_alert(a: Alert) -> dict:
    return {
        "id": str(a.id),
        "title": a.title,
        "description": a.description,
        "priority": a.priority,
        "status": a.status,
        "source": a.source,
        "asset_id": str(a.asset_id) if a.asset_id else None,
        "threat_id": str(a.threat_id) if a.threat_id else None,
        "assigned_to": str(a.assigned_to) if a.assigned_to else None,
        "escalated_to": str(a.escalated_to) if a.escalated_to else None,
        "escalated_at": a.escalated_at.isoformat() if a.escalated_at else None,
        "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
        "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None,
        "resolution_note": a.resolution_note,
        "false_positive": a.false_positive,
        "tags": a.tags or [],
        "created_at": a.created_at.isoformat(),
        "updated_at": a.updated_at.isoformat(),
    }
