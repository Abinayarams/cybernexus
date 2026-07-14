from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
from app.database import get_db
from app.models.incident import Incident, IncidentComment, IncidentTask
from app.middleware.auth_middleware import get_current_user
from app.models.user import User
import uuid

router = APIRouter(prefix="/incidents", tags=["Incident Response"])


class IncidentCreate(BaseModel):
    title: str
    description: str
    category: str
    severity: str
    affected_assets: List[uuid.UUID] = []
    affected_systems: List[str] = []
    alert_id: Optional[uuid.UUID] = None
    assigned_to: Optional[uuid.UUID] = None
    detection_time: Optional[datetime] = None
    tags: List[str] = []


class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None
    incident_manager: Optional[uuid.UUID] = None
    executive_summary: Optional[str] = None
    root_cause: Optional[str] = None
    impact_assessment: Optional[str] = None
    lessons_learned: Optional[str] = None
    containment_time: Optional[datetime] = None
    eradication_time: Optional[datetime] = None
    recovery_time: Optional[datetime] = None


class CommentCreate(BaseModel):
    comment: str
    is_internal: bool = True


class TaskCreate(BaseModel):
    title: str
    description: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None
    due_date: Optional[datetime] = None


@router.get("")
async def list_incidents(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    assigned_to: Optional[uuid.UUID] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(Incident)
    if severity:
        query = query.where(Incident.severity == severity)
    if status:
        query = query.where(Incident.status == status)
    if category:
        query = query.where(Incident.category == category)
    if assigned_to:
        query = query.where(Incident.assigned_to == assigned_to)

    count = await db.scalar(select(func.count()).select_from(query.subquery()))
    query = query.order_by(Incident.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    incidents = result.scalars().all()

    return {
        "items": [_serialize_incident(i) for i in incidents],
        "total": count,
        "page": page,
    }


@router.get("/stats")
async def get_incident_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    by_severity = await db.execute(
        select(Incident.severity, func.count(Incident.id)).group_by(Incident.severity)
    )
    by_status = await db.execute(
        select(Incident.status, func.count(Incident.id)).group_by(Incident.status)
    )
    by_category = await db.execute(
        select(Incident.category, func.count(Incident.id)).group_by(Incident.category)
    )
    open_incidents = await db.scalar(
        select(func.count(Incident.id)).where(Incident.status.in_(["open", "investigating"]))
    )

    return {
        "total": await db.scalar(select(func.count(Incident.id))),
        "open": open_incidents,
        "by_severity": {row[0]: row[1] for row in by_severity},
        "by_status": {row[0]: row[1] for row in by_status},
        "by_category": {row[0]: row[1] for row in by_category},
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_incident(
    body: IncidentCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    data = body.model_dump()
    data["affected_assets"] = [str(a) for a in data.get("affected_assets", [])]
    incident = Incident(**data, created_by=current_user.id)
    db.add(incident)
    await db.commit()
    await db.refresh(incident)
    return _serialize_incident(incident)


@router.get("/{incident_id}")
async def get_incident(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    # Get comments
    comments_result = await db.execute(
        select(IncidentComment).where(IncidentComment.incident_id == incident_id).order_by(IncidentComment.created_at)
    )
    comments = comments_result.scalars().all()

    # Get tasks
    tasks_result = await db.execute(
        select(IncidentTask).where(IncidentTask.incident_id == incident_id)
    )
    tasks = tasks_result.scalars().all()

    data = _serialize_incident(incident)
    data["comments"] = [_serialize_comment(c) for c in comments]
    data["tasks"] = [_serialize_task(t) for t in tasks]
    return data


@router.put("/{incident_id}")
async def update_incident(
    incident_id: uuid.UUID,
    body: IncidentUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    update_data = {k: v for k, v in body.model_dump().items() if v is not None}
    if update_data.get("status") == "closed":
        update_data["closure_time"] = datetime.utcnow()

    await db.execute(update(Incident).where(Incident.id == incident_id).values(**update_data))
    await db.commit()
    return {"message": "Incident updated"}


@router.post("/{incident_id}/comments")
async def add_comment(
    incident_id: uuid.UUID,
    body: CommentCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    comment = IncidentComment(
        incident_id=incident_id,
        user_id=current_user.id,
        comment=body.comment,
        is_internal=body.is_internal,
    )
    db.add(comment)
    await db.commit()
    return {"message": "Comment added"}


@router.post("/{incident_id}/tasks")
async def add_task(
    incident_id: uuid.UUID,
    body: TaskCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    task = IncidentTask(**body.model_dump(), incident_id=incident_id, created_by=current_user.id)
    db.add(task)
    await db.commit()
    return {"message": "Task created"}


def _serialize_incident(i: Incident) -> dict:
    return {
        "id": str(i.id),
        "incident_number": i.incident_number,
        "title": i.title,
        "description": i.description,
        "category": i.category,
        "severity": i.severity,
        "status": i.status,
        "assigned_to": str(i.assigned_to) if i.assigned_to else None,
        "incident_manager": str(i.incident_manager) if i.incident_manager else None,
        "detection_time": i.detection_time.isoformat() if i.detection_time else None,
        "containment_time": i.containment_time.isoformat() if i.containment_time else None,
        "eradication_time": i.eradication_time.isoformat() if i.eradication_time else None,
        "recovery_time": i.recovery_time.isoformat() if i.recovery_time else None,
        "closure_time": i.closure_time.isoformat() if i.closure_time else None,
        "executive_summary": i.executive_summary,
        "root_cause": i.root_cause,
        "impact_assessment": i.impact_assessment,
        "lessons_learned": i.lessons_learned,
        "tags": i.tags or [],
        "created_at": i.created_at.isoformat(),
        "updated_at": i.updated_at.isoformat(),
    }


def _serialize_comment(c: IncidentComment) -> dict:
    return {
        "id": str(c.id),
        "user_id": str(c.user_id),
        "comment": c.comment,
        "is_internal": c.is_internal,
        "created_at": c.created_at.isoformat(),
    }


def _serialize_task(t: IncidentTask) -> dict:
    return {
        "id": str(t.id),
        "title": t.title,
        "description": t.description,
        "status": t.status,
        "assigned_to": str(t.assigned_to) if t.assigned_to else None,
        "due_date": t.due_date.isoformat() if t.due_date else None,
        "completed_at": t.completed_at.isoformat() if t.completed_at else None,
    }
