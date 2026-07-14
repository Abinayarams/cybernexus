from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update
from pydantic import BaseModel
from typing import Optional, List
from app.database import get_db
from app.models.threat import Threat, ThreatFeed, IocWatchlist
from app.middleware.auth_middleware import get_current_user
from app.models.user import User
import uuid

router = APIRouter(prefix="/threats", tags=["Threat Intelligence"])


class ThreatCreate(BaseModel):
    title: str
    description: Optional[str] = None
    category: str
    severity: str
    ioc_type: Optional[str] = None
    ioc_value: Optional[str] = None
    confidence: float = 50.0
    source: Optional[str] = None
    asset_id: Optional[uuid.UUID] = None
    country_code: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    tags: List[str] = []


class IocCreate(BaseModel):
    ioc_type: str
    value: str
    description: Optional[str] = None
    severity: str = "medium"
    tags: List[str] = []


@router.get("")
async def list_threats(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    category: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(Threat)
    if category:
        query = query.where(Threat.category == category)
    if severity:
        query = query.where(Threat.severity == severity)
    if status:
        query = query.where(Threat.status == status)
    if search:
        query = query.where(
            (Threat.title.ilike(f"%{search}%")) |
            (Threat.ioc_value.ilike(f"%{search}%"))
        )

    count = await db.scalar(select(func.count()).select_from(query.subquery()))
    query = query.order_by(Threat.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    threats = result.scalars().all()

    return {
        "items": [_serialize_threat(t) for t in threats],
        "total": count,
        "page": page,
        "page_size": page_size,
    }


@router.get("/stats")
async def get_threat_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    by_category = await db.execute(
        select(Threat.category, func.count(Threat.id)).group_by(Threat.category)
    )
    by_severity = await db.execute(
        select(Threat.severity, func.count(Threat.id)).group_by(Threat.severity)
    )
    active = await db.scalar(select(func.count(Threat.id)).where(Threat.status == "active"))
    total = await db.scalar(select(func.count(Threat.id)))

    return {
        "total": total,
        "active": active,
        "by_category": {row[0]: row[1] for row in by_category},
        "by_severity": {row[0]: row[1] for row in by_severity},
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_threat(
    body: ThreatCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    threat = Threat(**body.model_dump(), reported_by=current_user.id)
    db.add(threat)
    await db.commit()
    await db.refresh(threat)
    return _serialize_threat(threat)


@router.get("/{threat_id}")
async def get_threat(
    threat_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    threat = await db.get(Threat, threat_id)
    if not threat:
        raise HTTPException(status_code=404, detail="Threat not found")
    return _serialize_threat(threat)


@router.put("/{threat_id}/status")
async def update_threat_status(
    threat_id: uuid.UUID,
    new_status: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await db.execute(update(Threat).where(Threat.id == threat_id).values(status=new_status))
    await db.commit()
    return {"message": "Status updated"}


# IOC Watchlist
@router.get("/ioc/watchlist")
async def list_ioc_watchlist(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    count = await db.scalar(select(func.count(IocWatchlist.id)))
    result = await db.execute(
        select(IocWatchlist).order_by(IocWatchlist.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    )
    items = result.scalars().all()
    return {"items": [_serialize_ioc(i) for i in items], "total": count}


@router.post("/ioc/watchlist", status_code=status.HTTP_201_CREATED)
async def add_to_watchlist(
    body: IocCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ioc = IocWatchlist(**body.model_dump(), added_by=current_user.id)
    db.add(ioc)
    await db.commit()
    await db.refresh(ioc)
    return _serialize_ioc(ioc)


# Threat Feeds
@router.get("/feeds/list")
async def list_threat_feeds(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(ThreatFeed).order_by(ThreatFeed.name))
    feeds = result.scalars().all()
    return [_serialize_feed(f) for f in feeds]


def _serialize_threat(t: Threat) -> dict:
    return {
        "id": str(t.id),
        "title": t.title,
        "description": t.description,
        "category": t.category,
        "severity": t.severity,
        "status": t.status,
        "confidence": float(t.confidence),
        "ioc_type": t.ioc_type,
        "ioc_value": t.ioc_value,
        "source": t.source,
        "country_code": t.country_code,
        "mitre_tactic": t.mitre_tactic,
        "mitre_technique": t.mitre_technique,
        "tags": t.tags or [],
        "first_seen": t.first_seen.isoformat(),
        "last_seen": t.last_seen.isoformat(),
        "created_at": t.created_at.isoformat(),
    }


def _serialize_ioc(i: IocWatchlist) -> dict:
    return {
        "id": str(i.id),
        "ioc_type": i.ioc_type,
        "value": i.value,
        "description": i.description,
        "severity": i.severity,
        "hit_count": i.hit_count,
        "last_hit": i.last_hit.isoformat() if i.last_hit else None,
        "tags": i.tags or [],
        "created_at": i.created_at.isoformat(),
    }


def _serialize_feed(f: ThreatFeed) -> dict:
    return {
        "id": str(f.id),
        "name": f.name,
        "description": f.description,
        "feed_type": f.feed_type,
        "enabled": f.enabled,
        "last_updated": f.last_updated.isoformat() if f.last_updated else None,
        "record_count": f.record_count,
        "update_interval_hours": f.update_interval_hours,
    }
