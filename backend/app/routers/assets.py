from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update, delete
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
from app.database import get_db
from app.models.asset import Asset, AssetGroup
from app.middleware.auth_middleware import get_current_user
from app.models.user import User
import uuid

router = APIRouter(prefix="/assets", tags=["Asset Management"])


class AssetCreate(BaseModel):
    name: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    asset_type: str
    os_type: Optional[str] = None
    os_version: Optional[str] = None
    criticality: str = "medium"
    owner_id: Optional[uuid.UUID] = None
    group_id: Optional[uuid.UUID] = None
    location: Optional[str] = None
    department: Optional[str] = None
    description: Optional[str] = None
    tags: List[str] = []


class AssetUpdate(BaseModel):
    name: Optional[str] = None
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    status: Optional[str] = None
    criticality: Optional[str] = None
    owner_id: Optional[uuid.UUID] = None
    group_id: Optional[uuid.UUID] = None
    location: Optional[str] = None
    department: Optional[str] = None
    description: Optional[str] = None
    tags: Optional[List[str]] = None


@router.get("")
async def list_assets(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    asset_type: Optional[str] = None,
    status: Optional[str] = None,
    criticality: Optional[str] = None,
    search: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(Asset)

    if asset_type:
        query = query.where(Asset.asset_type == asset_type)
    if status:
        query = query.where(Asset.status == status)
    if criticality:
        query = query.where(Asset.criticality == criticality)
    if search:
        query = query.where(
            (Asset.name.ilike(f"%{search}%")) |
            (Asset.hostname.ilike(f"%{search}%")) |
            (Asset.ip_address.cast(str).ilike(f"%{search}%"))
        )

    count_result = await db.execute(select(func.count()).select_from(query.subquery()))
    total = count_result.scalar()

    query = query.order_by(Asset.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    assets = result.scalars().all()

    return {
        "items": [_serialize_asset(a) for a in assets],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": (total + page_size - 1) // page_size,
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_asset(
    body: AssetCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = Asset(**body.model_dump(), created_by=current_user.id)
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return _serialize_asset(asset)


@router.get("/stats")
async def get_asset_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total = await db.scalar(select(func.count(Asset.id)))
    active = await db.scalar(select(func.count(Asset.id)).where(Asset.status == "active"))
    critical = await db.scalar(select(func.count(Asset.id)).where(Asset.criticality == "critical"))

    by_type = await db.execute(
        select(Asset.asset_type, func.count(Asset.id)).group_by(Asset.asset_type)
    )

    return {
        "total": total,
        "active": active,
        "critical": critical,
        "by_type": {row[0]: row[1] for row in by_type},
    }


@router.get("/{asset_id}")
async def get_asset(
    asset_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = await db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return _serialize_asset(asset)


@router.put("/{asset_id}")
async def update_asset(
    asset_id: uuid.UUID,
    body: AssetUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = await db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    update_data = {k: v for k, v in body.model_dump().items() if v is not None}
    if update_data:
        await db.execute(update(Asset).where(Asset.id == asset_id).values(**update_data))
        await db.commit()
        await db.refresh(asset)

    return _serialize_asset(asset)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = await db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    await db.delete(asset)
    await db.commit()


def _serialize_asset(a: Asset) -> dict:
    return {
        "id": str(a.id),
        "name": a.name,
        "hostname": a.hostname,
        "ip_address": str(a.ip_address) if a.ip_address else None,
        "asset_type": a.asset_type,
        "os_type": a.os_type,
        "os_version": a.os_version,
        "status": a.status,
        "criticality": a.criticality,
        "risk_score": float(a.risk_score) if a.risk_score else 0,
        "owner_id": str(a.owner_id) if a.owner_id else None,
        "group_id": str(a.group_id) if a.group_id else None,
        "location": a.location,
        "department": a.department,
        "description": a.description,
        "tags": a.tags or [],
        "last_seen": a.last_seen.isoformat() if a.last_seen else None,
        "last_scan": a.last_scan.isoformat() if a.last_scan else None,
        "created_at": a.created_at.isoformat(),
        "updated_at": a.updated_at.isoformat(),
    }
