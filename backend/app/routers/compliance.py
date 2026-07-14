from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update
from pydantic import BaseModel
from typing import Optional
from datetime import datetime
from app.database import get_db
from app.models.compliance import ComplianceFramework, ComplianceControl, ComplianceReport
from app.middleware.auth_middleware import get_current_user
from app.models.user import User
import uuid

router = APIRouter(prefix="/compliance", tags=["Compliance Center"])


class ControlUpdate(BaseModel):
    status: Optional[str] = None
    implementation_notes: Optional[str] = None
    score: Optional[int] = None
    assigned_to: Optional[uuid.UUID] = None
    review_date: Optional[datetime] = None


@router.get("/frameworks")
async def list_frameworks(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(ComplianceFramework).where(ComplianceFramework.enabled == True))
    frameworks = result.scalars().all()

    data = []
    for f in frameworks:
        total = await db.scalar(
            select(func.count(ComplianceControl.id)).where(ComplianceControl.framework_id == f.id)
        )
        compliant = await db.scalar(
            select(func.count(ComplianceControl.id)).where(
                ComplianceControl.framework_id == f.id, ComplianceControl.status == "compliant"
            )
        )
        score = round((compliant / total * 100), 1) if total > 0 else 0

        data.append({
            "id": str(f.id),
            "standard": f.standard,
            "name": f.name,
            "version": f.version,
            "description": f.description,
            "total_controls": total or 0,
            "compliant_count": compliant or 0,
            "compliance_score": score,
        })

    return data


@router.get("/frameworks/{framework_id}/controls")
async def list_controls(
    framework_id: uuid.UUID,
    status: Optional[str] = None,
    category: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(ComplianceControl).where(ComplianceControl.framework_id == framework_id)
    if status:
        query = query.where(ComplianceControl.status == status)
    if category:
        query = query.where(ComplianceControl.category == category)

    count = await db.scalar(select(func.count()).select_from(query.subquery()))
    query = query.order_by(ComplianceControl.control_id).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    controls = result.scalars().all()

    return {
        "items": [_serialize_control(c) for c in controls],
        "total": count,
    }


@router.put("/controls/{control_id}")
async def update_control(
    control_id: uuid.UUID,
    body: ControlUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    control = await db.get(ComplianceControl, control_id)
    if not control:
        raise HTTPException(status_code=404, detail="Control not found")

    update_data = {k: v for k, v in body.model_dump().items() if v is not None}
    update_data["last_assessed"] = datetime.utcnow()

    await db.execute(update(ComplianceControl).where(ComplianceControl.id == control_id).values(**update_data))
    await db.commit()
    return {"message": "Control updated"}


@router.get("/summary")
async def get_compliance_summary(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    frameworks = await db.execute(select(ComplianceFramework).where(ComplianceFramework.enabled == True))
    result = {}

    for f in frameworks.scalars():
        by_status = await db.execute(
            select(ComplianceControl.status, func.count(ComplianceControl.id))
            .where(ComplianceControl.framework_id == f.id)
            .group_by(ComplianceControl.status)
        )
        result[f.standard] = {
            "name": f.name,
            "by_status": {row[0]: row[1] for row in by_status}
        }

    return result


def _serialize_control(c: ComplianceControl) -> dict:
    return {
        "id": str(c.id),
        "framework_id": str(c.framework_id),
        "control_id": c.control_id,
        "title": c.title,
        "description": c.description,
        "category": c.category,
        "subcategory": c.subcategory,
        "status": c.status,
        "implementation_notes": c.implementation_notes,
        "assigned_to": str(c.assigned_to) if c.assigned_to else None,
        "review_date": c.review_date.isoformat() if c.review_date else None,
        "last_assessed": c.last_assessed.isoformat() if c.last_assessed else None,
        "score": c.score,
        "weight": float(c.weight),
        "created_at": c.created_at.isoformat(),
        "updated_at": c.updated_at.isoformat(),
    }
