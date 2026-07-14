from fastapi import APIRouter, Depends, HTTPException, status, Query, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
from app.database import get_db
from app.models.vulnerability import Vulnerability, Scan
from app.middleware.auth_middleware import get_current_user
from app.models.user import User
import uuid

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerability Management"])


class ScanCreate(BaseModel):
    name: str
    scan_type: str
    target_ips: List[str] = []
    target_assets: List[uuid.UUID] = []
    config: dict = {}
    scheduled_at: Optional[datetime] = None


class VulnUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None
    remediation: Optional[str] = None
    remediation_due: Optional[datetime] = None
    risk_accepted: Optional[bool] = None
    risk_accept_reason: Optional[str] = None
    false_positive: Optional[bool] = None


@router.get("")
async def list_vulnerabilities(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    asset_id: Optional[uuid.UUID] = None,
    search: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(Vulnerability)
    if severity:
        query = query.where(Vulnerability.severity == severity)
    if status:
        query = query.where(Vulnerability.status == status)
    if asset_id:
        query = query.where(Vulnerability.asset_id == asset_id)
    if search:
        query = query.where(
            (Vulnerability.title.ilike(f"%{search}%")) |
            (Vulnerability.cve_id.ilike(f"%{search}%"))
        )

    count_result = await db.execute(select(func.count()).select_from(query.subquery()))
    total = count_result.scalar()

    query = query.order_by(Vulnerability.cvss_score.desc().nullslast()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    vulns = result.scalars().all()

    return {
        "items": [_serialize_vuln(v) for v in vulns],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/stats")
async def get_vuln_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    by_severity = await db.execute(
        select(Vulnerability.severity, func.count(Vulnerability.id)).group_by(Vulnerability.severity)
    )
    by_status = await db.execute(
        select(Vulnerability.status, func.count(Vulnerability.id)).group_by(Vulnerability.status)
    )
    total = await db.scalar(select(func.count(Vulnerability.id)))
    critical = await db.scalar(select(func.count(Vulnerability.id)).where(Vulnerability.severity == "critical"))

    return {
        "total": total,
        "critical": critical,
        "by_severity": {row[0]: row[1] for row in by_severity},
        "by_status": {row[0]: row[1] for row in by_status},
    }


@router.get("/{vuln_id}")
async def get_vulnerability(
    vuln_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vuln = await db.get(Vulnerability, vuln_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _serialize_vuln(vuln)


@router.put("/{vuln_id}")
async def update_vulnerability(
    vuln_id: uuid.UUID,
    body: VulnUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vuln = await db.get(Vulnerability, vuln_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    update_data = {k: v for k, v in body.model_dump().items() if v is not None}
    if "status" in update_data and update_data["status"] == "resolved":
        update_data["resolved_at"] = datetime.utcnow()

    if update_data:
        await db.execute(update(Vulnerability).where(Vulnerability.id == vuln_id).values(**update_data))
        await db.commit()

    return {"message": "Vulnerability updated"}


# Scan endpoints
@router.get("/scans/list")
async def list_scans(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    count = await db.scalar(select(func.count(Scan.id)))
    result = await db.execute(
        select(Scan).order_by(Scan.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    )
    scans = result.scalars().all()
    return {
        "items": [_serialize_scan(s) for s in scans],
        "total": count,
        "page": page,
    }


@router.post("/scans", status_code=status.HTTP_201_CREATED)
async def create_scan(
    body: ScanCreate,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = Scan(
        name=body.name,
        scan_type=body.scan_type,
        target_ips=body.target_ips,
        target_assets=[str(a) for a in body.target_assets],
        config=body.config,
        scheduled_at=body.scheduled_at,
        created_by=current_user.id,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    if not body.scheduled_at:
        background_tasks.add_task(_run_scan, scan.id)

    return _serialize_scan(scan)


async def _run_scan(scan_id: uuid.UUID):
    from app.database import AsyncSessionLocal
    from app.services.scan_service import ScanService
    async with AsyncSessionLocal() as db:
        service = ScanService(db)
        await service.execute_scan(scan_id)


def _serialize_vuln(v: Vulnerability) -> dict:
    return {
        "id": str(v.id),
        "scan_id": str(v.scan_id) if v.scan_id else None,
        "asset_id": str(v.asset_id) if v.asset_id else None,
        "cve_id": v.cve_id,
        "title": v.title,
        "description": v.description,
        "severity": v.severity,
        "cvss_score": float(v.cvss_score) if v.cvss_score else None,
        "cvss_vector": v.cvss_vector,
        "port": v.port,
        "protocol": v.protocol,
        "service": v.service,
        "status": v.status,
        "fix_available": v.fix_available,
        "remediation": v.remediation,
        "remediation_due": v.remediation_due.isoformat() if v.remediation_due else None,
        "assigned_to": str(v.assigned_to) if v.assigned_to else None,
        "first_seen": v.first_seen.isoformat(),
        "last_seen": v.last_seen.isoformat(),
        "created_at": v.created_at.isoformat(),
    }


def _serialize_scan(s: Scan) -> dict:
    return {
        "id": str(s.id),
        "name": s.name,
        "scan_type": s.scan_type,
        "status": s.status,
        "target_ips": s.target_ips or [],
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "duration_seconds": s.duration_seconds,
        "total_hosts": s.total_hosts,
        "vuln_critical": s.vuln_critical,
        "vuln_high": s.vuln_high,
        "vuln_medium": s.vuln_medium,
        "vuln_low": s.vuln_low,
        "scheduled_at": s.scheduled_at.isoformat() if s.scheduled_at else None,
        "created_at": s.created_at.isoformat(),
    }
