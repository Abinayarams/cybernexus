from fastapi import APIRouter, Depends, HTTPException, status, Query, UploadFile, File, Form
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
import os, uuid, aiofiles
from app.database import get_db
from app.models.evidence import Evidence, EvidenceLog
from app.models.blockchain import BlockchainRecord
from app.middleware.auth_middleware import get_current_user
from app.models.user import User
from app.core.security import compute_sha256, compute_md5
from app.config import settings

router = APIRouter(prefix="/evidence", tags=["Evidence Vault"])


@router.get("")
async def list_evidence(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    incident_id: Optional[uuid.UUID] = None,
    evidence_type: Optional[str] = None,
    status: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(Evidence)
    if incident_id:
        query = query.where(Evidence.incident_id == incident_id)
    if evidence_type:
        query = query.where(Evidence.evidence_type == evidence_type)
    if status:
        query = query.where(Evidence.status == status)

    count = await db.scalar(select(func.count()).select_from(query.subquery()))
    query = query.order_by(Evidence.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    items = result.scalars().all()

    return {"items": [_serialize_evidence(e) for e in items], "total": count}


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    title: str = Form(...),
    description: str = Form(None),
    evidence_type: str = Form(...),
    incident_id: str = Form(None),
    alert_id: str = Form(None),
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    content = await file.read()
    if len(content) > settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024:
        raise HTTPException(status_code=400, detail=f"File exceeds {settings.MAX_UPLOAD_SIZE_MB}MB limit")

    sha256 = compute_sha256(content)
    md5 = compute_md5(content)

    upload_dir = os.path.join(settings.UPLOAD_DIR, "evidence")
    os.makedirs(upload_dir, exist_ok=True)
    file_path = os.path.join(upload_dir, f"{uuid.uuid4()}_{file.filename}")

    async with aiofiles.open(file_path, "wb") as f:
        await f.write(content)

    chain_entry = {
        "action": "uploaded",
        "user_id": str(current_user.id),
        "username": current_user.username,
        "timestamp": datetime.utcnow().isoformat(),
        "ip_address": None,
    }

    evidence = Evidence(
        title=title,
        description=description,
        evidence_type=evidence_type,
        incident_id=uuid.UUID(incident_id) if incident_id else None,
        alert_id=uuid.UUID(alert_id) if alert_id else None,
        file_name=file.filename,
        file_path=file_path,
        file_size=len(content),
        mime_type=file.content_type,
        sha256_hash=sha256,
        md5_hash=md5,
        collected_by=current_user.id,
        chain_of_custody=[chain_entry],
    )
    db.add(evidence)
    await db.flush()

    # Create blockchain record
    import hashlib, json
    block_data = json.dumps({"id": str(evidence.id), "sha256": sha256, "timestamp": chain_entry["timestamp"]})
    data_hash = hashlib.sha256(block_data.encode()).hexdigest()

    last_record = await db.scalar(
        select(BlockchainRecord.block_hash).order_by(BlockchainRecord.block_number.desc()).limit(1)
    )
    last_count = await db.scalar(select(func.count(BlockchainRecord.id)))

    previous_hash = last_record or "0" * 64
    block_hash = hashlib.sha256(f"{previous_hash}{data_hash}".encode()).hexdigest()

    blockchain_record = BlockchainRecord(
        record_type="evidence_upload",
        reference_id=evidence.id,
        reference_table="evidence",
        data_hash=data_hash,
        previous_hash=previous_hash,
        block_hash=block_hash,
        block_number=(last_count or 0) + 1,
        created_by=current_user.id,
    )
    db.add(blockchain_record)
    await db.commit()

    return _serialize_evidence(evidence)


@router.get("/{evidence_id}")
async def get_evidence(
    evidence_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    evidence = await db.get(Evidence, evidence_id)
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    log = EvidenceLog(
        evidence_id=evidence_id, user_id=current_user.id, action="accessed",
        description=f"Evidence accessed by {current_user.username}"
    )
    db.add(log)
    await db.commit()

    return _serialize_evidence(evidence)


@router.post("/{evidence_id}/verify")
async def verify_evidence(
    evidence_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    evidence = await db.get(Evidence, evidence_id)
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    if not os.path.exists(evidence.file_path):
        raise HTTPException(status_code=404, detail="Evidence file not found on disk")

    async with aiofiles.open(evidence.file_path, "rb") as f:
        content = await f.read()

    current_hash = compute_sha256(content)
    is_valid = current_hash == evidence.sha256_hash

    await db.execute(
        update(Evidence).where(Evidence.id == evidence_id).values(
            is_verified=is_valid,
            verified_by=current_user.id,
            verified_at=datetime.utcnow(),
            status="verified" if is_valid else "rejected",
        )
    )

    blockchain_record = await db.scalar(
        select(BlockchainRecord).where(BlockchainRecord.reference_id == evidence_id)
    )
    if blockchain_record:
        await db.execute(
            update(BlockchainRecord).where(BlockchainRecord.reference_id == evidence_id).values(
                is_valid=is_valid,
                last_verified=datetime.utcnow(),
                tamper_detected=not is_valid,
            )
        )

    await db.commit()

    return {"valid": is_valid, "stored_hash": evidence.sha256_hash, "current_hash": current_hash}


def _serialize_evidence(e: Evidence) -> dict:
    return {
        "id": str(e.id),
        "incident_id": str(e.incident_id) if e.incident_id else None,
        "alert_id": str(e.alert_id) if e.alert_id else None,
        "title": e.title,
        "description": e.description,
        "evidence_type": e.evidence_type,
        "status": e.status,
        "file_name": e.file_name,
        "file_size": e.file_size,
        "mime_type": e.mime_type,
        "sha256_hash": e.sha256_hash,
        "md5_hash": e.md5_hash,
        "is_verified": e.is_verified,
        "verified_at": e.verified_at.isoformat() if e.verified_at else None,
        "collected_by": str(e.collected_by),
        "collected_at": e.collected_at.isoformat(),
        "chain_of_custody": e.chain_of_custody or [],
        "tags": e.tags or [],
        "created_at": e.created_at.isoformat(),
    }
