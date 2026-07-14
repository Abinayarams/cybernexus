from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, text
from datetime import datetime, timedelta
from app.database import get_db
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.vulnerability import Vulnerability
from app.models.threat import Threat
from app.models.asset import Asset
from app.middleware.auth_middleware import get_current_user
from app.models.user import User

router = APIRouter(prefix="/analytics", tags=["Security Analytics"])


@router.get("/dashboard")
async def get_dashboard_metrics(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    now = datetime.utcnow()
    last_30d = now - timedelta(days=30)

    total_assets = await db.scalar(select(func.count(Asset.id)))
    active_threats = await db.scalar(select(func.count(Threat.id)).where(Threat.status == "active"))
    open_incidents = await db.scalar(
        select(func.count(Incident.id)).where(Incident.status.in_(["open", "investigating"]))
    )
    critical_vulns = await db.scalar(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.severity == "critical", Vulnerability.status == "open"
        )
    )
    open_alerts = await db.scalar(
        select(func.count(Alert.id)).where(Alert.status.in_(["open", "acknowledged"]))
    )
    critical_alerts = await db.scalar(
        select(func.count(Alert.id)).where(Alert.priority == "critical", Alert.status == "open")
    )

    # Security score (simple formula)
    score = 100
    if critical_vulns:
        score -= min(critical_vulns * 3, 30)
    if open_incidents:
        score -= min(open_incidents * 5, 25)
    if active_threats:
        score -= min(active_threats * 2, 20)
    if critical_alerts:
        score -= min(critical_alerts * 2, 15)
    score = max(score, 0)

    return {
        "security_score": score,
        "total_assets": total_assets or 0,
        "active_threats": active_threats or 0,
        "open_incidents": open_incidents or 0,
        "critical_vulnerabilities": critical_vulns or 0,
        "open_alerts": open_alerts or 0,
        "critical_alerts": critical_alerts or 0,
    }


@router.get("/threat-trends")
async def get_threat_trends(
    days: int = Query(30, ge=7, le=90),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = datetime.utcnow() - timedelta(days=days)

    result = await db.execute(
        text("""
            SELECT
                DATE(created_at) as day,
                COUNT(*) as threats,
                COUNT(*) FILTER (WHERE severity = 'critical') as critical,
                COUNT(*) FILTER (WHERE severity = 'high') as high
            FROM threats
            WHERE created_at >= :start
            GROUP BY DATE(created_at)
            ORDER BY day
        """),
        {"start": start}
    )
    rows = result.fetchall()

    alert_result = await db.execute(
        text("""
            SELECT DATE(created_at) as day, COUNT(*) as alerts
            FROM alerts
            WHERE created_at >= :start
            GROUP BY DATE(created_at)
            ORDER BY day
        """),
        {"start": start}
    )
    alert_rows = alert_result.fetchall()

    return {
        "threat_trends": [
            {"date": str(r[0]), "threats": r[1], "critical": r[2], "high": r[3]}
            for r in rows
        ],
        "alert_trends": [
            {"date": str(r[0]), "alerts": r[1]}
            for r in alert_rows
        ],
    }


@router.get("/vulnerability-distribution")
async def get_vuln_distribution(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    by_severity = await db.execute(
        select(Vulnerability.severity, func.count(Vulnerability.id))
        .where(Vulnerability.status == "open")
        .group_by(Vulnerability.severity)
    )
    by_asset_type = await db.execute(
        text("""
            SELECT a.asset_type, COUNT(v.id) as count
            FROM vulnerabilities v
            JOIN assets a ON v.asset_id = a.id
            WHERE v.status = 'open'
            GROUP BY a.asset_type
            ORDER BY count DESC
        """)
    )

    return {
        "by_severity": [{"severity": r[0], "count": r[1]} for r in by_severity],
        "by_asset_type": [{"asset_type": r[0], "count": r[1]} for r in by_asset_type],
    }


@router.get("/incident-analytics")
async def get_incident_analytics(
    days: int = Query(90, ge=7, le=365),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start = datetime.utcnow() - timedelta(days=days)

    result = await db.execute(
        text("""
            SELECT
                DATE(created_at) as day,
                COUNT(*) as count,
                COUNT(*) FILTER (WHERE severity = 'critical') as critical,
                COUNT(*) FILTER (WHERE status = 'closed') as closed
            FROM incidents
            WHERE created_at >= :start
            GROUP BY DATE(created_at)
            ORDER BY day
        """),
        {"start": start}
    )

    by_category = await db.execute(
        select(Incident.category, func.count(Incident.id)).group_by(Incident.category)
    )

    mttr_result = await db.execute(
        text("""
            SELECT AVG(EXTRACT(EPOCH FROM (closure_time - created_at))/3600)
            FROM incidents
            WHERE closure_time IS NOT NULL
            AND created_at >= :start
        """),
        {"start": start}
    )
    avg_mttr = mttr_result.scalar()

    return {
        "timeline": [
            {"date": str(r[0]), "count": r[1], "critical": r[2], "closed": r[3]}
            for r in result
        ],
        "by_category": [{"category": r[0], "count": r[1]} for r in by_category],
        "avg_mttr_hours": round(float(avg_mttr), 1) if avg_mttr else None,
    }


@router.get("/attack-sources")
async def get_attack_sources(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(
        text("""
            SELECT country_code, COUNT(*) as count
            FROM threats
            WHERE country_code IS NOT NULL AND status = 'active'
            GROUP BY country_code
            ORDER BY count DESC
            LIMIT 20
        """)
    )
    return {"attack_sources": [{"country": r[0], "count": r[1]} for r in result]}


@router.get("/risk-distribution")
async def get_risk_distribution(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(
        text("""
            SELECT
                CASE
                    WHEN risk_score >= 80 THEN 'critical'
                    WHEN risk_score >= 60 THEN 'high'
                    WHEN risk_score >= 40 THEN 'medium'
                    ELSE 'low'
                END as risk_level,
                COUNT(*) as count,
                AVG(risk_score) as avg_score
            FROM assets
            WHERE status = 'active'
            GROUP BY risk_level
            ORDER BY avg_score DESC
        """)
    )
    return {"risk_distribution": [{"level": r[0], "count": r[1], "avg_score": round(float(r[2] or 0), 1)} for r in result]}
