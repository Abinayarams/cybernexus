from enum import Enum
from typing import List
from fastapi import HTTPException, status


class Permission(str, Enum):
    # Assets
    ASSETS_READ = "assets:read"
    ASSETS_WRITE = "assets:write"
    ASSETS_DELETE = "assets:delete"
    # Vulnerabilities
    VULNS_READ = "vulns:read"
    VULNS_WRITE = "vulns:write"
    VULNS_MANAGE = "vulns:manage"
    # Threats
    THREATS_READ = "threats:read"
    THREATS_WRITE = "threats:write"
    THREATS_MANAGE = "threats:manage"
    # Alerts
    ALERTS_READ = "alerts:read"
    ALERTS_WRITE = "alerts:write"
    ALERTS_MANAGE = "alerts:manage"
    # Incidents
    INCIDENTS_READ = "incidents:read"
    INCIDENTS_WRITE = "incidents:write"
    INCIDENTS_MANAGE = "incidents:manage"
    # Evidence
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_WRITE = "evidence:write"
    EVIDENCE_DELETE = "evidence:delete"
    # Compliance
    COMPLIANCE_READ = "compliance:read"
    COMPLIANCE_WRITE = "compliance:write"
    # Reports
    REPORTS_READ = "reports:read"
    REPORTS_GENERATE = "reports:generate"
    # Users
    USERS_READ = "users:read"
    USERS_WRITE = "users:write"
    USERS_MANAGE = "users:manage"
    # System
    SYSTEM_ADMIN = "system:admin"
    AUDIT_READ = "audit:read"


ROLE_PERMISSIONS = {
    "super_admin": list(Permission),
    "security_analyst": [
        Permission.ASSETS_READ, Permission.ASSETS_WRITE,
        Permission.VULNS_READ, Permission.VULNS_WRITE, Permission.VULNS_MANAGE,
        Permission.THREATS_READ, Permission.THREATS_WRITE, Permission.THREATS_MANAGE,
        Permission.ALERTS_READ, Permission.ALERTS_WRITE, Permission.ALERTS_MANAGE,
        Permission.INCIDENTS_READ, Permission.INCIDENTS_WRITE,
        Permission.EVIDENCE_READ, Permission.EVIDENCE_WRITE,
        Permission.COMPLIANCE_READ,
        Permission.REPORTS_READ, Permission.REPORTS_GENERATE,
        Permission.AUDIT_READ,
    ],
    "incident_manager": [
        Permission.ASSETS_READ,
        Permission.VULNS_READ,
        Permission.THREATS_READ,
        Permission.ALERTS_READ, Permission.ALERTS_WRITE, Permission.ALERTS_MANAGE,
        Permission.INCIDENTS_READ, Permission.INCIDENTS_WRITE, Permission.INCIDENTS_MANAGE,
        Permission.EVIDENCE_READ, Permission.EVIDENCE_WRITE, Permission.EVIDENCE_DELETE,
        Permission.REPORTS_READ, Permission.REPORTS_GENERATE,
        Permission.AUDIT_READ,
    ],
    "compliance_auditor": [
        Permission.ASSETS_READ,
        Permission.VULNS_READ,
        Permission.THREATS_READ,
        Permission.ALERTS_READ,
        Permission.INCIDENTS_READ,
        Permission.EVIDENCE_READ,
        Permission.COMPLIANCE_READ, Permission.COMPLIANCE_WRITE,
        Permission.REPORTS_READ, Permission.REPORTS_GENERATE,
        Permission.AUDIT_READ,
    ],
}


def has_permission(role: str, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, [])


def require_permissions(*permissions: Permission):
    def checker(current_user):
        for perm in permissions:
            if not has_permission(current_user.role, perm):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Insufficient permissions: {perm}",
                )
        return current_user
    return checker
