"""Personalized dashboard endpoints (ticket workstream, spec 1).

``GET /dashboards/me`` returns one widget per capability the caller's
effective permissions grant, with counts computed from the real
PostgreSQL tables at request time. ``GET /me/permissions`` returns
the caller's effective permission codes and the module access map the
frontend uses to render navigation.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.deps import Principal, get_db, get_principal
from app.services import dashboard_service

router = APIRouter(prefix="/api/v1", tags=["dashboards"])


@router.get("/dashboards/me", summary="Get my personalized dashboard")
def my_dashboard(
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> dict:
    """Widgets derived from the caller's effective permissions, with
    counts from the real database. Any authenticated org caller may
    call this; the widget set is what varies."""
    return dashboard_service.my_dashboard(session, principal)


@router.get("/me/permissions", summary="Get my effective permissions")
def my_permissions(principal: Principal = Depends(get_principal)) -> dict:
    """The caller's effective permission codes and module access map."""
    return dashboard_service.permissions_summary(principal)
