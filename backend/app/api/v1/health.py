from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.api.deps import get_auth_service, get_db, get_settings_dep
from app.config import Settings
from app.models.system import AppSettings
from app.schemas.system import HealthResponse
from app.services.auth_service import AuthService

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health_check(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
) -> HealthResponse:
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database health check failed.",
        ) from exc

    app_settings = db.scalar(select(AppSettings).where(AppSettings.id == 1))
    return HealthResponse(
        status="ok",
        database="ok",
        version=settings.app_version,
        phase=1,
        auth_configured=auth_service.is_configured(db),
        auto_scan_enabled=bool(app_settings.auto_scan_enabled) if app_settings else False,
    )
