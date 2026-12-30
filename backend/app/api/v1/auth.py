from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_auth_service, get_db, get_settings_dep
from app.config import Settings
from app.schemas.system import AuthActionResponse, AuthStatusResponse, PasscodeRequest
from app.services.auth_service import AuthService, LoginRateLimiter

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_session_cookie(response: Response, settings: Settings, raw_token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        path="/",
    )


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "local"


@router.get("/status", response_model=AuthStatusResponse)
def auth_status(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthStatusResponse:
    configured = auth_service.is_configured(db)
    token = request.cookies.get(settings.session_cookie_name)
    authenticated = configured and auth_service.is_session_valid(db, token)
    return AuthStatusResponse(is_configured=configured, is_authenticated=authenticated)


@router.post("/setup", response_model=AuthActionResponse, status_code=status.HTTP_201_CREATED)
def setup_passcode(
    payload: PasscodeRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthActionResponse:
    try:
        raw_token = auth_service.setup_passcode(db, payload.passcode)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    _set_session_cookie(response, settings, raw_token)
    return AuthActionResponse(
        is_configured=True,
        is_authenticated=True,
        message="Local passcode configured.",
    )


@router.post("/login", response_model=AuthActionResponse)
def login(
    payload: PasscodeRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthActionResponse:
    if not auth_service.is_configured(db):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passcode is not configured yet. Use /auth/setup first.",
        )

    limiter: LoginRateLimiter = request.app.state.login_limiter
    key = _client_key(request)
    if limiter.is_limited(key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please wait a minute and retry.",
        )

    raw_token = auth_service.authenticate(db, payload.passcode)
    if raw_token is None:
        limiter.record_failure(key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid passcode.",
        )

    limiter.reset(key)
    _set_session_cookie(response, settings, raw_token)
    return AuthActionResponse(
        is_configured=True,
        is_authenticated=True,
        message="Signed in.",
    )


@router.post("/logout", response_model=AuthActionResponse)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthActionResponse:
    token = request.cookies.get(settings.session_cookie_name)
    auth_service.revoke_session(db, token)
    response.delete_cookie(key=settings.session_cookie_name, path="/", samesite="strict")
    return AuthActionResponse(
        is_configured=auth_service.is_configured(db),
        is_authenticated=False,
        message="Signed out.",
    )
