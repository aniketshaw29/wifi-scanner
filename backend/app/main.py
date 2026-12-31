import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.v1 import auth as auth_router
from app.api.v1 import devices as devices_router
from app.api.v1 import health as health_router
from app.api.v1 import network as network_router
from app.api.v1 import scans as scans_router
from app.config import Settings, get_settings
from app.db import create_db_engine, create_session_factory, seed_default_app_settings
from app.services.auth_service import AuthService, LoginRateLimiter
from app.services.discovery.engine import DiscoveryEngine
from app.services.scan_runner import ScanRunner

_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    app_settings = settings or get_settings()
    _configure_logging(app_settings.log_level)
    logger = logging.getLogger("wifi_scanner")

    engine = create_db_engine(app_settings.resolved_database_url)
    session_factory = create_session_factory(engine)
    auth_service = AuthService(session_ttl_hours=app_settings.session_ttl_hours)
    login_limiter = LoginRateLimiter()
    discovery_engine = DiscoveryEngine(max_scan_prefix_len=app_settings.max_scan_prefix_len)
    scan_runner = ScanRunner(
        engine=discovery_engine,
        session_factory=session_factory,
        max_scan_prefix_len=app_settings.max_scan_prefix_len,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        logger.info("Starting %s v%s", app_settings.app_name, app_settings.app_version)
        with session_factory() as db:
            try:
                seed_default_app_settings(db)
            except Exception:
                # Schema may not be migrated yet in isolated test scenarios.
                logger.debug("Skipped default settings seed during startup", exc_info=True)
        yield
        await scan_runner.shutdown()
        engine.dispose()
        logger.info("Shutting down %s", app_settings.app_name)

    app = FastAPI(
        title=app_settings.app_name,
        version=app_settings.app_version,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    app.state.settings = app_settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.auth_service = auth_service
    app.state.login_limiter = login_limiter
    app.state.discovery_engine = discovery_engine
    app.state.scan_runner = scan_runner

    app.add_middleware(
        CORSMiddleware,
        allow_origins=app_settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-Requested-With"],
    )

    @app.middleware("http")
    async def security_and_csrf_middleware(request: Request, call_next):
        if request.url.path.startswith("/api/") and request.method in _UNSAFE_METHODS:
            origin = request.headers.get("origin")
            if origin and origin not in app_settings.allowed_origins:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Cross-origin request rejected."},
                )
            sec_fetch_site = request.headers.get("sec-fetch-site")
            if sec_fetch_site == "cross-site":
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Cross-site request rejected."},
                )
            requested_with = request.headers.get("x-requested-with")
            if requested_with != "wifi-scanner":
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Missing required X-Requested-With header."},
                )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        return response

    app.include_router(health_router.router, prefix="/api/v1")
    app.include_router(auth_router.router, prefix="/api/v1")
    app.include_router(network_router.router, prefix="/api/v1")
    app.include_router(scans_router.router, prefix="/api/v1")
    app.include_router(devices_router.router, prefix="/api/v1")

    _mount_frontend_if_built(app, app_settings.frontend_dist_dir)
    return app


def _mount_frontend_if_built(app: FastAPI, dist_dir: Path) -> None:
    index_file = dist_dir / "index.html"
    if not index_file.is_file():
        return

    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    dist_root = dist_dir.resolve()

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            return JSONResponse(status_code=404, content={"detail": "Not found."})
        candidate = (dist_root / full_path).resolve()
        if candidate.is_relative_to(dist_root) and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(index_file))


app = create_app()
