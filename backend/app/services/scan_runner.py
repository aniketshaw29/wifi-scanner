import asyncio
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.models.enums import DiscoveryMode, ScanTrigger
from app.models.scan import Scan
from app.models.system import AppSettings
from app.services.discovery.base import DiscoveryError
from app.services.discovery.engine import DiscoveryEngine
from app.services.discovery.subnet import validate_authorized_subnet
from app.services.scan_persistence import (
    create_running_scan,
    mark_scan_failed,
    persist_scan_result,
)

logger = logging.getLogger("wifi_scanner.scan_runner")


class ScanAlreadyRunningError(RuntimeError):
    """Raised when attempting to start a scan while another scan is active."""


class ScanRunner:
    """Single-flight background runner preventing overlapping network scans."""

    def __init__(
        self,
        *,
        engine: DiscoveryEngine,
        session_factory: sessionmaker[Session],
        max_scan_prefix_len: int = 22,
    ) -> None:
        self._engine = engine
        self._session_factory = session_factory
        self._max_scan_prefix_len = max_scan_prefix_len
        self._lock = asyncio.Lock()
        self._active_scan_id: int | None = None
        self._task: asyncio.Task[None] | None = None

    @property
    def is_running(self) -> bool:
        return self._lock.locked()

    @property
    def active_scan_id(self) -> int | None:
        return self._active_scan_id

    async def start_manual_scan(self, *, requested_subnet: str | None = None) -> Scan:
        if self._lock.locked():
            raise ScanAlreadyRunningError("A network scan is already in progress.")

        # Validate network & subnet synchronously up front so invalid requests fail immediately.
        network, _caps = await self._engine.detect_network()
        with self._session_factory() as db:
            settings_row = db.scalar(select(AppSettings).where(AppSettings.id == 1))
            override = settings_row.authorized_subnet_override if settings_row else None
            mode = (
                DiscoveryMode(settings_row.discovery_mode)
                if settings_row
                else DiscoveryMode.AUTO
            )

        target_net = validate_authorized_subnet(
            requested_subnet,
            detected_cidr=network.subnet,
            authorized_override=override,
            max_scan_prefix_len=self._max_scan_prefix_len,
        )

        # Acquire lock before creating task to eliminate race window.
        await self._lock.acquire()
        try:
            with self._session_factory() as db:
                scan = create_running_scan(
                    db,
                    subnet=str(target_net),
                    interface_name=network.interface_name,
                    trigger=ScanTrigger.MANUAL,
                )
            self._active_scan_id = scan.id
            self._task = asyncio.create_task(
                self._execute_scan(
                    scan.id,
                    requested_subnet=str(target_net),
                    authorized_override=override,
                    mode=mode,
                )
            )
            return scan
        except Exception:
            self._active_scan_id = None
            if self._lock.locked():
                self._lock.release()
            raise

    async def _execute_scan(
        self,
        scan_id: int,
        *,
        requested_subnet: str,
        authorized_override: str | None,
        mode: DiscoveryMode,
    ) -> None:
        try:
            result = await self._engine.scan(
                requested_subnet=requested_subnet,
                authorized_override=authorized_override,
                mode=mode,
            )
            with self._session_factory() as db:
                persist_scan_result(db, scan_id, result)
        except DiscoveryError as exc:
            logger.warning("Scan %d failed: %s", scan_id, exc)
            with self._session_factory() as db:
                mark_scan_failed(db, scan_id, str(exc))
        except Exception as exc:
            logger.exception("Unexpected error during scan %d", scan_id)
            with self._session_factory() as db:
                mark_scan_failed(db, scan_id, f"Unexpected scan error: {exc}")
        finally:
            self._active_scan_id = None
            if self._lock.locked():
                self._lock.release()

    async def shutdown(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
