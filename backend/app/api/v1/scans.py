import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_db, require_authenticated
from app.models.enums import DiscoveryMethod, DiscoverySource, ScanStatus, ScanTrigger
from app.models.scan import DeviceObservation, Scan
from app.schemas.discovery import (
    ScanDetailResponse,
    ScanObservationResponse,
    ScanStatusResponse,
    ScanSummaryResponse,
    ScanTriggerRequest,
)
from app.services.discovery.base import NetworkDetectionError, SubnetValidationError
from app.services.scan_runner import ScanAlreadyRunningError, ScanRunner

router = APIRouter(prefix="/scans", tags=["scans"], dependencies=[Depends(require_authenticated)])


def _to_summary(scan: Scan) -> ScanSummaryResponse:
    return ScanSummaryResponse(
        id=scan.id,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        subnet=scan.subnet,
        interface_name=scan.interface_name,
        discovery_method=DiscoveryMethod(scan.discovery_method) if scan.discovery_method else None,
        trigger=ScanTrigger(scan.trigger),
        devices_discovered=scan.devices_discovered,
        new_unknown_count=scan.new_unknown_count,
        status=ScanStatus(scan.status),
        error_message=scan.error_message,
        warning_message=scan.warning_message,
    )


def _to_detail(db: Session, scan: Scan) -> ScanDetailResponse:
    observations = db.scalars(
        select(DeviceObservation)
        .options(joinedload(DeviceObservation.device))
        .where(DeviceObservation.scan_id == scan.id)
    ).all()

    items: list[ScanObservationResponse] = []
    for obs in observations:
        dev = obs.device
        items.append(
            ScanObservationResponse(
                id=obs.id,
                device_id=obs.device_id,
                name=dev.name,
                ip_address=obs.ip_address,
                mac_address=obs.mac_address,
                hostname=obs.hostname or dev.hostname,
                manufacturer=dev.manufacturer,
                is_randomized_mac=dev.is_randomized_mac,
                is_provisional=dev.is_provisional,
                is_self=dev.is_self,
                is_known=dev.is_known,
                is_trusted=dev.is_trusted,
                status=dev.status,
                observed_at=obs.observed_at,
                discovery_source=DiscoverySource(obs.discovery_source),
            )
        )

    def _sort_key(item: ScanObservationResponse):
        if item.ip_address:
            try:
                return (0, int(ipaddress.IPv4Address(item.ip_address)))
            except ValueError:
                pass
        return (1, 0)

    items.sort(key=_sort_key)
    return ScanDetailResponse(scan=_to_summary(scan), observations=items)


@router.post("/trigger", response_model=ScanSummaryResponse, status_code=status.HTTP_202_ACCEPTED)
async def trigger_scan(
    request: Request,
    payload: ScanTriggerRequest | None = None,
) -> ScanSummaryResponse:
    runner: ScanRunner = request.app.state.scan_runner
    requested_subnet = payload.subnet if payload else None
    try:
        scan = await runner.start_manual_scan(requested_subnet=requested_subnet)
    except ScanAlreadyRunningError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except SubnetValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except NetworkDetectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc

    return _to_summary(scan)


@router.get("/status", response_model=ScanStatusResponse)
def get_scan_status(request: Request, db: Session = Depends(get_db)) -> ScanStatusResponse:
    runner: ScanRunner = request.app.state.scan_runner
    active_scan = db.get(Scan, runner.active_scan_id) if runner.active_scan_id else None
    latest_scan = db.scalar(select(Scan).order_by(desc(Scan.started_at), desc(Scan.id)).limit(1))
    return ScanStatusResponse(
        is_running=runner.is_running,
        active_scan=_to_summary(active_scan) if active_scan else None,
        latest_scan=_to_summary(latest_scan) if latest_scan else None,
    )


@router.get("/latest", response_model=ScanDetailResponse | None)
def get_latest_scan_detail(db: Session = Depends(get_db)) -> ScanDetailResponse | None:
    latest_completed = db.scalar(
        select(Scan)
        .where(Scan.status == ScanStatus.COMPLETED.value)
        .order_by(desc(Scan.completed_at), desc(Scan.id))
        .limit(1)
    )
    if latest_completed is None:
        return None
    return _to_detail(db, latest_completed)


@router.get("/{scan_id}", response_model=ScanDetailResponse)
def get_scan_detail(scan_id: int, db: Session = Depends(get_db)) -> ScanDetailResponse:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return _to_detail(db, scan)
