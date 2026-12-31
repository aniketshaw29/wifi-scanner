from datetime import datetime

from sqlalchemy.orm import Session

from app.db import utc_now
from app.models.enums import ScanStatus, ScanTrigger
from app.models.scan import DeviceObservation, Scan
from app.services.classifier import classify_and_upsert_host
from app.services.discovery.base import ScanResult


def create_running_scan(
    db: Session,
    *,
    subnet: str,
    interface_name: str | None,
    trigger: ScanTrigger = ScanTrigger.MANUAL,
) -> Scan:
    scan = Scan(
        started_at=utc_now(),
        subnet=subnet,
        interface_name=interface_name,
        trigger=trigger.value,
        status=ScanStatus.RUNNING.value,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def mark_scan_failed(db: Session, scan_id: int, error_message: str) -> Scan | None:
    scan = db.get(Scan, scan_id)
    if scan is None:
        return None
    scan.status = ScanStatus.FAILED.value
    scan.completed_at = utc_now()
    scan.error_message = error_message[:2000]
    db.commit()
    db.refresh(scan)
    return scan


def persist_scan_result(db: Session, scan_id: int, result: ScanResult) -> Scan:
    """Persist a completed ScanResult via the classifier without premature offline marking."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found.")

    observed_at: datetime = result.completed_at
    new_unknown_count = 0

    for host in result.hosts:
        outcome = classify_and_upsert_host(db, host, observed_at=observed_at)
        if outcome.is_new_unknown:
            new_unknown_count += 1
        db.add(
            DeviceObservation(
                scan_id=scan.id,
                device_id=outcome.device.id,
                ip_address=host.ip_address,
                mac_address=host.mac_address,
                hostname=host.hostname,
                observed_at=observed_at,
                is_known=outcome.device.is_known,
                discovery_source=host.discovery_source.value,
            )
        )

    scan.subnet = result.target_subnet
    scan.interface_name = result.network.interface_name
    scan.discovery_method = result.method.value
    scan.devices_discovered = len(result.hosts)
    scan.new_unknown_count = new_unknown_count
    scan.completed_at = result.completed_at
    scan.status = ScanStatus.COMPLETED.value
    scan.warning_message = " | ".join(result.warnings) if result.warnings else None
    scan.error_message = None

    db.commit()
    db.refresh(scan)
    return scan
