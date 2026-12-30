from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utc_now
from app.models.device import Device, DeviceIPAddress, DeviceStatusHistory
from app.models.enums import DeviceStatus, ScanStatus, ScanTrigger
from app.models.scan import DeviceObservation, Scan
from app.services.discovery.base import DiscoveredHost, ScanResult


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


def _find_matching_device(db: Session, host: DiscoveredHost) -> Device | None:
    if host.mac_address is not None:
        return db.scalar(select(Device).where(Device.mac_address == host.mac_address))

    # MAC unavailable: only match an existing provisional record on the same IP with
    # a non-conflicting hostname. Never auto-merge unrelated devices.
    candidates = db.scalars(
        select(Device).where(
            Device.mac_address.is_(None),
            Device.is_provisional.is_(True),
            Device.current_ip == host.ip_address,
        )
    ).all()
    for candidate in candidates:
        if not candidate.hostname or not host.hostname:
            return candidate
        if candidate.hostname.lower() == host.hostname.lower():
            return candidate
    return None


def _upsert_ip_history(db: Session, device_id: int, ip_address: str, seen_at: datetime) -> None:
    record = db.scalar(
        select(DeviceIPAddress).where(
            DeviceIPAddress.device_id == device_id,
            DeviceIPAddress.ip_address == ip_address,
        )
    )
    if record is None:
        db.add(
            DeviceIPAddress(
                device_id=device_id,
                ip_address=ip_address,
                first_seen=seen_at,
                last_seen=seen_at,
            )
        )
    else:
        record.last_seen = seen_at


def persist_scan_result(db: Session, scan_id: int, result: ScanResult) -> Scan:
    """Persist a completed ScanResult without prematurely marking absent devices offline."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found.")

    observed_at = result.completed_at
    new_unknown_count = 0

    for host in result.hosts:
        device = _find_matching_device(db, host)
        if device is None:
            device = Device(
                hostname=host.hostname,
                mac_address=host.mac_address,
                is_randomized_mac=host.is_randomized_mac,
                is_provisional=host.mac_address is None,
                current_ip=host.ip_address,
                manufacturer=host.manufacturer,
                is_known=False,
                is_trusted=False,
                is_self=host.is_self,
                status=DeviceStatus.ONLINE.value,
                consecutive_misses=0,
                first_seen=observed_at,
                last_seen=observed_at,
            )
            db.add(device)
            db.flush()
            db.add(
                DeviceStatusHistory(
                    device_id=device.id,
                    previous_status=None,
                    new_status=DeviceStatus.ONLINE.value,
                    reason="discovered",
                    changed_at=observed_at,
                )
            )
            new_unknown_count += 1
        else:
            previous_status = device.status
            device.current_ip = host.ip_address
            if host.hostname:
                device.hostname = host.hostname
            if host.manufacturer and not device.is_randomized_mac:
                device.manufacturer = host.manufacturer
            if host.is_randomized_mac:
                device.is_randomized_mac = True
            if host.is_self:
                device.is_self = True
            device.consecutive_misses = 0
            device.last_seen = observed_at
            device.status = DeviceStatus.ONLINE.value
            if previous_status != DeviceStatus.ONLINE.value:
                db.add(
                    DeviceStatusHistory(
                        device_id=device.id,
                        previous_status=previous_status,
                        new_status=DeviceStatus.ONLINE.value,
                        reason="discovered",
                        changed_at=observed_at,
                    )
                )

        _upsert_ip_history(db, device.id, host.ip_address, observed_at)
        db.add(
            DeviceObservation(
                scan_id=scan.id,
                device_id=device.id,
                ip_address=host.ip_address,
                mac_address=host.mac_address,
                hostname=host.hostname,
                observed_at=observed_at,
                is_known=device.is_known,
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
