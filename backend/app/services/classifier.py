from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.device import Device, DeviceIPAddress, DeviceStatusHistory
from app.models.enums import DeviceStatus
from app.services.discovery.base import DiscoveredHost


@dataclass(slots=True)
class ClassificationOutcome:
    device: Device
    is_new_device: bool
    is_new_unknown: bool
    ip_changed: bool
    previous_ip: str | None
    status_changed: bool
    previous_status: str | None


def find_matching_device(db: Session, host: DiscoveredHost) -> Device | None:
    """Match a discovered host against the inventory using MAC-first identity rules.

    - When MAC is present: match strictly on normalized MAC address.
    - When MAC is unavailable: match only an existing provisional device on the exact
      same IP whose hostname does not conflict. Never auto-merge unrelated devices.
    """
    if host.mac_address is not None:
        return db.scalar(select(Device).where(Device.mac_address == host.mac_address))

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


def upsert_ip_history(db: Session, device_id: int, ip_address: str, seen_at: datetime) -> None:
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


def classify_and_upsert_host(
    db: Session,
    host: DiscoveredHost,
    *,
    observed_at: datetime,
) -> ClassificationOutcome:
    """Classify a discovered host as known/unknown and update inventory state safely.

    Preserves user-assigned fields (name, device_type, owner, description, is_known,
    is_trusted) on matched devices. Does not mark absent devices offline.
    """
    existing = find_matching_device(db, host)

    if existing is None:
        device = Device(
            hostname=host.hostname,
            mac_address=host.mac_address,
            is_randomized_mac=host.is_randomized_mac,
            is_provisional=host.mac_address is None,
            current_ip=host.ip_address,
            manufacturer=None if host.is_randomized_mac else host.manufacturer,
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
        upsert_ip_history(db, device.id, host.ip_address, observed_at)
        return ClassificationOutcome(
            device=device,
            is_new_device=True,
            is_new_unknown=True,
            ip_changed=False,
            previous_ip=None,
            status_changed=True,
            previous_status=None,
        )

    previous_ip = existing.current_ip
    previous_status = existing.status
    ip_changed = bool(previous_ip and previous_ip != host.ip_address)
    status_changed = previous_status != DeviceStatus.ONLINE.value

    existing.current_ip = host.ip_address
    if host.hostname:
        existing.hostname = host.hostname
    if host.is_randomized_mac:
        existing.is_randomized_mac = True
    elif host.manufacturer and not existing.is_randomized_mac:
        existing.manufacturer = host.manufacturer
    if host.is_self:
        existing.is_self = True

    existing.consecutive_misses = 0
    existing.last_seen = observed_at
    existing.status = DeviceStatus.ONLINE.value

    if status_changed:
        db.add(
            DeviceStatusHistory(
                device_id=existing.id,
                previous_status=previous_status,
                new_status=DeviceStatus.ONLINE.value,
                reason="discovered",
                changed_at=observed_at,
            )
        )

    upsert_ip_history(db, existing.id, host.ip_address, observed_at)
    return ClassificationOutcome(
        device=existing,
        is_new_device=False,
        is_new_unknown=False,
        ip_changed=ip_changed,
        previous_ip=previous_ip,
        status_changed=status_changed,
        previous_status=previous_status,
    )
