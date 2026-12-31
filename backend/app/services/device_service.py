import ipaddress
import math

from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.db import utc_now
from app.models.device import Device, DeviceIPAddress, DeviceStatusHistory
from app.models.enums import DeviceStatus, DeviceType, DiscoverySource
from app.models.scan import DeviceObservation
from app.schemas.device import (
    DeviceClassifyRequest,
    DeviceCreateRequest,
    DeviceDetailResponse,
    DeviceIPHistoryResponse,
    DeviceListResponse,
    DeviceObservationItemResponse,
    DeviceResponse,
    DeviceSortField,
    DeviceStatusHistoryResponse,
    DeviceSummaryCounts,
    DeviceUpdateRequest,
    SortDirection,
)
from app.services.classifier import upsert_ip_history
from app.services.discovery.oui import OuiLookup, is_unicast_device_mac, normalize_mac


class DeviceValidationError(ValueError):
    """Raised when user-supplied device fields fail validation."""


class DeviceConflictError(RuntimeError):
    """Raised when creating or updating a device conflicts with an existing MAC."""


class DeviceNotFoundError(LookupError):
    """Raised when the requested device ID does not exist."""


def _clean_opt_str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _validate_mac_input(raw_mac: str | None) -> str | None:
    cleaned = _clean_opt_str(raw_mac)
    if cleaned is None:
        return None
    normalized = normalize_mac(cleaned)
    if not normalized:
        raise DeviceValidationError(f"Invalid MAC address format: {cleaned}")
    if not is_unicast_device_mac(normalized):
        raise DeviceValidationError("MAC address must be a valid unicast hardware address.")
    return normalized


def _validate_ip_input(raw_ip: str | None) -> str | None:
    cleaned = _clean_opt_str(raw_ip)
    if cleaned is None:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise DeviceValidationError(f"Invalid IP address: {cleaned}") from exc


def to_device_response(device: Device) -> DeviceResponse:
    return DeviceResponse(
        id=device.id,
        name=device.name,
        hostname=device.hostname,
        mac_address=device.mac_address,
        is_randomized_mac=device.is_randomized_mac,
        is_provisional=device.is_provisional,
        current_ip=device.current_ip,
        manufacturer=device.manufacturer,
        device_type=DeviceType(device.device_type) if device.device_type else None,
        owner=device.owner,
        description=device.description,
        is_known=device.is_known,
        is_trusted=device.is_trusted,
        is_self=device.is_self,
        status=DeviceStatus(device.status),
        consecutive_misses=device.consecutive_misses,
        first_seen=device.first_seen,
        last_seen=device.last_seen,
        created_at=device.created_at,
        updated_at=device.updated_at,
    )


def get_summary_counts(db: Session) -> DeviceSummaryCounts:
    total = int(db.scalar(select(func.count(Device.id))) or 0)
    online = int(
        db.scalar(select(func.count(Device.id)).where(Device.status == DeviceStatus.ONLINE.value))
        or 0
    )
    offline = int(
        db.scalar(select(func.count(Device.id)).where(Device.status == DeviceStatus.OFFLINE.value))
        or 0
    )
    unknown_status = int(
        db.scalar(select(func.count(Device.id)).where(Device.status == DeviceStatus.UNKNOWN.value))
        or 0
    )
    known = int(db.scalar(select(func.count(Device.id)).where(Device.is_known.is_(True))) or 0)
    unknown_devices = int(
        db.scalar(select(func.count(Device.id)).where(Device.is_known.is_(False))) or 0
    )
    trusted = int(
        db.scalar(select(func.count(Device.id)).where(Device.is_trusted.is_(True))) or 0
    )
    return DeviceSummaryCounts(
        total=total,
        online=online,
        offline=offline,
        unknown_status=unknown_status,
        known=known,
        unknown_devices=unknown_devices,
        trusted=trusted,
    )


def _ip_sort_key(ip_str: str | None) -> tuple[int, int, int]:
    if not ip_str:
        return (2, 0, 0)
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        family = 0 if isinstance(ip_obj, ipaddress.IPv4Address) else 1
        return (family, int(ip_obj), 0)
    except ValueError:
        return (2, 0, 1)


def list_devices(
    db: Session,
    *,
    q: str | None = None,
    status: DeviceStatus | None = None,
    is_known: bool | None = None,
    is_trusted: bool | None = None,
    device_type: DeviceType | None = None,
    owner: str | None = None,
    is_randomized_mac: bool | None = None,
    is_provisional: bool | None = None,
    sort_by: DeviceSortField = "last_seen",
    sort_dir: SortDirection = "desc",
    page: int = 1,
    page_size: int = 25,
) -> DeviceListResponse:
    stmt = select(Device)

    if q and q.strip():
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Device.name.ilike(pattern),
                Device.hostname.ilike(pattern),
                Device.current_ip.ilike(pattern),
                Device.mac_address.ilike(pattern),
                Device.manufacturer.ilike(pattern),
                Device.owner.ilike(pattern),
                Device.description.ilike(pattern),
            )
        )

    if status is not None:
        stmt = stmt.where(Device.status == status.value)
    if is_known is not None:
        stmt = stmt.where(Device.is_known.is_(is_known))
    if is_trusted is not None:
        stmt = stmt.where(Device.is_trusted.is_(is_trusted))
    if device_type is not None:
        stmt = stmt.where(Device.device_type == device_type.value)
    if owner is not None and owner.strip():
        stmt = stmt.where(func.lower(Device.owner) == owner.strip().lower())
    if is_randomized_mac is not None:
        stmt = stmt.where(Device.is_randomized_mac.is_(is_randomized_mac))
    if is_provisional is not None:
        stmt = stmt.where(Device.is_provisional.is_(is_provisional))

    summary = get_summary_counts(db)

    if sort_by == "current_ip":
        # Sort numerically in Python so 192.168.0.2 precedes 192.168.0.10.
        all_rows = list(db.scalars(stmt).all())
        reverse = sort_dir == "desc"
        non_empty = [r for r in all_rows if r.current_ip]
        empty = [r for r in all_rows if not r.current_ip]
        non_empty.sort(key=lambda r: _ip_sort_key(r.current_ip), reverse=reverse)
        ordered = non_empty + empty
        total = len(ordered)
        total_pages = max(1, math.ceil(total / page_size))
        start = (page - 1) * page_size
        page_rows = ordered[start : start + page_size]
    else:
        total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
        total_pages = max(1, math.ceil(total / page_size))
        sort_column = getattr(Device, sort_by)
        if sort_by == "name":
            order_expr = func.lower(func.coalesce(func.nullif(Device.name, ""), Device.hostname, ""))
        else:
            order_expr = sort_column
        direction_expr = order_expr.desc() if sort_dir == "desc" else order_expr.asc()
        stmt = stmt.order_by(direction_expr, Device.id.asc())
        stmt = stmt.offset((page - 1) * page_size).limit(page_size)
        page_rows = list(db.scalars(stmt).all())

    return DeviceListResponse(
        items=[to_device_response(row) for row in page_rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        summary=summary,
    )


def list_owners(db: Session) -> list[str]:
    rows = db.scalars(
        select(Device.owner)
        .where(Device.owner.is_not(None), Device.owner != "")
        .distinct()
        .order_by(Device.owner.asc())
    ).all()
    return [owner for owner in rows if owner]


def get_device_detail(db: Session, device_id: int) -> DeviceDetailResponse:
    device = db.get(Device, device_id)
    if device is None:
        raise DeviceNotFoundError(f"Device {device_id} not found.")

    ip_rows = db.scalars(
        select(DeviceIPAddress)
        .where(DeviceIPAddress.device_id == device_id)
        .order_by(desc(DeviceIPAddress.last_seen), desc(DeviceIPAddress.id))
    ).all()
    status_rows = db.scalars(
        select(DeviceStatusHistory)
        .where(DeviceStatusHistory.device_id == device_id)
        .order_by(desc(DeviceStatusHistory.changed_at), desc(DeviceStatusHistory.id))
        .limit(25)
    ).all()
    obs_rows = db.scalars(
        select(DeviceObservation)
        .where(DeviceObservation.device_id == device_id)
        .order_by(desc(DeviceObservation.observed_at), desc(DeviceObservation.id))
        .limit(25)
    ).all()
    obs_count = int(
        db.scalar(
            select(func.count(DeviceObservation.id)).where(
                DeviceObservation.device_id == device_id
            )
        )
        or 0
    )

    return DeviceDetailResponse(
        device=to_device_response(device),
        ip_history=[
            DeviceIPHistoryResponse(
                id=r.id,
                ip_address=r.ip_address,
                first_seen=r.first_seen,
                last_seen=r.last_seen,
            )
            for r in ip_rows
        ],
        recent_status_history=[
            DeviceStatusHistoryResponse(
                id=r.id,
                previous_status=DeviceStatus(r.previous_status) if r.previous_status else None,
                new_status=DeviceStatus(r.new_status),
                reason=r.reason,
                changed_at=r.changed_at,
            )
            for r in status_rows
        ],
        recent_observations=[
            DeviceObservationItemResponse(
                id=r.id,
                scan_id=r.scan_id,
                ip_address=r.ip_address,
                mac_address=r.mac_address,
                hostname=r.hostname,
                observed_at=r.observed_at,
                is_known=r.is_known,
                discovery_source=DiscoverySource(r.discovery_source),
            )
            for r in obs_rows
        ],
        observation_count=obs_count,
    )


def create_device(
    db: Session,
    payload: DeviceCreateRequest,
    *,
    oui_lookup: OuiLookup,
) -> Device:
    name = _clean_opt_str(payload.name)
    if not name:
        raise DeviceValidationError("Device name must not be empty.")

    if payload.is_trusted and not payload.is_known:
        raise DeviceValidationError("A trusted device must also be marked as known.")

    mac = _validate_mac_input(payload.mac_address)
    ip = _validate_ip_input(payload.current_ip)
    if mac:
        existing = db.scalar(select(Device).where(Device.mac_address == mac))
        if existing is not None:
            raise DeviceConflictError(f"A device with MAC address {mac} already exists.")

    manufacturer = _clean_opt_str(payload.manufacturer)
    randomized = False
    if mac:
        looked_up_vendor, randomized = oui_lookup.lookup(mac)
        if not manufacturer and not randomized:
            manufacturer = looked_up_vendor

    now = utc_now()
    device = Device(
        name=name,
        hostname=_clean_opt_str(payload.hostname),
        mac_address=mac,
        is_randomized_mac=randomized,
        is_provisional=mac is None,
        current_ip=ip,
        manufacturer=manufacturer,
        device_type=payload.device_type.value if payload.device_type else None,
        owner=_clean_opt_str(payload.owner),
        description=_clean_opt_str(payload.description),
        is_known=payload.is_known,
        is_trusted=payload.is_trusted,
        is_self=False,
        status=DeviceStatus.UNKNOWN.value,
        consecutive_misses=0,
        first_seen=now,
        last_seen=now,
    )
    db.add(device)
    db.flush()

    db.add(
        DeviceStatusHistory(
            device_id=device.id,
            previous_status=None,
            new_status=DeviceStatus.UNKNOWN.value,
            reason="manual_add",
            changed_at=now,
        )
    )
    if ip:
        upsert_ip_history(db, device.id, ip, now)

    db.commit()
    db.refresh(device)
    return device


def update_device(
    db: Session,
    device_id: int,
    payload: DeviceUpdateRequest,
    *,
    oui_lookup: OuiLookup,
) -> Device:
    device = db.get(Device, device_id)
    if device is None:
        raise DeviceNotFoundError(f"Device {device_id} not found.")

    fields = payload.model_fields_set

    if "name" in fields:
        device.name = _clean_opt_str(payload.name)
    if "hostname" in fields:
        device.hostname = _clean_opt_str(payload.hostname)
    if "device_type" in fields:
        device.device_type = payload.device_type.value if payload.device_type else None
    if "owner" in fields:
        device.owner = _clean_opt_str(payload.owner)
    if "description" in fields:
        device.description = _clean_opt_str(payload.description)
    has_is_known = "is_known" in fields and payload.is_known is not None
    has_is_trusted = "is_trusted" in fields and payload.is_trusted is not None
    if has_is_known and has_is_trusted and payload.is_trusted and not payload.is_known:
        raise DeviceValidationError("A trusted device must also be marked as known.")

    if has_is_known:
        device.is_known = bool(payload.is_known)
        if not device.is_known and not has_is_trusted:
            device.is_trusted = False
    if has_is_trusted:
        device.is_trusted = bool(payload.is_trusted)
        if device.is_trusted and not has_is_known:
            device.is_known = True

    if "mac_address" in fields:
        new_mac = _validate_mac_input(payload.mac_address)
        if new_mac != device.mac_address:
            if new_mac:
                conflict = db.scalar(
                    select(Device).where(Device.mac_address == new_mac, Device.id != device.id)
                )
                if conflict is not None:
                    raise DeviceConflictError(f"A device with MAC address {new_mac} already exists.")
                looked_up_vendor, randomized = oui_lookup.lookup(new_mac)
                device.mac_address = new_mac
                device.is_provisional = False
                device.is_randomized_mac = randomized
                if "manufacturer" not in fields and not device.manufacturer and not randomized:
                    device.manufacturer = looked_up_vendor
            else:
                device.mac_address = None
                device.is_provisional = True
                device.is_randomized_mac = False

    if "manufacturer" in fields:
        device.manufacturer = _clean_opt_str(payload.manufacturer)

    if "current_ip" in fields:
        new_ip = _validate_ip_input(payload.current_ip)
        device.current_ip = new_ip
        if new_ip:
            upsert_ip_history(db, device.id, new_ip, utc_now())

    db.commit()
    db.refresh(device)
    return device


def classify_device(
    db: Session,
    device_id: int,
    payload: DeviceClassifyRequest,
) -> Device:
    device = db.get(Device, device_id)
    if device is None:
        raise DeviceNotFoundError(f"Device {device_id} not found.")

    fields = payload.model_fields_set
    if "name" in fields and payload.name is not None:
        device.name = _clean_opt_str(payload.name)
    if "device_type" in fields:
        device.device_type = payload.device_type.value if payload.device_type else None
    if "owner" in fields:
        device.owner = _clean_opt_str(payload.owner)
    if "description" in fields:
        device.description = _clean_opt_str(payload.description)
    if payload.is_trusted is True and not payload.add_to_known and not device.is_known:
        raise DeviceValidationError("A trusted device must also be marked as known.")
    if payload.add_to_known:
        device.is_known = True
    if "is_trusted" in fields and payload.is_trusted is not None:
        device.is_trusted = payload.is_trusted

    db.commit()
    db.refresh(device)
    return device


def delete_device(db: Session, device_id: int) -> None:
    device = db.get(Device, device_id)
    if device is None:
        raise DeviceNotFoundError(f"Device {device_id} not found.")
    db.delete(device)
    db.commit()
