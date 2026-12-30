from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base, utc_now
from app.models.enums import DeviceStatus, DeviceType
from app.models.types import UTCDateTime

if TYPE_CHECKING:
    from app.models.scan import DeviceObservation
    from app.models.system import Notification

_DEVICE_TYPE_VALUES = ", ".join(f"'{member.value}'" for member in DeviceType)
_DEVICE_STATUS_VALUES = ", ".join(f"'{member.value}'" for member in DeviceStatus)


class Device(Base):
    """Inventory record for a known, unknown, or provisional network device."""

    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint(
            f"status IN ({_DEVICE_STATUS_VALUES})",
            name="status_valid",
        ),
        CheckConstraint(
            f"device_type IS NULL OR device_type IN ({_DEVICE_TYPE_VALUES})",
            name="device_type_valid",
        ),
        CheckConstraint(
            "consecutive_misses >= 0",
            name="consecutive_misses_non_negative",
        ),
        Index("ix_devices_current_ip", "current_ip"),
        Index("ix_devices_status", "status"),
        Index("ix_devices_is_known", "is_known"),
        Index("ix_devices_is_trusted", "is_trusted"),
        Index("ix_devices_last_seen", "last_seen"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True, unique=True)
    is_randomized_mac: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_provisional: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    current_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    manufacturer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    owner: Mapped[str | None] = mapped_column(String(120), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_known: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_trusted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_self: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=DeviceStatus.UNKNOWN.value
    )
    consecutive_misses: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )

    ip_history: Mapped[list["DeviceIPAddress"]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )
    observations: Mapped[list["DeviceObservation"]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )
    status_history: Mapped[list["DeviceStatusHistory"]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )
    notifications: Mapped[list["Notification"]] = relationship(back_populates="device")


class DeviceIPAddress(Base):
    """Historical mapping of IP addresses observed for a device."""

    __tablename__ = "device_ip_addresses"
    __table_args__ = (
        UniqueConstraint("device_id", "ip_address", name="device_ip_unique"),
        Index("ix_device_ip_addresses_ip_address", "ip_address"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)

    device: Mapped[Device] = relationship(back_populates="ip_history")


class DeviceStatusHistory(Base):
    """Audit log of online/offline/unknown transitions for a device."""

    __tablename__ = "device_status_history"
    __table_args__ = (
        CheckConstraint(
            f"previous_status IS NULL OR previous_status IN ({_DEVICE_STATUS_VALUES})",
            name="previous_status_valid",
        ),
        CheckConstraint(
            f"new_status IN ({_DEVICE_STATUS_VALUES})",
            name="new_status_valid",
        ),
        Index("ix_device_status_history_device_changed", "device_id", "changed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    previous_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    new_status: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    changed_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)

    device: Mapped[Device] = relationship(back_populates="status_history")
