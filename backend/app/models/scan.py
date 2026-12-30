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
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base, utc_now
from app.models.enums import (
    DiscoveryMethod,
    DiscoverySource,
    ScanStatus,
    ScanTrigger,
)
from app.models.types import UTCDateTime

if TYPE_CHECKING:
    from app.models.device import Device
    from app.models.system import Notification

_SCAN_STATUS_VALUES = ", ".join(f"'{member.value}'" for member in ScanStatus)
_SCAN_TRIGGER_VALUES = ", ".join(f"'{member.value}'" for member in ScanTrigger)
_DISCOVERY_METHOD_VALUES = ", ".join(f"'{member.value}'" for member in DiscoveryMethod)
_DISCOVERY_SOURCE_VALUES = ", ".join(f"'{member.value}'" for member in DiscoverySource)


class Scan(Base):
    """Represents a single manual or scheduled local network scan."""

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(f"status IN ({_SCAN_STATUS_VALUES})", name="status_valid"),
        CheckConstraint(f"trigger IN ({_SCAN_TRIGGER_VALUES})", name="trigger_valid"),
        CheckConstraint(
            f"discovery_method IS NULL OR discovery_method IN ({_DISCOVERY_METHOD_VALUES})",
            name="discovery_method_valid",
        ),
        CheckConstraint("devices_discovered >= 0", name="devices_discovered_non_negative"),
        CheckConstraint("new_unknown_count >= 0", name="new_unknown_count_non_negative"),
        Index("ix_scans_started_at", "started_at"),
        Index("ix_scans_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    subnet: Mapped[str] = mapped_column(String(64), nullable=False)
    interface_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    discovery_method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, default=ScanTrigger.MANUAL.value)
    devices_discovered: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    new_unknown_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=ScanStatus.RUNNING.value)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    warning_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    observations: Mapped[list["DeviceObservation"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    notifications: Mapped[list["Notification"]] = relationship(back_populates="scan")


class DeviceObservation(Base):
    """Per-scan sighting of a device."""

    __tablename__ = "device_observations"
    __table_args__ = (
        CheckConstraint(
            f"discovery_source IN ({_DISCOVERY_SOURCE_VALUES})",
            name="discovery_source_valid",
        ),
        Index("ix_device_observations_scan_id", "scan_id"),
        Index("ix_device_observations_device_observed", "device_id", "observed_at"),
        Index("ix_device_observations_mac_observed", "mac_address", "observed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    device_id: Mapped[int] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    is_known: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    discovery_source: Mapped[str] = mapped_column(
        String(16), nullable=False, default=DiscoverySource.ARP.value
    )

    scan: Mapped[Scan] = relationship(back_populates="observations")
    device: Mapped["Device"] = relationship(back_populates="observations")
