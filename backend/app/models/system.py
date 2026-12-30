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
    DiscoveryMode,
    NotificationSeverity,
    NotificationType,
    ThemePreference,
)
from app.models.types import UTCDateTime

if TYPE_CHECKING:
    from app.models.device import Device
    from app.models.scan import Scan

_DISCOVERY_MODE_VALUES = ", ".join(f"'{member.value}'" for member in DiscoveryMode)
_THEME_VALUES = ", ".join(f"'{member.value}'" for member in ThemePreference)
_NOTIFICATION_TYPE_VALUES = ", ".join(f"'{member.value}'" for member in NotificationType)
_NOTIFICATION_SEVERITY_VALUES = ", ".join(f"'{member.value}'" for member in NotificationSeverity)


class AppSettings(Base):
    """Singleton configuration row persisting scheduler, discovery, and UI settings."""

    __tablename__ = "app_settings"
    __table_args__ = (
        CheckConstraint("id = 1", name="singleton"),
        CheckConstraint("scan_interval_seconds >= 30", name="scan_interval_min"),
        CheckConstraint("offline_miss_threshold >= 1", name="offline_miss_min"),
        CheckConstraint(
            f"discovery_mode IN ({_DISCOVERY_MODE_VALUES})",
            name="discovery_mode_valid",
        ),
        CheckConstraint(f"theme IN ({_THEME_VALUES})", name="theme_valid"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    auto_scan_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scan_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    offline_miss_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    discovery_mode: Mapped[str] = mapped_column(
        String(16), nullable=False, default=DiscoveryMode.AUTO.value
    )
    authorized_subnet_override: Mapped[str | None] = mapped_column(String(64), nullable=True)
    theme: Mapped[str] = mapped_column(
        String(16), nullable=False, default=ThemePreference.SYSTEM.value
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class AuthConfig(Base):
    """Singleton row storing the local passcode hash (scrypt)."""

    __tablename__ = "auth_config"
    __table_args__ = (CheckConstraint("id = 1", name="singleton"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    passcode_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class AuthSession(Base):
    """Active local browser sessions (only SHA-256 hash of session token stored)."""

    __tablename__ = "auth_sessions"
    __table_args__ = (Index("ix_auth_sessions_expires_at", "expires_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)


class Notification(Base):
    """Persisted dashboard alerts for unknown devices, IP changes, and scan failures."""

    __tablename__ = "notifications"
    __table_args__ = (
        CheckConstraint(f"type IN ({_NOTIFICATION_TYPE_VALUES})", name="type_valid"),
        CheckConstraint(f"severity IN ({_NOTIFICATION_SEVERITY_VALUES})", name="severity_valid"),
        Index("ix_notifications_read_created", "is_read", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default=NotificationSeverity.INFO.value
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    device_id: Mapped[int | None] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    is_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)

    device: Mapped["Device | None"] = relationship(back_populates="notifications")
    scan: Mapped["Scan | None"] = relationship(back_populates="notifications")
