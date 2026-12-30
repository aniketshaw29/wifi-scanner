from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from app.models.enums import DiscoveryMethod, DiscoverySource


class DiscoveryError(RuntimeError):
    """Base error for network discovery failures."""


class NetworkDetectionError(DiscoveryError):
    """Raised when the active network interface or subnet cannot be detected."""


class SubnetValidationError(DiscoveryError):
    """Raised when a requested scan subnet violates local safety rules."""


class DiscoveryPermissionError(DiscoveryError):
    """Raised when OS permissions block raw-socket / BPF discovery."""


@dataclass(frozen=True, slots=True)
class NetworkInfo:
    interface_name: str
    local_ip: str
    netmask: str
    subnet: str
    gateway: str | None
    local_mac: str | None
    ssid: str | None
    ssid_status: str  # available | redacted_location_required | not_associated | not_wifi | unavailable
    is_wifi: bool


@dataclass(frozen=True, slots=True)
class ArpEntry:
    ip_address: str
    mac_address: str
    interface_name: str | None = None


@dataclass(slots=True)
class DiscoveredHost:
    ip_address: str
    mac_address: str | None
    hostname: str | None = None
    manufacturer: str | None = None
    is_randomized_mac: bool = False
    is_self: bool = False
    discovery_source: DiscoverySource = DiscoverySource.ARP


@dataclass(frozen=True, slots=True)
class DiscoveryCapabilities:
    bpf_available: bool
    bpf_detail: str
    preferred_method: DiscoveryMethod
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScanResult:
    network: NetworkInfo
    target_subnet: str
    method: DiscoveryMethod
    started_at: datetime
    completed_at: datetime
    hosts: list[DiscoveredHost]
    warnings: list[str] = field(default_factory=list)


class NetworkPlatformProvider(Protocol):
    """Platform abstraction for interface detection and neighbour-table reads."""

    async def detect_network(self) -> NetworkInfo: ...

    async def read_arp_table(
        self, *, interface_name: str | None = None, subnet: str | None = None
    ) -> list[ArpEntry]: ...
