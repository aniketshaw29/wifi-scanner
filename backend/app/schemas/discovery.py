from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import DiscoveryMethod, DiscoverySource, ScanStatus, ScanTrigger


class NetworkCapabilitiesResponse(BaseModel):
    bpf_available: bool
    bpf_detail: str
    preferred_method: DiscoveryMethod
    warnings: list[str]


class NetworkInfoResponse(BaseModel):
    interface_name: str
    local_ip: str
    netmask: str
    subnet: str
    gateway: str | None
    local_mac: str | None
    ssid: str | None
    ssid_status: str
    is_wifi: bool
    capabilities: NetworkCapabilitiesResponse


class ScanTriggerRequest(BaseModel):
    subnet: str | None = Field(default=None, max_length=64)


class ScanSummaryResponse(BaseModel):
    id: int
    started_at: datetime
    completed_at: datetime | None
    subnet: str
    interface_name: str | None
    discovery_method: DiscoveryMethod | None
    trigger: ScanTrigger
    devices_discovered: int
    new_unknown_count: int
    status: ScanStatus
    error_message: str | None
    warning_message: str | None


class ScanStatusResponse(BaseModel):
    is_running: bool
    active_scan: ScanSummaryResponse | None
    latest_scan: ScanSummaryResponse | None


class ScanObservationResponse(BaseModel):
    id: int
    device_id: int
    name: str | None
    ip_address: str | None
    mac_address: str | None
    hostname: str | None
    manufacturer: str | None
    is_randomized_mac: bool
    is_provisional: bool
    is_self: bool
    is_known: bool
    is_trusted: bool
    status: str
    observed_at: datetime
    discovery_source: DiscoverySource


class ScanDetailResponse(BaseModel):
    scan: ScanSummaryResponse
    observations: list[ScanObservationResponse]
