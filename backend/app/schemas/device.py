from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.models.enums import DeviceStatus, DeviceType, DiscoverySource

DeviceSortField = Literal[
    "name",
    "current_ip",
    "mac_address",
    "manufacturer",
    "device_type",
    "owner",
    "status",
    "last_seen",
    "first_seen",
    "is_trusted",
    "is_known",
]
SortDirection = Literal["asc", "desc"]


class DeviceCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    mac_address: str | None = Field(default=None, max_length=32)
    current_ip: str | None = Field(default=None, max_length=45)
    hostname: str | None = Field(default=None, max_length=255)
    manufacturer: str | None = Field(default=None, max_length=255)
    device_type: DeviceType | None = None
    owner: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    is_known: bool = True
    is_trusted: bool = False


class DeviceUpdateRequest(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    mac_address: str | None = Field(default=None, max_length=32)
    current_ip: str | None = Field(default=None, max_length=45)
    hostname: str | None = Field(default=None, max_length=255)
    manufacturer: str | None = Field(default=None, max_length=255)
    device_type: DeviceType | None = None
    owner: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    is_known: bool | None = None
    is_trusted: bool | None = None


class DeviceClassifyRequest(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    device_type: DeviceType | None = None
    owner: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    add_to_known: bool = True
    is_trusted: bool | None = None


class DeviceResponse(BaseModel):
    id: int
    name: str | None
    hostname: str | None
    mac_address: str | None
    is_randomized_mac: bool
    is_provisional: bool
    current_ip: str | None
    manufacturer: str | None
    device_type: DeviceType | None
    owner: str | None
    description: str | None
    is_known: bool
    is_trusted: bool
    is_self: bool
    status: DeviceStatus
    consecutive_misses: int
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime


class DeviceIPHistoryResponse(BaseModel):
    id: int
    ip_address: str
    first_seen: datetime
    last_seen: datetime


class DeviceStatusHistoryResponse(BaseModel):
    id: int
    previous_status: DeviceStatus | None
    new_status: DeviceStatus
    reason: str | None
    changed_at: datetime


class DeviceObservationItemResponse(BaseModel):
    id: int
    scan_id: int
    ip_address: str | None
    mac_address: str | None
    hostname: str | None
    observed_at: datetime
    is_known: bool
    discovery_source: DiscoverySource


class DeviceDetailResponse(BaseModel):
    device: DeviceResponse
    ip_history: list[DeviceIPHistoryResponse]
    recent_status_history: list[DeviceStatusHistoryResponse]
    recent_observations: list[DeviceObservationItemResponse]
    observation_count: int


class DeviceSummaryCounts(BaseModel):
    total: int
    online: int
    offline: int
    unknown_status: int
    known: int
    unknown_devices: int
    trusted: int


class DeviceListResponse(BaseModel):
    items: list[DeviceResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
    summary: DeviceSummaryCounts
