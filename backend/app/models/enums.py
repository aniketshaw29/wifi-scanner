from enum import StrEnum


class DeviceType(StrEnum):
    MOBILE = "Mobile"
    LAPTOP = "Laptop"
    DESKTOP = "Desktop"
    SMART_TV = "Smart TV"
    IOT = "IoT"
    ROUTER = "Router"
    OTHER = "Other"


class DeviceStatus(StrEnum):
    ONLINE = "online"
    OFFLINE = "offline"
    UNKNOWN = "unknown"


class ScanStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanTrigger(StrEnum):
    MANUAL = "manual"
    SCHEDULED = "scheduled"


class DiscoveryMethod(StrEnum):
    SCAPY_ARP = "scapy_arp"
    OS_ARP_FALLBACK = "os_arp_fallback"


class DiscoverySource(StrEnum):
    ARP = "arp"
    PING = "ping"
    SELF = "self"
    MANUAL = "manual"


class DiscoveryMode(StrEnum):
    AUTO = "auto"
    SCAPY = "scapy"
    FALLBACK = "fallback"


class ThemePreference(StrEnum):
    SYSTEM = "system"
    LIGHT = "light"
    DARK = "dark"


class NotificationType(StrEnum):
    UNKNOWN_DEVICE = "unknown_device"
    IP_CHANGE = "ip_change"
    SCAN_FAILED = "scan_failed"


class NotificationSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
