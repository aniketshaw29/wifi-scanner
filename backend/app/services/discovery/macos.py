import asyncio
import ipaddress
import logging
import re

from app.services.discovery.base import ArpEntry, NetworkDetectionError, NetworkInfo
from app.services.discovery.oui import is_unicast_device_mac, normalize_mac

logger = logging.getLogger("wifi_scanner.discovery.macos")

_ROUTE_IFACE_RE = re.compile(r"^\s*interface:\s*(\S+)\s*$", re.MULTILINE)
_ROUTE_GW_RE = re.compile(r"^\s*gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$", re.MULTILINE)
_IFCONFIG_INET_RE = re.compile(
    r"^\s*inet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+netmask\s+(0x[0-9a-fA-F]+|\d{1,3}(?:\.\d{1,3}){3})",
    re.MULTILINE,
)
_IFCONFIG_ETHER_RE = re.compile(r"^\s*ether\s+([0-9a-fA-F:]+)", re.MULTILINE)
_IPCONFIG_SSID_RE = re.compile(r"^\s*SSID\s*:\s*(.+?)\s*$", re.MULTILINE)
_IPCONFIG_ROUTER_RE = re.compile(r"^\s*Router\s*:\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$", re.MULTILINE)
_IFCONFIG_STATUS_RE = re.compile(r"^\s*status:\s*(\S+)\s*$", re.MULTILINE)
_ARP_LINE_RE = re.compile(
    r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+(?P<mac>\S+)(?:\s+on\s+(?P<iface>\S+))?"
)
_HARDWARE_PORT_BLOCK_RE = re.compile(
    r"Hardware Port:\s*(?P<port>.+?)\nDevice:\s*(?P<dev>\S+)", re.MULTILINE
)
_VIRTUAL_IFACE_PREFIXES = ("utun", "tun", "tap", "ppp", "ipsec", "lo", "gif", "stf", "awdl", "llw", "anpi", "bridge")


async def _run_cmd(args: list[str], *, timeout: float = 5.0) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return (124, "", "command timed out")
    return (
        proc.returncode or 0,
        stdout_b.decode("utf-8", errors="replace"),
        stderr_b.decode("utf-8", errors="replace"),
    )


def parse_default_route(output: str) -> tuple[str | None, str | None]:
    iface_match = _ROUTE_IFACE_RE.search(output)
    gw_match = _ROUTE_GW_RE.search(output)
    return (
        iface_match.group(1) if iface_match else None,
        gw_match.group(1) if gw_match else None,
    )


def normalize_netmask(raw_mask: str) -> str:
    cleaned = raw_mask.strip().lower()
    if cleaned.startswith("0x"):
        mask_int = int(cleaned, 16)
        return str(ipaddress.IPv4Address(mask_int))
    return str(ipaddress.IPv4Address(cleaned))


def parse_ifconfig(output: str) -> tuple[str | None, str | None, str | None]:
    inet_match = _IFCONFIG_INET_RE.search(output)
    ip_addr: str | None = None
    netmask: str | None = None
    if inet_match:
        ip_addr = inet_match.group(1)
        netmask = normalize_netmask(inet_match.group(2))
    ether_match = _IFCONFIG_ETHER_RE.search(output)
    local_mac = normalize_mac(ether_match.group(1)) if ether_match else None
    return (ip_addr, netmask, local_mac)


def parse_hardware_ports(hardware_ports_output: str) -> tuple[list[str], list[str]]:
    """Return (wifi_interfaces, other_physical_interfaces) in reported order."""
    wifi_devices: list[str] = []
    other_devices: list[str] = []
    for match in _HARDWARE_PORT_BLOCK_RE.finditer(hardware_ports_output):
        port_name = match.group("port").strip().lower()
        device = match.group("dev").strip()
        if device.startswith(_VIRTUAL_IFACE_PREFIXES):
            continue
        if "wi-fi" in port_name or "airport" in port_name:
            if device not in wifi_devices:
                wifi_devices.append(device)
        elif device not in other_devices:
            other_devices.append(device)
    return (wifi_devices, other_devices)


def parse_wifi_interfaces(hardware_ports_output: str) -> set[str]:
    wifi_devices, _other = parse_hardware_ports(hardware_ports_output)
    return set(wifi_devices)


def parse_ipconfig_router(output: str) -> str | None:
    match = _IPCONFIG_ROUTER_RE.search(output)
    return match.group(1) if match else None


def is_interface_active(ifconfig_output: str) -> bool:
    match = _IFCONFIG_STATUS_RE.search(ifconfig_output)
    if not match:
        return True
    return match.group(1).strip().lower() == "active"


def is_virtual_interface(interface_name: str) -> bool:
    return interface_name.startswith(_VIRTUAL_IFACE_PREFIXES)


def parse_ipconfig_ssid(output: str) -> tuple[str | None, str]:
    match = _IPCONFIG_SSID_RE.search(output)
    if not match:
        return (None, "unavailable")
    value = match.group(1).strip()
    if not value:
        return (None, "unavailable")
    if value.lower() == "<redacted>":
        return (None, "redacted_location_required")
    return (value, "available")


def parse_networksetup_ssid(output: str) -> tuple[str | None, str]:
    stripped = output.strip()
    lower = stripped.lower()
    if "not associated" in lower:
        return (None, "not_associated")
    if "not a wi-fi interface" in lower:
        return (None, "not_wifi")
    if ":" in stripped:
        ssid = stripped.split(":", 1)[1].strip()
        if ssid.lower() == "<redacted>":
            return (None, "redacted_location_required")
        if ssid:
            return (ssid, "available")
    return (None, "unavailable")


def parse_arp_table(
    output: str,
    *,
    interface_name: str | None = None,
    subnet: str | None = None,
) -> list[ArpEntry]:
    target_net = ipaddress.IPv4Network(subnet, strict=False) if subnet else None
    entries: list[ArpEntry] = []
    seen_ips: set[str] = set()

    for line in output.splitlines():
        match = _ARP_LINE_RE.search(line)
        if not match:
            continue
        ip_str = match.group("ip")
        raw_mac = match.group("mac")
        entry_iface = match.group("iface")

        if interface_name and entry_iface and entry_iface != interface_name:
            continue

        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_unspecified:
            continue
        if target_net is not None and ip_obj not in target_net:
            continue

        mac = normalize_mac(raw_mac)
        if not mac or not is_unicast_device_mac(mac):
            continue

        if ip_str in seen_ips:
            continue
        seen_ips.add(ip_str)
        entries.append(ArpEntry(ip_address=ip_str, mac_address=mac, interface_name=entry_iface))

    return entries


class MacOSNetworkProvider:
    """macOS implementation using route, ifconfig, ipconfig, networksetup, and arp."""

    async def detect_network(self) -> NetworkInfo:
        hw_wifi: list[str] = []
        hw_other: list[str] = []
        rc_hw, hw_out, _ = await _run_cmd(["/usr/sbin/networksetup", "-listallhardwareports"])
        if rc_hw == 0:
            hw_wifi, hw_other = parse_hardware_ports(hw_out)
        wifi_set = set(hw_wifi)

        default_iface: str | None = None
        default_gw: str | None = None
        rc_route, route_out, route_err = await _run_cmd(["/sbin/route", "-n", "get", "default"])
        if rc_route == 0:
            default_iface, default_gw = parse_default_route(route_out)

        # Build prioritized physical interface candidates (skip VPN/tunnel interfaces like utun*).
        candidates: list[str] = []
        if default_iface and not is_virtual_interface(default_iface):
            candidates.append(default_iface)
        for iface in hw_wifi:
            if iface not in candidates:
                candidates.append(iface)
        for iface in hw_other:
            if iface not in candidates:
                candidates.append(iface)

        if not candidates:
            raise NetworkDetectionError(
                f"No active physical network interface found: {route_err.strip() or 'offline'}"
            )

        selected: tuple[str, str, str, str | None, str] | None = None
        for iface in candidates:
            rc_if, ifconfig_out, _ = await _run_cmd(["/sbin/ifconfig", iface])
            if rc_if != 0 or not is_interface_active(ifconfig_out):
                continue
            local_ip, netmask, local_mac = parse_ifconfig(ifconfig_out)
            if local_ip and netmask:
                selected = (iface, local_ip, netmask, local_mac, ifconfig_out)
                break

        if selected is None:
            raise NetworkDetectionError(
                "No active Wi-Fi or Ethernet interface with an IPv4 address was detected."
            )

        interface_name, local_ip, netmask, local_mac, _ = selected
        network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
        is_wifi = interface_name in wifi_set

        # Query ipconfig summary once for both local router IP and Wi-Fi SSID.
        summary_out = ""
        rc_sum, raw_summary, _ = await _run_cmd(["/usr/sbin/ipconfig", "getsummary", interface_name])
        if rc_sum == 0:
            summary_out = raw_summary

        gateway: str | None
        if default_iface == interface_name and default_gw:
            gateway = default_gw
        else:
            # Default route is via a VPN/tunnel or another interface; prefer local DHCP router.
            gateway = parse_ipconfig_router(summary_out)

        ssid, ssid_status = await self._detect_wifi_ssid(
            interface_name, is_wifi=is_wifi, summary_out=summary_out
        )

        return NetworkInfo(
            interface_name=interface_name,
            local_ip=local_ip,
            netmask=netmask,
            subnet=str(network),
            gateway=gateway,
            local_mac=local_mac,
            ssid=ssid,
            ssid_status=ssid_status,
            is_wifi=is_wifi,
        )

    async def _detect_wifi_ssid(
        self, interface_name: str, *, is_wifi: bool, summary_out: str
    ) -> tuple[str | None, str]:
        if not is_wifi:
            return (None, "not_wifi")

        if summary_out:
            ssid, status = parse_ipconfig_ssid(summary_out)
            if status != "unavailable":
                return (ssid, status)

        rc, ns_out, _ = await _run_cmd(
            ["/usr/sbin/networksetup", "-getairportnetwork", interface_name]
        )
        if rc == 0:
            return parse_networksetup_ssid(ns_out)

        return (None, "unavailable")

    async def read_arp_table(
        self, *, interface_name: str | None = None, subnet: str | None = None
    ) -> list[ArpEntry]:
        rc, arp_out, arp_err = await _run_cmd(["/usr/sbin/arp", "-an"], timeout=10.0)
        if rc != 0:
            logger.warning("arp -an failed (rc=%d): %s", rc, arp_err.strip())
            return []
        return parse_arp_table(arp_out, interface_name=interface_name, subnet=subnet)
