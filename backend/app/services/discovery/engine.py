import ipaddress
import logging
import socket

from app.db import utc_now
from app.models.enums import DiscoveryMethod, DiscoveryMode, DiscoverySource
from app.services.discovery.base import (
    DiscoveredHost,
    DiscoveryCapabilities,
    DiscoveryPermissionError,
    NetworkInfo,
    NetworkPlatformProvider,
    ScanResult,
)
from app.services.discovery.fallback_scanner import scan_with_os_fallback
from app.services.discovery.hostname import resolve_hostnames
from app.services.discovery.macos import MacOSNetworkProvider
from app.services.discovery.oui import OuiLookup
from app.services.discovery.scapy_scanner import probe_bpf_capability, scan_arp_scapy
from app.services.discovery.subnet import validate_authorized_subnet

logger = logging.getLogger("wifi_scanner.discovery.engine")


def build_default_provider() -> NetworkPlatformProvider:
    return MacOSNetworkProvider()


class DiscoveryEngine:
    """Coordinates interface detection, subnet safety, scanning, OUI, and hostname lookup."""

    def __init__(
        self,
        *,
        provider: NetworkPlatformProvider | None = None,
        oui_lookup: OuiLookup | None = None,
        max_scan_prefix_len: int = 22,
    ) -> None:
        self._provider = provider or build_default_provider()
        self._oui = oui_lookup or OuiLookup()
        self._max_scan_prefix_len = max_scan_prefix_len

    def get_capabilities(self) -> DiscoveryCapabilities:
        bpf_ok, bpf_detail = probe_bpf_capability()
        warnings: list[str] = []
        if not bpf_ok:
            warnings.append(bpf_detail)
        return DiscoveryCapabilities(
            bpf_available=bpf_ok,
            bpf_detail=bpf_detail,
            preferred_method=(
                DiscoveryMethod.SCAPY_ARP if bpf_ok else DiscoveryMethod.OS_ARP_FALLBACK
            ),
            warnings=warnings,
        )

    async def detect_network(self) -> tuple[NetworkInfo, DiscoveryCapabilities]:
        network = await self._provider.detect_network()
        capabilities = self.get_capabilities()
        if network.ssid_status == "redacted_location_required":
            capabilities.warnings.append(
                "Wi-Fi SSID is redacted by macOS privacy controls (Location Services required)."
            )
        return (network, capabilities)

    async def scan(
        self,
        *,
        requested_subnet: str | None = None,
        authorized_override: str | None = None,
        mode: DiscoveryMode = DiscoveryMode.AUTO,
    ) -> ScanResult:
        started_at = utc_now()
        network = await self._provider.detect_network()
        target_subnet = validate_authorized_subnet(
            requested_subnet,
            detected_cidr=network.subnet,
            authorized_override=authorized_override,
            max_scan_prefix_len=self._max_scan_prefix_len,
        )

        warnings: list[str] = []
        if network.ssid_status == "redacted_location_required":
            warnings.append(
                "Wi-Fi SSID is redacted by macOS privacy controls (Location Services required)."
            )

        capabilities = self.get_capabilities()
        hosts: list[DiscoveredHost]
        method: DiscoveryMethod

        if mode == DiscoveryMode.SCAPY:
            hosts = await scan_arp_scapy(str(target_subnet), network.interface_name)
            method = DiscoveryMethod.SCAPY_ARP
        elif mode == DiscoveryMode.FALLBACK:
            hosts = await scan_with_os_fallback(self._provider, network, target_subnet)
            method = DiscoveryMethod.OS_ARP_FALLBACK
        else:
            if capabilities.bpf_available:
                try:
                    hosts = await scan_arp_scapy(str(target_subnet), network.interface_name)
                    method = DiscoveryMethod.SCAPY_ARP
                except DiscoveryPermissionError as exc:
                    warnings.append(f"{exc} Fell back to OS ARP discovery.")
                    hosts = await scan_with_os_fallback(self._provider, network, target_subnet)
                    method = DiscoveryMethod.OS_ARP_FALLBACK
            else:
                warnings.append(capabilities.bpf_detail)
                hosts = await scan_with_os_fallback(self._provider, network, target_subnet)
                method = DiscoveryMethod.OS_ARP_FALLBACK

        # Include this computer itself when its IP sits inside the scanned subnet.
        local_ip_obj = ipaddress.IPv4Address(network.local_ip)
        if local_ip_obj in target_subnet and all(h.ip_address != network.local_ip for h in hosts):
            hosts.append(
                DiscoveredHost(
                    ip_address=network.local_ip,
                    mac_address=network.local_mac,
                    is_self=True,
                    discovery_source=DiscoverySource.SELF,
                )
            )

        # Resolve hostnames locally (bounded subprocess timeout).
        hostnames = await resolve_hostnames([h.ip_address for h in hosts])
        local_hostname = socket.gethostname().strip().rstrip(".") or None
        for host in hosts:
            host.hostname = hostnames.get(host.ip_address)
            if host.is_self and not host.hostname and local_hostname:
                host.hostname = local_hostname
            manufacturer, randomized = self._oui.lookup(host.mac_address)
            host.manufacturer = manufacturer
            host.is_randomized_mac = randomized

        hosts.sort(key=lambda h: ipaddress.IPv4Address(h.ip_address))
        completed_at = utc_now()
        logger.info(
            "Scan completed on %s (%s) via %s: %d device(s)",
            target_subnet,
            network.interface_name,
            method.value,
            len(hosts),
        )
        return ScanResult(
            network=network,
            target_subnet=str(target_subnet),
            method=method,
            started_at=started_at,
            completed_at=completed_at,
            hosts=hosts,
            warnings=warnings,
        )
