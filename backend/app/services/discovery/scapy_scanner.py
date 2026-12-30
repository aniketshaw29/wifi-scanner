import asyncio
import glob
import logging
import os

from app.models.enums import DiscoverySource
from app.services.discovery.base import DiscoveredHost, DiscoveryPermissionError
from app.services.discovery.oui import is_unicast_device_mac, normalize_mac

logger = logging.getLogger("wifi_scanner.discovery.scapy")


def probe_bpf_capability() -> tuple[bool, str]:
    """Check whether unprivileged raw Layer-2 ARP sockets (BPF on macOS) are accessible."""
    bpf_paths = sorted(glob.glob("/dev/bpf*"))
    if not bpf_paths:
        # Non-BPF platforms (e.g. Linux) rely on CAP_NET_RAW / euid == 0.
        if os.geteuid() == 0:
            return (True, "Running with elevated privileges.")
        return (False, "Raw socket privileges unavailable; using OS ARP fallback.")

    last_error = "No BPF device accessible."
    for path in bpf_paths[:4]:
        try:
            fd = os.open(path, os.O_RDWR)
            os.close(fd)
            return (True, f"BPF access available ({path}).")
        except PermissionError:
            last_error = (
                f"Permission denied opening {path}. Scapy Layer-2 ARP requires BPF access; "
                "using unprivileged OS ARP fallback."
            )
        except OSError as exc:
            last_error = f"Unable to open {path}: {exc.strerror or exc}"
    return (False, last_error)


def _scan_arp_sync(subnet: str, interface_name: str, timeout: float) -> list[DiscoveredHost]:
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import-untyped]
    except Exception as exc:
        raise DiscoveryPermissionError(f"Scapy is unavailable: {exc}") from exc

    try:
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
        answered, _unanswered = srp(
            packet,
            iface=interface_name,
            timeout=timeout,
            verbose=0,
        )
    except PermissionError as exc:
        raise DiscoveryPermissionError(
            "Insufficient permissions for Scapy Layer-2 ARP scan."
        ) from exc
    except OSError as exc:
        raise DiscoveryPermissionError(
            f"Raw socket error during Scapy ARP scan: {exc.strerror or exc}"
        ) from exc

    hosts: list[DiscoveredHost] = []
    seen_ips: set[str] = set()
    for _sent, received in answered:
        ip = getattr(received, "psrc", None)
        mac = normalize_mac(getattr(received, "hwsrc", None))
        if not ip or ip in seen_ips:
            continue
        if mac and not is_unicast_device_mac(mac):
            continue
        seen_ips.add(ip)
        hosts.append(
            DiscoveredHost(
                ip_address=str(ip),
                mac_address=mac,
                discovery_source=DiscoverySource.ARP,
            )
        )
    return hosts


async def scan_arp_scapy(
    subnet: str,
    interface_name: str,
    *,
    timeout: float = 2.0,
) -> list[DiscoveredHost]:
    """Perform a Layer-2 ARP broadcast scan using Scapy in a worker thread."""
    return await asyncio.to_thread(_scan_arp_sync, subnet, interface_name, timeout)
