import asyncio
import ipaddress
import logging
import socket
import sys

from app.models.enums import DiscoverySource
from app.services.discovery.base import DiscoveredHost, NetworkInfo, NetworkPlatformProvider
from app.services.discovery.subnet import iter_usable_hosts

logger = logging.getLogger("wifi_scanner.discovery.fallback")


def _udp_poke_sync(ip_address: str) -> None:
    """Send an empty UDP datagram to prompt OS-level ARP resolution without needing root."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        sock.sendto(b"", (ip_address, 9))
    except OSError:
        pass
    finally:
        sock.close()


async def _ping_host(ip_address: str, timeout_ms: int = 450) -> bool:
    ping_bin = "/sbin/ping" if sys.platform == "darwin" else "ping"
    wait_arg = str(timeout_ms) if sys.platform == "darwin" else str(max(1, round(timeout_ms / 1000)))
    try:
        proc = await asyncio.create_subprocess_exec(
            ping_bin,
            "-n",
            "-c",
            "1",
            "-W",
            wait_arg,
            ip_address,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        rc = await asyncio.wait_for(proc.wait(), timeout=1.0)
        return rc == 0
    except (asyncio.TimeoutError, OSError):
        return False


async def scan_with_os_fallback(
    provider: NetworkPlatformProvider,
    network: NetworkInfo,
    target_subnet: ipaddress.IPv4Network,
    *,
    max_concurrency: int = 48,
    ping_timeout_ms: int = 400,
) -> list[DiscoveredHost]:
    """Unprivileged discovery: UDP ARP warm-up + bounded ping sweep + kernel ARP table."""
    target_ips = [ip for ip in iter_usable_hosts(target_subnet) if ip != network.local_ip]
    semaphore = asyncio.Semaphore(max_concurrency)
    ping_responders: set[str] = set()

    async def _probe(ip: str) -> None:
        async with semaphore:
            _udp_poke_sync(ip)
            alive = await _ping_host(ip, timeout_ms=ping_timeout_ms)
            if alive:
                ping_responders.add(ip)

    if target_ips:
        await asyncio.gather(*(_probe(ip) for ip in target_ips))

    # Give the kernel neighbour table a brief moment to settle pending ARP replies.
    await asyncio.sleep(0.25)
    arp_entries = await provider.read_arp_table(
        interface_name=network.interface_name,
        subnet=str(target_subnet),
    )

    hosts_by_ip: dict[str, DiscoveredHost] = {}
    for entry in arp_entries:
        if entry.ip_address == network.local_ip:
            continue
        hosts_by_ip[entry.ip_address] = DiscoveredHost(
            ip_address=entry.ip_address,
            mac_address=entry.mac_address,
            discovery_source=DiscoverySource.ARP,
        )

    for ip in ping_responders:
        if ip == network.local_ip or ip in hosts_by_ip:
            continue
        # Host replied to ICMP without an L2 ARP entry (e.g. across a routed override subnet).
        hosts_by_ip[ip] = DiscoveredHost(
            ip_address=ip,
            mac_address=None,
            discovery_source=DiscoverySource.PING,
        )

    return list(hosts_by_ip.values())
