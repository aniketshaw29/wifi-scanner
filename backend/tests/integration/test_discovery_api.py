import asyncio
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.models import Device, DeviceIPAddress, DeviceObservation, DeviceStatusHistory, Scan
from app.models.enums import DiscoveryMethod, DiscoverySource
from app.services.discovery.base import (
    ArpEntry,
    DiscoveredHost,
    NetworkInfo,
    ScanResult,
)
from app.services.scan_persistence import create_running_scan, persist_scan_result

CSRF_HEADERS = {"X-Requested-With": "wifi-scanner"}


class FakeProvider:
    def __init__(self, network: NetworkInfo, arp_entries: list[ArpEntry] | None = None) -> None:
        self._network = network
        self._arp_entries = arp_entries or []

    async def detect_network(self) -> NetworkInfo:
        return self._network

    async def read_arp_table(self, *, interface_name=None, subnet=None) -> list[ArpEntry]:
        return list(self._arp_entries)


class FakeEngine:
    def __init__(self, result: ScanResult, delay_seconds: float = 0.0) -> None:
        self._result = result
        self._delay_seconds = delay_seconds

    async def detect_network(self):
        from app.services.discovery.base import DiscoveryCapabilities

        return (
            self._result.network,
            DiscoveryCapabilities(
                bpf_available=False,
                bpf_detail="Permission denied opening /dev/bpf0.",
                preferred_method=DiscoveryMethod.OS_ARP_FALLBACK,
                warnings=["Permission denied opening /dev/bpf0."],
            ),
        )

    async def scan(self, **_kwargs) -> ScanResult:
        if self._delay_seconds:
            await asyncio.sleep(self._delay_seconds)
        return self._result


def _sample_result() -> ScanResult:
    now = datetime(2026, 12, 30, 18, 0, tzinfo=timezone.utc)
    net = NetworkInfo(
        interface_name="en0",
        local_ip="192.168.50.10",
        netmask="255.255.255.0",
        subnet="192.168.50.0/24",
        gateway="192.168.50.1",
        local_mac="3c:22:fb:00:00:10",
        ssid=None,
        ssid_status="redacted_location_required",
        is_wifi=True,
    )
    hosts = [
        DiscoveredHost(
            ip_address="192.168.50.1",
            mac_address="04:d4:c4:0a:0b:0c",
            hostname="router.local",
            manufacturer="ASUSTek COMPUTER INC.",
            discovery_source=DiscoverySource.ARP,
        ),
        DiscoveredHost(
            ip_address="192.168.50.10",
            mac_address="3c:22:fb:00:00:10",
            hostname="macbook.local",
            manufacturer="Apple, Inc.",
            is_self=True,
            discovery_source=DiscoverySource.SELF,
        ),
        DiscoveredHost(
            ip_address="192.168.50.25",
            mac_address="da:a1:19:04:05:06",
            hostname=None,
            manufacturer=None,
            is_randomized_mac=True,
            discovery_source=DiscoverySource.ARP,
        ),
        DiscoveredHost(
            ip_address="192.168.50.99",
            mac_address=None,
            hostname=None,
            manufacturer=None,
            discovery_source=DiscoverySource.PING,
        ),
    ]
    return ScanResult(
        network=net,
        target_subnet="192.168.50.0/24",
        method=DiscoveryMethod.OS_ARP_FALLBACK,
        started_at=now,
        completed_at=now,
        hosts=hosts,
        warnings=["Permission denied opening /dev/bpf0."],
    )


async def _setup_and_auth(client):
    res = await client.post(
        "/api/v1/auth/setup",
        json={"passcode": "phase2-secure-pass"},
        headers=CSRF_HEADERS,
    )
    assert res.status_code == 201


@pytest.mark.asyncio
async def test_network_and_scan_routes_require_auth(client):
    assert (await client.get("/api/v1/network/info")).status_code == 401
    assert (await client.post("/api/v1/scans/trigger", headers=CSRF_HEADERS)).status_code == 401
    assert (await client.get("/api/v1/scans/status")).status_code == 401
    assert (await client.get("/api/v1/scans/latest")).status_code == 401


@pytest.mark.asyncio
async def test_network_info_and_scan_lifecycle_with_conflict_guard(app, client):
    fake_engine = FakeEngine(_sample_result(), delay_seconds=0.15)
    app.state.discovery_engine = fake_engine
    app.state.scan_runner._engine = fake_engine

    await _setup_and_auth(client)

    info_res = await client.get("/api/v1/network/info")
    assert info_res.status_code == 200
    info = info_res.json()
    assert info["interface_name"] == "en0"
    assert info["subnet"] == "192.168.50.0/24"
    assert info["ssid_status"] == "redacted_location_required"
    assert info["capabilities"]["bpf_available"] is False

    # Reject unauthorized public CIDR before starting background task
    bad_trigger = await client.post(
        "/api/v1/scans/trigger",
        json={"subnet": "8.8.8.0/24"},
        headers=CSRF_HEADERS,
    )
    assert bad_trigger.status_code == 400

    # Trigger valid scan -> 202 Accepted
    trig = await client.post("/api/v1/scans/trigger", json={}, headers=CSRF_HEADERS)
    assert trig.status_code == 202
    scan_id = trig.json()["id"]
    assert trig.json()["status"] == "running"

    # Overlapping scan -> 409 Conflict
    dup = await client.post("/api/v1/scans/trigger", json={}, headers=CSRF_HEADERS)
    assert dup.status_code == 409

    # Wait for background scan completion
    for _ in range(30):
        status_res = await client.get("/api/v1/scans/status")
        if not status_res.json()["is_running"]:
            break
        await asyncio.sleep(0.05)

    assert status_res.json()["is_running"] is False
    assert status_res.json()["latest_scan"]["status"] == "completed"
    assert status_res.json()["latest_scan"]["devices_discovered"] == 4
    assert status_res.json()["latest_scan"]["new_unknown_count"] == 4

    detail_res = await client.get(f"/api/v1/scans/{scan_id}")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert len(detail["observations"]) == 4
    by_ip = {obs["ip_address"]: obs for obs in detail["observations"]}
    assert by_ip["192.168.50.10"]["is_self"] is True
    assert by_ip["192.168.50.25"]["is_randomized_mac"] is True
    assert by_ip["192.168.50.99"]["is_provisional"] is True

    latest_res = await client.get("/api/v1/scans/latest")
    assert latest_res.status_code == 200
    assert latest_res.json()["scan"]["id"] == scan_id


def test_persist_scan_idempotency_and_provisional_no_auto_merge(app):
    with app.state.session_factory() as db:
        first = _sample_result()
        s1 = create_running_scan(db, subnet=first.target_subnet, interface_name="en0")
        persist_scan_result(db, s1.id, first)

        # Second scan: router changed IP, randomized MAC unchanged, MAC-less device now has hostname
        second = _sample_result()
        second.completed_at = datetime(2026, 12, 30, 18, 5, tzinfo=timezone.utc)
        second.hosts = [
            DiscoveredHost(
                ip_address="192.168.50.2",  # router IP changed
                mac_address="04:d4:c4:0a:0b:0c",
                hostname="router.local",
                manufacturer="ASUSTek COMPUTER INC.",
                discovery_source=DiscoverySource.ARP,
            ),
            DiscoveredHost(
                ip_address="192.168.50.99",
                mac_address=None,
                hostname="device-a.local",
                discovery_source=DiscoverySource.PING,
            ),
            DiscoveredHost(
                ip_address="192.168.50.99",
                mac_address=None,
                hostname="device-b.local",
                discovery_source=DiscoverySource.PING,
            ),
        ]
        s2 = create_running_scan(db, subnet=second.target_subnet, interface_name="en0")
        persist_scan_result(db, s2.id, second)

        # Router kept single identity with 2 IP history entries
        router = db.scalar(select(Device).where(Device.mac_address == "04:d4:c4:0a:0b:0c"))
        assert router is not None
        assert router.current_ip == "192.168.50.2"
        ip_rows = db.scalars(
            select(DeviceIPAddress).where(DeviceIPAddress.device_id == router.id)
        ).all()
        assert {r.ip_address for r in ip_rows} == {"192.168.50.1", "192.168.50.2"}

        # Absent devices were NOT marked offline after a single missed scan
        self_dev = db.scalar(select(Device).where(Device.is_self.is_(True)))
        assert self_dev is not None and self_dev.status == "online"

        # Conflicting provisional hostnames did NOT merge into one device
        provisional = db.scalars(select(Device).where(Device.is_provisional.is_(True))).all()
        assert len(provisional) == 2

        assert db.query(DeviceObservation).count() == 7
        assert db.query(DeviceStatusHistory).count() == 5
        assert db.query(Scan).count() == 2
