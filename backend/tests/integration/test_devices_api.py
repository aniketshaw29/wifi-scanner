from datetime import datetime, timezone

import pytest

from app.models import DeviceIPAddress, DeviceObservation, DeviceStatusHistory
from app.models.enums import DiscoveryMethod, DiscoverySource
from app.services.discovery.base import DiscoveredHost, NetworkInfo, ScanResult
from app.services.scan_persistence import create_running_scan, persist_scan_result

CSRF_HEADERS = {"X-Requested-With": "wifi-scanner"}


async def _auth(client) -> None:
    res = await client.post(
        "/api/v1/auth/setup",
        json={"passcode": "phase3-secure-pass"},
        headers=CSRF_HEADERS,
    )
    assert res.status_code == 201


def _make_scan_result(hosts: list[DiscoveredHost], minute: int = 0) -> ScanResult:
    ts = datetime(2026, 12, 31, 10, minute, tzinfo=timezone.utc)
    net = NetworkInfo(
        interface_name="en0",
        local_ip="192.168.0.10",
        netmask="255.255.255.0",
        subnet="192.168.0.0/24",
        gateway="192.168.0.1",
        local_mac="3c:22:fb:00:00:10",
        ssid="HomeWiFi",
        ssid_status="available",
        is_wifi=True,
    )
    return ScanResult(
        network=net,
        target_subnet="192.168.0.0/24",
        method=DiscoveryMethod.OS_ARP_FALLBACK,
        started_at=ts,
        completed_at=ts,
        hosts=hosts,
        warnings=[],
    )


@pytest.mark.asyncio
async def test_devices_routes_require_auth(client):
    assert (await client.get("/api/v1/devices")).status_code == 401
    assert (await client.get("/api/v1/devices/owners")).status_code == 401
    assert (await client.get("/api/v1/devices/1")).status_code == 401
    assert (
        await client.post("/api/v1/devices", json={"name": "Test"}, headers=CSRF_HEADERS)
    ).status_code == 401
    assert (
        await client.patch("/api/v1/devices/1", json={"name": "Edit"}, headers=CSRF_HEADERS)
    ).status_code == 401
    assert (
        await client.post("/api/v1/devices/1/classify", json={}, headers=CSRF_HEADERS)
    ).status_code == 401
    assert (await client.delete("/api/v1/devices/1", headers=CSRF_HEADERS)).status_code == 401


@pytest.mark.asyncio
async def test_device_crud_validation_and_conflicts(client):
    await _auth(client)

    # Create with MAC (unpadded macOS style should normalize & detect Intel or non-randomized)
    create_res = await client.post(
        "/api/v1/devices",
        json={
            "name": "Living Room TV",
            "mac_address": "4:d4:c4:a:b:c",
            "current_ip": "192.168.0.10",
            "device_type": "Smart TV",
            "owner": "Family",
            "description": "Mounted over fireplace",
            "is_known": True,
            "is_trusted": True,
        },
        headers=CSRF_HEADERS,
    )
    assert create_res.status_code == 201
    tv = create_res.json()
    assert tv["mac_address"] == "04:d4:c4:0a:0b:0c"
    assert tv["is_provisional"] is False
    assert tv["is_known"] is True
    assert tv["is_trusted"] is True
    assert tv["status"] == "unknown"
    assert tv["manufacturer"] is not None  # Populated via offline OUI table

    # Duplicate MAC -> 409 Conflict
    dup_res = await client.post(
        "/api/v1/devices",
        json={"name": "Duplicate", "mac_address": "04-D4-C4-0A-0B-0C"},
        headers=CSRF_HEADERS,
    )
    assert dup_res.status_code == 409

    # Invalid MAC & IP -> 400 Bad Request
    bad_mac = await client.post(
        "/api/v1/devices",
        json={"name": "Bad MAC", "mac_address": "ff:ff:ff:ff:ff:ff"},
        headers=CSRF_HEADERS,
    )
    assert bad_mac.status_code == 400

    bad_ip = await client.post(
        "/api/v1/devices",
        json={"name": "Bad IP", "current_ip": "999.1.1.1"},
        headers=CSRF_HEADERS,
    )
    assert bad_ip.status_code == 400

    # Trusted requires known -> 400 Bad Request
    bad_trust = await client.post(
        "/api/v1/devices",
        json={"name": "Untrusted Known", "is_known": False, "is_trusted": True},
        headers=CSRF_HEADERS,
    )
    assert bad_trust.status_code == 400

    # Create MAC-less provisional device
    prov_res = await client.post(
        "/api/v1/devices",
        json={
            "name": "Guest Sensor",
            "current_ip": "192.168.0.2",
            "device_type": "IoT",
            "owner": "Alex",
        },
        headers=CSRF_HEADERS,
    )
    assert prov_res.status_code == 201
    prov = prov_res.json()
    assert prov["mac_address"] is None
    assert prov["is_provisional"] is True

    # Promote provisional device by adding a locally administered (randomized) MAC
    promote_res = await client.patch(
        f"/api/v1/devices/{prov['id']}",
        json={"mac_address": "da:a1:19:01:02:03"},
        headers=CSRF_HEADERS,
    )
    assert promote_res.status_code == 200
    promoted = promote_res.json()
    assert promoted["is_provisional"] is False
    assert promoted["is_randomized_mac"] is True
    assert promoted["manufacturer"] is None

    # Setting is_known=False on a trusted device automatically clears is_trusted
    untrust_res = await client.patch(
        f"/api/v1/devices/{tv['id']}",
        json={"is_known": False},
        headers=CSRF_HEADERS,
    )
    assert untrust_res.status_code == 200
    assert untrust_res.json()["is_known"] is False
    assert untrust_res.json()["is_trusted"] is False

    # Setting is_trusted=True alone automatically enables is_known
    retrust_res = await client.patch(
        f"/api/v1/devices/{tv['id']}",
        json={"is_trusted": True},
        headers=CSRF_HEADERS,
    )
    assert retrust_res.status_code == 200
    assert retrust_res.json()["is_known"] is True
    assert retrust_res.json()["is_trusted"] is True

    # Explicit contradiction { is_known: false, is_trusted: true } -> 400
    conflict_flags = await client.patch(
        f"/api/v1/devices/{tv['id']}",
        json={"is_known": False, "is_trusted": True},
        headers=CSRF_HEADERS,
    )
    assert conflict_flags.status_code == 400

    # Clearing MAC marks device provisional again
    clear_mac = await client.patch(
        f"/api/v1/devices/{prov['id']}",
        json={"mac_address": None},
        headers=CSRF_HEADERS,
    )
    assert clear_mac.status_code == 200
    assert clear_mac.json()["is_provisional"] is True
    assert clear_mac.json()["is_randomized_mac"] is False

    # Owners endpoint
    owners_res = await client.get("/api/v1/devices/owners")
    assert owners_res.status_code == 200
    assert owners_res.json() == ["Alex", "Family"]

    # Numeric IP sorting: 192.168.0.2 before 192.168.0.10
    list_res = await client.get("/api/v1/devices?sort_by=current_ip&sort_dir=asc")
    assert list_res.status_code == 200
    data = list_res.json()
    assert [d["current_ip"] for d in data["items"]] == ["192.168.0.2", "192.168.0.10"]
    assert data["summary"]["total"] == 2
    assert data["summary"]["known"] == 2
    assert data["summary"]["trusted"] == 1

    # Delete cascades and returns 204, subsequent GET returns 404
    del_res = await client.delete(f"/api/v1/devices/{tv['id']}", headers=CSRF_HEADERS)
    assert del_res.status_code == 204
    assert (await client.get(f"/api/v1/devices/{tv['id']}")).status_code == 404
    assert (await client.delete(f"/api/v1/devices/{tv['id']}", headers=CSRF_HEADERS)).status_code == 404


@pytest.mark.asyncio
async def test_classify_workflow_filters_and_rescan_preservation(app, client):
    await _auth(client)

    # First scan discovers two unknown devices
    with app.state.session_factory() as db:
        first = _make_scan_result(
            [
                DiscoveredHost(
                    ip_address="192.168.0.20",
                    mac_address="04:d4:c4:aa:bb:cc",
                    hostname="work-laptop.local",
                    manufacturer="ASUSTek COMPUTER INC.",
                    discovery_source=DiscoverySource.ARP,
                ),
                DiscoveredHost(
                    ip_address="192.168.0.55",
                    mac_address="da:a1:19:11:22:33",
                    hostname=None,
                    manufacturer=None,
                    is_randomized_mac=True,
                    discovery_source=DiscoverySource.ARP,
                ),
            ],
            minute=0,
        )
        s1 = create_running_scan(db, subnet=first.target_subnet, interface_name="en0")
        persist_scan_result(db, s1.id, first)

    # Unknown queue lists both
    unknown_res = await client.get("/api/v1/devices?is_known=false")
    assert unknown_res.status_code == 200
    assert unknown_res.json()["total"] == 2
    laptop = next(d for d in unknown_res.json()["items"] if d["current_ip"] == "192.168.0.20")

    # Classify rejecting trusted without known
    invalid_cls = await client.post(
        f"/api/v1/devices/{laptop['id']}/classify",
        json={"add_to_known": False, "is_trusted": True},
        headers=CSRF_HEADERS,
    )
    assert invalid_cls.status_code == 400

    # Classify laptop into known + trusted
    cls_res = await client.post(
        f"/api/v1/devices/{laptop['id']}/classify",
        json={
            "name": "Dev Workstation",
            "device_type": "Laptop",
            "owner": "Sam",
            "description": "Primary laptop",
            "add_to_known": True,
            "is_trusted": True,
        },
        headers=CSRF_HEADERS,
    )
    assert cls_res.status_code == 200
    classified = cls_res.json()
    assert classified["name"] == "Dev Workstation"
    assert classified["is_known"] is True
    assert classified["is_trusted"] is True

    # Filter checks
    assert (await client.get("/api/v1/devices?is_known=false")).json()["total"] == 1
    assert (await client.get("/api/v1/devices?is_randomized_mac=true")).json()["total"] == 1
    assert (await client.get("/api/v1/devices?owner=sam")).json()["total"] == 1
    assert (await client.get("/api/v1/devices?q=Workstation")).json()["total"] == 1
    assert (await client.get("/api/v1/devices?device_type=Laptop")).json()["total"] == 1

    # Second scan observes the laptop with a new IP and updated hostname
    with app.state.session_factory() as db:
        second = _make_scan_result(
            [
                DiscoveredHost(
                    ip_address="192.168.0.21",
                    mac_address="04:d4:c4:aa:bb:cc",
                    hostname="work-laptop-renamed.local",
                    manufacturer="ASUSTek COMPUTER INC.",
                    discovery_source=DiscoverySource.ARP,
                ),
            ],
            minute=5,
        )
        s2 = create_running_scan(db, subnet=second.target_subnet, interface_name="en0")
        completed = persist_scan_result(db, s2.id, second)
        assert completed.new_unknown_count == 0

    # User-assigned classification fields are preserved; IP history updated
    detail_res = await client.get(f"/api/v1/devices/{laptop['id']}")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["device"]["name"] == "Dev Workstation"
    assert detail["device"]["hostname"] == "work-laptop-renamed.local"
    assert detail["device"]["current_ip"] == "192.168.0.21"
    assert detail["device"]["owner"] == "Sam"
    assert detail["device"]["device_type"] == "Laptop"
    assert detail["device"]["description"] == "Primary laptop"
    assert detail["device"]["is_known"] is True
    assert detail["device"]["is_trusted"] is True
    assert {r["ip_address"] for r in detail["ip_history"]} == {"192.168.0.20", "192.168.0.21"}
    assert detail["observation_count"] == 2
    assert detail["recent_observations"][0]["is_known"] is True
    assert detail["recent_observations"][0]["discovery_source"] == "arp"

    # Deleting removes child records via cascade
    assert (
        await client.delete(f"/api/v1/devices/{laptop['id']}", headers=CSRF_HEADERS)
    ).status_code == 204
    with app.state.session_factory() as db:
        assert (
            db.query(DeviceIPAddress)
            .filter(DeviceIPAddress.device_id == laptop["id"])
            .count()
            == 0
        )
        assert (
            db.query(DeviceObservation)
            .filter(DeviceObservation.device_id == laptop["id"])
            .count()
            == 0
        )
        assert (
            db.query(DeviceStatusHistory)
            .filter(DeviceStatusHistory.device_id == laptop["id"])
            .count()
            == 0
        )
