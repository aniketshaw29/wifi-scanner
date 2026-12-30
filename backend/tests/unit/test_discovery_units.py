from pathlib import Path
import json

import pytest

from app.services.discovery.base import SubnetValidationError
from app.services.discovery.hostname import parse_dscacheutil_name, parse_host_ptr
from app.services.discovery.macos import (
    is_interface_active,
    is_virtual_interface,
    normalize_netmask,
    parse_arp_table,
    parse_default_route,
    parse_hardware_ports,
    parse_ifconfig,
    parse_ipconfig_router,
    parse_ipconfig_ssid,
    parse_networksetup_ssid,
    parse_wifi_interfaces,
)
from app.services.discovery.oui import (
    OuiLookup,
    is_randomized_mac,
    is_unicast_device_mac,
    normalize_mac,
)
from app.services.discovery.subnet import (
    iter_usable_hosts,
    parse_private_ipv4_subnet,
    validate_authorized_subnet,
)


def test_mac_normalization_and_classification():
    # macOS arp -an unpadded hex octets
    assert normalize_mac("a:b:1c:0:ff:3") == "0a:0b:1c:00:ff:03"
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("(incomplete)") is None
    assert normalize_mac("not-a-mac") is None

    assert is_unicast_device_mac("0a:0b:1c:00:ff:03") is True
    assert is_unicast_device_mac("ff:ff:ff:ff:ff:ff") is False
    assert is_unicast_device_mac("00:00:00:00:00:00") is False
    assert is_unicast_device_mac("01:00:5e:00:00:fb") is False  # multicast

    # Locally administered unicast bit (0x02 set, 0x01 clear)
    assert is_randomized_mac("da:a1:19:00:00:01") is True
    assert is_randomized_mac("02:11:22:33:44:55") is True
    assert is_randomized_mac("00:11:22:33:44:55") is False
    assert is_randomized_mac("3c:22:fb:11:22:33") is False
    assert is_randomized_mac("03:11:22:33:44:55") is False  # multicast, not unicast


def test_oui_lookup_skips_randomized_macs(tmp_path: Path):
    oui_file = tmp_path / "oui.json"
    oui_file.write_text(
        json.dumps({"3C22FB": "Apple, Inc.", "DAA119": "Should Not Match"}),
        encoding="utf-8",
    )
    lookup = OuiLookup(oui_file)

    assert lookup.lookup("3c:22:fb:aa:bb:cc") == ("Apple, Inc.", False)
    assert lookup.lookup("da:a1:19:11:22:33") == (None, True)
    assert lookup.lookup("00:99:88:11:22:33") == (None, False)
    assert lookup.lookup(None) == (None, False)


def test_bundled_oui_database_loads():
    lookup = OuiLookup()
    assert lookup.entry_count > 10000


def test_subnet_safety_guard():
    assert str(parse_private_ipv4_subnet("192.168.1.42/24")) == "192.168.1.0/24"
    assert str(parse_private_ipv4_subnet("10.10.2.0/23")) == "10.10.2.0/23"
    assert str(parse_private_ipv4_subnet("172.16.5.0/24")) == "172.16.5.0/24"
    assert str(parse_private_ipv4_subnet("169.254.0.0/24")) == "169.254.0.0/24"

    with pytest.raises(SubnetValidationError):
        parse_private_ipv4_subnet("8.8.8.0/24")
    with pytest.raises(SubnetValidationError):
        parse_private_ipv4_subnet("127.0.0.0/24")
    with pytest.raises(SubnetValidationError):
        parse_private_ipv4_subnet("192.168.0.0/16")
    with pytest.raises(SubnetValidationError):
        parse_private_ipv4_subnet("fe80::/64")

    # Rejects scanning outside detected subnet unless explicit override matches
    with pytest.raises(SubnetValidationError):
        validate_authorized_subnet("10.0.0.0/24", detected_cidr="192.168.1.0/24")

    allowed = validate_authorized_subnet(
        "10.0.0.0/24",
        detected_cidr="192.168.1.0/24",
        authorized_override="10.0.0.0/24",
    )
    assert str(allowed) == "10.0.0.0/24"

    assert len(iter_usable_hosts(parse_private_ipv4_subnet("192.168.1.0/30"))) == 2
    assert iter_usable_hosts(parse_private_ipv4_subnet("192.168.1.5/32")) == ["192.168.1.5"]


def test_macos_parsers():
    route_out = """
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
"""
    assert parse_default_route(route_out) == ("en0", "192.168.1.1")

    ifconfig_out = """
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 3c:22:fb:01:02:03
\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x6
\tinet 192.168.1.45 netmask 0xffffff00 broadcast 192.168.1.255
"""
    assert normalize_netmask("0xffffff00") == "255.255.255.0"
    assert parse_ifconfig(ifconfig_out) == ("192.168.1.45", "255.255.255.0", "3c:22:fb:01:02:03")

    hw_out = """
Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 3c:22:fb:01:02:03

Hardware Port: Thunderbolt Bridge
Device: bridge0
"""
    assert parse_wifi_interfaces(hw_out) == {"en0"}
    assert parse_hardware_ports(hw_out) == (["en0"], [])
    assert is_virtual_interface("utun4") is True
    assert is_virtual_interface("bridge0") is True
    assert is_virtual_interface("en0") is False
    assert is_interface_active("en0: flags=8863\n\tstatus: active\n") is True
    assert is_interface_active("en1: flags=8863\n\tstatus: inactive\n") is False
    assert parse_ipconfig_router("      Router : 192.168.0.1\n") == "192.168.0.1"


def test_hostname_parsers():
    dscache_out = """name: my-macbook.local
ip_address: 192.168.0.106
"""
    assert parse_dscacheutil_name(dscache_out) == "my-macbook.local"
    assert parse_dscacheutil_name("name: 192.168.0.106\n") is None
    assert (
        parse_host_ptr("1.0.168.192.in-addr.arpa domain name pointer router.home.local.")
        == "router.home.local"
    )
    assert parse_host_ptr("Host 1.0.168.192.in-addr.arpa. not found: 3(NXDOMAIN)") is None

    assert parse_ipconfig_ssid("  SSID : <redacted>\n") == (None, "redacted_location_required")
    assert parse_ipconfig_ssid("  SSID : HomeWiFi\n") == ("HomeWiFi", "available")
    assert parse_networksetup_ssid("Current Wi-Fi Network: HomeWiFi") == ("HomeWiFi", "available")
    assert parse_networksetup_ssid("You are not associated with an AirPort network.") == (
        None,
        "not_associated",
    )

    arp_out = """
? (192.168.1.1) at 4:d4:c4:a:b:c on en0 ifscope [ethernet]
? (192.168.1.2) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (10.0.0.5) at aa:bb:cc:dd:ee:05 on en0 ifscope [ethernet]
? (192.168.1.99) at da:a1:19:1:2:3 on en1 ifscope [ethernet]
? (192.168.1.20) at da:a1:19:4:5:6 on en0 ifscope [ethernet]
"""
    entries = parse_arp_table(arp_out, interface_name="en0", subnet="192.168.1.0/24")
    assert [(e.ip_address, e.mac_address) for e in entries] == [
        ("192.168.1.1", "04:d4:c4:0a:0b:0c"),
        ("192.168.1.20", "da:a1:19:04:05:06"),
    ]
