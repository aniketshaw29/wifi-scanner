import ipaddress

from app.services.discovery.base import SubnetValidationError

_ALLOWED_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)


def parse_private_ipv4_subnet(
    cidr: str,
    *,
    max_scan_prefix_len: int = 22,
) -> ipaddress.IPv4Network:
    """Validate that a CIDR string is a bounded RFC1918 or link-local IPv4 subnet."""
    cleaned = cidr.strip()
    if not cleaned:
        raise SubnetValidationError("Subnet CIDR must not be empty.")
    try:
        network = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise SubnetValidationError(f"Invalid CIDR notation: {cleaned}") from exc

    if not isinstance(network, ipaddress.IPv4Network):
        raise SubnetValidationError("Only IPv4 subnets are supported for ARP discovery.")

    if not any(network.subnet_of(allowed) for allowed in _ALLOWED_NETWORKS):
        raise SubnetValidationError(
            f"Refusing to scan non-private subnet {network}. Only RFC1918 private and "
            "link-local IPv4 ranges are allowed."
        )

    if network.prefixlen < max_scan_prefix_len:
        raise SubnetValidationError(
            f"Subnet {network} is too large (/{network.prefixlen}). Maximum allowed scan size "
            f"is /{max_scan_prefix_len}."
        )

    return network


def validate_authorized_subnet(
    requested_cidr: str | None,
    *,
    detected_cidr: str,
    authorized_override: str | None = None,
    max_scan_prefix_len: int = 22,
) -> ipaddress.IPv4Network:
    """Ensure the scan target matches the detected subnet or explicit authorized override."""
    detected_net = parse_private_ipv4_subnet(detected_cidr, max_scan_prefix_len=max_scan_prefix_len)
    override_net = (
        parse_private_ipv4_subnet(authorized_override, max_scan_prefix_len=max_scan_prefix_len)
        if authorized_override
        else None
    )

    if requested_cidr is None or not requested_cidr.strip():
        return override_net or detected_net

    target_net = parse_private_ipv4_subnet(requested_cidr, max_scan_prefix_len=max_scan_prefix_len)

    allowed_by_detected = target_net.subnet_of(detected_net)
    allowed_by_override = override_net is not None and target_net.subnet_of(override_net)
    if not (allowed_by_detected or allowed_by_override):
        raise SubnetValidationError(
            f"Target subnet {target_net} is outside the detected local subnet ({detected_net})"
            + (
                f" and configured override ({override_net})."
                if override_net
                else ". Configure an authorized subnet override in Network Settings to scan it."
            )
        )
    return target_net


def iter_usable_hosts(network: ipaddress.IPv4Network) -> list[str]:
    """Return usable IPv4 host addresses in the subnet."""
    hosts = list(network.hosts())
    if hosts:
        return [str(ip) for ip in hosts]
    return [str(network.network_address)]
