import asyncio
import ipaddress
import re
import shutil

_DSCACHE_NAME_RE = re.compile(r"^\s*name:\s*(\S+)\s*$", re.MULTILINE)
_HOST_PTR_RE = re.compile(r"domain name pointer\s+(\S+)\.?\s*$", re.MULTILINE | re.IGNORECASE)


def _clean_hostname(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip().rstrip(".")
    if not cleaned:
        return None
    try:
        ipaddress.ip_address(cleaned)
        return None
    except ValueError:
        return cleaned


def parse_dscacheutil_name(output: str) -> str | None:
    match = _DSCACHE_NAME_RE.search(output)
    return _clean_hostname(match.group(1)) if match else None


def parse_host_ptr(output: str) -> str | None:
    match = _HOST_PTR_RE.search(output)
    return _clean_hostname(match.group(1)) if match else None


async def _run_bounded(args: list[str], timeout_seconds: float) -> tuple[int, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        return (127, "")

    try:
        stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return (124, "")
    return (proc.returncode or 0, stdout_b.decode("utf-8", errors="replace"))


async def _resolve_one_subprocess(
    ip_address: str,
    *,
    dscacheutil_bin: str | None,
    host_bin: str | None,
    timeout_seconds: float,
) -> str | None:
    # Subprocess lookups can be hard-killed on timeout, preventing hung DNS/mDNS threads
    # from exhausting Python's default ThreadPoolExecutor or blocking shutdown.
    if dscacheutil_bin:
        rc, out = await _run_bounded(
            [dscacheutil_bin, "-q", "host", "-a", "ip_address", ip_address],
            timeout_seconds=timeout_seconds,
        )
        if rc == 0:
            name = parse_dscacheutil_name(out)
            if name:
                return name

    if host_bin:
        wait_sec = str(max(1, int(round(timeout_seconds))))
        rc, out = await _run_bounded(
            [host_bin, "-W", wait_sec, ip_address],
            timeout_seconds=timeout_seconds + 0.25,
        )
        if rc == 0:
            return parse_host_ptr(out)

    return None


async def resolve_hostnames(
    ip_addresses: list[str],
    *,
    timeout_seconds: float = 1.0,
    max_concurrency: int = 24,
) -> dict[str, str]:
    """Resolve local hostnames using killable OS subprocess lookups (mDNSResponder + PTR)."""
    unique_ips = sorted(set(ip_addresses))
    if not unique_ips:
        return {}

    dscacheutil_bin = shutil.which("dscacheutil")
    host_bin = shutil.which("host")
    if not dscacheutil_bin and not host_bin:
        return {}

    semaphore = asyncio.Semaphore(max_concurrency)
    results: dict[str, str] = {}

    async def _worker(ip: str) -> None:
        async with semaphore:
            name = await _resolve_one_subprocess(
                ip,
                dscacheutil_bin=dscacheutil_bin,
                host_bin=host_bin,
                timeout_seconds=timeout_seconds,
            )
            if name:
                results[ip] = name

    await asyncio.gather(*(_worker(ip) for ip in unique_ips))
    return results
