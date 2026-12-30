import json
import logging
import re
from pathlib import Path

logger = logging.getLogger("wifi_scanner.oui")

DEFAULT_OUI_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "oui.json"

_HEX_SEPARATOR_RE = re.compile(r"[:\-.]")
_HEX_PAIR_RE = re.compile(r"^[0-9a-f]{2}$")
_COMPACT_MAC_RE = re.compile(r"^[0-9a-f]{12}$")


def normalize_mac(raw: str | None) -> str | None:
    """Normalize common MAC formats (including macOS unpadded octets) to aa:bb:cc:dd:ee:ff."""
    if not raw:
        return None
    candidate = raw.strip().lower()
    if not candidate or "incomplete" in candidate:
        return None

    parts = _HEX_SEPARATOR_RE.split(candidate)
    if len(parts) == 6:
        padded: list[str] = []
        for part in parts:
            if len(part) == 1:
                part = f"0{part}"
            if not _HEX_PAIR_RE.match(part):
                return None
            padded.append(part)
        return ":".join(padded)

    compact = _HEX_SEPARATOR_RE.sub("", candidate)
    if _COMPACT_MAC_RE.match(compact):
        return ":".join(compact[i : i + 2] for i in range(0, 12, 2))

    return None


def is_unicast_device_mac(mac: str | None) -> bool:
    """Reject zero, broadcast, and multicast MAC addresses."""
    normalized = normalize_mac(mac)
    if not normalized:
        return False
    if normalized in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        return False
    first_octet = int(normalized[:2], 16)
    # Bit 0 (LSB) of first octet is the I/G (multicast) bit.
    return (first_octet & 0x01) == 0


def is_randomized_mac(mac: str | None) -> bool:
    """Return True if the MAC is a locally administered unicast address (private/randomized)."""
    normalized = normalize_mac(mac)
    if not normalized:
        return False
    first_octet = int(normalized[:2], 16)
    return (first_octet & 0x02) != 0 and (first_octet & 0x01) == 0


class OuiLookup:
    """Offline IEEE OUI vendor lookup with randomized MAC awareness."""

    def __init__(self, oui_path: Path = DEFAULT_OUI_PATH) -> None:
        self._table: dict[str, str] = {}
        self._path = oui_path
        self._loaded = False

    def load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self._path.is_file():
            logger.warning("Offline OUI database not found at %s; vendor lookups disabled.", self._path)
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._table = {
                    str(k).upper(): str(v)
                    for k, v in raw.items()
                    if isinstance(k, str) and isinstance(v, str)
                }
                logger.info("Loaded %d OUI prefixes from %s", len(self._table), self._path)
        except (OSError, json.JSONDecodeError):
            logger.warning("Failed to parse offline OUI database at %s", self._path, exc_info=True)

    @property
    def entry_count(self) -> int:
        self.load()
        return len(self._table)

    def lookup(self, mac: str | None) -> tuple[str | None, bool]:
        """Return (manufacturer_or_none, is_randomized)."""
        normalized = normalize_mac(mac)
        if not normalized:
            return (None, False)
        if is_randomized_mac(normalized):
            # Do not report misleading OUI vendors for locally administered/randomized MACs.
            return (None, True)
        self.load()
        prefix = normalized.replace(":", "").upper()[:6]
        return (self._table.get(prefix), False)
