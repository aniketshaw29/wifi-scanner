#!/usr/bin/env python3
"""Download and compile the IEEE OUI registry into backend/app/data/oui.json.

This script is run manually by a developer when refreshing the bundled offline
vendor table. The running web application never makes outbound network requests.
"""

from __future__ import annotations

import csv
import io
import json
import sys
import urllib.request
from pathlib import Path

IEEE_OUI_CSV_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUTPUT_PATH = Path(__file__).resolve().parent.parent / "app" / "data" / "oui.json"


def compile_oui_csv(csv_text: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        assignment = (row.get("Assignment") or "").strip().upper()
        org_name = (row.get("Organization Name") or "").strip()
        if len(assignment) == 6 and all(ch in "0123456789ABCDEF" for ch in assignment) and org_name:
            mapping[assignment] = org_name
    return dict(sorted(mapping.items()))


def main() -> int:
    source = sys.argv[1] if len(sys.argv) > 1 else IEEE_OUI_CSV_URL
    local_path = Path(source)
    if local_path.is_file():
        raw_bytes = local_path.read_bytes()
    else:
        req = urllib.request.Request(source, headers={"User-Agent": "wifi-scanner-oui-updater/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw_bytes = resp.read()
    text = raw_bytes.decode("utf-8", errors="replace")
    mapping = compile_oui_csv(text)
    if len(mapping) < 1000:
        print(f"Refusing to write unexpectedly small OUI table ({len(mapping)} entries).", file=sys.stderr)
        return 1
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(mapping, separators=(",", ":"), ensure_ascii=True), encoding="utf-8")
    print(f"Wrote {len(mapping)} OUI prefixes to {OUTPUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
