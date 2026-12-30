# Development Progress

## Phase Status Overview

| Phase | Scope | Status |
| :--- | :--- | :--- |
| Phase 1 | Project setup, backend skeleton, SQLite schema & migration, local auth, frontend shell | Completed |
| Phase 2 | Network discovery engine (macOS provider, Scapy + fallback, OUI lookup, live scan UI) | Completed |
| Phase 3 | Device inventory CRUD, known/unknown classification, provisional identity | Pending |
| Phase 4 | Background scan scheduler, offline hysteresis, SSE events, activity & settings pages | Pending |
| Phase 5 | Historical analytics charts & persisted unknown-device notifications | Pending |
| Phase 6 | Expanded tests, error/edge-case hardening, UI polish, final documentation | Pending |

## Phase 1 — Completed (`c12ea06`)
- Repository scaffold, SQLAlchemy 2.0 normalized schema (9 tables), Alembic initial migration, SQLite WAL/FK pragmas, `GET /api/v1/health`, local `scrypt` passcode auth with `HttpOnly` + `SameSite=Strict` cookies and CSRF middleware, React/TypeScript/Tailwind/Shadcn shell with 7 routes and light/dark theme.
- Verified: migration round-trip, backend `pytest` (6 passed), frontend `vitest` (4 passed), `tsc`, and `vite build`.

## Phase 2 — Completed

### Implemented
- Untracked `frontend/tsconfig.*.tsbuildinfo` and added `*.tsbuildinfo` to `.gitignore`; fixed `frontend` `typecheck` script to run `tsc -p tsconfig.app.json --noEmit && tsc -p tsconfig.node.json --noEmit`.
- Added `scapy==2.8.0` and bundled **40,802** offline IEEE OUI prefixes in `backend/app/data/oui.json`, plus manual refresh script `backend/scripts/update_oui.py` (accepts local CSV path or URL; zero runtime external calls).
- **Discovery engine (`backend/app/services/discovery/`):**
  - `base.py`: `NetworkInfo`, `ArpEntry`, `DiscoveredHost`, `DiscoveryCapabilities`, `ScanResult`, and `NetworkPlatformProvider` protocol.
  - `subnet.py`: RFC1918/link-local IPv4 CIDR guard, rejects public/loopback/IPv6 ranges, enforces max prefix length (default `/22`), checks match against detected subnet or explicit override.
  - `oui.py`: MAC normalization (including macOS unpadded hex octets like `4:d4:c4:a:b:c`), multicast/broadcast rejection, locally administered / randomized MAC detection (skips misleading vendor lookups).
  - `macos.py`: `MacOSNetworkProvider` using `networksetup -listallhardwareports`, `route -n get default`, `ifconfig`, `ipconfig getsummary`, `networksetup -getairportnetwork`, and `arp -an`. **VPN/tunnel-safe:** skips virtual tunnel interfaces (`utun*`, `tun*`, `ppp*`, `bridge*`, etc.) and falls back to the active Wi-Fi/Ethernet interface with its local DHCP router IP.
  - `scapy_scanner.py`: BPF device capability probe (`/dev/bpf*`) + Scapy Layer-2 ARP broadcast scanner.
  - `fallback_scanner.py`: unprivileged OS discovery (non-blocking UDP ARP warm-up + bounded concurrent `/sbin/ping -n -c 1 -W 400` + `arp -an`).
  - `hostname.py`: killable subprocess reverse-DNS resolver (`dscacheutil` + `host -W 1`) avoiding hung `socket.gethostbyaddr` threads during VPN/mDNS timeouts.
  - `engine.py`: orchestrator, mode selector (`auto`/`scapy`/`fallback`), local self-host inclusion (`socket.gethostname()` fallback), OUI & randomization enrichment.
- **Persistence & API (`backend/app/services/scan_persistence.py`, `scan_runner.py`, `api/v1/network.py`, `api/v1/scans.py`):**
  - Single-flight `ScanRunner` (`asyncio.Lock`) preventing overlapping scans (`409 Conflict`).
  - Auth-protected `GET /api/v1/network/info`, `POST /api/v1/scans/trigger` (`202 Accepted`), `GET /api/v1/scans/status`, `GET /api/v1/scans/latest`, `GET /api/v1/scans/{id}`.
  - Persists `Scan`, `Device`, `DeviceIPAddress`, `DeviceObservation`, and `DeviceStatusHistory` without single-scan offline marking; keeps MAC-less entries provisional without auto-merging conflicting hostnames.
- **Frontend (`DashboardPage.tsx`, `lib/api.ts`):**
  - Live Network Overview cards, capability/privacy warning banners (BPF fallback & macOS redacted SSID), live `Scan Network` button with active polling + toast feedback, and real discovered devices table with `Private MAC`, `Provisional`, `This Mac`, and discovery source badges.

### Real-World Bugs Caught & Fixed During Live Testing
1. **VPN default route (`utun4`):** `route -n get default` returned `utun4` (no IPv4) while active Wi-Fi was `en0` (`192.168.0.106/24`, router `192.168.0.1`). Fixed `MacOSNetworkProvider` to skip virtual tunnel interfaces and read the local DHCP router from `ipconfig getsummary`.
2. **Hung `socket.gethostbyaddr` threads (150.83s shutdown):** Replaced blocking thread-pool DNS lookups with killable subprocess lookups (`dscacheutil` / `host -W 1`), cutting total end-to-end `/24` scan time from **150.83s → 9.16s** (16.5× speedup).

### Tests Performed
- Backend `pytest`: **15 passed** in 1.10s (MAC normalization, randomization, OUI DB load, subnet guard, macOS route/ifconfig/SSID/ARP/VPN parsers, hostname parsers, auth enforcement, 409 conflict guard, provisional non-merging, migrations, constraints).
- Frontend: `typecheck` passed, `vitest run` **5 passed**, `vite build` succeeded.
- Live LAN test on `en0` (`192.168.0.0/24`, `os_arp_fallback`, **9.16s**): discovered 4 real devices (`192.168.0.1` TP-LINK router, `192.168.0.100` randomized MAC, `192.168.0.101` Intel Corporate, `192.168.0.106` this Mac with randomized MAC).

### Known Limitations
- `/dev/bpf*` returns `Permission denied` for unprivileged macOS users, so `os_arp_fallback` is used unless ChmodBPF / raw BPF access is configured.
- macOS 27 redacts Wi-Fi SSID (`<redacted>`) without Location Services permission; displayed honestly as `Unavailable (Location permission)`.
- Full device inventory CRUD, known/unknown review workflow, background scheduling, offline hysteresis, and analytics charts follow in Phases 3–5.
