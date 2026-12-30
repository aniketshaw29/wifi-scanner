# Local Wi-Fi Network Scanner & Device Monitor

A 100% local web application for discovering, cataloging, and monitoring devices on your own Wi-Fi network. All data stays in a local SQLite database on your computer with zero external cloud dependencies.

> **Authorized Use Only:** Scan only networks that you own or are explicitly authorized to monitor.

## Architecture

- **Backend:** Python 3.12, FastAPI, SQLAlchemy 2.x, Alembic, Pydantic v2, SQLite (WAL mode)
- **Frontend:** React, TypeScript, Vite, Tailwind CSS, Shadcn/UI, TanStack Query, Recharts, Lucide Icons
- **Security:** Bound strictly to `127.0.0.1`, first-run local passcode (`scrypt`) with `HttpOnly` + `SameSite=Strict` session cookies, Origin/header CSRF checks, strict CORS allowlist, security headers, and zero external runtime requests.

## Prerequisites

- macOS (tested on macOS 27.3.1 arm64) — Linux/Windows provider adapters planned later
- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/) (or standard `venv` + `pip`)
- Node.js 20+ and `npm`

## Quick Start (Phase 2)

### 1. Backend

```bash
cd backend
uv sync
uv run alembic upgrade head
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify health: `http://127.0.0.1:8000/api/v1/health`

### Refreshing the Offline OUI Database (Optional)

The backend ships with a pre-compiled offline IEEE OUI vendor table at `backend/app/data/oui.json` (zero outbound calls at runtime). To refresh it manually later:

```bash
curl -fsSL https://standards-oui.ieee.org/oui/oui.csv -o /tmp/ieee_oui.csv
uv run --directory backend python scripts/update_oui.py /tmp/ieee_oui.csv
rm -f /tmp/ieee_oui.csv
```

### 2. Frontend (in a second terminal)

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173` in your browser. On first launch, create a local passcode to lock access to your monitoring dashboard.

### 3. Production Build (Optional Single-Server Preview)

```bash
cd frontend
npm run build
```

When `frontend/dist/` exists, the FastAPI backend serves the compiled SPA directly at `http://127.0.0.1:8000`.

## Running Tests

```bash
# Backend
cd backend && uv run pytest

# Frontend
cd frontend && npm test && npm run typecheck && npm run build
```

## Configuration

Copy `backend/.env.example` to `backend/.env` if you want to override defaults (`WIFI_SCANNER_DB_PATH`, `WIFI_SCANNER_HOST`, `WIFI_SCANNER_PORT`, etc.). All defaults are safe for local-only operation.

## macOS Permissions Notes (Relevant Starting Phase 2)

- **Raw BPF (`/dev/bpf*`):** Unprivileged users on macOS cannot run raw Layer-2 ARP broadcasts with Scapy by default. The backend will not require running as `root` and falls back to unprivileged ARP cache warming (`ping` + UDP probe + `arp -an`).
- **Wi-Fi SSID Redaction:** On modern macOS (15+), `ipconfig`/`networksetup` may return `<redacted>` for the SSID unless Location Services permission is granted.
- **Local Network Privacy:** macOS may prompt once to allow local subnet access.

## Project Status

See [docs/PROGRESS.md](docs/PROGRESS.md) for phase-by-phase progress.
