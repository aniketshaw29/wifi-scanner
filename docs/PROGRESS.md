# Development Progress

## Phase Status Overview

| Phase | Scope | Status |
| :--- | :--- | :--- |
| Phase 1 | Project setup, backend skeleton, SQLite schema & migration, local auth, frontend shell | Completed |
| Phase 2 | Network discovery engine (macOS provider, Scapy + fallback, OUI lookup, live scan UI) | Pending |
| Phase 3 | Device inventory CRUD, known/unknown classification, provisional identity | Pending |
| Phase 4 | Background scan scheduler, offline hysteresis, SSE events, activity & settings pages | Pending |
| Phase 5 | Historical analytics charts & persisted unknown-device notifications | Pending |
| Phase 6 | Expanded tests, error/edge-case hardening, UI polish, final documentation | Pending |

## Phase 1 — Completed

### Implemented
- Initialized Git repository on `main`, `.gitignore`, `README.md`, and `docs/PROGRESS.md`.
- **Backend (`backend/`):**
  - Managed with `uv` (`pyproject.toml` + `uv.lock`): FastAPI, Uvicorn, SQLAlchemy 2.0, Alembic, Pydantic v2, pytest, pytest-asyncio, httpx.
  - SQLite configuration with `WAL` mode, `foreign_keys=ON`, `busy_timeout=5000`, `synchronous=NORMAL`, and timezone-aware `UTCDateTime` column type.
  - Normalized ORM schema across 9 tables (`devices`, `device_ip_addresses`, `device_status_history`, `scans`, `device_observations`, `app_settings`, `auth_config`, `auth_sessions`, `notifications`) with check constraints, unique constraints, foreign-key cascades, and composite indexes.
  - Initial Alembic migration (`9ebbb876ac46_initial_schema.py`) configured with `render_as_batch=True` for SQLite compatibility.
  - `GET /api/v1/health` returning live API, SQLite, version, phase, auth, and auto-scan state.
  - Local passcode authentication (`scrypt` salted hash, SHA-256 hashed session tokens in SQLite, `HttpOnly` + `SameSite=Strict` cookie, in-memory login rate limiter).
  - Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`), strict loopback CORS allowlist, and CSRF protection (`Origin`, `Sec-Fetch-Site`, `X-Requested-With: wifi-scanner`).
  - Optional static SPA serving when `frontend/dist/` is built, with path-traversal guard.
- **Frontend (`frontend/`):**
  - React 18, TypeScript, Vite 6, Tailwind CSS 3.4, Shadcn/UI primitives, Lucide icons, TanStack Query, React Router v6, Sonner, Recharts (installed for Phase 5).
  - Responsive app shell with collapsible mobile sidebar and all 7 navigation routes: Dashboard, All Devices, Unknown Devices, Device Activity, Scan History, Network Settings, Application Settings.
  - Light/dark/system theme toggle persisted in `localStorage`.
  - First-run passcode setup / unlock `AuthGate` with validation and backend-unreachable retry state.
  - Phase 1 Dashboard displaying live `/api/v1/health` telemetry with honest empty/pending states (zero fake scan data or hardcoded IPs).

### Tests Performed
- Backend: `alembic upgrade head`, `downgrade base`, `upgrade head` migration round-trip; `pytest` **6 passed** (zero warnings) covering health endpoint, security headers, CSRF/origin rejection, auth setup/login/logout, login rate limiting, unique/CHECK constraints, NULL MAC multiplicity, UTC round-trip, and FK cascades.
- Frontend: `npm run typecheck` passed; `vitest run` **4 passed** (auth setup, navigation/health rendering, passcode validation, theme toggling); `npm run build` succeeded (`tsc -b && vite build`).

### Known Notes / Remaining for Later Phases
- `npm install` reported a deprecation notice for `recharts@2.15.4` (upgrade to Recharts v3 can be evaluated in Phase 5 if desired) and 10 dev-tooling audit advisories (no runtime exposure on `127.0.0.1`).
- Live network scanning, interface detection, OUI database bundling, and device CRUD begin in Phases 2 and 3.
