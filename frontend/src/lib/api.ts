export interface HealthResponse {
  status: string
  database: string
  version: string
  phase: number
  auth_configured: boolean
  auto_scan_enabled: boolean
}

export interface AuthStatusResponse {
  is_configured: boolean
  is_authenticated: boolean
}

export interface AuthActionResponse {
  is_configured: boolean
  is_authenticated: boolean
  message: string
}

export type DiscoveryMethod = 'scapy_arp' | 'os_arp_fallback'
export type DiscoverySource = 'arp' | 'ping' | 'self' | 'manual'
export type ScanStatus = 'running' | 'completed' | 'failed' | 'cancelled'
export type ScanTrigger = 'manual' | 'scheduled'

export interface NetworkCapabilitiesResponse {
  bpf_available: boolean
  bpf_detail: string
  preferred_method: DiscoveryMethod
  warnings: string[]
}

export interface NetworkInfoResponse {
  interface_name: string
  local_ip: string
  netmask: string
  subnet: string
  gateway: string | null
  local_mac: string | null
  ssid: string | null
  ssid_status:
    | 'available'
    | 'redacted_location_required'
    | 'not_associated'
    | 'not_wifi'
    | 'unavailable'
  is_wifi: boolean
  capabilities: NetworkCapabilitiesResponse
}

export interface ScanSummaryResponse {
  id: number
  started_at: string
  completed_at: string | null
  subnet: string
  interface_name: string | null
  discovery_method: DiscoveryMethod | null
  trigger: ScanTrigger
  devices_discovered: number
  new_unknown_count: number
  status: ScanStatus
  error_message: string | null
  warning_message: string | null
}

export interface ScanStatusResponse {
  is_running: boolean
  active_scan: ScanSummaryResponse | null
  latest_scan: ScanSummaryResponse | null
}

export interface ScanObservationResponse {
  id: number
  device_id: number
  name: string | null
  ip_address: string | null
  mac_address: string | null
  hostname: string | null
  manufacturer: string | null
  is_randomized_mac: boolean
  is_provisional: boolean
  is_self: boolean
  is_known: boolean
  is_trusted: boolean
  status: string
  observed_at: string
  discovery_source: DiscoverySource
}

export interface ScanDetailResponse {
  scan: ScanSummaryResponse
  observations: ScanObservationResponse[]
}

export class ApiError extends Error {
  status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

const API_BASE = '/api/v1'
const CSRF_HEADER = { 'X-Requested-With': 'wifi-scanner' }

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase()
  const headers = new Headers(init.headers)

  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  if (method !== 'GET' && method !== 'HEAD') {
    headers.set('X-Requested-With', CSRF_HEADER['X-Requested-With'])
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    method,
    headers,
    credentials: 'same-origin',
  })

  if (!response.ok) {
    let message = `Request failed (${response.status})`
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === 'string') {
        message = body.detail
      } else if (Array.isArray(body.detail) && body.detail.length > 0) {
        const first = body.detail[0] as { msg?: string }
        if (first?.msg) {
          message = first.msg
        }
      }
    } catch {
      // Fall back to HTTP status text when response body isn't JSON.
    }
    throw new ApiError(response.status, message)
  }

  return (await response.json()) as T
}

export const api = {
  getHealth: () => request<HealthResponse>('/health'),
  getAuthStatus: () => request<AuthStatusResponse>('/auth/status'),
  setupPasscode: (passcode: string) =>
    request<AuthActionResponse>('/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ passcode }),
    }),
  login: (passcode: string) =>
    request<AuthActionResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ passcode }),
    }),
  logout: () =>
    request<AuthActionResponse>('/auth/logout', {
      method: 'POST',
    }),
  getNetworkInfo: () => request<NetworkInfoResponse>('/network/info'),
  triggerScan: (subnet?: string) =>
    request<ScanSummaryResponse>('/scans/trigger', {
      method: 'POST',
      body: JSON.stringify(subnet ? { subnet } : {}),
    }),
  getScanStatus: () => request<ScanStatusResponse>('/scans/status'),
  getLatestScan: () => request<ScanDetailResponse | null>('/scans/latest'),
}
