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
}
