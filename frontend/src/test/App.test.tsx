import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { AppRoutes } from '@/App'
import { AuthGate } from '@/components/auth/AuthGate'
import { AppShell } from '@/components/layout/AppShell'
import { ThemeProvider } from '@/lib/theme'

function mockFetchSequence(handler: (url: string, init?: RequestInit) => Response) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString()
      return handler(url, init)
    }),
  )
}

function renderApp(initialPath = '/') {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  })
  return render(
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <MemoryRouter
          initialEntries={[initialPath]}
          future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
        >
          <AuthGate>
            <AppShell>
              <AppRoutes />
            </AppShell>
          </AuthGate>
        </MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

describe('Phase 1 App Shell & AuthGate', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
    window.localStorage.clear()
  })

  it('shows first-run passcode setup when auth is not configured', async () => {
    mockFetchSequence((url) => {
      if (url.endsWith('/auth/status')) {
        return new Response(
          JSON.stringify({ is_configured: false, is_authenticated: false }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      return new Response(JSON.stringify({}), { status: 404 })
    })

    renderApp()

    expect(await screen.findByText('Set Local Passcode')).toBeInTheDocument()
    expect(screen.getByLabelText('New Passcode')).toBeInTheDocument()
    expect(screen.getByLabelText('Confirm Passcode')).toBeInTheDocument()
  })

  it('renders navigation links and live health info when authenticated', async () => {
    mockFetchSequence((url) => {
      if (url.endsWith('/auth/status')) {
        return new Response(
          JSON.stringify({ is_configured: true, is_authenticated: true }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/health')) {
        return new Response(
          JSON.stringify({
            status: 'ok',
            database: 'ok',
            version: '0.2.0',
            phase: 2,
            auth_configured: true,
            auto_scan_enabled: false,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/network/info')) {
        return new Response(
          JSON.stringify({
            interface_name: 'en0',
            local_ip: '192.168.1.45',
            netmask: '255.255.255.0',
            subnet: '192.168.1.0/24',
            gateway: '192.168.1.1',
            local_mac: '3c:22:fb:01:02:03',
            ssid: null,
            ssid_status: 'redacted_location_required',
            is_wifi: true,
            capabilities: {
              bpf_available: false,
              bpf_detail: 'Permission denied opening /dev/bpf0.',
              preferred_method: 'os_arp_fallback',
              warnings: ['Permission denied opening /dev/bpf0.'],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/scans/status')) {
        return new Response(
          JSON.stringify({ is_running: false, active_scan: null, latest_scan: null }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/scans/latest')) {
        return new Response(JSON.stringify(null), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      return new Response(JSON.stringify({}), { status: 404 })
    })

    renderApp()

    expect(await screen.findByText('Network Overview')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'All Devices' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Unknown Devices' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Device Activity' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Scan History' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Network Settings' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Application Settings' })).toBeInTheDocument()
    await waitFor(() => expect(screen.getByText('API Online')).toBeInTheDocument())
    expect(await screen.findByText('192.168.1.0/24')).toBeInTheDocument()
    expect(screen.getByText('Unavailable (Location permission)')).toBeInTheDocument()
    expect(screen.getByText('No devices discovered yet')).toBeInTheDocument()
  })

  it('displays discovered devices and randomized MAC badges from latest scan', async () => {
    mockFetchSequence((url) => {
      if (url.endsWith('/auth/status')) {
        return new Response(
          JSON.stringify({ is_configured: true, is_authenticated: true }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/health')) {
        return new Response(
          JSON.stringify({
            status: 'ok',
            database: 'ok',
            version: '0.2.0',
            phase: 2,
            auth_configured: true,
            auto_scan_enabled: false,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/network/info')) {
        return new Response(
          JSON.stringify({
            interface_name: 'en0',
            local_ip: '192.168.1.45',
            netmask: '255.255.255.0',
            subnet: '192.168.1.0/24',
            gateway: '192.168.1.1',
            local_mac: '3c:22:fb:01:02:03',
            ssid: 'LabWiFi',
            ssid_status: 'available',
            is_wifi: true,
            capabilities: {
              bpf_available: false,
              bpf_detail: 'fallback',
              preferred_method: 'os_arp_fallback',
              warnings: [],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/scans/status')) {
        return new Response(
          JSON.stringify({ is_running: false, active_scan: null, latest_scan: null }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/scans/latest')) {
        return new Response(
          JSON.stringify({
            scan: {
              id: 1,
              started_at: '2026-12-30T17:00:00Z',
              completed_at: '2026-12-30T17:00:05Z',
              subnet: '192.168.1.0/24',
              interface_name: 'en0',
              discovery_method: 'os_arp_fallback',
              trigger: 'manual',
              devices_discovered: 2,
              new_unknown_count: 2,
              status: 'completed',
              error_message: null,
              warning_message: null,
            },
            observations: [
              {
                id: 1,
                device_id: 1,
                name: null,
                ip_address: '192.168.1.1',
                mac_address: '04:d4:c4:0a:0b:0c',
                hostname: 'router.local',
                manufacturer: 'ASUSTek COMPUTER INC.',
                is_randomized_mac: false,
                is_provisional: false,
                is_self: false,
                is_known: false,
                is_trusted: false,
                status: 'online',
                observed_at: '2026-12-30T17:00:05Z',
                discovery_source: 'arp',
              },
              {
                id: 2,
                device_id: 2,
                name: null,
                ip_address: '192.168.1.25',
                mac_address: 'da:a1:19:04:05:06',
                hostname: null,
                manufacturer: null,
                is_randomized_mac: true,
                is_provisional: false,
                is_self: false,
                is_known: false,
                is_trusted: false,
                status: 'online',
                observed_at: '2026-12-30T17:00:05Z',
                discovery_source: 'arp',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      return new Response(JSON.stringify({}), { status: 404 })
    })

    renderApp()

    expect(await screen.findByText('router.local')).toBeInTheDocument()
    expect(screen.getByText('ASUSTek COMPUTER INC.')).toBeInTheDocument()
    expect(screen.getByText('Private MAC')).toBeInTheDocument()
    expect(screen.getByText('Randomized / Local MAC')).toBeInTheDocument()
    expect(screen.getByText('LabWiFi')).toBeInTheDocument()
  })

  it('validates matching passcodes during first-run setup', async () => {
    const user = userEvent.setup()
    mockFetchSequence((url) => {
      if (url.endsWith('/auth/status')) {
        return new Response(
          JSON.stringify({ is_configured: false, is_authenticated: false }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      return new Response(JSON.stringify({}), { status: 404 })
    })

    renderApp()
    await screen.findByText('Set Local Passcode')

    await user.type(screen.getByLabelText('New Passcode'), 'secure-pass-123')
    await user.type(screen.getByLabelText('Confirm Passcode'), 'different-pass-123')
    await user.click(screen.getByRole('button', { name: /Create Passcode/i }))

    expect(await screen.findByRole('alert')).toHaveTextContent('Passcodes do not match.')
  })

  it('toggles theme class on documentElement', async () => {
    const user = userEvent.setup()
    mockFetchSequence((url) => {
      if (url.endsWith('/auth/status')) {
        return new Response(
          JSON.stringify({ is_configured: true, is_authenticated: true }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/health')) {
        return new Response(
          JSON.stringify({
            status: 'ok',
            database: 'ok',
            version: '0.1.0',
            phase: 1,
            auth_configured: true,
            auto_scan_enabled: false,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      return new Response(JSON.stringify({}), { status: 404 })
    })

    renderApp()
    await screen.findByText('Network Overview')

    const initialIsDark = document.documentElement.classList.contains('dark')
    const toggleBtn = screen.getByRole('button', { name: /Switch to (light|dark) theme/i })
    await user.click(toggleBtn)

    expect(document.documentElement.classList.contains('dark')).toBe(!initialIsDark)
  })
})
