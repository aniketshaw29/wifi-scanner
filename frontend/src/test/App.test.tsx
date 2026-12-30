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

    expect(await screen.findByText('Network Overview')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'All Devices' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Unknown Devices' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Device Activity' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Scan History' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Network Settings' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Application Settings' })).toBeInTheDocument()
    await waitFor(() => expect(screen.getByText('API Online')).toBeInTheDocument())
    expect(screen.getByText('No devices discovered yet')).toBeInTheDocument()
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
