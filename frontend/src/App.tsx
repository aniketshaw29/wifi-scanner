import { Activity, History, Monitor, Network, Settings, ShieldAlert } from 'lucide-react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Toaster } from 'sonner'

import { AuthGate } from '@/components/auth/AuthGate'
import { AppShell } from '@/components/layout/AppShell'
import { ThemeProvider } from '@/lib/theme'
import { DashboardPage } from '@/pages/DashboardPage'
import { SectionPlaceholder } from '@/pages/SectionPlaceholder'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
})

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<DashboardPage />} />
      <Route
        path="/devices"
        element={
          <SectionPlaceholder
            title="All Devices"
            description="Complete inventory of known, unknown, and provisional network devices."
            phase={3}
            icon={Monitor}
            plannedItems={[
              'Search, sort, filter, and paginate discovered devices',
              'Manually add, edit, or delete device records with confirmation dialogs',
              'Track owner, device type, notes, IP history, and trusted status',
            ]}
          />
        }
      />
      <Route
        path="/unknown"
        element={
          <SectionPlaceholder
            title="Unknown Devices"
            description="Review newly discovered devices not yet saved to your known inventory."
            phase={3}
            icon={ShieldAlert}
            plannedItems={[
              'View IP, MAC, randomization status, and first-seen timestamps',
              'Assign a custom name, owner, and device type',
              'Add to known inventory with optional trusted status',
            ]}
          />
        }
      />
      <Route
        path="/activity"
        element={
          <SectionPlaceholder
            title="Device Activity"
            description="Historical timeline of discoveries, IP address changes, and status transitions."
            phase={4}
            icon={Activity}
            plannedItems={[
              'Per-device activity timeline and observation history',
              'IP address change logs and online/offline transition events',
              'Live SSE updates during active scans',
            ]}
          />
        }
      />
      <Route
        path="/scans"
        element={
          <SectionPlaceholder
            title="Scan History"
            description="Audit log of manual and scheduled local network scans."
            phase={4}
            icon={History}
            plannedItems={[
              'Scan start/completion timestamps, subnet, and discovery method',
              'Discovered device counts and newly detected unknown counts',
              'Warnings, permission notices, and failure details',
            ]}
          />
        }
      />
      <Route
        path="/settings/network"
        element={
          <SectionPlaceholder
            title="Network Settings"
            description="Configure discovery strategy, authorized subnet rules, and scan scheduling."
            phase={4}
            icon={Network}
            plannedItems={[
              'Active interface diagnostics and BPF/SSID permission status',
              'Authorized subnet override guard (private/link-local CIDRs only)',
              'Automatic scan interval (default 5 min) and offline miss threshold (default 3)',
            ]}
          />
        }
      />
      <Route
        path="/settings/app"
        element={
          <SectionPlaceholder
            title="Application Settings"
            description="Local privacy, theme preferences, and database maintenance."
            phase={4}
            icon={Settings}
            plannedItems={[
              'Light, dark, and system theme preferences',
              'Local notification preferences for unknown devices and IP changes',
              'Local SQLite database status and offline OUI refresh guide',
            ]}
          />
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}

export default function App() {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter
          future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
        >
          <AuthGate>
            <AppShell>
              <AppRoutes />
            </AppShell>
          </AuthGate>
          <Toaster richColors position="bottom-right" />
        </BrowserRouter>
      </QueryClientProvider>
    </ThemeProvider>
  )
}
