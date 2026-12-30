import { useQuery } from '@tanstack/react-query'
import {
  CheckCircle2,
  Database,
  HelpCircle,
  Monitor,
  Network,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  WifiOff,
} from 'lucide-react'

import { api } from '@/lib/api'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'

const STAT_CARDS = [
  { label: 'Total Discovered', icon: Monitor, caption: 'No scans yet' },
  { label: 'Online', icon: Wifi, caption: 'Awaiting Phase 2 discovery' },
  { label: 'Offline', icon: WifiOff, caption: 'Hysteresis: 3 missed scans' },
  { label: 'Known Devices', icon: ShieldCheck, caption: 'Inventory ready' },
  { label: 'Unknown Devices', icon: ShieldAlert, caption: 'Pending review' },
] as const

const NETWORK_FIELDS = [
  { label: 'Network / SSID', value: 'Pending Phase 2' },
  { label: 'Local IP Address', value: 'Pending Phase 2' },
  { label: 'Subnet / CIDR', value: 'Pending Phase 2' },
  { label: 'Default Gateway', value: 'Pending Phase 2' },
  { label: 'Active Interface', value: 'Pending Phase 2' },
  { label: 'Last Successful Scan', value: 'Never' },
] as const

export function DashboardPage() {
  const healthQuery = useQuery({
    queryKey: ['health'],
    queryFn: api.getHealth,
  })

  return (
    <div className="space-y-6">
      {/* Header action strip */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight">Network Overview</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Phase 1 foundation is active. Live ARP discovery and scanning will be enabled in Phase 2.
          </p>
        </div>
        <Button disabled title="Network scanning is implemented in Phase 2">
          <Radar className="h-4 w-4" />
          Scan Network (Phase 2)
        </Button>
      </div>

      {/* Network overview + backend status */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-4">
            <div>
              <CardTitle>Local Network</CardTitle>
              <CardDescription className="mt-1">
                Interface and subnet values are never hardcoded and will be detected automatically.
              </CardDescription>
            </div>
            <Network className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {NETWORK_FIELDS.map((field) => (
                <div key={field.label} className="rounded-lg border bg-muted/30 p-3">
                  <dt className="text-xs font-medium text-muted-foreground">{field.label}</dt>
                  <dd className="mt-1.5 font-mono text-sm text-foreground/80">{field.value}</dd>
                </div>
              ))}
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-4">
            <div>
              <CardTitle>System Health</CardTitle>
              <CardDescription className="mt-1">Live local service checks</CardDescription>
            </div>
            <Database className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent className="space-y-3">
            {healthQuery.isLoading ? (
              <div className="space-y-2.5">
                <Skeleton className="h-6 w-full" />
                <Skeleton className="h-6 w-full" />
                <Skeleton className="h-6 w-full" />
              </div>
            ) : healthQuery.isError ? (
              <p className="text-sm text-destructive">Failed to query `/api/v1/health`.</p>
            ) : (
              <>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">FastAPI Backend</span>
                  <Badge variant="online">
                    <CheckCircle2 className="h-3 w-3" />
                    {healthQuery.data?.status}
                  </Badge>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">SQLite Database</span>
                  <Badge variant="online">{healthQuery.data?.database}</Badge>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">Version / Phase</span>
                  <span className="font-mono text-xs">
                    v{healthQuery.data?.version} · Phase {healthQuery.data?.phase}
                  </span>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">Local Passcode</span>
                  <Badge variant={healthQuery.data?.auth_configured ? 'default' : 'unknown'}>
                    {healthQuery.data?.auth_configured ? 'Enabled' : 'Not set'}
                  </Badge>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">Auto-Scan</span>
                  <Badge variant="secondary">
                    {healthQuery.data?.auto_scan_enabled ? 'Running' : 'Paused (Default)'}
                  </Badge>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Device stats */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        {STAT_CARDS.map(({ label, icon: Icon, caption }) => (
          <Card key={label}>
            <CardContent className="p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">{label}</span>
                <Icon className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="mt-3 text-2xl font-semibold tracking-tight text-muted-foreground">—</p>
              <p className="mt-1 text-xs text-muted-foreground">{caption}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Empty device table panel */}
      <Card>
        <CardHeader>
          <CardTitle>Discovered Devices</CardTitle>
          <CardDescription>
            No placeholder or fabricated devices are displayed. Run your first scan once Phase 2
            discovery is enabled.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col items-center justify-center rounded-lg border border-dashed py-12 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-full bg-muted text-muted-foreground">
              <HelpCircle className="h-6 w-6" />
            </div>
            <p className="mt-4 text-sm font-medium">No devices discovered yet</p>
            <p className="mt-1 max-w-md text-xs text-muted-foreground">
              In Phase 2, NetWatch will detect your active Wi-Fi interface, determine your subnet,
              and discover real Layer-2 devices on your local network.
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
