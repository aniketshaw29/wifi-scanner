import { useEffect, useRef } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  HelpCircle,
  Info,
  Loader2,
  Monitor,
  Network,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  WifiOff,
} from 'lucide-react'
import { toast } from 'sonner'

import { api, ApiError, type NetworkInfoResponse, type ScanObservationResponse } from '@/lib/api'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'

function formatSsid(network: NetworkInfoResponse | undefined): string {
  if (!network) return 'Detecting…'
  if (network.ssid) return network.ssid
  switch (network.ssid_status) {
    case 'redacted_location_required':
      return 'Unavailable (Location permission)'
    case 'not_associated':
      return 'Not connected'
    case 'not_wifi':
      return 'Wired / non-Wi-Fi'
    default:
      return 'Unknown'
  }
}

function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return 'Never'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return 'Unknown'
  return date.toLocaleString()
}

function formatMethod(method: string | null | undefined): string {
  if (method === 'scapy_arp') return 'Scapy Layer-2 ARP'
  if (method === 'os_arp_fallback') return 'OS ARP Fallback'
  return 'Unknown'
}

function sourceLabel(source: ScanObservationResponse['discovery_source']): string {
  switch (source) {
    case 'arp':
      return 'ARP'
    case 'ping':
      return 'Ping'
    case 'self':
      return 'This Mac'
    default:
      return 'Manual'
  }
}

export function DashboardPage() {
  const queryClient = useQueryClient()
  const wasRunningRef = useRef(false)

  const healthQuery = useQuery({
    queryKey: ['health'],
    queryFn: api.getHealth,
  })

  const networkQuery = useQuery({
    queryKey: ['network-info'],
    queryFn: api.getNetworkInfo,
    retry: 1,
  })

  const scanStatusQuery = useQuery({
    queryKey: ['scan-status'],
    queryFn: api.getScanStatus,
    refetchInterval: (query) => (query.state.data?.is_running ? 1000 : false),
  })

  const latestScanQuery = useQuery({
    queryKey: ['latest-scan'],
    queryFn: api.getLatestScan,
  })

  const isRunning = scanStatusQuery.data?.is_running ?? false

  useEffect(() => {
    if (wasRunningRef.current && !isRunning) {
      const latest = scanStatusQuery.data?.latest_scan
      queryClient.invalidateQueries({ queryKey: ['latest-scan'] })
      if (latest?.status === 'completed') {
        toast.success(`Scan completed: ${latest.devices_discovered} device(s) discovered`)
      } else if (latest?.status === 'failed') {
        toast.error(latest.error_message || 'Network scan failed')
      }
    }
    wasRunningRef.current = isRunning
  }, [isRunning, scanStatusQuery.data?.latest_scan, queryClient])

  const scanMutation = useMutation({
    mutationFn: () => api.triggerScan(),
    onSuccess: () => {
      toast.info('Local network scan started')
      queryClient.invalidateQueries({ queryKey: ['scan-status'] })
    },
    onError: (err) => {
      const message = err instanceof ApiError ? err.message : 'Unable to start scan.'
      toast.error(message)
    },
  })

  const observations = latestScanQuery.data?.observations ?? []
  const latestCompletedScan = latestScanQuery.data?.scan ?? null
  const latestAnyScan = scanStatusQuery.data?.latest_scan ?? null

  const totalDiscovered = latestCompletedScan ? observations.length : null
  const onlineCount = latestCompletedScan
    ? observations.filter((o) => o.status === 'online').length
    : null
  const offlineCount = latestCompletedScan
    ? observations.filter((o) => o.status === 'offline').length
    : null
  const knownCount = latestCompletedScan
    ? observations.filter((o) => o.is_known).length
    : null
  const unknownCount = latestCompletedScan
    ? observations.filter((o) => !o.is_known).length
    : null

  const network = networkQuery.data
  const warnings = network?.capabilities.warnings ?? []

  return (
    <div className="space-y-6">
      {/* Header action strip */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight">Network Overview</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Live local interface diagnostics and Layer-2 device discovery on your authorized subnet.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="icon"
            onClick={() => {
              networkQuery.refetch()
              scanStatusQuery.refetch()
              latestScanQuery.refetch()
            }}
            aria-label="Refresh network diagnostics"
            title="Refresh network diagnostics"
          >
            <RefreshCw className="h-4 w-4" />
          </Button>
          <Button
            onClick={() => scanMutation.mutate()}
            disabled={isRunning || scanMutation.isPending || networkQuery.isError}
          >
            {isRunning || scanMutation.isPending ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Scanning…
              </>
            ) : (
              <>
                <Radar className="h-4 w-4" />
                Scan Network
              </>
            )}
          </Button>
        </div>
      </div>

      {/* Capability / privacy warnings */}
      {warnings.length > 0 && (
        <div
          role="status"
          className="flex items-start gap-3 rounded-lg border border-status-unknown/30 bg-status-unknown/10 px-4 py-3 text-sm"
        >
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-status-unknown" />
          <div className="space-y-1 text-xs leading-relaxed text-foreground/90">
            {warnings.map((warning) => (
              <p key={warning}>{warning}</p>
            ))}
          </div>
        </div>
      )}

      {/* Last scan failure banner */}
      {!isRunning && latestAnyScan?.status === 'failed' && latestAnyScan.error_message && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>Last scan failed: {latestAnyScan.error_message}</span>
        </div>
      )}

      {/* Network overview + backend status */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-4">
            <div>
              <CardTitle>Local Network</CardTitle>
              <CardDescription className="mt-1">
                {network
                  ? `Discovery method: ${formatMethod(network.capabilities.preferred_method)}`
                  : 'Automatically detected from active OS routing table.'}
              </CardDescription>
            </div>
            <Network className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            {networkQuery.isLoading ? (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
                {Array.from({ length: 6 }).map((_, idx) => (
                  <Skeleton key={idx} className="h-16 w-full" />
                ))}
              </div>
            ) : networkQuery.isError ? (
              <div className="rounded-lg border border-destructive/30 bg-destructive/10 p-4 text-sm text-destructive">
                {networkQuery.error instanceof Error
                  ? networkQuery.error.message
                  : 'Unable to detect local network interface.'}
              </div>
            ) : (
              <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
                <div className="rounded-lg border bg-muted/30 p-3">
                  <dt className="text-xs font-medium text-muted-foreground">Network / SSID</dt>
                  <dd className="mt-1.5 truncate text-sm font-medium">{formatSsid(network)}</dd>
                </div>
                <div className="rounded-lg border bg-muted/30 p-3">
                  <dt className="text-xs font-medium text-muted-foreground">Local IP Address</dt>
                  <dd className="mt-1.5 font-mono text-sm">{network?.local_ip ?? 'Unknown'}</dd>
                </div>
                <div className="rounded-lg border bg-muted/30 p-3">
                  <dt className="text-xs font-medium text-muted-foreground">Subnet / CIDR</dt>
                  <dd className="mt-1.5 font-mono text-sm">{network?.subnet ?? 'Unknown'}</dd>
                </div>
                <div className="rounded-lg border bg-muted/30 p-3">
                  <dt className="text-xs font-medium text-muted-foreground">Default Gateway</dt>
                  <dd className="mt-1.5 font-mono text-sm">{network?.gateway ?? 'Unknown'}</dd>
                </div>
                <div className="rounded-lg border bg-muted/30 p-3">
                  <dt className="text-xs font-medium text-muted-foreground">Active Interface</dt>
                  <dd className="mt-1.5 font-mono text-sm">
                    {network?.interface_name ?? 'Unknown'}
                  </dd>
                </div>
                <div className="rounded-lg border bg-muted/30 p-3">
                  <dt className="text-xs font-medium text-muted-foreground">Last Successful Scan</dt>
                  <dd className="mt-1.5 text-sm">
                    {formatTimestamp(latestCompletedScan?.completed_at)}
                  </dd>
                </div>
              </dl>
            )}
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
                  <span className="text-muted-foreground">BPF / Raw ARP</span>
                  <Badge variant={network?.capabilities.bpf_available ? 'online' : 'secondary'}>
                    {network?.capabilities.bpf_available ? 'Available' : 'Fallback'}
                  </Badge>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">Auto-Scan</span>
                  <Badge variant="secondary">
                    {healthQuery.data?.auto_scan_enabled ? 'Running' : 'Paused (Phase 4)'}
                  </Badge>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Device stats */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        {[
          {
            label: 'Total Discovered',
            value: totalDiscovered,
            icon: Monitor,
            caption: latestCompletedScan ? `Scan #${latestCompletedScan.id}` : 'No scans yet',
          },
          {
            label: 'Online',
            value: onlineCount,
            icon: Wifi,
            caption: latestCompletedScan ? formatMethod(latestCompletedScan.discovery_method) : 'Run a scan',
          },
          {
            label: 'Offline',
            value: offlineCount,
            icon: WifiOff,
            caption: 'Hysteresis in Phase 4',
          },
          {
            label: 'Known Devices',
            value: knownCount,
            icon: ShieldCheck,
            caption: 'Inventory UI in Phase 3',
          },
          {
            label: 'Unknown Devices',
            value: unknownCount,
            icon: ShieldAlert,
            caption: 'Pending review',
          },
        ].map(({ label, value, icon: Icon, caption }) => (
          <Card key={label}>
            <CardContent className="p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">{label}</span>
                <Icon className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="mt-3 text-2xl font-semibold tracking-tight">
                {value === null ? '—' : value}
              </p>
              <p className="mt-1 truncate text-xs text-muted-foreground">{caption}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Discovered devices table */}
      <Card>
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Discovered Devices</CardTitle>
            <CardDescription className="mt-1">
              {latestCompletedScan
                ? `Showing ${observations.length} device(s) observed on ${latestCompletedScan.subnet} at ${formatTimestamp(latestCompletedScan.completed_at)}.`
                : 'No scans have run yet. Click Scan Network to discover devices on your local subnet.'}
            </CardDescription>
          </div>
          {isRunning && (
            <Badge variant="default">
              <Loader2 className="h-3 w-3 animate-spin" />
              Scan in progress…
            </Badge>
          )}
        </CardHeader>
        <CardContent>
          {latestScanQuery.isLoading ? (
            <div className="space-y-2">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : observations.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed py-12 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-full bg-muted text-muted-foreground">
                <HelpCircle className="h-6 w-6" />
              </div>
              <p className="mt-4 text-sm font-medium">No devices discovered yet</p>
              <p className="mt-1 max-w-md text-xs text-muted-foreground">
                Click <span className="font-medium text-foreground">Scan Network</span> above to
                probe your detected subnet and populate real Layer-2 ARP observations.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b text-xs uppercase tracking-wider text-muted-foreground">
                    <th className="py-3 pr-4 font-medium">Device / Hostname</th>
                    <th className="px-4 py-3 font-medium">IP Address</th>
                    <th className="px-4 py-3 font-medium">MAC Address</th>
                    <th className="px-4 py-3 font-medium">Manufacturer</th>
                    <th className="px-4 py-3 font-medium">Source</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="py-3 pl-4 font-medium">Classification</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {observations.map((item) => (
                    <tr key={item.id} className="transition-colors hover:bg-muted/40">
                      <td className="py-3 pr-4">
                        <div className="flex items-center gap-2">
                          <span className="font-medium">
                            {item.name || item.hostname || 'Unknown'}
                          </span>
                          {item.is_self && <Badge variant="secondary">This Mac</Badge>}
                        </div>
                        {item.name && item.hostname && (
                          <p className="text-xs text-muted-foreground">{item.hostname}</p>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-xs">
                        {item.ip_address ?? 'Unknown'}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-xs">
                        <div className="flex items-center gap-2">
                          <span>{item.mac_address ?? 'Unknown'}</span>
                          {item.is_randomized_mac && (
                            <Badge variant="outline" title="Locally administered / private MAC">
                              Private MAC
                            </Badge>
                          )}
                          {item.is_provisional && (
                            <Badge variant="outline" title="No MAC address available">
                              Provisional
                            </Badge>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-muted-foreground">
                        {item.is_randomized_mac
                          ? 'Randomized / Local MAC'
                          : (item.manufacturer ?? 'Unknown')}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <Badge variant="secondary">{sourceLabel(item.discovery_source)}</Badge>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <Badge variant={item.status === 'online' ? 'online' : 'offline'}>
                          {item.status}
                        </Badge>
                      </td>
                      <td className="whitespace-nowrap py-3 pl-4">
                        <Badge variant={item.is_known ? 'default' : 'unknown'}>
                          {item.is_known ? 'Known' : 'Unknown'}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
