import { useState, type FormEvent, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertCircle, Lock, RefreshCw, ShieldCheck, Wifi } from 'lucide-react'

import { api, ApiError } from '@/lib/api'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

export function AuthGate({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [passcode, setPasscode] = useState('')
  const [confirmPasscode, setConfirmPasscode] = useState('')
  const [localError, setLocalError] = useState<string | null>(null)

  const statusQuery = useQuery({
    queryKey: ['auth-status'],
    queryFn: api.getAuthStatus,
    retry: 1,
  })

  const setupMutation = useMutation({
    mutationFn: (value: string) => api.setupPasscode(value),
    onSuccess: (data) => {
      setPasscode('')
      setConfirmPasscode('')
      setLocalError(null)
      queryClient.setQueryData(['auth-status'], {
        is_configured: data.is_configured,
        is_authenticated: data.is_authenticated,
      })
    },
  })

  const loginMutation = useMutation({
    mutationFn: (value: string) => api.login(value),
    onSuccess: (data) => {
      setPasscode('')
      setLocalError(null)
      queryClient.setQueryData(['auth-status'], {
        is_configured: data.is_configured,
        is_authenticated: data.is_authenticated,
      })
    },
  })

  if (statusQuery.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <div className="flex items-center gap-3 text-sm text-muted-foreground">
          <Wifi className="h-5 w-5 animate-pulse text-primary" />
          <span>Connecting to local monitoring service…</span>
        </div>
      </div>
    )
  }

  if (statusQuery.isError) {
    const errMessage =
      statusQuery.error instanceof Error ? statusQuery.error.message : 'Unable to reach backend.'
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <Card className="w-full max-w-md">
          <CardHeader>
            <div className="mb-2 flex h-10 w-10 items-center justify-center rounded-lg bg-destructive/10 text-destructive">
              <AlertCircle className="h-5 w-5" />
            </div>
            <CardTitle>Backend Service Unreachable</CardTitle>
            <CardDescription>
              Start the FastAPI backend on <code className="font-mono text-xs">127.0.0.1:8000</code>{' '}
              and retry. ({errMessage})
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Button onClick={() => statusQuery.refetch()} className="w-full">
              <RefreshCw className="h-4 w-4" />
              Retry Connection
            </Button>
          </CardContent>
        </Card>
      </div>
    )
  }

  const isConfigured = statusQuery.data?.is_configured ?? false
  const isAuthenticated = statusQuery.data?.is_authenticated ?? false

  if (isConfigured && isAuthenticated) {
    return <>{children}</>
  }

  const isPending = setupMutation.isPending || loginMutation.isPending
  const remoteError =
    (setupMutation.error instanceof ApiError && setupMutation.error.message) ||
    (loginMutation.error instanceof ApiError && loginMutation.error.message) ||
    null
  const errorMessage = localError ?? remoteError

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setLocalError(null)
    setupMutation.reset()
    loginMutation.reset()

    if (passcode.length < 8) {
      setLocalError('Passcode must be at least 8 characters long.')
      return
    }
    if (!isConfigured) {
      if (passcode !== confirmPasscode) {
        setLocalError('Passcodes do not match.')
        return
      }
      setupMutation.mutate(passcode)
      return
    }
    loginMutation.mutate(passcode)
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-background p-6">
      <Card className="w-full max-w-md border-border/80">
        <CardHeader className="space-y-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/15 text-primary">
              {isConfigured ? <Lock className="h-5 w-5" /> : <ShieldCheck className="h-5 w-5" />}
            </div>
            <div>
              <CardTitle>{isConfigured ? 'Unlock NetWatch' : 'Set Local Passcode'}</CardTitle>
              <CardDescription className="mt-1">
                {isConfigured
                  ? 'Enter your local passcode to open the network monitor.'
                  : 'Protect this local-only dashboard with an access passcode (stored hashed with scrypt).'}
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="passcode">{isConfigured ? 'Passcode' : 'New Passcode'}</Label>
              <Input
                id="passcode"
                type="password"
                autoComplete={isConfigured ? 'current-password' : 'new-password'}
                placeholder="Minimum 8 characters"
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                disabled={isPending}
                autoFocus
              />
            </div>

            {!isConfigured && (
              <div className="space-y-2">
                <Label htmlFor="confirm-passcode">Confirm Passcode</Label>
                <Input
                  id="confirm-passcode"
                  type="password"
                  autoComplete="new-password"
                  placeholder="Re-enter passcode"
                  value={confirmPasscode}
                  onChange={(e) => setConfirmPasscode(e.target.value)}
                  disabled={isPending}
                />
              </div>
            )}

            {errorMessage && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{errorMessage}</span>
              </div>
            )}

            <Button type="submit" className="w-full" disabled={isPending}>
              {isPending
                ? isConfigured
                  ? 'Unlocking…'
                  : 'Saving…'
                : isConfigured
                  ? 'Unlock Dashboard'
                  : 'Create Passcode & Continue'}
            </Button>

            <p className="text-center text-xs text-muted-foreground">
              All scan records and credentials remain strictly on this machine (<code className="font-mono">127.0.0.1</code>).
            </p>
          </form>
        </CardContent>
      </Card>
    </div>
  )
}
