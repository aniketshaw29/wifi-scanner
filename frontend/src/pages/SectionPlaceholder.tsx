import { Clock, type LucideIcon } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'

interface SectionPlaceholderProps {
  title: string
  description: string
  phase: number
  icon: LucideIcon
  plannedItems: string[]
}

export function SectionPlaceholder({
  title,
  description,
  phase,
  icon: Icon,
  plannedItems,
}: SectionPlaceholderProps) {
  return (
    <div className="space-y-6">
      <div>
        <div className="flex items-center gap-3">
          <h2 className="text-2xl font-semibold tracking-tight">{title}</h2>
          <Badge variant="secondary">
            <Clock className="h-3 w-3" />
            Phase {phase}
          </Badge>
        </div>
        <p className="mt-1 text-sm text-muted-foreground">{description}</p>
      </div>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <Icon className="h-5 w-5" />
            </div>
            <div>
              <CardTitle>Scheduled for Phase {phase}</CardTitle>
              <CardDescription className="mt-1">
                Navigation and routing are wired. No mock data is shown before the backing API is
                implemented.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <ul className="space-y-2 text-sm text-muted-foreground">
            {plannedItems.map((item) => (
              <li key={item} className="flex items-start gap-2">
                <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-primary/70" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  )
}
