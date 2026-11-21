import { Lock, EyeOff, Trash2 } from "lucide-react"

export function PrivacyNote() {
  return (
    <div className="container mx-auto px-4 max-w-4xl py-8">
      <div className="rounded-xl border border-border/50 bg-secondary/20 p-4 backdrop-blur-sm">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 text-xs text-muted-foreground">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-cyan-400 shrink-0" />
            <span>
              <strong>Zero-Execution Isolation:</strong> Uploaded files are strictly parsed in memory, never executed.
            </span>
          </div>
          <div className="flex items-center gap-2">
            <EyeOff className="h-4 w-4 text-blue-400 shrink-0" />
            <span>Hash lookups never transmit file payloads.</span>
          </div>
          <div className="flex items-center gap-2">
            <Trash2 className="h-4 w-4 text-emerald-400 shrink-0" />
            <span>All uploads auto-deleted within 24 hours.</span>
          </div>
        </div>
      </div>
    </div>
  )
}
