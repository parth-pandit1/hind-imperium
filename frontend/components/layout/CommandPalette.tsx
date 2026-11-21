"use client"

import * as React from "react"
import { useRouter } from "next/navigation"
import { Command } from "cmdk"
import {
  FileCode,
  History,
  Info,
  Search,
  ShieldCheck,
  AlertTriangle,
} from "lucide-react"
import { validateHash } from "@/lib/utils"
import { api } from "@/lib/api"
import { toast } from "sonner"

interface CommandPaletteProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function CommandPalette({ open, onOpenChange }: CommandPaletteProps) {
  const router = useRouter()
  const [inputValue, setInputValue] = React.useState("")
  const [loading, setLoading] = React.useState(false)

  // Listen to keyboard shortcut
  React.useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        onOpenChange(!open)
      }
    }
    document.addEventListener("keydown", down)
    return () => document.removeEventListener("keydown", down)
  }, [open, onOpenChange])

  const handleHashLookup = async (hash: string) => {
    const detected = validateHash(hash)
    if (!detected) {
      toast.error("Invalid hash format. Enter a valid SHA256, SHA1, or MD5.")
      return
    }

    try {
      setLoading(true)
      const { id } = await api.lookupHash(hash)
      onOpenChange(false)
      router.push(`/scan/${id}`)
    } catch {
      toast.error("Failed to query hash.")
    } finally {
      setLoading(false)
    }
  }

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-20 bg-black/70 backdrop-blur-sm animate-in fade-in-0">
      <div
        className="w-full max-w-xl overflow-hidden rounded-xl border border-border/80 bg-background/95 shadow-2xl backdrop-blur-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <Command className="flex flex-col">
          <div className="flex items-center border-b border-border/60 px-3">
            <Search className="mr-2 h-4 w-4 shrink-0 text-muted-foreground" />
            <Command.Input
              value={inputValue}
              onValueChange={setInputValue}
              placeholder="Type a command or paste a hash (SHA256, MD5, SHA1)..."
              className="flex h-12 w-full rounded-md bg-transparent py-3 text-sm outline-none placeholder:text-muted-foreground disabled:cursor-not-allowed disabled:opacity-50"
            />
            {inputValue && (
              <button
                onClick={() => setInputValue("")}
                className="text-xs text-muted-foreground hover:text-foreground"
              >
                Clear
              </button>
            )}
          </div>

          <Command.List className="max-h-[300px] overflow-y-auto p-2 text-sm">
            <Command.Empty className="py-6 text-center text-sm text-muted-foreground">
              {validateHash(inputValue) ? (
                <div className="space-y-2">
                  <p className="text-foreground">
                    Valid {validateHash(inputValue)?.toUpperCase()} hash detected
                  </p>
                  <button
                    onClick={() => handleHashLookup(inputValue)}
                    disabled={loading}
                    className="inline-flex items-center rounded-md bg-primary px-3 py-1.5 text-xs font-semibold text-primary-foreground hover:bg-primary/90"
                  >
                    {loading ? "Looking up..." : "Lookup this hash"}
                  </button>
                </div>
              ) : (
                "No results found."
              )}
            </Command.Empty>

            {validateHash(inputValue) && (
              <Command.Group heading="Hash Query">
                <Command.Item
                  onSelect={() => handleHashLookup(inputValue)}
                  className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 text-primary hover:bg-muted font-mono text-xs"
                >
                  <Search className="h-4 w-4" />
                  <span>Lookup {validateHash(inputValue)?.toUpperCase()}: {inputValue}</span>
                </Command.Item>
              </Command.Group>
            )}

            <Command.Group heading="Navigation">
              <Command.Item
                onSelect={() => {
                  router.push("/")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-muted"
              >
                <ShieldCheck className="h-4 w-4 text-cyan-400" />
                <span>New Scan / File Upload</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/history")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-muted"
              >
                <History className="h-4 w-4 text-blue-400" />
                <span>Recent Analysis History</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/about")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-muted"
              >
                <Info className="h-4 w-4 text-emerald-400" />
                <span>Threat Scoring Methodology & About</span>
              </Command.Item>
            </Command.Group>

            <Command.Group heading="Sample Scans">
              <Command.Item
                onSelect={() => {
                  router.push("/scan/scan-crit-001")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-muted"
              >
                <AlertTriangle className="h-4 w-4 text-red-500" />
                <span>WannaCrypt Ransomware Sample (Critical)</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/scan/scan-med-002")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-muted"
              >
                <FileCode className="h-4 w-4 text-amber-500" />
                <span>UPX Packed Utility (Medium)</span>
              </Command.Item>
            </Command.Group>
          </Command.List>

          <div className="flex items-center justify-between border-t border-border/40 px-3 py-2 text-[11px] text-muted-foreground">
            <span>Press Esc to close</span>
            <span>Navigate with ↑ ↓ and Enter</span>
          </div>
        </Command>
      </div>
      <div
        className="fixed inset-0 -z-10"
        onClick={() => onOpenChange(false)}
      />
    </div>
  )
}
