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
  HelpCircle,
  Lock,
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
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-20 bg-primary/40 backdrop-blur-xs animate-in fade-in-0">
      <div
        className="w-full max-w-xl overflow-hidden rounded-xl border border-border bg-card shadow-soft-md"
        onClick={(e) => e.stopPropagation()}
      >
        <Command className="flex flex-col">
          <div className="flex items-center border-b border-border px-3">
            <Search className="mr-2 h-4 w-4 shrink-0 text-muted-foreground" />
            <Command.Input
              value={inputValue}
              onValueChange={setInputValue}
              placeholder="Jump to a page or paste a hash (SHA256, MD5, SHA1)..."
              className="flex h-12 w-full rounded-md bg-transparent py-3 text-xs outline-none placeholder:text-muted-foreground"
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

          <Command.List className="max-h-[300px] overflow-y-auto p-2 text-xs">
            <Command.Empty className="py-6 text-center text-xs text-muted-foreground">
              {validateHash(inputValue) ? (
                <div className="space-y-2">
                  <p className="text-foreground">
                    Valid {validateHash(inputValue)?.toUpperCase()} hash detected
                  </p>
                  <button
                    onClick={() => handleHashLookup(inputValue)}
                    disabled={loading}
                    className="inline-flex items-center rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-accent-foreground hover:bg-accent-hover"
                  >
                    {loading ? "Querying..." : "Lookup this hash"}
                  </button>
                </div>
              ) : (
                "No matching pages or hash patterns found."
              )}
            </Command.Empty>

            {validateHash(inputValue) && (
              <Command.Group heading="Hash Query">
                <Command.Item
                  onSelect={() => handleHashLookup(inputValue)}
                  className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 text-accent font-mono text-xs hover:bg-secondary"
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
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <ShieldCheck className="h-4 w-4 text-accent" />
                <span>Home Page</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/analyze")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <FileCode className="h-4 w-4 text-primary" />
                <span>Analyze Sample or Hash</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/history")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <History className="h-4 w-4 text-primary" />
                <span>Telemetry History</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/how-it-works")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <HelpCircle className="h-4 w-4 text-primary" />
                <span>How It Works & Methodology</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/about")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <Info className="h-4 w-4 text-primary" />
                <span>About & Limitations</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/privacy")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <Lock className="h-4 w-4 text-primary" />
                <span>Privacy & Retention</span>
              </Command.Item>
            </Command.Group>

            <Command.Group heading="Sample Reports">
              <Command.Item
                onSelect={() => {
                  router.push("/scan/scan-crit-001")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <AlertTriangle className="h-4 w-4 text-red-600" />
                <span>WannaCrypt Ransomware Sample (Critical 94/100)</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/scan/scan-med-002")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <FileCode className="h-4 w-4 text-amber-600" />
                <span>UPX Compressed Utility (Medium 52/100)</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  router.push("/scan/scan-clean-003")
                  onOpenChange(false)
                }}
                className="flex cursor-pointer items-center space-x-2 rounded-lg px-3 py-2 hover:bg-secondary"
              >
                <ShieldCheck className="h-4 w-4 text-emerald-600" />
                <span>System Architecture Document (Clean 0/100)</span>
              </Command.Item>
            </Command.Group>
          </Command.List>

          <div className="flex items-center justify-between border-t border-border px-3 py-2 text-[10px] text-muted-foreground bg-secondary/30">
            <span>Esc to close</span>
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
