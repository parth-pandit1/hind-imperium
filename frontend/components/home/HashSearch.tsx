"use client"

import * as React from "react"
import { useRouter } from "next/navigation"
import { Search, Hash, Loader2 } from "lucide-react"
import { validateHash } from "@/lib/utils"
import { api } from "@/lib/api"
import { Input } from "@/components/ui/input"
import { Button } from "@/components/ui/button"
import { toast } from "sonner"

export function HashSearch() {
  const router = useRouter()
  const [hashInput, setHashInput] = React.useState("")
  const [loading, setLoading] = React.useState(false)

  const detectedAlgo = validateHash(hashInput)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!hashInput.trim()) return

    if (!detectedAlgo) {
      toast.error("Invalid hash format. Enter a valid SHA256 (64 hex), SHA1 (40 hex), or MD5 (32 hex).")
      return
    }

    try {
      setLoading(true)
      const { id } = await api.lookupHash(hashInput.trim())
      toast.success(`Found record for ${detectedAlgo.toUpperCase()}`)
      router.push(`/scan/${id}`)
    } catch {
      toast.error("Failed to query hash record.")
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="w-full max-w-3xl mx-auto mt-4">
      <form onSubmit={handleSubmit} className="relative flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
          <Input
            value={hashInput}
            onChange={(e) => setHashInput(e.target.value)}
            placeholder="Search by SHA256, SHA1, or MD5 hash..."
            className="h-12 pl-10 pr-24 font-mono text-xs md:text-sm bg-card/60 border-border/80 rounded-xl focus-visible:ring-cyan-500"
          />
          {detectedAlgo && (
            <span className="absolute right-3 top-1/2 -translate-y-1/2 rounded bg-cyan-500/10 px-2 py-0.5 text-[10px] font-mono font-bold uppercase text-cyan-400 border border-cyan-500/30">
              {detectedAlgo}
            </span>
          )}
        </div>
        <Button
          type="submit"
          disabled={loading || !hashInput.trim()}
          className="h-12 px-5 rounded-xl bg-primary hover:bg-primary/90 text-primary-foreground font-semibold"
        >
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <span className="flex items-center gap-1.5">
              <Hash className="h-4 w-4" />
              <span>Lookup</span>
            </span>
          )}
        </Button>
      </form>
    </div>
  )
}
