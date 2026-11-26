"use client"

import * as React from "react"
import { useRouter } from "next/navigation"
import { UploadCloud, Hash, ArrowRight, Loader2 } from "lucide-react"
import { formatBytes, validateHash } from "@/lib/utils"
import { api } from "@/lib/api"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Card, CardContent } from "@/components/ui/card"
import { toast } from "sonner"

export function QuickAnalyze() {
  const router = useRouter()
  const [isDragging, setIsDragging] = React.useState(false)
  const [uploading, setUploading] = React.useState(false)
  const [hashInput, setHashInput] = React.useState("")
  const [hashLoading, setHashLoading] = React.useState(false)
  const fileInputRef = React.useRef<HTMLInputElement>(null)

  const handleFileUpload = async (file: File) => {
    if (file.size > 32 * 1024 * 1024) {
      toast.error(`File is ${formatBytes(file.size)}. Limit is 32 MB.`)
      return
    }
    try {
      setUploading(true)
      const { id } = await api.uploadFile(file)
      router.push(`/scan/${id}`)
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Upload failed"
      toast.error(msg)
      setUploading(false)
    }
  }

  const handleHashLookup = async (e: React.FormEvent) => {
    e.preventDefault()
    const clean = hashInput.trim()
    const detected = validateHash(clean)
    if (!detected) {
      toast.error("Please enter a valid SHA256, SHA1, or MD5 hash.")
      return
    }

    try {
      setHashLoading(true)
      const { id } = await api.lookupHash(clean)
      router.push(`/scan/${id}`)
    } catch {
      toast.error("Hash query failed.")
    } finally {
      setHashLoading(false)
    }
  }

  return (
    <section className="py-16 bg-background border-b border-border">
      <div className="container max-w-4xl space-y-8 text-center">
        <div>
          <h2 className="font-serif text-3xl font-bold text-primary">
            Quick Ingestion Workspace
          </h2>
          <p className="text-sm text-muted-foreground mt-2 max-w-lg mx-auto">
            Drop a binary sample or paste a cryptographic digest for instant static assessment.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-left">
          {/* Quick Dropzone */}
          <Card
            onDrop={(e) => {
              e.preventDefault()
              setIsDragging(false)
              if (e.dataTransfer.files?.[0]) handleFileUpload(e.dataTransfer.files[0])
            }}
            onDragOver={(e) => {
              e.preventDefault()
              setIsDragging(true)
            }}
            onDragLeave={() => setIsDragging(false)}
            onClick={() => !uploading && fileInputRef.current?.click()}
            className={`cursor-pointer border-dashed p-6 flex flex-col justify-between transition-all ${
              isDragging ? "border-accent bg-accent/5" : "border-border hover:border-accent/60"
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.[0]) handleFileUpload(e.target.files[0])
              }}
            />

            <div className="space-y-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-secondary text-primary">
                {uploading ? <Loader2 className="h-5 w-5 animate-spin" /> : <UploadCloud className="h-5 w-5" />}
              </div>
              <h3 className="font-serif font-bold text-base text-primary">Upload File Sample</h3>
              <p className="text-xs text-muted-foreground leading-relaxed">
                PE, DLL, scripts, documents, archives (max 32 MB). Never executed.
              </p>
            </div>

            <div className="pt-4 flex items-center justify-between text-xs font-semibold text-accent">
              <span>{uploading ? "Ingesting sample..." : "Click or drop file"}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </div>
          </Card>

          {/* Quick Hash Search */}
          <Card className="p-6 flex flex-col justify-between">
            <div className="space-y-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-secondary text-primary">
                <Hash className="h-5 w-5" />
              </div>
              <h3 className="font-serif font-bold text-base text-primary">Look Up Hash</h3>
              <p className="text-xs text-muted-foreground leading-relaxed">
                Check telemetry for SHA256, SHA1, or MD5 without transmitting files.
              </p>
            </div>

            <form onSubmit={handleHashLookup} className="pt-4 space-y-2">
              <div className="flex gap-2">
                <Input
                  value={hashInput}
                  onChange={(e) => setHashInput(e.target.value)}
                  placeholder="Paste SHA256 / MD5 hash..."
                  className="h-9 text-xs font-mono"
                />
                <Button type="submit" variant="saffron" size="sm" disabled={hashLoading || !hashInput.trim()}>
                  {hashLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : "Search"}
                </Button>
              </div>
            </form>
          </Card>
        </div>
      </div>
    </section>
  )
}
