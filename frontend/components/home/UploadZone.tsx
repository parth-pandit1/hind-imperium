"use client"

import * as React from "react"
import { useRouter } from "next/navigation"
import { UploadCloud, File, AlertCircle, Loader2 } from "lucide-react"
import { formatBytes } from "@/lib/utils"
import { api } from "@/lib/api"
import { toast } from "sonner"

const MAX_SIZE_BYTES = 32 * 1024 * 1024 // 32MB

const ACCEPTED_EXTENSIONS = [
  ".exe", ".dll", ".sys", ".bin", ".elf",
  ".pdf", ".doc", ".docx", ".xls", ".xlsx",
  ".js", ".vbs", ".ps1", ".bat", ".cmd",
  ".zip", ".rar", ".7z", ".tar", ".gz",
  ".apk", ".jar", ".msi", ".iso",
]

export function UploadZone() {
  const router = useRouter()
  const [isDragging, setIsDragging] = React.useState(false)
  const [uploading, setUploading] = React.useState(false)
  const [selectedFile, setSelectedFile] = React.useState<File | null>(null)
  const fileInputRef = React.useRef<HTMLInputElement>(null)

  const handleProcessFile = async (file: File) => {
    // Validate size
    if (file.size > MAX_SIZE_BYTES) {
      toast.error(`File is too large (${formatBytes(file.size)}). Maximum limit is 32 MB.`)
      return
    }

    if (file.size === 0) {
      toast.error("File is empty (0 bytes).")
      return
    }

    setSelectedFile(file)
    setUploading(true)

    try {
      const { id } = await api.uploadFile(file)
      toast.success("File uploaded. Initializing static inspection...")
      router.push(`/scan/${id}`)
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Upload failed"
      toast.error(msg)
      setUploading(false)
      setSelectedFile(null)
    }
  }

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault()
    setIsDragging(false)
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleProcessFile(e.dataTransfer.files[0])
    }
  }

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault()
    setIsDragging(true)
  }

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault()
    setIsDragging(false)
  }

  return (
    <div className="w-full max-w-3xl mx-auto">
      <div
        onDrop={handleDrop}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onClick={() => !uploading && fileInputRef.current?.click()}
        className={`group relative flex flex-col items-center justify-center rounded-2xl border-2 border-dashed p-8 md:p-12 text-center transition-all duration-300 cursor-pointer ${
          isDragging
            ? "border-cyan-400 bg-cyan-500/10 shadow-[0_0_25px_rgba(6,182,212,0.25)] scale-[1.01]"
            : "border-border/80 bg-card/60 hover:border-cyan-500/50 hover:bg-card/90 shadow-lg"
        }`}
      >
        <input
          ref={fileInputRef}
          type="file"
          className="hidden"
          onChange={(e) => {
            if (e.target.files && e.target.files.length > 0) {
              handleProcessFile(e.target.files[0])
            }
          }}
          disabled={uploading}
        />

        <div className="relative mb-4 flex h-16 w-16 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400 ring-1 ring-cyan-500/30 group-hover:scale-110 transition-transform">
          {uploading ? (
            <Loader2 className="h-8 w-8 animate-spin" />
          ) : (
            <UploadCloud className="h-8 w-8" />
          )}
        </div>

        <h3 className="text-xl font-bold text-foreground">
          {uploading
            ? `Uploading ${selectedFile?.name}...`
            : "Drag & drop suspicious file to analyze"}
        </h3>

        <p className="mt-1 text-sm text-muted-foreground max-w-md">
          {uploading
            ? "Transferring payload to isolated analysis sandbox..."
            : "Drop any executable, document, script, or compressed archive (up to 32 MB)"}
        </p>

        <div className="mt-6 flex flex-wrap items-center justify-center gap-1.5 max-w-xl text-[11px] text-muted-foreground/70">
          <span className="font-semibold text-muted-foreground mr-1">Accepted:</span>
          {ACCEPTED_EXTENSIONS.map((ext) => (
            <span
              key={ext}
              className="rounded bg-muted/60 px-1.5 py-0.5 font-mono text-muted-foreground hover:text-foreground"
            >
              {ext}
            </span>
          ))}
        </div>
      </div>
    </div>
  )
}
