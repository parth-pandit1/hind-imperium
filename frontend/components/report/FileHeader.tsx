"use client"

import { Scan } from "@/lib/types"
import { formatBytes, formatDate } from "@/lib/utils"
import { CopyButton } from "@/components/shared/CopyButton"
import { Button } from "@/components/ui/button"
import { Download, Share2, FileCode, Clock, HardDrive } from "lucide-react"
import { toast } from "sonner"

interface FileHeaderProps {
  scan: Scan
}

export function FileHeader({ scan }: FileHeaderProps) {
  const handleDownloadJson = () => {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(scan, null, 2))
    const downloadAnchor = document.createElement("a")
    downloadAnchor.setAttribute("href", dataStr)
    downloadAnchor.setAttribute("download", `hind_report_${scan.sha256.slice(0, 10)}.json`)
    document.body.appendChild(downloadAnchor)
    downloadAnchor.click()
    downloadAnchor.remove()
    toast.success("Downloaded report JSON")
  }

  const handleCopyLink = () => {
    navigator.clipboard.writeText(window.location.href)
    toast.success("Report link copied to clipboard")
  }

  return (
    <div className="sticky top-16 z-30 w-full border-b border-border/80 bg-background/90 backdrop-blur-md transition-all">
      <div className="container mx-auto px-4 py-4 space-y-3">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
          {/* File Title and Info */}
          <div className="flex items-center space-x-3 min-w-0">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
              <FileCode className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center space-x-2">
                <h1 className="text-lg md:text-xl font-bold text-foreground truncate max-w-md md:max-w-xl">
                  {scan.filename}
                </h1>
                {scan.filetype.extension_mismatch && (
                  <span className="rounded bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 text-[10px] font-semibold text-amber-400">
                    Extension Mismatch
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground mt-0.5">
                <span className="flex items-center gap-1">
                  <HardDrive className="h-3 w-3" />
                  {formatBytes(scan.size)}
                </span>
                <span className="truncate max-w-xs">{scan.filetype.detected}</span>
                <span className="flex items-center gap-1">
                  <Clock className="h-3 w-3" />
                  {formatDate(scan.created_at)}
                </span>
              </div>
            </div>
          </div>

          {/* Action buttons */}
          <div className="flex items-center space-x-2 shrink-0">
            <Button
              variant="outline"
              size="sm"
              onClick={handleCopyLink}
              className="text-xs h-8 gap-1.5"
            >
              <Share2 className="h-3.5 w-3.5" />
              <span>Share</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={handleDownloadJson}
              className="text-xs h-8 gap-1.5"
            >
              <Download className="h-3.5 w-3.5" />
              <span>JSON</span>
            </Button>
          </div>
        </div>

        {/* Hashes Row */}
        <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[11px] text-muted-foreground">
          <div className="flex items-center rounded-md bg-secondary/60 border border-border/60 px-2.5 py-1">
            <span className="text-foreground/60 mr-2 font-sans font-medium text-[10px] uppercase">SHA256:</span>
            <span className="text-foreground select-all truncate max-w-[200px] sm:max-w-md">{scan.sha256}</span>
            <CopyButton value={scan.sha256} label="SHA256" className="ml-1.5" />
          </div>

          <div className="flex items-center rounded-md bg-secondary/60 border border-border/60 px-2.5 py-1">
            <span className="text-foreground/60 mr-2 font-sans font-medium text-[10px] uppercase">MD5:</span>
            <span className="text-foreground select-all truncate max-w-[120px]">{scan.md5}</span>
            <CopyButton value={scan.md5} label="MD5" className="ml-1.5" />
          </div>

          <div className="hidden lg:flex items-center rounded-md bg-secondary/60 border border-border/60 px-2.5 py-1">
            <span className="text-foreground/60 mr-2 font-sans font-medium text-[10px] uppercase">SHA1:</span>
            <span className="text-foreground select-all truncate max-w-[140px]">{scan.sha1}</span>
            <CopyButton value={scan.sha1} label="SHA1" className="ml-1.5" />
          </div>
        </div>
      </div>
    </div>
  )
}
