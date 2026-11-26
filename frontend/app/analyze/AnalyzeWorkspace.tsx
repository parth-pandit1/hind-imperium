"use client"

import * as React from "react"
import { useRouter, useSearchParams } from "next/navigation"
import { Breadcrumbs } from "@/components/shared/Breadcrumbs"
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { formatBytes, validateHash } from "@/lib/utils"
import { api } from "@/lib/api"
import {
  UploadCloud,
  Hash,
  FileCode,
  X,
  ShieldCheck,
  ArrowRight,
  Loader2,
  Lock,
  CheckCircle2,
  AlertCircle,
  HelpCircle,
} from "lucide-react"
import { toast } from "sonner"

const MAX_SIZE_BYTES = 32 * 1024 * 1024 // 32MB

const SAMPLE_HASHES = [
  { label: "WannaCrypt (SHA256)", hash: "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa" },
  { label: "UPX Packed (SHA256)", hash: "b2d29505c87a552553b6999a093a02a904d96a788bbd6d31bb53d8e9078ab9e2" },
  { label: "Clean Doc (MD5)", hash: "5d41402abc4b2a76b9719d911017c592" },
]

export function AnalyzeWorkspace() {
  const router = useRouter()
  const searchParams = useSearchParams()
  const defaultTab = searchParams.get("tab") === "hash" ? "hash" : "upload"

  const [activeTab, setActiveTab] = React.useState(defaultTab)
  const [file, setFile] = React.useState<File | null>(null)
  const [isDragging, setIsDragging] = React.useState(false)
  const [uploading, setUploading] = React.useState(false)

  const [hashInput, setHashInput] = React.useState("")
  const [hashLoading, setHashLoading] = React.useState(false)

  const fileInputRef = React.useRef<HTMLInputElement>(null)
  const detectedAlgo = validateHash(hashInput)

  const handleFileSelect = (selected: File) => {
    if (selected.size > MAX_SIZE_BYTES) {
      toast.error(`File is ${formatBytes(selected.size)}. Maximum size is 32 MB.`)
      return
    }
    if (selected.size === 0) {
      toast.error("File is empty (0 bytes).")
      return
    }
    setFile(selected)
  }

  const handleStartUpload = async () => {
    if (!file) return
    try {
      setUploading(true)
      const { id } = await api.uploadFile(file)
      toast.success("Payload accepted. Launching analysis pipeline...")
      router.push(`/scan/${id}`)
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Upload failed"
      toast.error(msg)
      setUploading(false)
    }
  }

  const handleHashSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const clean = hashInput.trim()
    const detected = validateHash(clean)
    if (!detected) {
      toast.error("Invalid hash format. Enter a valid SHA256 (64 hex), SHA1 (40 hex), or MD5 (32 hex).")
      return
    }

    try {
      setHashLoading(true)
      const { id } = await api.lookupHash(clean)
      toast.success(`Found record for ${detected.toUpperCase()}`)
      router.push(`/scan/${id}`)
    } catch {
      toast.error("Hash lookup failed.")
    } finally {
      setHashLoading(false)
    }
  }

  return (
    <div className="container py-8 max-w-6xl space-y-6">
      <Breadcrumbs items={[{ label: "Analyze" }]} />

      <div className="border-b border-border pb-4">
        <h1 className="font-serif text-3xl font-bold text-primary">
          Analyze Sample or Query Hash
        </h1>
        <p className="text-xs text-muted-foreground mt-1">
          Perform deterministic static disassembly, YARA scans, and intelligence correlation.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Main Workspace Column */}
        <div className="lg:col-span-8 space-y-6">
          <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
            <TabsList className="bg-secondary/70 p-1 mb-4">
              <TabsTrigger value="upload" className="gap-2 text-xs">
                <UploadCloud className="h-4 w-4" />
                <span>Upload File</span>
              </TabsTrigger>
              <TabsTrigger value="hash" className="gap-2 text-xs">
                <Hash className="h-4 w-4" />
                <span>Look Up Hash</span>
              </TabsTrigger>
            </TabsList>

            {/* TAB 1: UPLOAD */}
            <TabsContent value="upload" className="space-y-4">
              {!file ? (
                <div
                  onDrop={(e) => {
                    e.preventDefault()
                    setIsDragging(false)
                    if (e.dataTransfer.files?.[0]) handleFileSelect(e.dataTransfer.files[0])
                  }}
                  onDragOver={(e) => {
                    e.preventDefault()
                    setIsDragging(true)
                  }}
                  onDragLeave={() => setIsDragging(false)}
                  onClick={() => fileInputRef.current?.click()}
                  className={`cursor-pointer rounded-2xl border-2 border-dashed p-12 text-center transition-all ${
                    isDragging
                      ? "border-accent bg-accent/5 shadow-soft"
                      : "border-border bg-card hover:border-accent/60"
                  }`}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    className="hidden"
                    onChange={(e) => {
                      if (e.target.files?.[0]) handleFileSelect(e.target.files[0])
                    }}
                  />

                  <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-secondary text-primary">
                    <UploadCloud className="h-7 w-7" />
                  </div>

                  <h3 className="font-serif text-lg font-bold text-primary">
                    Select a file to inspect
                  </h3>
                  <p className="text-xs text-muted-foreground mt-1 max-w-sm mx-auto">
                    Drag and drop your executable, script, or archive here, or browse your device (up to 32 MB).
                  </p>

                  <div className="mt-6 flex flex-wrap items-center justify-center gap-1 text-[10px] text-muted-foreground font-mono">
                    <span className="font-sans font-medium text-muted-foreground mr-1">Formats:</span>
                    {".exe, .dll, .sys, .bin, .pdf, .docx, .js, .ps1, .zip, .apk".split(", ").map((ext) => (
                      <span key={ext} className="rounded bg-secondary px-1.5 py-0.5">
                        {ext}
                      </span>
                    ))}
                  </div>
                </div>
              ) : (
                /* Selected File Card */
                <Card className="p-6 space-y-4">
                  <div className="flex items-center justify-between border-b border-border pb-4">
                    <div className="flex items-center space-x-3 min-w-0">
                      <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-primary shrink-0">
                        <FileCode className="h-6 w-6" />
                      </div>
                      <div className="min-w-0">
                        <h4 className="font-serif font-bold text-base text-primary truncate">
                          {file.name}
                        </h4>
                        <p className="font-mono text-xs text-muted-foreground">
                          {formatBytes(file.size)} • Ready for static parsing
                        </p>
                      </div>
                    </div>

                    <Button
                      variant="ghost"
                      size="icon"
                      onClick={() => setFile(null)}
                      disabled={uploading}
                      className="text-muted-foreground hover:text-red-600"
                      title="Remove file"
                    >
                      <X className="h-4 w-4" />
                    </Button>
                  </div>

                  {/* Privacy reminder */}
                  <div className="flex items-center gap-2 rounded-lg bg-background-cream p-3 text-xs text-muted-foreground border border-border">
                    <Lock className="h-4 w-4 text-accent shrink-0" />
                    <span>
                      Zero-execution guarantee: This file will only be parsed statically in isolated memory and automatically purged after 24 hours.
                    </span>
                  </div>

                  {/* Start Analysis Button */}
                  <Button
                    variant="saffron"
                    size="lg"
                    onClick={handleStartUpload}
                    disabled={uploading}
                    className="w-full gap-2 text-sm font-semibold"
                  >
                    {uploading ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" />
                        <span>Uploading & Queuing Sample...</span>
                      </>
                    ) : (
                      <>
                        <span>Start Analysis</span>
                        <ArrowRight className="h-4 w-4" />
                      </>
                    )}
                  </Button>
                </Card>
              )}
            </TabsContent>

            {/* TAB 2: HASH LOOKUP */}
            <TabsContent value="hash" className="space-y-4">
              <Card className="p-6 space-y-5">
                <div>
                  <h3 className="font-serif font-bold text-base text-primary">
                    Cryptographic Digest Lookup
                  </h3>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Query cached static telemetry and external intelligence feeds without uploading files.
                  </p>
                </div>

                <form onSubmit={handleHashSubmit} className="space-y-3">
                  <div className="relative">
                    <Input
                      value={hashInput}
                      onChange={(e) => setHashInput(e.target.value)}
                      placeholder="Paste SHA256 (64 hex), SHA1 (40 hex), or MD5 (32 hex)..."
                      className="h-11 font-mono text-xs pr-20"
                    />
                    {detectedAlgo && (
                      <span className="absolute right-3 top-1/2 -translate-y-1/2 rounded bg-emerald-50 border border-emerald-200 px-2 py-0.5 text-[10px] font-mono font-bold uppercase text-emerald-800">
                        {detectedAlgo}
                      </span>
                    )}
                  </div>

                  <Button
                    type="submit"
                    variant="saffron"
                    size="lg"
                    disabled={hashLoading || !hashInput.trim()}
                    className="w-full gap-2 text-sm font-semibold"
                  >
                    {hashLoading ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" />
                        <span>Querying Platform Database...</span>
                      </>
                    ) : (
                      <>
                        <Hash className="h-4 w-4" />
                        <span>Look Up Hash Telemetry</span>
                      </>
                    )}
                  </Button>
                </form>

                {/* Example hash chips */}
                <div className="pt-2 border-t border-border space-y-2">
                  <span className="text-[11px] font-medium text-muted-foreground">
                    Try sample hash queries:
                  </span>
                  <div className="flex flex-wrap gap-2">
                    {SAMPLE_HASHES.map((sample) => (
                      <button
                        key={sample.label}
                        type="button"
                        onClick={() => setHashInput(sample.hash)}
                        className="rounded-md border border-border bg-secondary px-2.5 py-1 text-[11px] font-mono text-foreground hover:border-accent hover:text-accent transition-colors text-left"
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                </div>
              </Card>
            </TabsContent>
          </Tabs>
        </div>

        {/* Side Panel: What happens next */}
        <div className="lg:col-span-4 space-y-6">
          <Card className="bg-background-cream border-border p-6 space-y-4">
            <h3 className="font-serif font-bold text-base text-primary flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-accent" />
              <span>What happens next</span>
            </h3>

            <ol className="space-y-3 text-xs text-muted-foreground leading-relaxed">
              <li className="flex items-start gap-2">
                <span className="font-mono font-bold text-primary shrink-0">1.</span>
                <span><strong>Ingestion & Hashing:</strong> The file is stored in temporary isolated memory and hashed (SHA256, MD5, SHA1).</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="font-mono font-bold text-primary shrink-0">2.</span>
                <span><strong>Static Disassembly:</strong> Dissects PE headers, sections, imports, Shannon entropy, printable strings, and YARA hits.</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="font-mono font-bold text-primary shrink-0">3.</span>
                <span><strong>Threat Correlation:</strong> SHA256 digest is checked against VirusTotal and MalwareBazaar (without uploading your file).</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="font-mono font-bold text-primary shrink-0">4.</span>
                <span><strong>AI Synthesis:</strong> Local Mistral 7B summarizes tactics and recommends defensive countermeasures.</span>
              </li>
            </ol>

            <div className="pt-2 border-t border-border text-[11px] text-muted-foreground space-y-1">
              <p className="flex items-center gap-1.5 font-medium text-primary">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-700" />
                <span>Privacy Guarantee</span>
              </p>
              <p>
                Lookups never transmit files externally. Uploads are strictly purged after 24 hours.
              </p>
            </div>
          </Card>
        </div>
      </div>
    </div>
  )
}
