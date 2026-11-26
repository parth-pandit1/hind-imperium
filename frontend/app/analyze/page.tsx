import * as React from "react"
import type { Metadata } from "next"
import { AnalyzeWorkspace } from "./AnalyzeWorkspace"

export const metadata: Metadata = {
  title: "Analyze Sample or Query Hash — Hind Imperium",
  description:
    "Upload suspicious executable, script, or document payloads (up to 32 MB) or query SHA256/MD5/SHA1 cryptographic digests.",
}

export default function AnalyzePage() {
  return (
    <React.Suspense
      fallback={
        <div className="container py-24 text-center text-xs text-muted-foreground font-mono">
          Loading ingestion workspace...
        </div>
      }
    >
      <AnalyzeWorkspace />
    </React.Suspense>
  )
}
