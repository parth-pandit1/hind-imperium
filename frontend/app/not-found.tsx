import Link from "next/link"
import { ShieldAlert, ArrowLeft } from "lucide-react"
import { Button } from "@/components/ui/button"

export default function NotFound() {
  return (
    <div className="container mx-auto flex min-h-[60vh] max-w-md flex-col items-center justify-center px-4 text-center">
      <div className="mb-4 flex h-16 w-16 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
        <ShieldAlert className="h-8 w-8" />
      </div>
      <h1 className="text-3xl font-extrabold tracking-tight">404 — Not Found</h1>
      <p className="mt-2 text-xs text-muted-foreground">
        The requested report, digest, or platform endpoint does not exist.
      </p>
      <Button asChild className="mt-6 text-xs gap-1.5">
        <Link href="/">
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Return to Threat Ingestion</span>
        </Link>
      </Button>
    </div>
  )
}
