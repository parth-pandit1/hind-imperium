"use client"

import * as React from "react"
import { AlertCircle, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"

export default function ErrorBoundary({
  error,
  reset,
}: {
  error: Error & { digest?: string }
  reset: () => void
}) {
  React.useEffect(() => {
    console.error("Route error boundary captured:", error)
  }, [error])

  return (
    <div className="container mx-auto flex min-h-[65vh] max-w-md flex-col items-center justify-center px-4 text-center space-y-4">
      <div className="flex h-16 w-16 items-center justify-center rounded-2xl bg-red-50 text-red-700 border border-red-200 shadow-soft">
        <AlertCircle className="h-8 w-8 text-red-600" />
      </div>
      <h2 className="font-serif text-2xl font-bold tracking-tight text-primary">
        Platform Exception Encountered
      </h2>
      <p className="text-xs text-muted-foreground leading-relaxed">
        {error.message || "An unexpected error occurred while rendering this interface."}
      </p>
      <Button onClick={() => reset()} variant="outline" className="text-xs gap-1.5">
        <RefreshCw className="h-3.5 w-3.5" />
        <span>Try Again</span>
      </Button>
    </div>
  )
}
