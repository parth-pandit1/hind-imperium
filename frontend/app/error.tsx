"use client"

export default function ErrorBoundary({
  error,
  reset,
}: {
  error: Error & { digest?: string }
  reset: () => void
}) {
  return (
    <div className="container mx-auto flex min-h-[60vh] max-w-md flex-col items-center justify-center px-4 text-center space-y-4">
      <h2 className="text-xl font-bold text-slate-100">Unexpected Error</h2>
      <p className="text-xs text-slate-400">{error.message || "Something went wrong."}</p>
      <button
        type="button"
        onClick={() => reset()}
        className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-medium text-cyan-300"
      >
        Try Again
      </button>
    </div>
  )
}
