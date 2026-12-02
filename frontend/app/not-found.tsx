import Link from "next/link"

export default function NotFound() {
  return (
    <div className="container mx-auto flex min-h-[60vh] max-w-md flex-col items-center justify-center px-4 text-center space-y-4">
      <h1 className="text-2xl font-bold text-slate-100">404 — Not Found</h1>
      <p className="text-xs text-slate-400">The requested route does not exist.</p>
      <Link
        href="/"
        className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-medium text-cyan-300"
      >
        Return to Console
      </Link>
    </div>
  )
}
