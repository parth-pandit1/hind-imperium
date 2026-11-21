import Link from "next/link"
import { ShieldAlert } from "lucide-react"

export function Logo({ className }: { className?: string }) {
  return (
    <Link href="/" className={`group flex items-center space-x-2.5 ${className || ""}`}>
      <div className="relative flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 p-1.5 shadow-[0_0_15px_rgba(6,182,212,0.35)] transition-transform duration-200 group-hover:scale-105">
        <ShieldAlert className="h-full w-full text-slate-950 dark:text-slate-900" strokeWidth={2.4} />
      </div>
      <div className="flex flex-col">
        <span className="text-base font-bold tracking-tight text-foreground transition-colors group-hover:text-cyan-400">
          Hind Imperium
        </span>
        <span className="hidden text-[10px] uppercase tracking-widest text-muted-foreground sm:inline-block">
          Threat Intelligence
        </span>
      </div>
    </Link>
  )
}
