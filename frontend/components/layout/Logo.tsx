import Link from "next/link"

export function Logo({ className }: { className?: string }) {
  return (
    <Link href="/" className={`group flex items-center space-x-2.5 ${className || ""}`}>
      {/* Editorial Crest/Shield SVG Icon */}
      <div className="relative flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-soft transition-transform duration-200 group-hover:scale-105">
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          className="h-4.5 w-4.5 text-[#FAF8F3]"
        >
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          <path d="m9 12 2 2 4-4" stroke="#E07A1F" strokeWidth="2.5" />
        </svg>
      </div>

      <div className="flex flex-col">
        <span className="font-serif text-lg font-bold tracking-tight text-primary transition-colors group-hover:text-accent">
          Hind Imperium
        </span>
        <span className="text-[9px] uppercase tracking-wider text-muted-foreground -mt-1 font-medium">
          Threat Intelligence
        </span>
      </div>
    </Link>
  )
}
