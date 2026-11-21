"use client"

import Link from "next/link"
import { usePathname } from "next/navigation"
import { Search, Github, History, Info, ShieldCheck } from "lucide-react"
import { Logo } from "./Logo"
import { ThemeToggle } from "./ThemeToggle"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

export function Navbar({ onOpenSearch }: { onOpenSearch?: () => void }) {
  const pathname = usePathname()

  const navLinks = [
    { href: "/", label: "Scan", icon: ShieldCheck },
    { href: "/history", label: "History", icon: History },
    { href: "/about", label: "About", icon: Info },
  ]

  return (
    <header className="sticky top-0 z-40 w-full border-b border-border/60 bg-background/80 backdrop-blur-md">
      <div className="container flex h-16 items-center justify-between px-4 sm:px-8">
        <div className="flex items-center space-x-6 md:space-x-8">
          <Logo />
          <nav className="hidden items-center space-x-1 md:flex">
            {navLinks.map((link) => {
              const Icon = link.icon
              const isActive = pathname === link.href
              return (
                <Link
                  key={link.href}
                  href={link.href}
                  className={cn(
                    "flex items-center space-x-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
                    isActive
                      ? "bg-secondary text-foreground"
                      : "text-muted-foreground hover:bg-muted/50 hover:text-foreground"
                  )}
                >
                  <Icon className="h-4 w-4" />
                  <span>{link.label}</span>
                </Link>
              )
            })}
          </nav>
        </div>

        <div className="flex items-center space-x-2 sm:space-x-3">
          <Button
            variant="outline"
            size="sm"
            onClick={onOpenSearch}
            className="hidden h-9 w-44 items-center justify-between rounded-lg border-border/80 bg-background/50 px-3 text-xs text-muted-foreground hover:border-cyan-500/50 hover:text-foreground lg:flex"
            aria-label="Open command search"
          >
            <span className="flex items-center space-x-1.5">
              <Search className="h-3.5 w-3.5" />
              <span>Search hash...</span>
            </span>
            <kbd className="pointer-events-none rounded border border-border bg-muted px-1.5 py-0.5 text-[10px] font-mono font-medium text-muted-foreground">
              Ctrl K
            </kbd>
          </Button>

          <Button
            variant="ghost"
            size="icon"
            onClick={onOpenSearch}
            className="h-9 w-9 text-muted-foreground hover:text-foreground lg:hidden"
            aria-label="Search"
          >
            <Search className="h-4 w-4" />
          </Button>

          <ThemeToggle />

          <a
            href="https://github.com"
            target="_blank"
            rel="noreferrer"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-muted-foreground hover:bg-accent/10 hover:text-foreground"
            aria-label="GitHub Repository"
          >
            <Github className="h-4 w-4" />
          </a>
        </div>
      </div>
    </header>
  )
}
