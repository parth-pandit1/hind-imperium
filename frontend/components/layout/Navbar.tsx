"use client"

import * as React from "react"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { Logo } from "./Logo"
import { Button } from "@/components/ui/button"
import { Search, Menu, X, ArrowUpRight } from "lucide-react"
import { cn } from "@/lib/utils"

export function Navbar({ onOpenSearch }: { onOpenSearch?: () => void }) {
  const pathname = usePathname()
  const [mobileMenuOpen, setMobileMenuOpen] = React.useState(false)

  const navLinks = [
    { href: "/analyze", label: "Analyze" },
    { href: "/history", label: "History" },
    { href: "/how-it-works", label: "How It Works" },
    { href: "/about", label: "About" },
  ]

  return (
    <header className="sticky top-0 z-40 w-full border-b border-border bg-background/95 backdrop-blur-md">
      <div className="container flex h-16 items-center justify-between">
        <div className="flex items-center space-x-8">
          <Logo />
          <nav className="hidden items-center space-x-1 md:flex">
            {navLinks.map((link) => {
              const isActive = pathname === link.href
              return (
                <Link
                  key={link.href}
                  href={link.href}
                  className={cn(
                    "rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
                    isActive
                      ? "bg-secondary text-primary font-semibold"
                      : "text-muted-foreground hover:bg-secondary/60 hover:text-foreground"
                  )}
                >
                  {link.label}
                </Link>
              )
            })}
          </nav>
        </div>

        <div className="flex items-center space-x-3">
          {/* Quick Hash Search Trigger (Cmd+K) */}
          <Button
            variant="outline"
            size="sm"
            onClick={onOpenSearch}
            className="hidden h-9 w-48 items-center justify-between border-border bg-card px-3 text-xs text-muted-foreground hover:border-accent/40 hover:text-foreground md:flex"
            aria-label="Open command search"
          >
            <span className="flex items-center space-x-1.5">
              <Search className="h-3.5 w-3.5" />
              <span>Search hash...</span>
            </span>
            <kbd className="pointer-events-none rounded border border-border bg-secondary px-1.5 py-0.5 text-[10px] font-mono font-medium text-muted-foreground">
              Ctrl K
            </kbd>
          </Button>

          <Button
            variant="ghost"
            size="icon"
            onClick={onOpenSearch}
            className="h-9 w-9 text-muted-foreground hover:text-foreground md:hidden"
            aria-label="Search"
          >
            <Search className="h-4 w-4" />
          </Button>

          {/* Prominent Saffron CTA Button */}
          <Button
            asChild
            variant="saffron"
            size="sm"
            className="hidden sm:inline-flex gap-1"
          >
            <Link href="/analyze">
              <span>Analyze a file</span>
              <ArrowUpRight className="h-3.5 w-3.5 opacity-80" />
            </Link>
          </Button>

          {/* Mobile menu button */}
          <button
            type="button"
            onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-card p-1 text-muted-foreground hover:text-foreground md:hidden"
            aria-label="Toggle menu"
            aria-expanded={mobileMenuOpen}
          >
            {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Mobile Menu Dropdown */}
      {mobileMenuOpen && (
        <div className="border-b border-border bg-card p-4 md:hidden animate-in slide-in-from-top-2">
          <nav className="flex flex-col space-y-2">
            {navLinks.map((link) => (
              <Link
                key={link.href}
                href={link.href}
                onClick={() => setMobileMenuOpen(false)}
                className={cn(
                  "rounded-md px-3 py-2 text-sm font-medium",
                  pathname === link.href
                    ? "bg-secondary text-primary font-bold"
                    : "text-muted-foreground hover:bg-secondary/60 hover:text-foreground"
                )}
              >
                {link.label}
              </Link>
            ))}
            <div className="pt-2">
              <Button asChild variant="saffron" size="default" className="w-full">
                <Link href="/analyze" onClick={() => setMobileMenuOpen(false)}>
                  Analyze a file
                </Link>
              </Button>
            </div>
          </nav>
        </div>
      )}
    </header>
  )
}
