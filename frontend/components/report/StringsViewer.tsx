"use client"

import * as React from "react"
import { ExtractedString } from "@/lib/types"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Button } from "@/components/ui/button"
import { CopyButton } from "@/components/shared/CopyButton"
import { Search, Filter, Terminal } from "lucide-react"

interface StringsViewerProps {
  strings: ExtractedString[]
}

export function StringsViewer({ strings }: StringsViewerProps) {
  const [searchTerm, setSearchTerm] = React.useState("")
  const [useRegex, setUseRegex] = React.useState(false)
  const [selectedTag, setSelectedTag] = React.useState<string>("all")

  // Gather unique tags
  const allTags = React.useMemo(() => {
    const set = new Set<string>()
    strings.forEach((s) => s.tags?.forEach((t) => set.add(t)))
    return Array.from(set)
  }, [strings])

  // Filter strings
  const filtered = React.useMemo(() => {
    return strings.filter((s) => {
      if (selectedTag !== "all" && !s.tags?.includes(selectedTag)) {
        return false
      }
      if (!searchTerm) return true
      if (useRegex) {
        try {
          const re = new RegExp(searchTerm, "i")
          return re.test(s.value)
        } catch {
          return false
        }
      } else {
        return s.value.toLowerCase().includes(searchTerm.toLowerCase())
      }
    })
  }, [strings, searchTerm, useRegex, selectedTag])

  return (
    <Card className="border-border shadow-soft">
      <CardHeader className="border-b border-border pb-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
            <Terminal className="h-4 w-4 text-accent" />
            <span>Extracted ASCII & Unicode Strings</span>
            <span className="text-xs text-muted-foreground font-sans font-normal">
              ({filtered.length} of {strings.length} matches)
            </span>
          </CardTitle>

          {/* Search Controls */}
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
              <Input
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search strings..."
                className="h-8 pl-8 text-xs w-48 sm:w-56"
              />
            </div>

            <Button
              variant={useRegex ? "default" : "outline"}
              size="sm"
              onClick={() => setUseRegex(!useRegex)}
              className="h-8 text-xs font-mono px-2"
              title="Toggle Regex matching"
            >
              .*
            </Button>
          </div>
        </div>

        {/* Tag pills */}
        {allTags.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-3">
            <span className="text-[11px] text-muted-foreground flex items-center gap-1 mr-1">
              <Filter className="h-3 w-3" />
              Tags:
            </span>
            <button
              onClick={() => setSelectedTag("all")}
              className={`rounded px-2 py-0.5 text-[11px] font-mono transition-colors ${
                selectedTag === "all"
                  ? "bg-accent/15 text-accent font-semibold border border-accent/30"
                  : "bg-secondary text-muted-foreground hover:text-foreground"
              }`}
            >
              all
            </button>
            {allTags.map((tag) => (
              <button
                key={tag}
                onClick={() => setSelectedTag(tag)}
                className={`rounded px-2 py-0.5 text-[11px] font-mono transition-colors ${
                  selectedTag === tag
                    ? "bg-accent/15 text-accent font-semibold border border-accent/30"
                    : "bg-secondary text-muted-foreground hover:text-foreground"
                }`}
              >
                #{tag}
              </button>
            ))}
          </div>
        )}
      </CardHeader>

      <CardContent className="pt-4">
        <div className="max-h-[460px] overflow-y-auto rounded-lg border border-border bg-background-cream p-2 font-mono text-xs">
          {filtered.length === 0 ? (
            <div className="py-12 text-center text-muted-foreground">
              No matching strings found.
            </div>
          ) : (
            <div className="divide-y divide-border">
              {filtered.map((s, idx) => (
                <div
                  key={idx}
                  className="flex items-center justify-between py-2 px-2 hover:bg-card transition-colors group rounded"
                >
                  <div className="flex items-center space-x-3 min-w-0 pr-2">
                    <span className="text-[10px] text-muted-foreground/60 shrink-0 w-8">
                      {idx + 1}
                    </span>
                    <span className="text-foreground break-all select-all font-mono">{s.value}</span>
                  </div>

                  <div className="flex items-center space-x-2 shrink-0">
                    {s.tags?.map((t) => (
                      <span
                        key={t}
                        className="rounded bg-accent/10 px-1.5 py-0.2 text-[9px] text-accent font-semibold"
                      >
                        {t}
                      </span>
                    ))}
                    <span className="text-[10px] text-muted-foreground">{s.encoding}</span>
                    <CopyButton value={s.value} label="String" />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  )
}
