"use client"

import * as React from "react"
import { IocGroup } from "@/lib/types"
import { defang } from "@/lib/utils"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { CopyButton } from "@/components/shared/CopyButton"
import { Shield, Download, Search, ToggleLeft, ToggleRight } from "lucide-react"
import { toast } from "sonner"

interface IocTableProps {
  iocs: IocGroup
}

export function IocTable({ iocs }: IocTableProps) {
  const [isDefanged, setIsDefanged] = React.useState(true)
  const [search, setSearch] = React.useState("")

  const totalIocs =
    iocs.ips.length +
    iocs.domains.length +
    iocs.urls.length +
    iocs.emails.length +
    iocs.registry_keys.length +
    iocs.file_paths.length

  const handleExportCsv = () => {
    let csv = "type,ioc\n"
    iocs.ips.forEach((ip) => (csv += `ip,"${isDefanged ? defang(ip) : ip}"\n`))
    iocs.domains.forEach((d) => (csv += `domain,"${isDefanged ? defang(d) : d}"\n`))
    iocs.urls.forEach((u) => (csv += `url,"${isDefanged ? defang(u) : u}"\n`))
    iocs.emails.forEach((e) => (csv += `email,"${isDefanged ? defang(e) : e}"\n`))
    iocs.registry_keys.forEach((r) => (csv += `registry_key,"${r}"\n`))
    iocs.file_paths.forEach((p) => (csv += `file_path,"${p}"\n`))

    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" })
    const url = URL.createObjectURL(blob)
    const link = document.createElement("a")
    link.href = url
    link.download = "extracted_iocs.csv"
    link.click()
    URL.revokeObjectURL(url)
    toast.success("Exported IOCs to CSV")
  }

  const handleExportJson = () => {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(iocs, null, 2))
    const link = document.createElement("a")
    link.href = dataStr
    link.download = "extracted_iocs.json"
    link.click()
    toast.success("Exported IOCs to JSON")
  }

  const renderIocSection = (title: string, items: string[], type: string) => {
    const filtered = items.filter((item) =>
      item.toLowerCase().includes(search.toLowerCase())
    )

    if (items.length === 0) return null

    return (
      <div className="space-y-2">
        <div className="flex items-center justify-between border-b border-border pb-1">
          <h4 className="font-serif text-xs font-bold uppercase tracking-wider text-primary">
            {title} ({items.length})
          </h4>
        </div>
        <div className="rounded-lg border border-border bg-card divide-y divide-border font-mono text-xs">
          {filtered.map((item, idx) => {
            const display = isDefanged && (type === "url" || type === "ip" || type === "domain")
              ? defang(item)
              : item

            return (
              <div
                key={idx}
                className="flex items-center justify-between p-2.5 hover:bg-secondary/40 transition-colors"
              >
                <span className="text-foreground break-all select-all mr-2">{display}</span>
                <CopyButton value={display} label={title} />
              </div>
            )
          })}
        </div>
      </div>
    )
  }

  return (
    <Card>
      <CardHeader className="border-b border-border pb-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
            <Shield className="h-4 w-4 text-accent" />
            <span>Indicators of Compromise (IOCs)</span>
            <span className="text-xs text-muted-foreground font-sans font-normal">
              ({totalIocs} discovered)
            </span>
          </CardTitle>

          <div className="flex flex-wrap items-center gap-2">
            {/* Defang Toggle */}
            <Button
              variant="outline"
              size="sm"
              onClick={() => setIsDefanged(!isDefanged)}
              className="h-8 text-xs gap-1.5"
            >
              {isDefanged ? (
                <ToggleRight className="h-4 w-4 text-accent" />
              ) : (
                <ToggleLeft className="h-4 w-4 text-muted-foreground" />
              )}
              <span>{isDefanged ? "Defanged (hxxp, [.])" : "Raw URLs"}</span>
            </Button>

            {/* Export CSV */}
            <Button
              variant="outline"
              size="sm"
              onClick={handleExportCsv}
              disabled={totalIocs === 0}
              className="h-8 text-xs gap-1"
            >
              <Download className="h-3 w-3" />
              <span>CSV</span>
            </Button>

            {/* Export JSON */}
            <Button
              variant="outline"
              size="sm"
              onClick={handleExportJson}
              disabled={totalIocs === 0}
              className="h-8 text-xs gap-1"
            >
              <Download className="h-3 w-3" />
              <span>JSON</span>
            </Button>
          </div>
        </div>

        {/* Filter Input */}
        <div className="relative pt-2">
          <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground mt-1" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter IOC entries..."
            className="h-8 pl-8 text-xs w-full sm:w-72"
          />
        </div>
      </CardHeader>

      <CardContent className="pt-4 space-y-6">
        {totalIocs === 0 ? (
          <div className="py-10 text-center text-xs text-muted-foreground">
            No actionable IOCs (IPs, domains, URLs, keys) identified in this sample.
          </div>
        ) : (
          <>
            {renderIocSection("IP Addresses", iocs.ips, "ip")}
            {renderIocSection("Domains", iocs.domains, "domain")}
            {renderIocSection("URLs", iocs.urls, "url")}
            {renderIocSection("Emails", iocs.emails, "email")}
            {renderIocSection("Registry Keys", iocs.registry_keys, "reg")}
            {renderIocSection("Target File Paths", iocs.file_paths, "path")}
          </>
        )}
      </CardContent>
    </Card>
  )
}
