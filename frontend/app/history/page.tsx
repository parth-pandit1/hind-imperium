"use client"

import * as React from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { Scan, SeverityLevel } from "@/lib/types"
import { formatBytes, formatDate, truncate } from "@/lib/utils"
import { SeverityBadge } from "@/components/shared/SeverityBadge"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Button } from "@/components/ui/button"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
} from "recharts"
import { History, Search, Filter, ArrowUpDown } from "lucide-react"

export default function HistoryPage() {
  const [search, setSearch] = React.useState("")
  const [selectedSeverity, setSelectedSeverity] = React.useState<SeverityLevel | "all">("all")
  const [sortField, setSortField] = React.useState<"date" | "score" | "size">("date")
  const [sortAsc, setSortAsc] = React.useState(false)

  const { data, isLoading } = useQuery({
    queryKey: ["all-scans", selectedSeverity],
    queryFn: () => api.listScans({ severity: selectedSeverity }),
  })

  const scans = React.useMemo(() => data?.items || [], [data?.items])

  // Filter & sort
  const filteredScans = React.useMemo(() => {
    return scans
      .filter((s) => {
        if (!search) return true
        const q = search.toLowerCase()
        return (
          s.filename.toLowerCase().includes(q) ||
          s.sha256.toLowerCase().includes(q) ||
          s.md5.toLowerCase().includes(q)
        )
      })
      .sort((a, b) => {
        let diff = 0
        if (sortField === "date") {
          diff = new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
        } else if (sortField === "score") {
          diff = b.score.value - a.score.value
        } else if (sortField === "size") {
          diff = b.size - a.size
        }
        return sortAsc ? -diff : diff
      })
  }, [scans, search, sortField, sortAsc])

  // Chart data: Severity breakdown
  const severityCounts = React.useMemo(() => {
    const counts: Record<string, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      clean: 0,
    }
    scans.forEach((s) => {
      counts[s.score.severity] = (counts[s.score.severity] || 0) + 1
    })
    return [
      { name: "Critical", value: counts.critical, color: "#ef4444" },
      { name: "High", value: counts.high, color: "#f97316" },
      { name: "Medium", value: counts.medium, color: "#f59e0b" },
      { name: "Low", value: counts.low, color: "#3b82f6" },
      { name: "Clean", value: counts.clean, color: "#10b981" },
    ].filter((item) => item.value > 0)
  }, [scans])

  // Mock timeline chart: scans over time
  const timelineData = [
    { day: "Mon", scans: 12 },
    { day: "Tue", scans: 19 },
    { day: "Wed", scans: 15 },
    { day: "Thu", scans: 27 },
    { day: "Fri", scans: 34 },
    { day: "Sat", scans: 18 },
    { day: "Sun", scans: 22 },
  ]

  const toggleSort = (field: "date" | "score" | "size") => {
    if (sortField === field) {
      setSortAsc(!sortAsc)
    } else {
      setSortField(field)
      setSortAsc(false)
    }
  }

  return (
    <div className="container mx-auto px-4 py-8 max-w-7xl space-y-6">
      {/* Title */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight flex items-center gap-2">
            <History className="h-7 w-7 text-cyan-400" />
            <span>Telemetry & Scan History</span>
          </h1>
          <p className="text-xs sm:text-sm text-muted-foreground mt-1">
            Historical binary assessments, severity distributions, and telemetry logs
          </p>
        </div>
      </div>

      {/* Analytics Charts */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-6">
        <Card className="md:col-span-8 bg-card/40 border-border/60">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground">
              Weekly Ingestion Volume
            </CardTitle>
          </CardHeader>
          <CardContent className="h-48 pt-2">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={timelineData}>
                <XAxis dataKey="day" stroke="#888888" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis stroke="#888888" fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip
                  content={({ active, payload }) => {
                    if (active && payload && payload.length) {
                      return (
                        <div className="rounded border border-border bg-background p-2 text-xs shadow-md">
                          <p className="font-bold">{payload[0].payload.day}</p>
                          <p className="text-cyan-400">{payload[0].value} scans analyzed</p>
                        </div>
                      )
                    }
                    return null
                  }}
                />
                <Bar dataKey="scans" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className="md:col-span-4 bg-card/40 border-border/60">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground">
              Threat Severity Distribution
            </CardTitle>
          </CardHeader>
          <CardContent className="h-48 pt-2 flex items-center justify-center">
            {severityCounts.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityCounts}
                    innerRadius={45}
                    outerRadius={65}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {severityCounts.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <span className="text-xs text-muted-foreground">No data available</span>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by file name or SHA256 / MD5..."
            className="h-9 pl-9 text-xs"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-muted-foreground flex items-center gap-1 mr-1">
            <Filter className="h-3 w-3" />
            Filter:
          </span>
          {(["all", "critical", "high", "medium", "low", "clean"] as const).map((sev) => (
            <Button
              key={sev}
              variant={selectedSeverity === sev ? "default" : "outline"}
              size="sm"
              onClick={() => setSelectedSeverity(sev)}
              className="h-8 text-xs capitalize"
            >
              {sev}
            </Button>
          ))}
        </div>
      </div>

      {/* Scans Table */}
      <Card className="bg-card/40 border-border/60 overflow-hidden">
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>File Name / Digest</TableHead>
                <TableHead>
                  <button
                    onClick={() => toggleSort("score")}
                    className="flex items-center gap-1 hover:text-foreground"
                  >
                    <span>Threat Score</span>
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>
                  <button
                    onClick={() => toggleSort("size")}
                    className="flex items-center gap-1 hover:text-foreground"
                  >
                    <span>Size</span>
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </TableHead>
                <TableHead className="text-right">
                  <button
                    onClick={() => toggleSort("date")}
                    className="flex items-center gap-1 ml-auto hover:text-foreground"
                  >
                    <span>Analyzed Date</span>
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {isLoading ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-12 text-center text-xs text-muted-foreground">
                    Querying records...
                  </TableCell>
                </TableRow>
              ) : filteredScans.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-12 text-center text-xs text-muted-foreground">
                    No matching scan telemetry records found.
                  </TableCell>
                </TableRow>
              ) : (
                filteredScans.map((scan) => (
                  <TableRow
                    key={scan.id}
                    className="cursor-pointer transition-colors hover:bg-muted/40"
                    onClick={() => window.location.assign(`/scan/${scan.id}`)}
                  >
                    <TableCell>
                      <div>
                        <Link
                          href={`/scan/${scan.id}`}
                          className="font-medium text-sm text-foreground hover:text-cyan-400"
                        >
                          {scan.filename}
                        </Link>
                        <p className="font-mono text-xs text-muted-foreground">
                          {truncate(scan.sha256, 24)}
                        </p>
                      </div>
                    </TableCell>
                    <TableCell>
                      <span className="font-mono text-sm font-bold text-foreground">
                        {scan.score.value}/100
                      </span>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={scan.score.severity} />
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {formatBytes(scan.size)}
                    </TableCell>
                    <TableCell className="text-right text-xs text-muted-foreground">
                      {formatDate(scan.created_at)}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  )
}
