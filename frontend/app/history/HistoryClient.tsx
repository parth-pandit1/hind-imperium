"use client"

import * as React from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { SeverityLevel } from "@/lib/types"
import { formatBytes, formatDate, truncate } from "@/lib/utils"
import { SeverityBadge } from "@/components/shared/SeverityBadge"
import { Breadcrumbs } from "@/components/shared/Breadcrumbs"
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
import { History, Search, Filter, ArrowUpDown, ChevronLeft, ChevronRight, FileCode } from "lucide-react"

const ITEMS_PER_PAGE = 8

export function HistoryClient() {
  const [search, setSearch] = React.useState("")
  const [selectedSeverity, setSelectedSeverity] = React.useState<SeverityLevel | "all">("all")
  const [sortField, setSortField] = React.useState<"date" | "score" | "size">("date")
  const [sortAsc, setSortAsc] = React.useState(false)
  const [currentPage, setCurrentPage] = React.useState(1)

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

  // Pagination
  const totalPages = Math.max(1, Math.ceil(filteredScans.length / ITEMS_PER_PAGE))
  const paginatedScans = React.useMemo(() => {
    const start = (currentPage - 1) * ITEMS_PER_PAGE
    return filteredScans.slice(start, start + ITEMS_PER_PAGE)
  }, [filteredScans, currentPage])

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
      { name: "Critical", value: counts.critical, color: "#B91C1C" },
      { name: "High", value: counts.high, color: "#C2410C" },
      { name: "Medium", value: counts.medium, color: "#B45309" },
      { name: "Low", value: counts.low, color: "#1D4ED8" },
      { name: "Clean", value: counts.clean, color: "#15803D" },
    ].filter((item) => item.value > 0)
  }, [scans])

  const timelineData = [
    { day: "Mon", scans: 14 },
    { day: "Tue", scans: 22 },
    { day: "Wed", scans: 18 },
    { day: "Thu", scans: 29 },
    { day: "Fri", scans: 36 },
    { day: "Sat", scans: 19 },
    { day: "Sun", scans: 25 },
  ]

  const toggleSort = (field: "date" | "score" | "size") => {
    if (sortField === field) {
      setSortAsc(!sortAsc)
    } else {
      setSortField(field)
      setSortAsc(false)
    }
    setCurrentPage(1)
  }

  return (
    <div className="container py-8 max-w-6xl space-y-6">
      <Breadcrumbs items={[{ label: "History" }]} />

      {/* Header */}
      <div className="border-b border-border pb-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="font-serif text-3xl font-bold text-primary flex items-center gap-2">
            <History className="h-6 w-6 text-accent" />
            <span>Analysis Telemetry & History</span>
          </h1>
          <p className="text-xs text-muted-foreground mt-0.5">
            Query past static assessments, severity distributions, and payload profiles.
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs font-mono">
          <span className="rounded-md border border-border bg-card px-3 py-1 font-semibold text-primary shadow-xs">
            {scans.length} Total Records
          </span>
        </div>
      </div>

      {/* Analytics Charts */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-6">
        <Card className="md:col-span-8 p-5">
          <CardHeader className="p-0 pb-3">
            <CardTitle className="text-xs uppercase font-serif font-bold text-primary tracking-wider">
              Scans Over Time (Weekly Activity)
            </CardTitle>
          </CardHeader>
          <CardContent className="h-44 p-0 pt-2">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={timelineData}>
                <XAxis dataKey="day" stroke="#6B675F" fontSize={11} tickLine={false} axisLine={{ stroke: "#E8E4DA" }} />
                <YAxis stroke="#6B675F" fontSize={11} tickLine={false} axisLine={{ stroke: "#E8E4DA" }} />
                <Tooltip
                  content={({ active, payload }) => {
                    if (active && payload && payload.length) {
                      return (
                        <div className="rounded-md border border-border bg-card p-2 text-xs shadow-soft font-mono">
                          <p className="font-bold text-primary">{payload[0].payload.day}</p>
                          <p className="text-accent">{payload[0].value} files analyzed</p>
                        </div>
                      )
                    }
                    return null
                  }}
                />
                <Bar dataKey="scans" fill="#14213D" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className="md:col-span-4 p-5">
          <CardHeader className="p-0 pb-3">
            <CardTitle className="text-xs uppercase font-serif font-bold text-primary tracking-wider">
              Severity Distribution
            </CardTitle>
          </CardHeader>
          <CardContent className="h-44 p-0 pt-2 flex items-center justify-center">
            {severityCounts.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityCounts}
                    innerRadius={42}
                    outerRadius={62}
                    paddingAngle={3}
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
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 pt-2">
        <div className="relative flex-1 max-w-md">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => {
              setSearch(e.target.value)
              setCurrentPage(1)
            }}
            placeholder="Search by file name, SHA256, or MD5..."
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
              onClick={() => {
                setSelectedSeverity(sev)
                setCurrentPage(1)
              }}
              className="h-7 text-xs capitalize"
            >
              {sev}
            </Button>
          ))}
        </div>
      </div>

      {/* Scans Table */}
      <Card className="overflow-hidden">
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>File Name / Digest</TableHead>
                <TableHead>
                  <button
                    onClick={() => toggleSort("score")}
                    className="flex items-center gap-1 hover:text-primary"
                  >
                    <span>Threat Score</span>
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>
                  <button
                    onClick={() => toggleSort("size")}
                    className="flex items-center gap-1 hover:text-primary"
                  >
                    <span>Size</span>
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </TableHead>
                <TableHead className="text-right">
                  <button
                    onClick={() => toggleSort("date")}
                    className="flex items-center gap-1 ml-auto hover:text-primary"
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
              ) : paginatedScans.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-12 text-center text-xs text-muted-foreground">
                    No matching scan telemetry records found.
                  </TableCell>
                </TableRow>
              ) : (
                paginatedScans.map((scan) => (
                  <TableRow
                    key={scan.id}
                    className="cursor-pointer transition-colors hover:bg-secondary/40"
                    onClick={() => window.location.assign(`/scan/${scan.id}`)}
                  >
                    <TableCell>
                      <div>
                        <Link
                          href={`/scan/${scan.id}`}
                          className="font-medium text-xs sm:text-sm text-foreground hover:text-accent font-mono"
                        >
                          {scan.filename}
                        </Link>
                        <p className="font-mono text-[11px] text-muted-foreground">
                          {truncate(scan.sha256, 24)}
                        </p>
                      </div>
                    </TableCell>
                    <TableCell>
                      <span className="font-mono text-xs font-bold text-primary">
                        {scan.score.value}/100
                      </span>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={scan.score.severity} />
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {formatBytes(scan.size)}
                    </TableCell>
                    <TableCell className="text-right text-xs text-muted-foreground font-mono">
                      {formatDate(scan.created_at)}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>

          {/* Pagination Controls */}
          {totalPages > 1 && (
            <div className="flex items-center justify-between border-t border-border px-4 py-3 text-xs text-muted-foreground bg-background-cream/40">
              <span>
                Page {currentPage} of {totalPages}
              </span>
              <div className="flex items-center space-x-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  disabled={currentPage === 1}
                  className="h-7 px-2 text-xs"
                >
                  <ChevronLeft className="h-3.5 w-3.5 mr-1" />
                  <span>Previous</span>
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                  disabled={currentPage === totalPages}
                  className="h-7 px-2 text-xs"
                >
                  <span>Next</span>
                  <ChevronRight className="h-3.5 w-3.5 ml-1" />
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
