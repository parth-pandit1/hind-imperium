"use client"

import { EntropyDetails } from "@/lib/types"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  ReferenceLine,
  Cell,
} from "recharts"

interface EntropyChartProps {
  entropy: EntropyDetails
}

export function EntropyChart({ entropy }: EntropyChartProps) {
  const chartData = entropy.sections.map((s) => ({
    name: s.name,
    entropy: s.entropy,
    size: s.size,
  }))

  const isOverallHigh = entropy.overall >= 7.0

  return (
    <div className="space-y-6">
      {/* Overall Entropy Stat Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <Card className="p-4 space-y-1">
          <span className="text-[11px] uppercase font-bold tracking-wider text-muted-foreground">
            Overall Shannon Entropy
          </span>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold font-mono text-primary">
              {entropy.overall.toFixed(2)}
            </span>
            <span className="text-xs text-muted-foreground font-mono">/ 8.00</span>
          </div>
          <p className="text-xs text-muted-foreground mt-1">
            {isOverallHigh
              ? "Exceeds packing threshold (indicates compression or encryption)"
              : "Standard density typical of unencrypted code and data"}
          </p>
        </Card>

        <Card className="p-4 space-y-1">
          <span className="text-[11px] uppercase font-bold tracking-wider text-muted-foreground">
            Packing / Crypter Threshold
          </span>
          <div className="text-3xl font-extrabold font-mono text-accent">
            7.00+
          </div>
          <p className="text-xs text-muted-foreground mt-1">
            Section entropy above 7.0 signifies high probability of obfuscation
          </p>
        </Card>

        <Card className="p-4 space-y-1">
          <span className="text-[11px] uppercase font-bold tracking-wider text-muted-foreground">
            Inspected Sections
          </span>
          <div className="text-3xl font-extrabold font-mono text-primary">
            {entropy.sections.length}
          </div>
          <p className="text-xs text-muted-foreground mt-1">
            Discrete PE section headers evaluated
          </p>
        </Card>
      </div>

      {/* Recharts Bar Chart */}
      <Card className="p-6">
        <div className="mb-4">
          <h4 className="font-serif text-base font-bold text-primary">
            Section-by-Section Entropy Distribution
          </h4>
          <p className="text-xs text-muted-foreground">
            Comparing section entropy against the 7.00 packing threshold
          </p>
        </div>

        {chartData.length > 0 ? (
          <div className="h-72 w-full pt-2">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 20, right: 30, left: -10, bottom: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E8E4DA" vertical={false} />
                <XAxis
                  dataKey="name"
                  stroke="#6B675F"
                  fontSize={12}
                  tickLine={false}
                  axisLine={{ stroke: "#E8E4DA" }}
                />
                <YAxis
                  domain={[0, 8]}
                  stroke="#6B675F"
                  fontSize={12}
                  tickLine={false}
                  axisLine={{ stroke: "#E8E4DA" }}
                />
                <Tooltip
                  content={({ active, payload }) => {
                    if (active && payload && payload.length) {
                      const data = payload[0].payload
                      return (
                        <div className="rounded-lg border border-border bg-card p-2.5 shadow-soft text-xs font-mono">
                          <p className="font-bold text-primary">{data.name}</p>
                          <p className="text-accent">Entropy: {data.entropy.toFixed(2)}</p>
                          <p className="text-muted-foreground">Size: {data.size.toLocaleString()} bytes</p>
                        </div>
                      )
                    }
                    return null
                  }}
                />
                <ReferenceLine
                  y={7.0}
                  stroke="#DC2626"
                  strokeDasharray="4 4"
                  label={{
                    value: "Packing Threshold (7.0)",
                    fill: "#DC2626",
                    fontSize: 11,
                    position: "top",
                  }}
                />
                <Bar dataKey="entropy" radius={[4, 4, 0, 0]}>
                  {chartData.map((entry, index) => (
                    <Cell
                      key={`cell-${index}`}
                      fill={entry.entropy >= 7.0 ? "#DC2626" : "#14213D"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="p-8 text-center text-xs text-muted-foreground">
            No discrete PE sections found. Overall stream entropy is {entropy.overall}.
          </div>
        )}
      </Card>
    </div>
  )
}
