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
      {/* Overall Entropy Stat Card */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <Card className="bg-card/40 border-border/60">
          <CardHeader className="pb-1">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground">
              Overall Shannon Entropy
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-baseline gap-2">
              <span className="text-3xl font-extrabold font-mono text-foreground">
                {entropy.overall.toFixed(2)}
              </span>
              <span className="text-xs text-muted-foreground font-mono">/ 8.00</span>
            </div>
            <p className="text-xs text-muted-foreground mt-1">
              {isOverallHigh
                ? "Highly compressed, encrypted, or packed structure"
                : "Normal density typical of unencrypted code and data"}
            </p>
          </CardContent>
        </Card>

        <Card className="bg-card/40 border-border/60">
          <CardHeader className="pb-1">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground">
              Packing Threshold
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-extrabold font-mono text-amber-400">
              7.00+
            </div>
            <p className="text-xs text-muted-foreground mt-1">
              Shannon entropy above 7.0 indicates artificial obfuscation
            </p>
          </CardContent>
        </Card>

        <Card className="bg-card/40 border-border/60">
          <CardHeader className="pb-1">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground">
              Analyzed Sections
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-extrabold font-mono text-foreground">
              {entropy.sections.length}
            </div>
            <p className="text-xs text-muted-foreground mt-1">
              Individual memory block distributions inspected
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Recharts Bar Chart */}
      <Card className="bg-card/40 border-border/60">
        <CardHeader>
          <CardTitle className="text-base font-semibold">
            Section-by-Section Entropy Distribution
          </CardTitle>
        </CardHeader>
        <CardContent>
          {chartData.length > 0 ? (
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 20, right: 30, left: 0, bottom: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                  <XAxis
                    dataKey="name"
                    stroke="#888888"
                    fontSize={12}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    domain={[0, 8]}
                    stroke="#888888"
                    fontSize={12}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    content={({ active, payload }) => {
                      if (active && payload && payload.length) {
                        const data = payload[0].payload
                        return (
                          <div className="rounded-lg border border-border/80 bg-background/95 p-2 shadow-lg text-xs font-mono">
                            <p className="font-bold text-foreground">{data.name}</p>
                            <p className="text-cyan-400">Entropy: {data.entropy.toFixed(2)}</p>
                            <p className="text-muted-foreground">Size: {data.size} bytes</p>
                          </div>
                        )
                      }
                      return null
                    }}
                  />
                  <ReferenceLine
                    y={7.0}
                    stroke="#ef4444"
                    strokeDasharray="4 4"
                    label={{
                      value: "Packing Threshold (7.0)",
                      fill: "#ef4444",
                      fontSize: 11,
                      position: "top",
                    }}
                  />
                  <Bar dataKey="entropy" radius={[4, 4, 0, 0]}>
                    {chartData.map((entry, index) => (
                      <Cell
                        key={`cell-${index}`}
                        fill={entry.entropy >= 7.0 ? "#ef4444" : "#06b6d4"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="p-8 text-center text-xs text-muted-foreground">
              No individual sections found to graph. Overall stream entropy is {entropy.overall}.
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
