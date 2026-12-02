"use client"

import * as React from "react"
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts"
import { EntropySection, ScoreFactor, VirusTotalIntel } from "@/lib/types"

export function VirusTotalDonut({ vt }: { vt: VirusTotalIntel }) {
  const malicious = vt.malicious ?? 0
  const suspicious = vt.suspicious ?? 0
  const harmless = vt.harmless ?? 0
  const undetected = vt.undetected ?? 0
  const total = malicious + suspicious + harmless + undetected

  const data = [
    { name: "Malicious", value: malicious, color: "#ef4444" },
    { name: "Suspicious", value: suspicious, color: "#f97316" },
    { name: "Harmless", value: harmless, color: "#22c55e" },
    { name: "Undetected", value: undetected, color: "#475569" },
  ].filter((d) => d.value > 0)

  if (data.length === 0) return null

  return (
    <div className="flex flex-col sm:flex-row items-center gap-4">
      <div className="relative h-40 w-40 shrink-0">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={data}
              innerRadius={44}
              outerRadius={64}
              paddingAngle={2}
              dataKey="value"
              isAnimationActive={false}
            >
              {data.map((entry) => (
                <Cell key={entry.name} fill={entry.color} stroke="transparent" />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: "#0f172a",
                border: "1px solid rgba(56, 189, 248, 0.3)",
                borderRadius: "8px",
                fontSize: "12px",
                color: "#f1f5f9",
              }}
            />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-lg font-bold text-slate-100 print-text-dark">
            {malicious + suspicious}/{total}
          </span>
          <span className="text-[10px] uppercase tracking-wider text-slate-400">Flagged</span>
        </div>
      </div>

      <div className="grid w-full grid-cols-2 gap-2 text-xs">
        {data.map((item) => (
          <div
            key={item.name}
            className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 px-2.5 py-1.5"
          >
            <span className="flex items-center gap-1.5 text-slate-300">
              <span
                className="h-2 w-2 rounded-full shrink-0"
                style={{ backgroundColor: item.color }}
              />
              {item.name}
            </span>
            <span className="font-mono font-semibold text-slate-100">{item.value}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

export function ScoreBreakdownChart({ factors }: { factors: ScoreFactor[] }) {
  const [selectedIdx, setSelectedIdx] = React.useState<number | null>(null)
  if (!factors || factors.length === 0) return null

  const chartData = factors.map((f, idx) => ({
    idx,
    label: f.label,
    points: f.points,
    max_points: f.max_points,
    reason: f.reason,
  }))

  const activeFactor = selectedIdx !== null ? factors[selectedIdx] : null

  return (
    <div className="space-y-3">
      <div className="h-44 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={chartData}
            layout="vertical"
            margin={{ top: 4, right: 20, left: 4, bottom: 4 }}
          >
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" horizontal={false} />
            <XAxis
              type="number"
              domain={[0, 80]}
              stroke="#94a3b8"
              fontSize={11}
              tickLine={false}
            />
            <YAxis
              type="category"
              dataKey="label"
              width={130}
              stroke="#cbd5e1"
              fontSize={11}
              tickLine={false}
            />
            <Tooltip
              cursor={{ fill: "rgba(34, 211, 238, 0.08)" }}
              content={({ active, payload }) => {
                if (!active || !payload?.length) return null
                const row = payload[0].payload as ScoreFactor
                return (
                  <div className="max-w-xs rounded-lg border border-cyan-500/30 bg-slate-950/95 p-2.5 text-xs shadow-lg">
                    <p className="font-semibold text-cyan-300">
                      {row.label} (+{row.points} pts)
                    </p>
                    <p className="mt-1 text-slate-300">{row.reason}</p>
                  </div>
                )
              }}
            />
            <Bar
              dataKey="points"
              fill="#22d3ee"
              radius={[0, 4, 4, 0]}
              isAnimationActive={false}
              onClick={(entry) => {
                if (typeof entry?.idx === "number") {
                  setSelectedIdx((prev) => (prev === entry.idx ? null : entry.idx))
                }
              }}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* Tap/keyboard accessible factor reasons */}
      <div className="flex flex-wrap gap-1.5">
        {factors.map((factor, idx) => (
          <button
            key={factor.label}
            type="button"
            onClick={() => setSelectedIdx((prev) => (prev === idx ? null : idx))}
            aria-pressed={selectedIdx === idx}
            className={`rounded-md border px-2 py-1 text-[11px] font-mono transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
              selectedIdx === idx
                ? "border-cyan-400 bg-cyan-500/15 text-cyan-200"
                : "border-slate-700/80 bg-slate-900/60 text-slate-300 hover:border-cyan-500/40"
            }`}
          >
            {factor.label}: +{factor.points}
          </button>
        ))}
      </div>

      {activeFactor && (
        <div className="rounded-lg border border-cyan-500/25 bg-slate-900/80 px-3 py-2 text-xs text-slate-200">
          <strong className="text-cyan-300">{activeFactor.label}:</strong> {activeFactor.reason}
        </div>
      )}
    </div>
  )
}

export function SectionEntropyChart({ sections }: { sections: EntropySection[] }) {
  if (!sections || sections.length === 0) return null

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={sections} margin={{ top: 18, right: 16, left: -14, bottom: 8 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
          <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} tickLine={false} />
          <YAxis domain={[0, 8]} stroke="#94a3b8" fontSize={11} tickLine={false} />
          <Tooltip
            cursor={{ fill: "rgba(34, 211, 238, 0.08)" }}
            content={({ active, payload }) => {
              if (!active || !payload?.length) return null
              const row = payload[0].payload as EntropySection
              return (
                <div className="rounded-lg border border-cyan-500/30 bg-slate-950/95 p-2 text-xs font-mono">
                  <p className="font-bold text-cyan-300">{row.name}</p>
                  <p className="text-slate-200">Entropy: {row.entropy.toFixed(2)} / 8.00</p>
                  <p className="text-slate-400">Size: {row.size.toLocaleString()} B</p>
                </div>
              )
            }}
          />
          <ReferenceLine
            y={7.0}
            stroke="#ef4444"
            strokeDasharray="4 4"
            label={{ value: "7.0 Packed", fill: "#f87171", fontSize: 10, position: "insideTopRight" }}
          />
          <Bar dataKey="entropy" radius={[4, 4, 0, 0]} isAnimationActive={false}>
            {sections.map((sec, idx) => (
              <Cell
                key={`${sec.name}-${idx}`}
                fill={sec.entropy >= 7.0 ? "#f97316" : "#22d3ee"}
              />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

const IOC_COLORS: Record<string, { label: string; color: string }> = {
  urls: { label: "URLs", color: "#22d3ee" },
  ips: { label: "IPv4", color: "#f97316" },
  domains: { label: "Domains", color: "#38bdf8" },
  registry_keys: { label: "Registry", color: "#f59e0b" },
  file_paths: { label: "Paths", color: "#a855f7" },
  emails: { label: "Emails", color: "#22c55e" },
}

export function IocPieChart({ counts }: { counts: Record<string, number> }) {
  const data = Object.entries(counts)
    .filter(([, count]) => count > 0)
    .map(([key, value]) => ({
      name: IOC_COLORS[key]?.label ?? key,
      value,
      color: IOC_COLORS[key]?.color ?? "#64748b",
    }))

  if (data.length === 0) return null

  return (
    <div className="h-44 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={data}
            innerRadius={36}
            outerRadius={58}
            paddingAngle={3}
            dataKey="value"
            isAnimationActive={false}
          >
            {data.map((entry) => (
              <Cell key={entry.name} fill={entry.color} stroke="transparent" />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              backgroundColor: "#0f172a",
              border: "1px solid rgba(56, 189, 248, 0.3)",
              borderRadius: "8px",
              fontSize: "12px",
              color: "#f1f5f9",
            }}
          />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}
