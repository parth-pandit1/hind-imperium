import type { Metadata } from "next"
import { HistoryClient } from "./HistoryClient"

export const metadata: Metadata = {
  title: "Telemetry & Analysis History — Hind Imperium",
  description:
    "Explore historical malware analysis reports, threat score distributions, and inspection telemetry.",
}

export default function HistoryPage() {
  return <HistoryClient />
}
