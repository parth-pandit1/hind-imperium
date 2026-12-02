import type { Metadata } from "next"
import { Inter, JetBrains_Mono } from "next/font/google"
import "./globals.css"

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-sans",
  display: "swap",
})

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  display: "swap",
})

export const metadata: Metadata = {
  title: "Hind Imperium — Threat Intelligence & Malware Triage Console",
  description:
    "Stateless threat intelligence and static malware analysis workspace powered by VirusTotal, MalwareBazaar, PE inspection, entropy, IOCs, and YARA.",
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable}`}>
      <body className="min-h-screen flex flex-col font-sans antialiased selection:bg-cyan-500/30 selection:text-cyan-100">
        <div className="soc-noise fixed inset-0 pointer-events-none z-0 print:hidden" />
        <div className="relative z-10 flex min-h-screen flex-col">{children}</div>
      </body>
    </html>
  )
}
