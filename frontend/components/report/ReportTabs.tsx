"use client"

import * as React from "react"
import { Scan } from "@/lib/types"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { OverviewTab } from "./OverviewTab"
import { PEDetails } from "./PEDetails"
import { EntropyChart } from "./EntropyChart"
import { StringsViewer } from "./StringsViewer"
import { YaraMatches } from "./YaraMatches"
import { IocTable } from "./IocTable"
import { IntelCards } from "./IntelCards"
import { AIAnalysis } from "./AIAnalysis"
import {
  Layers,
  FileCode,
  Activity,
  Terminal,
  ShieldAlert,
  Hash,
  Globe,
  Bot,
} from "lucide-react"

interface ReportTabsProps {
  scan: Scan
}

export function ReportTabs({ scan }: ReportTabsProps) {
  const [activeTab, setActiveTab] = React.useState("overview")

  const totalIocs =
    scan.iocs.ips.length +
    scan.iocs.domains.length +
    scan.iocs.urls.length +
    scan.iocs.emails.length +
    scan.iocs.registry_keys.length +
    scan.iocs.file_paths.length

  return (
    <div className="w-full space-y-4">
      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <div className="border-b border-border pb-2 overflow-x-auto">
          <TabsList className="bg-secondary/70 p-1">
            <TabsTrigger value="overview" className="gap-1.5 text-xs">
              <Layers className="h-3.5 w-3.5" />
              <span>Overview</span>
            </TabsTrigger>

            <TabsTrigger value="pe" className="gap-1.5 text-xs">
              <FileCode className="h-3.5 w-3.5" />
              <span>PE Details</span>
            </TabsTrigger>

            <TabsTrigger value="entropy" className="gap-1.5 text-xs">
              <Activity className="h-3.5 w-3.5" />
              <span>Entropy</span>
            </TabsTrigger>

            <TabsTrigger value="strings" className="gap-1.5 text-xs">
              <Terminal className="h-3.5 w-3.5" />
              <span>Strings ({scan.strings.length})</span>
            </TabsTrigger>

            <TabsTrigger value="yara" className="gap-1.5 text-xs">
              <ShieldAlert className="h-3.5 w-3.5" />
              <span>YARA ({scan.yara.length})</span>
            </TabsTrigger>

            <TabsTrigger value="iocs" className="gap-1.5 text-xs">
              <Hash className="h-3.5 w-3.5" />
              <span>IOCs ({totalIocs})</span>
            </TabsTrigger>

            <TabsTrigger value="intel" className="gap-1.5 text-xs">
              <Globe className="h-3.5 w-3.5" />
              <span>Intelligence</span>
            </TabsTrigger>

            <TabsTrigger value="ai" className="gap-1.5 text-xs">
              <Bot className="h-3.5 w-3.5" />
              <span>AI Analysis</span>
            </TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="overview">
          <OverviewTab scan={scan} />
        </TabsContent>

        <TabsContent value="pe">
          <PEDetails pe={scan.pe} />
        </TabsContent>

        <TabsContent value="entropy">
          <EntropyChart entropy={scan.entropy} />
        </TabsContent>

        <TabsContent value="strings">
          <StringsViewer strings={scan.strings} />
        </TabsContent>

        <TabsContent value="yara">
          <YaraMatches yara={scan.yara} />
        </TabsContent>

        <TabsContent value="iocs">
          <IocTable iocs={scan.iocs} />
        </TabsContent>

        <TabsContent value="intel">
          <IntelCards intel={scan.intel} />
        </TabsContent>

        <TabsContent value="ai">
          <AIAnalysis ai={scan.ai} />
        </TabsContent>
      </Tabs>
    </div>
  )
}
