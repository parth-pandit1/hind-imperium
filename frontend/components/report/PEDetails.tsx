"use client"

import * as React from "react"
import { PeDetails as PeDetailsType } from "@/lib/types"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { ChevronDown, ChevronRight, FileCode, AlertCircle, ShieldCheck } from "lucide-react"

interface PEDetailsProps {
  pe?: PeDetailsType
}

export function PEDetails({ pe }: PEDetailsProps) {
  const [openDlls, setOpenDlls] = React.useState<Record<string, boolean>>({
    "KERNEL32.dll": true,
    "ADVAPI32.dll": true,
  })

  if (!pe || !pe.is_pe) {
    return (
      <Card className="bg-card/40 border-border/60">
        <CardContent className="flex flex-col items-center justify-center p-12 text-center text-muted-foreground space-y-2">
          <FileCode className="h-10 w-10 text-muted-foreground/40" />
          <h4 className="text-base font-semibold text-foreground">Not a PE File</h4>
          <p className="text-xs max-w-sm">
            This submitted payload is a script, document, or non-Windows binary format.
            PE header structures and DLL imports are not applicable.
          </p>
        </CardContent>
      </Card>
    )
  }

  const toggleDll = (dll: string) => {
    setOpenDlls((prev) => ({ ...prev, [dll]: !prev[dll] }))
  }

  return (
    <div className="space-y-6">
      {/* Sections Table */}
      <Card className="bg-card/40 border-border/60">
        <CardHeader>
          <CardTitle className="text-base font-semibold">PE Section Headers</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Section</TableHead>
                <TableHead>Virtual Size</TableHead>
                <TableHead>Raw Size</TableHead>
                <TableHead>Entropy</TableHead>
                <TableHead className="text-right">Packing Assessment</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pe.sections?.map((sec) => {
                const isHighEntropy = sec.entropy >= 7.0
                return (
                  <TableRow key={sec.name}>
                    <TableCell className="font-mono font-bold text-foreground">
                      {sec.name}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {sec.virtual_size.toLocaleString()} bytes
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {sec.raw_size.toLocaleString()} bytes
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2 font-mono text-xs">
                        <div className="w-16 h-1.5 rounded-full bg-secondary overflow-hidden">
                          <div
                            className={`h-full ${
                              isHighEntropy ? "bg-red-500" : "bg-cyan-500"
                            }`}
                            style={{ width: `${(sec.entropy / 8) * 100}%` }}
                          />
                        </div>
                        <span className={isHighEntropy ? "text-red-400 font-bold" : "text-foreground"}>
                          {sec.entropy.toFixed(2)}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      {isHighEntropy ? (
                        <span className="rounded bg-red-500/10 px-2 py-0.5 text-[10px] font-semibold text-red-400 border border-red-500/20">
                          Encrypted / Packed
                        </span>
                      ) : (
                        <span className="rounded bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-400">
                          Normal
                        </span>
                      )}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* Imports Grouped by DLL */}
      <Card className="bg-card/40 border-border/60">
        <CardHeader>
          <CardTitle className="text-base font-semibold">
            Imported Libraries & API Functions
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {pe.imports_by_dll && pe.imports_by_dll.length > 0 ? (
            pe.imports_by_dll.map((dllGroup) => {
              const isOpen = !!openDlls[dllGroup.dll]
              const suspiciousCount = dllGroup.functions.filter((f) => f.suspicious).length

              return (
                <Collapsible
                  key={dllGroup.dll}
                  open={isOpen}
                  onOpenChange={() => toggleDll(dllGroup.dll)}
                  className="rounded-lg border border-border/60 bg-secondary/30 overflow-hidden"
                >
                  <CollapsibleTrigger className="flex w-full items-center justify-between p-3 text-xs font-semibold hover:bg-muted/50 transition-colors">
                    <div className="flex items-center gap-2">
                      {isOpen ? (
                        <ChevronDown className="h-4 w-4 text-cyan-400" />
                      ) : (
                        <ChevronRight className="h-4 w-4 text-muted-foreground" />
                      )}
                      <span className="font-mono text-sm text-foreground">{dllGroup.dll}</span>
                      <span className="text-muted-foreground font-normal">
                        ({dllGroup.functions.length} APIs)
                      </span>
                    </div>

                    {suspiciousCount > 0 ? (
                      <span className="flex items-center gap-1 rounded bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 text-[10px] font-semibold text-amber-400">
                        <AlertCircle className="h-3 w-3" />
                        {suspiciousCount} Suspicious APIs
                      </span>
                    ) : (
                      <span className="flex items-center gap-1 text-[10px] text-emerald-400">
                        <ShieldCheck className="h-3 w-3" />
                        Standard
                      </span>
                    )}
                  </CollapsibleTrigger>

                  <CollapsibleContent className="p-3 pt-0 border-t border-border/40">
                    <div className="flex flex-wrap gap-1.5 pt-3">
                      {dllGroup.functions.map((func, fIdx) => (
                        <span
                          key={fIdx}
                          className={`font-mono text-xs px-2 py-1 rounded-md border ${
                            func.suspicious
                              ? "bg-red-500/15 border-red-500/40 text-red-300 font-semibold"
                              : "bg-muted/40 border-border/40 text-muted-foreground"
                          }`}
                        >
                          {func.name}
                        </span>
                      ))}
                    </div>
                  </CollapsibleContent>
                </Collapsible>
              )
            })
          ) : (
            <p className="text-xs text-muted-foreground">No dynamic imports found or import table stripped.</p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
