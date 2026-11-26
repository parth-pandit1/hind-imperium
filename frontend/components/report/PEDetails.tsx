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
      <Card>
        <CardContent className="flex flex-col items-center justify-center p-12 text-center text-muted-foreground space-y-2">
          <FileCode className="h-10 w-10 text-muted-foreground/40" />
          <h4 className="font-serif text-base font-bold text-primary">Not a PE File</h4>
          <p className="text-xs max-w-sm leading-relaxed">
            This submitted payload is a script, document, or non-Windows binary stream.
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
      <Card className="overflow-hidden">
        <CardHeader className="border-b border-border pb-3">
          <CardTitle className="text-base font-serif font-bold text-primary">
            PE Section Headers & Entropy
          </CardTitle>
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
                    <TableCell className="font-mono font-bold text-primary">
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
                              isHighEntropy ? "bg-red-600" : "bg-primary"
                            }`}
                            style={{ width: `${(sec.entropy / 8) * 100}%` }}
                          />
                        </div>
                        <span className={isHighEntropy ? "text-red-700 font-bold" : "text-foreground"}>
                          {sec.entropy.toFixed(2)}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      {isHighEntropy ? (
                        <span className="rounded bg-red-100 px-2 py-0.5 text-[10px] font-semibold text-red-800 border border-red-300">
                          Encrypted / Packed
                        </span>
                      ) : (
                        <span className="rounded bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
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
      <Card>
        <CardHeader className="border-b border-border pb-3">
          <CardTitle className="text-base font-serif font-bold text-primary">
            Imported Libraries & API Functions
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-4 space-y-3">
          {pe.imports_by_dll && pe.imports_by_dll.length > 0 ? (
            pe.imports_by_dll.map((dllGroup) => {
              const isOpen = !!openDlls[dllGroup.dll]
              const suspiciousCount = dllGroup.functions.filter((f) => f.suspicious).length

              return (
                <Collapsible
                  key={dllGroup.dll}
                  open={isOpen}
                  onOpenChange={() => toggleDll(dllGroup.dll)}
                  className="rounded-lg border border-border bg-background-cream overflow-hidden"
                >
                  <CollapsibleTrigger className="flex w-full items-center justify-between p-3 text-xs font-semibold hover:bg-secondary/60 transition-colors text-left">
                    <div className="flex items-center gap-2">
                      {isOpen ? (
                        <ChevronDown className="h-4 w-4 text-accent" />
                      ) : (
                        <ChevronRight className="h-4 w-4 text-muted-foreground" />
                      )}
                      <span className="font-mono text-xs font-bold text-primary">{dllGroup.dll}</span>
                      <span className="text-muted-foreground font-normal">
                        ({dllGroup.functions.length} APIs)
                      </span>
                    </div>

                    {suspiciousCount > 0 ? (
                      <span className="flex items-center gap-1 rounded bg-amber-100 border border-amber-300 px-2 py-0.5 text-[10px] font-semibold text-amber-900">
                        <AlertCircle className="h-3 w-3" />
                        {suspiciousCount} Suspicious APIs
                      </span>
                    ) : (
                      <span className="flex items-center gap-1 text-[10px] text-emerald-700">
                        <ShieldCheck className="h-3 w-3" />
                        Standard
                      </span>
                    )}
                  </CollapsibleTrigger>

                  <CollapsibleContent className="p-3 pt-0 border-t border-border bg-card">
                    <div className="flex flex-wrap gap-1.5 pt-3">
                      {dllGroup.functions.map((func, fIdx) => (
                        <span
                          key={fIdx}
                          className={`font-mono text-[11px] px-2 py-0.5 rounded border ${
                            func.suspicious
                              ? "bg-red-50 border-red-300 text-red-800 font-semibold"
                              : "bg-secondary border-border text-foreground"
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
