"use client"

import * as React from "react"
import { Navbar } from "./Navbar"
import { CommandPalette } from "./CommandPalette"

export function NavbarWrapper() {
  const [commandOpen, setCommandOpen] = React.useState(false)

  return (
    <>
      <Navbar onOpenSearch={() => setCommandOpen(true)} />
      <CommandPalette open={commandOpen} onOpenChange={setCommandOpen} />
    </>
  )
}
