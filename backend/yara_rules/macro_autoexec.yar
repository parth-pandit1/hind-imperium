rule office_macro_autoexec {
    meta:
        description = "Detects VBA macro automatic execution procedures"
        severity = "medium"
        author = "Hind Imperium"
        category = "macro"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Workbook_Open" nocase
        $auto3 = "Document_Open" nocase
        $auto4 = "Auto_Close" nocase
    condition:
        any of ($auto1, $auto2, $auto3, $auto4)
}
