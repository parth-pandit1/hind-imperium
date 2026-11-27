rule process_injection_apis {
    meta:
        description = "Detects APIs indicative of remote thread creation or process hollowing"
        severity = "high"
        author = "Hind Imperium"
        category = "injection"
    strings:
        $va = "VirtualAllocEx" ascii
        $wpm = "WriteProcessMemory" ascii
        $crt = "CreateRemoteThread" ascii
        $nt_unmap = "NtUnmapViewOfSection" ascii
    condition:
        uint16(0) == 0x5A4D and (2 of ($va, $wpm, $crt, $nt_unmap))
}
