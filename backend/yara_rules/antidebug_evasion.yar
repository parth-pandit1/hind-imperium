rule antidebug_analysis_evasion {
    meta:
        description = "Detects common anti-debugging and debugger detection API calls"
        severity = "low"
        author = "Hind Imperium"
        category = "evasion"
    strings:
        $deb1 = "IsDebuggerPresent" ascii
        $deb2 = "CheckRemoteDebuggerPresent" ascii
        $deb3 = "NtQueryInformationProcess" ascii
    condition:
        2 of ($deb1, $deb2, $deb3)
}
