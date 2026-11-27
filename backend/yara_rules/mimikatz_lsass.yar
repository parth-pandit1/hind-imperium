rule mimikatz_lsass_dump {
    meta:
        description = "Detects Mimikatz credentials harvesting artifacts"
        severity = "critical"
        author = "Hind Imperium"
        category = "credential_access"
    strings:
        $mimi1 = "sekurlsa::logonpasswords" nocase
        $mimi2 = "lsass.exe" nocase
        $mimi3 = "wdigest.dll" nocase
        $mimi4 = "kerberos::golden" nocase
    condition:
        $mimi1 or ($mimi2 and $mimi3) or $mimi4
}
