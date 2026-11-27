rule generic_reverse_shell {
    meta:
        description = "Detects interactive reverse shell commands and redirects"
        severity = "high"
        author = "Hind Imperium"
        category = "c2"
    strings:
        $sh1 = "/bin/sh -i" ascii
        $sh2 = "/bin/bash -i" ascii
        $sh3 = "cmd.exe /c powershell" nocase
        $sh4 = "0<&1 exec" ascii
    condition:
        any of ($sh1, $sh2, $sh3, $sh4)
}
