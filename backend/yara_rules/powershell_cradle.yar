rule powershell_download_cradle {
    meta:
        description = "Detects hidden PowerShell download cradles and in-memory execution"
        severity = "high"
        author = "Hind Imperium"
        category = "dropper"
    strings:
        $ps = "powershell" nocase
        $hidden = "-w hidden" nocase
        $nop = "-nop" nocase
        $iex = "IEX" nocase
        $down = "DownloadString" nocase
    condition:
        $ps and (($hidden and $nop) or ($iex and $down))
}
