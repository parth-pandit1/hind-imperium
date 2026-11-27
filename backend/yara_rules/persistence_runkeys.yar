rule persistence_run_keys {
    meta:
        description = "Detects Windows startup registry persistence entries"
        severity = "medium"
        author = "Hind Imperium"
        category = "persistence"
    strings:
        $run1 = "CurrentVersion\\Run" nocase
        $run2 = "CurrentVersion\\RunOnce" nocase
        $schtasks = "schtasks /create" nocase
    condition:
        $run1 or $run2 or $schtasks
}
