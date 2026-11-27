rule ransomware_shadow_deletion {
    meta:
        description = "Detects shadow copy deletion and backup tampering common in ransomware"
        severity = "critical"
        author = "Hind Imperium"
        category = "ransomware"
    strings:
        $vss = "vssadmin" nocase
        $del_shadows = "delete shadows" nocase
        $wbadmin = "wbadmin delete catalog" nocase
        $bcdedit = "bootstatuspolicy ignoreallfailures" nocase
    condition:
        ($vss and $del_shadows) or $wbadmin or $bcdedit
}
