rule eicar_test_file {
    meta:
        description = "Standard EICAR Antivirus Test File signature"
        severity = "critical"
        author = "Hind Imperium"
        category = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
