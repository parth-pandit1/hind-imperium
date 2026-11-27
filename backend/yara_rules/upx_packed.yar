rule upx_packed_binary {
    meta:
        description = "Detects UPX compressed executable sections"
        severity = "medium"
        author = "Hind Imperium"
        category = "packer"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_sig = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and ($upx_sig or ($upx0 and $upx1))
}
