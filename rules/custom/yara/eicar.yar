rule Course_EICAR_Test_String {
    meta:
        description = "EICAR antivirus test marker"
    strings:
        $marker = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $marker and filesize < 256
}
