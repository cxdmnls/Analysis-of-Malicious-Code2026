rule Custom_PE_Packing_Section_Indicators {
    meta:
        description = "Known packer section names combined with a second structural indicator"
        confidence = "low"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $aspack = ".aspack" ascii
        $adata = ".adata" ascii
        $themida = ".themida" ascii nocase
        $vmp = ".vmp0" ascii nocase
        $stub1 = "UPX!" ascii
        $stub2 = "ASPack" ascii nocase
        $stub3 = "Themida" ascii nocase
    condition:
        uint16(0) == 0x5A4D and
        (2 of ($upx*, $aspack, $adata, $themida, $vmp) or
         (1 of ($upx*, $aspack, $adata, $themida, $vmp) and 1 of ($stub1, $stub2, $stub3)))
}
