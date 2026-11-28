rule UPX_Packed_Executable{
    meta:
        description = "upx packed executable file"
        severity = "SUSPICIOUS"
    strings:
        $mz = { 4D 5A } 
        $upx0 = "UPX0" 
        $upx1 = "UPX1" 
        $upx_sig = "UPX!" 
    condition:
        ($mz at 0) and (2 of ($upx*))
}