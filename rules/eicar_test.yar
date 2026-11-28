rule EICAR_standard_AV_Test{
    meta:
        description = "standard yar test"
        severity = "CRITICAL"
    strings:
        $text_sig = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" nocase
    condition:
        $text_sig
}