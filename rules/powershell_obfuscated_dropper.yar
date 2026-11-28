rule POWERSHELL_OBFUSCATED_DROPPER_SCRIPT{
    meta:
        description = "Disgusied script invoking powershell and encoding, donwnloading or executing threats"
        severity = "CRITICAL"
    strings:
        $powershell = "powershell" nocase
        $enc1 = "-enc" nocase
        $enc2 = "-encodedcommand" nocase
        $psc1 = "DownloadString" nocase
        $psc2 = "Invoke-WebRequest" nocase
        $psc3 = "IEX" nocase
    condition:
        $powershell and any of ($enc*, $psc*)
}