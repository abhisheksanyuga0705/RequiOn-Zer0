rule SUSPICIOUS_HTA_SCRIPT{
    meta:
        description = "suspicious HTA script containing attempting to spawn malicious system shells or COM objects"
        severity = "CRITICAL"
    strings:
        $htaS = "<hta:application" nocase
        $SC1 = "WScript.Shell" nocase
        $SC2 = "ActiveXObject" nocase
        $SC3 = "cmd.exe" nocase
        $SC4 = "powershell" nocase
    condition:
        $htaS and any of ($SC*)
}