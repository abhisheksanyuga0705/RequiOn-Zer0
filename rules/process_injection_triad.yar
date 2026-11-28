rule PROCESS_INJECTION_TRIAD{
    meta:
        description = "Windows PE Executable containing all three VirtualAllocEx, WriteProcessMemory, CreateRemoteThread "
        severity = "CRITICAL"
    strings:
        $mz = {4D 5A}
        $api1 = "VirtualAllocEx"
        $api2 = "WriteProcessMemory"
        $api3 = "CreateRemoteThread"
    condition:
        $mz at 0 and all of ($api*)
}