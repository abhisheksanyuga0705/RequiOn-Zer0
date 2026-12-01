import subprocess
import json
import os

def read_motw(file_path: str) -> dict:
    ##Try Except catch to catch missing/no file data
    try:
        #Default to none to prevent code crashes
        zoneid = None
        hosturl = None

        with open(f"{file_path}:Zone.Identifier", "r", encoding="utf-8", errors="ignore") as file:
            for line in file:
                #Loops for full file
        
                temp_list = line.strip().split("=",maxsplit=1)

                #Set zoneid and hosturl
                if(temp_list[0] == "ZoneId"):
                    zoneid = int(temp_list[-1])
                elif (temp_list[0] == "HostUrl"):
                    hosturl = str(temp_list[-1])

        return {"has_motw": True, "zone_id": zoneid, "host_url": hosturl}
    
    except (FileNotFoundError, OSError):
        return {"has_motw": False,"zone_id": None,"host_url": None}

def check_signature(file_path: str) -> dict:

    ps_cmd = (
    "(Get-AuthenticodeSignature -LiteralPath $env:REQUION_TARGET) "
    "| Select-Object @{Name='Status';Expression={$_.Status.ToString()}}, "
    "@{Name='Subject';Expression={$_.SignerCertificate.Subject}} "
    "| ConvertTo-Json"
    ) 

    try:

        safe_env = os.environ.copy()
        safe_env["REQUION_TARGET"] = str(file_path)
        result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_cmd],
        capture_output=True, text=True, timeout=10, env=safe_env
        )

        result = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=10)
        data: dict = json.loads(result.stdout)

        is_signed = False

        status = data.get("Status")
        subject = data.get("Subject")

        if(subject is None): 
            subject = "Unsigned"

        if(subject != "Unsigned" and status == "Valid"): 
            is_signed = True    

        return {"is_signed": is_signed,"status": status,"publisher": subject}
    except Exception:
        return {"is_signed": False,"status": "ERROR", "publisher": "UNKNOWN"}