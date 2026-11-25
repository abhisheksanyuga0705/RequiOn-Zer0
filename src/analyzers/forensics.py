import subprocess
import json

def read_motw(file_path: str) -> dict:
    ##Try Except catch to catch missing/no file data
    try:
        file = open(f"{file_path}:Zone.Identifier", "r", encoding="utf-8", errors="ignore")

        #Default to none to prevent code crashes
        zoneid = None
        hosturl = None

        #Loops for full file
        for line in file:
            temp_list = line.strip().split("=",maxsplit=1)

            #Set zoneid and hosturl
            if(temp_list[0] == "ZoneId"):
                zoneid = int(temp_list[-1])
            elif (temp_list[0] == "HostUrl"):
                hosturl = str(temp_list[-1])

        file.close()

        return {"has_motw": True, "zone_id": zoneid, "host_url": hosturl}
    except (FileNotFoundError, OSError):
        return {"has_motw": False,"zone_id": None,"host_url": None}

def check_signature(file_path: str) -> dict:

    ps_cmd = (
        f"(Get-AuthenticodeSignature -LiteralPath '{file_path}') "
        f"| Select-Object @{{Name='Status';Expression={{$_.Status.ToString()}}}}, "
        f"@{{Name='Subject';Expression={{$_.SignerCertificate.Subject}}}} "
        f"| ConvertTo-Json"
    )   

    try:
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