from pathlib import Path
from datetime import datetime
import shutil
import json

class QuarantineVault:
    def __init__(self, vault_dir: str = "quarantine"):
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        
        self.manifest_path = self.vault_dir/"manifest.json"

        if not (self.manifest_path).exists():
            self.manifest_path.write_text("{}", encoding="utf-8")

    def quarantine_file(self, file_path: str, sha256: str, reason: str) -> dict:
        is_valid_sha = len(sha256) == 64 and all(c in "0123456789abcdef" for c in sha256.lower())
        
        if not is_valid_sha:
            return {"ok": False, "error": "Invalid SHA-256 hash"}

        src_file = Path(file_path)

        if not (src_file).exists():
            return {"ok": False, "error": "File not found"}

        dst_file = self.vault_dir / f"{sha256}.quarantined"

        try:
            shutil.move(str(src_file), str(dst_file))

        except Exception as e:
            return {"ok": False, "error": str(e)}

        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        
        manifest[sha256] = {"original_path": str(src_file),"quarantined_path": str(dst_file),"reason": reason,"time_stamp": datetime.now().isoformat()}

        self.manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        return {"ok": True, "quarantined_path": str(dst_file)}

    def restore_file(self, sha256: str) -> dict:
        is_valid_sha = len(sha256) == 64 and all(c in "0123456789abcdef" for c in sha256.lower())
        
        if not is_valid_sha:
            return {"ok": False, "error": "Invalid SHA-256 hash"}

        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))

        if sha256 not in manifest:
            return {"ok": False, "error": "Entry not found"}

        entry = manifest[sha256]

        qrt_path = Path(entry["quarantined_path"])
        org_path = Path(entry["original_path"])

        try:
            org_path.parent.mkdir(parents=True, exist_ok=True)

            shutil.move(str(qrt_path), str(org_path))

        except Exception as e:
            return {"ok": False, "error": str(e)}

        del manifest[sha256]

        self.manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        
        return {"ok": True, "restored_path": str(org_path)}

    def list_quarantined(self) -> dict:
        quarantined_dict = json.loads(self.manifest_path.read_text(encoding="utf-8")) 

        return(quarantined_dict)