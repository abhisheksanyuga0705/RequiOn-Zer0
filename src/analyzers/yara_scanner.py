from pathlib import Path
import yara_x
import time

class YaraEngine:
    def __init__(self, rules_dir: str = "rules"):
        try:
            rules_path = Path(rules_dir)

            yar_files = list(rules_path.glob("*.yar"))

            if(len(yar_files) == 0):
                self.rules = None
            else:
                compiler = yara_x.Compiler()

                for f in yar_files:
                    data = f.read_text(encoding="utf-8")
                    compiler.add_source(data)

                self.rules = compiler.build()
        except Exception:
            self.rules = None

    def scan_file(self, file_path: str) -> dict:
        start = time.perf_counter()

        if(self.rules == None):
            return {"matched": False, "severity": "CLEAN", "rules": [], "scan_ms": 0.0}
        else:
            try:
                results = yara_x.Scanner(self.rules).scan_file(file_path)

                matched_rules = []
                sev = "CLEAN"

                for match in results.matching_rules:
                    matched_rules.append(match.identifier)
                    meta = dict(match.metadata)

                    if(meta.get("severity") == "CRITICAL" or sev == "CRITICAL"):
                        sev = "CRITICAL"
                    else:
                        sev = "SUSPICIOUS"

                scan_ms = round((time.perf_counter() - start) * 1000, 2)

                if(len(matched_rules) >= 1):
                    return {"matched": True, "severity": sev, "rules": matched_rules, "scan_ms": scan_ms}
                else:
                     return {"matched": False, "severity": "CLEAN", "rules": [], "scan_ms": scan_ms}
            except:
                return {"matched": False, "severity": "CLEAN", "rules": [], "scan_ms": 0.0}

if __name__ == "__main__":
    engine = YaraEngine("rules")

    print(engine.scan_file("sandbox/mocks.bin"))

    print(engine.scan_file("sandbox/mock_upx.bin"))
