import json
import csv
from pathlib import Path

def fix_mojibake(text: str) -> str:
    # Försök återställa text som blivit felkodad (UTF-8 tolkad som latin1/cp1252)
    try:
        text = text.encode("latin1").decode("utf-8")
    except (UnicodeDecodeError, UnicodeEncodeError):
        pass

    # Extra: fixa vanliga rester som ibland blir kvar
    return (text.replace("â€”", "—")
                .replace("â€“", "–")
                .replace("â€˜", "‘")
                .replace("â€™", "’")
                .replace("â€œ", "“")
                .replace("â€�", "”")
                .replace("Ã¶", "ö")
                .replace("Ã¤", "ä")
                .replace("Ã¥", "å")
                .replace("Ã–", "Ö")
                .replace("Ã„", "Ä")
                .replace("Ã…", "Å"))

BASE = Path(__file__).resolve().parents[1]
DATA = BASE / "data"

# Läs Linux-processer
linux_path = DATA / "linux_processes.json"
linux = json.loads(linux_path.read_text(encoding="utf-8")).get("processes", [])

# Läs Windows-tjänster
services_path = DATA / "windows_services.csv"
services = []
with services_path.open("r", encoding="utf-8", newline="") as f:
    reader = csv.DictReader(f)
    for row in reader:
        services.append(row)

# Läs anomaly-loggen
log_path = DATA / "anomalies.log"
anomalies = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
anomalies = [fix_mojibake(line) for line in anomalies]

# Risklogik
report = []

# Linux riskprocesser (i Git Bash kan namnen vara paths, så vi tar sista delen)
linux_risk = {"nc", "netcat", "hydra", "john", "nc.exe", "netcat.exe", "hydra.exe", "john.exe"}
for p in linux:
    name = (p.get("name") or "").strip()
    short = name.split("/")[-1].lower()
    if short in linux_risk:
        report.append(f"CRITICAL: Linux riskprocess upptäckt - {name}")

# Windows risk-tjänster
risk_services = {"TlntSvr", "RemoteRegistry", "Spooler"}
for svc in services:
    if (svc.get("Name") or "").strip() in risk_services:
        report.append(f"WARNING: Riskabel Windows-tjänst - {svc.get('Name')} ({svc.get('DisplayName','')}) Status={svc.get('Status','')}")

# Lägg in anomaly-loggar
report.append("=== ANOMALI-LOGG ===")
report.extend(anomalies)

# Skriv slutrapport
out_path = DATA / "final_security_report.txt"
out_path.write_text("\n".join(report) + "\n", encoding="utf-8-sig")

print("Slutrapport skapad:", out_path)