"""Test Sigma rules against PowerShell encoded-command variants, using Zircolite."""
import argparse, json, os, subprocess, sys, tempfile
from pathlib import Path
from detector import analyze_event
from variants import NORMAL, variants

HERE = Path(__file__).resolve().parent
EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
RENAMED = r"C:\Users\Public\notes.exe"

def event(case, exe, args):
    return {"case": case, "Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1,
            "Image": exe, "OriginalFileName": "PowerShell.EXE", "CommandLine": f'"{exe}" {args}',
            "ParentImage": r"C:\Windows\explorer.exe"}

def matched(rule, events, zircolite):
    with tempfile.TemporaryDirectory() as tmp:
        logs, out = Path(tmp, "events.json"), Path(tmp, "hits.json")
        logs.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
        run = subprocess.run([sys.executable, "zircolite.py", "-e", str(logs), "-j", "-r", str(rule),
                              "-o", str(out), "--no-event-filter"],
                             cwd=zircolite, capture_output=True, text=True)
        if run.returncode or not out.exists():
            sys.exit(f"Zircolite failed on {rule}:\n{run.stdout}\n{run.stderr}")
        return {m["case"] for h in json.loads(out.read_text(encoding="utf-8")) for m in h["matches"]}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("rules", nargs="*", help="rule files")
    p.add_argument("--zircolite", default=os.getenv("ZIRCOLITE", str(HERE / "Zircolite")))
    p.add_argument("--verified", help="verified.json from verify.ps1: count only variants that ran")
    p.add_argument("--normal", help="JSON-lines file of real, benign Sysmon events")
    p.add_argument("--export", action="store_true", help="write variants.json for verify.ps1")
    p.add_argument("--hybrid", action="store_true", help="also evaluate CLI normalizer + anomaly layers")
    a = p.parse_args()
    attacks = variants()
    if a.export:
        data = [{"name": n, "args": x, "renamed": r} for n, (x, r) in attacks.items()]
        (HERE / "variants.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        return
    if not a.rules:
        p.error("give at least one rule file")
    if a.verified:
        ok = json.loads(Path(a.verified).read_text(encoding="utf-8-sig"))
        attacks = {n: v for n, v in attacks.items() if ok.get(n)}
        if not attacks:
            sys.exit("No verified variants in that file")
    events = [event(n, RENAMED if r else EXE, x) for n, (x, r) in attacks.items()]
    if a.normal:
        normal = [json.loads(l) for l in Path(a.normal).read_text(encoding="utf-8-sig").splitlines() if l.strip()]
    else:
        normal = [event("", EXE, x) for x in NORMAL]
    for i, e in enumerate(normal):
        e["case"] = f"normal-{i}"
    print("Variants:", "verified on Windows" if a.verified else "NOT verified")
    for rule in a.rules:
        hits = matched(Path(rule).resolve(), events + normal, a.zircolite)
        missed = [n for n in attacks if n not in hits]
        false = sum(e["case"] in hits for e in normal)
        print(f"\n{rule}\n  missed {len(missed)}/{len(attacks)}, false alarms {false}/{len(normal)}")
        if missed:
            print("  " + ", ".join(missed))
        if a.hybrid:
            attack_res = [analyze_event(e, hits) for e in events]
            normal_res = [analyze_event(e, hits) for e in normal]
            hybrid_missed = [r.case for r in attack_res if not r.detected]
            hybrid_false = sum(r.detected for r in normal_res)
            norm_caught = sum(1 for r in attack_res if not r.sigma_hit and r.normalizer_hit)
            anom_caught = sum(1 for r in attack_res if not r.sigma_hit and r.anomaly_hit)
            print(
                f"  [hybrid] missed {len(hybrid_missed)}/{len(attacks)}, "
                f"false alarms {hybrid_false}/{len(normal)} "
                f"(+{norm_caught} via normalizer, +{anom_caught} via anomaly)"
            )

if __name__ == "__main__":
    main()
