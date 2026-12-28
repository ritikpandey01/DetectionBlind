"""Benchmark DetectionBlind (Sigma + normalizer + anomaly layers) on real .evtx captures."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import evtx

from detector import analyze_event
from ruletest import matched

HERE = Path(__file__).resolve().parent
SIGMA_DIR = HERE / "sigma/rules/windows/process_creation"
DEFAULT_RULES = [
    SIGMA_DIR / "proc_creation_win_powershell_base64_encoded_cmd.yml",
    SIGMA_DIR / "proc_creation_win_powershell_base64_encoded_cmd_patterns.yml",
    SIGMA_DIR / "proc_creation_win_powershell_encode.yml",
    HERE / "rules/fixed/base64_encoded_cmd.yml",
    HERE / "rules/fixed/base64_encoded_cmd_patterns.yml",
    HERE / "rules/fixed/encode.yml",
]


def _extract_event_id(system: dict) -> int | None:
    raw = system.get("EventID")
    if isinstance(raw, dict):
        raw = raw.get("#text")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def load_process_events(evtx_root: Path) -> tuple[int, int, list[dict]]:
    """Extract Sysmon EventID 1 and Security EventID 4688 events from .evtx files."""
    files = sorted(evtx_root.rglob("*.evtx"))
    total_records = 0
    events: list[dict] = []

    for path in files:
        rel = path.relative_to(evtx_root).as_posix()
        try:
            parser = evtx.PyEvtxParser(str(path))
            for idx, rec in enumerate(parser.records_json()):
                total_records += 1
                data = json.loads(rec["data"]).get("Event", {})
                system = data.get("System", {})
                eid = _extract_event_id(system)
                if eid not in (1, 4688):
                    continue
                ed = data.get("EventData") or {}
                if not isinstance(ed, dict):
                    continue
                cmd = ed.get("CommandLine") or ""
                image = ed.get("Image") or ed.get("NewProcessName") or ""
                if not cmd and not image:
                    continue
                events.append({
                    "case": f"{rel}#{idx}",
                    "source_file": rel,
                    "Channel": system.get("Channel", ""),
                    "EventID": eid,
                    "Image": str(image),
                    "OriginalFileName": str(ed.get("OriginalFileName") or ""),
                    "CommandLine": str(cmd),
                    "ParentImage": str(ed.get("ParentImage") or ed.get("ParentProcessName") or ""),
                })
        except Exception as exc:
            print(f"[warn] skipped {rel}: {exc}")

    return len(files), total_records, events


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dataset", default=str(HERE / "datasets/EVTX-ATTACK-SAMPLES"))
    p.add_argument("--zircolite", default=os.getenv("ZIRCOLITE", str(HERE / "Zircolite")))
    p.add_argument("--show-samples", type=int, default=8, help="sample hits to print")
    args = p.parse_args()

    dataset = Path(args.dataset)
    if not dataset.exists():
        raise SystemExit(f"Dataset not found: {dataset}")

    n_files, total_records, events = load_process_events(dataset)
    print(f"Dataset: {dataset}")
    print(f"Scanned {n_files} .evtx files | {total_records} total records | {len(events)} process-creation events\n")

    rule_hits: dict[str, set[str]] = {}
    for rule in DEFAULT_RULES:
        if not rule.exists():
            continue
        hits = matched(rule.resolve(), events, args.zircolite)
        label = rule.relative_to(HERE).as_posix() if rule.is_relative_to(HERE) else rule.name
        rule_hits[label] = hits
        print(f"Sigma [{label}]: {len(hits)} hits")

    upstream_union = set().union(*(h for k, h in rule_hits.items() if "sigma/" in k))
    fixed_union = set().union(*(h for k, h in rule_hits.items() if "rules/fixed/" in k))

    results = [analyze_event(e, upstream_union) for e in events]
    l2_hits = {r.case for r in results if r.normalizer_hit}
    l3_hits = {r.case for r in results if r.anomaly_hit}
    hybrid_hits = {r.case for r in results if r.detected}

    print("\n--- Summary across real .evtx process-creation events ---")
    print(f"Upstream SigmaHQ (union of 3): {len(upstream_union)}")
    print(f"Hardened Sigma   (union of 3): {len(fixed_union)}")
    print(f"Layer 2 Normalizer/Decoder:    {len(l2_hits)}")
    print(f"Layer 3 Anomaly Scorer:        {len(l3_hits)}")
    print(f"Hybrid Total (Upstream+L2+L3): {len(hybrid_hits)}")
    print(f"Extra caught beyond upstream:  {len(hybrid_hits - upstream_union)}")

    by_case = {e["case"]: e for e in events}
    extra = [r for r in results if r.case in (hybrid_hits - upstream_union)]
    if extra and args.show_samples:
        print(f"\nSample extra detections beyond upstream SigmaHQ (up to {args.show_samples}):")
        for r in extra[: args.show_samples]:
            ev = by_case[r.case]
            print(f"  - {r.case} | score={r.anomaly_score} | reasons={r.reasons}")
            print(f"    Image={ev['Image']}")
            print(f"    Cmd={ev['CommandLine'][:160]}")
            if r.decoded_payload:
                print(f"    Decoded={r.decoded_payload[:120]}")


if __name__ == "__main__":
    main()
