#!/usr/bin/env python3
"""Checks the ground truth of the request lists: ANOMALY requests carry a scenario and a technique that exists in
A1-DS-TI-01, NORMAL requests carry none, attacks fall on the test days (or the declared contaminated training days),
and prints the composition per run."""
import csv, json, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]

def rows(p):
    with open(p, encoding="utf-8") as f: return list(csv.DictReader(f))

def check(version):
    d = ROOT / "data"; sec = d / "A1-DS-SEC-01" / f"v{version}"
    techs = {r["technique_id"] for r in rows(d / "A1-DS-TI-01" / f"v{version}" / "attack_technique.csv")}
    meta = json.loads((sec / "metadata.json").read_text())
    problems, total, anomalies = [], 0, 0
    for run, st in meta["runs"].items():
        reqs = rows(sec / f"requests-{run}.csv")
        header = json.loads(open(sec / f"plan-{run}.ndjson", encoding="utf-8").readline())["plan"]
        dates = header["day_dates"]; attack_days = set(dates[header["train_days"] - st["train_attack_days"]:])
        n_anom = 0
        for r in reqs:
            a = r["ground_truth"] == "ANOMALY"
            if a:
                n_anom += 1
                if r["scenario"] == "normal" or not r["technique"]: problems.append(f"{r['request_id']}: ANOMALY without scenario/technique")
                for t in r["technique"].split(";"):
                    if t and t not in techs: problems.append(f"{r['request_id']}: technique {t} not in TI-01")
                if r["ts"][:10] not in attack_days: problems.append(f"{r['request_id']}: attack outside the attack days")
            elif r["scenario"] != "normal" or r["technique"]: problems.append(f"{r['request_id']}: NORMAL with attack fields")
        if len(reqs) != st["requests"] or n_anom != st["anomalous_requests"]: problems.append(f"{run}: counts differ from metadata")
        print(f"{run}: {len(reqs)} requests, {n_anom} ANOMALY ({100*n_anom/len(reqs):.1f} %), attack days {sorted(attack_days)}")
        total += len(reqs); anomalies += n_anom
    print(f"ground truth: {total} requests, {anomalies} ANOMALY, {len(problems)} problems")
    for p in problems[:50]: print("  ", p)
    return problems

if __name__ == "__main__":
    sys.exit(1 if check(sys.argv[1] if len(sys.argv) > 1 else "1.0") else 0)
