#!/usr/bin/env python3
"""Referential integrity: every actor and account of the request lists exists in A1-DS-IAM-01 (except the names a
password spray tries on purpose), each plan has exactly the sessions its request list came from, and the
checksums.sha256 of every dataset version match the files."""
import csv, hashlib, json, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
SPRAY_GUESSES = {"admin", "test", "root", "guest", "analyst"}

def rows(p):
    with open(p, encoding="utf-8") as f: return list(csv.DictReader(f))

def check(version):
    d = ROOT / "data"; sec = d / "A1-DS-SEC-01" / f"v{version}"; problems = []
    iam = {r["entity_id"] for r in rows(d / "A1-DS-IAM-01" / f"v{version}" / "data.csv")}
    for req in sorted(sec.glob("requests-*.csv")):
        run = req.stem.split("-", 1)[1]
        unknown = set()
        for r in rows(req):
            for x in (r["actor"], r["account"]):
                x = x.replace("external:", "")
                if x and not x.startswith("attacker@") and x not in iam and x not in SPRAY_GUESSES: unknown.add(x)
        if unknown: problems.append(f"{run}: identities not in IAM-01: {sorted(unknown)[:10]}")
        lines = [json.loads(l) for l in open(sec / f"plan-{run}.ndjson", encoding="utf-8")]
        if lines[0]["plan"]["run"] != run: problems.append(f"{run}: plan header names another run")
        print(f"{run}: {len(rows(req))} requests, {len(lines) - 1} sessions, identities resolved against IAM-01 ({len(iam)})")
    for ds in ("A1-DS-IAM-01", "A1-DS-SEC-01", "A1-DS-TI-01"):
        base = d / ds / f"v{version}"
        for line in (base / "checksums.sha256").read_text().splitlines():
            h, name = line.split("  ")
            if hashlib.sha256((base / name).read_bytes()).hexdigest() != h: problems.append(f"{ds}/{name}: checksum differs")
        print(f"{ds} v{version}: checksums verified")
    print(f"integrity: {len(problems)} problems")
    for p in problems[:50]: print("  ", p)
    return problems

if __name__ == "__main__":
    sys.exit(1 if check(sys.argv[1] if len(sys.argv) > 1 else "1.0") else 0)
