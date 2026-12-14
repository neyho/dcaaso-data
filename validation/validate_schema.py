#!/usr/bin/env python3
"""Checks every CSV of a dataset version against its JSON schema (columns, required values, enums)."""
import csv, json, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]

def tables(version):
    sec = ROOT / "data" / "A1-DS-SEC-01" / f"v{version}"
    return {"A1-DS-IAM-01": [("data.csv", "identity.schema.json", None)],
            "A1-DS-SEC-01": [(p.name, "request.schema.json", None) for p in sorted(sec.glob("requests-*.csv"))],
            "A1-DS-TI-01": [(f"{t}.csv", "threat-intel.schema.json", t) for t in ("attack_tactic", "attack_technique", "ti_indicator", "cve", "cve_attack")]}

def check(version):
    problems, checked = [], 0
    for ds, files in tables(version).items():
        for fname, sname, sub in files:
            schema = json.loads((ROOT / "schemas" / sname).read_text())
            if sub: schema = schema["properties"][sub]
            with open(ROOT / "data" / ds / f"v{version}" / fname, encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            cols = set(rows[0].keys()) if rows else set()
            missing = [c for c in schema["required"] if c not in cols]
            if missing: problems.append(f"{ds}/{fname}: missing columns {missing}")
            for i, r in enumerate(rows, 2):
                for c in schema["required"]:
                    if r.get(c, "") == "" and c in cols: problems.append(f"{ds}/{fname}:{i}: empty required {c}"); break
                for c, p in schema["properties"].items():
                    if "enum" in p and c in r and r[c] not in p["enum"]:
                        problems.append(f"{ds}/{fname}:{i}: {c}={r[c]!r} not in enum"); break
            checked += len(rows)
            print(f"{ds}/{fname}: {len(rows)} rows, {len(cols)} columns")
    return checked, problems

if __name__ == "__main__":
    n, problems = check(sys.argv[1] if len(sys.argv) > 1 else "1.0")
    print(f"schema: {n} rows checked, {len(problems)} problems")
    for p in problems[:50]: print("  ", p)
    sys.exit(1 if problems else 0)
