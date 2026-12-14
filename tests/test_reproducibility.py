#!/usr/bin/env python3
"""Regenerates the package into a temporary copy and compares every data file byte for byte with the
released version. Usage: python3 tests/test_reproducibility.py [version]"""
import filecmp, json, pathlib, shutil, subprocess, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[1]
version = sys.argv[1] if len(sys.argv) > 1 else "1.0"
created = json.loads((ROOT / "data" / "A1-DS-IAM-01" / f"v{version}" / "metadata.json").read_text())["created"]
with tempfile.TemporaryDirectory() as tmp:
    copy = pathlib.Path(tmp) / "pkg"
    shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns("data", ".*"))
    subprocess.run([sys.executable, str(copy / "generators" / "plan" / "generate_plan.py"), "--all", "--version", version,
                    "--created", created], check=True, capture_output=True)
    bad = [str(f.relative_to(ROOT)) for f in sorted((ROOT / "data").rglob("*")) if f.is_file() and not filecmp.cmp(f, copy / f.relative_to(ROOT), shallow=False)]
    print("reproducibility:", "identical" if not bad else f"{len(bad)} files differ: {bad[:5]}")
    sys.exit(1 if bad else 0)
