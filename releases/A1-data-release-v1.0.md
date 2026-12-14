# A1 data release v1.0

| Dataset | Version | Records | Checksums |
|---|---|---|---|
| A1-DS-IAM-01 | 1.0 | 38 identities | data/A1-DS-IAM-01/v1.0/checksums.sha256 |
| A1-DS-SEC-01 | 1.0 | 3 807 requests (r1 1 917, r2 1 890) and their 2 plans | data/A1-DS-SEC-01/v1.0/checksums.sha256 |
| A1-DS-TI-01 | 1.0 | 9 tactics, 15 techniques, 3 indicators, 64 CVE, 221 links | data/A1-DS-TI-01/v1.0/checksums.sha256 |

Generator: `generators/plan/generate_plan.py` of this release. Configuration: `configs/baseline.yaml` (runs r1 and r2 with their seed and attack context; 14 days; 10 training days). Validation report: `validation/validation-report/v1.0.txt`. The machine-readable manifest is `manifests/v1.0.json`. A1-DS-EVENT-01 is produced by each lab run and stays with the run.
