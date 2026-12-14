# A1 dataset register

The register lists the four data products of Activity 1. The machine-readable version is `dataset-register.csv`; each generated dataset has a card in `dataset-cards/`.

| Dataset ID | Name | Type | Purpose | Scenarios | Ground truth | Version | Records |
|---|---|---|---|---|---|---|---|
| A1-DS-IAM-01 | Synthetic Identity Population | synthetic | IEM testing | A1-IEM-01..05, A1-CTX-01..06 | no | 1.0 | 38 |
| A1-DS-EVENT-01 | Synthetic Contextual Access & API Events | synthetic | authentication and context | A1-IEM-01..05, A1-CTX-01..04, A1-IGW-01 | no | per run | the lab's `runs/<run>/events.ndjson`, the prototypes' log of the requests (no card: it is a run output) |
| A1-DS-SEC-01 | Labeled Security & Anomaly Events | synthetic | AI anomaly detection | A1-AI-01..05 | yes | 1.0 | 3 807 requests (r1 1 917, r2 1 890) |
| A1-DS-TI-01 | Threat Intelligence Reference Dataset | public + derived | TI enrichment | A1-AI-06 | partly | 1.0 | 9 + 15 + 3 + 64 + 221 |

The datasets link through identifiers. `entity_id` joins the population with the requests, `request_id` joins a request with the events the lab logged for it, and `technique` joins the ground truth with the ATT&CK excerpt in A1-DS-TI-01.

Views such as the authentication-only requests (AUTH), the context pairs (CTX) or the gateway traffic (API) are selections over the request lists and are not separate datasets.

## Versions

| Dataset | Version | Change | Reason |
|---|---|---|---|
| IAM-01, SEC-01, TI-01 | 1.0 | initial release | data for the lab prototypes |
