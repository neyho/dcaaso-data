# Data model

The package has three generated datasets and one that each lab run produces.

- **A1-DS-IAM-01** (`entity_id`) describes who exists.
- **A1-DS-SEC-01** (`request_id`, `actor`, `account`) lists every request the lab sends and its ground truth; `plan-<run>.ndjson` groups the same requests into sessions for the player.
- **A1-DS-TI-01** (`technique_id`, `tactic_id`, `cve_id`) holds the ATT&CK excerpt the ground truth refers to, the simulated indicators and the CVE records.
- **A1-DS-EVENT-01** (`request_id`, `entity_id`) is what the prototypes logged for those requests, in the lab's `runs/<run>/events.ndjson`. One request can leave several events (a login and a token) and some leave none.

```
IAM-01.entity_id ──< SEC-01.requests.actor / account
SEC-01.requests.request_id ──< EVENT-01.request_id   (lab run output)
SEC-01.requests.technique  ──> TI-01.attack_technique.technique_id ──> TI-01.attack_tactic.shortname
TI-01.cve_attack.technique_id ──> TI-01.attack_technique.technique_id
```

Identities of the external provider appear in the requests as `external:<entity_id>` once the lab identity provider has registered them; in the external provider's own events they appear without the prefix. Times are UTC on a simulated calendar. Empty values stay empty.
