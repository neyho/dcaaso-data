# Dataset Card: A1-DS-SEC-01

**Dataset ID:** A1-DS-SEC-01 · **Name:** Labeled Security & Anomaly Events · **Version:** 1.0 · **Status:** in use by the lab prototypes

## Purpose

The synthetic dataset proper: for each run, the list of every HTTP request the lab sends to the prototypes, with its ground truth. Normal work and three injected attacks, each request marked NORMAL or ANOMALY with its scenario and ATT&CK technique. The prototypes receive the requests without the ground truth; the run's report compares what they decided and detected with it.

## Related scenarios

A1-AI-01 to A1-AI-05.

## Origin and generation

`generators/plan/generate_plan.py` generates the list from `configs/` and the run's seed before anything runs. Two runs are included, each of 14 simulated business days with the same population and the same normal traffic: `r1` with attacks from a foreign context (another country, another device, at night) and `r2` with the same attacks from the victim's usual context (home site, usual device, working hours). They are the context scenarios of sub-activity 1.1: the same attack under two contexts. The attacks are password spraying (T1110.003), abuse of a valid account with a stolen password (T1078) and replay of a captured agent token (T1550.001, preceded by T1528); all three carry the anomaly type `credential_abuse`.

## Files

`requests-<run>.csv`, one row per request: `request_id` (the id the lab sends as X-Request-Id), `ts`, `step` (authorize, login, token, api or a federation step), `actor` (who really acts), `actor_kind`, `account` (the account used), `scenario`, `technique`, `ground_truth`, `variant`, `ip`, `user_agent`, `resource`.

`plan-<run>.ndjson`, the same requests grouped into sessions: a header with the run parameters, then one line per session (`day`, `t`, `kind`, `who`, `person`, and the calls the player makes: `typo`, `waits`, `calls`, `gaps`, `targets`, `reads`, `replay`). The player needs the session because the requests of an OAuth flow depend on each other's responses. The lab checks after a run that it sent exactly the listed requests.

## Composition

3 807 requests: r1 1 917 (379 ANOMALY), r2 1 890 (393). Simulated days 1 to 10 are the training period, days 11 to 14 the test period; attacks fall on the test days. Normal traffic contains deliberate benign variation: sessions from a phone, from another site in Croatia, in the evening, with a mistyped password first, and sign-ins of external users from abroad.

## Schema

`schemas/request.schema.json`.

## Known limitations

The anomalies of version 1.0 are of one type, credential_abuse; unusual time and unusual location appear as benign variants of normal work labelled NORMAL. Results obtained on synthetic data do not transfer to real operational traffic.

## Privacy classification

Synthetic, no personal data.

## Integrity and storage

`data/A1-DS-SEC-01/v1.0/` with `metadata.json`, `manifest.json` and `checksums.sha256`.
