# Dataset Card: A1-DS-TI-01

**Dataset ID:** A1-DS-TI-01 · **Name:** Threat Intelligence Reference Dataset · **Version:** 1.0 · **Status:** in use by the lab prototypes

## Purpose

The structured subset of public threat-intelligence data the lab needs: the ATT&CK tactics and techniques that the labels and the detector use, simulated indicators for the TI-enrichment test, and CVE records linked to those techniques.

## Related scenarios

A1-AI-06.

## Origin and generation

`attack_tactic.csv` and `attack_technique.csv` are the lab's ATT&CK excerpt (version 19.2, 9 tactics and 15 techniques). `ti_indicator.csv` is the lab's simulated feed: two address ranges in the lab address space and one script User-Agent, each tied to techniques. `cve.csv` holds 64 public CVE records chosen for their relation to identity and authentication (62 of them in the CISA KEV catalogue), and `cve_attack.csv` the 221 CVE-to-ATT&CK links of those records from the Center for Threat-Informed Defense mappings. Sources, versions, hashes and the selection rule of the CVE records are in `generators/lab/manifest.json`.

## Schema

See `schemas/threat-intel.schema.json`.

## Known limitations

The indicators are simulated and point only at lab address space. The ATT&CK excerpt is a subset of the catalogue.

## Privacy classification

Public data and synthetic indicators, no personal data.

## Integrity and storage

`data/A1-DS-TI-01/v1.0/` with `metadata.json`, `manifest.json` and `checksums.sha256`.
