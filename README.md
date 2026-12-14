# DCAASO: sintetički skupovi podataka (A1)

Paket sintetičkih podataka Aktivnosti 1 projekta DCAASO (PK.1.1.12.0110), podaktivnost 1.1. Jedna naredba iz
konfiguracije i seeda generira cijeli paket: populaciju identiteta, popis svih HTTP zahtjeva koje laboratorij
šalje prototipovima, s poznatim ishodom svakog zahtjeva (normalan ili napad), i referentne podatke o prijetnjama.

Svi su podaci sintetički. Imena su izmišljena, adrese su iz raspona 100.64.0.0/10 koji se ne usmjerava na
javnom internetu, a vjerodajnice nisu dio paketa. Javni su jedino izvadak iz MITRE ATT&CK-a i CVE zapisi
u A1-DS-TI-01.

Laboratorij koji ove podatke odigrava: <https://github.com/neyho/dcaaso-lab>.

## Kako radi

Generator napiše **plan** od 14 dana: dani 1–10 su normalan rad (iz njih sustav uči), dani 11–14 normalan rad
s ubačenim napadima. Uz svaki zahtjev piše je li napad i koja je ATT&CK tehnika. Laboratorij plan samo
odigrava i ništa ne izmišlja, pa se **novi promet i novi napadi dodaju ovdje, u generator**.

| izvođenje | napadi dolaze | u izdanju v1.0 |
|---|---|---|
| `r1` | iz strane zemlje, s nepoznate adrese i uređaja | da |
| `r2` | iz žrtvinog uobičajenog konteksta | da |
| `r3` | kao `r1`, ali i u zadnja 2 dana učenja | ne, pokus (`--run r3 --out <mapa>`) |

Napadi: password spray (T1110.003), zlouporaba valjanog računa (T1078), ponovna upotreba ukradenog tokena
AI agenta (T1550.001 / T1528).

## Skupovi

| skup | datoteke | što je |
|---|---|---|
| A1-DS-IAM-01 | `data.csv` | tko postoji: 38 identiteta s tipom, ulogama, jedinicom, lokacijom, načinom prijave i uobičajenim kontekstom |
| A1-DS-SEC-01 | `requests-<izvođenje>.csv` | svaki HTTP zahtjev izvođenja, redom: vrijeme, korak, akter, račun, adresa, uređaj, putanja i poznati ishod (NORMAL/ANOMALY, scenarij, tehnika) |
| | `plan-<izvođenje>.ndjson` | isti zahtjevi grupirani u sjednice; ovo laboratorij odigrava |
| A1-DS-TI-01 | `attack_*.csv`, `ti_indicator.csv`, `cve*.csv` | izvadak iz ATT&CK-a koji oznake koriste, simulirani indikatori, javni CVE zapisi |

A1-DS-EVENT-01 (ono što prototipovi zapišu dok primaju zahtjeve) nije u ovom paketu: to je izlaz izvođenja
laboratorija i spaja se sa zahtjevima preko `request_id`.

## Struktura

```
configs/         baseline.yaml: dani, izvođenja, seedovi, kontekst napada
generators/      plan/generate_plan.py generira paket (populacija i parametri scenarija su konstante na vrhu);
                 generators/lab/ sadrži javne referentne snimke i njihovo podrijetlo
data/            jedna mapa po skupu i verziji, svaka s metadata.json, manifest.json i checksums.sha256
docs/            registar skupova, kartica svakog skupa, model podataka, metodologija generiranja
schemas/         JSON Schema svake tablice
validation/      provjere sheme, ishoda i cjelovitosti te njihova izvješća
tests/           test ponovljivosti
releases/        zamrznute bilješke izdanja i manifesti
```

## Korištenje

Potreban je samo Python 3 (standardna biblioteka).

```sh
python3 generators/plan/generate_plan.py --all        # generira data/ za izvođenja iz configs/baseline.yaml
python3 validation/validate_schema.py 1.0
python3 validation/validate_ground_truth.py 1.0
python3 validation/validate_integrity.py 1.0
python3 tests/test_reproducibility.py 1.0
```

Zatim se `data/A1-DS-IAM-01/v1.0/data.csv` (kao `population.csv`) te `requests-<izvođenje>.csv` i
`plan-<izvođenje>.ndjson` iz `data/A1-DS-SEC-01/v1.0/` kopiraju u mapu `data/` laboratorija.

Ista konfiguracija, seed i datum `--created` daju bajt po bajt iste datoteke. Svaka verzija ostaje u svojoj
mapi i ne prepisuje se.

## Navođenje verzije

Rezultat testa navodi skup i verziju, npr. `A1-DS-SEC-01 v1.0`, uz generator, konfiguraciju i seed zapisane u
`metadata.json` te verzije i u `releases/`.

Dokumenti u `docs/` zasad su na engleskom.
