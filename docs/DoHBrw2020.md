# CIC DoHBrw-2020: audit, benchmark and results

Run date 11 Dec 2026. Scripts: `doh/doh_build.py`, `doh/doh_probe.py`, `doh/run_doh.sh`, `doh/run_doh_ablation.sh`, `doh/holdout_pairs.txt`.
Result folders: `results/doh_cap_a05`, `doh_cap_nat`, `doh_row_a05`, `doh_row_nat`, `doh_abl_cap`, `doh_abl_row`.
Environment: versions in `requirements.lock.txt` (scikit-learn 1.10.0, numpy 2.5.5, pandas 3.1.2).

## Summary
- Fresh official download (Total_CSVs, BenignDoH-NonDoH, MaliciousDoH; zip MD5s verified, SHA-256 in `datasets/CIC-DoHBrw2020/zip_hashes`).
- Benchmark: layer-2 flows, benign DoH vs malicious DoH. 269,643 rows, 268,853 after removing 790 exact duplicate feature vectors; 29 features (Duration + 28 statistics; IPs, ports, timestamp excluded). No feature vector occurs in both classes.
- Every row traces to one of five captures; class and capture are fully confounded (each class was recorded on its own dates with its own tools).
- Random row split: label AUC 1.0000. One benign capture + one tool held out: mean AUC 0.833, min 0.514. The row split measures capture memorisation.
- Natural prevalence is 92.7% malicious (inverted), so natural-prevalence runs saturate; 5% malicious is the informative scenario.

## Captures
| Capture | Class | Dates | Rows (after dedupe) |
|---|---|---|---|
| Firefox | benign | 9-20 Dec 2019 | 15,649 |
| Chrome | benign | 12-14 Jan 2020 | 3,485 |
| iodine | malicious | 18-23 Mar 2020 | 46,517 |
| dnscat2 | malicious | 23-29 Mar 2020 | 35,744 |
| dns2tcp | malicious | 30 Mar-1 Apr 2020 | 167,458 |

l2-benign (19,807 rows) is the subset of the browser all.csv files touching a listed DoH server; l2-malicious has 249,836 rows (133 tool-file rows are not in it).

## Capture-confound probes
- Best single-feature AUC 0.77 (PacketLengthMean); median 0.62.
- Benign capture identification (Firefox vs Chrome) AUC 0.998; malicious tool identification 0.962 (chance 0.33).
- Leave-(benign capture, malicious tool)-out AUC: Firefox+iodine 0.864, Firefox+dnscat2 0.821, Firefox+dns2tcp 0.514, Chrome+iodine 0.994, Chrome+dnscat2 0.973, Chrome+dns2tcp 0.835.

## Design (standard protocol with two documented departures)
15 paired seeds 2026-2040; 395 inspections; warm start 3 attacks; PCA8+RF; constant cost; five strategies; paired t 95% CI, sign-flip permutation, Holm over 4.
- Pool 3,000 in the leave-capture runs (Chrome has only 3,485 benign rows), 5,000 in the row-split runs.
- Fixed hold-out of one benign capture and one tool per seed, six combinations cycled (a random capture split left the pool with 0 or 3,485 benign rows in 9 of 15 seeds). Seeds sharing a combination are less independent.
- Hash manifest of the extracted files: `datasets/MANIFEST_doh.sha256` (13,640 files).

## Main results (discovery AUC; attacks found; final F1)
Leave-capture-out, 5% malicious: Random 5,309 (24.4; 0.315); Greedy 34,153 (133.1; 0.365); ABC 10,644 (54.3; 0.362); MSBA-ABC 28,582 (125.9; 0.344); GA 24,344 (117.2; 0.371).
MSBA-ABC minus: Random +23,272 (15/15), ABC +17,938 (15/15), GA +4,238 +/- 1,148 (14/15), Greedy -5,572 +/- 3,172 (1/15); Holm p <= 0.0038.

Row split, 5% malicious: Random 4,688; Greedy 41,243; ABC 9,898; MSBA-ABC 32,412 (157.6; 0.519); GA 24,596. MSBA-ABC minus GA +7,817 (15/15), minus Greedy -8,831 (0/15).

Natural prevalence (92.7% malicious): saturated, all strategies inspect 373-394 malicious of 395; differences under 5% of the AUC. Leave-capture-out: Greedy 77,404, GA 76,715, MSBA-ABC 76,676, ABC 76,036, Random 73,539 (MSBA-ABC vs GA -39, p 0.67). Greedy's F1 collapses when attacks are the majority (row split 0.552 vs Random 0.854) because it inspects almost no benign flows.

## Component ablation (5% malicious)
| Variant | Attacks LCO | vs MSBA-ABC | F1 final | Attacks row | vs MSBA-ABC | F1 final |
|---|---|---|---|---|---|---|
| Random | 24.4 | -101.5 | 0.315 | 22.0 | -135.6 | 0.476 |
| ABC, 8 iterations | 54.3 | -71.7 | 0.362 | 50.8 | -106.8 | 0.493 |
| ABC, 200 iterations | 90.1 | -35.8 | 0.352 | 89.6 | -68.0 | 0.539 |
| Uncertainty sampling | 84.6 | -41.3 | 0.367 | 92.5 | -65.1 | 0.559 |
| MSBA-ABC rho_g 20% | 109.3 | -16.7 | 0.337 | 112.7 | -44.9 | 0.489 |
| Top 40% + random fill | 115.1 | -10.8 | 0.317 | 132.4 | -25.2 | 0.491 |
| GA | 117.2 | -8.7 | 0.371 | 128.0 | -29.6 | 0.551 |
| MSBA-ABC rho_g 40% (default) | 125.9 | ref | 0.344 | 157.6 | ref | 0.519 |
| Greedy | 133.1 | +7.2 | 0.365 | 182.1 | +24.5 | 0.550 |
| MSBA-ABC rho_g 60% | 134.9 | +9.0 | 0.353 | 177.6 | +20.0 | 0.547 |
| Top 40% + uncertainty fill | 136.0 | +10.1 | 0.357 | 180.5 | +22.9 | 0.545 |
| Exact top-B sort | 136.3 | +10.4 | 0.356 | 178.8 | +21.2 | 0.537 |
| MSBA-ABC, 200 iterations | 137.0 | +11.1 | 0.377 | 173.8 | +16.2 | 0.549 |
| MSBA-ABC rho_g 80% | 138.5 | +12.5 | 0.362 | 184.3 | +26.7 | 0.559 |

- Greedy share drives yield; held-out F1 does not fall as it rises, so rho_g is a yield control, not a yield-versus-F1 trade-off. The old "Greedy has the lowest F1" finding (previous data mix) is not reproduced.
- ABC fill vs random fill at the same 40% greedy share: +10.8 +/- 4.6 attacks (LCO), +25.2 +/- 4.0 (row); F1 +0.027 +/- 0.052 and +0.028 +/- 0.023.
- Under leave-capture-out no F1 difference against MSBA-ABC excludes zero.
- Attack types: no strategy finds all three tools in any seed (each seed's pool holds only two tools); shares follow the pool (dns2tcp 53-56%, iodine 25-28%, dnscat2 18-19%). No diversity claim.
- Curve-mean F1, rho_g 80% vs Greedy on DoH: -0.008 +/- 0.031 (LCO), -0.011 +/- 0.025 (row): no window here.

## What the old DoH pipeline did differently
Old processed file: 712,981 rows (545,464 benign, 167,517 malicious = 23.5%), 31 features including SourcePort and DestinationPort, 3,117 duplicate rows kept, no provenance, raw files deleted, stratified row split. 167,517 malicious rows is almost exactly dns2tcp alone (167,486). Random inspection finding 93.8 attacks of 395 matches the 23.5% prevalence. Old numbers cannot be reproduced and are replaced by the runs above.

## Redundancy penalty (lambda) (`doh/run_doh_lambda.sh`; results `doh_lam_l0`, `doh_lam_l0.5`, `doh_lam_l1`)
5% malicious, leave-capture-out, pool 3000, 15 paired seeds, constant cost. Paired difference versus lambda 0 (mean +/- 95% t half-width, no multiplicity correction):
| Strategy | lambda | attacks | discovery AUC | final F1 |
|---|---|---|---|---|
| MSBA-ABC | 0.5 | +5.1 +/- 3.9 (125.9 -> 131.1) | +758 +/- 620 | +0.026 +/- 0.047 |
| MSBA-ABC | 1 | +4.9 +/- 3.1 (-> 130.8) | +509 +/- 601 | +0.040 +/- 0.044 |
| ABC | 0.5 / 1 | -1.4 +/- 2.7 / +1.4 +/- 3.7 | n.s. | n.s. |
| GA | 0.5 / 1 | +0.1 +/- 3.1 / +1.6 +/- 4.2 | n.s. | n.s. |
Greedy and exact top-B ignore lambda (identical). Small gain (about 4%) for MSBA-ABC only, in attacks, not in AUC or F1; not dose-dependent. Greedy finds 133.1.
