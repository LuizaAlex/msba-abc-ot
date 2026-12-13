# Standard comparison protocol (all datasets)

Same settings for every dataset so results are comparable. Change a setting only for a documented reason.

## Fixed settings
- Seeds: 15 paired seeds, 2026 to 2040 (`--runs 15 --seed 2026`). Seeds are repeated samples, not independent incidents.
- Budget: 395 inspections = 20 initial scans + 15 rounds x 25.
- Pool: 5000 candidates per seed (`--pool-size 5000`); a smaller pool only if the dataset cannot fill it, and then it is stated.
- Warm start: 3 attacks guaranteed in the initial scan, identical for every strategy (`--seed-attacks 3`).
- Prevalence: natural, and 5% attacks (`--attack-fraction 0.05`).
- Split: whole held-out groups (`--group-split`); extra check with whole capture files as groups.
- Model: PCA(8) + random forest. ABC: colony 10, 8 iterations. GA: population 30, 25 generations. MSBA-ABC: greedy share 0.4.
- Weights: alpha 1, beta 0.15, gamma 0, lambda 0.
- Cost: constant (`--constant-cost`) in all main tables. Variable cost only in the gamma sweep, assigned independently of labels and features.

## Strategies, metrics, statistics
- Strategies in the main tables: random, greedy, abc, bams_abc (MSBA-ABC), ga. Other variants (topb, mix_*, uncertainty, rho_g and iteration variants) are ablations only.
- Metrics: discovery AUC, attacks found, benign inspected, final and curve-mean held-out macro-F1, selector time.
- Statistics: paired t 95% CI, exact sign-flip permutation test, Holm correction over 4 comparisons (MSBA-ABC against each other strategy); report effect sizes beside p-values.
- Tables: `analysis/paper_tables.py RESULT_DIR --dataset modbuswin --inspections 395`.

## Per-dataset checklist
1. Fresh official download; SHA-256 of every file in `datasets/MANIFEST.sha256`.
2. Audit: file inventory, label provenance, clock alignment, coverage gaps, separability and leakage probes.
3. Deterministic preprocessing script in the repository.
4. Main tables at natural prevalence and 5% attacks, then leave-capture-out, window-design variants, attack-type recall, component ablation.
5. Sweeps (cost gamma, beta, lambda) on one primary dataset only (IEC 61850), natural prevalence.
6. Write the claims that the data support and the ones it does not.

## Datasets done
- CIC IEC 61850 SV (see docs). CIC Modbus 2023 compromised-SCADA: `modbus/`, doc "CIC Modbus 2023 compromised-SCADA: audit, benchmark and results".
- CIC DoHBrw-2020: `doh/`, `docs/DoHBrw2020.md`. Departures from the standard: pool 3,000 and a fixed capture hold-out (one benign capture + one tool per seed) in the leave-capture runs. Hash manifest: `datasets/MANIFEST_doh.sha256`.
- CIC IoV 2024: `ciciov/`, `docs/CICIoV2024.md`; row split only (no capture or time structure; label recoverable from the CAN ID), supplementary. Hash manifest: `datasets/MANIFEST_ciciov.sha256`.
- CICMalAnal2017: `cicmal/`, `docs/CICMalAnal2017.md`; leave-group-out (74 family or capture-day groups) plus row split, 1 flow in 3 kept. Hash manifest: `datasets/MANIFEST_cicmal.sha256`.
- Summary of all datasets: `docs/RESULTS_SUMMARY.md`; links to the Claude Docs: `docs/DOCS_INDEX.md`.

## Notes added 10 Dec 2026
- Environment: results were produced with the versions in `requirements.lock.txt`. The original IEC 61850 results used scikit-learn 1.8.0 / numpy 2.4.2; rerunning with the newer versions moved mean differences by up to about 4%, inside the confidence intervals (see the IEC 61850 doc). Install from the lock file to reproduce exactly.
- The cost, beta and lambda sweeps were run on IEC 61850 and repeated on CIC Modbus 2023 (`modbus/run_modbus_sweeps.sh`) as a second check; the protocol still treats IEC 61850 as the primary sweep dataset.
- A comparison that sits on the significance boundary (for example MSBA-ABC against GA at 5% attacks on IEC 61850) is reported as a near tie, not as a difference.
