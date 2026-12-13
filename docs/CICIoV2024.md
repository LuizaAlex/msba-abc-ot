# CIC IoV 2024: audit, benchmark and results (11 Dec 2026)
Full write-up: Claude Doc "CIC IoV 2024: audit, benchmark and results" (https://claude.ai/artifact/HZKK589nxwtkVGBXTs8z1Z).
Scripts: `ciciov/ciciov_audit.py`, `ciciov/ciciov_build.py`, `ciciov/run_ciciov.sh`. Results: `results/ciov_row_nat`, `ciov_row_a05`, `ciov_noid_nat`, `ciov_noid_a05`.
Data: `datasets/CIC-IoV2024` (archive SHA-256 in `ARCHIVE_HASH.txt`; 22 extracted files in `datasets/MANIFEST_ciciov.sha256`).

## Audit
- 1,408,219 CAN frames (ID + DATA_0..7): 1,223,737 benign, 184,482 attacks (13.1%): DoS 74,663, RPM 54,900, SPEED 24,951, STEERING_WHEEL 19,977, GAS 9,991. Binary/decimal/hexadecimal folders are the same frames.
- Attack frames are 41 distinct vectors (benign: 3,547). No vector and no CAN ID is shared between benign and attack. Random split, row-order split and held-out attack family all give RF AUC 1.0000. No timestamps, no capture ids, one class per file: row split only, supplementary.

## Results (row split, 15 paired seeds, pool 5,000; MSBA-ABC minus other, discovery AUC)
| Run | Random | Greedy | ABC | GA |
|---|---|---|---|---|
| ID + bytes, natural (13.1%) | +34,942 | -24,651 | +22,172 | -8,894 |
| ID + bytes, 5% | +31,090 | -16,739 | +24,112 | +3,497 +/- 1,357 (13/15) |
| Bytes only, natural | +34,887 | -19,699 | +22,121 | -6,099 |
| Bytes only, 5% | +29,960 | -10,045 | +23,681 | +4,604 (15/15) |

Held-out F1, MSBA-ABC minus Greedy (final / curve-mean): natural +0.143 +/- 0.017 / +0.138 +/- 0.020; 5% +0.007 +/- 0.014 / +0.044 +/- 0.013; bytes-only natural +0.148 / +0.156; bytes-only 5% +0.036 / +0.054. The hybrid finds fewer attacks (-120.1 natural, -25.7 at 5%): a yield-for-F1 exchange, not a gain at equal yield.

## Greedy share sweep (ID + bytes; ciov_win_nat, ciov_win_a05), MSBA-ABC minus Greedy
| Run | Variant | Attacks | AUC | Final F1 | Curve-mean F1 |
|---|---|---|---|---|---|
| 5% | rho_g 60% | +22.7 +/- 10.7 | -4,888 (2/15) | +0.036 +/- 0.018 | +0.051 +/- 0.013 |
| 5% | rho_g 80% | +31.2 +/- 7.9 | +2,410 +/- 1,255 (14/15) | +0.048 +/- 0.012 | +0.049 +/- 0.009 |
| natural | rho_g 80% | -11.8 +/- 9.6 | -4,359 (0/15) | +0.089 +/- 0.020 | +0.090 +/- 0.021 |
At 5% with rho_g 80% the hybrid finds 244.6 attacks vs 213.4 for Greedy (final F1 0.996 vs 0.948). Post-hoc setting; CONFIRMED by `ciciov/run_ciciov_check.sh` (results `ciov_check_seeds`, `ciov_check_noid`), 5% attacks, MSBA-ABC minus Greedy:
| Run | Variant | Attacks | AUC | Final F1 | Curve-mean F1 |
|---|---|---|---|---|---|
| fresh seeds 2041-2055 | rho_g 60% | +40.3 +/- 8.1 | -2,623 (2/15) | +0.057 +/- 0.012 | +0.060 +/- 0.017 |
| fresh seeds 2041-2055 | rho_g 80% | +46.0 +/- 8.2 | +4,778 +/- 2,010 (14/15) | +0.063 +/- 0.011 | +0.059 +/- 0.013 |
| bytes only | rho_g 60% | +39.0 +/- 13.9 | +1,111 (8/15) | +0.059 +/- 0.014 | +0.058 +/- 0.019 |
| bytes only | rho_g 80% | +27.2 +/- 13.6 | +5,340 +/- 3,318 (14/15) | +0.042 +/- 0.010 | +0.052 +/- 0.014 |
Default rho_g 40% does not beat Greedy on yield in either check (-8.8, -6.8).

## Multiclass forensics (`ciciov/run_ciciov_forensic.sh`; results `ciov_fx_bal`, `ciov_fx_a05`, `ciov_fx_noid`; `analysis/forensic_table.py`)
Benign + 5 families (DoS, GAS, RPM, SPEED, STEERING_WHEEL), 15 paired seeds, row split, constant cost, confirm m = 3. Balanced pool = 500 rows per class (3000); 5% pool = 5000 rows, families in proportion to availability.
MSBA-ABC minus other (paired, 95% t half-width):
| Setting | Metric | Random | Greedy | ABC | GA | no forensic anchors (bams_rf0) |
|---|---|---|---|---|---|---|
| balanced | attacks | +52.9 | -5.9 (0/15) | +8.7 | +8.7 | +2.6 |
| balanced | evidence balance (final) | -0.009 | +0.210 (15/15) | -0.008 | +0.046 | +0.038 (14/15) |
| balanced | final macro-F1 | -0.201 | +0.315 | -0.145 | -0.108 | -0.100 |
| 5% | attacks | +199.3 | +22.3 +/- 9.1 (14/15) | +164.5 | +64.3 | +39.2 (15/15) |
| 5% | confirmed-coverage AUC | +1.46 | +0.43 (12/15) | +0.64 | -0.04 n.s. | +0.04 n.s. |
| 5% | evidence-balance AUC | -0.055 | +0.121 (15/15) | -0.017 n.s. | -0.016 n.s. | +0.022 n.s. |
| 5% | final macro-F1 | +0.086 n.s. | +0.149 (15/15) | +0.030 n.s. | -0.039 n.s. | +0.027 n.s. |
5% discovery AUC: MSBA-ABC minus Greedy -2,666 +/- 2,620 (5/15), n.s. Bytes-only (no CAN ID) balanced run matches the ID run.
Reading: Greedy loses balance (0.78 vs 0.99) and F1 (0.43 vs 0.75) when attack share is large; Random and ABC keep balance at least as well as MSBA-ABC; forensic anchors repair the balance lost to the greedy anchors (+0.038 over anchors off). At 5% the default hybrid finds more attacks than Greedy (+22) with better coverage, balance and F1. GA is level on coverage/balance and has the best F1, with fewer attacks.

## Cost term (gamma) and redundancy penalty (lambda) (`ciciov/run_ciciov_gamma.sh`; results `ciov_g_*`)
Binary, 5% attacks, pool 5000, 15 paired seeds, row split. gamma: synthetic inspection costs 1/2/4 independent of label and features (a mechanism test, not a real cost model); reference = gamma 0 under the same costs. lambda: constant cost.
Attacks per 100 cost units (attacks found), costs 1/2/4:
| gamma | MSBA-ABC | ABC | GA | topb (exact optimum of the score) | Greedy (cost-blind) |
|---|---|---|---|---|---|
| 0 | 20.3 (187.7) | 7.0 (64.2) | 18.2 (169.3) | 22.9 (211.3) | 22.8 (213.4) |
| 0.25 | 23.9 (177.7) | 7.3 (49.8) | 21.6 (120.9) | 30.4 (155.0) | 22.8 |
| 1 | 23.0 (164.0) | 4.4 (28.5) | 12.3 (53.7) | 19.5 (82.6) | 22.8 |
| 2 | 23.0 (164.7) | 4.1 (26.3) | 8.8 (37.3) | 19.5 (82.6) | 22.8 |
MSBA-ABC at gamma 0.25 vs gamma 0: -10.0 +/- 3.3 attacks, cost -179.5 +/- 10.5, attacks per 100 cost +3.5 +/- 0.5, discovery AUC -21,064, F1 -0.004 (n.s.). Larger gamma lowers yield and F1 further without improving the per-cost rate.
lambda 0 / 0.5 / 1: no effect for any strategy (MSBA-ABC attacks 187.7 / 187.6 / 188.5; every paired difference within its 95% interval). Same as IEC and Modbus.
