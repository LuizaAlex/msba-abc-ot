# Runtime (Reviewer 3, comment 5)
Source: the `seconds` fields saved in every run file (`results/<run>/modbuswin/run_*.json`), standard protocol (15 rounds of 25, 395 inspections, ABC colony 10 / 8 iterations, GA 30 x 25), MacBook Air M1 8 GB, CPU only, runs executed one after another (strategy order rotated per seed). Mean seconds per run, 15 seeds. Stages: fit = PCA+RF refit each round; score = predict_proba + entropy on the pool; select = choosing the batch; evaluate = held-out F1 (evaluation overhead, not part of the method; not in "total").
| Run (pool) | Strategy | fit | score | select | total (fit+score+select) |
|---|---|---|---|---|---|
| CIC-IoV row 5% (5000) | Random / Greedy | 2.7 | 0.48 | 0.00 | 3.2 |
| | ABC | 2.70 | 0.48 | 0.03 | 3.21 |
| | MSBA-ABC | 2.71 | 0.47 | 0.03 | 3.21 |
| | GA | 2.70 | 0.46 | 0.29 | 3.45 |
| DoH leave-capture 5% (3000) | Greedy / ABC / MSBA-ABC / GA | 2.9-3.0 | 0.4 | 0 / 0.03 / 0.03 / 0.29 | 3.35 / 3.23 / 3.46 / 3.51 |
| Modbus (5000) | Greedy / ABC / MSBA-ABC / GA | 3.7-4.2 | 0.6-0.7 | 0 / 0.04 / 0.04 / 0.43 | 4.27 / 4.66 / 4.89 / 5.00 |
Reading: the model refit dominates (about 85%); selection is 0.03-0.04 s per run for ABC and MSBA-ABC (about 2 ms per round), 0.3-0.4 s for GA. The paper's 7.3 / 7.1 / 3.7 s (MSBA-ABC / ABC / Greedy on CICIoV2024) come from an earlier configuration and are replaced. Differences between ABC and MSBA-ABC are within run-to-run noise.
Single-decision latency: `python3 analysis/latency_bench.py results/ciciov_bench/windows.csv --window 1000 6000 20000 --batch 25 1 --reps 30` (replaces paper Section 6.7).

## Single-decision latency (MacBook Air M1, Python 3.13, scikit-learn 1.10.0; 395 labelled rows, 30 repetitions, median / 95th percentile, ms)
| Window | score (predict_proba + entropy) | select B=25: Greedy | ABC | MSBA-ABC | GA |
|---|---|---|---|---|---|
| 1,000 | 26.6 / 88.0 | 0.02 | 1.79 / 4.70 | 1.76 / 5.35 | 20.5 / 42.8 |
| 6,000 | 39.3 / 95.0 | 0.07 | 1.67 / 3.13 | 1.73 / 1.93 | 18.8 / 26.3 |
| 20,000 | 52.4 / 160.3 | 0.20 | 1.66 / 1.81 | 2.11 / 2.37 | 18.6 / 20.6 |
Refit of PCA+RF on 395 rows: 178 ms median. With B=1 MSBA-ABC selects 0.02 ms because ceil(0.4*1) = 1 slot is a greedy anchor and ABC gets none: it is Greedy by construction at B=1 (the paper's single-item benchmark therefore measured greedy selection). Report B=25.
