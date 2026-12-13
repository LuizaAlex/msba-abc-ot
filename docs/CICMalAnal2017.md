# CICMalAnal2017: audit, benchmark and results (12 Dec 2026)
Full write-up: Claude Doc "CICMalAnal2017: audit, benchmark and results".
Scripts: `cicmal/cicmal_audit.py`, `cicmal_sample.py`, `cicmal_probe.py`, `cicmal_build.py`, `run_cicmal.sh`. Results: `results/cm_fam_a05`, `cm_fam_nat`, `cm_row_a05`, `cm_row_nat`.
Data: `datasets/CIC-MalAnal2017` (5 zips MD5-verified; `datasets/MANIFEST_cicmal.sha256`, 2,131 files).

## Audit
2,126 files, 2,616,579 CICFlowMeter flows (benign 1,205,515; adware 424,147; scareware 400,841; ransomware 348,943; SMS malware 237,133; 42 families). Label noise: 4,695 BENIGN-labelled flows in malware captures, 10,269 flows labelled as another category in 11 files; authors' row labels used. RF AUC 0.65 for random split, split by file and split by family: not confounded, hard task. Capture identification weak (benign day 9.5%, family 8.1%).

## Results (15 paired seeds; 872,007 flows, 74 groups, pool 5,000)
5% malware, leave-group-out: AUC Random 5,192, Greedy 5,302, ABC 4,948, MSBA-ABC 4,847, GA 5,212; attacks 22-25 of 395 (chance level). MSBA-ABC minus others: all non-significant (Holm >= 0.23). Row split: same.
Natural (53.7% malware): MSBA-ABC 45,230, Greedy 44,625, GA 44,183, Random 43,448, ABC 42,909. MSBA-ABC minus ABC +2,321 +/- 1,350 (13/15, Holm 0.0083); others non-significant. F1: Greedy 0.414, MSBA-ABC 0.468 (+0.054 +/- 0.018 over Greedy), Random 0.501.
rho_g 80% vs Greedy: no difference (5%: -1.2 +/- 3.6 attacks; natural +5.2 +/- 6.7). Limit case: the scorer has almost no signal, so no strategy helps; the hybrid does no harm.

## 60-second windows: the usable benchmark (`cicmal/cicmal_windows.py`, `cicmal/run_cicmal_win.sh`; results `cmw_fam_a05`, `cmw_fam_nat`, `cmw_row_a05`, `cmw_row_nat`)
Single flows are almost uninformative (RF AUC 0.65; 0.56 with 395 labels; Protocol/Destination Port and PCA do not matter) and malware captures are mostly background traffic. 60 s windows of each capture (36,471 windows, 48.7% malware, 123 aggregate features, 74 groups): RF AUC 0.873 random split, 0.877 by file, 0.859 by family/benign day.
MSBA-ABC minus other, discovery AUC (Holm p):
| Run | Random | Greedy | ABC | GA |
|---|---|---|---|---|
| 5%, leave-group-out | +1,706 +/- 1,019 (0.0085) | -792 +/- 1,135 (0.31) | +1,595 +/- 1,302 (0.063) | +182 (0.78) |
| natural 48.7%, leave-group-out | +11,330 (0.0002) | -1,967 +/- 1,956 (0.10) | +7,020 (0.0005) | +1,407 (0.13) |
| 5%, row split | +1,534 (0.0063) | -697 (0.26) | +1,849 (0.0071) | +318 (0.34) |
| natural, row split | +10,771 (0.0002) | -5,556 (0.0004) | +6,124 (0.0004) | +890 (0.34) |
Attacks found at 5% (groups): Random 23.8, Greedy 38.5, ABC 25.1, MSBA-ABC 34.4, GA 33.0. rho_g 80% is level with Greedy everywhere. Window length chosen post hoc; other lengths not tested.
