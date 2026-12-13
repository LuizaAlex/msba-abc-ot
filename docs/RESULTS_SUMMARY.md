# Results summary (clean repository, 11 Dec 2026)

Protocol: `PROTOCOL.md` (15 paired seeds 2026-2040, 395 inspections, warm start 3, constant cost, PCA8+RF, Holm over 4). Details per dataset in `docs/` and in the Claude Docs listed in `docs/DOCS_INDEX.md`.

| Dataset | Primary setting | MSBA-ABC vs ABC | MSBA-ABC vs Random | MSBA-ABC vs GA | MSBA-ABC vs Greedy |
|---|---|---|---|---|---|
| IEC 61850 SV (12-event windows) | natural prevalence, whole groups held out | +19,387 (15/15) | +38,188 (15/15) | -14,828 (0/15) | -17,589 (0/15) |
| IEC 61850 SV | 5% attacks | +24,064 (15/15) | +33,138 (15/15) | near tie (-690 +/- 822, p 0.095, 6/15) | -25,036 (0/15) |
| Modbus 2023 compromised-SCADA (10 s windows, 88,662 windows, 1.22% attacks) | natural | beats 15/15 (Holm 0.0002) | beats 15/15 | beats 15/15 | -1,855 (0/15) |
| Modbus | 5% attacks | beats | beats | tie (-395, p 0.479) | loses |
| DoHBrw-2020 (5 captures) | leave-capture-out, 5% | +17,938 (15/15) | +23,272 (15/15) | +4,238 (14/15) | -5,572 (1/15) |
| DoHBrw-2020 | row split, 5% | +22,515 | +27,725 | +7,817 (15/15) | -8,831 (0/15) |
| CIC-IoV 2024 (1.4M CAN frames, row split, supplementary) | natural 13.1% | +22,172 (15/15) | +34,942 (15/15) | -8,894 (0/15) | -24,651 (0/15) |
| CIC-IoV 2024 | 5% attacks | +24,112 (15/15) | +31,090 (15/15) | +3,497 +/- 1,357 (13/15) | -16,739 (0/15) |
| CICMalAnal2017, 60 s windows (36,471, leave-group-out) | 5% malware | +1,595 +/- 1,302 (Holm 0.063) | +1,706 (Holm 0.0085) | +182 (n.s.) | -792 (n.s.) |
| CICMalAnal2017, 60 s windows | natural 48.7% | +7,020 (Holm 0.0005) | +11,330 (Holm 0.0002) | +1,407 (n.s.) | -1,967 (n.s., Holm 0.10) |
Natural prevalence on DoH is 92.7% malicious and saturated (not informative). IEC values were reproduced in the clean repository with newer library versions and differ slightly from the original project (e.g. MSBA-ABC minus ABC +19,387 vs +19,038 at natural prevalence). All differences are discovery AUC, paired over 15 seeds, with 95% CI and Holm p in each run's `paired.csv` / paper_tables output.

## Findings that hold across datasets
- MSBA-ABC beats conventional ABC and Random on every dataset and setting.
- Greedy (exact score ranking, lambda 0) is the upper bound on yield and discovery AUC; the hybrid never beats it on attacks found or AUC.
- Greedy share rho_g drives yield. ABC fill finds more attacks than a random fill at the same greedy share (Modbus +30.5 at 5%, DoH +10.8 / +25.2).
- Cost, beta and lambda sweeps (IEC primary, Modbus repeat): gamma works when costs differ (Modbus: -23% cost, same attacks) but a cost-aware sort is more cost-efficient; beta and lambda have no effect.
- Capture confound: IEC file identification 62.5% (chance 6.2%); Modbus 15.9% (chance 6.7%); DoH capture identification 0.998 AUC and row-split AUC 1.0000 vs 0.833 leave-capture-out.

## Where the hybrid beats Greedy
On CIC-IoV 2024 the hybrid has higher held-out F1 than Greedy (natural: final +0.143 +/- 0.017, curve-mean +0.138 +/- 0.020) but finds fewer attacks (-120.1): a yield-for-F1 exchange, because Greedy inspects almost only attacks (33 benign of 395) and its classifier sees little benign traffic. CIC-IoV is trivially separable (label = CAN ID), so this is supplementary.

### Greedy share 80% at 5% attacks (all four datasets)
MSBA-ABC rho_g 80% minus Greedy, attacks found: IEC 61850 +0.0; Modbus +0.1 +/- 0.1 (fresh seeds); DoH +5.3 +/- 7.8 (leave-capture-out), +2.3 +/- 11 (row split); CIC-IoV +31.2 +/- 7.9, confirmed on fresh seeds +46.0 +/- 8.2 and bytes-only +27.2 +/- 13.6. Discovery AUC: 5-6% lower on IEC and Modbus, level on DoH, higher on CIC-IoV (+4,778 +/- 2,010 on fresh seeds). F1 higher on Modbus and CIC-IoV, unchanged on IEC and DoH. At natural prevalence Greedy keeps the higher yield; default rho_g 40% trails Greedy everywhere. rho_g 80% was chosen post hoc.

### Modbus (equal yield)
5% attacks, rho_g 80%: same attacks (+0.1 +/- 0.1 on fresh seeds 2041-2055), same final F1, curve-mean F1 +0.070 +/- 0.019 (+0.096 +/- 0.022 on seeds 2026-2040), discovery AUC -3,201 +/- 849. Not found on IEC 61850 (+0.003 +/- 0.005, F1 ceiling) or DoH.

## Not run / open
CIC-IoV gamma and forensic-anchoring reruns; DoH lambda study, DoH equal-yield control, DoH extracted-file hash manifest.

## CICMalAnal2017
Single flows are almost uninformative (RF AUC 0.65), so at flow level no strategy beats Random at 5% (limit case). 60-second windows of each capture reach RF AUC 0.86-0.88 under leave-file and leave-family splits; on them MSBA-ABC beats Random everywhere and ABC in three of four settings, is level with GA and not significantly behind Greedy except on the natural row split. rho_g 80% is level with Greedy. See `docs/CICMalAnal2017.md`.
