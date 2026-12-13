# MSBA-ABC: budgeted prioritization of samples for OT security analysis

Code, benchmark builders and experiment scripts for **MSBA-ABC**, a hybrid Artificial Bee Colony (ABC) selector that decides which recorded network samples an analyst should inspect first when only a limited number can be inspected. It rebuilds every benchmark from the official dataset downloads and re-tests all strategies under one protocol (15 paired seeds, identical budget), so every number in the paper can be regenerated.



> **Datasets.** The datasets used here are not ours and are not included in this repository. They belong to the Canadian Institute for Cybersecurity (University of New Brunswick) and their original authors; see [Dataset ownership and attribution](#dataset-ownership-and-attribution).

> **Names.** The method is called **MSBA-ABC** in the paper. In the code its identifier is `bams_abc` (functions `bams_abc_select_batch`, settings dict `BAMS`, result files `run_bams_abc_<seed>.json`); both names refer to the same method. Variants used in ablations: `bams_rg<N>` = greedy share N %, `bams_rf<N>` = forensic-anchor share N %, `bams_i<N>` = N ABC iterations.

## Contents
1. [Method](#1-method)
2. [Main results](#2-main-results)
3. [Repository layout](#3-repository-layout)
4. [Installation](#4-installation)
5. [Datasets: where to get them](#5-datasets-where-to-get-them)
6. [Reproducing the experiments](#6-reproducing-the-experiments)
7. [Analysis scripts and outputs](#7-analysis-scripts-and-outputs)
8. [Protocol, caveats and limits](#8-protocol-caveats-and-limits)
9. [Documentation index](#9-documentation-index)
10. [Citation and license](#10-citation-and-license)

---

## 1. Method

At each round $t$ the analyst inspects a batch $S_t$ of $B = 25$ items from the unscanned pool $U_t$. A PCA + random-forest model, refitted on the labelled items, gives class probabilities $p_{ik}$ (class 0 is benign). Each item has an attack score $s_i = 1 - p_{i0}$, an uncertainty $u_i = -\sum_k p_{ik}\ln p_{ik}$ and an inspection cost $c_i$.

**Batch utility** (maximized by ABC and GA; `optimizers/abc_selector.py`):

$$F(S) = \sum_{i \in S} w_i - \lambda R(S), \qquad w_i = \alpha s_i + \beta u_i - \gamma c_i$$

where $R(S)$ is the mean pairwise cosine similarity of the (normalized) features in the batch. The main experiments use $\alpha = 1$, $\beta = 0.15$, $\gamma = 0$, $\lambda = 0$ and a constant cost. For $\lambda = 0$ the utility is additive, so an exact sort of $w_i$ is optimal: **Greedy is an upper bound on yield**, and no stochastic search over $F$ can exceed it.

**MSBA-ABC** composes each batch from three parts (`v56/selectors.py`, `bams_abc_select_batch`):

$$S_t = S_t^{\mathrm{g}} \cup S_t^{\mathrm{f}} \cup S_t^{\mathrm{a}}, \qquad n_{\mathrm{g}} = \lceil \rho_{\mathrm{g}} B \rceil,\quad n_{\mathrm{f}} = \lceil \rho_{\mathrm{f}} B \rceil\ (\text{multiclass only}),\quad n_{\mathrm{a}} = B - n_{\mathrm{g}} - n_{\mathrm{f}}$$

1. **Greedy anchors** $S_t^{\mathrm g}$: the $n_{\mathrm g}$ items with the highest attack score (default $\rho_{\mathrm g} = 0.4$).
2. **Forensic anchors** $S_t^{\mathrm f}$ (multiclass labels only, default $\rho_{\mathrm f} = 0.4$): repeatedly take the attack family with the least observed evidence and select the item most probable for it.
3. **ABC fill** $S_t^{\mathrm a}$: an Artificial Bee Colony search on the reduced pool that maximizes $F$ for the remaining slots.

The greedy share $\rho_{\mathrm g}$ acts as a yield control: larger values approach Greedy's yield, smaller values give the search more room.

**Compared strategies:** `random`, `greedy` (exact score sort), `abc` (conventional ABC over the whole pool), `ga` (genetic algorithm on the same utility) and `bams_abc` (MSBA-ABC).

**Metrics** (`evaluation/`, `analysis/`): discovery AUC (trapezoid area of cumulative attacks against cumulative cost), attacks found, final and curve-mean held-out macro-F1, Confirmed Coverage (attack families with at least $m = 3$ inspected samples), Evidence Balance (normalized entropy of the observed attack-family distribution), coverage-AUC. Statistics: paired $t$ 95 % intervals, exact two-sided sign-flip test over the $2^{15}$ sign patterns, Holm correction over four comparisons.

## 2. Main results

Discovery AUC of MSBA-ABC minus conventional ABC, Random and GA, paired over 15 seeds (positive means MSBA-ABC is ahead). Full tables, confidence intervals, Holm p-values and all settings are in [`docs/RESULTS_SUMMARY.md`](docs/RESULTS_SUMMARY.md) and the per-dataset documents.

| Dataset and setting | vs ABC | vs Random | vs GA |
| --- | --- | --- | --- |
| IEC 61850 SV, natural | **+19,387** | **+38,188** | -14,828 |
| IEC 61850 SV, 5 % attacks | **+24,064** | **+33,138** | near tie (-690) |
| CIC Modbus 2023, natural | **+12,468** | **+16,102** | **+5,192** |
| CIC Modbus 2023, 5 % attacks | **+23,950** | **+32,552** | tie (-395) |
| DoHBrw-2020, leave-capture-out, 5 % | **+17,938** | **+23,272** | **+4,238** |
| CIC-IoV 2024, natural | **+22,172** | **+34,942** | -8,894 |
| CIC-IoV 2024, 5 % attacks | **+24,112** | **+31,090** | **+3,497** |
| CICMalAnal2017, 60 s windows, 5 % | +1,595 (Holm 0.063) | **+1,706** | +182 (tie) |
| CICMalAnal2017, 60 s windows, natural | **+7,020** | **+11,330** | +1,407 (n.s.) |

Bold: MSBA-ABC ahead with Holm-adjusted p < 0.05. Findings that hold across datasets:

* MSBA-ABC finds far more attacks than conventional ABC at the same runtime (1.2 to 2.9 times as many) and beats Random in every setting.
* Greedy is the upper bound on yield at the default greedy share (40 %), so the default hybrid trails it on yield.
* With a greedy share of 80 % and 5 % attacks MSBA-ABC matches Greedy's yield on all five datasets and exceeds it on CIC-IoV 2024 (+31 attacks; +46 on fresh seeds), with higher held-out F1 on CIC Modbus 2023 and CIC-IoV 2024. The 80 % value was chosen after seeing results and was confirmed on fresh seeds.
* On multiclass CIC-IoV 2024 at 5 % attacks MSBA-ABC finds 224.0 attacks against 201.7 for Greedy (+22.3, 14/15 seeds) with higher confirmed coverage, evidence balance and F1.
* The redundancy penalty $\lambda$ has no measurable effect; the cost term $\gamma$ reduces cost by 14 to 23 % but a cost-aware exact sort is more cost-efficient.
* A hybrid with the same greedy share and an uncertainty-sampling fill finds more attacks than MSBA-ABC on three datasets, so no superiority over every simple hybrid is claimed.
* Run time: model refit is about 85 % of a run; selection takes about 2 ms per round for ABC and MSBA-ABC and about 20 ms for GA ([`docs/RUNTIME.md`](docs/RUNTIME.md)).

## 3. Repository layout

```
v56/                 experiment runner (run_v56.py) and the ABC, GA and MSBA-ABC selectors (selectors.py)
models/              PCA + random-forest scorer and entropy
strategies/          Random and Greedy baselines
optimizers/          batch fitness F(S) shared by ABC, GA and MSBA-ABC
evaluation/          discovery AUC, confirmed coverage, evidence balance
analysis/            result tables (paper_tables, ablation_table, sweep_table, forensic_table, type_recall),
                     capture_probe (leakage probe), latency_bench (single-decision latency)
iec61850/            CIC IEC 61850 SV: audits, window builder, run scripts
modbus/              CIC Modbus 2023 (compromised SCADA): pcap audit, window builder, run scripts
doh/                 DoHBrw-2020: builder (with capture tracing), probes, run scripts
ciciov/              CIC-IoV 2024: audit, builder, run scripts (forensics, gamma/lambda, greedy-share window)
cicmal/              CICMalAnal2017: audit, sampling, flow and 60 s window builders, run scripts
data/                the World container (hidden labels, scan mask) and its factory used by the runner
docs/                per-dataset write-ups, results summary, runtime, documentation index
datasets/            hash manifests only (SHA-256); the data themselves are NOT in the repository
results/             regenerated outputs (git-ignored)
PROTOCOL.md          the standard comparison protocol
requirements*.txt    dependencies (the lock file pins the versions used for the results)
```

Every source file starts with a comment stating its scope, and every `run_*.sh` states what it answers and how to call it.

## 4. Installation

Tested with Python 3.13 on macOS (Apple silicon). No GPU is needed; no `tshark` is needed (the Modbus and IEC builders parse the captures in pure Python).

```bash
git clone <REPOSITORY_URL> msba-abc-ot && cd msba-abc-ot
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.lock.txt          # exact versions used for the results
python3 -m v56.run_v56 --self-test            # prints "V56 SELF-TEST PASSED"
```

`requirements.txt` lists the unpinned packages (numpy, scikit-learn, pandas, matplotlib; scipy is also required). Results were produced with numpy 2.5.5, pandas 3.1.2, scikit-learn 1.10.0 and scipy 1.18.1. Newer library versions moved mean differences by up to about 4 % in a check on IEC 61850, inside the confidence intervals, so install from the lock file to reproduce the numbers exactly.

On macOS, prefix long runs with `caffeinate` to keep the machine awake. All run scripts are resumable: finished (strategy, seed) files are skipped.

## 5. Datasets: where to get them

### Dataset ownership and attribution

All five datasets were created and published by the Canadian Institute for Cybersecurity (CIC), University of New Brunswick, and their original authors. **We do not own, host or redistribute them**, and we claim no rights over them. They remain subject to the terms stated on their official pages.

* This repository contains only our own code and SHA-256 lists of the files we used, so that you can check that your download is identical. It contains no dataset files, no packet captures and no raw or derived data tables; `datasets/` and `results/` are git-ignored.
* The benchmark files built by the scripts (`windows.csv`) are derived from the datasets. They are created on your machine and are not published here.
* If you use a dataset, please cite its authors; the citation is given on each official page.

### Where to download

Download each dataset from the official CIC page below, follow the download link on that page, and place it under `datasets/` exactly as shown.

| Dataset | Official page | Folder expected by the scripts | What is used |
|---|---|---|---|
| CIC IEC 61850 (Sampled Values) | https://www.unb.ca/cic/datasets/cic-iec-61850.html | `datasets/CIC-IEC61850/` containing `attack/{DoS,FDI_Voltage_Current,FDI_smpSynch,Replay}/SV/*.csv` and `event/SV/csv/*.csv` | SV packet CSVs of the four attacks and the event files |
| CIC Modbus 2023 | https://www.unb.ca/cic/datasets/modbus-2023.html | `datasets/CIC-Modbus2023/Modbus Dataset/` containing `attack/compromised-scada/{substation-wide-capture, attack logs}` and `benign/` | compromised-SCADA pcaps and attack logs |
| CIRA-CIC-DoHBrw-2020 | https://www.unb.ca/cic/datasets/dohbrw-2020.html | `datasets/CIC-DoHBrw2020/` containing `Total/`, `BenignDoH-NonDoH/CSVs/<browser>/`, `MaliciousDoH/CSVs/<tool>/` | layer-2 files `Total/l2-*.csv` and the per-capture `all.csv` files |
| CIC-IoV 2024 | https://www.unb.ca/cic/datasets/iov-dataset-2024.html | `datasets/CIC-IoV2024/` containing `decimal/decimal_*.csv` (extract `CICIoV2024.tar.xz`) | the six decimal CSVs |
| CICMalAnal2017 (Android malware flows, listed by CIC as CIC-AndMal2017) | https://www.unb.ca/cic/datasets/andmal2017.html | `datasets/CIC-MalAnal2017/zips/*.zip` (Adware, Benign, Ransomware, SMSmalware, Scareware CSV archives) unzipped into `datasets/CIC-MalAnal2017/extracted/<Category>/` | CICFlowMeter flow CSVs |

Notes:
* The IEC 61850 page lists the dataset as "CIC-IEC61850-2026"; the CICMalAnal2017 CSV archives are the "-CSVs.zip" files of the AndMal2017 page. If CIC reorganizes a page, the folder names above are what matters.
* Sizes on disk: IEC 61850 about 1.9 GB, Modbus 3.6 GB, DoHBrw-2020 2.0 GB, CIC-IoV 2024 0.6 GB, CICMalAnal2017 1.6 GB.

**Verify the downloads.** The tracked manifests list the SHA-256 of every file used. Run each check from the folder shown (`shasum -a 256 -c` on macOS, `sha256sum -c` on Linux); a mismatch means the download or extraction differs from the one behind the published results.

```bash
cd datasets
shasum -a 256 -c MANIFEST_iec61850.sha256                          # IEC 61850 (paths start with CIC-IEC61850/)
(cd CIC-Modbus2023  && shasum -a 256 -c ../MANIFEST.sha256)        # Modbus
(cd CIC-DoHBrw2020  && shasum -a 256 -c ../MANIFEST_doh.sha256)    # DoHBrw-2020
(cd CIC-IoV2024     && shasum -a 256 -c ../MANIFEST_ciciov.sha256) # CIC-IoV 2024 (archive and files)
(cd CIC-MalAnal2017 && shasum -a 256 -c ../MANIFEST_cicmal.sha256) # CICMalAnal2017
```

## 6. Reproducing the experiments

All experiments use the standard protocol in [`PROTOCOL.md`](PROTOCOL.md): 15 paired seeds (2026 to 2040), 395 inspections (20 initial scans, then 15 rounds of 25), pool of 5,000 candidates (3,000 where the dataset cannot fill it), 3 attacks guaranteed in the initial scan (identical for every strategy), natural prevalence and 5 % attacks, whole held-out groups for testing, PCA(8) + random forest, ABC colony 10 with 8 iterations, GA population 30 with 25 generations, MSBA-ABC greedy share 0.4, constant cost.

Each dataset has two steps: a deterministic **builder** that turns the official files into a `windows.csv` benchmark (columns `pcap` = group, `w`, `label`, `cat`, `n_req`, features), and a **run script** that calls the runner on it. Run everything from the repository root with the virtual environment active.

### CIC IEC 61850 (12 event files, 0.1 s windows)
```bash
python3 iec61850/iec61850_sv_audit.py datasets/CIC-IEC61850          # optional: audit
bash iec61850/run_iec_repro.sh                                       # builds results/iec61850_windows_12ev, runs natural and 5 %
# window-design robustness
python3 iec61850/iec61850_sv_windows.py datasets/CIC-IEC61850 --window 0.05 --out results/iec61850_w005
python3 iec61850/iec61850_sv_windows.py datasets/CIC-IEC61850 --window 0.5  --out results/iec61850_w05
python3 iec61850/iec61850_sv_windows.py datasets/CIC-IEC61850 --drop-synch  --out results/iec61850_windows_nosynch
bash iec61850/run_variants.sh
```

### CIC Modbus 2023 (compromised SCADA, 10 s windows)
```bash
ROOT="datasets/CIC-Modbus2023/Modbus Dataset"
python3 modbus/modbus_windows.py "$ROOT" --pcap-dir attack/compromised-scada/substation-wide-capture \
        --log-dir "attack/compromised-scada/attack logs" --window 10 --out results/modbus_cs_windows
bash modbus/run_modbus_cs.sh          # main tables: natural and 5 %
bash modbus/run_modbus_next.sh        # attack types found; 5 s and 30 s windows
bash modbus/run_modbus_byfile.sh      # leave-capture-out
bash modbus/run_modbus_ablation.sh    # component ablation
bash modbus/run_modbus_sweeps.sh      # cost (gamma), beta and lambda sweeps
bash modbus/run_window_check.sh       # confirmation of the greedy-share 80 % comparison on fresh seeds
```
`modbus/modbus_pcap_audit.py` is the optional pcap and clock audit (see its header for usage).

### DoHBrw-2020 (layer 2, leave-capture-out)
```bash
python3 doh/doh_build.py datasets/CIC-DoHBrw2020      # writes results/doh_bench and results/doh_bench_byepoch
bash doh/run_doh.sh                                   # leave-capture-out (primary) and row split
bash doh/run_doh_ablation.sh
bash doh/run_doh_lambda.sh
```

### CIC-IoV 2024 (supplementary: the CAN ID alone gives the label)
```bash
python3 ciciov/ciciov_build.py datasets/CIC-IoV2024 --out results
bash ciciov/run_ciciov.sh             # natural and 5 %, with and without the CAN ID
bash ciciov/run_ciciov_window.sh      # greedy shares 60 and 80 %
bash ciciov/run_ciciov_check.sh       # fresh seeds and bytes-only confirmation
bash ciciov/run_ciciov_forensic.sh    # multiclass forensics (benign + 5 attack families)
bash ciciov/run_ciciov_gamma.sh       # cost (gamma) and redundancy (lambda) studies
```

### CICMalAnal2017 (60 s windows)
```bash
python3 cicmal/cicmal_audit.py datasets/CIC-MalAnal2017/extracted --out results/cicmal_audit   # optional audit
python3 cicmal/cicmal_windows.py datasets/CIC-MalAnal2017/extracted --out results/cicmal_win60 --win 60   # repeat until it prints DONE
bash cicmal/run_cicmal_win.sh          # window benchmark (the usable one)
python3 cicmal/cicmal_build.py datasets/CIC-MalAnal2017/extracted --out results/cicmal_bench             # single flows; repeat until DONE
bash cicmal/run_cicmal.sh              # single-flow benchmark (limit case: almost no signal)
```
The builders are resumable and time-budgeted; call them again until they print `DONE`.

### Running the runner directly
```bash
python3 -m v56.run_v56 --datasets modbuswin --modbus-csv results/modbus_cs_windows/windows.csv --group-split \
        --pool-size 5000 --runs 15 --seed-attacks 3 --constant-cost \
        --strategies random greedy abc bams_abc ga --out results/my_run
```
Useful flags: `--attack-fraction 0.05` (5 % prevalence), `--group-split` (hold out whole groups) with `--holdout-file` (fixed held-out groups per seed), `--multiclass` (benign + attack families), `--pool-balanced`, `--cost-mode synthetic` with `--gamma` (cost study), `--beta`, `--lamb`, `--confirm-m` (default 3), `--seed 2041` (fresh seeds). Strategy names include `bams_rg20|60|80` (greedy share), `bams_rf0|20|60` (forensic share), `bams_i200` (200 ABC iterations), `mix_rand40` and `mix_unc40` (top 40 % by score plus a random or most-uncertain fill), `topb` (exact top-B sort of the utility), `uncertainty`.

## 7. Analysis scripts and outputs

Each run writes `results/<run>/modbuswin/run_<strategy>_<seed>.json` (curves, attacks found, F1, seconds per stage) plus `summary.csv`, `paired.csv` and `settings.json` (the exact settings of the run). The `modbuswin` folder name is the runner's generic window-benchmark loader; it is used for every dataset.

| Script | Purpose |
|---|---|
| `analysis/paper_tables.py RESULT_DIR --dataset modbuswin --inspections 395` | per-strategy table and paired differences of MSBA-ABC against the other four (95 % CI, sign-flip p, Holm) |
| `analysis/ablation_table.py RESULT_DIR --ref greedy --order ...` | any set of strategies against a reference |
| `analysis/sweep_table.py FOLDER=LABEL ...` | beta, lambda and gamma sweeps |
| `analysis/forensic_table.py RESULT_DIR` | confirmed coverage, evidence balance and F1 for multiclass runs |
| `analysis/type_recall.py RESULT_DIR WINDOWS_CSV` | attack types found by each strategy |
| `analysis/capture_probe.py WINDOWS_CSV` | capture-identification and leakage probe |
| `analysis/latency_bench.py WINDOWS_CSV --window 1000 6000 20000 --batch 25 --reps 30` | single-decision latency (scoring and selection) |

## 8. Protocol, caveats and limits

* **Seeds are repeated draws** of pool, split and initial scan from the same recordings, not independent incidents. With 15 seeds the exact test cannot give $p$ below about $6\times10^{-5}$; effect sizes and intervals are reported next to p-values.
* **Dataset audits come first.** Every dataset has an audit (provenance of labels, duplicates, capture identification, leakage probes). Findings that shaped the benchmarks: the CIC Modbus 2023 label is derived from the attack logs (never from the pcap file); DoHBrw-2020 class follows the capture, so leave-capture-out is primary and the natural 92.7 % malicious prevalence is saturated and not used as evidence; CIC-IoV 2024 is trivially separable by the CAN ID (supplementary); CICMalAnal2017 is almost uninformative on single flows, so 60 s windows are used.
* **Post-hoc choices** are marked as such: the greedy share of 80 % and the 60 s window were chosen after seeing results (the share was confirmed on fresh seeds).
* **Easy benchmarks.** IEC 61850, CIC Modbus 2023 and CIC-IoV 2024 are easy for the classifier, so the comparisons measure discovery speed, not detection accuracy. Costs in the $\gamma$ study are synthetic. Timings come from one laptop (MacBook Air M1).
* `config.py` holds the four settings the runner reads for multiclass runs: every strategy then ranks by the B3 score $s_i = \alpha(1 - p_{i0}) + \delta \sum_{k \in \text{unseen}} p_{ik}$ with $\alpha = 1$, $\delta = 2$ (`FORENSICS_MODE = "b3"`). Binary runs use the attack probability.

## 9. Documentation index

* [`PROTOCOL.md`](PROTOCOL.md): the standard protocol and the per-dataset checklist.
* [`docs/RESULTS_SUMMARY.md`](docs/RESULTS_SUMMARY.md): results of all datasets.
* [`docs/DoHBrw2020.md`](docs/DoHBrw2020.md), [`docs/CICIoV2024.md`](docs/CICIoV2024.md), [`docs/CICMalAnal2017.md`](docs/CICMalAnal2017.md): per-dataset audits and results.
* [`docs/RUNTIME.md`](docs/RUNTIME.md): stage-resolved run times and single-decision latency.
* [`docs/DOCS_INDEX.md`](docs/DOCS_INDEX.md): links to the longer write-ups kept outside the repository.

## 10. Citation and license

If you use these datasets, please cite the dataset papers listed on the CIC pages above.


