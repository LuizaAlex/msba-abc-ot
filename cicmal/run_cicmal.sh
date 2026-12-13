#!/bin/bash
# Standard protocol on CICMalAnal2017 (CICFlowMeter flows of Android apps, authors' row labels: BENIGN vs 4 malware categories).
# Groups = malware family (benign rows keep their capture's family) or 'Benign|capture date' (74 groups). 1 row in 3 kept (872,012 rows, 53.7% malware).
#  cm_fam_*: leave-group-out (random held-out groups per seed, primary)   cm_row_*: stratified row split (continuity)
# Prevalence: 5% malware and natural (53.7% malware, inverted). Strategies: five main + rho_g 60/80 (Greedy-comparison window).
# usage (repo root, venv active; first: python3 cicmal/cicmal_build.py datasets/CIC-MalAnal2017/extracted):  caffeinate bash cicmal/run_cicmal.sh   (resumable)
export PYTHONWARNINGS=ignore
run () { name="$1"; shift
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv results/cicmal_bench/windows.csv --pool-size 5000 --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc bams_rg60 bams_rg80 ga --out "results/$name" "$@" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 analysis/paper_tables.py "results/$name" --dataset modbuswin --inspections 395
  python3 -W ignore analysis/ablation_table.py "results/$name" --ref greedy --order greedy abc bams_abc bams_rg60 bams_rg80 ga
}
run cm_fam_a05 --group-split --attack-fraction 0.05
run cm_fam_nat --group-split
run cm_row_a05 --attack-fraction 0.05
run cm_row_nat
