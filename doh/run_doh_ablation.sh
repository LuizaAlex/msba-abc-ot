#!/bin/bash
# Component ablation of MSBA-ABC on DoHBrw-2020 (replaces the old V56 ablation tables in the reviewer-3 response).
# Same variants as modbus/run_modbus_ablation.sh, 5% malicious (natural prevalence is saturated, not informative).
#  doh_abl_cap : leave-capture-out (primary), pool 3000, holdout pairs cycled   doh_abl_row : original row split, pool 5000
# usage (repo root, venv active):  caffeinate bash doh/run_doh_ablation.sh      (resumable; ~2x the time of run_doh.sh per split)
export PYTHONWARNINGS=ignore
ORDER="random greedy topb abc abc_i200 bams_abc bams_rg20 bams_rg60 bams_rg80 bams_i200 mix_rand40 mix_unc40 uncertainty ga"
STRATS="random greedy topb abc abc_i200 bams_abc bams_rg20 bams_rg60 bams_rg80 bams_i200 mix_rand40 mix_unc40 uncertainty ga"
for spec in "doh_abl_cap|results/doh_bench_byepoch/windows.csv|3000|--group-split --holdout-file doh/holdout_pairs.txt" \
            "doh_abl_row|results/doh_bench/windows.csv|5000|"; do
  IFS='|' read -r name csv pool extra <<< "$spec"
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$csv" --pool-size "$pool" $extra --attack-fraction 0.05 \
    --runs 15 --seed-attacks 3 --constant-cost --strategies $STRATS --out "results/$name" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 -W ignore analysis/ablation_table.py "results/$name" --ref bams_abc --order $ORDER
done
echo "=== attack types found (leave-capture-out, 5%) ==="
python3 -W ignore analysis/type_recall.py results/doh_cap_a05 results/doh_bench_byepoch/windows.csv
