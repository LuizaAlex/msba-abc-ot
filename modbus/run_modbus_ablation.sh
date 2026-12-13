#!/bin/bash
# Component ablation of MSBA-ABC on the Modbus compromised-SCADA benchmark (10 s windows, standard protocol).
#  bams_rg20/60/80  greedy-anchor share rho_g (default 40)
#  mix_rand40       top 40% by score + RANDOM fill (is the ABC fill better than random at the same greedy share?)
#  mix_unc40        top 40% by score + most-uncertain fill
#  bams_i200 / abc_i200   200 ABC iterations (does more search help?)
#  topb             exact top-B sort (additive optimum)
# usage (repo root, venv active):  caffeinate bash modbus/run_modbus_ablation.sh      (resumable)
export PYTHONWARNINGS=ignore
W=results/modbus_cs_windows/windows.csv
ORDER="random greedy topb abc abc_i200 bams_abc bams_rg20 bams_rg60 bams_rg80 bams_i200 mix_rand40 mix_unc40 uncertainty ga"
for spec in "mbcs_abl_nat:" "mbcs_abl_a05:--attack-fraction 0.05"; do
  name="${spec%%:*}"; extra="${spec#*:}"
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$W" --group-split \
    --pool-size 5000 $extra --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy topb abc abc_i200 bams_abc bams_rg20 bams_rg60 bams_rg80 bams_i200 mix_rand40 mix_unc40 uncertainty ga \
    --out "results/$name" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 -W ignore analysis/ablation_table.py "results/$name" --ref bams_abc --order $ORDER
done
