#!/bin/bash
# Cost term (gamma) and redundancy penalty (lambda) on CICIoV2024, binary, 5% attacks, standard protocol (15 seeds, pool 5000).
# gamma: synthetic inspection costs 1/2/4 assigned independently of label and features (--cost-mode synthetic);
#        reference = gamma 0 under the same costs (as in modbus/run_modbus_sweeps.sh).  lambda: constant cost.
# usage (repo root, venv active):  caffeinate bash ciciov/run_ciciov_gamma.sh     (resumable)
export PYTHONWARNINGS=ignore
W=results/ciciov_bench/windows.csv
S="greedy topb abc bams_abc ga"
run () { name="$1"; shift
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$W" --pool-size 5000 --attack-fraction 0.05 \
    --runs 15 --seed-attacks 3 --strategies $S --out "results/$name" "$@" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
}
run ciov_g_ref --constant-cost
run ciov_g_g0 --cost-mode synthetic --gamma 0
for g in 0.25 0.5 1 2; do run ciov_g_g$g --cost-mode synthetic --gamma $g; done
for l in 0.5 1; do run ciov_g_l$l --constant-cost --lamb $l; done
echo; echo "##### GAMMA (synthetic costs 1/2/4) #####"
python3 -W ignore analysis/sweep_table.py results/ciov_g_g0="g0" results/ciov_g_g0.25="g0.25" results/ciov_g_g0.5="g0.5" results/ciov_g_g1="g1" results/ciov_g_g2="g2"
echo; echo "##### LAMBDA #####"
python3 -W ignore analysis/sweep_table.py results/ciov_g_ref="l0" results/ciov_g_l0.5="l0.5" results/ciov_g_l1="l1"
