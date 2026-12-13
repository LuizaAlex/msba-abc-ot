#!/bin/bash
# Cost (gamma), beta and lambda sweeps on the Modbus compromised-SCADA benchmark, natural prevalence, standard protocol.
# gamma uses synthetic costs 1/2/4 assigned independently of labels and features (--cost-mode synthetic); the reference
# for gamma is gamma = 0 under the same synthetic costs. beta and lambda use constant cost and are compared with
# the default (beta 0.15, lambda 0) run mbcs_sw_ref. About 11 configurations x 5 strategies x 15 seeds (roughly one hour).
# usage (repo root, venv active):  caffeinate bash modbus/run_modbus_sweeps.sh      (resumable)
export PYTHONWARNINGS=ignore
W=results/modbus_cs_windows/windows.csv
S="greedy topb abc bams_abc ga"
run () {  # name, then extra flags
  name="$1"; shift
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$W" --group-split --pool-size 5000 \
    --runs 15 --seed-attacks 3 --strategies $S --out "results/$name" "$@" 2>&1 \
    | grep -v -E "warnings.warn|UserWarning" | tail -1
}
run mbcs_sw_ref --constant-cost
run mbcs_sw_g0 --cost-mode synthetic --gamma 0
for g in 0.25 0.5 1 2; do run mbcs_sw_g$g --cost-mode synthetic --gamma $g; done
for b in 0.5 1 2; do run mbcs_sw_b$b --constant-cost --beta $b; done
for l in 0.5 1; do run mbcs_sw_l$l --constant-cost --lamb $l; done

echo; echo "##### GAMMA (synthetic costs 1/2/4) #####"
python3 -W ignore analysis/sweep_table.py results/mbcs_sw_g0="g0" results/mbcs_sw_g0.25="g0.25" results/mbcs_sw_g0.5="g0.5" results/mbcs_sw_g1="g1" results/mbcs_sw_g2="g2"
echo; echo "##### BETA #####"
python3 -W ignore analysis/sweep_table.py results/mbcs_sw_ref="b0.15" results/mbcs_sw_b0.5="b0.5" results/mbcs_sw_b1="b1" results/mbcs_sw_b2="b2"
echo; echo "##### LAMBDA #####"
python3 -W ignore analysis/sweep_table.py results/mbcs_sw_ref="l0" results/mbcs_sw_l0.5="l0.5" results/mbcs_sw_l1="l1"
