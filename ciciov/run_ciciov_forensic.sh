#!/bin/bash
# CICIoV2024 multiclass forensics (benign + 5 attack families), standard protocol, 15 paired seeds, pool as stated, warm start 3.
# Answers Reviewer 3 comment 2 (forensic-diversity component) and the additional comment (practical value of forensic diversity).
#  ciov_fx_bal : balanced pool (3000 = 500 rows per class: the paper's "6 balanced labels"), ID + bytes
#  ciov_fx_a05 : 5% attacks, 5000 rows, families in proportion to availability (rare families GAS/STEERING_WHEEL get ~15-30 rows)
#  ciov_fx_noid: balanced pool, bytes only (no CAN ID)
# Strategies: the five, plus MSBA-ABC with forensic anchors OFF (bams_rf0) and with 20% / 60% forensic anchors (rho_g stays 40%).
# usage (repo root, venv active):  caffeinate bash ciciov/run_ciciov_forensic.sh     (resumable)
export PYTHONWARNINGS=ignore
STRATS="random greedy abc bams_abc bams_rf0 bams_rf20 ga"
ORDER="random greedy abc bams_rf0 bams_rf20 bams_abc ga"
run () { name="$1"; csv="$2"; shift 2
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$csv" --multiclass --pool-size 3000 --runs 15 \
    --seed-attacks 3 --constant-cost --strategies $STRATS --out "results/$name" "$@" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 -W ignore analysis/forensic_table.py "results/$name" --ref bams_abc --order $ORDER
}
run ciov_fx_bal  results/ciciov_bench/windows.csv --pool-balanced
run ciov_fx_a05  results/ciciov_bench/windows.csv --attack-fraction 0.05 --pool-size 5000
run ciov_fx_noid results/ciciov_bench_noid/windows.csv --pool-balanced
