# config.py
# Scope: the four settings v56/run_v56.py reads on every run. Everything else is set on the command line (see PROTOCOL.md).
# They matter only for multiclass runs (--multiclass, e.g. the CICIoV2024 forensic study): the attack score of every strategy is then the
# B3 score  p = alpha * (1 - P(benign)) + delta * sum of P(class) over attack families not yet seen.
# Binary runs use p = P(attack) and ignore FORENSICS_*.

BENIGN_CLASS_ID = 0          # class id of benign traffic in the multiclass label encoding

FORENSICS_MODE = "b3"        # "off": p = 1 - P(benign)   |   "b3": the score above
FORENSICS_ALPHA = 1.0
FORENSICS_DELTA = 2.0
