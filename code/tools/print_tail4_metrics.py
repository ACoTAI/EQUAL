#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import json
import sys
from pathlib import Path

TAIL4 = ["CWE-369", "CWE-415", "CWE-400", "CWE-416"]

if len(sys.argv) != 2:
    print("usage: python tools/print_tail4_metrics.py <best_test_json>")
    sys.exit(1)

p = Path(sys.argv[1])
with open(p, "r", encoding="utf-8") as f:
    x = json.load(f)

per = x["per_cwe_f1"]
vals = [float(per[c]) for c in TAIL4 if c in per]
tail4_macro_f1 = sum(vals) / len(vals) if vals else 0.0

print(json.dumps({
    "tail4_cwes": TAIL4,
    "tail4_macro_f1_manual": round(tail4_macro_f1, 6),
    "tail4_per_cwe_f1": {c: per[c] for c in TAIL4 if c in per}
}, ensure_ascii=False, indent=2))
