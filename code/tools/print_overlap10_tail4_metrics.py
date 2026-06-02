#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import sys
from pathlib import Path

def main():
    if len(sys.argv) != 3:
        print("usage: python tools/print_overlap10_tail4_metrics.py <best_test_json> <config_json>")
        sys.exit(1)

    best_path = Path(sys.argv[1])
    cfg_path = Path(sys.argv[2])

    with open(best_path, "r", encoding="utf-8") as f:
        best = json.load(f)

    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    with open(cfg["label_space_path"], "r", encoding="utf-8") as f:
        label_space = json.load(f)

    tail4 = cfg["tail4_cwes"]
    per_cwe_f1 = best["per_cwe_f1"]

    vals = []
    tail4_detail = {}
    for c in tail4:
        v = float(per_cwe_f1.get(c, 0.0))
        vals.append(v)
        tail4_detail[c] = v

    tail4_macro_f1 = sum(vals) / len(vals) if vals else 0.0

    out = {
        "num_classes": len(label_space),
        "label_space": label_space,
        "tail4_cwes": tail4,
        "overall_macro_f1": best.get("overall_macro_f1"),
        "tail4_macro_f1_manual": round(tail4_macro_f1, 6),
        "tail4_per_cwe_f1": tail4_detail,
        "num_samples": best.get("num_samples"),
        "eval_sec": best.get("eval_sec")
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
