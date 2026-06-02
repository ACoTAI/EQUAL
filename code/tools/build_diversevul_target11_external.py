#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
from pathlib import Path
from collections import Counter

TARGET11 = [
    "CWE-15","CWE-176","CWE-226","CWE-244","CWE-325",
    "CWE-390","CWE-464","CWE-510","CWE-511","CWE-546","CWE-666"
]

def load_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)

def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)

def write_jsonl(path, rows):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

def extract_cwes(x):
    vals = []
    for k in ["cwe_id", "cwe", "cwe_ids", "cwes", "cwe_list"]:
        if k not in x:
            continue
        v = x[k]
        if isinstance(v, str):
            vals.append(v)
        elif isinstance(v, list):
            vals.extend([str(t) for t in v])

    out = []
    for v in vals:
        if "CWE-" in v:
            i = v.find("CWE-")
            s = v[i:].split()[0].split(",")[0].strip()
            out.append(s)
    return sorted(set(out))

def get_code(x):
    for k in ["func", "code", "source", "source_code"]:
        if k in x and x[k]:
            return x[k]
    return ""

def get_sample_id(x, idx):
    for k in ["sample_id", "id", "commit_id", "hash"]:
        if k in x and x[k]:
            return str(x[k])
    return f"diversevul_{idx:08d}"

def build_row(x, idx, cwe_to_label):
    cwes = extract_cwes(x)
    target = [c for c in cwes if c in cwe_to_label]
    if len(target) != 1:
        return None
    cwe = target[0]
    row = {
        "sample_id": get_sample_id(x, idx),
        "cwe_id": cwe,
        "label": int(cwe_to_label[cwe]),
        "method_name": f"diversevul_external_{idx}",
        "source_file": x.get("project") or x.get("file_name") or "diversevul_external",
        "dataset": "diversevul_target11_external",
        "split": "test_external",
        "func": get_code(x)
    }
    return row

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    args = ap.parse_args()

    cwe_to_label = {c:i for i,c in enumerate(TARGET11)}

    kept = []
    cnt = Counter()
    multi_or_none = 0

    for idx, x in enumerate(load_jsonl(args.in_jsonl)):
        row = build_row(x, idx, cwe_to_label)
        if row is None:
            multi_or_none += 1
            continue
        kept.append(row)
        cnt[row["cwe_id"]] += 1

    write_jsonl(args.out_jsonl, kept)
    write_json(args.summary_json, {
        "in_jsonl": args.in_jsonl,
        "out_jsonl": args.out_jsonl,
        "total_kept": len(kept),
        "dropped_multi_or_none": multi_or_none,
        "count_by_cwe": dict(sorted(cnt.items())),
        "label_space": TARGET11
    })
    print(json.dumps({
        "in_jsonl": args.in_jsonl,
        "out_jsonl": args.out_jsonl,
        "total_kept": len(kept),
        "dropped_multi_or_none": multi_or_none,
        "count_by_cwe": dict(sorted(cnt.items())),
        "label_space": TARGET11
    }, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
