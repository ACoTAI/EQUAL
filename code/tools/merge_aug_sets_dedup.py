#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import re
import argparse
from pathlib import Path
from collections import Counter, defaultdict


def load_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def write_jsonl(path, rows):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def normalize_code(code: str) -> str:
    code = code or ""
    code = code.replace("\r\n", "\n").replace("\r", "\n")
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    code = re.sub(r"//.*?$", "", code, flags=re.M)
    code = re.sub(r"\s+", " ", code).strip()
    return code


def get_code_field(row):
    for k in ["generated_func", "func", "code"]:
        if k in row and row[k]:
            return row[k]
    return ""


def build_key(row):
    cwe = str(row.get("cwe_id", "")).strip()
    sample_id = str(row.get("sample_id", "")).strip()
    code = normalize_code(get_code_field(row))
    return (cwe, sample_id, code)


def count_by_cwe(rows):
    cnt = Counter()
    for r in rows:
        cnt[str(r.get("cwe_id"))] += 1
    return dict(sorted(cnt.items()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old_jsonl", required=True)
    ap.add_argument("--new_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    args = ap.parse_args()

    old_rows = list(load_jsonl(args.old_jsonl))
    new_rows = list(load_jsonl(args.new_jsonl))

    seen = set()
    merged = []

    old_kept = 0
    new_kept = 0
    dup_old = 0
    dup_new = 0

    dup_new_vs_old_by_cwe = Counter()
    new_added_by_cwe = Counter()

    for r in old_rows:
        k = build_key(r)
        if k in seen:
            dup_old += 1
            continue
        seen.add(k)
        merged.append(r)
        old_kept += 1

    for r in new_rows:
        k = build_key(r)
        cwe = str(r.get("cwe_id"))
        if k in seen:
            dup_new += 1
            dup_new_vs_old_by_cwe[cwe] += 1
            continue
        seen.add(k)
        merged.append(r)
        new_kept += 1
        new_added_by_cwe[cwe] += 1

    write_jsonl(args.out_jsonl, merged)

    summary = {
        "old_total": len(old_rows),
        "new_total": len(new_rows),
        "old_kept": old_kept,
        "new_kept": new_kept,
        "dup_old_internal": dup_old,
        "dup_new_vs_existing": dup_new,
        "merged_total": len(merged),
        "old_count_by_cwe": count_by_cwe(old_rows),
        "new_count_by_cwe": count_by_cwe(new_rows),
        "new_added_by_cwe": dict(sorted(new_added_by_cwe.items())),
        "dup_new_vs_existing_by_cwe": dict(sorted(dup_new_vs_old_by_cwe.items())),
        "merged_count_by_cwe": count_by_cwe(merged),
        "out_jsonl": args.out_jsonl
    }

    Path(args.summary_json).parent.mkdir(parents=True, exist_ok=True)
    with open(args.summary_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()