#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
from pathlib import Path
from collections import Counter


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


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


def filter_and_relabel(rows, keep_cwes, cwe_to_label, split_name):
    out = []
    cnt = Counter()

    for x in rows:
        cwe = str(x.get("cwe_id"))
        if cwe not in keep_cwes:
            continue
        y = dict(x)
        y["label"] = int(cwe_to_label[cwe])
        if "split" in y:
            y["split"] = split_name
        out.append(y)
        cnt[cwe] += 1

    return out, dict(sorted(cnt.items()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target_cwes_json", required=True)
    ap.add_argument("--orig_train_jsonl", required=True)
    ap.add_argument("--orig_val_jsonl", required=True)
    ap.add_argument("--orig_test_jsonl", required=True)
    ap.add_argument("--aug_jsonl", required=True)
    ap.add_argument("--out_dir", required=True)
    args = ap.parse_args()

    target_cwes = load_json(args.target_cwes_json)
    target_cwes = [str(x) for x in target_cwes]
    keep_cwes = set(target_cwes)
    cwe_to_label = {cwe: i for i, cwe in enumerate(target_cwes)}

    train_rows = list(load_jsonl(args.orig_train_jsonl))
    val_rows = list(load_jsonl(args.orig_val_jsonl))
    test_rows = list(load_jsonl(args.orig_test_jsonl))
    aug_rows = list(load_jsonl(args.aug_jsonl))

    train_base, train_base_cnt = filter_and_relabel(train_rows, keep_cwes, cwe_to_label, "train")
    val_set, val_cnt = filter_and_relabel(val_rows, keep_cwes, cwe_to_label, "val")
    test_set, test_cnt = filter_and_relabel(test_rows, keep_cwes, cwe_to_label, "test")
    aug_set, aug_cnt = filter_and_relabel(aug_rows, keep_cwes, cwe_to_label, "train_aug")

    train_aug = train_base + aug_set

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    train_base_path = out_dir / "train_base_target11.jsonl"
    train_aug_path = out_dir / "train_aug_target11.jsonl"
    val_path = out_dir / "val_target11.jsonl"
    test_path = out_dir / "test_target11.jsonl"
    label_space_path = out_dir / "label_space_target11.json"
    cwe_to_label_path = out_dir / "cwe_to_label_target11.json"
    summary_path = out_dir / "target11_summary.json"

    write_jsonl(train_base_path, train_base)
    write_jsonl(train_aug_path, train_aug)
    write_jsonl(val_path, val_set)
    write_jsonl(test_path, test_set)
    write_json(label_space_path, target_cwes)
    write_json(cwe_to_label_path, cwe_to_label)

    summary = {
        "target_cwes": target_cwes,
        "num_classes": len(target_cwes),
        "paths": {
            "train_base": str(train_base_path),
            "train_aug": str(train_aug_path),
            "val": str(val_path),
            "test": str(test_path),
            "label_space": str(label_space_path),
            "cwe_to_label": str(cwe_to_label_path)
        },
        "counts": {
            "train_base_total": len(train_base),
            "train_aug_total": len(train_aug),
            "aug_only_total": len(aug_set),
            "val_total": len(val_set),
            "test_total": len(test_set)
        },
        "per_cwe": {
            "train_base": train_base_cnt,
            "aug_only": aug_cnt,
            "val": val_cnt,
            "test": test_cnt
        }
    }

    write_json(summary_path, summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
