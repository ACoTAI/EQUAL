#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
import argparse
from collections import Counter, defaultdict


def read_jsonl(path):
    arr = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                arr.append(json.loads(line))
    return arr


def write_jsonl(path, items):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for x in items:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)


def count_by_cwe(items):
    c = Counter()
    for x in items:
        c[str(x.get("cwe_id"))] += 1
    return dict(sorted(c.items(), key=lambda kv: kv[0]))


def filter_by_cwes(items, keep_cwes):
    return [x for x in items if str(x.get("cwe_id")) in keep_cwes]


def relabel(items, cwe_to_label):
    out = []
    for x in items:
        y = dict(x)
        cwe = str(y["cwe_id"])
        y["label"] = int(cwe_to_label[cwe])
        out.append(y)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--aug_jsonl", required=True)
    ap.add_argument("--train_jsonl", required=True)
    ap.add_argument("--val_jsonl", required=True)
    ap.add_argument("--test_jsonl", required=True)
    ap.add_argument("--out_dir", required=True)
    ap.add_argument("--min_aug_count", type=int, default=1,
                    help="只保留增强样本数 >= 该阈值的 CWE")
    args = ap.parse_args()

    aug = read_jsonl(args.aug_jsonl)
    train = read_jsonl(args.train_jsonl)
    val = read_jsonl(args.val_jsonl)
    test = read_jsonl(args.test_jsonl)

    aug_cnt = Counter(str(x.get("cwe_id")) for x in aug)
    keep_cwes = sorted([cwe for cwe, n in aug_cnt.items() if n >= args.min_aug_count])

    train_cnt = count_by_cwe(train)
    val_cnt = count_by_cwe(val)
    test_cnt = count_by_cwe(test)

    train_only = sorted(set(train_cnt) - set(keep_cwes))
    keep_set = set(keep_cwes)

    train_sub = filter_by_cwes(train, keep_set)
    val_sub = filter_by_cwes(val, keep_set)
    test_sub = filter_by_cwes(test, keep_set)

    label_space = sorted(keep_cwes)
    cwe_to_label = {cwe: i for i, cwe in enumerate(label_space)}

    train_sub = relabel(train_sub, cwe_to_label)
    val_sub = relabel(val_sub, cwe_to_label)
    test_sub = relabel(test_sub, cwe_to_label)

    write_jsonl(os.path.join(args.out_dir, "train_base_aug_target.jsonl"), train_sub)
    write_jsonl(os.path.join(args.out_dir, "val_aug_target.jsonl"), val_sub)
    write_jsonl(os.path.join(args.out_dir, "test_aug_target.jsonl"), test_sub)

    write_json(os.path.join(args.out_dir, "label_space_aug_target.json"), label_space)
    write_json(os.path.join(args.out_dir, "cwe_to_label_aug_target.json"), cwe_to_label)

    summary = {
        "min_aug_count": args.min_aug_count,
        "num_aug_samples": len(aug),
        "num_aug_cwes": len(keep_cwes),
        "aug_count_by_cwe": dict(sorted(aug_cnt.items(), key=lambda kv: kv[0])),
        "kept_cwes": keep_cwes,
        "removed_from_base_train_cwes": train_only,
        "before": {
            "train_total": len(train),
            "val_total": len(val),
            "test_total": len(test),
            "train_count_by_cwe": train_cnt,
            "val_count_by_cwe": val_cnt,
            "test_count_by_cwe": test_cnt,
        },
        "after": {
            "train_total": len(train_sub),
            "val_total": len(val_sub),
            "test_total": len(test_sub),
            "train_count_by_cwe": count_by_cwe(train_sub),
            "val_count_by_cwe": count_by_cwe(val_sub),
            "test_count_by_cwe": count_by_cwe(test_sub),
        }
    }

    write_json(os.path.join(args.out_dir, "subset_summary_aug_target.json"), summary)

    print("[done]")
    print(json.dumps({
        "num_aug_cwes": len(keep_cwes),
        "train_before": len(train),
        "train_after": len(train_sub),
        "val_before": len(val),
        "val_after": len(val_sub),
        "test_before": len(test),
        "test_after": len(test_sub),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()