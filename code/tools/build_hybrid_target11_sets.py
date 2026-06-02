#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
import random
from pathlib import Path
from collections import Counter

random.seed(42)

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

def relabel_rows(rows, cwe_to_label, split_name=None):
    out = []
    cnt = Counter()
    for x in rows:
        cwe = str(x.get("cwe_id"))
        if cwe not in cwe_to_label:
            continue
        y = dict(x)
        y["label"] = int(cwe_to_label[cwe])
        if split_name is not None:
            y["split"] = split_name
        out.append(y)
        cnt[cwe] += 1
    return out, dict(sorted(cnt.items()))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target_cwes_json", required=True)
    ap.add_argument("--orig_label_space_json", required=True)
    ap.add_argument("--orig_train_jsonl", required=True)
    ap.add_argument("--orig_val_jsonl", required=True)
    ap.add_argument("--orig_test_jsonl", required=True)
    ap.add_argument("--aug_jsonl", required=True)
    ap.add_argument("--out_dir", required=True)
    ap.add_argument("--head_ratio", type=float, default=1.5,
                    help="sampled_head_size = min(all_head, head_ratio * (tail_orig + aug_tail))")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    random.seed(args.seed)

    target_cwes = [str(x) for x in load_json(args.target_cwes_json)]
    target_set = set(target_cwes)

    orig_label_space = [str(x) for x in load_json(args.orig_label_space_json)]

    train_rows = list(load_jsonl(args.orig_train_jsonl))
    val_rows = list(load_jsonl(args.orig_val_jsonl))
    test_rows = list(load_jsonl(args.orig_test_jsonl))
    aug_rows = list(load_jsonl(args.aug_jsonl))

    tail_train_orig = [x for x in train_rows if str(x.get("cwe_id")) in target_set]
    head_train_orig = [x for x in train_rows if str(x.get("cwe_id")) not in target_set]

    aug_tail = [x for x in aug_rows if str(x.get("cwe_id")) in target_set]

    desired_head_n = int(round(args.head_ratio * (len(tail_train_orig) + len(aug_tail))))
    sampled_head = random.sample(head_train_orig, min(len(head_train_orig), desired_head_n))

    sampled_head_cwes = []
    seen = set()
    for cwe in orig_label_space:
        if cwe in target_set:
            continue
        if any(str(x.get("cwe_id")) == cwe for x in sampled_head):
            sampled_head_cwes.append(cwe)
            seen.add(cwe)

    hybrid_label_space = target_cwes + sampled_head_cwes
    cwe_to_label = {cwe: i for i, cwe in enumerate(hybrid_label_space)}

    train_base_hybrid_rows = tail_train_orig + sampled_head
    train_aug_hybrid_rows = tail_train_orig + aug_tail + sampled_head

    val_target = [x for x in val_rows if str(x.get("cwe_id")) in target_set]
    test_target = [x for x in test_rows if str(x.get("cwe_id")) in target_set]

    train_base_hybrid, train_base_cnt = relabel_rows(train_base_hybrid_rows, cwe_to_label, "train")
    train_aug_hybrid, train_aug_cnt = relabel_rows(train_aug_hybrid_rows, cwe_to_label, "train")
    val_hybrid, val_cnt = relabel_rows(val_target, cwe_to_label, "val")
    test_hybrid, test_cnt = relabel_rows(test_target, cwe_to_label, "test")
    aug_tail_relabeled, aug_tail_cnt = relabel_rows(aug_tail, cwe_to_label, "train_aug")
    sampled_head_relabeled, sampled_head_cnt = relabel_rows(sampled_head, cwe_to_label, "train_head")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    paths = {
        "train_base_hybrid": out_dir / "train_base_hybrid_target11.jsonl",
        "train_aug_hybrid": out_dir / "train_aug_hybrid_target11.jsonl",
        "val_target11": out_dir / "val_target11_hybridlabel.jsonl",
        "test_target11": out_dir / "test_target11_hybridlabel.jsonl",
        "aug_only_target11": out_dir / "aug_only_target11_hybridlabel.jsonl",
        "head_sampled": out_dir / "head_sampled_hybrid.jsonl",
        "label_space_hybrid": out_dir / "label_space_hybrid_target11.json",
        "cwe_to_label_hybrid": out_dir / "cwe_to_label_hybrid_target11.json",
        "summary": out_dir / "hybrid_target11_summary.json",
    }

    write_jsonl(paths["train_base_hybrid"], train_base_hybrid)
    write_jsonl(paths["train_aug_hybrid"], train_aug_hybrid)
    write_jsonl(paths["val_target11"], val_hybrid)
    write_jsonl(paths["test_target11"], test_hybrid)
    write_jsonl(paths["aug_only_target11"], aug_tail_relabeled)
    write_jsonl(paths["head_sampled"], sampled_head_relabeled)
    write_json(paths["label_space_hybrid"], hybrid_label_space)
    write_json(paths["cwe_to_label_hybrid"], cwe_to_label)

    summary = {
        "target_cwes": target_cwes,
        "num_target_classes": len(target_cwes),
        "num_head_classes_sampled": len(sampled_head_cwes),
        "num_total_hybrid_classes": len(hybrid_label_space),
        "head_ratio": args.head_ratio,
        "counts": {
            "tail_train_orig": len(tail_train_orig),
            "aug_tail": len(aug_tail),
            "head_train_orig_all": len(head_train_orig),
            "head_sampled": len(sampled_head),
            "train_base_hybrid": len(train_base_hybrid),
            "train_aug_hybrid": len(train_aug_hybrid),
            "val_target11": len(val_hybrid),
            "test_target11": len(test_hybrid)
        },
        "per_cwe": {
            "train_base_hybrid": train_base_cnt,
            "train_aug_hybrid": train_aug_cnt,
            "aug_only_target11": aug_tail_cnt,
            "head_sampled": sampled_head_cnt,
            "val_target11": val_cnt,
            "test_target11": test_cnt
        },
        "paths": {k: str(v) for k, v in paths.items()}
    }

    write_json(paths["summary"], summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
