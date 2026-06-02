#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
import random
from pathlib import Path
from collections import Counter, defaultdict

random.seed(42)

OVERLAP10 = [
    "CWE-190",
    "CWE-401",
    "CWE-78",
    "CWE-134",
    "CWE-122",
    "CWE-369",
    "CWE-415",
    "CWE-400",
    "CWE-191",
    "CWE-416",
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

def select_aug_rows(aug_rows, tail_classes, target_count, orig_train_cnt):
    by_cwe = defaultdict(list)
    for x in aug_rows:
        cwe = str(x.get("cwe_id"))
        if cwe in tail_classes:
            by_cwe[cwe].append(x)

    selected = []
    selected_cnt = Counter()
    for cwe in tail_classes:
        deficit = max(0, target_count - orig_train_cnt.get(cwe, 0))
        pool = by_cwe.get(cwe, [])
        if deficit <= 0 or not pool:
            continue
        if len(pool) > deficit:
            pool = random.sample(pool, deficit)
        selected.extend(pool)
        selected_cnt[cwe] += len(pool)
    return selected, dict(sorted(selected_cnt.items())), {c: len(by_cwe.get(c, [])) for c in sorted(tail_classes)}

def build_external_rows(dv_rows, cwe_to_label):
    out = []
    cnt = Counter()
    for idx, x in enumerate(dv_rows):
        if int(x.get("label", 0)) != 1:
            continue
        cwe = str(x.get("cwe_id", ""))
        if cwe not in cwe_to_label:
            continue
        row = {
            "sample_id": str(x.get("sample_id") or x.get("hash") or f"dv_{idx:08d}"),
            "cwe_id": cwe,
            "label": int(cwe_to_label[cwe]),
            "dataset": "diversevul_overlap10_external",
            "split": "test_external",
            "func": x.get("func", ""),
            "source_file": x.get("project", "diversevul_external"),
            "method_name": f"diversevul_external_{idx}",
            "commit_id": x.get("commit_id"),
            "project": x.get("project"),
            "hash": x.get("hash"),
        }
        out.append(row)
        cnt[cwe] += 1
    return out, dict(sorted(cnt.items()))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--orig_train_jsonl", required=True)
    ap.add_argument("--orig_val_jsonl", required=True)
    ap.add_argument("--orig_test_jsonl", required=True)
    ap.add_argument("--dv_test_jsonl", required=True)
    ap.add_argument("--aug_jsonl", required=False, default="")
    ap.add_argument("--out_dir", required=True)
    ap.add_argument("--target_count", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    random.seed(args.seed)

    train_rows = list(load_jsonl(args.orig_train_jsonl))
    val_rows = list(load_jsonl(args.orig_val_jsonl))
    test_rows = list(load_jsonl(args.orig_test_jsonl))
    dv_test_rows = list(load_jsonl(args.dv_test_jsonl))
    aug_rows = list(load_jsonl(args.aug_jsonl)) if args.aug_jsonl else []

    cwe_to_label = {cwe: i for i, cwe in enumerate(OVERLAP10)}
    keep = set(OVERLAP10)

    orig_train_target = [x for x in train_rows if str(x.get("cwe_id")) in keep]
    orig_cnt = Counter(str(x.get("cwe_id")) for x in orig_train_target)

    head_classes = [c for c in OVERLAP10 if orig_cnt.get(c, 0) >= args.target_count]
    tail_classes = [c for c in OVERLAP10 if orig_cnt.get(c, 0) < args.target_count]

    train_base, train_base_cnt = relabel_rows(orig_train_target, cwe_to_label, "train")
    val_internal, val_internal_cnt = relabel_rows([x for x in val_rows if str(x.get("cwe_id")) in keep], cwe_to_label, "val")
    test_internal, test_internal_cnt = relabel_rows([x for x in test_rows if str(x.get("cwe_id")) in keep], cwe_to_label, "test")

    tail_seed_rows, tail_seed_cnt = relabel_rows([x for x in train_rows if str(x.get("cwe_id")) in set(tail_classes)], cwe_to_label, "train_tail_seed")

    aug_selected, aug_selected_cnt, aug_available_cnt = select_aug_rows(
        aug_rows=aug_rows,
        tail_classes=tail_classes,
        target_count=args.target_count,
        orig_train_cnt=orig_cnt,
    )
    aug_selected_relabeled, aug_selected_cnt2 = relabel_rows(aug_selected, cwe_to_label, "train_aug")
    train_aug = train_base + aug_selected_relabeled

    dv_external_raw, dv_external_cnt = build_external_rows(dv_test_rows, cwe_to_label)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    paths = {
        "train_base": out_dir / "train_base_overlap10.jsonl",
        "train_aug": out_dir / "train_aug_overlap10.jsonl",
        "val_internal": out_dir / "val_overlap10_internal.jsonl",
        "test_internal": out_dir / "test_overlap10_internal.jsonl",
        "tail_seed_train": out_dir / "tail_seed_overlap10_train.jsonl",
        "aug_selected": out_dir / "aug_selected_overlap10.jsonl",
        "dv_external_raw": out_dir / "test_overlap10_external_diversevul_raw.jsonl",
        "label_space": out_dir / "label_space_overlap10.json",
        "cwe_to_label": out_dir / "cwe_to_label_overlap10.json",
        "summary": out_dir / "overlap10_protocol_summary.json",
    }

    write_jsonl(paths["train_base"], train_base)
    write_jsonl(paths["train_aug"], train_aug)
    write_jsonl(paths["val_internal"], val_internal)
    write_jsonl(paths["test_internal"], test_internal)
    write_jsonl(paths["tail_seed_train"], tail_seed_rows)
    write_jsonl(paths["aug_selected"], aug_selected_relabeled)
    write_jsonl(paths["dv_external_raw"], dv_external_raw)
    write_json(paths["label_space"], OVERLAP10)
    write_json(paths["cwe_to_label"], cwe_to_label)

    summary = {
        "overlap10": OVERLAP10,
        "target_count": args.target_count,
        "head_classes": head_classes,
        "tail_classes": tail_classes,
        "counts": {
            "train_base_total": len(train_base),
            "train_aug_total": len(train_aug),
            "aug_selected_total": len(aug_selected_relabeled),
            "val_internal_total": len(val_internal),
            "test_internal_total": len(test_internal),
            "tail_seed_total": len(tail_seed_rows),
            "dv_external_raw_total": len(dv_external_raw),
        },
        "per_cwe": {
            "orig_train": dict(sorted(orig_cnt.items())),
            "train_base": train_base_cnt,
            "tail_seed_train": tail_seed_cnt,
            "aug_available_tail": dict(sorted(aug_available_cnt.items())),
            "aug_selected_tail": aug_selected_cnt2,
            "val_internal": val_internal_cnt,
            "test_internal": test_internal_cnt,
            "dv_external_raw": dv_external_cnt,
        },
        "paths": {k: str(v) for k, v in paths.items()}
    }

    write_json(paths["summary"], summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
