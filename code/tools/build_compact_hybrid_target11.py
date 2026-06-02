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

def relabel_filter(rows, keep_cwes, cwe_to_label, split_name=None):
    out = []
    cnt = Counter()
    for x in rows:
        cwe = str(x.get("cwe_id"))
        if cwe not in keep_cwes:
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
    ap.add_argument("--train_base_hybrid_jsonl", required=True)
    ap.add_argument("--train_aug_hybrid_jsonl", required=True)
    ap.add_argument("--val_target11_jsonl", required=True)
    ap.add_argument("--test_target11_jsonl", required=True)
    ap.add_argument("--aug_only_target11_jsonl", required=True)
    ap.add_argument("--head_sampled_jsonl", required=True)
    ap.add_argument("--out_dir", required=True)
    ap.add_argument("--topk_head", type=int, default=10)
    args = ap.parse_args()

    target_cwes = [str(x) for x in load_json(args.target_cwes_json)]
    target_set = set(target_cwes)

    train_base_hybrid = list(load_jsonl(args.train_base_hybrid_jsonl))
    train_aug_hybrid = list(load_jsonl(args.train_aug_hybrid_jsonl))
    val_target11 = list(load_jsonl(args.val_target11_jsonl))
    test_target11 = list(load_jsonl(args.test_target11_jsonl))
    aug_only_target11 = list(load_jsonl(args.aug_only_target11_jsonl))
    head_sampled = list(load_jsonl(args.head_sampled_jsonl))

    head_cnt = Counter(str(x.get("cwe_id")) for x in head_sampled)
    selected_head_cwes = [cwe for cwe, _ in head_cnt.most_common(args.topk_head)]

    compact_label_space = target_cwes + selected_head_cwes
    cwe_to_label = {cwe: i for i, cwe in enumerate(compact_label_space)}
    keep_cwes = set(compact_label_space)

    train_base_compact, train_base_cnt = relabel_filter(train_base_hybrid, keep_cwes, cwe_to_label, "train")
    train_aug_compact, train_aug_cnt = relabel_filter(train_aug_hybrid, keep_cwes, cwe_to_label, "train")
    val_compact, val_cnt = relabel_filter(val_target11, set(target_cwes), cwe_to_label, "val")
    test_compact, test_cnt = relabel_filter(test_target11, set(target_cwes), cwe_to_label, "test")
    aug_only_compact, aug_only_cnt = relabel_filter(aug_only_target11, set(target_cwes), cwe_to_label, "train_aug")

    head_only_compact, head_only_cnt = relabel_filter(head_sampled, set(selected_head_cwes), cwe_to_label, "train_head")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    paths = {
        "selected_head_cwes": out_dir / "selected_head_cwes_topk.json",
        "label_space_compact": out_dir / "label_space_compact_target11.json",
        "cwe_to_label_compact": out_dir / "cwe_to_label_compact_target11.json",
        "train_base_compact": out_dir / "train_base_compact_target11.jsonl",
        "train_aug_compact": out_dir / "train_aug_compact_target11.jsonl",
        "val_target11": out_dir / "val_target11_compactlabel.jsonl",
        "test_target11": out_dir / "test_target11_compactlabel.jsonl",
        "aug_only_target11": out_dir / "aug_only_target11_compactlabel.jsonl",
        "head_only_compact": out_dir / "head_only_compact.jsonl",
        "summary": out_dir / "compact_hybrid_target11_summary.json",
    }

    write_json(paths["selected_head_cwes"], selected_head_cwes)
    write_json(paths["label_space_compact"], compact_label_space)
    write_json(paths["cwe_to_label_compact"], cwe_to_label)
    write_jsonl(paths["train_base_compact"], train_base_compact)
    write_jsonl(paths["train_aug_compact"], train_aug_compact)
    write_jsonl(paths["val_target11"], val_compact)
    write_jsonl(paths["test_target11"], test_compact)
    write_jsonl(paths["aug_only_target11"], aug_only_compact)
    write_jsonl(paths["head_only_compact"], head_only_compact)

    summary = {
        "target_cwes": target_cwes,
        "selected_head_cwes": selected_head_cwes,
        "num_target_classes": len(target_cwes),
        "num_selected_head_classes": len(selected_head_cwes),
        "num_total_compact_classes": len(compact_label_space),
        "counts": {
            "train_base_compact": len(train_base_compact),
            "train_aug_compact": len(train_aug_compact),
            "val_target11": len(val_compact),
            "test_target11": len(test_compact),
            "aug_only_target11": len(aug_only_compact),
            "head_only_compact": len(head_only_compact),
        },
        "per_cwe": {
            "train_base_compact": train_base_cnt,
            "train_aug_compact": train_aug_cnt,
            "val_target11": val_cnt,
            "test_target11": test_cnt,
            "aug_only_target11": aug_only_cnt,
            "head_only_compact": head_only_cnt,
        },
        "paths": {k: str(v) for k, v in paths.items()}
    }

    write_json(paths["summary"], summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
