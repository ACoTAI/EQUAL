import argparse
import json
from pathlib import Path
from collections import Counter

LABEL_MAP = {
    "CWE-190": 0,
    "CWE-401": 1,
    "CWE-78": 2,
    "CWE-134": 3,
    "CWE-122": 4,
    "CWE-369": 5,
    "CWE-415": 6,
    "CWE-400": 7,
    "CWE-191": 8,
    "CWE-416": 9,
}

def read_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base_train", required=True)
    ap.add_argument("--aug_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    ap.add_argument("--aug_name", required=True)
    args = ap.parse_args()

    base_cnt = Counter()
    aug_cnt = Counter()
    drop = Counter()
    total = 0

    Path(args.out_jsonl).parent.mkdir(parents=True, exist_ok=True)

    with open(args.out_jsonl, "w", encoding="utf-8") as fout:
        for obj in read_jsonl(args.base_train):
            cwe = obj.get("cwe_id")
            if cwe not in LABEL_MAP:
                drop[f"base_bad_cwe:{cwe}"] += 1
                continue
            obj["label"] = LABEL_MAP[cwe]
            fout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            base_cnt[cwe] += 1
            total += 1

        for obj in read_jsonl(args.aug_jsonl):
            cwe = obj.get("cwe_id")
            if cwe not in LABEL_MAP:
                drop[f"aug_bad_cwe:{cwe}"] += 1
                continue
            if not isinstance(obj.get("nodes"), list) or not obj.get("nodes"):
                drop["aug_empty_nodes"] += 1
                continue
            if not isinstance(obj.get("edges"), list) or not obj.get("edges"):
                drop["aug_empty_edges"] += 1
                continue

            obj["label"] = LABEL_MAP[cwe]
            obj["split"] = "train_aug"
            obj["aug_source"] = args.aug_name

            fout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            aug_cnt[cwe] += 1
            total += 1

    final_cnt = base_cnt + aug_cnt
    summary = {
        "base_train": args.base_train,
        "aug_jsonl": args.aug_jsonl,
        "out_jsonl": args.out_jsonl,
        "aug_name": args.aug_name,
        "base_total": sum(base_cnt.values()),
        "base_per_cwe": dict(sorted(base_cnt.items())),
        "aug_total": sum(aug_cnt.values()),
        "aug_per_cwe": dict(sorted(aug_cnt.items())),
        "final_total": total,
        "final_per_cwe": dict(sorted(final_cnt.items())),
        "drop": dict(drop),
    }

    Path(args.summary_json).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
