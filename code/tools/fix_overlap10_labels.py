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

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--dst", required=True)
    ap.add_argument("--summary_json", required=True)
    args = ap.parse_args()

    cnt = Counter()
    n = 0
    drop = Counter()

    Path(args.dst).parent.mkdir(parents=True, exist_ok=True)

    with open(args.src, "r", encoding="utf-8") as fin, open(args.dst, "w", encoding="utf-8") as fout:
        for line in fin:
            if not line.strip():
                continue
            obj = json.loads(line)
            cwe = obj.get("cwe_id")
            if cwe not in LABEL_MAP:
                drop[f"bad_cwe:{cwe}"] += 1
                continue
            obj["label"] = LABEL_MAP[cwe]
            fout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            cnt[cwe] += 1
            n += 1

    summary = {
        "src": args.src,
        "dst": args.dst,
        "total": n,
        "per_cwe": dict(cnt),
        "drop": dict(drop),
    }
    Path(args.summary_json).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
