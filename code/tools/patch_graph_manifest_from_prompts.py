#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
from pathlib import Path

def load_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest_jsonl", required=True)
    ap.add_argument("--prompts_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    args = ap.parse_args()

    # key: (sample_id, repeat_id)
    prompt_idx = {}
    for row in load_jsonl(args.prompts_jsonl):
        key = (str(row.get("sample_id", "")), int(row.get("repeat_id", 0)))
        prompt_idx[key] = {
            "preserved_apis": row.get("preserved_apis", []),
            "preserved_operators": row.get("preserved_operators", []),
            "source_graph_signals": row.get("source_graph_signals", {}),
            "cluster_name": row.get("cluster_name"),
            "donor_sample_id": row.get("donor_sample_id"),
            "donor_method_name": row.get("donor_method_name"),
        }

    total = 0
    patched = 0

    Path(args.out_jsonl).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out_jsonl, "w", encoding="utf-8") as fout:
        for row in load_jsonl(args.manifest_jsonl):
            total += 1

            # 优先 repeat_id；没有就从 job_key 尝试解析
            sample_id = str(row.get("sample_id", ""))
            repeat_id = row.get("repeat_id", None)

            if repeat_id is None:
                jk = str(row.get("job_key", ""))
                if jk:
                    parts = jk.split("__")
                    if len(parts) >= 2 and parts[-1].isdigit():
                        repeat_id = int(parts[-1])

            key = (sample_id, int(repeat_id) if repeat_id is not None else 0)

            if key in prompt_idx:
                meta = prompt_idx[key]
                row["preserved_apis"] = meta["preserved_apis"]
                row["preserved_operators"] = meta["preserved_operators"]
                row["source_graph_signals"] = meta["source_graph_signals"]
                if meta.get("cluster_name") is not None:
                    row["cluster_name"] = meta["cluster_name"]
                if meta.get("donor_sample_id") is not None:
                    row["donor_sample_id"] = meta["donor_sample_id"]
                if meta.get("donor_method_name") is not None:
                    row["donor_method_name"] = meta["donor_method_name"]
                patched += 1

            fout.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(json.dumps({
        "total": total,
        "patched": patched,
        "out_jsonl": args.out_jsonl
    }, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
