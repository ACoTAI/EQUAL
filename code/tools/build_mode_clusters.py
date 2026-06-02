#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
from collections import Counter, defaultdict
from pathlib import Path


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    ap.add_argument("--min_cluster_size", type=int, default=8)
    args = ap.parse_args()

    rows = list(load_jsonl(args.in_jsonl))

    by_sig = defaultdict(list)
    for r in rows:
        sig = str(r.get("graph_mode_signature", "UNK"))
        by_sig[sig].append(r)

    cluster_rows = []
    cwe_cluster_counter = Counter()
    cluster_size_counter = Counter()

    cluster_id = 0
    for sig, items in sorted(by_sig.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if len(items) < args.min_cluster_size:
            continue

        cwe = str(items[0].get("cwe_id", "UNK"))
        cluster_name = f"{cwe}::cluster_{cluster_id:04d}"
        cluster_id += 1

        top_apis = items[0].get("top_apis", [])
        top_ops = items[0].get("top_operators", [])
        top_ctrl = items[0].get("top_ctrl", [])

        for x in items:
            y = dict(x)
            y["cluster_name"] = cluster_name
            y["cluster_size"] = len(items)
            cluster_rows.append(y)

        cwe_cluster_counter[cwe] += 1
        cluster_size_counter[len(items)] += 1

    write_jsonl(args.out_jsonl, cluster_rows)

    summary = {
        "total_rows_in": len(rows),
        "total_rows_out": len(cluster_rows),
        "num_clusters": len({x["cluster_name"] for x in cluster_rows}),
        "min_cluster_size": args.min_cluster_size,
        "clusters_per_cwe": dict(sorted(cwe_cluster_counter.items())),
        "cluster_size_hist": dict(sorted(cluster_size_counter.items())),
        "out_jsonl": args.out_jsonl,
    }
    write_json(args.summary_json, summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()