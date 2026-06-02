#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
from collections import Counter
from pathlib import Path

GENERIC_NODE_TYPES = {
    "BLOCK", "CONTROL_STRUCTURE", "IDENTIFIER", "LITERAL", "LOCAL",
    "METHOD", "METHOD_RETURN", "PARAM", "JUMP_TARGET", "UNKNOWN"
}

CTRL_KEYS = {"if", "switch", "while", "for", "do", "else"}

def load_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)

def short_sig(parts):
    return "|".join(parts)

def build_one(row):
    nodes = row.get("nodes", [])
    edges = row.get("edges", [])

    node_type_counter = Counter()
    api_counter = Counter()
    op_counter = Counter()
    ctrl_counter = Counter()
    edge_counter = Counter()

    for n in nodes:
        t = str(n.get("type", "")).strip()
        code = str(n.get("code", "")).strip()

        if not t:
            continue

        node_type_counter[t] += 1

        if t.startswith("<operator>."):
            op_name = t.split(".", 1)[1] if "." in t else t
            op_counter[op_name] += 1

        elif t == "CONTROL_STRUCTURE":
            code_low = code.lower()
            matched = None
            for k in CTRL_KEYS:
                if k in code_low:
                    matched = k
                    break
            ctrl_counter[matched if matched else "ctrl"] += 1

        elif t not in GENERIC_NODE_TYPES:
            api_counter[t] += 1

    for e in edges:
        et = str(e.get("type", "")).strip()
        if et:
            edge_counter[et] += 1

    top_apis = [k for k, _ in api_counter.most_common(8)]
    top_ops = [k for k, _ in op_counter.most_common(8)]
    top_ctrl = [k for k, _ in ctrl_counter.most_common(4)]
    top_node_types = [k for k, _ in node_type_counter.most_common(12)]

    sig = short_sig([
        str(row.get("cwe_id", "UNK")),
        ",".join(top_apis[:4]) if top_apis else "NOAPI",
        ",".join(top_ops[:4]) if top_ops else "NOOP",
        ",".join(top_ctrl[:2]) if top_ctrl else "NOCTRL",
    ])

    return {
        "sample_id": row.get("sample_id"),
        "cwe_id": row.get("cwe_id"),
        "label": row.get("label"),
        "method_name": row.get("method_name"),
        "source_file": row.get("source_file"),
        "top_node_types": top_node_types,
        "top_apis": top_apis,
        "top_operators": top_ops,
        "top_ctrl": top_ctrl,
        "edge_types": dict(edge_counter),
        "graph_mode_signature": sig,
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    args = ap.parse_args()

    rows = list(load_jsonl(args.in_jsonl))
    out = [build_one(r) for r in rows]

    Path(args.out_jsonl).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out_jsonl, "w", encoding="utf-8") as f:
        for x in out:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")

    cwe_counter = Counter(str(x["cwe_id"]) for x in out)
    sig_counter = Counter(str(x["graph_mode_signature"]) for x in out)

    summary = {
        "total": len(out),
        "num_cwes": len(cwe_counter),
        "top_cwes": cwe_counter.most_common(30),
        "top_signatures": sig_counter.most_common(50),
        "out_jsonl": args.out_jsonl,
    }

    with open(args.summary_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()