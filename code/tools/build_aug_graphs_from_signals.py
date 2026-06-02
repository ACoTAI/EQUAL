#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
from pathlib import Path
from collections import Counter

def load_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)

def write_jsonl(path, rows):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

def dedup_keep(seq, limit=None):
    out = []
    seen = set()
    for x in seq:
        x = str(x).strip()
        if not x or x in seen:
            continue
        seen.add(x)
        out.append(x)
        if limit is not None and len(out) >= limit:
            break
    return out

def build_graph_row(row):
    sample_id = row.get("sample_id")
    cwe_id = row.get("cwe_id")
    label = row.get("label")
    method_name = row.get("method_name") or row.get("job_key") or "aug_method"
    source_file = row.get("source_file") or row.get("rel_code_path") or ""

    preserved_apis = dedup_keep(row.get("preserved_apis", []), limit=8)
    preserved_ops = dedup_keep(row.get("preserved_operators", []), limit=6)

    sgs = row.get("source_graph_signals", {}) or {}
    top_ctrl = dedup_keep(sgs.get("top_ctrl", []), limit=3)

    nodes = []
    edges = []

    nid = 0
    def add_node(ntype, code=""):
        nonlocal nid
        node = {"id": nid, "type": ntype}
        if code:
            node["code"] = code
        nodes.append(node)
        nid += 1
        return node["id"]

    method_id = add_node("METHOD", row.get("generated_func", "")[:200])

    api_ids = []
    for api in preserved_apis:
        api_ids.append(add_node(api, api))

    op_ids = []
    for op in preserved_ops:
        op_ids.append(add_node(f"<operator>.{op}", op))

    ctrl_ids = []
    for ctrl in top_ctrl:
        ctrl_ids.append(add_node("CONTROL_STRUCTURE", ctrl))

    # AST: METHOD -> all
    for tid in api_ids + op_ids + ctrl_ids:
        edges.append({"src": method_id, "dst": tid, "type": "AST"})

    # CFG: ctrl -> apis -> ops
    seq = ctrl_ids + api_ids + op_ids
    for a, b in zip(seq[:-1], seq[1:]):
        edges.append({"src": a, "dst": b, "type": "CFG"})

    # DDG: ops -> apis
    for oid in op_ids:
        for aid in api_ids:
            edges.append({"src": oid, "dst": aid, "type": "DDG"})

    # CDG: ctrl -> apis
    for cid in ctrl_ids:
        for aid in api_ids:
            edges.append({"src": cid, "dst": aid, "type": "CDG"})

    # fallback: if no ctrl/api/op at all, give it one minimal block
    if len(nodes) == 1:
        bid = add_node("BLOCK", "")
        edges.append({"src": method_id, "dst": bid, "type": "AST"})

    out = {
        "sample_id": sample_id,
        "cwe_id": cwe_id,
        "label": label,
        "method_name": method_name,
        "source_file": source_file,
        "dataset": "aug_merged_v1",
        "split": "train_aug",
        "nodes": nodes,
        "edges": edges,
        "generated_func": row.get("generated_func", ""),
        "source_func": row.get("source_func", ""),
        "preserved_apis": preserved_apis,
        "preserved_operators": preserved_ops,
        "source_graph_signals": sgs,
    }
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--aug_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    args = ap.parse_args()

    rows = list(load_jsonl(args.aug_jsonl))
    out = [build_graph_row(r) for r in rows]

    write_jsonl(args.out_jsonl, out)

    cwe_cnt = Counter(str(x.get("cwe_id")) for x in out)
    summary = {
        "aug_jsonl": args.aug_jsonl,
        "out_jsonl": args.out_jsonl,
        "total_in": len(rows),
        "total_out": len(out),
        "count_by_cwe": dict(sorted(cwe_cnt.items()))
    }

    Path(args.summary_json).parent.mkdir(parents=True, exist_ok=True)
    with open(args.summary_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
