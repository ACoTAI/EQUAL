#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
from collections import Counter
from pathlib import Path

SRC_MANIFEST = "<PROJECT_ROOT>/data/aug/regen_v2/candidate_regen11_full_graph_manifest.jsonl"
OUT_MANIFEST = "<PROJECT_ROOT>/data/aug/regen_v2/candidate_regen11_full_graph_manifest_patched.jsonl"

GRAPH_FILES = [
    "<PROJECT_ROOT>/data/joern_graphs/main_cwe_v1/train_graphs.jsonl",
    "<PROJECT_ROOT>/data/joern_graphs/main_cwe_v1/val_graphs.jsonl",
    "<PROJECT_ROOT>/data/joern_graphs/main_cwe_v1/test_graphs.jsonl",
]

GENERIC_NODE_TYPES = {
    "BLOCK", "CONTROL_STRUCTURE", "IDENTIFIER", "LITERAL", "LOCAL",
    "METHOD", "METHOD_RETURN", "PARAM", "JUMP_TARGET", "UNKNOWN"
}

def load_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)

def build_source_graph_signals(graph_row):
    nodes = graph_row.get("nodes", [])
    edges = graph_row.get("edges", [])

    node_type_counter = Counter()
    api_counter = Counter()
    op_counter = Counter()
    edge_counter = Counter()

    for n in nodes:
        t = str(n.get("type", "")).strip()
        if not t:
            continue
        node_type_counter[t] += 1
        if t.startswith("<operator>."):
            op_counter[t.split(".", 1)[1] if "." in t else t] += 1
        elif t not in GENERIC_NODE_TYPES:
            api_counter[t] += 1

    for e in edges:
        et = str(e.get("type", "")).strip()
        if et:
            edge_counter[et] += 1

    return {
        "top_node_types": [k for k, _ in node_type_counter.most_common(20)],
        "top_apis": [k for k, _ in api_counter.most_common(20)],
        "top_operators": [k for k, _ in op_counter.most_common(20)],
        "edge_types": dict(edge_counter),
    }

# sample_id -> source_graph_signals
idx = {}
for gf in GRAPH_FILES:
    for row in load_jsonl(gf):
        sid = str(row.get("sample_id", "")).strip()
        if sid and sid not in idx:
            idx[sid] = build_source_graph_signals(row)

patched = 0
total = 0

Path(OUT_MANIFEST).parent.mkdir(parents=True, exist_ok=True)
with open(OUT_MANIFEST, "w", encoding="utf-8") as fout:
    for row in load_jsonl(SRC_MANIFEST):
        total += 1
        sid = str(row.get("sample_id", "")).strip()
        if sid in idx:
            row["source_graph_signals"] = idx[sid]
            patched += 1
        fout.write(json.dumps(row, ensure_ascii=False) + "\n")

print(json.dumps({
    "total": total,
    "patched": patched,
    "out_manifest": OUT_MANIFEST
}, ensure_ascii=False, indent=2))