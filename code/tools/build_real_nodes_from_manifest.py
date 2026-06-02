#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import re
import html
import argparse
from pathlib import Path
from collections import Counter

try:
    import pydot
except Exception as e:
    raise RuntimeError("pydot not installed; run: python -m pip install pydot") from e

try:
    from tqdm import tqdm
except Exception:
    def tqdm(x, **kwargs):
        return x

NOISE_NODE_NAMES = {"node", "graph", "edge", "\\n"}
DEFAULT_OLD_PREFIX = "/home/yf302/Desktop/mpc/equal3u"
DEFAULT_NEW_PREFIX = "<PROJECT_ROOT>"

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

def clean_name(x):
    x = str(x).strip()
    if len(x) >= 2 and x[0] == x[-1] == '"':
        x = x[1:-1]
    return x.strip()

def rewrite_path(path, old_prefix=None, new_prefix=None):
    if not path:
        return path
    p = str(path)
    if Path(p).exists():
        return p
    old_prefix = old_prefix or DEFAULT_OLD_PREFIX
    new_prefix = new_prefix or DEFAULT_NEW_PREFIX
    if p.startswith(old_prefix):
        q = p.replace(old_prefix, new_prefix, 1)
        if Path(q).exists():
            return q
    return p

def clean_label_text(label):
    if label is None:
        return ""
    s = str(label).strip()
    if len(s) >= 2 and s[0] == s[-1] == '"':
        s = s[1:-1]
    s = html.unescape(s)
    s = s.replace("\\n", "\n").replace("\\l", "\n")
    s = s.replace("<SUB>", "").replace("</SUB>", "")
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s

def infer_node_type_code(label):
    s = clean_label_text(label)

    m = re.search(r"\(([A-Za-z0-9_<>.\-]+)\s*,\s*(.*?)\)$", s)
    if m:
        return m.group(1).strip(), m.group(2).strip()

    m = re.search(r"^([A-Za-z0-9_<>.\-]+)\s*,\s*(.+)$", s)
    if m:
        return m.group(1).strip(), m.group(2).strip()

    m = re.search(r"type\s*[:=]\s*([A-Za-z0-9_<>.\-]+)", s, flags=re.I)
    if m:
        ntype = m.group(1).strip()
        return ntype, s

    if s:
        head = s.split()[0]
        if re.fullmatch(r"[A-Za-z_<>.][A-Za-z0-9_<>.\-]*", head):
            return head, s

    return "UNKNOWN", s

def infer_edge_type(label, fallback):
    s = clean_label_text(label)
    if not s:
        return fallback

    s_upper = s.upper()
    if "CDG" in s_upper:
        return "CDG"
    if "DDG" in s_upper or "REACHING_DEF" in s_upper:
        return "DDG"
    if "CFG" in s_upper:
        return "CFG"
    if "AST" in s_upper:
        return "AST"

    token = s.split(":")[0].split()[0].strip()
    token = token.upper()
    if token in {"AST", "CFG", "CDG", "DDG"}:
        return token

    return fallback

def parse_one_dot(path, fallback_edge_type):
    graphs = pydot.graph_from_dot_file(path)
    if not graphs:
        raise RuntimeError(f"Cannot parse DOT: {path}")
    g = graphs[0]

    nodes = {}
    edges = []

    for n in g.get_nodes():
        name = clean_name(n.get_name())
        if not name or name in NOISE_NODE_NAMES:
            continue
        label = n.get_attributes().get("label")
        ntype, code = infer_node_type_code(label)
        if name not in nodes:
            nodes[name] = {"type": ntype, "code": code}
        else:
            if nodes[name]["type"] == "UNKNOWN" and ntype != "UNKNOWN":
                nodes[name]["type"] = ntype
            if not nodes[name]["code"] and code:
                nodes[name]["code"] = code

    for e in g.get_edges():
        src = clean_name(e.get_source())
        dst = clean_name(e.get_destination())
        if not src or not dst or src in NOISE_NODE_NAMES or dst in NOISE_NODE_NAMES:
            continue
        etype = infer_edge_type(e.get_attributes().get("label"), fallback_edge_type)
        edges.append((src, dst, etype))
        if src not in nodes:
            nodes[src] = {"type": "UNKNOWN", "code": ""}
        if dst not in nodes:
            nodes[dst] = {"type": "UNKNOWN", "code": ""}

    return nodes, edges

def merge_graphs(cfg_path, pdg_path, cpg14_path):
    node_map = {}
    edge_set = set()

    for path, fallback in [
        (cpg14_path, "AST"),
        (pdg_path, "DDG"),
        (cfg_path, "CFG"),
    ]:
        nodes, edges = parse_one_dot(path, fallback)
        for nid, meta in nodes.items():
            if nid not in node_map:
                node_map[nid] = meta
            else:
                if node_map[nid]["type"] == "UNKNOWN" and meta["type"] != "UNKNOWN":
                    node_map[nid]["type"] = meta["type"]
                if not node_map[nid]["code"] and meta["code"]:
                    node_map[nid]["code"] = meta["code"]
        for x in edges:
            edge_set.add(x)

    # stable remap to int ids
    def sort_key(x):
        if re.fullmatch(r"\d+", x):
            return (0, int(x))
        return (1, x)

    ordered = sorted(node_map.keys(), key=sort_key)
    remap = {old: i for i, old in enumerate(ordered)}

    nodes = []
    for old in ordered:
        meta = node_map[old]
        row = {"id": remap[old], "type": meta["type"]}
        if meta["code"]:
            row["code"] = meta["code"]
        nodes.append(row)

    edges = []
    for src, dst, etype in sorted(edge_set, key=lambda t: (sort_key(t[0]), sort_key(t[1]), t[2])):
        if src in remap and dst in remap:
            edges.append({"src": remap[src], "dst": remap[dst], "type": etype})

    return nodes, edges

def build_row(row, dataset_name, split_name, old_prefix=None, new_prefix=None):
    pdg_path = rewrite_path(row.get("pdg_path", ""), old_prefix, new_prefix)
    cfg_path = rewrite_path(row.get("cfg_path", ""), old_prefix, new_prefix)
    cpg14_path = rewrite_path(row.get("cpg14_path", ""), old_prefix, new_prefix)

    for p in [pdg_path, cfg_path, cpg14_path]:
        if not p or not Path(p).exists():
            raise FileNotFoundError(p)

    nodes, edges = merge_graphs(cfg_path, pdg_path, cpg14_path)

    return {
        "sample_id": row.get("sample_id"),
        "cwe_id": row.get("cwe_id"),
        "label": row.get("label"),
        "method_index": row.get("method_index"),
        "method_name": row.get("method_name"),
        "source_file": row.get("source_file"),
        "dataset": dataset_name,
        "split": split_name,
        "nodes": nodes,
        "edges": edges
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    ap.add_argument("--dataset_name", required=True)
    ap.add_argument("--split_name", required=True)
    ap.add_argument("--old_prefix", default=DEFAULT_OLD_PREFIX)
    ap.add_argument("--new_prefix", default=DEFAULT_NEW_PREFIX)
    ap.add_argument("--max_rows", type=int, default=0)
    args = ap.parse_args()

    rows = list(load_jsonl(args.manifest_jsonl))
    if args.max_rows and args.max_rows > 0:
        rows = rows[:args.max_rows]

    out = []
    errors = 0
    err_examples = []
    cwe_counter = Counter()

    for row in tqdm(rows, total=len(rows), ncols=120, desc="real_graph_build"):
        try:
            new_row = build_row(
                row,
                dataset_name=args.dataset_name,
                split_name=args.split_name,
                old_prefix=args.old_prefix,
                new_prefix=args.new_prefix,
            )
            out.append(new_row)
            cwe_counter[str(new_row.get("cwe_id"))] += 1
        except Exception as e:
            errors += 1
            if len(err_examples) < 20:
                err_examples.append({
                    "sample_id": row.get("sample_id"),
                    "cwe_id": row.get("cwe_id"),
                    "error": repr(e)
                })

    write_jsonl(args.out_jsonl, out)

    summary = {
        "manifest_jsonl": args.manifest_jsonl,
        "out_jsonl": args.out_jsonl,
        "dataset_name": args.dataset_name,
        "split_name": args.split_name,
        "total_in": len(rows),
        "total_out": len(out),
        "errors": errors,
        "count_by_cwe": dict(sorted(cwe_counter.items())),
        "error_examples": err_examples
    }

    Path(args.summary_json).parent.mkdir(parents=True, exist_ok=True)
    with open(args.summary_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
