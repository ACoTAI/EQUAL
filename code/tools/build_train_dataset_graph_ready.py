#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
import argparse
from collections import Counter
from typing import Dict, List, Any, Optional, Tuple

REQ_GRAPH_KEYS = [
    "pdg_path",
    "cfg_path",
    "cpg14_path",
    "method_index",
    "method_name",
    "source_file",
]

KEY_CANDIDATES = [
    "sample_id",
    "id",
    "uid",
    "func_id",
    "hash",
    "sha1",
]


def read_jsonl(path: str) -> List[dict]:
    items = []
    with open(path, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except Exception as e:
                raise ValueError(f"Failed to parse JSONL at {path}:{line_no}: {e}")
    return items


def write_jsonl(path: str, items: List[dict]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for x in items:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")


def write_json(path: str, obj: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)


def norm_abs(p: Optional[str], root: Optional[str] = None) -> Optional[str]:
    if p is None:
        return None
    p = str(p)
    if p == "":
        return p
    if os.path.isabs(p):
        return os.path.normpath(p)
    if root:
        return os.path.normpath(os.path.join(root, p))
    return os.path.normpath(p)


def ensure_graph_paths(g: dict, root: Optional[str]) -> dict:
    out = dict(g)
    for k in ["pdg_path", "cfg_path", "cpg14_path", "source_file"]:
        if k in out and out[k] is not None:
            out[k] = norm_abs(out[k], root)
    return out


def get_id_candidates(obj: dict) -> List[str]:
    vals = []
    for k in KEY_CANDIDATES:
        v = obj.get(k)
        if v is not None and str(v) != "":
            vals.append(str(v))
    g = obj.get("graph")
    if isinstance(g, dict):
        for k in KEY_CANDIDATES:
            v = g.get(k)
            if v is not None and str(v) != "":
                vals.append(str(v))
    return vals


def manifest_graph_object(rec: dict) -> dict:
    if isinstance(rec.get("graph"), dict):
        g = dict(rec["graph"])
    else:
        g = {}
    for k in REQ_GRAPH_KEYS:
        if k in rec and k not in g:
            g[k] = rec[k]
    return g


def build_manifest_index(manifest_items: List[dict], root: Optional[str]) -> Dict[str, dict]:
    idx: Dict[str, dict] = {}
    dup = 0
    for rec in manifest_items:
        g = ensure_graph_paths(manifest_graph_object(rec), root)
        ids = get_id_candidates(rec)
        for key in ids:
            if key in idx:
                dup += 1
            idx[key] = g
    if not idx:
        raise ValueError("Manifest index is empty; no usable ID keys found.")
    if dup:
        print(f"[warn] duplicate manifest key overwrites: {dup}")
    return idx


def has_required_graph(g: Any) -> bool:
    if not isinstance(g, dict):
        return False
    for k in REQ_GRAPH_KEYS:
        if k not in g or g[k] is None or (isinstance(g[k], str) and g[k] == ""):
            return False
    return True


def attach_graph_to_orig(items: List[dict], manifest_idx: Dict[str, dict], split_name: str) -> Tuple[List[dict], List[dict]]:
    resolved = []
    unresolved = []
    for x in items:
        y = dict(x)
        ok = False

        if has_required_graph(y.get("graph")):
            ok = True
        else:
            for key in get_id_candidates(y):
                g = manifest_idx.get(key)
                if g and has_required_graph(g):
                    y["graph"] = dict(g)
                    ok = True
                    break

        if ok:
            resolved.append(y)
        else:
            unresolved.append(y)
    print(f"[{split_name}] resolved={len(resolved)} unresolved={len(unresolved)}")
    return resolved, unresolved


def ensure_aug_graph(items: List[dict]) -> Tuple[List[dict], List[dict]]:
    good, bad = [], []
    for x in items:
        if has_required_graph(x.get("graph")):
            good.append(x)
        else:
            bad.append(x)
    print(f"[aug] graph-ready={len(good)} missing_graph={len(bad)}")
    return good, bad


def make_label_maps(train_items: List[dict], val_items: List[dict], test_items: List[dict], aug_items: List[dict]) -> Tuple[List[str], Dict[str, int]]:
    cwes = set()
    for arr in [train_items, val_items, test_items, aug_items]:
        for x in arr:
            cwe = x.get("cwe_id")
            if cwe is not None:
                cwes.add(str(cwe))
    label_space = sorted(cwes)
    cwe_to_label = {cwe: i for i, cwe in enumerate(label_space)}
    return label_space, cwe_to_label


def attach_labels(items: List[dict], cwe_to_label: Dict[str, int]) -> List[dict]:
    out = []
    for x in items:
        y = dict(x)
        cwe = str(y.get("cwe_id"))
        if cwe not in cwe_to_label:
            raise ValueError(f"Unknown cwe_id while attaching labels: {cwe}")
        y["label"] = int(cwe_to_label[cwe])
        out.append(y)
    return out


def count_by_cwe(items: List[dict]) -> Dict[str, int]:
    c = Counter()
    for x in items:
        c[str(x.get("cwe_id"))] += 1
    return dict(sorted(c.items()))


def graph_missing_paths(items: List[dict]) -> int:
    n = 0
    for x in items:
        if not has_required_graph(x.get("graph")):
            n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--orig_train", required=True)
    ap.add_argument("--orig_val", required=True)
    ap.add_argument("--orig_test", required=True)
    ap.add_argument("--aug_selected", required=True)
    ap.add_argument("--train_graph_manifest", required=True)
    ap.add_argument("--val_graph_manifest", required=True)
    ap.add_argument("--test_graph_manifest", required=True)
    ap.add_argument("--train_graph_root", default=None)
    ap.add_argument("--val_graph_root", default=None)
    ap.add_argument("--test_graph_root", default=None)
    ap.add_argument("--out_dir", required=True)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)

    orig_train = read_jsonl(args.orig_train)
    orig_val = read_jsonl(args.orig_val)
    orig_test = read_jsonl(args.orig_test)
    aug_selected = read_jsonl(args.aug_selected)

    train_manifest = read_jsonl(args.train_graph_manifest)
    val_manifest = read_jsonl(args.val_graph_manifest)
    test_manifest = read_jsonl(args.test_graph_manifest)

    train_idx = build_manifest_index(train_manifest, args.train_graph_root)
    val_idx = build_manifest_index(val_manifest, args.val_graph_root)
    test_idx = build_manifest_index(test_manifest, args.test_graph_root)

    train_base, train_unresolved = attach_graph_to_orig(orig_train, train_idx, "train")
    val_ready, val_unresolved = attach_graph_to_orig(orig_val, val_idx, "val")
    test_ready, test_unresolved = attach_graph_to_orig(orig_test, test_idx, "test")
    aug_ready, aug_bad = ensure_aug_graph(aug_selected)

    if train_unresolved:
        write_jsonl(os.path.join(args.out_dir, "_unresolved_train.jsonl"), train_unresolved)
    if val_unresolved:
        write_jsonl(os.path.join(args.out_dir, "_unresolved_val.jsonl"), val_unresolved)
    if test_unresolved:
        write_jsonl(os.path.join(args.out_dir, "_unresolved_test.jsonl"), test_unresolved)
    if aug_bad:
        write_jsonl(os.path.join(args.out_dir, "_unresolved_aug.jsonl"), aug_bad)

    if train_unresolved or val_unresolved or test_unresolved:
        raise SystemExit(
            "Original split graph attach failed for some samples. "
            "Check _unresolved_*.jsonl and fix manifest/key matching first."
        )

    label_space, cwe_to_label = make_label_maps(train_base, val_ready, test_ready, aug_ready)
    train_base = attach_labels(train_base, cwe_to_label)
    train_aug = attach_labels(train_base + aug_ready, cwe_to_label)
    val_ready = attach_labels(val_ready, cwe_to_label)
    test_ready = attach_labels(test_ready, cwe_to_label)

    write_jsonl(os.path.join(args.out_dir, "train_base.jsonl"), train_base)
    write_jsonl(os.path.join(args.out_dir, "train_aug.jsonl"), train_aug)
    write_jsonl(os.path.join(args.out_dir, "val.jsonl"), val_ready)
    write_jsonl(os.path.join(args.out_dir, "test.jsonl"), test_ready)
    write_json(os.path.join(args.out_dir, "label_space.json"), label_space)
    write_json(os.path.join(args.out_dir, "cwe_to_label.json"), cwe_to_label)

    summary = {
        "num_classes": len(label_space),
        "train_base": len(train_base),
        "train_aug": len(train_aug),
        "val": len(val_ready),
        "test": len(test_ready),
        "aug_selected_graph_ready": len(aug_ready),
        "train_base_graph_missing": graph_missing_paths(train_base),
        "train_aug_graph_missing": graph_missing_paths(train_aug),
        "val_graph_missing": graph_missing_paths(val_ready),
        "test_graph_missing": graph_missing_paths(test_ready),
        "class_dist": {
            "train_base": count_by_cwe(train_base),
            "train_aug": count_by_cwe(train_aug),
            "val": count_by_cwe(val_ready),
            "test": count_by_cwe(test_ready),
        },
        "manifest_inputs": {
            "train_graph_manifest": args.train_graph_manifest,
            "val_graph_manifest": args.val_graph_manifest,
            "test_graph_manifest": args.test_graph_manifest,
        },
    }
    write_json(os.path.join(args.out_dir, "dataset_summary.json"), summary)

    print("[done] graph-ready dataset written to:", args.out_dir)
    print(json.dumps({
        "train_base": len(train_base),
        "train_aug": len(train_aug),
        "val": len(val_ready),
        "test": len(test_ready),
        "num_classes": len(label_space),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()