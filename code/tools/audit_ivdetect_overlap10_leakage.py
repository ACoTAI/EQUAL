import json
import re
import os
import hashlib
import statistics
from pathlib import Path
from collections import defaultdict, Counter

PROJECT = Path("<PROJECT_ROOT>")
OUT_DIR = PROJECT / "runs/ivdetect_overlap10_audit"
OUT_DIR.mkdir(parents=True, exist_ok=True)

TRAIN_SETS = {
    "base": "data/overlap10_protocol/train_base_overlap10.jsonl",
    "deepseek_tail1000": "data/overlap10_protocol/train_aug_overlap10_final.jsonl",
    "qwen_tail1000": "data/overlap10_protocol/train_aug_overlap10_qwen_final.jsonl",
    "gpt54_tail1000": "data/overlap10_protocol/train_aug_overlap10_gpt54_final.jsonl",
    "deepseek_tail1500": "data/overlap10_protocol/train_aug_overlap10_deepseek_tail1500.jsonl",
    "qwen_tail1500": "data/overlap10_protocol/train_aug_overlap10_qwen_tail1500.jsonl",
    "gpt54_tail1500": "data/overlap10_protocol/train_aug_overlap10_gpt54_tail1500.jsonl",
}

VAL_PATH = "data/overlap10_protocol/val_overlap10_internal.jsonl"
TEST_PATH = "data/overlap10_protocol/test_overlap10_internal.jsonl"

CWE_RE = re.compile(r"CWE[-_ ]?\d+", re.I)
BADGOOD_RE = re.compile(r"\b(bad|good|goodG2B|goodB2G|badSink|badSource)\b", re.I)
LABELISH_KEYS = re.compile(r"(label|target|class|cwe|vul|vuln|bug|sink|source)", re.I)


def sha1(x):
    if not isinstance(x, str):
        x = json.dumps(x, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha1(x.encode("utf-8", errors="ignore")).hexdigest()


def load_jsonl(rel):
    path = PROJECT / rel
    rows = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if line:
                r = json.loads(line)
                r["_row_id"] = i
                r["_path"] = rel
                rows.append(r)
    return rows


def norm_text(s):
    s = str(s)
    s = CWE_RE.sub("CWE-XXX", s)
    s = BADGOOD_RE.sub("BADGOOD", s)
    s = re.sub(r"\s+", " ", s)
    return s.strip().lower()


def deep_text_values(obj, prefix=""):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list, tuple)):
                out.extend(deep_text_values(v, p))
            elif isinstance(v, str):
                out.append((p, v))
            elif isinstance(v, (int, float, bool)) or v is None:
                out.append((p, str(v)))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            p = f"{prefix}[{i}]"
            if isinstance(v, (dict, list, tuple)):
                out.extend(deep_text_values(v, p))
            elif isinstance(v, str):
                out.append((p, v))
            elif isinstance(v, (int, float, bool)) or v is None:
                out.append((p, str(v)))
    return out


def node_text_blob(r, raw=False):
    nodes = r.get("nodes", []) or []
    vals = []
    for n in nodes:
        for p, v in deep_text_values(n):
            if raw:
                vals.append(str(v))
            else:
                vals.append(norm_text(v))
    return " ".join(vals)


def edge_struct_blob(r):
    edges = r.get("edges", []) or []
    vals = []
    for e in edges:
        if isinstance(e, dict):
            src = e.get("src", e.get("source", e.get("from", e.get("u", ""))))
            dst = e.get("dst", e.get("target", e.get("to", e.get("v", ""))))
            et = e.get("type", e.get("edge_type", e.get("label", "")))
            vals.append(f"{src}->{dst}:{et}")
        elif isinstance(e, (list, tuple)) and len(e) >= 2:
            et = e[2] if len(e) >= 3 else ""
            vals.append(f"{e[0]}->{e[1]}:{et}")
    vals.sort()
    return "|".join(vals)


def safe_top(r, key):
    v = r.get(key, "")
    if v is None:
        return ""
    return str(v)


def make_sigs(rows):
    sigs = {
        "sample_id": defaultdict(list),
        "method_index": defaultdict(list),
        "source_file": defaultdict(list),
        "source_method": defaultdict(list),
        "node_text_raw": defaultdict(list),
        "node_text_norm": defaultdict(list),
        "graph_struct": defaultdict(list),
        "nodes_edges_exact": defaultdict(list),
    }

    for r in rows:
        item = {
            "row": r.get("_row_id"),
            "path": r.get("_path"),
            "sample_id": r.get("sample_id"),
            "method_index": r.get("method_index"),
            "method_name": r.get("method_name"),
            "source_file": r.get("source_file"),
            "cwe_id": r.get("cwe_id"),
            "label": r.get("label"),
            "split": r.get("split"),
        }

        sample_id = safe_top(r, "sample_id")
        method_index = safe_top(r, "method_index")
        source_file = safe_top(r, "source_file")
        method_name = safe_top(r, "method_name")

        if sample_id:
            sigs["sample_id"][sample_id].append(item)
        if method_index:
            sigs["method_index"][method_index].append(item)
        if source_file:
            sigs["source_file"][source_file].append(item)

        sm = norm_text(source_file + "::" + method_name)
        if sm.strip(":"):
            sigs["source_method"][sha1(sm)].append(item)

        raw_text = node_text_blob(r, raw=True)
        normed_text = node_text_blob(r, raw=False)

        if raw_text.strip():
            sigs["node_text_raw"][sha1(raw_text)].append(item)
        if normed_text.strip():
            sigs["node_text_norm"][sha1(normed_text)].append(item)

        graph_struct = {
            "node_count": len(r.get("nodes", []) or []),
            "edge_count": len(r.get("edges", []) or []),
            "edges": edge_struct_blob(r),
            "node_text_norm_hash": sha1(normed_text),
        }
        sigs["graph_struct"][sha1(graph_struct)].append(item)

        ne_exact = {
            "nodes": r.get("nodes", []),
            "edges": r.get("edges", []),
            "method_name": r.get("method_name", ""),
            "source_file": r.get("source_file", ""),
        }
        sigs["nodes_edges_exact"][sha1(ne_exact)].append(item)

    return sigs


def intersect_sigs(a, b):
    ak = set(a.keys())
    bk = set(b.keys())
    common = ak & bk
    examples = []
    for k in list(common)[:10]:
        examples.append({
            "hash_or_key": k,
            "train_examples": a[k][:3],
            "eval_examples": b[k][:3],
        })
    return len(common), examples


def collect_leak_terms(rows, split_name):
    counters = Counter()
    examples = defaultdict(list)

    for r in rows:
        # top-level expected fields: cwe_id/label are not model inputs, but report them separately.
        for p, v in deep_text_values(r):
            sv = str(v)
            is_top_expected = p in {"cwe_id", "label", "split"}
            is_top_metadata = p in {"sample_id", "method_index", "method_name", "source_file", "dataset"}

            hit = None
            if CWE_RE.search(sv):
                hit = "contains_CWE"
            elif BADGOOD_RE.search(sv):
                hit = "contains_bad_good"
            elif LABELISH_KEYS.search(p):
                hit = "labelish_key"

            if hit:
                bucket = f"{hit} | {'top_expected' if is_top_expected else 'top_metadata' if is_top_metadata else 'model_input_possible'} | {p}"
                counters[bucket] += 1
                if len(examples[bucket]) < 5:
                    examples[bucket].append({
                        "split": split_name,
                        "row": r.get("_row_id"),
                        "sample_id": r.get("sample_id"),
                        "cwe_id": r.get("cwe_id"),
                        "label": r.get("label"),
                        "path": p,
                        "value": sv[:240],
                    })

    return counters, examples


def summarize_node_numeric(rows, limit=3000):
    key_counter = Counter()
    dim_counter = Counter()
    example_keys = defaultdict(list)

    numeric_keys = ("x", "feat", "feats", "feature", "features", "embedding", "vector")
    for r in rows[:limit]:
        for n in (r.get("nodes", []) or []):
            if not isinstance(n, dict):
                continue
            for k in numeric_keys:
                if k in n:
                    v = n[k]
                    if isinstance(v, list):
                        dim = len(v)
                    else:
                        dim = 1
                    key_counter[k] += 1
                    dim_counter[f"{k}:dim={dim}"] += 1
                    if len(example_keys[k]) < 2:
                        example_keys[k].append({
                            "row": r.get("_row_id"),
                            "cwe_id": r.get("cwe_id"),
                            "dim": dim,
                            "preview": str(v)[:200],
                        })
    return key_counter, dim_counter, example_keys


def split_field_report(name, rows):
    return {
        "name": name,
        "n": len(rows),
        "split_values": dict(Counter(str(r.get("split")) for r in rows)),
        "cwe_values": dict(Counter(str(r.get("cwe_id")) for r in rows)),
    }


def find_internal_duplicates(name, rows):
    sigs = make_sigs(rows)
    report = {}
    for k, mp in sigs.items():
        dups = {kk: vv for kk, vv in mp.items() if len(vv) > 1}
        conflict = 0
        same_label = 0
        for vv in dups.values():
            labels = {str(x.get("label")) for x in vv}
            cwes = {str(x.get("cwe_id")) for x in vv}
            if len(labels) > 1 or len(cwes) > 1:
                conflict += 1
            else:
                same_label += 1
        report[k] = {
            "duplicate_keys": len(dups),
            "same_label_duplicate_keys": same_label,
            "conflict_label_duplicate_keys": conflict,
            "examples": list(dups.values())[:5],
        }
    return report


def compare_train_eval(train_name, train_rows, eval_name, eval_rows):
    train_sigs = make_sigs(train_rows)
    eval_sigs = make_sigs(eval_rows)
    out = {}
    for sig_name in train_sigs:
        n, ex = intersect_sigs(train_sigs[sig_name], eval_sigs[sig_name])
        out[sig_name] = {
            "intersection_keys": n,
            "examples": ex,
        }
    return out


def aug_only_overlap(train_name, train_rows, base_rows, val_rows, test_rows):
    base_exact = set(make_sigs(base_rows)["nodes_edges_exact"].keys())
    train_exact_map = make_sigs(train_rows)["nodes_edges_exact"]
    aug_keys = set(train_exact_map.keys()) - base_exact

    val_exact = make_sigs(val_rows)["nodes_edges_exact"]
    test_exact = make_sigs(test_rows)["nodes_edges_exact"]

    val_hit = aug_keys & set(val_exact.keys())
    test_hit = aug_keys & set(test_exact.keys())

    def ex(keys, target_map):
        arr = []
        for k in list(keys)[:5]:
            arr.append({
                "key": k,
                "train_aug_examples": train_exact_map[k][:3],
                "eval_examples": target_map[k][:3],
            })
        return arr

    return {
        "aug_only_exact_keys": len(aug_keys),
        "aug_only_vs_val_exact_overlap": len(val_hit),
        "aug_only_vs_test_exact_overlap": len(test_hit),
        "val_examples": ex(val_hit, val_exact),
        "test_examples": ex(test_hit, test_exact),
    }


def main():
    print("===== Load data =====")
    val_rows = load_jsonl(VAL_PATH)
    test_rows = load_jsonl(TEST_PATH)
    train_rows_map = {k: load_jsonl(v) for k, v in TRAIN_SETS.items()}

    report = {
        "paths": {
            "val": VAL_PATH,
            "test": TEST_PATH,
            "train_sets": TRAIN_SETS,
        },
        "split_field_report": {
            "val": split_field_report("val", val_rows),
            "test": split_field_report("test", test_rows),
        },
        "train_reports": {},
        "train_vs_val_test": {},
        "leak_terms": {},
        "node_numeric_summary": {},
        "internal_duplicates": {},
        "aug_only_overlap": {},
    }

    for name, rows in train_rows_map.items():
        report["split_field_report"][name] = split_field_report(name, rows)

    print("===== Check explicit CWE/bad/good/label-like terms =====")
    for name, rows in {"val": val_rows, "test": test_rows, **train_rows_map}.items():
        counters, examples = collect_leak_terms(rows, name)
        report["leak_terms"][name] = {
            "counters": dict(counters.most_common()),
            "examples": {k: v for k, v in examples.items()},
        }

    print("===== Check numeric node features =====")
    for name, rows in {"val": val_rows, "test": test_rows, **train_rows_map}.items():
        kc, dc, ex = summarize_node_numeric(rows)
        report["node_numeric_summary"][name] = {
            "numeric_key_counts": dict(kc),
            "numeric_dim_counts": dict(dc.most_common(20)),
            "examples": dict(ex),
        }

    print("===== Check internal duplicates =====")
    for name, rows in {"val": val_rows, "test": test_rows, **train_rows_map}.items():
        report["internal_duplicates"][name] = find_internal_duplicates(name, rows)

    print("===== Check train vs val/test overlap =====")
    for name, rows in train_rows_map.items():
        report["train_vs_val_test"][name] = {
            "vs_val": compare_train_eval(name, rows, "val", val_rows),
            "vs_test": compare_train_eval(name, rows, "test", test_rows),
        }

    print("===== Check aug-only exact overlap with val/test =====")
    base_rows = train_rows_map["base"]
    for name, rows in train_rows_map.items():
        if name == "base":
            continue
        report["aug_only_overlap"][name] = aug_only_overlap(name, rows, base_rows, val_rows, test_rows)

    json_path = OUT_DIR / "audit_ivdetect_overlap10_leakage.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    md = []
    md.append("# IVDetect-style overlap10 leakage audit\n")
    md.append("## 1. Split sizes and split fields\n")
    for name, info in report["split_field_report"].items():
        md.append(f"- **{name}**: n={info['n']}, split_values={info['split_values']}")

    md.append("\n## 2. Train vs val/test overlap summary\n")
    for name, comp in report["train_vs_val_test"].items():
        md.append(f"\n### {name}")
        for side in ["vs_val", "vs_test"]:
            md.append(f"- **{side}**")
            for sig, val in comp[side].items():
                n = val["intersection_keys"]
                flag = "  <-- CHECK" if n > 0 and sig in {"sample_id", "method_index", "node_text_raw", "node_text_norm", "graph_struct", "nodes_edges_exact"} else ""
                md.append(f"  - {sig}: intersection_keys={n}{flag}")

    md.append("\n## 3. Aug-only exact nodes/edges overlap with val/test\n")
    for name, info in report["aug_only_overlap"].items():
        flag = "  <-- CRITICAL" if info["aug_only_vs_val_exact_overlap"] or info["aug_only_vs_test_exact_overlap"] else ""
        md.append(
            f"- **{name}**: aug_only_exact_keys={info['aug_only_exact_keys']}, "
            f"vs_val={info['aug_only_vs_val_exact_overlap']}, "
            f"vs_test={info['aug_only_vs_test_exact_overlap']}{flag}"
        )

    md.append("\n## 4. Possible label/text leakage terms\n")
    md.append("说明：top_expected 的 cwe_id/label 是监督标签字段，本身不代表模型使用；model_input_possible 出现在 nodes/edges 内部时才更危险。\n")
    for name, info in report["leak_terms"].items():
        md.append(f"\n### {name}")
        shown = 0
        for k, v in list(info["counters"].items())[:30]:
            mark = "  <-- CHECK" if "model_input_possible" in k else ""
            md.append(f"- {k}: {v}{mark}")
            shown += 1
        if shown == 0:
            md.append("- no CWE/bad/good/label-like text hits")

    md.append("\n## 5. Node numeric feature summary\n")
    for name, info in report["node_numeric_summary"].items():
        md.append(f"\n### {name}")
        md.append(f"- numeric_key_counts: {info['numeric_key_counts']}")
        md.append(f"- numeric_dim_counts_top20: {info['numeric_dim_counts']}")

    md.append("\n## 6. Internal duplicate summary\n")
    for name, info in report["internal_duplicates"].items():
        md.append(f"\n### {name}")
        for sig, val in info.items():
            if val["duplicate_keys"] > 0:
                flag = "  <-- CHECK" if sig in {"node_text_raw", "node_text_norm", "graph_struct", "nodes_edges_exact"} else ""
                md.append(
                    f"- {sig}: duplicate_keys={val['duplicate_keys']}, "
                    f"same_label={val['same_label_duplicate_keys']}, "
                    f"conflict_label={val['conflict_label_duplicate_keys']}{flag}"
                )

    md.append("\n## 7. Interpretation rule\n")
    md.append("- 如果 `nodes_edges_exact` 或 `node_text_raw/node_text_norm` 在 train-vs-test 中有大量交集，说明 split 可能存在重复样本或近重复样本，当前结果不能直接作为干净 baseline。")
    md.append("- 如果 `model_input_possible` 中大量出现 CWE、bad/good、label-like 字段，说明 IVDetect-style 当前输入可能读到了标签提示，需要做 strict sanitized rerun。")
    md.append("- 如果只有 `source_file` 有交集，而 nodes/edges/text 没有交集，需要进一步看是否同一文件不同函数；这类风险低于 exact nodes/edges overlap。")
    md.append("- 如果 aug-only 与 val/test 的 exact overlap 为 0，则至少说明增强样本没有直接混入 val/test。")

    md_path = OUT_DIR / "audit_ivdetect_overlap10_leakage.md"
    md_path.write_text("\n".join(md) + "\n", encoding="utf-8")

    print("\n===== AUDIT REPORT WRITTEN =====")
    print(md_path)
    print(json_path)
    print("\n===== QUICK VIEW =====")
    print(md_path.read_text(encoding="utf-8")[:12000])


if __name__ == "__main__":
    main()
