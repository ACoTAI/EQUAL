import argparse
import json
import hashlib
from pathlib import Path
from collections import defaultdict, Counter

def read_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                yield i, json.loads(line)
            except Exception as e:
                print(f"[BAD_JSON] {path}:{i}: {e}")

def write_jsonl(path, rows):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for obj in rows:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")

def parse_targets(s):
    out = {}
    for part in s.split(","):
        if not part.strip():
            continue
        k, v = part.split(":")
        out[k.strip()] = int(v)
    return out

def stable_score(obj):
    raw = "::".join([
        str(obj.get("cwe_id", "")),
        str(obj.get("sample_id", "")),
        str(obj.get("repeat_id", "")),
        str(obj.get("job_key", "")),
        str(obj.get("source_file", "")),
        str(obj.get("method_index", "")),
    ])
    h = hashlib.md5(raw.encode("utf-8", errors="ignore")).hexdigest()
    return h

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    ap.add_argument("--targets", required=True, help="e.g. CWE-369:79,CWE-415:158")
    ap.add_argument("--prefer_graph_ok", action="store_true")
    args = ap.parse_args()

    targets = parse_targets(args.targets)

    buckets = defaultdict(list)
    total = 0
    bad_cwe = 0

    for _, obj in read_jsonl(args.in_jsonl):
        total += 1
        cwe = obj.get("cwe_id")
        if cwe not in targets:
            bad_cwe += 1
            continue

        # 必须有源码与图路径，后面 build_real_nodes_from_manifest 才能工作
        if not obj.get("source_file"):
            continue
        if not (obj.get("pdg_path") or obj.get("cfg_path") or obj.get("cpg14_path")):
            continue

        buckets[cwe].append(obj)

    selected = []
    per_cwe_available = {}
    per_cwe_selected = {}

    for cwe, cap in targets.items():
        rows = buckets.get(cwe, [])

        # 如果有 graph_filter/select_score，优先按分数；否则稳定 hash 排序
        def key_fn(o):
            score = o.get("select_score")
            gf = o.get("graph_filter") or {}
            api = gf.get("api_jaccard", -1)
            op = gf.get("op_jaccard", -1)
            edge = gf.get("edge_overlap", -1)
            if score is None:
                score = 0
            return (-float(score), -float(api or 0), -float(op or 0), -float(edge or 0), stable_score(o))

        rows = sorted(rows, key=key_fn)
        take = rows[:cap]

        selected.extend(take)
        per_cwe_available[cwe] = len(rows)
        per_cwe_selected[cwe] = len(take)

    write_jsonl(args.out_jsonl, selected)

    cnt = Counter([x.get("cwe_id") for x in selected])
    summary = {
        "in_jsonl": args.in_jsonl,
        "out_jsonl": args.out_jsonl,
        "total_input_rows": total,
        "targets": targets,
        "available_per_cwe": per_cwe_available,
        "selected_per_cwe": per_cwe_selected,
        "selected_total": len(selected),
        "selected_counter": dict(cnt),
        "dropped_non_target_cwe": bad_cwe,
    }

    Path(args.summary_json).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
