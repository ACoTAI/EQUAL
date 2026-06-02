#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import re
from pathlib import Path
from statistics import mean

IN_JSONL = "<PROJECT_ROOT>/data/aug/regen_v2/candidate_regen11_full_graph_manifest.jsonl"
OUT_JSON = "<PROJECT_ROOT>/data/aug/regen_v2/inspect_regen11_failures_report.json"
OUT_TXT  = "<PROJECT_ROOT>/data/aug/regen_v2/inspect_regen11_failures_report.txt"

CALL_RE = re.compile(r'\b([A-Za-z_]\w*)\s*\(')

C_KEYWORDS = {
    "if", "for", "while", "switch", "return", "sizeof",
    "case", "do"
}

def load_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)

def to_set(x):
    if x is None:
        return set()
    if isinstance(x, list):
        return {str(v) for v in x}
    if isinstance(x, set):
        return {str(v) for v in x}
    if isinstance(x, dict):
        out = set()
        for k, v in x.items():
            out.add(str(k))
            if isinstance(v, list):
                out |= {str(t) for t in v}
        return out
    return {str(x)}

def extract_calls(code: str):
    if not code:
        return set()
    names = set()
    for m in CALL_RE.finditer(code):
        fn = m.group(1)
        if fn not in C_KEYWORDS:
            names.add(fn)
    return names

def jaccard(a, b):
    a, b = set(a), set(b)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)

def get_source_api_set(row):
    sgs = row.get("source_graph_signals", {})
    cand_keys = [
        "apis", "api", "api_names", "preserved_apis",
        "calls", "call_names", "functions"
    ]
    out = set()
    if isinstance(sgs, dict):
        for k in cand_keys:
            if k in sgs:
                out |= to_set(sgs[k])
    return out

def get_source_op_set(row):
    sgs = row.get("source_graph_signals", {})
    cand_keys = [
        "operators", "ops", "operator_names", "preserved_operators"
    ]
    out = set()
    if isinstance(sgs, dict):
        for k in cand_keys:
            if k in sgs:
                out |= to_set(sgs[k])
    return out

def short(s, n=300):
    s = (s or "").replace("\n", " ")
    return s[:n] + (" ..." if len(s) > n else "")

rows = list(load_jsonl(IN_JSONL))

report = []
api_scores = []

for i, row in enumerate(rows[:20]):
    src_func = row.get("source_func", "")
    gen_func = row.get("generated_func", "")

    source_apis = get_source_api_set(row)
    source_ops = get_source_op_set(row)

    preserved_apis = to_set(row.get("preserved_apis"))
    preserved_ops = to_set(row.get("preserved_operators"))

    gen_calls = extract_calls(gen_func)
    src_calls = extract_calls(src_func)

    api_j_from_preserved = jaccard(source_apis, preserved_apis)
    api_j_from_calls = jaccard(source_apis, gen_calls)

    api_scores.append(api_j_from_preserved)

    item = {
        "idx": i,
        "sample_id": row.get("sample_id"),
        "cwe_id": row.get("cwe_id"),
        "method_name": row.get("method_name"),
        "source_api_count": len(source_apis),
        "preserved_api_count": len(preserved_apis),
        "generated_call_count": len(gen_calls),
        "api_jaccard_source_vs_preserved": round(api_j_from_preserved, 6),
        "api_jaccard_source_vs_generated_calls": round(api_j_from_calls, 6),
        "source_apis_only": sorted(list(source_apis - preserved_apis))[:20],
        "generated_extra_calls": sorted(list(gen_calls - source_apis))[:20],
        "common_calls": sorted(list(gen_calls & source_apis))[:20],
        "source_func_head": short(src_func, 500),
        "generated_func_head": short(gen_func, 500),
    }
    report.append(item)

with open(OUT_JSON, "w", encoding="utf-8") as f:
    json.dump(report, f, ensure_ascii=False, indent=2)

with open(OUT_TXT, "w", encoding="utf-8") as f:
    for x in report:
        f.write("=" * 100 + "\n")
        f.write(f"idx={x['idx']} sample_id={x['sample_id']} cwe={x['cwe_id']} method={x['method_name']}\n")
        f.write(f"api_j(source,preserved)={x['api_jaccard_source_vs_preserved']}\n")
        f.write(f"api_j(source,gen_calls)={x['api_jaccard_source_vs_generated_calls']}\n")
        f.write(f"source_apis_only={x['source_apis_only']}\n")
        f.write(f"generated_extra_calls={x['generated_extra_calls']}\n")
        f.write(f"common_calls={x['common_calls']}\n")
        f.write("[SOURCE]\n" + x["source_func_head"] + "\n")
        f.write("[GENERATED]\n" + x["generated_func_head"] + "\n\n")

print("written:", OUT_JSON)
print("written:", OUT_TXT)
print("first20_mean_api_j(source,preserved)=", round(mean(api_scores), 6) if api_scores else None)