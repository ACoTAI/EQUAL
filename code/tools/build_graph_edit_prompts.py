#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import argparse
import random
from collections import defaultdict, Counter
from pathlib import Path

random.seed(42)

TARGET_CWES_DEFAULT = [
    "CWE-15",
    "CWE-176",
    "CWE-226",
    "CWE-244",
    "CWE-325",
    "CWE-390",
    "CWE-464",
    "CWE-510",
    "CWE-511",
    "CWE-546",
    "CWE-666",
]

API_NOISE = {
    "FIELD_IDENTIFIER",
    "TYPE_REF",
    "MAKEWORD"
}

def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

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

def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)

def short(s, n=1600):
    s = s or ""
    return s[:n]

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

def clean_api_list(arr):
    out = []
    for x in arr or []:
        x = str(x).strip()
        if not x or x in API_NOISE:
            continue
        out.append(x)
    return dedup_keep(out)

def select_preserved_apis(top_apis, profile):
    cluster_apis = clean_api_list(top_apis)
    profile_core = dedup_keep(profile.get("core_apis", []))
    keep = dedup_keep(profile_core + cluster_apis, limit=8)
    return keep, cluster_apis

def select_preserved_ops(top_ops):
    return dedup_keep([str(x).strip() for x in (top_ops or []) if str(x).strip()], limit=6)

def build_prompt(seed, donor, profile, keep_apis, keep_ops, keep_ctrl):
    cwe = str(seed["cwe_id"])
    seed_func = seed["func"]
    donor_func = donor.get("func", "")

    donor_apis_all = clean_api_list(donor.get("top_apis", []))
    donor_ops_all = dedup_keep([str(x).strip() for x in (donor.get("top_operators", []) if donor else []) if str(x).strip()])

    donor_extra_apis = [x for x in donor_apis_all if x not in keep_apis][:4]
    donor_extra_ops = [x for x in donor_ops_all if x not in keep_ops][:4]

    risk_core = profile.get("risk_core", "preserve the original vulnerability semantics")
    must_keep_semantics = profile.get("must_keep_semantics", [])
    prompt_rules = profile.get("prompt_rules", [])

    prompt = f"""You are editing a vulnerable C/C++ function for controlled security data augmentation.

Target CWE:
{cwe}

Risk core:
{risk_core}

Must-preserve vulnerability semantics:
- """ + "\n- ".join(must_keep_semantics) + f"""

Hard skeleton constraints:
- preserve these core APIs: {keep_apis}
- preserve these core operators: {keep_ops}
- preserve these core control-flow cues: {keep_ctrl}

Generation rules:
- """ + "\n- ".join(prompt_rules) + f"""
- do not rewrite the whole function
- do not introduce unrelated library calls
- keep the function style close to the source function
- prefer variable renaming, local statement reordering, equivalent condition rewriting, buffer/local temporary refactoring, and local control-preserving edits
- keep the vulnerable semantics intact
- donor is for local style borrowing only, not whole-function replacement
- return STRICT JSON only
- do not use markdown fences
- do not add explanation
- use exactly this schema:
  {{"func": "<C/C++ code here>"}}

[Source function]
{short(seed_func, 2200)}

[Donor function]
{short(donor_func, 1800)}

[Optional donor guidance]
- donor extra APIs you may lightly reference: {donor_extra_apis}
- donor extra operators you may lightly reference: {donor_extra_ops}
"""
    return prompt

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed_jsonl", required=True)
    ap.add_argument("--cluster_jsonl", required=True)
    ap.add_argument("--out_jsonl", required=True)
    ap.add_argument("--summary_json", required=True)
    ap.add_argument("--variants_per_seed", type=int, default=4)
    ap.add_argument("--max_seed_per_cwe", type=int, default=50)
    ap.add_argument("--target_cwes_json", default=None)
    ap.add_argument("--prompt_profiles_json", required=True)
    args = ap.parse_args()

    if args.target_cwes_json:
        with open(args.target_cwes_json, "r", encoding="utf-8") as f:
            target_cwes = set(json.load(f))
    else:
        target_cwes = set(TARGET_CWES_DEFAULT)

    profiles = load_json(args.prompt_profiles_json)

    seed_rows = [x for x in load_jsonl(args.seed_jsonl) if str(x.get("cwe_id")) in target_cwes]
    cluster_rows = [x for x in load_jsonl(args.cluster_jsonl) if str(x.get("cwe_id")) in target_cwes]

    cluster_by_sample = {str(x["sample_id"]): x for x in cluster_rows}

    seeds_by_cwe = defaultdict(list)
    members = defaultdict(list)
    skipped_no_cluster = 0

    for s in seed_rows:
        sid = str(s.get("sample_id", ""))
        if sid not in cluster_by_sample:
            skipped_no_cluster += 1
            continue

        meta = cluster_by_sample[sid]
        y = dict(s)
        y["cluster_name"] = meta["cluster_name"]
        y["top_apis"] = meta.get("top_apis", [])
        y["top_operators"] = meta.get("top_operators", [])
        y["top_ctrl"] = meta.get("top_ctrl", [])

        seeds_by_cwe[str(y["cwe_id"])].append(y)
        members[str(y["cluster_name"])].append(y)

    prompt_rows = []
    per_cwe_seed_used = {}
    per_cwe_prompt_count = Counter()

    for cwe in sorted(seeds_by_cwe):
        arr = seeds_by_cwe[cwe]
        if len(arr) > args.max_seed_per_cwe:
            arr = random.sample(arr, args.max_seed_per_cwe)
        per_cwe_seed_used[cwe] = len(arr)

        profile = profiles.get(cwe, {})

        for s in arr:
            cluster_name = s["cluster_name"]
            donor_pool = [d for d in members[cluster_name] if str(d["sample_id"]) != str(s["sample_id"])]
            if not donor_pool:
                donor_pool = [d for d in seeds_by_cwe[cwe] if str(d["sample_id"]) != str(s["sample_id"])]
            if not donor_pool:
                donor_pool = [s]

            keep_apis, _ = select_preserved_apis(s.get("top_apis", []), profile)
            keep_ops = select_preserved_ops(s.get("top_operators", []))
            keep_ctrl = dedup_keep([str(x).strip() for x in (s.get("top_ctrl", []) or []) if str(x).strip()], limit=3)

            for k in range(args.variants_per_seed):
                donor = random.choice(donor_pool)
                row = {
                    "job_key": f"{s['sample_id']}__{k}",
                    "sample_id": s["sample_id"],
                    "cwe_id": s["cwe_id"],
                    "repeat_id": k,
                    "source_dataset": s.get("source_dataset", "main_cwe_v1"),
                    "cluster_name": cluster_name,
                    "donor_sample_id": donor.get("sample_id"),
                    "donor_method_name": donor.get("method_name"),
                    "preserved_apis": keep_apis,
                    "preserved_operators": keep_ops,
                    "source_graph_signals": {
                        "top_apis": keep_apis,
                        "top_operators": keep_ops,
                        "top_ctrl": keep_ctrl
                    },
                    "func": s["func"],
                    "prompt": build_prompt(s, donor, profile, keep_apis, keep_ops, keep_ctrl),
                }
                prompt_rows.append(row)
                per_cwe_prompt_count[cwe] += 1

    write_jsonl(args.out_jsonl, prompt_rows)

    summary = {
        "target_cwes": sorted(list(target_cwes)),
        "num_prompt_rows": len(prompt_rows),
        "variants_per_seed": args.variants_per_seed,
        "max_seed_per_cwe": args.max_seed_per_cwe,
        "skipped_no_cluster": skipped_no_cluster,
        "per_cwe_seed_used": dict(sorted(per_cwe_seed_used.items())),
        "per_cwe_prompt_count": dict(sorted(per_cwe_prompt_count.items())),
        "out_jsonl": args.out_jsonl,
    }
    write_json(args.summary_json, summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
