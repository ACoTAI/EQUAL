import json
from pathlib import Path
from collections import Counter

ROOT = Path("<PROJECT_ROOT>")

groups = {
    "deepseek_headstart_v1": ROOT / "data/aug/overlap2_headstart_v1",
    "deepseek_hard_v1": ROOT / "data/aug/overlap2_hard_v1",
    "deepseek_final": ROOT / "data/aug/overlap4_final",

    "qwen_headstart": ROOT / "data/aug/overlap2_headstart_qwen",
    "qwen_hard": ROOT / "data/aug/overlap2_hard_qwen",
    "qwen_final": ROOT / "data/aug/overlap4_qwen_final",

    "gpt54_headstart": ROOT / "data/aug/overlap2_headstart_gpt54",
    "gpt54_hard": ROOT / "data/aug/overlap2_hard_gpt54",
    "gpt54_final": ROOT / "data/aug/overlap4_gpt54_final",
}

candidate_files = [
    "tail_candidates_raw_full.jsonl",
    "tail_candidates_rulepass_full.jsonl",
    "candidate_full_graph_manifest.jsonl",
    "candidate_full_graphpass.jsonl",
    "tail_selected_full.jsonl",
    "tail_selected_full_relaxed_api0.jsonl",
    "tail_selected_overlap4_capped_realnodes_fixlabel.jsonl",
    "tail_selected_overlap4_qwen_rawmerge.jsonl",
    "tail_selected_overlap4_gpt54_strict_rawmerge.jsonl",
    "tail_selected_overlap4_gpt54_relaxed_api0_rawmerge.jsonl",
]

def count_jsonl(path):
    cnt = Counter()
    n = 0
    bad = 0
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                cnt[obj.get("cwe_id")] += 1
                n += 1
            except Exception:
                bad += 1
    return n, bad, cnt

for name, d in groups.items():
    print("\n" + "=" * 80)
    print(name)
    print(d)

    if not d.exists():
        print("MISSING_DIR")
        continue

    for fn in candidate_files:
        p = d / fn
        ret = count_jsonl(p)
        if ret is None:
            continue
        n, bad, cnt = ret
        print(f"\n{fn}")
        print(f"  total={n}, bad={bad}")
        for k, v in cnt.most_common():
            print(f"  {k}: {v}")
