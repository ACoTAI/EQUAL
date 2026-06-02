import json
import hashlib
from pathlib import Path
from collections import Counter

ROOT = Path("<PROJECT_ROOT>")

BASE_TRAIN = ROOT / "data/overlap10_protocol/train_base_overlap10.jsonl"
LABEL_SPACE = ROOT / "data/overlap10_protocol/label_space_overlap10.json"
QWEN_AUG = ROOT / "data/aug/overlap4_qwen_final/tail_selected_overlap4_qwen_rawmerge.jsonl"

OUT_TRAIN = ROOT / "data/overlap10_protocol/train_aug_overlap10_qwen.jsonl"
OUT_SUMMARY = ROOT / "data/overlap10_protocol/train_aug_overlap10_qwen_summary.json"

ALLOWED_CWES = [
    "CWE-190", "CWE-401", "CWE-78", "CWE-134", "CWE-122",
    "CWE-369", "CWE-415", "CWE-400", "CWE-191", "CWE-416",
]

def read_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                yield i, json.loads(line)
            except Exception as e:
                print(f"[BAD_JSON] {path}:{i}: {e}")

def load_label_map(path):
    obj = json.loads(path.read_text(encoding="utf-8"))

    if isinstance(obj, dict) and all(isinstance(v, int) for v in obj.values()):
        return {str(k): int(v) for k, v in obj.items()}

    if isinstance(obj, dict) and isinstance(obj.get("label2id"), dict):
        return {str(k): int(v) for k, v in obj["label2id"].items()}

    if isinstance(obj, dict) and isinstance(obj.get("id2label"), dict):
        return {str(v): int(k) for k, v in obj["id2label"].items()}

    if isinstance(obj, list):
        return {str(c): i for i, c in enumerate(obj)}

    return {c: i for i, c in enumerate(ALLOWED_CWES)}

def read_source_file(p):
    if not p:
        return ""

    paths = []
    pp = Path(p)

    if pp.is_absolute():
        paths.append(pp)
    else:
        paths.append(ROOT / p)

    for cand in paths:
        try:
            if cand.exists() and cand.is_file():
                return cand.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            pass

    return ""

def get_base_key(obj):
    sid = obj.get("sample_id", "")
    mi = obj.get("method_index", "")
    sf = obj.get("source_file", "")
    raw = f"base::{sid}::{mi}::{sf}"
    return hashlib.md5(raw.encode("utf-8", errors="ignore")).hexdigest()

def get_aug_code(obj):
    # Qwen selected 里真实字段是 generated_func
    for k in [
        "generated_func",
        "func",
        "code",
        "generated_code",
        "candidate_code",
        "modified_func",
        "aug_func",
    ]:
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()

    # 兜底：从 source_file 读候选 .c 文件
    return read_source_file(obj.get("source_file", ""))

def get_aug_key(obj, code):
    cwe = obj.get("cwe_id", "")
    sid = obj.get("sample_id", "")
    rid = obj.get("repeat_id", "")
    raw = f"qwen::{cwe}::{sid}::{rid}::{code}"
    return hashlib.md5(raw.encode("utf-8", errors="ignore")).hexdigest()

label_map = load_label_map(LABEL_SPACE)

seen = set()
out = []

base_total = 0
base_keep = 0
base_cwe = Counter()
base_missing_cwe = 0

for _, obj in read_jsonl(BASE_TRAIN):
    base_total += 1
    rec = dict(obj)

    cwe = rec.get("cwe_id")
    if cwe not in ALLOWED_CWES:
        base_missing_cwe += 1
        continue

    rec["label"] = label_map.get(cwe, rec.get("label"))
    rec["source_aug"] = "base"

    # base 原本是图样本，保留 nodes/edges/source_file；
    # 如果能从 source_file 读到源码，就额外补一个 func 字段，读不到也不删。
    if not rec.get("func"):
        code = read_source_file(rec.get("source_file", ""))
        if code:
            rec["func"] = code

    k = get_base_key(rec)
    if k in seen:
        continue

    seen.add(k)
    out.append(rec)
    base_keep += 1
    base_cwe[cwe] += 1

aug_total = 0
aug_keep = 0
aug_drop = Counter()
aug_cwe = Counter()

for line_no, obj in read_jsonl(QWEN_AUG):
    aug_total += 1
    rec = dict(obj)

    cwe = rec.get("cwe_id")
    if cwe not in ALLOWED_CWES:
        aug_drop[f"bad_cwe:{cwe}"] += 1
        continue

    code = get_aug_code(rec)
    if not code:
        aug_drop["empty_generated_func"] += 1
        continue

    rec["func"] = code
    rec["generated_func"] = code
    rec["cwe_id"] = cwe
    rec["label"] = label_map[cwe]
    rec["source_aug"] = "qwen"

    # Qwen selected 当前没有 nodes/edges，先保留 pdg/cfg/cpg14/source_file；
    # 后续 ReGVD 如果需要图结构，可再从这些路径转换。
    k = get_aug_key(rec, code)
    if k in seen:
        aug_drop["duplicate"] += 1
        continue

    seen.add(k)
    out.append(rec)
    aug_keep += 1
    aug_cwe[cwe] += 1

OUT_TRAIN.parent.mkdir(parents=True, exist_ok=True)
with open(OUT_TRAIN, "w", encoding="utf-8") as f:
    for obj in out:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

summary = {
    "base_train": str(BASE_TRAIN),
    "qwen_aug": str(QWEN_AUG),
    "out_train": str(OUT_TRAIN),
    "label_space": str(LABEL_SPACE),
    "base_total": base_total,
    "base_keep": base_keep,
    "base_missing_cwe": base_missing_cwe,
    "base_per_cwe": dict(sorted(base_cwe.items())),
    "aug_total": aug_total,
    "aug_keep": aug_keep,
    "aug_drop": dict(aug_drop),
    "aug_per_cwe": dict(sorted(aug_cwe.items())),
    "final_total": len(out),
    "final_per_cwe": dict(sorted((base_cwe + aug_cwe).items())),
}

OUT_SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(summary, ensure_ascii=False, indent=2))
