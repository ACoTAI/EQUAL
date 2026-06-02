import json
import re
import hashlib
from pathlib import Path
from collections import Counter

ROOT = Path("<PROJECT_ROOT>")
OUT = ROOT / "data/overlap10_protocol/ivdetect_strict_sanitized"
OUT.mkdir(parents=True, exist_ok=True)

FILES = {
    "train_base_overlap10.jsonl": "data/overlap10_protocol/train_base_overlap10.jsonl",
    "train_aug_overlap10_final.jsonl": "data/overlap10_protocol/train_aug_overlap10_final.jsonl",
    "train_aug_overlap10_qwen_final.jsonl": "data/overlap10_protocol/train_aug_overlap10_qwen_final.jsonl",
    "train_aug_overlap10_gpt54_final.jsonl": "data/overlap10_protocol/train_aug_overlap10_gpt54_final.jsonl",
    "train_aug_overlap10_deepseek_tail1500.jsonl": "data/overlap10_protocol/train_aug_overlap10_deepseek_tail1500.jsonl",
    "train_aug_overlap10_qwen_tail1500.jsonl": "data/overlap10_protocol/train_aug_overlap10_qwen_tail1500.jsonl",
    "train_aug_overlap10_gpt54_tail1500.jsonl": "data/overlap10_protocol/train_aug_overlap10_gpt54_tail1500.jsonl",
    "val_overlap10_internal.jsonl": "data/overlap10_protocol/val_overlap10_internal.jsonl",
    "test_overlap10_internal.jsonl": "data/overlap10_protocol/test_overlap10_internal.jsonl",
}

CWE_RE = re.compile(r"CWE[-_ ]?\d+", re.I)
BADGOOD_RE = re.compile(
    r"\b("
    r"bad|good|goodG2B|goodB2G|badSink|badSource|"
    r"badPrivate|goodPrivate|good1|good2|good3|"
    r"badCase|goodCase"
    r")\b",
    re.I,
)
JULIET_RE = re.compile(r"juliet|testcase|test_case|test case", re.I)
TAIL_HINT_RE = re.compile(r"\b(head|tail|rare|minority|aug_source|augmentation)\b", re.I)

def stable_id(x: str, prefix: str):
    h = hashlib.sha1(str(x).encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"{prefix}_{h}"

def clean_text(s: str) -> str:
    s = str(s)
    s = CWE_RE.sub(" CWE ", s)
    s = BADGOOD_RE.sub(" FUNCVAR ", s)
    s = JULIET_RE.sub(" DATASET ", s)
    s = TAIL_HINT_RE.sub(" META ", s)
    s = re.sub(r"__+", "_", s)
    s = re.sub(r"\s+", " ", s)
    return s.strip()

def clean_obj(obj, path=""):
    if isinstance(obj, dict):
        new = {}
        for k, v in obj.items():
            # label/cwe_id are kept only as target metadata, not model input.
            if path == "" and k in {"label", "cwe_id", "split", "sample_id"}:
                new[k] = v
            elif path == "" and k in {"method_name"}:
                new[k] = stable_id(v, "method")
            elif path == "" and k in {"source_file"}:
                new[k] = stable_id(v, "source") + ".c"
            elif path == "" and k in {"dataset"}:
                new[k] = "dataset"
            elif path == "" and k in {"aug_source", "source", "sink", "reason"}:
                # remove augmentation provenance / textual reason fields from strict copy
                continue
            else:
                new[k] = clean_obj(v, f"{path}.{k}" if path else k)
        return new
    if isinstance(obj, list):
        return [clean_obj(x, path) for x in obj]
    if isinstance(obj, str):
        return clean_text(obj)
    return obj

def load_jsonl(path):
    rows = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows

def write_jsonl(rows, path):
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

def scan_risk(rows):
    c = Counter()
    for r in rows:
        text = json.dumps(r.get("nodes", []), ensure_ascii=False) + " " + json.dumps(r.get("edges", []), ensure_ascii=False)
        if CWE_RE.search(text):
            c["nodes_edges_contains_CWE"] += 1
        if BADGOOD_RE.search(text):
            c["nodes_edges_contains_bad_good"] += 1
        if JULIET_RE.search(text):
            c["nodes_edges_contains_juliet"] += 1
    return c

summary = {}

for out_name, rel in FILES.items():
    src = ROOT / rel
    dst = OUT / out_name

    rows = load_jsonl(src)
    cleaned = [clean_obj(r) for r in rows]
    write_jsonl(cleaned, dst)

    summary[out_name] = {
        "src": rel,
        "dst": str(dst.relative_to(ROOT)),
        "rows": len(cleaned),
        "risk_after_clean": dict(scan_risk(cleaned)),
    }

summary_path = OUT / "strict_sanitized_summary.json"
summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

print("===== strict sanitized summary =====")
print(json.dumps(summary, ensure_ascii=False, indent=2))
