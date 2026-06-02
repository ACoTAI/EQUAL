import json
import re
import hashlib
from pathlib import Path
from collections import Counter, defaultdict

ROOT = Path("<PROJECT_ROOT>")

BASE_TRAIN = ROOT / "data/overlap10_protocol/train_base_overlap10.jsonl"
LABEL_SPACE = ROOT / "data/overlap10_protocol/label_space_overlap10.json"

QWEN_SELECTED = [
    ROOT / "data/aug/overlap2_headstart_qwen/tail_selected_full.jsonl",
    ROOT / "data/aug/overlap2_hard_qwen/tail_selected_full.jsonl",
]

QWEN_GRAPH_SOURCES = [
    ROOT / "data/aug/overlap2_headstart_qwen/candidate_full_graphpass.jsonl",
    ROOT / "data/aug/overlap2_headstart_qwen/candidate_full_graph_manifest.jsonl",
    ROOT / "data/aug/overlap2_hard_qwen/candidate_full_graphpass.jsonl",
    ROOT / "data/aug/overlap2_hard_qwen/candidate_full_graph_manifest.jsonl",
]

OUT_AUG_GRAPH = ROOT / "data/aug/overlap4_qwen_final/tail_selected_overlap4_qwen_graph_records.jsonl"
OUT_TRAIN = ROOT / "data/overlap10_protocol/train_aug_overlap10_qwen_graph.jsonl"
OUT_SUMMARY = ROOT / "data/overlap10_protocol/train_aug_overlap10_qwen_graph_summary.json"

ALLOWED_CWES = [
    "CWE-190", "CWE-401", "CWE-78", "CWE-134", "CWE-122",
    "CWE-369", "CWE-415", "CWE-400", "CWE-191", "CWE-416",
]

def read_jsonl(path):
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as f:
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

def relpath_if_possible(p):
    if not p:
        return ""
    pp = Path(p)
    try:
        if pp.is_absolute():
            return str(pp.relative_to(ROOT))
    except Exception:
        pass
    return str(p)

def read_source_file(path):
    if not path:
        return ""
    p = Path(path)
    candidates = []
    if p.is_absolute():
        candidates.append(p)
    else:
        candidates.append(ROOT / p)
    for c in candidates:
        try:
            if c.exists() and c.is_file():
                return c.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            pass
    return ""

def get_base_schema():
    with BASE_TRAIN.open("r", encoding="utf-8") as f:
        obj = json.loads(next(f))

    node0 = obj["nodes"][0] if obj.get("nodes") else {}
    edge0 = obj["edges"][0] if obj.get("edges") else {}

    if not isinstance(node0, dict) or not isinstance(edge0, dict):
        raise RuntimeError(
            "当前脚本只支持 base nodes/edges 为 dict list。"
            f" node0={type(node0)}, edge0={type(edge0)}。"
            "请把一个 base nodes[0]/edges[0] 打印出来再改。"
        )

    return list(node0.keys()), list(edge0.keys()), node0, edge0

def parse_attrs(s):
    attrs = {}
    if not s:
        return attrs

    # 兼容 label="xxx", code = "...", type=...
    parts = re.findall(r'(\w+)\s*=\s*("(?:\\.|[^"])*"|<.*?>|[^,\]]+)', s)
    for k, v in parts:
        v = v.strip().strip(",")
        if v.startswith('"') and v.endswith('"'):
            v = v[1:-1]
        if v.startswith("<") and v.endswith(">"):
            v = v[1:-1]
        v = v.replace("\\n", "\n").replace('\\"', '"')
        attrs[k] = v
    return attrs

def parse_dot(path, graph_type):
    path = Path(path)
    nodes = {}
    edges = []

    if not path.exists():
        return [], []

    text = path.read_text(encoding="utf-8", errors="ignore").splitlines()

    edge_pat = re.compile(r'^\s*"?([^"\s\[\];]+)"?\s*->\s*"?([^"\s\[\];]+)"?\s*(?:\[(.*?)\])?\s*;?\s*$')
    node_pat = re.compile(r'^\s*"?([^"\s\[\];]+)"?\s*(?:\[(.*?)\])\s*;?\s*$')

    for line in text:
        line = line.strip()
        if not line or line.startswith("//"):
            continue

        em = edge_pat.match(line)
        if em:
            src, dst, attr_s = em.group(1), em.group(2), em.group(3)
            attrs = parse_attrs(attr_s or "")
            label = attrs.get("label") or attrs.get("type") or graph_type
            edges.append({
                "_src": str(src),
                "_dst": str(dst),
                "_type": str(label or graph_type),
                "_label": str(label or graph_type),
                "_graph": graph_type,
            })
            nodes.setdefault(str(src), {"_id": str(src), "_label": str(src), "_type": graph_type, "_code": ""})
            nodes.setdefault(str(dst), {"_id": str(dst), "_label": str(dst), "_type": graph_type, "_code": ""})
            continue

        nm = node_pat.match(line)
        if nm:
            nid, attr_s = nm.group(1), nm.group(2)
            attrs = parse_attrs(attr_s or "")
            label = attrs.get("label") or attrs.get("code") or attrs.get("name") or str(nid)
            ntype = attrs.get("type") or attrs.get("node_type") or graph_type
            nodes[str(nid)] = {
                "_id": str(nid),
                "_label": str(label),
                "_type": str(ntype),
                "_code": str(attrs.get("code") or label),
                "_graph": graph_type,
            }

    return list(nodes.values()), edges

def make_node_like(base_node_keys, n, idx):
    out = {}
    for k in base_node_keys:
        lk = k.lower()
        if lk in {"id", "node_id", "nid"} or lk.endswith("_id"):
            out[k] = n["_id"]
        elif lk in {"idx", "index"}:
            out[k] = idx
        elif "code" in lk or lk in {"content", "text", "value", "name"}:
            out[k] = n.get("_code") or n.get("_label") or n["_id"]
        elif "label" in lk:
            out[k] = n.get("_label") or n.get("_code") or n["_id"]
        elif "type" in lk or "kind" in lk:
            out[k] = n.get("_type") or n.get("_graph") or "node"
        elif "line" in lk:
            out[k] = -1
        else:
            # 尽量给安全默认值
            out[k] = ""
    return out

def make_edge_like(base_edge_keys, e):
    out = {}
    for k in base_edge_keys:
        lk = k.lower()
        if lk in {"src", "source", "from", "u", "start"} or "src" in lk:
            out[k] = e["_src"]
        elif lk in {"dst", "target", "to", "v", "end"} or "dst" in lk or "target" in lk:
            out[k] = e["_dst"]
        elif "type" in lk or "kind" in lk:
            out[k] = e.get("_type") or e.get("_label") or "edge"
        elif "label" in lk:
            out[k] = e.get("_label") or e.get("_type") or "edge"
        else:
            out[k] = ""
    return out

def parse_graph_from_paths(obj, base_node_keys, base_edge_keys):
    # 优先 CPG14，其次 PDG+CFG 合并
    all_nodes = {}
    all_edges = []

    sources = []
    cpg = obj.get("cpg14_path")
    pdg = obj.get("pdg_path")
    cfg = obj.get("cfg_path")

    if cpg:
        sources.append((cpg, "cpg"))
    else:
        if pdg:
            sources.append((pdg, "pdg"))
        if cfg:
            sources.append((cfg, "cfg"))

    for p, gt in sources:
        nodes, edges = parse_dot(p, gt)
        for n in nodes:
            key = n["_id"]
            if key not in all_nodes:
                all_nodes[key] = n
        all_edges.extend(edges)

    nodes_like = [
        make_node_like(base_node_keys, n, idx)
        for idx, n in enumerate(all_nodes.values())
    ]
    edges_like = [
        make_edge_like(base_edge_keys, e)
        for e in all_edges
    ]

    return nodes_like, edges_like

def index_graph_sources():
    idx = {}

    def add_key(k, rec):
        if k:
            idx[str(k)] = rec

    for p in QWEN_GRAPH_SOURCES:
        for _, obj in read_jsonl(p):
            if not isinstance(obj, dict):
                continue
            add_key(obj.get("job_key"), obj)
            add_key(obj.get("source_file"), obj)
            add_key(obj.get("rel_code_path"), obj)
            add_key(obj.get("pdg_path"), obj)
            add_key(obj.get("cfg_path"), obj)
            add_key(obj.get("cpg14_path"), obj)
    return idx

def find_graph_record(sel, graph_idx):
    keys = [
        sel.get("job_key"),
        sel.get("source_file"),
        sel.get("rel_code_path"),
        sel.get("pdg_path"),
        sel.get("cfg_path"),
        sel.get("cpg14_path"),
    ]
    for k in keys:
        if k and str(k) in graph_idx:
            return graph_idx[str(k)]
    return None

def selected_key(obj):
    raw = "::".join([
        str(obj.get("job_key", "")),
        str(obj.get("source_file", "")),
        str(obj.get("sample_id", "")),
        str(obj.get("repeat_id", "")),
        str(obj.get("cwe_id", "")),
    ])
    return hashlib.md5(raw.encode("utf-8", errors="ignore")).hexdigest()

label_map = load_label_map(LABEL_SPACE)
base_node_keys, base_edge_keys, base_node0, base_edge0 = get_base_schema()
graph_idx = index_graph_sources()

# 1. 读取 base，原样保留
all_train = []
base_cwe = Counter()
base_total = 0

for _, obj in read_jsonl(BASE_TRAIN):
    base_total += 1
    cwe = obj.get("cwe_id")
    if cwe in ALLOWED_CWES:
        base_cwe[cwe] += 1
    all_train.append(obj)

# 2. Qwen selected 转成 base 同构图 record
seen_sel = set()
aug_records = []
aug_total = 0
aug_keep = 0
aug_drop = Counter()
aug_cwe = Counter()

for sel_path in QWEN_SELECTED:
    for line_no, sel in read_jsonl(sel_path):
        aug_total += 1

        cwe = sel.get("cwe_id")
        if cwe not in ALLOWED_CWES:
            aug_drop[f"bad_cwe:{cwe}"] += 1
            continue

        sk = selected_key(sel)
        if sk in seen_sel:
            aug_drop["duplicate_selected"] += 1
            continue
        seen_sel.add(sk)

        graph_rec = find_graph_record(sel, graph_idx)

        merged = dict(sel)
        if graph_rec:
            # graph_rec 里如果有 nodes/edges/path 信息，合并进来
            for k, v in graph_rec.items():
                if k not in merged or merged.get(k) in [None, "", []]:
                    merged[k] = v

        nodes = merged.get("nodes")
        edges = merged.get("edges")

        if not nodes or not edges:
            nodes, edges = parse_graph_from_paths(merged, base_node_keys, base_edge_keys)

        if not nodes:
            aug_drop["no_nodes"] += 1
            continue
        if not edges:
            aug_drop["no_edges"] += 1
            continue

        code = merged.get("generated_func") or read_source_file(merged.get("source_file", ""))

        source_file = relpath_if_possible(merged.get("source_file", ""))

        rec = {
            "sample_id": f"qwen_{merged.get('sample_id', '')}_{merged.get('repeat_id', 0)}",
            "method_index": int(merged.get("method_index", -1)) if str(merged.get("method_index", "-1")).lstrip("-").isdigit() else -1,
            "method_name": merged.get("method_name", "qwen_aug"),
            "cwe_id": cwe,
            "label": label_map[cwe],
            "split": "train",
            "dataset": "overlap10_qwen_aug",
            "source_file": source_file,
            "nodes": nodes,
            "edges": edges,
        }

        # 额外保留代码字段，不影响 base 格式；如果训练器忽略额外字段也没问题。
        # 如果你要求严格只保留 base 10 个字段，可以删掉下面两行。
        if code:
            rec["func"] = code
            rec["generated_func"] = code

        aug_records.append(rec)
        all_train.append(rec)
        aug_keep += 1
        aug_cwe[cwe] += 1

OUT_AUG_GRAPH.parent.mkdir(parents=True, exist_ok=True)
OUT_TRAIN.parent.mkdir(parents=True, exist_ok=True)

with OUT_AUG_GRAPH.open("w", encoding="utf-8") as f:
    for obj in aug_records:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

with OUT_TRAIN.open("w", encoding="utf-8") as f:
    for obj in all_train:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

summary = {
    "base_train": str(BASE_TRAIN),
    "qwen_selected": [str(x) for x in QWEN_SELECTED],
    "qwen_graph_sources": [str(x) for x in QWEN_GRAPH_SOURCES],
    "out_aug_graph": str(OUT_AUG_GRAPH),
    "out_train": str(OUT_TRAIN),
    "base_total": base_total,
    "base_per_cwe": dict(sorted(base_cwe.items())),
    "base_node_keys": base_node_keys,
    "base_edge_keys": base_edge_keys,
    "base_node_example": base_node0,
    "base_edge_example": base_edge0,
    "aug_total": aug_total,
    "aug_keep": aug_keep,
    "aug_drop": dict(aug_drop),
    "aug_per_cwe": dict(sorted(aug_cwe.items())),
    "final_total": len(all_train),
    "final_per_cwe": dict(sorted((base_cwe + aug_cwe).items())),
}

OUT_SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(summary, ensure_ascii=False, indent=2))
