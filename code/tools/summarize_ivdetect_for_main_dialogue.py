import json
import re
import csv
from pathlib import Path

ROOT = Path("<PROJECT_ROOT>")

SETTINGS = [
    "base",
    "deepseek_tail1000",
    "qwen_tail1000",
    "gpt54_tail1000",
    "deepseek_tail1500",
    "qwen_tail1500",
    "gpt54_tail1500",
]

CWE_ORDER = [
    "CWE-190", "CWE-401", "CWE-78", "CWE-134", "CWE-122",
    "CWE-369", "CWE-415", "CWE-400", "CWE-191", "CWE-416",
]

RUN_ROOT = ROOT / "runs/ivdetect_overlap10_strict"
SUMMARY_DIR = RUN_ROOT / "summary_for_main_dialogue"
TABLE_DIR = ROOT / "runs/main_table_overlap10_ivdetect_strict"
DATA_DIR = ROOT / "data/overlap10_protocol/ivdetect_strict_sanitized"

TRAIN_PATHS = {
    "base": "data/overlap10_protocol/ivdetect_strict_sanitized/train_base_overlap10.jsonl",
    "deepseek_tail1000": "data/overlap10_protocol/ivdetect_strict_sanitized/train_aug_overlap10_final.jsonl",
    "qwen_tail1000": "data/overlap10_protocol/ivdetect_strict_sanitized/train_aug_overlap10_qwen_final.jsonl",
    "gpt54_tail1000": "data/overlap10_protocol/ivdetect_strict_sanitized/train_aug_overlap10_gpt54_final.jsonl",
    "deepseek_tail1500": "data/overlap10_protocol/ivdetect_strict_sanitized/train_aug_overlap10_deepseek_tail1500.jsonl",
    "qwen_tail1500": "data/overlap10_protocol/ivdetect_strict_sanitized/train_aug_overlap10_qwen_tail1500.jsonl",
    "gpt54_tail1500": "data/overlap10_protocol/ivdetect_strict_sanitized/train_aug_overlap10_gpt54_tail1500.jsonl",
}

def read_json(path):
    path = Path(path)
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))

def line_count(path):
    path = ROOT / path
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        return sum(1 for _ in f)

def parse_train_log(run_dir):
    log = Path(run_dir) / "train.log"
    if not log.exists():
        return {
            "train_log": str(log),
            "last_train_loss": None,
            "epoch_count_in_log": None,
            "estimated_train_time": "log not found",
        }

    text = log.read_text(encoding="utf-8", errors="ignore")

    losses = re.findall(r"train_loss=([0-9.]+)", text)
    last_loss = float(losses[-1]) if losses else None

    epoch_ids = re.findall(r"\[epoch\s+(\d+)\]", text)
    epoch_count = max([int(x) for x in epoch_ids], default=None)

    # tqdm 常见格式：[00:27<00:00, 70.09it/s, loss=...]
    times = re.findall(r"\[(\d+):(\d+)<", text)
    seconds = 0
    for mm, ss in times:
        seconds += int(mm) * 60 + int(ss)

    if seconds > 0:
        estimated = f"{seconds/60:.2f} min, parsed from tqdm epoch bars"
    else:
        estimated = "not available from train.log; no timestamp/tqdm elapsed pattern parsed"

    return {
        "train_log": str(log),
        "last_train_loss": last_loss,
        "epoch_count_in_log": epoch_count,
        "estimated_train_time": estimated,
    }

def fmt(x):
    if x is None:
        return "NA"
    if isinstance(x, float):
        return f"{x:.6f}"
    return str(x)

rows = []
base_metrics = read_json(RUN_ROOT / "base" / "metrics_test.json")
base_macro = base_metrics.get("overall_macro_f1")
base_tail = base_metrics.get("tail4_macro_f1")

for setting in SETTINGS:
    run_dir = RUN_ROOT / setting
    m = read_json(run_dir / "metrics_test.json")
    cfg = read_json(run_dir / "run_config.json")
    log_info = parse_train_log(run_dir)

    row = {
        "setting": setting,
        "train_path": TRAIN_PATHS[setting],
        "train_total": m.get("train_total") or line_count(TRAIN_PATHS[setting]),
        "run_dir": str(run_dir),
        "metrics_test": str(run_dir / "metrics_test.json"),
        "predictions_test": str(run_dir / "predictions_test.jsonl"),
        "checkpoint_best": str(run_dir / "checkpoint_best.pt"),
        "train_log": str(run_dir / "train.log"),
        "best_epoch": m.get("best_epoch"),
        "accuracy": m.get("accuracy"),
        "macro_precision": m.get("macro_precision"),
        "macro_recall": m.get("macro_recall"),
        "overall_macro_f1": m.get("overall_macro_f1"),
        "tail4_macro_f1": m.get("tail4_macro_f1"),
        "delta_macro_vs_base": None if base_macro is None or m.get("overall_macro_f1") is None else m.get("overall_macro_f1") - base_macro,
        "delta_tail4_vs_base": None if base_tail is None or m.get("tail4_macro_f1") is None else m.get("tail4_macro_f1") - base_tail,
        "last_train_loss": log_info["last_train_loss"],
        "epoch_count_in_log": log_info["epoch_count_in_log"],
        "estimated_train_time": log_info["estimated_train_time"],
    }

    for cwe in CWE_ORDER:
        row[cwe] = (m.get("per_cwe_f1") or {}).get(cwe)

    rows.append(row)

csv_path = SUMMARY_DIR / "ivdetect_strict_summary_for_main_dialogue.csv"
with csv_path.open("w", encoding="utf-8", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)

best_macro = max(rows, key=lambda r: r["overall_macro_f1"] if r["overall_macro_f1"] is not None else -1)
best_tail = max(rows, key=lambda r: r["tail4_macro_f1"] if r["tail4_macro_f1"] is not None else -1)

md = []
md.append("# IVDetect-style strict baseline 汇总报告\n")

md.append("## 1. 实验口径\n")
md.append("- 方法名称：IVDetect-style。")
md.append("- 任务：overlap10 function-level 10 类 CWE 多分类。")
md.append("- 说明：不是完整复现 IVDetect 原始定位/二分类协议，而是将 statement-level dependency-context modeling 思路适配为函数级 10 类 CWE classification baseline。")
md.append("- 使用 strict sanitized graph-ready 协议：清除 nodes/edges/method_name/source_file 中显式 CWE、bad/good、Juliet/testcase 等模板提示。")
md.append("- tail4 固定为：CWE-369、CWE-415、CWE-400、CWE-416，不包含 CWE-191。\n")

md.append("## 2. 数据集路径\n")
md.append(f"- strict sanitized 数据目录：`{DATA_DIR}`")
md.append("- label_space：`data/overlap10_protocol/label_space_overlap10.json`")
md.append("- val：`data/overlap10_protocol/ivdetect_strict_sanitized/val_overlap10_internal.jsonl`，行数 3832")
md.append("- test：`data/overlap10_protocol/ivdetect_strict_sanitized/test_overlap10_internal.jsonl`，行数 3860")
for setting in SETTINGS:
    md.append(f"- {setting} train：`{TRAIN_PATHS[setting]}`，行数 {line_count(TRAIN_PATHS[setting])}")

md.append("\n## 3. 结果路径\n")
md.append(f"- 正式 20ep 结果根目录：`{RUN_ROOT}`")
for setting in SETTINGS:
    md.append(f"- {setting}：`runs/ivdetect_overlap10_strict/{setting}`")
md.append("- base_safetest 路径：`runs/ivdetect_overlap10_strict/base_safetest`")
md.append("- 注意：本分支目前没有单独的 base_10epoch 结果；已有的是 base_safetest 1 epoch 和正式 base 20 epoch。")

md.append("\n## 4. 表格路径\n")
md.append(f"- 主 F1 表：`{TABLE_DIR / 'ivdetect_overlap10_7sets_main_f1.md'}`")
md.append(f"- 扩展指标表：`{TABLE_DIR / 'ivdetect_overlap10_7sets_extended_metrics.md'}`")
md.append(f"- per-class PRF 表：`{TABLE_DIR / 'ivdetect_overlap10_7sets_per_class_prf.csv'}`")
md.append(f"- prediction distribution 表：`{TABLE_DIR / 'ivdetect_overlap10_7sets_prediction_distribution.csv'}`")
md.append(f"- 本汇总 CSV：`{csv_path}`")

md.append("\n## 5. 当前正式结果概览\n")
md.append("| setting | train_total | best_epoch | accuracy | macro_precision | macro_recall | overall_macro_f1 | tail4_macro_f1 | Δmacro vs base | Δtail4 vs base | last_train_loss | estimated_train_time |")
md.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
for r in rows:
    md.append(
        f"| {r['setting']} | {r['train_total']} | {fmt(r['best_epoch'])} | {fmt(r['accuracy'])} | "
        f"{fmt(r['macro_precision'])} | {fmt(r['macro_recall'])} | {fmt(r['overall_macro_f1'])} | "
        f"{fmt(r['tail4_macro_f1'])} | {fmt(r['delta_macro_vs_base'])} | {fmt(r['delta_tail4_vs_base'])} | "
        f"{fmt(r['last_train_loss'])} | {r['estimated_train_time']} |"
    )

md.append("\n## 6. 最优结果\n")
md.append(f"- overall_macro_f1 最优：`{best_macro['setting']}` = {fmt(best_macro['overall_macro_f1'])}，相对 base 提升 {fmt(best_macro['delta_macro_vs_base'])}。")
md.append(f"- tail4_macro_f1 最优：`{best_tail['setting']}` = {fmt(best_tail['tail4_macro_f1'])}，相对 base 提升 {fmt(best_tail['delta_tail4_vs_base'])}。")
md.append("- 当前结果显示：tail1000 三组整体更稳定；tail1500 不一定继续提升，说明增强过量可能引入噪声或分布偏移。")

md.append("\n## 7. t-SNE / 散点图路径与生成方式\n")
md.append("- t-SNE 脚本路径：`tools/plot_ivdetect_strict_tsne.py`")
md.append("- t-SNE 输出目录：`runs/ivdetect_overlap10_strict/tsne`")
md.append("- 每组输出：`tsne_<setting>.png` 与 `tsne_<setting>.csv`")
md.append("- 绘制命令：")
md.append("```bash")
md.append("cd <PROJECT_ROOT> && \\")
md.append("source \"$(conda info --base)/etc/profile.d/conda.sh\" && \\")
md.append("conda activate <CONDA_ENV> && \\")
md.append("CUDA_VISIBLE_DEVICES=1 python tools/plot_ivdetect_strict_tsne.py")
md.append("```")

md.append("\n## 8. 反馈给主对话的简短说明\n")
md.append("IVDetect-style 第 6 个外部 baseline 已完成 strict sanitized 版 7 组正式实验。数据使用 overlap10 function-level 10 类 CWE 多分类协议，val/test 固定为 strict sanitized 版本，未混入增强样本。raw graph-ready 结果因 nodes 中存在 CWE/bad/good 模板词风险，不作为最终结果；最终采用 strict sanitized 结果。正式结果路径为 `runs/ivdetect_overlap10_strict/*`，汇总表路径为 `runs/main_table_overlap10_ivdetect_strict/*`。base strict 的 overall_macro_f1 为 {:.6f}，tail4_macro_f1 为 {:.6f}；最优 overall 为 {}={:.6f}，最优 tail4 为 {}={:.6f}。".format(
    base_macro,
    base_tail,
    best_macro["setting"],
    best_macro["overall_macro_f1"],
    best_tail["setting"],
    best_tail["tail4_macro_f1"],
))

md_path = SUMMARY_DIR / "ivdetect_strict_summary_for_main_dialogue.md"
md_path.write_text("\n".join(md) + "\n", encoding="utf-8")

print("===== SUMMARY WRITTEN =====")
print(md_path)
print(csv_path)
print()
print(md_path.read_text(encoding="utf-8"))
