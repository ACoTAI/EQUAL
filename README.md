# EQUAL: Equilibrium-guided Quality Augmentation for Long-tail CWE Detection

This repository contains the minimal public release for **EQUAL**, an equilibrium-guided quality augmentation and semantic-graph boundary learning framework for long-tail CWE vulnerability detection.

The release includes the EQUAL source code, generation/filtering utilities, fixed overlap10 protocol files, and six retained augmented training settings used in the paper.

## 1. Task Overview

EQUAL targets function-level multi-class vulnerability classification under a long-tail Common Weakness Enumeration (CWE) setting.

The task is to classify each source-code function into one of ten CWE categories. Unlike binary vulnerability detection, this setting requires the model to distinguish fine-grained weakness types that may share similar syntax, operators, API usage, memory behavior, or graph structures.

## 2. Label Space

The overlap10 protocol contains the following ten CWE classes:

- CWE-190
- CWE-401
- CWE-78
- CWE-134
- CWE-122
- CWE-369
- CWE-415
- CWE-400
- CWE-191
- CWE-416

The Tail4 classes are:

- CWE-369
- CWE-415
- CWE-400
- CWE-416

These four classes are treated as the under-represented tail categories in the long-tail CWE setting.

## 3. Release Structure


EQUAL/
├── code/
│   ├── configs/        # Configuration files
│   ├── scripts/        # Training, evaluation, and experiment scripts
│   ├── tools/          # Data construction, generation, filtering, and utility scripts
│   ├── models/ or src/ # EQUAL model implementation, if present
│   └── ...
├── data/
│   ├── overlap10_protocol_sanitized_v2/
│   │   ├── label_space_overlap10.json
│   │   ├── train*.jsonl
│   │   ├── val*.jsonl
│   │   └── test*.jsonl
│   └── augmented_training_sets/
│       ├── train_aug_overlap10_deepseek_tail1000*.jsonl
│       ├── train_aug_overlap10_qwen_tail1000*.jsonl
│       ├── train_aug_overlap10_gpt54_tail1000*.jsonl
│       ├── train_aug_overlap10_deepseek_tail1500*.jsonl
│       ├── train_aug_overlap10_qwen_tail1500*.jsonl
│       └── train_aug_overlap10_gpt54_tail1500*.jsonl
└── README.md

## 4. Data Description

### 4.1 Base Protocol

The directory data/overlap10_protocol_sanitized_v2/ contains the fixed label space and sanitized train/validation/test splits.

The validation and test splits are fixed across all experiments. Augmented samples are added only to the training split.

### 4.2 Augmented Training Settings

The directory data/augmented_training_sets/ contains six retained augmented training settings:

Setting	Generation source	Target tail scale
DS1000	DeepSeek	1000
QW1000	Qwen	1000
GPT1000	GPT-5.4	1000
DS1500	DeepSeek	1500
QW1500	Qwen	1500
GPT1500	GPT-5.4	1500

These six settings form a controlled augmented training suite for long-tail CWE classification. They are designed to support systematic evaluation of generation source, augmentation scale, sample quality, and model-specific compatibility.

## 5. Method Summary

EQUAL consists of three main components:

Equilibrium-guided quality augmentation
EQUAL estimates the shortage of each tail class and generates controlled tail candidates. It constructs pruned transferable context from auxiliary source classes and fuses this context with tail seeds for constrained code generation.
Graph-consistent filtering
Generated samples are not directly merged into the training set. EQUAL filters them using CWE semantic consistency, vulnerability-pattern consistency, and graph-level structural consistency.
Semantic-graph boundary learning
EQUAL combines semantic and graph-structured representations for fine-grained CWE prediction. It further analyzes hard-pair boundary ambiguity through class prototypes and directed confusion rates.
## 6. Reproducibility Notes
All augmented samples are added only to the training split.
The validation and test splits are fixed across all settings.
The six augmented settings can be used not only for EQUAL but also for other vulnerability detection methods.
This release does not include private API keys, checkpoints, logs, or raw third-party datasets.
Original third-party datasets follow their own licenses and usage policies.
## 7. API Keys

No real API keys are included in this release.

If you run generation scripts that require a code LLM provider, set your own key through an environment variable, for example:

export OPENROUTER_API_KEY="REDACTED"

Do not hard-code API keys in source files.

## 8. Environment

The experiments in the paper were conducted with:

Python 3.10
PyTorch 2.5.1
Transformers 4.43.4
NVIDIA RTX 4090 GPUs

Please refer to requirements.txt or environment.yml if provided in the code/ directory.

## 9. Citation

If this release is useful for your research, please cite the corresponding EQUAL paper.

## 10. License and Disclaimer

This release is provided for academic research and reproducibility. The processed datasets and generated samples are intended for research use only. Users should follow the licenses and policies of the original datasets and any external tools or models used in their own experiments.

