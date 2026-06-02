#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
import argparse

GRAPH_KEYS = ["pdg_path", "cfg_path", "cpg14_path", "source_file"]

def rewrite_value(v: str, old_prefix: str, new_prefix: str) -> str:
    if not isinstance(v, str):
        return v
    if v.startswith(old_prefix):
        return new_prefix + v[len(old_prefix):]
    return v

def process_jsonl(infile: str, outfile: str, old_prefix: str, new_prefix: str):
    changed = 0
    total = 0
    os.makedirs(os.path.dirname(outfile), exist_ok=True)

    with open(infile, "r", encoding="utf-8") as fin, open(outfile, "w", encoding="utf-8") as fout:
        for line_no, line in enumerate(fin, 1):
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            total += 1

            if isinstance(obj, dict):
                for k in GRAPH_KEYS:
                    if k in obj:
                        new_v = rewrite_value(obj[k], old_prefix, new_prefix)
                        if new_v != obj[k]:
                            changed += 1
                        obj[k] = new_v

                if isinstance(obj.get("graph"), dict):
                    for k in GRAPH_KEYS:
                        if k in obj["graph"]:
                            new_v = rewrite_value(obj["graph"][k], old_prefix, new_prefix)
                            if new_v != obj["graph"][k]:
                                changed += 1
                            obj["graph"][k] = new_v

            fout.write(json.dumps(obj, ensure_ascii=False) + "\n")

    print(f"[done] {infile} -> {outfile} | records={total} changed_fields={changed}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--infile", required=True)
    ap.add_argument("--outfile", required=True)
    ap.add_argument("--old_prefix", required=True)
    ap.add_argument("--new_prefix", required=True)
    args = ap.parse_args()

    process_jsonl(args.infile, args.outfile, args.old_prefix, args.new_prefix)

if __name__ == "__main__":
    main()