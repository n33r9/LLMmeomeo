"""
Prompt payload audit
Rebuild the prompts offline (no API calls) for exactly the 300 test samples and each feature set,
then measure the content that actually reached the LLM:
  - original / kept function counts, whether truncation happened, whether it fell back to "function names only"
  - how many nodes/edges remain in file_call_graph
  - how many functions keep their per-function CFG / ASM / pseudocode
  - character length of general_info and reversed_info in the prompt

Usage:
  python 6.audit_prompt_payload.py --manifest Revision_Stats/test_manifest.csv --out Revision_Stats
"""

import argparse
import csv
import importlib.util
import json
from pathlib import Path
from statistics import mean, median

spec = importlib.util.spec_from_file_location("assess", "4.assess_LLMs_fewshot_ablation.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

FEATURE_SETS = ["full", "no_hash", "no_hash_imports", "no_hash_cfgs", "no_imports", "no_graphs"]


def reversed_payload(rev, feature_set):
    """Replicates exactly the build_user_prompt logic for the reversed_info part."""
    if rev is None:
        return None
    if feature_set in A.GRAPH_STRIP_BEFORE_TRUNC:
        rev = A.truncate_cfg_from_reversed(rev)
    rev = A.truncate_reversed_info(rev, max_chars=A.MAX_REV_CHARS)
    if feature_set in A.GRAPH_STRIP_AFTER_TRUNC:
        rev = A.truncate_cfg_from_reversed(rev)
    return rev


def describe(rev):
    if rev is None:
        return {"has_rev": 0}
    funcs = rev.get("functions", [])
    cg = rev.get("file_call_graph") or {}
    return {
        "has_rev": 1,
        "names_only": int("function_names" in rev),
        "truncated": int(bool(rev.get("truncated") or rev.get("note"))),
        "funcs_kept": len(funcs),
        "funcs_with_cfg": sum(1 for f in funcs if f.get("cfg")),
        "funcs_with_asm": sum(1 for f in funcs if f.get("asm")),
        "funcs_with_pcode": sum(1 for f in funcs if f.get("pseudocode")),
        "fcg_present": int(bool(cg)),
        "fcg_nodes": len(cg.get("nodes", [])),
        "fcg_edges": len(cg.get("edges", [])),
        "rev_chars": len(json.dumps(rev, indent=2, ensure_ascii=False)),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="Revision_Stats/test_manifest.csv")
    ap.add_argument("--out", default="Revision_Stats")
    args = ap.parse_args()

    ids = {r["sha256"]: r for r in csv.DictReader(open(args.manifest, encoding="utf-8"))}
    samples = A.load_dike_samples(A.DEFAULT_BENIGN_GENERAL, A.DEFAULT_BENIGN_REVERSED,
                                  A.DEFAULT_MALWARE_GENERAL, A.DEFAULT_MALWARE_REVERSED,
                                  only_sha256=set(ids))
    print(f"[*] Matched {len(samples)}/{len(ids)} test samples")

    rows = []
    for s in samples:
        orig_funcs = len((s["reversed"] or {}).get("functions", []))
        for fs in FEATURE_SETS:
            d = describe(reversed_payload(s["reversed"], fs))
            general = A.filter_general_by_feature_set(s["general"], fs)
            d.update({"sha256": s["sha256"], "valid_pe": int(ids[s["sha256"]]["valid_pe"]),
                      "feature_set": fs, "funcs_orig": orig_funcs,
                      "gen_chars": len(json.dumps(general, indent=2, ensure_ascii=False))})
            rows.append(d)

    keys = sorted({k for r in rows for k in r})
    with open(Path(args.out) / "prompt_payload_audit.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)

    print(f"\n{'feature_set':16s} {'hasRev':>6s} {'trunc':>6s} {'names':>6s} {'fcg':>5s} "
          f"{'cfg>0':>6s} {'asm>0':>6s} {'funcs med':>9s} {'fcgN med':>8s} {'gen med':>8s} {'rev med':>8s}")
    for fs in FEATURE_SETS:
        rs = [r for r in rows if r["feature_set"] == fs]
        rv = [r for r in rs if r["has_rev"]]
        print(f"{fs:16s} {len(rv):6d} {sum(r['truncated'] for r in rv):6d} "
              f"{sum(r['names_only'] for r in rv):6d} {sum(r['fcg_present'] for r in rv):5d} "
              f"{sum(1 for r in rv if r['funcs_with_cfg']):6d} {sum(1 for r in rv if r['funcs_with_asm']):6d} "
              f"{median(r['funcs_kept'] for r in rv):9.0f} {median(r['fcg_nodes'] for r in rv):8.0f} "
              f"{median(r['gen_chars'] for r in rs):8.0f} {median(r['rev_chars'] for r in rv):8.0f}")

    # Samples where removing graphs changes the kept function set (truncation noise)
    by = {(r["sha256"], r["feature_set"]): r for r in rows}
    changed = sum(1 for s in samples if s["reversed"] and
                  by[(s["sha256"], "no_hash_cfgs")]["funcs_kept"] != by[(s["sha256"], "no_hash")]["funcs_kept"])
    print(f"\n[*] no_hash -> no_hash_cfgs: kept-function count differs on {changed} samples "
          f"(truncation confound)")
    print(f"[*] mean original functions: {mean(r['funcs_orig'] for r in rows if r['feature_set']=='full'):.0f}")


if __name__ == "__main__":
    main()
