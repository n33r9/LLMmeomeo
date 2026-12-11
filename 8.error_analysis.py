"""
Error analysis
Analyse each LLM's failure cases from the existing logs (no API calls):

  1.1 Inventory: each (model, feature_set, sample) -> outcome TP/FP/TN/FN/FAIL
      + actual payload (audit) + binary features + Dike labels (malice, family)
      + Random Forest prediction + level of agreement between models
  1.2 Taxonomy: rule-based error codes (C1..C8), the rest left for manual assignment
  1.3 Fisher exact: miss rate (FN) per stratum (truncated, names-only, few functions, ...)
  1.4 Groundedness: whether the indicators cited in the report (VERDICT YES) actually
      appear in the prompt (a partial hallucination check)

Usage:
  python 8.error_analysis.py --out Revision_Stats
"""

import argparse
import collections
import csv
import importlib.util
import io
import json
import random
import re
import zipfile
from pathlib import Path

from scipy.stats import fisher_exact


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = _load("assess", "4.assess_LLMs_fewshot_ablation.py")
S = _load("stats", "5.revision_stats.py")
B = _load("baseline", "7.baseline_ml.py")

# Data the original batch (29 May – 2 Jun) actually used
DATA = Path("Processed_Dike_1000_1000")
DIRS = {True: (DATA / "malware_pe_general_info", DATA / "malware_pe_reversed_info"),
        False: (DATA / "benign_pe_general_info", DATA / "benign_pe_reversed_info")}
ORIG_FS = ["full", "no_hash", "no_hash_imports", "no_hash_cfgs"]
FAMILIES = ["generic", "trojan", "ransomware", "worm", "backdoor", "spyware",
            "rootkit", "encrypter", "downloader"]
SPARSE_FUNCS = 25
SPARSE_APIS = 10

# --- Indicator extraction for groundedness ---
RE_BACKTICK = re.compile(r"`([^`\n]{3,120})`")
RE_API = re.compile(r"\b((?:Nt|Zw|Rtl|Reg|Create|Open|Write|Read|Virtual|Load|Get|Set|Internet|Http|"
                     r"WinHttp|Crypt|Shell|Find|Delete|Move|Copy|Is|Adjust|Lookup|Enum|Process32|"
                     r"Module32|Wow64|Url|Socket|Connect|Send|Recv|WSA|Terminate|Resume|Suspend|"
                     r"Queue|Map|Unmap|Wait|Sleep|Exit|Start|Control|Query|Duplicate|Impersonate)"
                     r"[A-Z][A-Za-z0-9]*(?:A|W|Ex|ExA|ExW)?)\b")
RE_DLL = re.compile(r"\b([A-Za-z0-9_\-]+\.(?:dll|DLL|exe|EXE|sys))\b")
RE_REG = re.compile(r"(HK(?:EY_[A-Z_]+|LM|CU|CR)\\[^\s`'\",;)]+)")
RE_URL = re.compile(r"(https?://[^\s`'\",;)]+)")
RE_IP = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
RE_SUB = re.compile(r"\b(sub_[0-9A-Fa-f]{4,})\b")
RE_HASHLIKE = re.compile(r"^[0-9a-fA-F]{32,64}$")


def extract_indicators(report: str) -> set[str]:
    found = set()
    for rx in (RE_API, RE_DLL, RE_REG, RE_URL, RE_IP, RE_SUB):
        found.update(m.group(1) for m in rx.finditer(report))
    for m in RE_BACKTICK.finditer(report):
        tok = m.group(1).strip()
        # drop long explanatory phrases / sentences
        if len(tok.split()) <= 3:
            found.add(tok)
    # drop hashes (already in the prompt depending on the configuration, not a "behavioural indicator")
    return {t.strip(".,:;") for t in found if t and not RE_HASHLIKE.match(t.strip())}


def grounded(ind: str, prompt_lc: str) -> bool:
    ind_lc = ind.lower()
    if ind_lc in prompt_lc:
        return True
    # JSON escape backslash: HKLM\\Software -> HKLM\\\\Software in the prompt
    return ind_lc.replace("\\", "\\\\") in prompt_lc


# --- Loaders ---

def load_dike_labels(zip_path: Path) -> dict:
    labels = {}
    with zipfile.ZipFile(zip_path) as z:
        for kind in ("malware", "benign"):
            with z.open(f"DikeDataset-main/labels/{kind}.csv") as f:
                for r in csv.DictReader(io.TextIOWrapper(f, encoding="utf-8")):
                    fam = max(FAMILIES, key=lambda k: float(r[k]))
                    labels[r["hash"].lower()] = {
                        "malice": float(r["malice"]),
                        "family": fam if float(r[fam]) > 0 else "",
                    }
    return labels


def binary_traits(g: dict) -> dict:
    secs = g.get("sections") or []
    return {
        "size_kb": round((g.get("raw_size_bytes") or 0) / 1024, 1),
        "n_sections": len(secs),
        "max_entropy": round(max((s.get("entropy") or 0) for s in secs), 2) if secs else 0.0,
        "is_packed": int(bool(g.get("is_packed"))),
        "packer": g.get("packer_name") or "",
        "n_dlls": len(g.get("import_dlls") or []),
        "n_apis": len(g.get("import_apis") or []),
        "n_exports": len(g.get("export_functions") or []),
        "n_strings": g.get("strings_count") or len(g.get("strings") or []),
        "is_dll": int(bool((g.get("pe_info") or {}).get("dll"))),
        "subsystem": (g.get("pe_info") or {}).get("subsystem") or "",
    }


def rf_predictions(manifest: dict, seed: int) -> dict:
    """Refit RF (best parameters chosen on validation) -> malware prob for the 300 samples."""
    params = json.loads(Path("Revision_Stats/baseline_ml.json").read_text(encoding="utf-8"))
    rf_params = params["models"]["Random Forest"]["params"]
    rows = B.load(set(manifest))
    seen, uniq = set(), []
    for r in rows:
        if r[0] not in seen:
            seen.add(r[0])
            uniq.append(r)
    test_rows = [r for r in uniq if r[0] in manifest]
    pool_rows = [r for r in uniq if r[0] not in manifest]
    hasher = B.FeatureHasher(n_features=2 ** 14, input_type="dict", alternate_sign=False)
    X_pool, y_pool = B.featurize(pool_rows, hasher)
    X_test, _ = B.featurize(test_rows, hasher)
    model = B.RandomForestClassifier(n_estimators=500, class_weight="balanced", n_jobs=-1,
                                     random_state=seed, **rf_params).fit(X_pool, y_pool)
    proba = model.predict_proba(X_test)[:, 1]
    return {r[0]: float(p) for r, p in zip(test_rows, proba)}


def outcome(rec: dict) -> str:
    if rec["verdict"] == "ERROR":
        return "FAIL_API"
    if rec["verdict"] not in ("YES", "NO"):
        return "FAIL_PARSE"
    pred = rec["verdict"] == "YES"
    if rec["is_malware_gt"]:
        return "TP" if pred else "FN"
    return "FP" if pred else "TN"


def taxonomy(row: dict) -> str:
    """Primary rule-based error code; 'MANUAL' = needs manual review (C5/C6)."""
    if row["outcome"] == "FAIL_API":
        return "C8_api_failure"
    if row["outcome"] == "FAIL_PARSE":
        return "C7_format_failure"
    if not row["valid_pe"]:
        return "C1_out_of_scope_input"
    if not row["has_rev"]:
        return "C2_missing_re_context"
    if row["names_only"]:
        return "C3_truncation_names_only"
    if row["funcs_orig"] <= SPARSE_FUNCS and row["n_apis"] <= SPARSE_APIS:
        return "C4_sparse_evidence"
    if row["truncated"]:
        return "C3?_truncated_review"
    return "MANUAL"


# --- Main ---

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="Results_Dike_150_150")
    ap.add_argument("--manifest", default="Revision_Stats/test_manifest.csv")
    ap.add_argument("--audit", default="Revision_Stats/prompt_payload_audit.csv")
    ap.add_argument("--dike-zip", default="Database_Real/DikeDataset-main.zip")
    ap.add_argument("--out", default="Revision_Stats")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--no-rf", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)

    manifest = {r["sha256"]: r for r in csv.DictReader(open(args.manifest, encoding="utf-8"))}
    audit = {(r["sha256"], r["feature_set"]): r for r in csv.DictReader(open(args.audit, encoding="utf-8"))}
    dike = load_dike_labels(Path(args.dike_zip))
    runs = S.load_runs(args.results)

    print("[*] Loading test samples from", DATA)
    samples = {s["sha256"]: s for s in A.load_dike_samples(
        DIRS[False][0], DIRS[False][1], DIRS[True][0], DIRS[True][1], only_sha256=set(manifest))}
    assert len(samples) == len(manifest), "test samples missing from Processed_Dike_1000_1000"

    rf = {} if args.no_rf else rf_predictions(manifest, args.seed)

    # Number of models wrong on each sample (any configuration) -> "hard" samples
    wrong_models = collections.defaultdict(set)
    for (m, fs), run in runs.items():
        for sha, rec in run.items():
            if outcome(rec) in ("FP", "FN"):
                wrong_models[sha].add(m)

    # 1.1 Inventory
    rows = []
    for (m, fs), run in sorted(runs.items()):
        if fs not in ORIG_FS:
            continue
        for sha, rec in run.items():
            a = audit[(sha, fs)]
            s = samples[sha]
            row = {
                "model": m, "feature_set": fs, "sha256": sha,
                "label": "malware" if rec["is_malware_gt"] else "benign",
                "outcome": outcome(rec), "verdict": rec["verdict"],
                "confidence": rec.get("confidence"),
                "valid_pe": int(manifest[sha]["valid_pe"]),
                "has_rev": int(a["has_rev"]),
                "truncated": int(a.get("truncated") or 0),
                "names_only": int(a.get("names_only") or 0),
                "funcs_orig": int(a["funcs_orig"]),
                "funcs_kept": int(a.get("funcs_kept") or 0),
                "fcg_nodes": int(a.get("fcg_nodes") or 0),
                "gen_chars": int(a["gen_chars"]),
                "rev_chars": int(a.get("rev_chars") or 0),
                **binary_traits(s["general"]),
                "dike_malice": round(dike.get(sha, {}).get("malice", float("nan")), 3),
                "dike_family": dike.get(sha, {}).get("family", ""),
                "rf_prob_malware": round(rf[sha], 3) if sha in rf else "",
                "n_models_wrong_any_cfg": len(wrong_models[sha]),
                "tokens_in": rec.get("tokens_in"), "latency_s": rec.get("latency_s"),
            }
            row["error_code"] = taxonomy(row) if row["outcome"] not in ("TP", "TN") else ""
            row["report_excerpt"] = (rec.get("report") or "")[:400].replace("\n", " ")
            rows.append(row)

    keys = list(rows[0].keys())
    with open(out / "error_inventory_all.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    errs = [r for r in rows if r["error_code"]]
    with open(out / "error_inventory.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys + ["manual_code", "manual_note"])
        w.writeheader()
        for r in errs:
            w.writerow({**r, "manual_code": "", "manual_note": ""})

    lines = []

    def say(s=""):
        print(s)
        lines.append(s)

    # 1.2 Taxonomy summary
    say("=== 1.2 Error taxonomy (rows = model × config × sample errors/failures) ===")
    codes = sorted({r["error_code"] for r in errs})
    say(f"{'model':8s} {'outcome':10s} " + " ".join(f"{c[:14]:>14s}" for c in codes))
    for m in ("claude", "gemini", "gpt"):
        for oc in ("FP", "FN", "FAIL_API", "FAIL_PARSE"):
            sub = [r for r in errs if r["model"] == m and r["outcome"] == oc]
            if sub:
                cnt = collections.Counter(r["error_code"] for r in sub)
                say(f"{m:8s} {oc:10s} " + " ".join(f"{cnt.get(c, 0):14d}" for c in codes))

    say("\n--- Distinct misclassified VALID-PE samples (any config) ---")
    pe_err = collections.defaultdict(list)
    for r in errs:
        if r["valid_pe"] and r["outcome"] in ("FP", "FN"):
            pe_err[r["sha256"]].append(f"{r['model']}:{r['feature_set']}:{r['outcome']}")
    for sha, lst in sorted(pe_err.items(), key=lambda kv: -len(kv[1])):
        r = next(x for x in errs if x["sha256"] == sha)
        say(f"{sha[:16]} {r['label']:7s} code={r['error_code']:24s} funcs={r['funcs_kept']}/{r['funcs_orig']} "
            f"apis={r['n_apis']:4d} size={r['size_kb']}KB malice={r['dike_malice']} fam={r['dike_family']:8s} "
            f"RF={r['rf_prob_malware']} errs={len(lst)} {sorted({x.split(':')[0] for x in lst})}")

    # 1.3 Fisher exact: per-sample FN ("missed in any config") among valid-PE malware
    say("\n=== 1.3 FN rate by stratum (valid-PE malware; unit = sample, 'missed' = FN in ≥1 config) ===")
    full_rows = {(r["model"], r["sha256"]): r for r in rows if r["feature_set"] == "full"}
    mal_pe = [sha for sha, m in manifest.items() if m["label"] == "malware" and m["valid_pe"] == "1"]
    strata = {
        "names_only": lambda r: r["names_only"] == 1,
        "truncated": lambda r: r["truncated"] == 1,
        f"funcs<={SPARSE_FUNCS}": lambda r: r["funcs_orig"] <= SPARSE_FUNCS,
        f"apis<={SPARSE_APIS}": lambda r: r["n_apis"] <= SPARSE_APIS,
        "max_entropy>7": lambda r: r["max_entropy"] > 7.0,
        "no_rev": lambda r: r["has_rev"] == 0,
        "is_dll": lambda r: r["is_dll"] == 1,
    }
    tests = []
    for m in ("gpt", "gemini", "claude", "any"):
        if m == "any":
            missed = {sha for sha in mal_pe if any(
                outcome(runs[(mm, fs)][sha]) == "FN" for mm in ("gpt", "gemini", "claude") for fs in ORIG_FS
                if sha in runs[(mm, fs)])}
            ref_model = "gpt"
        else:
            missed = {sha for sha in mal_pe if any(
                outcome(runs[(m, fs)][sha]) == "FN" for fs in ORIG_FS if sha in runs[(m, fs)])}
            ref_model = m
        if len(missed) < 3:
            say(f"  {m}: only {len(missed)} missed samples — skipped")
            continue
        for name, pred in strata.items():
            inn = [sha for sha in mal_pe if pred(full_rows[(ref_model, sha)])]
            out_ = [sha for sha in mal_pe if not pred(full_rows[(ref_model, sha)])]
            a, b = sum(s in missed for s in inn), len(inn) - sum(s in missed for s in inn)
            c, d = sum(s in missed for s in out_), len(out_) - sum(s in missed for s in out_)
            if not inn or not out_:
                continue
            odds, p = fisher_exact([[a, b], [c, d]])
            tests.append((m, name, a, len(inn), c, len(out_), odds, p))
    padj = S.holm([t[-1] for t in tests])
    for (m, name, a, n1, c, n2, odds, p), pa in zip(tests, padj):
        say(f"  {m:7s} {name:14s} missed {a:3d}/{n1:<3d} ({100*a/n1:5.1f}%) vs {c:3d}/{n2:<3d} "
            f"({100*c/n2:5.1f}%)  OR={odds:6.2f} p={p:.4f} p_holm={pa:.4f}")

    # 1.4 Groundedness of indicators in YES reports
    say("\n=== 1.4 Groundedness of indicators cited in YES reports ===")
    rng = random.Random(args.seed)
    stats = collections.defaultdict(lambda: [0, 0, 0])   # (#reports, #indicators, #grounded)
    examples = collections.defaultdict(list)
    prompt_cache = {}
    for (m, fs), run in runs.items():
        if fs not in ORIG_FS:
            continue
        for sha, rec in run.items():
            oc = outcome(rec)
            if oc not in ("TP", "FP") or not rec.get("report"):
                continue
            key = (sha, fs)
            if key not in prompt_cache:
                s = samples[sha]
                prompt_cache[key] = (A.SYSTEM_PROMPT + "\n" + A.build_user_prompt(
                    s["general"], s["reversed"], s["filename"], [],
                    max_rev_chars=A.MAX_REV_CHARS, feature_set=fs)).lower()
            inds = extract_indicators(rec["report"])
            group = (m, "FP" if oc == "FP" else "TP", "PE" if manifest[sha]["valid_pe"] == "1" else "nonPE")
            st = stats[group]
            st[0] += 1
            for ind in inds:
                st[1] += 1
                if grounded(ind, prompt_cache[key]):
                    st[2] += 1
                elif len(examples[group]) < 8 and rng.random() < 0.3:
                    examples[group].append(f"{sha[:10]}/{fs}: {ind}")
    say(f"{'model':8s} {'kind':4s} {'input':6s} {'reports':>7s} {'indic.':>7s} {'grounded':>9s} {'%':>6s}")
    for g in sorted(stats):
        n_rep, n_ind, n_gr = stats[g]
        say(f"{g[0]:8s} {g[1]:4s} {g[2]:6s} {n_rep:7d} {n_ind:7d} {n_gr:9d} "
            f"{(100*n_gr/n_ind if n_ind else 0):6.1f}")
    say("\n  Examples of UNGROUNDED indicators (for manual review — may be paraphrases or true hallucinations):")
    for g, ex in sorted(examples.items()):
        for e in ex:
            say(f"   {g[0]}/{g[1]}/{g[2]}  {e}")

    (out / "error_summary.txt").write_text("\n".join(lines), encoding="utf-8")
    print(f"\n[*] Wrote {out/'error_inventory.csv'}, {out/'error_inventory_all.csv'}, {out/'error_summary.txt'}")


if __name__ == "__main__":
    main()
