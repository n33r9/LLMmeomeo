"""
Supervised ML baselines
Random Forest + XGBoost on the same static general_info features the LLM receives.

Design (avoids leakage / model selection on the test set):
  - Test = exactly the 300 SHA-256 in Revision_Stats/test_manifest.csv (fully held out)
  - Train pool = the rest of Dike (benign + malware) -> 80/20 train/validation split
  - Hyper-parameters chosen by validation F1, then refit on the whole train pool
  - Excluded: hashes, file_name, timestamp_extracted, paths, to avoid label leakage
  - Features: numeric values from PE header / sections / imports / exports / strings
              + feature hashing of API, DLL, section names and string tokens
  - Reported on all-300 and pe_only-257, with bootstrap CIs and McNemar against each LLM configuration

Usage:
  python 7.baseline_ml.py --manifest Revision_Stats/test_manifest.csv --out Revision_Stats
"""

import argparse
import csv
import importlib.util
import json
import math
import random
import re
import time
from datetime import datetime
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import FeatureHasher
from sklearn.metrics import f1_score
from sklearn.model_selection import ParameterGrid, train_test_split
from scipy.sparse import hstack, csr_matrix
from xgboost import XGBClassifier

spec = importlib.util.spec_from_file_location("stats", "5.revision_stats.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

GENERAL_DIRS = {True: Path("Processed_Dike_full/DikeMalware_general_info"),
                False: Path("Processed_Dike_full/DikeBenign_general_info")}
MAX_STRINGS = 3000
RE_URL = re.compile(r"https?://", re.I)
RE_PATH = re.compile(r"[a-z]:\\", re.I)
RE_REG = re.compile(r"HKEY_|SOFTWARE\\", re.I)
RE_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{4,40}")


def hexint(x, default=0):
    if isinstance(x, bool):
        return int(x)
    if isinstance(x, (int, float)):
        return x
    if isinstance(x, str):
        try:
            return int(x, 16) if x.lower().startswith("0x") else int(x)
        except ValueError:
            return default
    return default


def numeric_features(g: dict) -> list[float]:
    pe = g.get("pe_info") or {}
    secs = g.get("sections") or []
    ent = [s.get("entropy", 0.0) or 0.0 for s in secs]
    raw = [s.get("raw_size", 0) or 0 for s in secs]
    virt = [s.get("virtual_size", 0) or 0 for s in secs]
    chars = [hexint(s.get("characteristics")) for s in secs]
    strings = (g.get("strings") or [])[:MAX_STRINGS]
    year = 0
    ct = pe.get("compile_time")
    if isinstance(ct, str) and len(ct) >= 4 and ct[:4].isdigit():
        year = int(ct[:4])
    size = g.get("raw_size_bytes") or 0
    return [
        math.log1p(size), int(bool(pe)), int(bool(g.get("is_packed"))),
        hexint(pe.get("machine")), pe.get("num_sections") or 0, hexint(pe.get("characteristics")),
        year, hexint(pe.get("optional_magic")), pe.get("subsystem") or 0,
        math.log1p(hexint(pe.get("entry_point"))), math.log1p(hexint(pe.get("image_base"))),
        int(bool(pe.get("dll"))),
        len(secs), max(ent, default=0), min(ent, default=0), float(np.mean(ent)) if ent else 0,
        sum(e > 7.0 for e in ent), math.log1p(sum(raw)), math.log1p(sum(virt)),
        sum(1 for r, v in zip(raw, virt) if r == 0 and v > 0),
        sum(1 for c in chars if c & 0x20000000 and c & 0x80000000),     # exec + write
        len(g.get("import_dlls") or []), len(g.get("import_apis") or []),
        len(g.get("export_functions") or []),
        math.log1p(g.get("strings_count") or len(strings)),
        float(np.mean([len(s) for s in strings])) if strings else 0,
        sum(bool(RE_URL.search(s)) for s in strings), sum(bool(RE_PATH.search(s)) for s in strings),
        sum(bool(RE_REG.search(s)) for s in strings),
        len(g.get("errors") or []),
    ]


def token_features(g: dict) -> dict:
    """Bag-of-tokens (all identifying fields removed) for feature hashing."""
    t = {}
    for d in g.get("import_dlls") or []:
        t[f"dll={str(d).lower()}"] = 1
    for a in g.get("import_apis") or []:
        if isinstance(a, dict) and a.get("name"):
            t[f"api={str(a['name']).lower()}"] = 1
    for e in g.get("export_functions") or []:
        name = e.get("name") if isinstance(e, dict) else e
        if name:
            t[f"exp={str(name).lower()}"] = 1
    for s in g.get("sections") or []:
        t[f"sec={str(s.get('name', '')).lower()}"] = 1
    if g.get("packer_name"):
        t[f"packer={str(g['packer_name']).lower()}"] = 1
    for s in (g.get("strings") or [])[:MAX_STRINGS]:
        for tok in RE_TOKEN.findall(s):
            t[f"str={tok.lower()}"] = 1
    return t


def load(manifest_ids: set[str]):
    rows = []
    for is_mal, d in GENERAL_DIRS.items():
        for p in sorted(d.glob("*.general.json")):
            sha = p.name.split(".")[0].lower()
            if len(sha) != 64:
                continue
            g = json.loads(p.read_text(encoding="utf-8"))
            rows.append((sha, is_mal, numeric_features(g), token_features(g)))
    return rows


def featurize(rows, hasher):
    X_num = csr_matrix(np.array([r[2] for r in rows], dtype=np.float64))
    X_tok = hasher.transform([r[3] for r in rows])
    return hstack([X_num, X_tok]).tocsr(), np.array([int(r[1]) for r in rows])


def as_run(shas, y_true, y_pred) -> dict:
    """Convert baseline predictions into the run format of 5.revision_stats.py."""
    return {s: {"sha256": s, "is_malware_gt": bool(t), "verdict": "YES" if p else "NO",
                "latency_s": 0.0, "tokens_in": 0, "tokens_out": 0}
            for s, t, p in zip(shas, y_true, y_pred)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="Revision_Stats/test_manifest.csv")
    ap.add_argument("--results", default="Results_Dike_150_150")
    ap.add_argument("--out", default="Revision_Stats")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--hash-dim", type=int, default=2 ** 14)
    ap.add_argument("--lc-repeats", type=int, default=10)
    args = ap.parse_args()

    manifest = {r["sha256"]: r for r in csv.DictReader(open(args.manifest, encoding="utf-8"))}
    t0 = time.time()
    rows = load(set(manifest))
    print(f"[*] Loaded {len(rows)} general_info files in {time.time()-t0:.1f}s")

    # Deduplicate SHA-256 (the same file can sit in both classes), keeping the first copy
    seen, uniq = set(), []
    for r in rows:
        if r[0] not in seen:
            seen.add(r[0])
            uniq.append(r)
    test_rows = [r for r in uniq if r[0] in manifest]
    pool_rows = [r for r in uniq if r[0] not in manifest]
    print(f"[*] Train pool: {len(pool_rows)} "
          f"(malware={sum(r[1] for r in pool_rows)}, benign={sum(not r[1] for r in pool_rows)}); "
          f"test: {len(test_rows)}")

    hasher = FeatureHasher(n_features=args.hash_dim, input_type="dict", alternate_sign=False)
    X_pool, y_pool = featurize(pool_rows, hasher)
    X_test, y_test = featurize(test_rows, hasher)
    test_shas = [r[0] for r in test_rows]

    idx_tr, idx_va = train_test_split(np.arange(len(y_pool)), test_size=0.2,
                                      stratify=y_pool, random_state=args.seed)
    pos_w = (y_pool == 0).sum() / max(1, (y_pool == 1).sum())

    candidates = {
        "Random Forest": (lambda p: RandomForestClassifier(
            n_estimators=500, class_weight="balanced", n_jobs=-1, random_state=args.seed, **p),
            {"max_depth": [None, 30], "min_samples_leaf": [1, 3], "max_features": ["sqrt", 0.05]}),
        "XGBoost": (lambda p: XGBClassifier(
            n_estimators=500, tree_method="hist", eval_metric="logloss", n_jobs=-1,
            scale_pos_weight=pos_w, random_state=args.seed, **p),
            {"max_depth": [4, 8], "learning_rate": [0.05, 0.1], "subsample": [0.8, 1.0]}),
    }

    runs = S.load_runs(Path(args.results))
    subsets = {"all": sorted(manifest),
               "pe_only": sorted(s for s, r in manifest.items() if r["valid_pe"] == "1")}
    out = {"train_pool": len(pool_rows), "val_size": int(len(idx_va)), "models": {}}
    rng = random.Random(args.seed)

    for name, (make, grid) in candidates.items():
        best = (-1, None)
        for p in ParameterGrid(grid):
            m = make(p).fit(X_pool[idx_tr], y_pool[idx_tr])
            f1 = f1_score(y_pool[idx_va], m.predict(X_pool[idx_va]))
            if f1 > best[0]:
                best = (f1, p)
        print(f"\n[{name}] best val F1={100*best[0]:.2f} params={best[1]}")

        t_fit = time.time()
        model = make(best[1]).fit(X_pool, y_pool)
        t_fit = time.time() - t_fit
        t_inf = time.time()
        pred = model.predict(X_test)
        t_inf = (time.time() - t_inf) / len(y_test)
        run = as_run(test_shas, y_test, pred)

        res = {"val_f1": best[0], "params": best[1], "fit_s": t_fit, "infer_s_per_sample": t_inf,
               "subsets": {}}
        for sub, ids in subsets.items():
            mt = S.metrics(run, ids)
            lo, hi = S.bootstrap_f1_ci(run, ids, rng)
            cmp = {}
            for (m_key, fs), llm_run in runs.items():
                nb, nc, pval = S.mcnemar_exact(run, llm_run, ids)
                cmp[f"{m_key}|{fs}"] = {"baseline_only_correct": nb, "llm_only_correct": nc,
                                        "p_mcnemar": pval}
            res["subsets"][sub] = {"metrics": mt, "f1_ci": [lo, hi], "vs_llm": cmp}
            print(f"  {sub:8s} N={mt['N_in']} TP={mt['TP']} FP={mt['FP']} TN={mt['TN']} FN={mt['FN']} "
                  f"Acc={100*mt['Acc']:.2f} Prec={100*mt['Prec']:.2f} Rec={100*mt['Rec']:.2f} "
                  f"F1={100*mt['F1']:.2f} [{100*lo:.1f},{100*hi:.1f}] Spec={100*mt['Spec']:.2f}")
            for k, v in cmp.items():
                if k.endswith("|full") or k.endswith("|no_hash"):
                    print(f"     vs {k:20s} b={v['baseline_only_correct']:2d} c={v['llm_only_correct']:2d} "
                          f"p={v['p_mcnemar']:.4f}")
        print(f"  fit={t_fit:.1f}s  inference={1000*t_inf:.3f} ms/sample")
        out["models"][name] = res

    # Label efficiency: how many labelled samples does RF need to match the zero-shot LLM?
    # Draw n samples/class (balanced) from the train pool, repeat over several seeds, with the best RF parameters.
    rf_params = out["models"]["Random Forest"]["params"]
    pos_idx, neg_idx = np.where(y_pool == 1)[0], np.where(y_pool == 0)[0]
    curve = {}
    print("\n[Label efficiency] RF trained on n labelled samples per class (mean ± sd over repeats)")
    for n in [5, 10, 20, 50, 100, 200, 500, 900]:
        f1s = {sub: [] for sub in subsets}
        for rep in range(args.lc_repeats):
            r = np.random.RandomState(args.seed + rep)
            idx = np.concatenate([r.choice(pos_idx, n, replace=False), r.choice(neg_idx, n, replace=False)])
            m = RandomForestClassifier(n_estimators=500, n_jobs=-1, random_state=args.seed + rep,
                                       **rf_params).fit(X_pool[idx], y_pool[idx])
            run = as_run(test_shas, y_test, m.predict(X_test))
            for sub, ids in subsets.items():
                f1s[sub].append(S.metrics(run, ids)["F1"])
        curve[n] = {sub: [float(np.mean(v)), float(np.std(v))] for sub, v in f1s.items()}
        print(f"  n={n:4d}/class  " + "  ".join(
            f"{sub}: F1={100*mu:.2f}±{100*sd:.2f}" for sub, (mu, sd) in curve[n].items()))
    out["label_efficiency"] = curve

    out["timestamp"] = datetime.now().isoformat()
    Path(args.out, "baseline_ml.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print(f"\n[*] Wrote {Path(args.out, 'baseline_ml.json')}")


if __name__ == "__main__":
    main()
