"""
Revision statistics
Recompute all of the paper's numbers from the per-sample logs (*.jsonl), with no API calls.

  - Metrics over valid responses (VERDICT YES/NO) + coverage + "end-to-end accuracy"
    (correct / total input samples, failed samples count as wrong)
  - Subset of valid PEs only (drops samples with the `no_pe_magic_header` error, OLE, etc.)
  - Paired bootstrap 95% CI for F1 and ΔF1 (paired by SHA-256)
  - Exact McNemar test (binomial) for same-sample comparisons
  - Test-sample manifest (sha256, label, is_pe)

Usage:
  python 5.revision_stats.py --results Results_Dike_150_150 --out Revision_Stats
"""

import argparse
import csv
import json
import math
import random
from pathlib import Path

MODELS = {"claude": "Claude Opus 4.7", "gemini": "Gemini 3.5 Flash", "gpt": "GPT-5.5"}
FEATURE_SETS = ["full", "no_hash", "no_hash_imports", "no_hash_cfgs", "no_imports", "no_graphs"]
GENERAL_DIRS = {
    True:  Path("Processed_Dike_full/DikeMalware_general_info"),
    False: Path("Processed_Dike_full/DikeBenign_general_info"),
}
# Main comparisons (conditional removal): (A, B) -> ΔF1 = F1(B) − F1(A)
COMPARISONS = [
    ("full", "no_hash"),
    ("no_hash", "no_hash_imports"),
    ("no_hash", "no_hash_cfgs"),
    # Batch 2 (revision): compared within the batch against its own full_rev
    ("full_rev", "no_imports"),
    ("full_rev", "no_graphs"),
    ("full", "full_rev"),        # run-to-run agreement between the 2 batches
]
N_BOOT = 10_000


def read_jsonl(path: Path) -> list[dict]:
    """Fault-tolerant JSONL reader: some lines hold 2 records stuck together."""
    dec, rows = json.JSONDecoder(), []
    for line in path.read_text(encoding="utf-8").splitlines():
        i, line = 0, line.strip()
        while i < len(line):
            obj, j = dec.raw_decode(line, i)
            rows.append(obj)
            i = j
            while i < len(line) and line[i].isspace():
                i += 1
    return rows


def load_runs(*results_dirs: Path) -> dict:
    """A configuration already seen in an earlier directory (e.g. `full` of the original batch) is kept;
    the rerun in a later directory is stored with the `_rev` suffix (e.g. `full_rev`)."""
    runs = {}
    for results_dir in results_dirs:
        for m in MODELS:
            for fs in FEATURE_SETS:
                p = Path(results_dir) / f"{m}_0pct_{fs}_results.jsonl"
                if p.exists():
                    key = (m, fs) if (m, fs) not in runs else (m, f"{fs}_rev")
                    runs[key] = {r["sha256"]: r for r in read_jsonl(p)}
    return runs


def is_valid_pe(sha256: str, is_malware: bool, filename: str) -> bool:
    g = json.loads((GENERAL_DIRS[is_malware] / filename).read_text(encoding="utf-8"))
    return "no_pe_magic_header" not in g.get("errors", []) and bool(g.get("pe_info"))


# --- Metrics ---

def confusion(pairs):
    """pairs: list of (y_true: bool, y_pred: bool)."""
    tp = sum(1 for y, p in pairs if y and p)
    fp = sum(1 for y, p in pairs if not y and p)
    tn = sum(1 for y, p in pairs if not y and not p)
    fn = sum(1 for y, p in pairs if y and not p)
    return tp, fp, tn, fn


def f1_of(tp, fp, fn):
    return 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0


def metrics(run: dict, ids: list[str]) -> dict:
    n_in = len(ids)
    valid = [(run[s]["is_malware_gt"], run[s]["verdict"] == "YES")
             for s in ids if s in run and run[s]["verdict"] in ("YES", "NO")]
    tp, fp, tn, fn = confusion(valid)
    n_val = len(valid)
    lat = [run[s]["latency_s"] for s in ids if s in run and run[s]["verdict"] in ("YES", "NO")]
    tin = [run[s]["tokens_in"] for s in ids if s in run and run[s]["verdict"] in ("YES", "NO")]
    tout = [run[s]["tokens_out"] for s in ids if s in run and run[s]["verdict"] in ("YES", "NO")]
    return {
        "N_in": n_in, "N_valid": n_val, "N_fail": n_in - n_val,
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "Acc": (tp + tn) / n_val if n_val else 0.0,
        "Prec": tp / (tp + fp) if tp + fp else 0.0,
        "Rec": tp / (tp + fn) if tp + fn else 0.0,
        "F1": f1_of(tp, fp, fn),
        "Spec": tn / (tn + fp) if tn + fp else 0.0,
        "Coverage": n_val / n_in if n_in else 0.0,
        "E2E_Acc": (tp + tn) / n_in if n_in else 0.0,   # API/parse failures count as wrong
        "Lat_avg": sum(lat) / len(lat) if lat else 0.0,
        "TokIn_avg": sum(tin) / len(tin) if tin else 0.0,
        "TokOut_avg": sum(tout) / len(tout) if tout else 0.0,
        "Tok_total_M": (sum(tin) + sum(tout)) / 1e6,
    }


# --- Statistics ---

def percentile(xs, q):
    xs = sorted(xs)
    k = (len(xs) - 1) * q
    lo, hi = math.floor(k), math.ceil(k)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def bootstrap_f1_ci(run, ids, rng):
    """CI for the F1 of one configuration, resampling input samples (stratified by label)."""
    pos = [s for s in ids if s in run and run[s]["is_malware_gt"]]
    neg = [s for s in ids if s in run and not run[s]["is_malware_gt"]]
    vals = []
    for _ in range(N_BOOT):
        sample = [rng.choice(pos) for _ in pos] + [rng.choice(neg) for _ in neg]
        pairs = [(run[s]["is_malware_gt"], run[s]["verdict"] == "YES")
                 for s in sample if run[s]["verdict"] in ("YES", "NO")]
        tp, fp, tn, fn = confusion(pairs)
        vals.append(f1_of(tp, fp, fn))
    return percentile(vals, 0.025), percentile(vals, 0.975)


def paired_bootstrap_delta(run_a, run_b, ids, rng):
    """ΔF1 = F1(B) − F1(A) over samples valid in both configurations (paired by SHA-256)."""
    common = [s for s in ids if s in run_a and s in run_b
              and run_a[s]["verdict"] in ("YES", "NO") and run_b[s]["verdict"] in ("YES", "NO")]
    pos = [s for s in common if run_a[s]["is_malware_gt"]]
    neg = [s for s in common if not run_a[s]["is_malware_gt"]]

    def f1(run, sample):
        return f1_of(*[confusion([(run[s]["is_malware_gt"], run[s]["verdict"] == "YES")
                                  for s in sample])[i] for i in (0, 1, 3)])

    point = f1(run_b, common) - f1(run_a, common)
    deltas = []
    for _ in range(N_BOOT):
        sample = [rng.choice(pos) for _ in pos] + [rng.choice(neg) for _ in neg]
        deltas.append(f1(run_b, sample) - f1(run_a, sample))
    return len(common), point, percentile(deltas, 0.025), percentile(deltas, 0.975)


def mcnemar_exact(run_a, run_b, ids):
    """Exact McNemar (two-sided binomial) on per-sample right/wrong, over samples valid in both configurations."""
    b = c = 0
    for s in ids:
        if s in run_a and s in run_b and \
           run_a[s]["verdict"] in ("YES", "NO") and run_b[s]["verdict"] in ("YES", "NO"):
            ca = (run_a[s]["verdict"] == "YES") == run_a[s]["is_malware_gt"]
            cb = (run_b[s]["verdict"] == "YES") == run_b[s]["is_malware_gt"]
            if ca and not cb:
                b += 1
            elif cb and not ca:
                c += 1
    n = b + c
    if n == 0:
        return b, c, 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return b, c, min(1.0, 2 * p)


def holm(pvals: list[float]) -> list[float]:
    order = sorted(range(len(pvals)), key=lambda i: pvals[i])
    adj, running = [0.0] * len(pvals), 0.0
    for rank, i in enumerate(order):
        running = max(running, (len(pvals) - rank) * pvals[i])
        adj[i] = min(1.0, running)
    return adj


# --- Main ---

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", nargs="+", default=["Results_Dike_150_150", "Results_Dike_150_150_rev"])
    ap.add_argument("--out", default="Revision_Stats")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    runs = load_runs(*args.results)

    # Canonical test set = union of all runs (the same 300 SHA-256)
    ref = {}
    for run in runs.values():
        for s, r in run.items():
            ref.setdefault(s, r)
    all_ids = sorted(ref)
    pe_flag = {s: is_valid_pe(s, ref[s]["is_malware_gt"], ref[s]["filename"]) for s in all_ids}
    subsets = {"all": all_ids, "pe_only": [s for s in all_ids if pe_flag[s]],
               "non_pe": [s for s in all_ids if not pe_flag[s]]}

    with open(out / "test_manifest.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["sha256", "label", "valid_pe"])
        for s in all_ids:
            w.writerow([s, "malware" if ref[s]["is_malware_gt"] else "benign", int(pe_flag[s])])

    summary = {"n_test": {k: len(v) for k, v in subsets.items()},
               "n_malware": {k: sum(ref[s]["is_malware_gt"] for s in v) for k, v in subsets.items()},
               "metrics": {}, "f1_ci": {}, "comparisons": {}}
    rng = random.Random(args.seed)

    for sub, ids in subsets.items():
        print(f"\n=== Subset: {sub} (N={len(ids)}, malware={summary['n_malware'][sub]}) ===")
        print(f"{'model':8s} {'fs':16s} {'Nval':>4s} {'fail':>4s} {'TP':>4s} {'FP':>4s} {'TN':>4s} {'FN':>4s} "
              f"{'Acc':>6s} {'Prec':>6s} {'Rec':>6s} {'F1':>6s} {'Spec':>6s} {'Cov':>6s} {'E2E':>6s}  F1 95% CI")
        for (m, fs), run in runs.items():
            mt = metrics(run, ids)
            lo, hi = bootstrap_f1_ci(run, ids, rng)
            key = f"{sub}|{m}|{fs}"
            summary["metrics"][key] = mt
            summary["f1_ci"][key] = [lo, hi]
            print(f"{m:8s} {fs:16s} {mt['N_valid']:4d} {mt['N_fail']:4d} {mt['TP']:4d} {mt['FP']:4d} "
                  f"{mt['TN']:4d} {mt['FN']:4d} {100*mt['Acc']:6.2f} {100*mt['Prec']:6.2f} {100*mt['Rec']:6.2f} "
                  f"{100*mt['F1']:6.2f} {100*mt['Spec']:6.2f} {100*mt['Coverage']:6.2f} {100*mt['E2E_Acc']:6.2f}"
                  f"  [{100*lo:.1f}, {100*hi:.1f}]")

        print(f"\n  Paired comparisons ({sub}): ΔF1 = F1(B) − F1(A) on jointly valid samples")
        rows, pvals = [], []
        for m in MODELS:
            for a, b in COMPARISONS:
                if (m, a) not in runs or (m, b) not in runs:
                    continue
                n, d, lo, hi = paired_bootstrap_delta(runs[(m, a)], runs[(m, b)], ids, rng)
                nb, nc, p = mcnemar_exact(runs[(m, a)], runs[(m, b)], ids)
                rows.append([m, a, b, n, d, lo, hi, nb, nc, p])
                pvals.append(p)
        for row, padj in zip(rows, holm(pvals)):
            m, a, b, n, d, lo, hi, nb, nc, p = row
            summary["comparisons"][f"{sub}|{m}|{a}->{b}"] = {
                "n_paired": n, "delta_f1": d, "ci": [lo, hi],
                "a_only_correct": nb, "b_only_correct": nc, "p_mcnemar": p, "p_holm": padj}
            print(f"  {m:8s} {a:>8s} -> {b:16s} n={n:3d} ΔF1={100*d:+6.2f} pp "
                  f"[{100*lo:+.2f}, {100*hi:+.2f}]  b={nb:2d} c={nc:2d} p={p:.4f} p_holm={padj:.4f}")

    (out / "revision_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n[*] Wrote {out/'revision_summary.json'} and {out/'test_manifest.csv'}")


if __name__ == "__main__":
    main()
