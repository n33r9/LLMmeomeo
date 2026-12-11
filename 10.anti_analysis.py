"""
Anti-analysis / anti-reversing strata
Flag static anti-analysis techniques for each test sample (no API calls, no PE execution):

  T1 packed       : diec reports a packer / is_packed, or section entropy >= 7.2
  T2 anti_debug   : "strong" anti-debug APIs/instruction patterns in imports, pseudocode, asm
                    (IsDebuggerPresent is tracked separately because most MSVC CRTs include it)
  T3 anti_vm      : strings/instruction patterns that detect VMs, sandboxes, analysis tools
  T4 api_hiding   : very few imports (<= 30 APIs) but with LoadLibrary + GetProcAddress
                    -> dynamic API resolution
  T5 hidden_code  : IDA timeout/no output, or file >= 100 KB with <= 10 functions
  T6 rwx_section  : section both writable and executable (self-modifying / unpacking stub)

For each technique, over the 257 valid PEs: recall (malware) and FPR (benign) per model,
with / without the technique (4 configurations pooled, and full alone), Fisher exact + Holm.
Additional checks: whether anti-debug/anti-VM evidence reaches the prompt of the full configuration,
and whether the model's report mentions anti-analysis.

Usage:
  python 10.anti_analysis.py --out Revision_Stats
"""

import argparse
import csv
import importlib.util
import re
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
E = _load("errors", "8.error_analysis.py")

ORIG_FS = E.ORIG_FS
MODELS = ["claude", "gemini", "gpt"]
TECHS = ["packed", "anti_debug", "anti_vm", "api_hiding", "hidden_code", "rwx_section"]

ANTI_DEBUG_API = ["CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "ZwQueryInformationProcess",
                  "NtSetInformationThread", "ZwSetInformationThread", "OutputDebugString",
                  "DebugActiveProcess", "BlockInput", "NtQueryObject", "DbgBreakPoint",
                  "DbgUiRemoteBreakin", "NtClose", "CloseHandle__invalid"]
ANTI_DEBUG_API = [a for a in ANTI_DEBUG_API if a not in ("NtClose", "CloseHandle__invalid")]
RE_ANTI_DEBUG_CODE = re.compile(r"BeingDebugged|NtGlobalFlag|__readfsdword\(0x30u?\)|__readgsqword\(0x60u?\)"
                                r"|\brdtsc\b|\bint\s+2Dh\b|\bicebp\b", re.I)
RE_ANTI_VM = re.compile(r"vmware|vbox|virtualbox|qemu|sbiedll|sandboxie|wine_get_unix_file_name|vmtoolsd"
                        r"|cuckoo|ollydbg|x64dbg|x32dbg|immunity debugger|windbg|procmon|procexp"
                        r"|wireshark|idaq|joebox|\bsidt\b|\bsgdt\b|\bsldt\b|VMXh|0x564D5868", re.I)
RE_REPORT_AA = re.compile(r"anti[- ]?(debug|vm|virtuali|analysis|sandbox|disassembl|revers)|sandbox"
                          r"|debugger|obfuscat|packed|packer|\bupx\b|themida|vmprotect|crypter"
                          r"|dynamic(ally)? (api )?resol", re.I)
ENTROPY_PACKED = 7.2
FEW_APIS = 30


def api_names(g: dict) -> list[str]:
    out = []
    for a in g.get("import_apis") or []:
        n = a.get("name") if isinstance(a, dict) else a
        if n:
            out.append(str(n))
    return out


def code_text(rev) -> str:
    if not rev:
        return ""
    parts = []
    for fn in rev.get("functions") or []:
        parts.append(fn.get("pseudocode") or "")
        asm = fn.get("asm")
        if isinstance(asm, list):
            parts.append("\n".join(i.get("disasm", "") if isinstance(i, dict) else str(i) for i in asm))
        else:
            parts.append(asm or "")
    return "\n".join(parts)


def techniques(g: dict, rev, audit_full: dict) -> tuple[dict, dict]:
    """Return (flags {tech: 0/1}, evidence {tech: [tokens]})."""
    apis = api_names(g)
    apis_lc = " ".join(apis).lower()
    strings = "\n".join(str(s) for s in (g.get("strings") or []))
    code = code_text(rev)
    secs = g.get("sections") or []
    ev = {t: [] for t in TECHS}

    ents = [s.get("entropy") or 0 for s in secs]
    if g.get("is_packed") or g.get("packer_name"):
        ev["packed"].append(f"packer={g.get('packer_name') or 'flag'}")
    if ents and max(ents) >= ENTROPY_PACKED:
        ev["packed"].append(f"entropy={max(ents):.2f}")

    for a in ANTI_DEBUG_API:
        if a.lower() in apis_lc or re.search(r"\b" + a, code):
            ev["anti_debug"].append(a)
    ev["anti_debug"] += sorted({m.group(0) for m in RE_ANTI_DEBUG_CODE.finditer(code)})[:5]

    ev["anti_vm"] = sorted({m.group(0).lower() for m in RE_ANTI_VM.finditer(strings + "\n" + code)})[:8]

    has_ll = any(a.lower().startswith(("loadlibrary", "ldrloaddll")) for a in apis)
    has_gpa = any(a.lower().startswith(("getprocaddress", "ldrgetprocedureaddress")) for a in apis)
    if has_ll and has_gpa and len(apis) <= FEW_APIS:
        ev["api_hiding"].append(f"n_apis={len(apis)}")

    size_kb = (g.get("raw_size_bytes") or 0) / 1024
    if not int(audit_full["has_rev"]):
        ev["hidden_code"].append("no_IDA_output")
    elif size_kb >= 100 and int(audit_full["funcs_orig"]) <= 10:
        ev["hidden_code"].append(f"{int(audit_full['funcs_orig'])}_funcs_in_{size_kb:.0f}KB")

    for s in secs:
        c = B.hexint(s.get("characteristics"))
        if c & 0x20000000 and c & 0x80000000:
            ev["rwx_section"].append(str(s.get("name", "?")).strip("\x00"))

    return {t: int(bool(ev[t])) for t in TECHS}, ev


def rate(k, n):
    return f"{k}/{n} ({100 * k / n:.0f}%)" if n else "0/0"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="Results_Dike_150_150")
    ap.add_argument("--manifest", default="Revision_Stats/test_manifest.csv")
    ap.add_argument("--audit", default="Revision_Stats/prompt_payload_audit.csv")
    ap.add_argument("--out", default="Revision_Stats")
    args = ap.parse_args()
    out = Path(args.out)

    manifest = {r["sha256"]: r for r in csv.DictReader(open(args.manifest, encoding="utf-8"))}
    audit = {(r["sha256"], r["feature_set"]): r for r in csv.DictReader(open(args.audit, encoding="utf-8"))}
    runs = {k: v for k, v in S.load_runs(args.results).items() if k[1] in ORIG_FS}
    pe = sorted(s for s, r in manifest.items() if r["valid_pe"] == "1")

    print("[*] Loading test samples from", E.DATA)
    samples = {s["sha256"]: s for s in A.load_dike_samples(
        E.DIRS[False][0], E.DIRS[False][1], E.DIRS[True][0], E.DIRS[True][1], only_sha256=set(pe))}

    rows = []
    for sha in pe:
        s = samples[sha]
        flags, ev = techniques(s["general"], s["reversed"], audit[(sha, "full")])
        prompt = A.build_user_prompt(s["general"], s["reversed"], s["filename"], [],
                                     max_rev_chars=A.MAX_REV_CHARS, feature_set="full")
        vis = {}
        for t in ("anti_debug", "anti_vm"):
            toks = [x for x in ev[t] if not x.startswith(("n_apis", "entropy"))]
            vis[t] = int(any(x.lower() in prompt.lower() for x in toks)) if toks else ""
        row = {"sha256": sha, "label": manifest[sha]["label"], **flags,
               "n_techniques": sum(flags.values()),
               "ida_weak_isdebuggerpresent": int("isdebuggerpresent" in " ".join(api_names(s["general"])).lower()),
               "anti_debug_in_prompt": vis["anti_debug"], "anti_vm_in_prompt": vis["anti_vm"],
               **{f"ev_{t}": ";".join(ev[t]) for t in TECHS}}
        for m in MODELS:
            oc = [E.outcome(runs[(m, fs)][sha]) for fs in ORIG_FS if sha in runs.get((m, fs), {})]
            row[f"{m}_wrong"] = sum(o in ("FP", "FN") for o in oc)
            row[f"{m}_valid"] = sum(o in ("TP", "TN", "FP", "FN") for o in oc)
            rep = " ".join(runs[(m, fs)][sha].get("report") or "" for fs in ORIG_FS
                           if sha in runs.get((m, fs), {}))
            row[f"{m}_mentions_aa"] = int(bool(RE_REPORT_AA.search(rep)))
        rows.append(row)

    with open(out / "anti_analysis_strata.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    lines = []

    def say(x=""):
        print(x)
        lines.append(x)

    mal = [r for r in rows if r["label"] == "malware"]
    ben = [r for r in rows if r["label"] == "benign"]
    say(f"=== Anti-analysis prevalence on valid PEs (malware={len(mal)}, benign={len(ben)}) ===")
    for t in TECHS:
        say(f"  {t:12s} malware {rate(sum(r[t] for r in mal), len(mal)):>14s}   "
            f"benign {rate(sum(r[t] for r in ben), len(ben)):>14s}")
    say(f"  {'IsDbgPresent':12s} malware {rate(sum(r['ida_weak_isdebuggerpresent'] for r in mal), len(mal)):>14s}   "
        f"benign {rate(sum(r['ida_weak_isdebuggerpresent'] for r in ben), len(ben)):>14s}  (weak, CRT)")
    for k in (0, 1, 2, 3):
        say(f"  >= {k} techniques: malware {sum(r['n_techniques'] >= k for r in mal)}, "
            f"benign {sum(r['n_techniques'] >= k for r in ben)}")

    # Per-model error rates by stratum, pooled over the 4 configs (sample × config outcomes)
    say("\n=== Error rate by stratum, pooled over 4 configs (valid responses only) ===")
    say("    malware: miss rate (FN / valid);  benign: false-alarm rate (FP / valid)")
    tests = []
    for t in TECHS:
        for cls, grp in (("malware", mal), ("benign", ben)):
            for m in MODELS:
                w1 = sum(r[f"{m}_wrong"] for r in grp if r[t]); n1 = sum(r[f"{m}_valid"] for r in grp if r[t])
                w0 = sum(r[f"{m}_wrong"] for r in grp if not r[t]); n0 = sum(r[f"{m}_valid"] for r in grp if not r[t])
                if n1 == 0 or n0 == 0:
                    continue
                _, p = fisher_exact([[w1, n1 - w1], [w0, n0 - w0]])
                tests.append((t, cls, m, w1, n1, w0, n0, p))
    padj = S.holm([x[-1] for x in tests])
    for (t, cls, m, w1, n1, w0, n0, p), ph in zip(tests, padj):
        if w1 + w0 == 0:
            continue
        say(f"  {t:12s} {cls:7s} {m:6s} with={rate(w1, n1):>14s} without={rate(w0, n0):>14s} "
            f"p={p:.3f} p_holm={ph:.3f}")
    say("  (rows with zero errors in both strata omitted; Holm over all tested rows; "
        "pooled outcomes are not independent across configs → p-values are indicative)")

    say("\n=== Per-sample: misclassified valid PEs that carry anti-analysis traits ===")
    wrong = [r for r in rows if any(r[f"{m}_wrong"] for m in MODELS)]
    say(f"  {len(wrong)} misclassified valid PEs; with >=1 technique: {sum(r['n_techniques'] > 0 for r in wrong)}")
    for t in TECHS:
        say(f"    {t:12s} {sum(r[t] for r in wrong)}")
    for r in sorted(wrong, key=lambda r: -r["n_techniques"])[:12]:
        tag = ",".join(t for t in TECHS if r[t]) or "-"
        say(f"    {r['sha256'][:12]} {r['label']:7s} wrong(c/g/p)={r['claude_wrong']}/{r['gemini_wrong']}/"
            f"{r['gpt_wrong']}  techs={tag}")

    say("\n=== Does the anti-analysis evidence reach the model (full config)? ===")
    for t in ("anti_debug", "anti_vm"):
        has = [r for r in rows if r[t]]
        vis = sum(1 for r in has if r[f"{t}_in_prompt"] == 1)
        say(f"  {t:10s} samples with evidence={len(has)}  evidence token visible in prompt={vis}")

    say("\n=== Do YES reports on malware with techniques mention anti-analysis/packing? ===")
    for m in MODELS:
        grp = [r for r in mal if r["n_techniques"] > 0]
        say(f"  {m:6s} {rate(sum(r[f'{m}_mentions_aa'] for r in grp), len(grp))} of malware with >=1 technique "
            f"(vs {rate(sum(r[f'{m}_mentions_aa'] for r in mal if r['n_techniques'] == 0), sum(r['n_techniques'] == 0 for r in mal))} without)")
    for m in MODELS:
        grp = [r for r in ben if r["n_techniques"] > 0]
        say(f"  {m:6s} benign with >=1 technique, report mentions anti-analysis: "
            f"{rate(sum(r[f'{m}_mentions_aa'] for r in grp), len(grp))}")

    (out / "anti_analysis_summary.txt").write_text("\n".join(lines), encoding="utf-8")
    print(f"\n[*] Wrote {out / 'anti_analysis_strata.csv'} and {out / 'anti_analysis_summary.txt'}")


if __name__ == "__main__":
    main()
