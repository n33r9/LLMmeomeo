"""
Case studies of misclassified samples
For each misclassified sample, rebuild "what is really in the binary" from the exported IDA
data (full reversed JSON: every function, pseudocode, call graph) and compare it with
"what the LLM actually saw" (prompt rebuilt exactly as at run time):

  - Imports / strings by behaviour group (injection, evasion, persistence, network, ...)
  - User-defined functions with suspicious APIs in their pseudocode (+ depth, caller_count)
  - Whether each such function/API appears in the prompt of the failing configuration
  - Verdict + report excerpt for each model/configuration

Output: Revision_Stats/case_studies/<sha12>.md (+ address hints for opening in IDA)

Usage:
  python 9.case_study.py                      # default samples
  python 9.case_study.py --sha 8a003a2f 2c19a5f8
"""

import argparse
import collections
import csv
import importlib.util
import re
from pathlib import Path


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = _load("assess", "4.assess_LLMs_fewshot_ablation.py")
S = _load("stats", "5.revision_stats.py")

DATA = Path("Processed_Dike_1000_1000")
DIRS = {True: (DATA / "malware_pe_general_info", DATA / "malware_pe_reversed_info"),
        False: (DATA / "benign_pe_general_info", DATA / "benign_pe_reversed_info")}
ORIG_FS = ["full", "no_hash", "no_hash_imports", "no_hash_cfgs"]
DEFAULT_CASES = ["8a003a2f25c4", "2c19a5f8e24e", "0ef1742bf0ac", "d45240802269", "1a0ec1d0bf7d"]

# API stem (ignoring the A/W/Ex suffix) -> behaviour group
BEHAVIOUR = {
    "injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
                  "ZwUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "GetThreadContext",
                  "NtWriteVirtualMemory", "RtlCreateUserThread", "OpenProcess"],
    "evasion": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                "EtwEventWrite", "AmsiScanBuffer", "VirtualProtect", "OutputDebugString",
                "NtSetInformationThread", "GetTickCount", "QueryPerformanceCounter"],
    "persistence": ["RegSetValue", "RegCreateKey", "CreateService", "StartService",
                    "ChangeServiceConfig", "SHSetValue"],
    "network": ["InternetOpen", "InternetOpenUrl", "InternetConnect", "InternetReadFile",
                "HttpSendRequest", "HttpOpenRequest", "URLDownloadToFile", "WinHttpOpen",
                "WinHttpSendRequest", "WSAStartup", "connect", "send", "recv", "socket",
                "gethostbyname", "getaddrinfo"],
    "execution": ["CreateProcess", "ShellExecute", "WinExec", "system", "CreateProcessAsUser"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "CryptGenKey",
               "CryptImportKey", "BCryptEncrypt", "BCryptDecrypt"],
    "dynamic_loading": ["LoadLibrary", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress"],
    "privilege": ["AdjustTokenPrivileges", "LookupPrivilegeValue", "OpenProcessToken"],
    "spying": ["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState", "GetClipboardData",
               "BitBlt", "GetForegroundWindow"],
    "file_ops": ["DeleteFile", "MoveFileEx", "CopyFile", "FindFirstFile", "FindNextFile"],
}
SUSPICIOUS_STRINGS = {
    "persistence_str": re.compile(r"CurrentVersion\\\\?Run|schtasks|\\Startup\\", re.I),
    "shell_str": re.compile(r"cmd\.exe|powershell|/c |vssadmin|bcdedit|wmic", re.I),
    "url_str": re.compile(r"https?://", re.I),
    "ransom_str": re.compile(r"bitcoin|decrypt|ransom|\.onion", re.I),
}
_API_RX = {cat: re.compile(r"\b(" + "|".join(apis) + r")(?:A|W|Ex|ExA|ExW)?\b")
           for cat, apis in BEHAVIOUR.items()}


def categorize(text: str) -> dict:
    hits = {}
    for cat, rx in _API_RX.items():
        found = sorted({m.group(0) for m in rx.finditer(text)})
        if found:
            hits[cat] = found
    return hits


def resolve(prefixes, manifest):
    out = []
    for p in prefixes:
        full = [s for s in manifest if s.startswith(p.lower())]
        if len(full) != 1:
            raise SystemExit(f"[ERR] prefix {p} matches {len(full)} samples")
        out.append(full[0])
    return out


def as_bool(x):
    return str(x).lower() == "true" if not isinstance(x, bool) else x


def study(sha, sample, runs, manifest):
    g, rev = sample["general"], sample["reversed"]
    md = [f"# Case study `{sha}`", ""]
    md.append(f"- **Ground truth**: {'malware' if sample['is_malware_gt'] else 'benign'}; "
              f"valid PE: {manifest[sha]['valid_pe'] == '1'}")
    secs = g.get("sections") or []
    md.append(f"- **Size** {g.get('raw_size_bytes')} B; sections: " +
              ", ".join(f"{s.get('name')}(H={s.get('entropy')})" for s in secs))
    md.append(f"- **Packer**: {g.get('packer_name') or 'none detected'}; DLL: "
              f"{(g.get('pe_info') or {}).get('dll')}; subsystem: {(g.get('pe_info') or {}).get('subsystem')}")
    apis = [a.get("name") or "" for a in g.get("import_apis") or [] if isinstance(a, dict)]
    md.append(f"- **Imports**: {len(g.get('import_dlls') or [])} DLLs, {len(apis)} APIs: "
              f"{', '.join(g.get('import_dlls') or [])}")
    imp_cat = categorize(" ".join(apis))
    md.append("- **Import table by behaviour**: " +
              ("; ".join(f"{c}: {', '.join(v)}" for c, v in imp_cat.items()) or "none"))
    strings = g.get("strings") or []
    for name, rx in SUSPICIOUS_STRINGS.items():
        hits = [s for s in strings if rx.search(s)][:5]
        if hits:
            md.append(f"- **Strings ({name})**: " + " | ".join(f"`{h[:80]}`" for h in hits))

    # What the functions really do (from the full reversed info)
    md += ["", "## What the binary does (full IDA export)"]
    sus_funcs = []
    if rev and rev.get("functions"):
        nodes = {n["func_ea"]: n for n in (rev.get("file_call_graph") or {}).get("nodes", [])}
        for fn in rev["functions"]:
            if as_bool(fn.get("is_builtin")):
                continue
            hits = categorize(fn.get("pseudocode") or "")
            if hits:
                nd = nodes.get(fn["func_ea"], {})
                sus_funcs.append((fn, hits, nd))
        sus_funcs.sort(key=lambda t: (-len(t[1]), t[2].get("depth", 99) if t[2].get("depth", -1) >= 0 else 99))
        md.append(f"Total functions: {rev.get('total_funcs')}; user-defined functions with "
                  f"behaviour-relevant API use: {len(sus_funcs)}")
        md.append("")
        md.append("| Function | EA | depth | callers | behaviours |")
        md.append("|---|---|---|---|---|")
        for fn, hits, nd in sus_funcs[:15]:
            md.append(f"| {fn['func_name']} | {fn['func_ea']} | {nd.get('depth', '?')} | "
                      f"{nd.get('caller_count', '?')} | " +
                      "; ".join(f"{c}: {', '.join(v)}" for c, v in hits.items()) + " |")
    else:
        md.append("No reversed information (IDA timeout / no output / no functions).")

    # What the LLM sees in each configuration
    md += ["", "## What each prompt contained vs. what the models answered"]
    md.append("| Model | Config | Verdict | Sus. funcs visible | Sus. APIs visible (any part of prompt) |")
    md.append("|---|---|---|---|---|")
    all_sus_apis = sorted({a for _, h, _ in sus_funcs for v in h.values() for a in v} |
                          {a for v in imp_cat.values() for a in v})
    visible_cache = {}
    for fs in ORIG_FS:
        prompt = A.build_user_prompt(g, rev, sample["filename"], [],
                                     max_rev_chars=A.MAX_REV_CHARS, feature_set=fs)
        vis_funcs = [fn["func_name"] for fn, _, _ in sus_funcs if fn["func_name"] in prompt]
        vis_apis = [a for a in all_sus_apis if a in prompt]
        visible_cache[fs] = (vis_funcs, vis_apis, len(prompt))
    for m in ("claude", "gemini", "gpt"):
        for fs in ORIG_FS:
            rec = runs.get((m, fs), {}).get(sha)
            if not rec:
                continue
            vf, va, _ = visible_cache[fs]
            md.append(f"| {m} | {fs} | {rec['verdict']} ({rec.get('confidence')}) | "
                      f"{len(vf)}/{len(sus_funcs)} | {len(va)}/{len(all_sus_apis)} |")
    md += ["", "Prompt sizes (chars): " +
           ", ".join(f"{fs}={v[2]:,}" for fs, v in visible_cache.items())]
    hidden = sorted({fn["func_name"] for fn, _, _ in sus_funcs} - set(visible_cache["full"][0]))
    if hidden:
        md.append(f"\n**Behaviour-relevant functions cut from the `full` prompt** ({len(hidden)}): "
                  + ", ".join(hidden[:20]))

    md += ["", "## Model reports (YES verdicts only; NO verdicts have no stored rationale)"]
    for m in ("claude", "gemini", "gpt"):
        rec = runs.get((m, "full"), {}).get(sha)
        if rec and rec.get("report") and rec["verdict"] == "YES":
            md.append(f"**{m} / full**: " + rec["report"][:900].replace("\n", " "))
            md.append("")

    md += ["", "## Suggested IDA follow-up",
           "Open the `.i64` next to the reversed JSON and inspect, in order: " +
           ", ".join(f"`{fn['func_name']}` ({fn['func_ea']})" for fn, _, _ in sus_funcs[:5]) +
           ". Record the decisive behaviour and whether it was visible to the model (table above).",
           "", "## Analyst conclusion (fill in)", "- Actual behaviour:", "- Why the model failed:",
           "- Failure code (C1–C8):", ""]
    return "\n".join(md), {
        "sha": sha, "n_sus_funcs": len(sus_funcs),
        "visible_full": len(visible_cache["full"][0]), "hidden_full": len(hidden),
        "import_behaviours": ",".join(imp_cat),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sha", nargs="*", default=DEFAULT_CASES, help="SHA-256 prefixes")
    ap.add_argument("--results", default="Results_Dike_150_150")
    ap.add_argument("--manifest", default="Revision_Stats/test_manifest.csv")
    ap.add_argument("--out", default="Revision_Stats/case_studies")
    args = ap.parse_args()

    manifest = {r["sha256"]: r for r in csv.DictReader(open(args.manifest, encoding="utf-8"))}
    shas = resolve(args.sha, manifest)
    samples = {s["sha256"]: s for s in A.load_dike_samples(
        DIRS[False][0], DIRS[False][1], DIRS[True][0], DIRS[True][1], only_sha256=set(shas))}
    runs = S.load_runs(args.results)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    summary = []
    for sha in shas:
        text, info = study(sha, samples[sha], runs, manifest)
        (out / f"{sha[:12]}.md").write_text(text, encoding="utf-8")
        summary.append(info)
        print(f"[*] {sha[:12]}: sus_funcs={info['n_sus_funcs']} visible_in_full={info['visible_full']} "
              f"cut={info['hidden_full']} import_behaviours=[{info['import_behaviours']}]")
    print(f"[*] Wrote case studies to {out}/")


if __name__ == "__main__":
    main()
