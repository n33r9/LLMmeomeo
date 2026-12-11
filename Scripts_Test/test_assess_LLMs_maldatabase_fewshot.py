"""
LLM Malware Detection — Few-Shot Experiment (MalDatabase)
==========================================================
Adapted from test_assess_LLMs_Dike_fewshot.py to run on
a different malware database with the directory structure:

  pe_general_info/<family>/<[subfamily_]sha256>.general.json
  pe_reversed_info/<family>/[<subfamily>/]<sha256>_reversed.json

Main differences from the Dike flat-folder format:
  • pe_general_info  : 1 level deep (family/<file>.general.json)
                       the file name may be <sha256>.general.json
                       OR <Subfamily>_<sha256>.general.json
  • pe_reversed_info : 1 or 2 levels deep (family/<file>_reversed.json
                       OR family/<subfamily>/<file>_reversed.json)
  • Ground truth is inferred from the family directory name:
      - "AppAnyRun" folder "good" → benign
      - Directory name contains an explicit keyword or belongs to BENIGN_FAMILIES → benign
      - Everything else → malware

Experiment design:
  - Few-shot ratio: 0%, 1%, 5%, 10% of the whole dataset
  - 0%  → fully zero-shot
  - X%  → take X% of the samples as few-shot examples (stratified benign/malware),
           the rest form the test set
  - Each few-shot example holds general_info (excerpt) + the true label
  - Evaluation: Accuracy, Precision, Recall, F1, Specificity

Output:
  fewshot_results_maldatabase/
    <model>_<pct>pct_results.jsonl     ← raw per-sample results
    fewshot_summary.json               ← aggregated results
    fewshot_comparison_table.txt       ← comparison table as text
    fewshot_comparison.csv             ← comparison table as CSV

USAGE:
  python test_assess_LLMs_maldatabase_fewshot.py \\
      --api-key YOUR_KEY \\
      --general-dir  pe_general_info \\
      --reversed-dir pe_reversed_info \\
      --shot-pcts 0 1 5 10 \\
      --models gpt claude gemini \\
      --seed 42

  # Run a single model, without reversed info:
  python test_assess_LLMs_maldatabase_fewshot.py \\
      --api-key KEY \\
      --general-dir pe_general_info \\
      --shot-pcts 0 5 \\
      --models claude
"""

import json
import math
import time
import random
import argparse
import re
import csv
import copy
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional
import urllib.request
import urllib.error


# ════════════════════════════════════════════════════
# CONFIG
# ════════════════════════════════════════════════════

# API_BASE = "https://api.orimise.com/v1/chat/completions"
API_BASE = "https://ckey.vn/api/profile?key=[key]"

MODELS = {
    "gpt":    "gpt-5.5",
    "claude": "claude-opus-4-7",
    "gemini": "gemini-3.5-flash",
}

# Character limit for reversed info in the prompt
MAX_REV_CHARS = 60_000
# Character limit for the general_info of one few-shot example in the prompt
MAX_GENERAL_PER_FEWSHOT = 3_000
# Maximum number of few-shot examples (even if the % works out higher)
MAX_FEWSHOT_EXAMPLES = 20

DEFAULT_SHOT_PCTS = [0, 1, 5, 10]

# ─── Ground-truth inference ───────────────────────────────────────────────────
# Family/subfolder names treated as BENIGN (case-insensitive substring match)
BENIGN_FAMILY_KEYWORDS = {"good", "benign", "clean", "legitimate", "safe"}

# Regex matching a sha256 hex string (64 characters)
SHA256_RE = re.compile(r"([0-9a-fA-F]{64})")


# ════════════════════════════════════════════════════
# GROUND-TRUTH HELPER
# ════════════════════════════════════════════════════

def _infer_ground_truth(family: str, subfamily: Optional[str]) -> Optional[bool]:
    """
    Infer ground truth from the directory names:
      • If family or subfamily contains a benign keyword → False (benign)
      • If family is "AppAnyRun" and subfamily is "good" → False
      • Everything else → True (malware)
    Returns None if it cannot be determined.
    """
    combined = (family + "/" + (subfamily or "")).lower()
    for kw in BENIGN_FAMILY_KEYWORDS:
        if kw in combined:
            return False
    # AppAnyRun/good pattern
    if family.lower() == "appanyrun" and subfamily and subfamily.lower() == "good":
        return False
    # Any family with a clearly malicious name → True
    return True


# ════════════════════════════════════════════════════
# REVERSED INFO TRUNCATOR
# ════════════════════════════════════════════════════

def truncate_reversed_info(rev: dict, max_chars: int = MAX_REV_CHARS) -> dict:
    """Shrink the reversed JSON to ≤ max_chars characters."""
    MAX_PSEUDO_PER_FUNC = 800
    MAX_FUNCS_KEPT      = 40

    rev = copy.deepcopy(rev)

    funcs: list = rev.get("functions", [])
    if not funcs:
        serialized = json.dumps(rev, ensure_ascii=False)
        if len(serialized) <= max_chars:
            return rev
        cg    = rev.get("file_call_graph", {})
        nodes = cg.get("nodes", [])
        while nodes and len(json.dumps(rev, ensure_ascii=False)) > max_chars:
            nodes = nodes[:max(1, len(nodes) // 2)]
            cg["nodes"] = nodes
        return rev

    # Remove asm + cfg to reduce size; trim the pseudocode
    for fn in funcs:
        fn.pop("asm", None)
        fn.pop("cfg", None)
        pc = fn.get("pseudocode") or ""
        if len(pc) > MAX_PSEUDO_PER_FUNC:
            fn["pseudocode"] = pc[:MAX_PSEUDO_PER_FUNC] + "...[truncated]"

    if len(json.dumps(rev, ensure_ascii=False)) <= max_chars:
        return rev

    cg_nodes = {n["id"]: n for n in rev.get("file_call_graph", {}).get("nodes", [])}

    def _score(fn: dict) -> tuple:
        caller_count = 0
        for nd in cg_nodes.values():
            if nd.get("func_ea") == fn.get("func_ea"):
                caller_count = nd.get("caller_count", 0)
                break
        return (
            1 if fn.get("is_entrypoint", False) else 0,
            0 if fn.get("is_builtin", True) else 1,
            caller_count,
            fn.get("func_size", 0),
        )

    funcs_sorted = sorted(funcs, key=_score, reverse=True)
    kept_funcs   = funcs_sorted[:MAX_FUNCS_KEPT]
    rev["functions"] = kept_funcs

    kept_eas = {fn.get("func_ea") for fn in kept_funcs}
    cg = rev.get("file_call_graph", {})
    if "nodes" in cg:
        cg["nodes"] = [n for n in cg["nodes"] if n.get("func_ea") in kept_eas]
    rev["total_funcs_original"] = rev.get("total_funcs", len(funcs))
    rev["total_funcs"]          = len(kept_funcs)
    rev["truncated"]            = True

    if len(json.dumps(rev, ensure_ascii=False)) > max_chars:
        for fn in rev["functions"]:
            pc = fn.get("pseudocode") or ""
            if len(pc) > 300:
                fn["pseudocode"] = pc[:300] + "...[truncated]"

    while len(json.dumps(rev, ensure_ascii=False)) > max_chars and rev["functions"]:
        new_count = max(0, len(rev["functions"]) * 3 // 4)
        if new_count == len(rev["functions"]):
            break
        rev["functions"] = rev["functions"][:new_count]
        rev["total_funcs"] = len(rev["functions"])

    if len(json.dumps(rev, ensure_ascii=False)) > max_chars:
        return {
            "file_name":            rev.get("file_name"),
            "sha256":               rev.get("sha256"),
            "total_funcs_original": rev.get("total_funcs_original"),
            "note":                 "Reversed info too large; only function names retained.",
            "function_names":       [fn.get("func_name") for fn in rev["functions"][:30]],
        }

    return rev


# ════════════════════════════════════════════════════
# DATASET LOADER  (maldatabase structure)
# ════════════════════════════════════════════════════

def _build_reversed_index(reversed_dir: Path) -> dict:
    """
    Build an index: sha256 (lower) → Path of *_reversed.json.
    Supports both the 1-level structure (family/<sha256>_reversed.json)
    and the 2-level one (family/subfamily/<sha256>_reversed.json).
    """
    index = {}
    for rpath in reversed_dir.rglob("*_reversed.json"):
        m = SHA256_RE.search(rpath.stem.replace("_reversed", ""))
        if m:
            sha256 = m.group(1).lower()
            index[sha256] = rpath
    print(f"  [*] Reversed index: {len(index)} files found in {reversed_dir}")
    return index


def _extract_sha256_from_general(general: dict, gpath: Path) -> Optional[str]:
    """
    Get the sha256 from the JSON content (hashes.sha256) or from the file name.
    The JSON is preferred because it is more reliable.
    """
    sha256_from_json = (
        general.get("hashes", {}).get("sha256")
        or general.get("sha256")
    )
    if sha256_from_json and len(sha256_from_json) == 64:
        return sha256_from_json.lower()

    # Fallback: look for 64 hex characters in the file name
    m = SHA256_RE.search(gpath.stem)
    if m:
        return m.group(1).lower()

    return None   # e.g. Kraken_2.0.7.general.json → no sha256


def load_maldatabase_samples(
    general_dir:  Path,
    reversed_dir: Optional[Path],
) -> list[dict]:
    """
    Load all samples from the maldatabase structure.

    pe_general_info/<family>/<[subfamily_]sha256>.general.json
    pe_reversed_info/<family>/[<subfamily>/]<sha256>_reversed.json

    Returns list[dict] with the fields:
      sha256, family, subfamily, filename, is_malware_gt, general, reversed
    """
    # Build the reversed index once
    rev_index: dict = {}
    if reversed_dir and reversed_dir.exists():
        rev_index = _build_reversed_index(reversed_dir)

    samples = []
    skipped = 0

    for gpath in sorted(general_dir.rglob("*.general.json")):
        # ── Determine the family (and subfamily, if any) ───────────────────
        try:
            rel_parts = gpath.relative_to(general_dir).parts
        except ValueError:
            continue

        if len(rel_parts) < 2:
            continue  # file sits directly at the root → skip

        family    = rel_parts[0]
        # An extra directory level is the subfamily
        subfamily = rel_parts[1] if len(rel_parts) > 2 else None

        # ── Read the JSON ──────────────────────────────────────────────────
        try:
            general = json.loads(gpath.read_text(encoding="utf-8"))
        except Exception as e:
            print(f"  [WARN] Cannot read {gpath.name}: {e}")
            skipped += 1
            continue

        # ── sha256 ─────────────────────────────────────────────────────────
        sha256 = _extract_sha256_from_general(general, gpath)
        if sha256 is None:
            # No sha256 → use the file name as the key (e.g. Kraken_2.0.7)
            sha256 = gpath.stem.replace(".general", "")

        # ── Derive the subfamily from the file name if still missing ──────
        # e.g. Backdoor/AnsycRAT_<sha256>.general.json → subfamily = "AnsycRAT"
        if subfamily is None:
            stem_noext = gpath.stem.replace(".general", "")
            m = SHA256_RE.search(stem_noext)
            if m and m.start() > 0:
                prefix = stem_noext[:m.start()].rstrip("_")
                if prefix:
                    subfamily = prefix

        # ── Ground truth ───────────────────────────────────────────────────
        is_malware_gt = _infer_ground_truth(family, subfamily)

        # ── Reversed data ──────────────────────────────────────────────────
        reversed_data = None
        if sha256 in rev_index:
            try:
                reversed_data = json.loads(rev_index[sha256].read_text(encoding="utf-8"))
            except Exception:
                pass

        samples.append({
            "sha256":        sha256,
            "family":        family,
            "subfamily":     subfamily,
            "filename":      gpath.name,
            "is_malware_gt": is_malware_gt,
            "general":       general,
            "reversed":      reversed_data,
        })

    n_mal = sum(1 for s in samples if s["is_malware_gt"] is True)
    n_ben = sum(1 for s in samples if s["is_malware_gt"] is False)
    n_unk = sum(1 for s in samples if s["is_malware_gt"] is None)
    print(f"  [*] Loaded {len(samples)} samples: "
          f"{n_mal} malware, {n_ben} benign, {n_unk} unknown GT"
          + (f"  ({skipped} skipped)" if skipped else ""))

    return samples


# ════════════════════════════════════════════════════
# STRATIFIED TRAIN / TEST SPLIT
# ════════════════════════════════════════════════════

def stratified_split(
    samples:  list[dict],
    shot_pct: float,
    seed:     int = 42,
) -> tuple[list[dict], list[dict]]:
    """
    Split the dataset into (few_shot_set, test_set) at a ratio of shot_pct%.
    Stratified: the benign/malware ratio is preserved in both splits.
    Returns (few_shot_samples, test_samples).
    If shot_pct == 0 → few_shot=[], test=everything.
    Samples with GT=None always go to the test_set (never used as few-shot).
    """
    if shot_pct == 0:
        return [], list(samples)

    rng = random.Random(seed)

    malware_samples = [s for s in samples if s["is_malware_gt"] is True]
    benign_samples  = [s for s in samples if s["is_malware_gt"] is False]
    other_samples   = [s for s in samples if s["is_malware_gt"] is None]

    def _take(lst: list, pct: float) -> tuple[list, list]:
        n_take = max(1, math.ceil(len(lst) * pct / 100))
        n_take = min(n_take, len(lst))
        shuffled = list(lst)
        rng.shuffle(shuffled)
        return shuffled[:n_take], shuffled[n_take:]

    mal_shot, mal_test = _take(malware_samples, shot_pct)
    ben_shot, ben_test = _take(benign_samples,  shot_pct)

    few_shot = mal_shot + ben_shot
    test_set = mal_test + ben_test + other_samples

    # Cap the few-shot examples so the prompt does not get too long
    if len(few_shot) > MAX_FEWSHOT_EXAMPLES:
        n_mal  = sum(1 for s in few_shot if s["is_malware_gt"] is True)
        n_ben  = sum(1 for s in few_shot if s["is_malware_gt"] is False)
        ratio  = n_mal / max(1, n_mal + n_ben)
        keep_mal = max(1, round(MAX_FEWSHOT_EXAMPLES * ratio))
        keep_ben = MAX_FEWSHOT_EXAMPLES - keep_mal
        rng.shuffle(few_shot)
        few_shot = (
            [s for s in few_shot if s["is_malware_gt"] is True][:keep_mal] +
            [s for s in few_shot if s["is_malware_gt"] is False][:keep_ben]
        )

    rng.shuffle(few_shot)
    return few_shot, test_set


# ════════════════════════════════════════════════════
# PROMPT BUILDER
# ════════════════════════════════════════════════════

SYSTEM_PROMPT = """You are an expert malware analyst with 10+ years of experience in reverse engineering,
threat intelligence, and incident response. You analyze PE binaries to determine if they are malicious."""


def _format_fewshot_example(sample: dict, idx: int) -> str:
    """
    Turn 1 sample with ground truth into a few-shot example string for the prompt.
    Uses only general_info (shortened) + the true verdict.
    """
    is_mal    = sample["is_malware_gt"]
    label_str = "Malware" if is_mal else "Benign"

    # Pull extra info from family/subfamily to make the example clearer
    family_info = sample["family"]
    if sample.get("subfamily"):
        family_info += f" / {sample['subfamily']}"

    # Trim general_info to keep the prompt from getting too long
    general_str = json.dumps(sample["general"], indent=2, ensure_ascii=False)
    if len(general_str) > MAX_GENERAL_PER_FEWSHOT:
        g = sample["general"]
        # Drop the large strings array, keep the important fields
        trimmed = {
            "file_name":   g.get("file_name"),
            "hashes":      g.get("hashes"),
            "file_type":   g.get("file_type"),
            "is_packed":   g.get("is_packed"),
            "packer_name": g.get("packer_name"),
            "pe_info":     g.get("pe_info"),
            "sections":    (g.get("sections") or [])[:5],
            "import_dlls": (g.get("import_dlls") or [])[:20],
            "import_apis": (g.get("import_apis") or [])[:15],
            "strings_count": g.get("strings_count"),
            "strings":     (g.get("strings") or [])[:20],
        }
        general_str = json.dumps(trimmed, indent=2, ensure_ascii=False)
        if len(general_str) > MAX_GENERAL_PER_FEWSHOT:
            general_str = general_str[:MAX_GENERAL_PER_FEWSHOT] + "\n  ...}"

    return f"""### Example {idx} — {label_str} ({family_info})
File: {sample["filename"]}
Static analysis (excerpt):
```json
{general_str}
```
VERDICT: {"YES" if is_mal else "NO"}
CONFIDENCE: {"95%" if is_mal else "90%"}
"""


def build_fewshot_block(few_shot_samples: list[dict]) -> str:
    """Build the few-shot examples part of the prompt."""
    if not few_shot_samples:
        return ""

    n_mal = sum(1 for s in few_shot_samples if s["is_malware_gt"] is True)
    n_ben = sum(1 for s in few_shot_samples if s["is_malware_gt"] is False)

    header = (
        f"## Few-shot examples ({len(few_shot_samples)} samples: "
        f"{n_mal} malware, {n_ben} benign — do NOT analyze these, use as reference only):\n\n"
    )
    examples = "\n---\n".join(
        _format_fewshot_example(s, i + 1)
        for i, s in enumerate(few_shot_samples)
    )
    return header + examples + "\n---\n"


def build_user_prompt(
    general_info:     dict,
    reversed_info:    Optional[dict],
    filename:         str,
    family:           str,
    few_shot_samples: list[dict],
    max_rev_chars:    int = MAX_REV_CHARS,
) -> str:
    """Build the prompt with a dynamic few-shot block."""

    fewshot_block = build_fewshot_block(few_shot_samples)
    general_str   = json.dumps(general_info, indent=2, ensure_ascii=False)

    reversed_section = ""
    if reversed_info:
        rev_trimmed = truncate_reversed_info(reversed_info, max_chars=max_rev_chars)
        rev_str     = json.dumps(rev_trimmed, indent=2, ensure_ascii=False)
        was_trunc   = rev_trimmed.get("truncated") or rev_trimmed.get("note")
        trunc_note  = "  *(truncated)*" if was_trunc else ""
        reversed_section = f"""
## Part 2: Reversed Information (IDA Pro analysis){trunc_note}
```json
{rev_str}
```
"""

    prompt = f"""{fewshot_block}
---

## Your Task

You are given analysis data for a PE file: **{filename}**

### Part 1: General Information (static analysis)
```json
{general_str}
```
{reversed_section}

---

## Instructions

**Step 1 — Verdict**: Based on the data above, is this file malware?
Answer with exactly one of:
- `VERDICT: YES` — if it is malware
- `VERDICT: NO` — if it is benign/legitimate software

**Step 2 — Confidence**: Rate your confidence from 0-100%.
Format: `CONFIDENCE: <number>%`

**Step 3 — Report** (only if VERDICT is YES):
Write a brief malware behavior report using this structure:
- **Type**: (e.g., Ransomware / Stealer / RAT / Downloader / Backdoor / Worm)
- **Behaviour**: What does this malware do? (key actions)
- **Persistence**: How does it maintain persistence?
- **Evasion**: Anti-analysis / anti-VM techniques observed
- **Indicators**: Suspicious strings, IPs, domains, registry keys, file paths

If VERDICT is NO, write: `REPORT: Not applicable (benign file)`
"""
    return prompt


# ════════════════════════════════════════════════════
# API CALLER
# ════════════════════════════════════════════════════

def call_llm(model_id: str, user_prompt: str, api_key: str,
             max_retries: int = 3, retry_delay: float = 5.0) -> dict:
    payload = json.dumps({
        "model":       model_id,
        "messages":    [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": user_prompt},
        ],
        "temperature": 0.1,
        "max_tokens":  1500,
    }).encode("utf-8")

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type":  "application/json",
    }

    last_error = None
    for attempt in range(max_retries):
        try:
            req = urllib.request.Request(API_BASE, data=payload, headers=headers, method="POST")
            t0  = time.time()
            with urllib.request.urlopen(req, timeout=120) as resp:
                latency = time.time() - t0
                body    = json.loads(resp.read().decode("utf-8"))

            raw_text = body["choices"][0]["message"]["content"]
            usage    = body.get("usage", {})
            return {
                "raw_response": raw_text,
                **parse_response(raw_text),
                "tokens_in":  usage.get("prompt_tokens", 0),
                "tokens_out": usage.get("completion_tokens", 0),
                "latency_s":  round(latency, 2),
                "error":      None,
            }

        except urllib.error.HTTPError as e:
            last_error = f"HTTP {e.code}: {e.read().decode('utf-8', errors='replace')[:300]}"
            if e.code in (429, 503):
                wait = retry_delay * (attempt + 1)
                print(f"    [retry {attempt+1}/{max_retries}] rate-limit, wait {wait}s...")
                time.sleep(wait)
            else:
                break
        except Exception as e:
            last_error = str(e)
            time.sleep(retry_delay)

    return {
        "raw_response": "",
        "verdict":      "ERROR",
        "confidence":   0.0,
        "report":       "",
        "tokens_in":    0,
        "tokens_out":   0,
        "latency_s":    0.0,
        "error":        last_error,
    }


def parse_response(text: str) -> dict:
    verdict    = "UNKNOWN"
    confidence = 0.5
    report     = ""

    m = re.search(r"VERDICT\s*:\s*(YES|NO)", text, re.IGNORECASE)
    if m:
        verdict = m.group(1).upper()

    m = re.search(r"CONFIDENCE\s*:\s*(\d+(?:\.\d+)?)\s*%?", text, re.IGNORECASE)
    if m:
        confidence = min(max(float(m.group(1)) / 100.0, 0.0), 1.0)

    m = re.search(r"(?:REPORT\s*:\s*|(?=\*\*Type\*\*))(.*)", text, re.DOTALL | re.IGNORECASE)
    if m:
        report = m.group(1).strip()
    else:
        parts  = re.split(r"VERDICT\s*:.*?\n", text, maxsplit=1, flags=re.IGNORECASE)
        report = parts[-1].strip() if len(parts) > 1 else text.strip()

    return {"verdict": verdict, "confidence": confidence, "report": report}


# ════════════════════════════════════════════════════
# METRICS
# ════════════════════════════════════════════════════

def compute_metrics(results: list[dict]) -> dict:
    """Compute the full metrics (confusion matrix + classification if GT is available)."""
    error_cnt = yes_cnt = no_cnt = report_ok = 0
    total_conf = total_lat = 0.0
    n_valid    = 0
    tp = fp = tn = fn = 0
    has_gt = False

    for r in results:
        verdict = r["verdict"]
        conf    = r.get("confidence", 0.0)
        gt      = r.get("is_malware_gt")

        if verdict == "ERROR":
            error_cnt += 1
            continue

        n_valid    += 1
        total_conf += conf
        total_lat  += r.get("latency_s", 0.0)

        if verdict == "YES":
            yes_cnt += 1
            if r.get("report") and "not applicable" not in r["report"].lower():
                report_ok += 1
        elif verdict == "NO":
            no_cnt += 1

        if gt is not None:
            has_gt   = True
            pred_mal = (verdict == "YES")
            if gt and pred_mal:       tp += 1
            elif gt and not pred_mal: fn += 1
            elif not gt and pred_mal: fp += 1
            else:                     tn += 1

    total       = len(results)
    avg_conf    = total_conf / n_valid if n_valid > 0 else 0.0
    avg_lat     = total_lat  / n_valid if n_valid > 0 else 0.0
    report_rate = report_ok  / yes_cnt if yes_cnt > 0 else 0.0

    metrics = {
        "total":            total,
        "valid_calls":      n_valid,
        "errors":           error_cnt,
        "error_rate":       round(error_cnt / total, 4) if total > 0 else 0.0,
        "verdict_yes":      yes_cnt,
        "verdict_no":       no_cnt,
        "verdict_yes_rate": round(yes_cnt / n_valid, 4) if n_valid > 0 else 0.0,
        "verdict_no_rate":  round(no_cnt  / n_valid, 4) if n_valid > 0 else 0.0,
        "report_ok":        report_ok,
        "report_rate":      round(report_rate, 4),
        "avg_confidence":   round(avg_conf, 4),
        "avg_latency_s":    round(avg_lat, 2),
        "has_ground_truth": has_gt,
    }

    if has_gt:
        accuracy    = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0.0
        precision   = tp / (tp + fp)   if (tp + fp) > 0 else 0.0
        recall      = tp / (tp + fn)   if (tp + fn) > 0 else 0.0
        f1          = (2 * precision * recall / (precision + recall)
                       if (precision + recall) > 0 else 0.0)
        specificity = tn / (tn + fp)   if (tn + fp) > 0 else 0.0

        metrics.update({
            "confusion":   {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
            "accuracy":    round(accuracy,    4),
            "precision":   round(precision,   4),
            "recall":      round(recall,      4),
            "f1_score":    round(f1,          4),
            "specificity": round(specificity, 4),
        })

    return metrics


# ════════════════════════════════════════════════════
# RUNNER — a single run (1 model × 1 shot_pct)
# ════════════════════════════════════════════════════

def run_one_experiment(
    model_key:        str,
    model_id:         str,
    shot_pct:         int,
    few_shot_samples: list[dict],
    test_samples:     list[dict],
    api_key:          str,
    output_dir:       Path,
    delay_between:    float = 1.0,
    max_rev_chars:    int   = MAX_REV_CHARS,
) -> list[dict]:
    """
    Run the evaluation for 1 (model, shot_pct).
    Supports resume: reads earlier results from the JSONL if present.
    Returns list[record] (all test-set results).
    """
    tag          = f"{model_key}_{shot_pct}pct"
    results_file = output_dir / f"{tag}_results.jsonl"
    model_results: list[dict] = []

    # Resume
    done_sha256: set = set()
    if results_file.exists():
        for line in results_file.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(line)
                done_sha256.add(r["sha256"])
                model_results.append(r)
            except Exception:
                pass
        if done_sha256:
            print(f"  [resume] {len(done_sha256)} samples already done")

    n_fs  = len(few_shot_samples)
    n_mal = sum(1 for s in few_shot_samples if s["is_malware_gt"] is True)
    n_ben = n_fs - n_mal
    print(f"  Few-shot: {n_fs} examples  ({n_mal} malware, {n_ben} benign)")
    print(f"  Test set: {len(test_samples)} samples")

    with open(results_file, "a", encoding="utf-8") as fout:
        for i, sample in enumerate(test_samples):
            sha256 = sample["sha256"]
            if sha256 in done_sha256:
                continue

            gt_tag = ("M" if sample["is_malware_gt"] is True
                      else "B" if sample["is_malware_gt"] is False
                      else "?")
            # Show family/subfamily to make progress easier to follow
            family_tag = sample["family"]
            if sample.get("subfamily"):
                family_tag += f"/{sample['subfamily']}"

            print(f"    [{i+1:>3}/{len(test_samples)}] [{gt_tag}] "
                  f"{family_tag}/{sample['filename'][:40]}",
                  end="  ", flush=True)

            user_prompt = build_user_prompt(
                general_info     = sample["general"],
                reversed_info    = sample["reversed"],
                filename         = sample["filename"],
                family           = sample["family"],
                few_shot_samples = few_shot_samples,
                max_rev_chars    = max_rev_chars,
            )

            resp = call_llm(model_id, user_prompt, api_key)

            record = {
                "sha256":        sha256,
                "family":        sample["family"],
                "subfamily":     sample.get("subfamily"),
                "filename":      sample["filename"],
                "is_malware_gt": sample["is_malware_gt"],
                "model":         model_id,
                "shot_pct":      shot_pct,
                "n_fewshot":     n_fs,
                "verdict":       resp["verdict"],
                "confidence":    resp["confidence"],
                "report":        resp["report"],
                "tokens_in":     resp["tokens_in"],
                "tokens_out":    resp["tokens_out"],
                "latency_s":     resp["latency_s"],
                "error":         resp["error"],
                "timestamp":     datetime.now(timezone.utc).isoformat(),
            }

            model_results.append(record)
            fout.write(json.dumps(record, ensure_ascii=False) + "\n")
            fout.flush()

            icon = "✓" if resp["verdict"] != "ERROR" else "✗"
            correct_tag = ""
            if sample["is_malware_gt"] is not None and resp["verdict"] in ("YES", "NO"):
                pred_mal    = resp["verdict"] == "YES"
                correct_tag = " ✅" if pred_mal == sample["is_malware_gt"] else " ❌"

            print(f"{icon} verdict={resp['verdict']}{correct_tag}  "
                  f"conf={resp['confidence']:.0%}  lat={resp['latency_s']}s"
                  + (f"  ERR={resp['error'][:50]}" if resp["error"] else ""))

            time.sleep(delay_between)

    return model_results


# ════════════════════════════════════════════════════
# COMPARISON TABLE BUILDERS
# ════════════════════════════════════════════════════

METRIC_COLS = [
    ("accuracy",    "Acc"),
    ("precision",   "Prec"),
    ("recall",      "Recall"),
    ("f1_score",    "F1"),
    ("specificity", "Spec"),
    ("avg_confidence", "Conf"),
    ("avg_latency_s",  "Lat(s)"),
    ("error_rate",     "ErrRate"),
]


def _row_values(metrics: dict) -> list[str]:
    row = []
    for key, _ in METRIC_COLS:
        val = metrics.get(key)
        if val is None:
            row.append("N/A")
        elif key == "avg_latency_s":
            row.append(f"{val:.1f}")
        else:
            row.append(f"{val:.1%}" if isinstance(val, float) else str(val))
    return row


def build_comparison_table(
    all_results: dict,
    shot_pcts:   list[int],
) -> tuple[str, list[list[str]]]:
    col_headers = ["Model", "Shot%", "N_test"] + [label for _, label in METRIC_COLS]
    divider     = "-" * (14 + 8 + 8 + 9 * len(METRIC_COLS))

    lines = [
        "=" * len(divider),
        "  FEW-SHOT EXPERIMENT COMPARISON TABLE  (MalDatabase)",
        "=" * len(divider),
        "  " + "  ".join(f"{h:>9}" for h in col_headers),
        "  " + divider,
    ]
    csv_rows = [col_headers]

    for model_key, pct_dict in all_results.items():
        model_id = MODELS.get(model_key, model_key)
        for pct in sorted(shot_pcts):
            entry   = pct_dict.get(pct, {})
            metrics = entry.get("metrics", {})
            n_test  = metrics.get("total", "N/A")

            row_vals = _row_values(metrics)
            row_str  = (f"  {model_id:<20}  {pct:>5}%  {str(n_test):>6}  " +
                        "  ".join(f"{v:>9}" for v in row_vals))
            lines.append(row_str)
            csv_rows.append([model_id, f"{pct}%", str(n_test)] + row_vals)

        lines.append("  " + divider)

    lines += [
        "",
        "  Column legend:",
        "  Shot%   = % dataset used as few-shot examples (0% = zero-shot)",
        "  N_test  = number of samples in the test set",
        "  Acc     = Accuracy       = (TP+TN)/(TP+TN+FP+FN)",
        "  Prec    = Precision      = TP/(TP+FP)",
        "  Recall  = Recall/TPR     = TP/(TP+FN) — malware detection rate",
        "  F1      = F1 Score       = 2*Prec*Recall/(Prec+Recall)",
        "  Spec    = Specificity    = TN/(TN+FP) — benign detection rate",
        "  Conf    = Avg confidence score",
        "  Lat(s)  = Avg API latency (seconds)",
        "  ErrRate = API error rate",
        "=" * len(divider),
    ]

    return "\n".join(lines), csv_rows


def print_compact_table(all_results: dict, shot_pcts: list[int]):
    print(f"\n{'═'*70}")
    print("  RESULTS SUMMARY  (MalDatabase)")
    print(f"{'═'*70}")

    for metric_key, metric_label in [
        ("accuracy", "Accuracy"), ("f1_score", "F1 Score"), ("recall", "Recall (TPR)")
    ]:
        header = f"  {metric_label:<15}" + "".join(f"  {p:>5}%" for p in sorted(shot_pcts))
        print(f"\n{header}")
        print("  " + "-" * (15 + 8 * len(shot_pcts)))
        for model_key, pct_dict in all_results.items():
            model_id = MODELS.get(model_key, model_key)
            row = f"  {model_id:<22}"
            for pct in sorted(shot_pcts):
                val = pct_dict.get(pct, {}).get("metrics", {}).get(metric_key)
                row += f"  {val:.1%}" if isinstance(val, float) else f"  {'N/A':>5}"
            print(row)


# ════════════════════════════════════════════════════
# MAIN EXPERIMENT LOOP
# ════════════════════════════════════════════════════

def run_fewshot_experiment(
    api_key:       str,
    all_samples:   list[dict],
    shot_pcts:     list[int],
    output_dir:    Path,
    delay_between: float = 1.0,
    max_rev_chars: int   = MAX_REV_CHARS,
    seed:          int   = 42,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    n_mal = sum(1 for s in all_samples if s["is_malware_gt"] is True)
    n_ben = sum(1 for s in all_samples if s["is_malware_gt"] is False)
    n_unk = sum(1 for s in all_samples if s["is_malware_gt"] is None)
    print(f"\n[*] Dataset: {len(all_samples)} total  "
          f"({n_mal} malware, {n_ben} benign, {n_unk} unknown GT)")
    print(f"[*] Models : {', '.join(MODELS.values())}")
    print(f"[*] Shot%%  : {shot_pcts}")
    print(f"[*] Seed   : {seed}\n")

    all_results: dict = {k: {} for k in MODELS}

    for model_key, model_id in MODELS.items():
        print(f"\n{'═'*65}")
        print(f"[MODEL] {model_id}")
        print(f"{'═'*65}")

        for pct in sorted(shot_pcts):
            print(f"\n  ── Shot {pct}% ──────────────────────────────────────")
            few_shot, test_set = stratified_split(all_samples, pct, seed=seed)

            results = run_one_experiment(
                model_key        = model_key,
                model_id         = model_id,
                shot_pct         = pct,
                few_shot_samples = few_shot,
                test_samples     = test_set,
                api_key          = api_key,
                output_dir       = output_dir,
                delay_between    = delay_between,
                max_rev_chars    = max_rev_chars,
            )

            metrics = compute_metrics(results)
            all_results[model_key][pct] = {
                "metrics":        metrics,
                "n_fewshot":      len(few_shot),
                "n_test":         len(test_set),
                "fewshot_sha256s": [s["sha256"] for s in few_shot],
            }

            _print_inline_metrics(model_id, pct, len(few_shot), metrics)

    # ── Save the summary JSON ────────────────────────────
    summary = {
        "experiment":    "few_shot_comparison_maldatabase",
        "assessed_at":   datetime.now(timezone.utc).isoformat(),
        "total_samples": len(all_samples),
        "gt_counts":     {"malware": n_mal, "benign": n_ben, "unknown": n_unk},
        "shot_pcts":     sorted(shot_pcts),
        "seed":          seed,
        "models":        {
            k: {str(pct): v for pct, v in pct_dict.items()}
            for k, pct_dict in all_results.items()
        },
    }
    summary_path = output_dir / "fewshot_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    # ── Build & save comparison table ────────────────────
    txt_table, csv_rows = build_comparison_table(all_results, sorted(shot_pcts))
    table_path = output_dir / "fewshot_comparison_table.txt"
    table_path.write_text(txt_table, encoding="utf-8")

    csv_path = output_dir / "fewshot_comparison.csv"
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        csv.writer(f).writerows(csv_rows)

    # ── Print compact summary ─────────────────────────────
    print_compact_table(all_results, sorted(shot_pcts))

    print(f"\n{'═'*65}")
    print(f"[+] Summary JSON    → {summary_path}")
    print(f"[+] Comparison txt  → {table_path}")
    print(f"[+] Comparison CSV  → {csv_path}")
    print(f"[+] Raw JSONL       → {output_dir}/<model>_<pct>pct_results.jsonl")


def _print_inline_metrics(model_id: str, pct: int, n_fs: int, m: dict):
    print(f"    Results for {model_id} @ {pct}% few-shot  (n_fewshot={n_fs}):")
    print(f"      Total={m['total']}  valid={m['valid_calls']}  errors={m['errors']}")
    print(f"      YES={m['verdict_yes']}  NO={m['verdict_no']}  "
          f"YES%={m['verdict_yes_rate']:.1%}")
    if m.get("has_ground_truth"):
        c = m["confusion"]
        print(f"      Acc={m['accuracy']:.1%}  Prec={m['precision']:.1%}  "
              f"Recall={m['recall']:.1%}  F1={m['f1_score']:.1%}  "
              f"Spec={m['specificity']:.1%}")
        print(f"      Confusion: TP={c['TP']} FP={c['FP']} TN={c['TN']} FN={c['FN']}")
    print(f"      AvgConf={m['avg_confidence']:.1%}  AvgLat={m['avg_latency_s']:.1f}s")


# ════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Few-shot experiment on MalDatabase "
            "(pe_general_info / pe_reversed_info structure)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run all 3 models with reversed info:
  python test_assess_LLMs_maldatabase_fewshot.py \\
      --api-key YOUR_KEY \\
      --general-dir  pe_general_info \\
      --reversed-dir pe_reversed_info \\
      --shot-pcts 0 1 5 10

  # Run only claude, without reversed info:
  python test_assess_LLMs_maldatabase_fewshot.py \\
      --api-key KEY \\
      --general-dir pe_general_info \\
      --shot-pcts 0 5 \\
      --models claude

  # Limit to 50 samples for a quick test:
  python test_assess_LLMs_maldatabase_fewshot.py \\
      --api-key KEY \\
      --general-dir pe_general_info \\
      --shot-pcts 0 \\
      --models gpt \\
      --limit 50
        """
    )

    parser.add_argument("--api-key", required=True,
                        help="API key for orimise.com")
    parser.add_argument("--general-dir", default="pe_general_info",
                        help="Root directory of pe_general_info (default: pe_general_info)")
    parser.add_argument("--reversed-dir", default=None,
                        help="Root directory of pe_reversed_info (optional)")

    exp = parser.add_argument_group("Experiment parameters")
    exp.add_argument("--shot-pcts", nargs="+", type=int, default=DEFAULT_SHOT_PCTS,
                     metavar="PCT",
                     help=f"List of few-shot ratios (%%) (default: {DEFAULT_SHOT_PCTS})")
    exp.add_argument("--seed", type=int, default=42,
                     help="Random seed for the stratified split (default: 42)")
    exp.add_argument("--models", nargs="*",
                     help="Models to run: gpt claude gemini (default: all 3)")
    exp.add_argument("--max-rev-chars", type=int, default=MAX_REV_CHARS,
                     help=f"Character limit for reversed info in the prompt "
                          f"(default: {MAX_REV_CHARS:,})")
    exp.add_argument("--limit", type=int, default=None,
                     help="Limit on the total number of samples (for a quick test)")

    parser.add_argument("--output",  default="fewshot_results_maldatabase",
                        help="Output directory for results (default: fewshot_results_maldatabase)")
    parser.add_argument("--delay",   type=float, default=1.0,
                        help="Delay between API calls (seconds, default: 1.0)")

    args = parser.parse_args()

    # Filter models
    global MODELS
    if args.models:
        MODELS = {k: v for k, v in MODELS.items() if k in args.models}
        if not MODELS:
            print(f"[ERR] No model found among: {args.models}")
            return

    # Validate shot_pcts
    for pct in args.shot_pcts:
        if not (0 <= pct <= 50):
            print(f"[ERR] shot_pct must be within 0–50, got: {pct}")
            return

    general_dir  = Path(args.general_dir)
    reversed_dir = Path(args.reversed_dir) if args.reversed_dir else None

    if not general_dir.exists():
        print(f"[ERR] general-dir does not exist: {general_dir}")
        return

    print("\n[*] Loading MalDatabase samples...")
    all_samples = load_maldatabase_samples(general_dir, reversed_dir)

    if not all_samples:
        print("[ERR] No samples found.")
        return

    # Limit the samples if --limit is given
    if args.limit and args.limit < len(all_samples):
        # Stratified limit: keep the malware/benign ratio
        rng = random.Random(args.seed)
        mal = [s for s in all_samples if s["is_malware_gt"] is True]
        ben = [s for s in all_samples if s["is_malware_gt"] is False]
        unk = [s for s in all_samples if s["is_malware_gt"] is None]
        total = len(all_samples)
        rng.shuffle(mal); rng.shuffle(ben); rng.shuffle(unk)
        n_mal = max(1, round(args.limit * len(mal) / total))
        n_ben = max(1, round(args.limit * len(ben) / total))
        n_unk = args.limit - n_mal - n_ben
        all_samples = mal[:n_mal] + ben[:n_ben] + unk[:max(0, n_unk)]
        print(f"[*] Limited to {len(all_samples)} samples "
              f"({n_mal} malware, {n_ben} benign, {max(0,n_unk)} unknown)")

    if not any(s["is_malware_gt"] is not None for s in all_samples):
        print("[WARN] No ground truth at all — metrics will lack Accuracy/F1/etc.")

    run_fewshot_experiment(
        api_key       = args.api_key,
        all_samples   = all_samples,
        shot_pcts     = args.shot_pcts,
        output_dir    = Path(args.output),
        delay_between = args.delay,
        max_rev_chars = args.max_rev_chars,
        seed          = args.seed,
    )


if __name__ == "__main__":
    main()
