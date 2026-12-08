"""
LLM Malware Detection, Few-Shot Experiment
Experiment measuring how the number of few-shot examples and feature ablation affect the
malware-detection performance of 3 LLMs (GPT / Claude / Gemini).

Experiment design:
  - Few-shot ratio: 0%, 1%, 5%, 10% of the whole dataset
  - 0%  -> fully zero-shot (no examples in the prompt)
  - X%  -> take X% of the Dike samples as few-shot examples (stratified by benign/malware),
           the remaining (100-X%) form the test set
  - Each few-shot example holds general_info + verdict + the true label from the dataset
  - Evaluation: Accuracy, Precision, Recall, F1, Specificity (needs ground truth)
  - Default cap: 150 benign + 150 malware (to control API cost)
  - Test-set size is fixed across experiments: few-shot examples are split off first, then
    the test set is always the rest of the cap (no random changes).

Feature-set experiment (--feature-set), Ablation "drop-one-out":
  Drop one feature group at a time to measure its contribution.
  If dropping group X -> F1 falls a lot => X matters.
  - full             : baseline, all of general_info + reversed_info
  - no_reversed      : drop reversed_info (IDA Pro), keep all of general_info
  - no_hash          : drop hashes (md5/sha1/sha256)
  - no_imports       : drop import_dlls + import_apis
  - no_exports       : drop export_functions
  - no_strings       : drop strings
  - no_sections      : drop sections
  - no_pe_header     : drop pe_info (PE header metadata)
  - no_cfgs          : drop the CFG (control flow graph) from reversed_info
  - no_hash_imports  : drop hashes + import_dlls + import_apis
  - no_hash_cfgs     : drop hashes + the CFG from reversed_info

Token counting:
  - Each sample records the estimated token count of its prompt
  - Actual (API-reported) and estimated token totals are aggregated per experiment

Output:
  fewshot_results/
    <model>_<pct>pct_<feature_set>_results.jsonl  <- raw per-sample results
    fewshot_summary.json                           <- all results structured
    fewshot_comparison_table.txt                   <- comparison table as text
    fewshot_comparison.csv                         <- comparison table as CSV

Usage:
  # With the default dataset (DikeDataset_processed), only the api-key is needed:
  python 4.assess_LLMs_fewshot_ablation.py --api-key YOUR_KEY

  # More options:
  python 4.assess_LLMs_fewshot_ablation.py \\
      --api-key YOUR_KEY \\
      --shot-pcts 0 1 5 10 \\
      --models gpt claude gemini zai \\
      --seed 42

  # Run a single model for a quick test:
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --models claude --shot-pcts 0 5

  # Feature-set experiment (ablation, dropping one feature group at a time):
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --models claude \\
      --shot-pcts 0 --feature-set full no_hash no_imports no_cfgs no_hash_imports no_hash_cfgs

  # Limit the number of samples (default 150+150):
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --max-samples 150

  # Use another dataset:
  python 4.assess_LLMs_fewshot_ablation.py \\
      --api-key KEY \\
      --benign-general  TestLLM_10files/benign_pe_general_info \\
      --benign-reversed TestLLM_10files/benign_pe_reversed_info \\
      --malware-general TestLLM_10files/malware_10_pe_general_info \\
      --malware-reversed TestLLM_10files/malware_10_pe_reversed_info \\
      --shot-pcts 0 1 5 10
"""

import json
import math
import time
import random
import argparse
import re
import csv
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional
import urllib.request
import urllib.error


# --- Config ---
API_BASE = "https://api.orimise.com/v1/chat/completions"
MODELS = {
    "gpt":    "gpt-5.5",
    "claude": "claude-opus-4-7",
    "gemini": "gemini-3.5-flash",
    'zai': "glm-4.7"
}

# Character limit for reversed info in the prompt
MAX_REV_CHARS = 60_000
# Character limit for the general_info of one few-shot example in the prompt
MAX_GENERAL_PER_FEWSHOT = 3_000
# Maximum number of few-shot examples (even if the % works out higher)
MAX_FEWSHOT_EXAMPLES = 20

DEFAULT_SHOT_PCTS = [0, 1, 5, 10]

# Per-class sample cap; override with --max-samples (the paper uses 150)
DEFAULT_MAX_SAMPLES_PER_CLASS = 11000

# Feature sets (ablation): each configuration drops one feature group, described by the dict value
FEATURE_SETS = {
    "full":            "Baseline: all of general_info + reversed_info",
    "no_reversed":     "Drop reversed_info (IDA Pro), keep all of general_info",
    "no_hash":         "Drop hashes (md5/sha1/sha256), keep the rest",
    "no_imports":      "Drop import_dlls + import_apis, keep the rest",
    "no_exports":      "Drop export_functions, keep the rest",
    "no_strings":      "Drop strings, keep the rest",
    "no_sections":     "Drop sections, keep the rest",
    "no_cfgs":         "Drop the CFG (control flow graph) from reversed_info",
    "no_hash_imports": "Drop hashes + import_dlls + import_apis, keep the rest",
    "no_hash_cfgs":    "Drop hashes + the CFG from reversed_info, keep the rest",
    "no_graphs":       "Drop file_call_graph + CFG AFTER truncation (same function set as full)",
}

# Order of graph removal relative to truncation:
#   BEFORE (old configurations): strip graphs then truncate, so the kept function set can differ from full
#   AFTER (controlled): truncate as in full then strip graphs, so only the graph group differs from full
GRAPH_STRIP_BEFORE_TRUNC = ("no_cfgs", "no_hash_cfgs")
GRAPH_STRIP_AFTER_TRUNC  = ("no_graphs",)
DEFAULT_FEATURE_SET = "full"

# --- Default dataset paths (DikeDataset_processed) ---
_BASE = Path("Processed_Dike_full")
DEFAULT_BENIGN_GENERAL  = _BASE / "DikeBenign_general_info"
DEFAULT_BENIGN_REVERSED = _BASE / "DikeBenign_reversed_info"
DEFAULT_MALWARE_GENERAL = _BASE / "DikeMalware_general_info"
DEFAULT_MALWARE_REVERSED= _BASE / "DikeMalware_reversed_info"


# --- Reversed info truncator ---

def truncate_cfg_from_reversed(rev: dict) -> dict:
    """
    Strip the CFG (control flow graph) from reversed_info:
      - Remove the 'file_call_graph' key at the root
      - Remove the 'cfg' key in each function object
    Returns a filtered copy.
    """
    import copy
    rev = copy.deepcopy(rev)
    rev.pop("file_call_graph", None)
    for fn in rev.get("functions", []):
        fn.pop("cfg", None)
    return rev

def truncate_reversed_info(rev: dict, max_chars: int = MAX_REV_CHARS) -> dict:
    """Shrink the reversed JSON to ≤ max_chars characters."""
    MAX_PSEUDO_PER_FUNC = 800
    MAX_FUNCS_KEPT      = 40

    import copy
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

    while len(json.dumps(rev, ensure_ascii=False)) > max_chars and len(rev["functions"]) > 0:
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


# --- Dataset loaders ---

def _build_flat_reversed_index(reversed_dir: Path) -> dict:
    index = {}
    for rpath in reversed_dir.glob("*_reversed.json"):
        sha256 = rpath.stem.replace("_reversed", "")
        if len(sha256) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
            index[sha256.lower()] = rpath
    return index


def load_dike_samples(
    benign_general_dir:   Optional[Path],
    benign_reversed_dir:  Optional[Path],
    malware_general_dir:  Optional[Path],
    malware_reversed_dir: Optional[Path],
    only_sha256:          Optional[set] = None,
) -> list[dict]:
    """Load all samples from the Dike flat folders. Returns a list with is_malware_gt.
    only_sha256: if given, load only these SHA-256 (used with --manifest)."""
    pairs = []
    if benign_general_dir and benign_general_dir.exists():
        pairs.append((benign_general_dir, benign_reversed_dir, False, "benign"))
    if malware_general_dir and malware_general_dir.exists():
        pairs.append((malware_general_dir, malware_reversed_dir, True, "malware"))

    samples = []
    for general_dir, reversed_dir, is_malware_gt, label in pairs:
        rev_index = {}
        if reversed_dir and reversed_dir.exists():
            rev_index = _build_flat_reversed_index(reversed_dir)
            print(f"  [*] Reversed index ({label}): {len(rev_index)} files")

        for gpath in sorted(general_dir.glob("*.general.json")):
            stem       = gpath.stem
            sha256_part = stem.replace(".general", "")
            if not (len(sha256_part) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", sha256_part)):
                continue
            if only_sha256 is not None and sha256_part.lower() not in only_sha256:
                continue

            try:
                general = json.loads(gpath.read_text(encoding="utf-8"))
            except Exception as e:
                print(f"  [WARN] Cannot read {gpath.name}: {e}")
                continue

            sha256        = sha256_part.lower()
            reversed_data = None
            if sha256 in rev_index:
                try:
                    reversed_data = json.loads(rev_index[sha256].read_text(encoding="utf-8"))
                except Exception:
                    pass

            samples.append({
                "sha256":        sha256,
                "family":        label,
                "filename":      gpath.name,
                "is_malware_gt": is_malware_gt,
                "general":       general,
                "reversed":      reversed_data,
            })

    return samples


# --- Per-class sample cap ---

def cap_samples(samples: list[dict],
                max_per_class: int,
                seed: int = 42) -> list[dict]:
    """
    Keep at most max_per_class samples per class (benign/malware).
    Chosen at random (stratified) to stay representative.
    """
    rng = random.Random(seed)
    malware = [s for s in samples if s["is_malware_gt"] is True]
    benign  = [s for s in samples if s["is_malware_gt"] is False]
    other   = [s for s in samples if s["is_malware_gt"] is None]

    rng.shuffle(malware)
    rng.shuffle(benign)

    malware = malware[:max_per_class]
    benign  = benign[:max_per_class]

    result = malware + benign + other
    print(f"  [cap] Kept {len(malware)} malware + {len(benign)} benign "
          f"(max_per_class={max_per_class})")
    return result


# --- Feature filtering by feature set ---

def filter_general_by_feature_set(general: dict, feature_set: str) -> dict:
    """
    "Drop-one-out" ablation: drop 1 feature group, keep the rest.

    Actual structure of general.json (DikeDataset):
      file_name, raw_size_bytes, file_type, is_packed, packer_name,
      hashes           -> {md5, sha1, sha256}
      pe_info          -> {machine, num_sections, compile_time, subsystem, ...}
      sections[]       -> [{name, entropy, raw_size, characteristics, ...}]
      import_dlls[]    -> [dll_name, ...]
      import_apis[]    -> [{dll, name, ordinal}, ...]
      export_functions[]
      strings[]        -> extracted strings
      strings_count, strings_method, timestamp_extracted, errors, warnings

    Each feature_set drops 1 group (or a combination of groups):
      full            -> unchanged (nothing dropped)
      no_reversed     -> general unchanged (reversed is dropped in build_user_prompt)
      no_cfgs         -> general unchanged (the CFG is stripped from reversed in build_user_prompt)
      no_hash         -> drop 'hashes'
      no_imports      -> drop 'import_dlls' + 'import_apis'
      no_exports      -> drop 'export_functions'
      no_strings      -> drop 'strings', 'strings_count', 'strings_method'
      no_sections     -> drop 'sections'
      no_pe_header    -> drop 'pe_info'
      no_hash_imports -> drop 'hashes' + 'import_dlls' + 'import_apis'
      no_hash_cfgs    -> drop 'hashes' (the CFG is stripped in build_user_prompt)
    """
    import copy

    if feature_set in ("full", "no_reversed", "no_cfgs", "no_hash_cfgs", "no_graphs"):
        # no_cfgs / no_hash_cfgs: the CFG is handled on the reversed_info side
        # no_hash_cfgs additionally drops hashes
        if feature_set == "no_hash_cfgs":
            g = copy.deepcopy(general)
            g.pop("hashes", None)
            return g
        return general  # general_info is not filtered

    g = copy.deepcopy(general)

    DROP_MAP = {
        "no_hash":         ("hashes",),
        "no_imports":      ("import_dlls", "import_apis"),
        "no_exports":      ("export_functions",),
        "no_strings":      ("strings", "strings_count", "strings_method"),
        "no_sections":     ("sections",),
        "no_pe_header":    ("pe_info",),
        "no_hash_imports": ("hashes", "import_dlls", "import_apis"),
    }

    keys_to_drop = DROP_MAP.get(feature_set, ())
    for key in keys_to_drop:
        g.pop(key, None)

    return g

def stratified_split(samples: list[dict], shot_pct: float,
                     seed: int = 42) -> tuple[list[dict], list[dict]]:
    """
    Split the dataset into (few_shot_set, test_set) at a ratio of shot_pct%.
    Stratified: the benign/malware ratio is preserved in both splits.
    Returns (few_shot_samples, test_samples).
    If shot_pct == 0 -> few_shot=[], test=everything.

    Fixed test-set size: for any shot_pct > 0, few-shot examples are taken from
    the head of the list (sorted by sha256) so the test set is the remainder
    in a deterministic order, independent of shot_pct's random shuffle.
    """
    if shot_pct == 0:
        return [], list(samples)

    rng = random.Random(seed)

    malware_samples = sorted(
        [s for s in samples if s["is_malware_gt"] is True],
        key=lambda s: s["sha256"]
    )
    benign_samples  = sorted(
        [s for s in samples if s["is_malware_gt"] is False],
        key=lambda s: s["sha256"]
    )
    other_samples   = [s for s in samples if s["is_malware_gt"] is None]

    def _take(lst: list, pct: float) -> tuple[list, list]:
        """Take pct% from the head of the list (at least 1 if pct>0 and lst is non-empty).
        A seed-based shuffle runs first to stay representative,
        but shuffling with the same seed -> deterministic result."""
        shuffled = list(lst)
        rng.shuffle(shuffled)
        n_take = max(1, math.ceil(len(shuffled) * pct / 100))
        n_take = min(n_take, len(shuffled))
        return shuffled[:n_take], shuffled[n_take:]

    mal_shot, mal_test   = _take(malware_samples, shot_pct)
    ben_shot, ben_test   = _take(benign_samples, shot_pct)

    few_shot = mal_shot + ben_shot
    test_set = mal_test + ben_test + other_samples

    # Cap the number of few-shot examples so the prompt does not get too long
    if len(few_shot) > MAX_FEWSHOT_EXAMPLES:
        rng.shuffle(few_shot)
        # Still keep it stratified when trimming
        n_mal  = sum(1 for s in few_shot if s["is_malware_gt"] is True)
        n_ben  = sum(1 for s in few_shot if s["is_malware_gt"] is False)
        ratio  = n_mal / max(1, n_mal + n_ben)
        keep_mal = max(1, round(MAX_FEWSHOT_EXAMPLES * ratio))
        keep_ben = MAX_FEWSHOT_EXAMPLES - keep_mal
        few_shot = (
            [s for s in few_shot if s["is_malware_gt"] is True][:keep_mal] +
            [s for s in few_shot if s["is_malware_gt"] is False][:keep_ben]
        )

    rng.shuffle(few_shot)
    return few_shot, test_set


# --- Prompt builder ---

SYSTEM_PROMPT = """You are an expert malware analyst with 10+ years of experience in reverse engineering,
threat intelligence, and incident response. You analyze PE binaries to determine if they are malicious."""


def _format_fewshot_example(sample: dict, idx: int) -> str:
    """
    Turn 1 sample with ground truth into a few-shot example string for the prompt.
    Uses only general_info (shortened) + the true verdict.
    """
    verdict_str = "YES, this is malware" if sample["is_malware_gt"] else "NO, this is benign"
    label_str   = "Malware" if sample["is_malware_gt"] else "Benign"

    # Trim general_info to keep the prompt from getting too long
    general_str = json.dumps(sample["general"], indent=2, ensure_ascii=False)
    if len(general_str) > MAX_GENERAL_PER_FEWSHOT:
        # Keep only a few important fields
        g = sample["general"]
        trimmed = {
            "file_name":  g.get("file_name"),
            "hashes":     g.get("hashes"),
            "file_type":  g.get("file_type"),
            "is_packed":  g.get("is_packed"),
            "pe_info":    g.get("pe_info"),
            "import_dlls": (g.get("import_dlls") or [])[:20],
            "strings_summary": (g.get("strings_summary") or g.get("suspicious_strings") or [])[:10],
        }
        general_str = json.dumps(trimmed, indent=2, ensure_ascii=False)
        if len(general_str) > MAX_GENERAL_PER_FEWSHOT:
            general_str = general_str[:MAX_GENERAL_PER_FEWSHOT] + "\n  ...}"

    return f"""### Example {idx} — {label_str}
File: {sample["filename"]}
Static analysis (excerpt):
```json
{general_str}
```
VERDICT: {"YES" if sample["is_malware_gt"] else "NO"}
CONFIDENCE: {"95%" if sample["is_malware_gt"] else "90%"}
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
    few_shot_samples: list[dict],
    max_rev_chars:    int = MAX_REV_CHARS,
    feature_set:      str = DEFAULT_FEATURE_SET,
) -> str:
    """Build the prompt with a dynamic few-shot block and feature-set filtering."""

    fewshot_block = build_fewshot_block(few_shot_samples)

    # Filter general_info by feature_set
    filtered_general = filter_general_by_feature_set(general_info, feature_set)
    general_str = json.dumps(filtered_general, indent=2, ensure_ascii=False)

    # Drop reversed_info if feature_set == no_reversed
    # Strip the CFG from reversed_info if feature_set == no_cfgs / no_hash_cfgs
    use_reversed  = (feature_set not in ("no_reversed",)) and reversed_info is not None
    strip_cfg     = feature_set in GRAPH_STRIP_BEFORE_TRUNC + GRAPH_STRIP_AFTER_TRUNC
    reversed_section = ""
    if use_reversed:
        rev_data    = truncate_cfg_from_reversed(reversed_info) \
                      if feature_set in GRAPH_STRIP_BEFORE_TRUNC else reversed_info
        rev_trimmed = truncate_reversed_info(rev_data, max_chars=max_rev_chars)
        if feature_set in GRAPH_STRIP_AFTER_TRUNC:
            rev_trimmed = truncate_cfg_from_reversed(rev_trimmed)
        rev_str     = json.dumps(rev_trimmed, indent=2, ensure_ascii=False)
        was_trunc   = rev_trimmed.get("truncated") or rev_trimmed.get("note")
        trunc_note  = "  *(truncated)*" if was_trunc else ""
        cfg_note    = "  *(CFG removed)*" if strip_cfg else ""
        reversed_section = f"""
## Part 2: Reversed Information (IDA Pro analysis){trunc_note}{cfg_note}
```json
{rev_str}
```
"""

    # Describe the feature_set so the LLM knows which group was dropped
    FEATURE_DROP_NOTES = {
        "no_hash":         "Hash values (md5/sha1/sha256) have been removed.",
        "no_imports":      "Import DLLs and import APIs have been removed.",
        "no_exports":      "Export functions have been removed.",
        "no_strings":      "Extracted strings have been removed.",
        "no_sections":     "PE section table has been removed.",
        "no_pe_header":    "PE header metadata (pe_info) has been removed.",
        "no_reversed":     "Reversed/disassembly information (IDA Pro) is not available.",
        "no_cfgs":         "Control flow graphs (CFG) have been removed from the reversed info.",
        "no_hash_imports": "Hash values and import DLLs/APIs have been removed.",
        "no_hash_cfgs":    "Hash values and control flow graphs (CFG) have been removed.",
        "no_graphs":       "Control flow graphs (CFG) have been removed from the reversed info.",
    }
    feature_note = ""
    if feature_set in FEATURE_DROP_NOTES:
        feature_note = (
            f"\n> **Note**: Some features were intentionally omitted for this analysis: "
            f"{FEATURE_DROP_NOTES[feature_set]} "
            f"Make the best judgment with the available data.\n"
        )

    prompt = f"""{fewshot_block}
---

## Your Task

You are given analysis data for a PE file: **{filename}**
{feature_note}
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


# --- API caller ---

def call_llm(model_id: str, user_prompt: str, api_key: str,
             max_retries: int = 3, retry_delay: float = 5.0) -> dict:

    # Some newer models (o-series, claude-opus-4+, gemini-3.5+) reject temperature
    # -> try with temperature first, and on a 400 retry without it
    def _make_payload(with_temperature: bool) -> bytes:
        body: dict = {
            "model":    model_id,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": user_prompt},
            ],
            "max_tokens": 1500,
        }
        if with_temperature:
            body["temperature"] = 0.1
        return json.dumps(body).encode("utf-8")

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type":  "application/json",
    }

    last_error = None
    use_temperature = True  # try with temperature first

    for attempt in range(max_retries):
        payload = _make_payload(use_temperature)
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
            err_body = e.read().decode("utf-8", errors="replace")
            last_error = f"HTTP {e.code}: {err_body[:300]}"

            if e.code == 400 and use_temperature and (
                "temperature" in err_body.lower() or
                "deprecated"  in err_body.lower() or
                "unsupported" in err_body.lower()
            ):
                # The model rejects temperature -> drop it and retry right away
                print(f"\n    [info] model={model_id} does not support temperature, "
                      f"retrying without temperature...", end="", flush=True)
                use_temperature = False
                continue  # does not use up a retry

            if e.code in (429, 503):
                wait = retry_delay * (attempt + 1)
                print(f"\n    [retry {attempt+1}/{max_retries}] rate-limit, wait {wait}s...")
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


# --- Token counter ---

def estimate_token_count(text: str) -> int:
    """
    Estimate the token count of a text with the common approximation:
    ~4 characters / token (reasonable for English with GPT-4/Claude/Gemini).
    A quick estimate that needs no dedicated tokenizer.
    """
    return max(1, len(text) // 4)


def compute_token_stats(results: list[dict]) -> dict:
    """
    Compute token statistics for one experiment:
      - tokens_in_*   : prompt tokens (from the API if available, estimated as fallback)
      - tokens_out_*  : completion tokens (from the API)
      - tokens_estimated_* : estimated by estimate_token_count (prompt)
      - total_tokens_api   : actual token total from the API (in + out)
      - total_tokens_estimated : estimated token total (in_estimated + out_api)
    """
    api_in_list  = []
    api_out_list = []
    est_in_list  = []

    for r in results:
        if r.get("verdict") == "ERROR":
            continue
        tin  = r.get("tokens_in",  0) or 0
        tout = r.get("tokens_out", 0) or 0
        est  = r.get("tokens_estimated_in", 0) or 0

        api_in_list.append(tin)
        api_out_list.append(tout)
        est_in_list.append(est)

    n = len(api_in_list)
    if n == 0:
        return {
            "n_samples":              0,
            "tokens_in_total":        0,
            "tokens_out_total":       0,
            "tokens_in_avg":          0,
            "tokens_out_avg":         0,
            "tokens_total_api":       0,
            "tokens_estimated_in_total": 0,
            "tokens_estimated_in_avg":   0,
            "tokens_total_estimated": 0,
        }

    sum_in  = sum(api_in_list)
    sum_out = sum(api_out_list)
    sum_est = sum(est_in_list)

    return {
        "n_samples":                 n,
        "tokens_in_total":           sum_in,
        "tokens_out_total":          sum_out,
        "tokens_in_avg":             round(sum_in  / n, 1),
        "tokens_out_avg":            round(sum_out / n, 1),
        "tokens_total_api":          sum_in + sum_out,
        "tokens_estimated_in_total": sum_est,
        "tokens_estimated_in_avg":   round(sum_est / n, 1),
        "tokens_total_estimated":    sum_est + sum_out,
    }


# --- Metrics ---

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

        # ERROR (API failure) and UNKNOWN (verdict could not be parsed) are not valid predictions
        # so both are excluded from the denominators (UNKNOWN used to count as a "benign" prediction)
        if verdict not in ("YES", "NO"):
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
            has_gt      = True
            pred_mal    = (verdict == "YES")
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

    # Attach token stats
    metrics["token_stats"] = compute_token_stats(results)

    return metrics


# --- Runner: a single run ---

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
    feature_set:      str   = DEFAULT_FEATURE_SET,
) -> list[dict]:
    """
    Run the evaluation for 1 (model, shot_pct, feature_set).
    Supports resume: reads earlier results from the JSONL if present.
    Returns list[record] (all test-set results).
    """
    tag          = f"{model_key}_{shot_pct}pct_{feature_set}"
    results_file = output_dir / f"{tag}_results.jsonl"
    model_results: list[dict] = []

    # Resume
    done_sha256 = set()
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
    print(f"  Feature : {feature_set}  — {FEATURE_SETS.get(feature_set, '?')}")

    with open(results_file, "a", encoding="utf-8") as fout:
        for i, sample in enumerate(test_samples):
            sha256 = sample["sha256"]
            if sha256 in done_sha256:
                continue

            gt_tag = ("M" if sample["is_malware_gt"] is True
                      else "B" if sample["is_malware_gt"] is False
                      else "?")
            print(f"    [{i+1:>3}/{len(test_samples)}] [{gt_tag}] "
                  f"{sample['filename'][:50]}",
                  end="  ", flush=True)

            user_prompt = build_user_prompt(
                sample["general"],
                sample["reversed"],
                sample["filename"],
                few_shot_samples=few_shot_samples,
                max_rev_chars=max_rev_chars,
                feature_set=feature_set,
            )

            # Estimate prompt tokens (system + user) before calling the API
            full_prompt_text = SYSTEM_PROMPT + "\n" + user_prompt
            tokens_est_in    = estimate_token_count(full_prompt_text)

            resp = call_llm(model_id, user_prompt, api_key)

            record = {
                "sha256":               sha256,
                "family":               sample["family"],
                "filename":             sample["filename"],
                "is_malware_gt":        sample["is_malware_gt"],
                "model":                model_id,
                "shot_pct":             shot_pct,
                "n_fewshot":            n_fs,
                "feature_set":          feature_set,
                "verdict":              resp["verdict"],
                "confidence":           resp["confidence"],
                "report":               resp["report"],
                "tokens_in":            resp["tokens_in"],
                "tokens_out":           resp["tokens_out"],
                "tokens_estimated_in":  tokens_est_in,
                "latency_s":            resp["latency_s"],
                "error":                resp["error"],
                "timestamp":            datetime.now(timezone.utc).isoformat(),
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


# --- Comparison tables ---

METRIC_COLS = [
    ("accuracy",    "Acc"),
    ("precision",   "Prec"),
    ("recall",      "Recall"),
    ("f1_score",    "F1"),
    ("specificity", "Spec"),
    ("avg_confidence",   "Conf"),
    ("avg_latency_s",    "Lat(s)"),
    ("error_rate",       "ErrRate"),
    # token stats, read from metrics["token_stats"]
    ("_tok_in_total",    "TokIn_tot"),
    ("_tok_out_total",   "TokOut_tot"),
    ("_tok_est_total",   "TokEst_tot"),
    ("_tok_in_avg",      "TokIn_avg"),
]


def _row_values(metrics: dict) -> list[str]:
    """Convert a metrics dict -> list[str] for 1 table row."""
    ts  = metrics.get("token_stats", {})
    # Merge token stats into a flat dict for lookup by key
    flat = dict(metrics)
    flat["_tok_in_total"]  = ts.get("tokens_in_total",           "N/A")
    flat["_tok_out_total"] = ts.get("tokens_out_total",          "N/A")
    flat["_tok_est_total"] = ts.get("tokens_estimated_in_total", "N/A")
    flat["_tok_in_avg"]    = ts.get("tokens_in_avg",             "N/A")

    TOKEN_INT_KEYS = {"_tok_in_total", "_tok_out_total", "_tok_est_total"}
    TOKEN_FLOAT_KEYS = {"_tok_in_avg"}

    row = []
    for key, _ in METRIC_COLS:
        val = flat.get(key)
        if val is None or val == "N/A":
            row.append("N/A")
        elif key in TOKEN_INT_KEYS:
            row.append(str(int(val)))
        elif key in TOKEN_FLOAT_KEYS:
            row.append(f"{val:.1f}")
        elif key == "avg_latency_s":
            row.append(f"{val:.1f}")
        elif isinstance(val, float):
            row.append(f"{val:.1%}")
        else:
            row.append(str(val))
    return row


def build_comparison_table(
    all_results: dict,   # {model_key: {shot_pct: {feature_set: metrics}}}
    shot_pcts:   list[int],
    feature_sets: list[str],
) -> tuple[str, list[list[str]]]:
    """
    Returns (txt_table, csv_rows).
    Table layout: rows = (model, shot_pct, feature_set), cols = metrics.
    """
    col_headers = ["Model", "Shot%", "FeatureSet", "N_test"] + [label for _, label in METRIC_COLS]
    divider     = "-" * (14 + 8 + 14 + 8 + 9 * len(METRIC_COLS))

    lines = [
        "=" * len(divider),
        "  FEW-SHOT EXPERIMENT COMPARISON TABLE",
        "=" * len(divider),
        "  " + "  ".join(f"{h:>12}" for h in col_headers),
        "  " + divider,
    ]

    csv_rows = [col_headers]

    for model_key, pct_dict in all_results.items():
        model_id = MODELS.get(model_key, model_key)
        for pct in sorted(shot_pcts):
            for fs in feature_sets:
                entry   = pct_dict.get(pct, {}).get(fs, {})
                metrics = entry.get("metrics", {})
                n_test  = metrics.get("total", "N/A")

                row_vals = _row_values(metrics)
                row_str  = (f"  {model_id:<20}  {pct:>5}%  {fs:<14}  {str(n_test):>6}  " +
                            "  ".join(f"{v:>9}" for v in row_vals))
                lines.append(row_str)
                csv_rows.append([model_id, f"{pct}%", fs, str(n_test)] + row_vals)

        lines.append("  " + divider)  # separator between models

    lines += [
        "",
        "  Column legend:",
        "  Shot%       = % dataset used as few-shot examples (0% = zero-shot)",
        "  FeatureSet  = feature subset fed to LLM (full/no_reversed/no_hash/no_imports/...)",
        "  N_test      = number of samples in the test set",
        "  Acc         = Accuracy       = (TP+TN)/(TP+TN+FP+FN)",
        "  Prec        = Precision      = TP/(TP+FP)",
        "  Recall      = Recall/TPR     = TP/(TP+FN) — malware detection rate",
        "  F1          = F1 Score       = 2*Prec*Recall/(Prec+Recall)",
        "  Spec        = Specificity    = TN/(TN+FP) — benign detection rate",
        "  Conf        = Avg confidence score",
        "  Lat(s)      = Avg API latency (seconds)",
        "  ErrRate     = API error rate",
        "  TokIn_tot   = Total prompt tokens (from the API)",
        "  TokOut_tot  = Total completion tokens (from the API)",
        "  TokEst_tot  = Total estimated prompt tokens (estimated at ~4 chars/token)",
        "  TokIn_avg   = Avg prompt tokens per sample (from the API)",
        "=" * len(divider),
    ]

    return "\n".join(lines), csv_rows


def print_compact_table(all_results: dict, shot_pcts: list[int], feature_sets: list[str]):
    """Print a compact table to the terminal, one metric group at a time."""
    print(f"\n{'═'*80}")
    print("  RESULTS SUMMARY")
    print(f"{'═'*80}")

    for metric_key, metric_label in [
        ("accuracy", "Accuracy"), ("f1_score", "F1 Score"), ("recall", "Recall (TPR)")
    ]:
        # Header: model | pct | fs | value
        print(f"\n  {metric_label}")
        print(f"  {'Model':<22}  {'Shot%':>6}  {'FeatureSet':<14}  {'Value':>8}")
        print("  " + "-" * 58)
        for model_key, pct_dict in all_results.items():
            model_id = MODELS.get(model_key, model_key)
            for pct in sorted(shot_pcts):
                for fs in feature_sets:
                    val = (pct_dict.get(pct, {})
                                   .get(fs, {})
                                   .get("metrics", {})
                                   .get(metric_key))
                    val_str = f"{val:.1%}" if isinstance(val, float) else "N/A"
                    print(f"  {model_id:<22}  {pct:>5}%  {fs:<14}  {val_str:>8}")


# --- Main experiment loop ---

def run_fewshot_experiment(
    api_key:              str,
    all_samples:          list[dict],
    shot_pcts:            list[int],
    output_dir:           Path,
    delay_between:        float = 1.0,
    max_rev_chars:        int   = MAX_REV_CHARS,
    seed:                 int   = 42,
    feature_sets:         list[str] | None = None,
    max_samples_per_class: int   = DEFAULT_MAX_SAMPLES_PER_CLASS,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    if feature_sets is None:
        feature_sets = [DEFAULT_FEATURE_SET]

    # Cap the number of samples per class
    if max_samples_per_class > 0:
        all_samples = cap_samples(all_samples, max_samples_per_class, seed=seed)

    n_mal = sum(1 for s in all_samples if s["is_malware_gt"] is True)
    n_ben = sum(1 for s in all_samples if s["is_malware_gt"] is False)
    print(f"\n[*] Dataset (after cap): {len(all_samples)} total  ({n_mal} malware, {n_ben} benign)")
    print(f"[*] Models      : {', '.join(MODELS.values())}")
    print(f"[*] Shot%%       : {shot_pcts}")
    print(f"[*] Feature sets: {feature_sets}")
    print(f"[*] Seed        : {seed}\n")

    # {model_key: {shot_pct: {feature_set: {"metrics": ..., "n_fewshot": ..., "n_test": ...}}}}
    all_results: dict = {k: {} for k in MODELS}

    for model_key, model_id in MODELS.items():
        print(f"\n{'═'*65}")
        print(f"[MODEL] {model_id}")
        print(f"{'═'*65}")

        for pct in sorted(shot_pcts):
            few_shot, test_set = stratified_split(all_samples, pct, seed=seed)

            for fs in feature_sets:
                print(f"\n  ── Shot {pct}%  FeatureSet={fs} ──────────────────────────────")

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
                    feature_set      = fs,
                )

                metrics = compute_metrics(results)
                all_results[model_key].setdefault(pct, {})[fs] = {
                    "metrics":         metrics,
                    "n_fewshot":       len(few_shot),
                    "n_test":          len(test_set),
                    "fewshot_sha256s": [s["sha256"] for s in few_shot],
                }

                _print_inline_metrics(model_id, pct, len(few_shot), metrics, fs)

    # Save the summary JSON
    summary = {
        "experiment":    "few_shot_feature_set_comparison",
        "assessed_at":   datetime.now(timezone.utc).isoformat(),
        "total_samples": len(all_samples),
        "gt_counts":     {"malware": n_mal, "benign": n_ben},
        "shot_pcts":     sorted(shot_pcts),
        "feature_sets":  feature_sets,
        "seed":          seed,
        "models":        {
            k: {
                str(pct): {
                    fs: v
                    for fs, v in fs_dict.items()
                }
                for pct, fs_dict in pct_dict.items()
            }
            for k, pct_dict in all_results.items()
        },
    }
    summary_path = output_dir / "fewshot_summary.json"
    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    # Build & save comparison table
    txt_table, csv_rows = build_comparison_table(
        all_results, sorted(shot_pcts), feature_sets
    )

    table_path = output_dir / "fewshot_comparison_table.txt"
    table_path.write_text(txt_table, encoding="utf-8")

    csv_path = output_dir / "fewshot_comparison.csv"
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerows(csv_rows)

    print_compact_table(all_results, sorted(shot_pcts), feature_sets)

    print(f"\n{'═'*65}")
    print(f"[+] Summary JSON    → {summary_path}")
    print(f"[+] Comparison txt  → {table_path}")
    print(f"[+] Comparison CSV  → {csv_path}")
    print(f"[+] Raw JSONL       → {output_dir}/<model>_<pct>pct_<featureset>_results.jsonl")


def _print_inline_metrics(model_id: str, pct: int, n_fs: int, m: dict,
                          feature_set: str = DEFAULT_FEATURE_SET):
    print(f"    Results for {model_id} @ {pct}% few-shot  feature={feature_set}  (n_fewshot={n_fs}):")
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
    ts = m.get("token_stats", {})
    if ts:
        print(f"      Tokens(API)  in_total={ts.get('tokens_in_total', 'N/A')}  "
              f"out_total={ts.get('tokens_out_total', 'N/A')}  "
              f"total={ts.get('tokens_total_api', 'N/A')}")
        print(f"      Tokens(Est)  est_in_total={ts.get('tokens_estimated_in_total', 'N/A')}  "
              f"in_avg={ts.get('tokens_in_avg', 'N/A')}  "
              f"est_in_avg={ts.get('tokens_estimated_in_avg', 'N/A')}")


# --- CLI ---

def main():
    parser = argparse.ArgumentParser(
        description="Few-shot experiment: compare LLM performance at 0/1/5/10% few-shot",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # With the default dataset (DikeDataset_processed) — only the api-key is needed:
  python 4.assess_LLMs_fewshot_ablation.py --api-key YOUR_KEY --models claude --shot-pcts 0 5 10

  # Feature-set experiment — compare the importance of hash vs imports vs exports:
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --models claude \\
      --shot-pcts 0 --feature-set hash_only imports_only exports_only full

  # Limit the number of samples (default 150+150):
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --max-samples 50

  # Custom dataset:
  python 4.assess_LLMs_fewshot_ablation.py \\
      --api-key KEY \\
      --benign-general  TestLLM_10files/benign_pe_general_info \\
      --malware-general TestLLM_10files/malware_10_pe_general_info \\
      --shot-pcts 0 1 5 10
        """
    )

    parser.add_argument("--api-key", required=True,
                        help="API key for orimise.com")

    # Dataset dirs
    ds = parser.add_argument_group("Dataset (Dike flat folders)")
    ds.add_argument("--benign-general",
                    default=str(DEFAULT_BENIGN_GENERAL),
                    help=f"Flat folder: benign *.general.json files "
                         f"(default: {DEFAULT_BENIGN_GENERAL})")
    ds.add_argument("--benign-reversed",
                    default=str(DEFAULT_BENIGN_REVERSED),
                    help=f"Flat folder: benign *_reversed.json files "
                         f"(default: {DEFAULT_BENIGN_REVERSED})")
    ds.add_argument("--malware-general",
                    default=str(DEFAULT_MALWARE_GENERAL),
                    help=f"Flat folder: malware *.general.json files "
                         f"(default: {DEFAULT_MALWARE_GENERAL})")
    ds.add_argument("--malware-reversed",
                    default=str(DEFAULT_MALWARE_REVERSED),
                    help=f"Flat folder: malware *_reversed.json files "
                         f"(default: {DEFAULT_MALWARE_REVERSED})")

    # Experiment params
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
    exp.add_argument("--max-samples", type=int, default=DEFAULT_MAX_SAMPLES_PER_CLASS,
                     metavar="N",
                     help=f"Maximum samples per class (benign/malware) to save "
                          f"API cost. 0 = no limit. "
                          f"(default: {DEFAULT_MAX_SAMPLES_PER_CLASS})")
    exp.add_argument("--feature-set", nargs="+",
                     default=[DEFAULT_FEATURE_SET],
                     choices=list(FEATURE_SETS.keys()),
                     metavar="FS",
                     help=(
                         "Drop-one-out ablation: drop 1 feature group, keep the rest. "
                         "Several values can be given. "
                         f"Choices: {', '.join(FEATURE_SETS.keys())}. "
                         f"(default: {DEFAULT_FEATURE_SET})\n"
                         "  full            = baseline (nothing dropped)\n"
                         "  no_reversed     = drop reversed_info (IDA Pro)\n"
                         "  no_hash         = drop hashes\n"
                         "  no_imports      = drop import_dlls + import_apis\n"
                         "  no_exports      = drop export_functions\n"
                         "  no_strings      = drop strings\n"
                         "  no_sections     = drop sections\n"
                         "  no_cfgs         = drop the CFG from reversed_info\n"
                         "  no_hash_imports = drop hashes + import_dlls + import_apis\n"
                         "  no_hash_cfgs    = drop hashes + the CFG from reversed_info\n"
                         "Reading the results: F1(full) - F1(no_X) = contribution of X"
                     ))

    # Common
    parser.add_argument("--output",  default="fewshot_results",
                        help="Output directory for results (default: fewshot_results)")
    parser.add_argument("--delay",   type=float, default=1.0,
                        help="Delay between API calls (seconds, default: 1.0)")
    parser.add_argument("--manifest", default=None,
                        help="CSV with columns sha256,label: run EXACTLY these samples (ignores --max-samples). "
                             "Used to reproduce an earlier test set, e.g. Revision_Stats/test_manifest.csv")

    args = parser.parse_args()

    global MODELS
    if args.models:
        MODELS = {k: v for k, v in MODELS.items() if k in args.models}
        if not MODELS:
            print(f"[ERR] No model found among: {args.models}")
            return

    # Validate dataset args; they have defaults now, so only check that the paths exist
    bg = Path(args.benign_general)
    br = Path(args.benign_reversed) if args.benign_reversed else None
    mg = Path(args.malware_general)
    mr = Path(args.malware_reversed) if args.malware_reversed else None

    # Use reversed only if the folders exist
    br = br if (br and br.exists()) else None
    mr = mr if (mr and mr.exists()) else None

    if not bg.exists() and not mg.exists():
        print(f"[ERR] Dataset directories not found:\n  {bg}\n  {mg}")
        print("  Pass the correct paths with --benign-general / --malware-general.")
        return

    # Validate shot_pcts
    for pct in args.shot_pcts:
        if not (0 <= pct <= 50):
            print(f"[ERR] shot_pct must be within 0–50, got: {pct}")
            return

    # Validate feature-set
    feature_sets = args.feature_set
    for fs in feature_sets:
        if fs not in FEATURE_SETS:
            print(f"[ERR] invalid feature-set: '{fs}'. "
                  f"Choose from: {', '.join(FEATURE_SETS.keys())}")
            return

    # Warn if reversed_info is missing for feature_set
    if br is None and mr is None and "full" in feature_sets:
        print("[WARN] Reversed folders not found → feature_set='full' "
              "will have no reversed_info.")

    print("\n[*] Loading Dike dataset...")
    print(f"  benign-general  : {bg}")
    print(f"  benign-reversed : {br}")
    print(f"  malware-general : {mg}")
    print(f"  malware-reversed: {mr}")
    manifest = None
    if args.manifest:
        with open(args.manifest, encoding="utf-8") as f:
            manifest = {r["sha256"].lower(): r["label"] for r in csv.DictReader(f)}
        print(f"  manifest        : {args.manifest} ({len(manifest)} samples)")
    all_samples = load_dike_samples(bg, br, mg, mr, only_sha256=set(manifest) if manifest else None)

    if manifest is not None:
        found = {s["sha256"] for s in all_samples}
        missing = set(manifest) - found
        wrong = [s for s in all_samples if (manifest[s["sha256"]] == "malware") != s["is_malware_gt"]]
        if missing or wrong:
            print(f"[ERR] Manifest mismatch: {len(missing)} missing, {len(wrong)} label mismatches")
            return
        args.max_samples = 0   # sample set already fixed -> no further cap/shuffle

    if not all_samples:
        print("[ERR] No samples found.")
        return

    if not any(s["is_malware_gt"] is not None for s in all_samples):
        print("[ERR] No ground truth — cannot compute metrics. "
              "Check the directory names (they must contain 'benign' or 'malware').")
        return

    run_fewshot_experiment(
        api_key               = args.api_key,
        all_samples           = all_samples,
        shot_pcts             = args.shot_pcts,
        output_dir            = Path(args.output),
        delay_between         = args.delay,
        max_rev_chars         = args.max_rev_chars,
        seed                  = args.seed,
        feature_sets          = feature_sets,
        max_samples_per_class = args.max_samples,
    )


if __name__ == "__main__":
    main()