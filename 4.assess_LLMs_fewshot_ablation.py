"""
LLM Malware Detection — Few-Shot Experiment
============================================
Thí nghiệm đánh giá ảnh hưởng của số lượng few-shot examples và feature ablation lên hiệu suất
phát hiện malware của 3 model LLM (GPT / Claude / Gemini).

Thiết kế thí nghiệm:
  - Tỷ lệ few-shot: 0%, 1%, 5%, 10% của tổng dataset
  - 0%  → zero-shot hoàn toàn (prompt không có ví dụ nào)
  - X%  → lấy X% samples từ Dike làm few-shot (stratified theo benign/malware),
           phần còn lại (100-X%) làm test set
  - Mỗi few-shot example chứa general_info + verdict + label thực tế từ dataset
  - Đánh giá: Accuracy, Precision, Recall, F1, Specificity (cần ground truth)
  - Cap mặc định: 150 benign + 150 malware (kiểm soát chi phí API)
  - Số mẫu TEST CỐ ĐỊNH qua mọi thí nghiệm: tách few-shot TRƯỚC, sau đó
    test set luôn là phần còn lại của cap (không bị thay đổi ngẫu nhiên).

Feature-set experiment (--feature-set) — Ablation "drop-one-out":
  Bỏ từng nhóm đặc trưng để đo contribution của nhóm đó.
  Nếu bỏ nhóm X → F1 giảm nhiều ⇒ X quan trọng.
  - full             : baseline, toàn bộ general_info + reversed_info
  - no_reversed      : bỏ reversed_info (IDA Pro), giữ toàn bộ general_info
  - no_hash          : bỏ hashes (md5/sha1/sha256)
  - no_imports       : bỏ import_dlls + import_apis
  - no_exports       : bỏ export_functions
  - no_strings       : bỏ strings
  - no_sections      : bỏ sections
  - no_pe_header     : bỏ pe_info (PE header metadata)
  - no_cfgs          : bỏ CFG (control flow graph) từ reversed_info
  - no_hash_imports  : bỏ cả hashes + import_dlls + import_apis
  - no_hash_cfgs     : bỏ cả hashes + CFG từ reversed_info

Token counting:
  - Mỗi sample ghi lại token đếm ước tính (estimate) của prompt
  - Tổng token thực tế (từ API) và ước tính được thống kê theo thí nghiệm

Output:
  fewshot_results/
    <model>_<pct>pct_<feature_set>_results.jsonl  ← raw per-sample results
    fewshot_summary.json                           ← all results structured
    fewshot_comparison_table.txt                   ← bảng so sánh dạng text
    fewshot_comparison.csv                         ← bảng so sánh dạng CSV

CÁCH CHẠY:
  # Dùng default dataset (DikeDataset_processed) — chỉ cần api-key:
  python 4.assess_LLMs_fewshot_ablation.py --api-key YOUR_KEY

  # Tùy chọn thêm:
  python 4.assess_LLMs_fewshot_ablation.py \\
      --api-key YOUR_KEY \\
      --shot-pcts 0 1 5 10 \\
      --models gpt claude gemini zai \\
      --seed 42

  # Chỉ chạy 1 model để test nhanh:
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --models claude --shot-pcts 0 5

  # Thử nghiệm feature-set (ablation — bỏ từng nhóm đặc trưng):
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --models claude \\
      --shot-pcts 0 --feature-set full no_hash no_imports no_cfgs no_hash_imports no_hash_cfgs

  # Giới hạn số samples (mặc định 150+150):
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --max-samples 150

  # Dùng dataset khác:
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


# ════════════════════════════════════════════════════
# CONFIG
# ════════════════════════════════════════════════════
# API_BASE ="https://ckey.vn"
# API_BASE = "https://api.orimise.com/v1/chat/completions"
API_BASE = "https://api.int2.net/v1/chat/completions"
MODELS = {
    "gpt":    "gpt-5.5",
    "claude": "claude-opus-4-7",
    "gemini": "gemini-3.5-flash",
    'zai': "glm-4.7"
}

# Giới hạn ký tự reversed info trong prompt
MAX_REV_CHARS = 60_000
# Giới hạn ký tự general_info của 1 few-shot example trong prompt
MAX_GENERAL_PER_FEWSHOT = 3_000
# Số few-shot examples tối đa (dù % tính ra nhiều hơn)
MAX_FEWSHOT_EXAMPLES = 20

DEFAULT_SHOT_PCTS = [0, 1, 5, 10]

# ── Giới hạn số samples mỗi class (tiết kiệm chi phí API) ───────
DEFAULT_MAX_SAMPLES_PER_CLASS = 11000   # 150 benign + 150 malware = 300 total

# ── Feature-set: ablation study — bỏ từng nhóm, giữ phần còn lại ─
#
# Thiết kế: "drop-one-out" ablation
#   full             → baseline: toàn bộ general_info + reversed_info
#   no_reversed      → bỏ reversed_info (IDA), giữ toàn bộ general_info
#   no_hash          → bỏ hashes, giữ phần còn lại của general_info
#   no_imports       → bỏ import_dlls + import_apis, giữ phần còn lại
#   no_exports       → bỏ export_functions, giữ phần còn lại
#   no_strings       → bỏ strings, giữ phần còn lại
#   no_sections      → bỏ sections, giữ phần còn lại
#   no_pe_header     → bỏ pe_info (header metadata), giữ phần còn lại
#   no_cfgs          → bỏ CFG (control flow graph) trong reversed_info
#   no_hash_imports  → bỏ cả hashes + import_dlls + import_apis
#   no_hash_cfgs     → bỏ cả hashes + CFG trong reversed_info
#
# Đọc kết quả: nếu bỏ nhóm X mà F1 giảm nhiều → X quan trọng
FEATURE_SETS = {
    "full":            "Baseline: toàn bộ general_info + reversed_info",
    "no_reversed":     "Bỏ reversed_info (IDA Pro), giữ toàn bộ general_info",
    "no_hash":         "Bỏ hashes (md5/sha1/sha256), giữ phần còn lại",
    "no_imports":      "Bỏ import_dlls + import_apis, giữ phần còn lại",
    "no_exports":      "Bỏ export_functions, giữ phần còn lại",
    "no_strings":      "Bỏ strings, giữ phần còn lại",
    "no_sections":     "Bỏ sections, giữ phần còn lại",
    "no_cfgs":         "Bỏ CFG (control flow graph) trong reversed_info",
    "no_hash_imports": "Bỏ hashes + import_dlls + import_apis, giữ phần còn lại",
    "no_hash_cfgs":    "Bỏ hashes + CFG trong reversed_info, giữ phần còn lại",
}
DEFAULT_FEATURE_SET = "full"

# ── Default dataset paths (DikeDataset_processed) ───────────────
_BASE = Path("Processed_Dike_full")
DEFAULT_BENIGN_GENERAL  = _BASE / "DikeBenign_general_info"
DEFAULT_BENIGN_REVERSED = _BASE / "DikeBenign_reversed_info"
DEFAULT_MALWARE_GENERAL = _BASE / "DikeMalware_general_info"
DEFAULT_MALWARE_REVERSED= _BASE / "DikeMalware_reversed_info"


# ════════════════════════════════════════════════════
# REVERSED INFO TRUNCATOR  (giữ nguyên từ Dike script)
# ════════════════════════════════════════════════════

def truncate_cfg_from_reversed(rev: dict) -> dict:
    """
    Bỏ CFG (control flow graph) khỏi reversed_info:
      - Bỏ key 'file_call_graph' ở root
      - Bỏ key 'cfg' trong mỗi function object
    Trả về bản copy đã lọc.
    """
    import copy
    rev = copy.deepcopy(rev)
    rev.pop("file_call_graph", None)
    for fn in rev.get("functions", []):
        fn.pop("cfg", None)
    return rev

def truncate_reversed_info(rev: dict, max_chars: int = MAX_REV_CHARS) -> dict:
    """Giảm kích thước reversed JSON xuống ≤ max_chars ký tự."""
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


# ════════════════════════════════════════════════════
# DATASET LOADERS
# ════════════════════════════════════════════════════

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
) -> list[dict]:
    """Load toàn bộ samples từ Dike flat folders. Trả về list có is_malware_gt."""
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


# ════════════════════════════════════════════════════
# SAMPLE CAP (giới hạn số samples mỗi class)
# ════════════════════════════════════════════════════

def cap_samples(samples: list[dict],
                max_per_class: int,
                seed: int = 42) -> list[dict]:
    """
    Giữ tối đa max_per_class samples cho mỗi class (benign/malware).
    Chọn ngẫu nhiên (stratified) để đảm bảo tính đại diện.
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
    print(f"  [cap] Giữ {len(malware)} malware + {len(benign)} benign "
          f"(max_per_class={max_per_class})")
    return result


# ════════════════════════════════════════════════════
# FEATURE-SET FILTER (tách lớp đặc trưng)
# ════════════════════════════════════════════════════

def filter_general_by_feature_set(general: dict, feature_set: str) -> dict:
    """
    Ablation "drop-one-out": bỏ 1 nhóm đặc trưng, giữ phần còn lại.

    Cấu trúc thực tế của general.json (DikeDataset):
      file_name, raw_size_bytes, file_type, is_packed, packer_name,
      hashes           → {md5, sha1, sha256}
      pe_info          → {machine, num_sections, compile_time, subsystem, ...}
      sections[]       → [{name, entropy, raw_size, characteristics, ...}]
      import_dlls[]    → [dll_name, ...]
      import_apis[]    → [{dll, name, ordinal}, ...]
      export_functions[]
      strings[]        → extracted strings
      strings_count, strings_method, timestamp_extracted, errors, warnings

    Từng feature_set bỏ đi 1 nhóm (hoặc tổ hợp nhóm):
      full            → giữ nguyên (không bỏ gì)
      no_reversed     → giữ nguyên general (reversed bị bỏ ở build_user_prompt)
      no_cfgs         → giữ nguyên general (CFG bị bỏ khỏi reversed ở build_user_prompt)
      no_hash         → bỏ 'hashes'
      no_imports      → bỏ 'import_dlls' + 'import_apis'
      no_exports      → bỏ 'export_functions'
      no_strings      → bỏ 'strings', 'strings_count', 'strings_method'
      no_sections     → bỏ 'sections'
      no_pe_header    → bỏ 'pe_info'
      no_hash_imports → bỏ 'hashes' + 'import_dlls' + 'import_apis'
      no_hash_cfgs    → bỏ 'hashes' (CFG bị bỏ ở build_user_prompt)
    """
    import copy

    if feature_set in ("full", "no_reversed", "no_cfgs", "no_hash_cfgs"):
        # no_cfgs / no_hash_cfgs: CFG được xử lý phía reversed_info
        # no_hash_cfgs còn bỏ thêm hashes
        if feature_set == "no_hash_cfgs":
            g = copy.deepcopy(general)
            g.pop("hashes", None)
            return g
        return general  # không lọc general_info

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
    Tách dataset thành (few_shot_set, test_set) theo tỉ lệ shot_pct%.
    Stratified: tỉ lệ benign/malware được giữ nguyên trong both splits.
    Trả về (few_shot_samples, test_samples).
    Nếu shot_pct == 0 → few_shot=[], test=toàn bộ.

    Số mẫu test CỐ ĐỊNH: với mọi shot_pct > 0, few-shot được lấy từ
    đầu danh sách (đã sort theo sha256) để test set là phần còn lại
    theo thứ tự xác định — không phụ thuộc random shuffle của shot_pct.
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
        """Lấy pct% từ đầu danh sách (tối thiểu 1 nếu pct>0 và lst không rỗng).
        Dùng seed-based shuffle trước để đảm bảo tính đại diện,
        nhưng shuffle cùng seed → kết quả xác định."""
        shuffled = list(lst)
        rng.shuffle(shuffled)
        n_take = max(1, math.ceil(len(shuffled) * pct / 100))
        n_take = min(n_take, len(shuffled))
        return shuffled[:n_take], shuffled[n_take:]

    mal_shot, mal_test   = _take(malware_samples, shot_pct)
    ben_shot, ben_test   = _take(benign_samples, shot_pct)

    few_shot = mal_shot + ben_shot
    test_set = mal_test + ben_test + other_samples

    # Giới hạn số few-shot examples để không quá dài prompt
    if len(few_shot) > MAX_FEWSHOT_EXAMPLES:
        rng.shuffle(few_shot)
        # Vẫn đảm bảo stratified khi cắt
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


# ════════════════════════════════════════════════════
# PROMPT BUILDER
# ════════════════════════════════════════════════════

SYSTEM_PROMPT = """You are an expert malware analyst with 10+ years of experience in reverse engineering,
threat intelligence, and incident response. You analyze PE binaries to determine if they are malicious."""


def _format_fewshot_example(sample: dict, idx: int) -> str:
    """
    Chuyển 1 sample có ground truth thành chuỗi few-shot example cho prompt.
    Chỉ dùng general_info (đã cắt ngắn) + verdict thực tế.
    """
    verdict_str = "YES, this is malware" if sample["is_malware_gt"] else "NO, this is benign"
    label_str   = "Malware" if sample["is_malware_gt"] else "Benign"

    # Cắt general_info để tránh prompt quá dài
    general_str = json.dumps(sample["general"], indent=2, ensure_ascii=False)
    if len(general_str) > MAX_GENERAL_PER_FEWSHOT:
        # Giữ chỉ một số trường quan trọng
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
    """Tạo phần few-shot examples trong prompt."""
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
    """Xây dựng prompt với few-shot block động và feature-set filtering."""

    fewshot_block = build_fewshot_block(few_shot_samples)

    # Lọc general_info theo feature_set
    filtered_general = filter_general_by_feature_set(general_info, feature_set)
    general_str = json.dumps(filtered_general, indent=2, ensure_ascii=False)

    # Bỏ reversed_info nếu feature_set == no_reversed
    # Bỏ CFG trong reversed_info nếu feature_set == no_cfgs / no_hash_cfgs
    use_reversed  = (feature_set not in ("no_reversed",)) and reversed_info is not None
    strip_cfg     = feature_set in ("no_cfgs", "no_hash_cfgs")
    reversed_section = ""
    if use_reversed:
        rev_data    = truncate_cfg_from_reversed(reversed_info) if strip_cfg else reversed_info
        rev_trimmed = truncate_reversed_info(rev_data, max_chars=max_rev_chars)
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

    # Mô tả feature_set cho LLM biết nhóm nào đã bị bỏ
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


# ════════════════════════════════════════════════════
# API CALLER
# ════════════════════════════════════════════════════

def call_llm(model_id: str, user_prompt: str, api_key: str,
             max_retries: int = 3, retry_delay: float = 5.0) -> dict:

    # Một số model mới (o-series, claude-opus-4+, gemini-3.5+) không chấp nhận temperature
    # → thử với temperature trước, nếu 400 thì retry không có temperature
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
    use_temperature = True  # thử có temperature trước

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
                # Model không chấp nhận temperature → bỏ đi, retry ngay
                print(f"\n    [info] model={model_id} không hỗ trợ temperature, "
                      f"thử lại không có temperature...", end="", flush=True)
                use_temperature = False
                continue  # không tốn lượt retry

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


# ════════════════════════════════════════════════════
# TOKEN COUNTER
# ════════════════════════════════════════════════════

def estimate_token_count(text: str) -> int:
    """
    Ước tính số token từ chuỗi văn bản theo quy tắc xấp xỉ phổ biến:
    ~4 ký tự / token (phù hợp với GPT-4/Claude/Gemini tiếng Anh).
    Đây là ước tính nhanh không cần tokenizer riêng.
    """
    return max(1, len(text) // 4)


def compute_token_stats(results: list[dict]) -> dict:
    """
    Tính thống kê token cho một thí nghiệm:
      - tokens_in_*   : prompt tokens (từ API nếu có, fallback estimated)
      - tokens_out_*  : completion tokens (từ API)
      - tokens_estimated_* : ước tính từ estimate_token_count (prompt)
      - total_tokens_api   : tổng token thực tế từ API (in + out)
      - total_tokens_estimated : tổng token ước tính (in_estimated + out_api)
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


# ════════════════════════════════════════════════════
# METRICS
# ════════════════════════════════════════════════════

def compute_metrics(results: list[dict]) -> dict:
    """Tính đầy đủ metrics (confusion matrix + classification nếu có GT)."""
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

    # Gắn thêm token stats
    metrics["token_stats"] = compute_token_stats(results)

    return metrics


# ════════════════════════════════════════════════════
# RUNNER — một lần chạy (1 model × 1 shot_pct)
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
    feature_set:      str   = DEFAULT_FEATURE_SET,
) -> list[dict]:
    """
    Chạy đánh giá cho 1 (model, shot_pct, feature_set).
    Hỗ trợ resume: đọc kết quả cũ từ JSONL nếu có.
    Trả về list[record] (toàn bộ kết quả test set).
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

            # Ước tính token prompt (system + user) trước khi gọi API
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


# ════════════════════════════════════════════════════
# COMPARISON TABLE BUILDERS
# ════════════════════════════════════════════════════

METRIC_COLS = [
    ("accuracy",    "Acc"),
    ("precision",   "Prec"),
    ("recall",      "Recall"),
    ("f1_score",    "F1"),
    ("specificity", "Spec"),
    ("avg_confidence",   "Conf"),
    ("avg_latency_s",    "Lat(s)"),
    ("error_rate",       "ErrRate"),
    # token stats — đọc từ metrics["token_stats"]
    ("_tok_in_total",    "TokIn_tot"),
    ("_tok_out_total",   "TokOut_tot"),
    ("_tok_est_total",   "TokEst_tot"),
    ("_tok_in_avg",      "TokIn_avg"),
]


def _row_values(metrics: dict) -> list[str]:
    """Chuyển metrics dict → list[str] cho 1 hàng bảng."""
    ts  = metrics.get("token_stats", {})
    # Ghép token stats vào dict phẳng để tra cứu theo key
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
    Trả về (txt_table, csv_rows).
    Bảng có cấu trúc: rows = (model, shot_pct, feature_set), cols = metrics.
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

        lines.append("  " + divider)  # separator giữa các model

    lines += [
        "",
        "  Column legend:",
        "  Shot%       = % dataset used as few-shot examples (0% = zero-shot)",
        "  FeatureSet  = feature subset fed to LLM (full/no_reversed/no_hash/no_imports/...)",
        "  N_test      = số samples trong test set",
        "  Acc         = Accuracy       = (TP+TN)/(TP+TN+FP+FN)",
        "  Prec        = Precision      = TP/(TP+FP)",
        "  Recall      = Recall/TPR     = TP/(TP+FN) — malware detection rate",
        "  F1          = F1 Score       = 2*Prec*Recall/(Prec+Recall)",
        "  Spec        = Specificity    = TN/(TN+FP) — benign detection rate",
        "  Conf        = Avg confidence score",
        "  Lat(s)      = Avg API latency (seconds)",
        "  ErrRate     = API error rate",
        "  TokIn_tot   = Total prompt tokens (từ API)",
        "  TokOut_tot  = Total completion tokens (từ API)",
        "  TokEst_tot  = Total estimated prompt tokens (ước tính ~4 chars/token)",
        "  TokIn_avg   = Avg prompt tokens per sample (từ API)",
        "=" * len(divider),
    ]

    return "\n".join(lines), csv_rows


def print_compact_table(all_results: dict, shot_pcts: list[int], feature_sets: list[str]):
    """In bảng gọn lên terminal với từng metric group."""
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


# ════════════════════════════════════════════════════
# MAIN EXPERIMENT LOOP
# ════════════════════════════════════════════════════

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

    # ── Cap số samples mỗi class ──────────────────────────────────
    if max_samples_per_class > 0:
        all_samples = cap_samples(all_samples, max_samples_per_class, seed=seed)

    n_mal = sum(1 for s in all_samples if s["is_malware_gt"] is True)
    n_ben = sum(1 for s in all_samples if s["is_malware_gt"] is False)
    print(f"\n[*] Dataset (sau cap): {len(all_samples)} total  ({n_mal} malware, {n_ben} benign)")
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

                # Print metrics inline
                _print_inline_metrics(model_id, pct, len(few_shot), metrics, fs)

    # ── Lưu summary JSON ─────────────────────────────────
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

    # ── Build & save comparison table ────────────────────
    txt_table, csv_rows = build_comparison_table(
        all_results, sorted(shot_pcts), feature_sets
    )

    table_path = output_dir / "fewshot_comparison_table.txt"
    table_path.write_text(txt_table, encoding="utf-8")

    csv_path = output_dir / "fewshot_comparison.csv"
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerows(csv_rows)

    # ── Print compact summary ─────────────────────────────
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


# ════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Few-shot experiment: compare LLM performance at 0/1/5/10% few-shot",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Dùng default dataset (DikeDataset_processed) — chỉ cần api-key:
  python 4.assess_LLMs_fewshot_ablation.py --api-key YOUR_KEY --models claude --shot-pcts 0 5 10

  # Thí nghiệm feature-set — so sánh tầm quan trọng của hash vs imports vs exports:
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --models claude \\
      --shot-pcts 0 --feature-set hash_only imports_only exports_only full

  # Giới hạn số samples (mặc định 150+150):
  python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --max-samples 50

  # Tùy chỉnh dataset:
  python 4.assess_LLMs_fewshot_ablation.py \\
      --api-key KEY \\
      --benign-general  TestLLM_10files/benign_pe_general_info \\
      --malware-general TestLLM_10files/malware_10_pe_general_info \\
      --shot-pcts 0 1 5 10
        """
    )

    parser.add_argument("--api-key", required=True,
                        help="API key cho orimise.com")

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
                     help=f"Danh sách tỷ lệ few-shot (%%) (default: {DEFAULT_SHOT_PCTS})")
    exp.add_argument("--seed", type=int, default=42,
                     help="Random seed cho stratified split (default: 42)")
    exp.add_argument("--models", nargs="*",
                     help="Chọn model: gpt claude gemini (default: cả 3)")
    exp.add_argument("--max-rev-chars", type=int, default=MAX_REV_CHARS,
                     help=f"Giới hạn ký tự reversed info trong prompt "
                          f"(default: {MAX_REV_CHARS:,})")
    exp.add_argument("--max-samples", type=int, default=DEFAULT_MAX_SAMPLES_PER_CLASS,
                     metavar="N",
                     help=f"Số samples tối đa mỗi class (benign/malware) để tiết kiệm "
                          f"chi phí API. 0 = không giới hạn. "
                          f"(default: {DEFAULT_MAX_SAMPLES_PER_CLASS})")
    exp.add_argument("--feature-set", nargs="+",
                     default=[DEFAULT_FEATURE_SET],
                     choices=list(FEATURE_SETS.keys()),
                     metavar="FS",
                     help=(
                         "Ablation drop-one-out: bỏ 1 nhóm đặc trưng, giữ phần còn lại. "
                         "Có thể chỉ định nhiều giá trị. "
                         f"Choices: {', '.join(FEATURE_SETS.keys())}. "
                         f"(default: {DEFAULT_FEATURE_SET})\n"
                         "  full            = baseline (không bỏ gì)\n"
                         "  no_reversed     = bỏ reversed_info (IDA Pro)\n"
                         "  no_hash         = bỏ hashes\n"
                         "  no_imports      = bỏ import_dlls + import_apis\n"
                         "  no_exports      = bỏ export_functions\n"
                         "  no_strings      = bỏ strings\n"
                         "  no_sections     = bỏ sections\n"
                         "  no_cfgs         = bỏ CFG trong reversed_info\n"
                         "  no_hash_imports = bỏ hashes + import_dlls + import_apis\n"
                         "  no_hash_cfgs    = bỏ hashes + CFG trong reversed_info\n"
                         "Đọc kết quả: F1(full) - F1(no_X) = contribution của X"
                     ))

    # Common
    parser.add_argument("--output",  default="fewshot_results",
                        help="Thư mục lưu kết quả (default: fewshot_results)")
    parser.add_argument("--delay",   type=float, default=1.0,
                        help="Delay giữa API calls (giây, default: 1.0)")

    args = parser.parse_args()

    # Filter models
    global MODELS
    if args.models:
        MODELS = {k: v for k, v in MODELS.items() if k in args.models}
        if not MODELS:
            print(f"[ERR] Không tìm thấy model nào trong: {args.models}")
            return

    # Validate dataset args — giờ có default nên chỉ cần check path tồn tại
    bg = Path(args.benign_general)
    br = Path(args.benign_reversed) if args.benign_reversed else None
    mg = Path(args.malware_general)
    mr = Path(args.malware_reversed) if args.malware_reversed else None

    # Chỉ dùng reversed nếu folder tồn tại
    br = br if (br and br.exists()) else None
    mr = mr if (mr and mr.exists()) else None

    if not bg.exists() and not mg.exists():
        print(f"[ERR] Không tìm thấy thư mục dataset:\n  {bg}\n  {mg}")
        print("  Hãy chỉ định --benign-general / --malware-general đúng đường dẫn.")
        return

    # Validate shot_pcts
    for pct in args.shot_pcts:
        if not (0 <= pct <= 50):
            print(f"[ERR] shot_pct phải trong khoảng 0–50, nhận được: {pct}")
            return

    # Validate feature-set
    feature_sets = args.feature_set
    for fs in feature_sets:
        if fs not in FEATURE_SETS:
            print(f"[ERR] feature-set không hợp lệ: '{fs}'. "
                  f"Chọn trong: {', '.join(FEATURE_SETS.keys())}")
            return

    # Thông báo nếu bỏ reversed_info do feature_set
    if br is None and mr is None and "full" in feature_sets:
        print("[WARN] Không tìm thấy reversed folders → feature_set='full' "
              "sẽ không có reversed_info.")

    # Load dataset
    print("\n[*] Loading Dike dataset...")
    print(f"  benign-general  : {bg}")
    print(f"  benign-reversed : {br}")
    print(f"  malware-general : {mg}")
    print(f"  malware-reversed: {mr}")
    all_samples = load_dike_samples(bg, br, mg, mr)

    if not all_samples:
        print("[ERR] Không tìm thấy sample nào.")
        return

    if not any(s["is_malware_gt"] is not None for s in all_samples):
        print("[ERR] Không có ground truth — không thể tính metrics. "
              "Kiểm tra lại tên thư mục (cần chứa 'benign' hoặc 'malware').")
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