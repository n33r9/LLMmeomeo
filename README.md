# LLMmeomeo

Experiment code and results for the paper **"Zero-Shot PE Malware Detection with Proprietary LLMs"**, which studies conditional feature removal (which static and reverse-engineered features an LLM actually needs) and inference cost.

The repository is a numbered pipeline of standalone Python scripts. Steps 1–3 turn PE files into JSON feature files, step 4 sends them to the LLMs, and scripts 5–10 recompute every number in the paper offline from the saved per-sample logs.

The dataset folders (`Database_Real/`, `Database_TestPEs/`, `Processed_*/malware/`) hold real malware samples.

## Requirements

- Python 3.12 (version used in the project).

- External tools, needed only for feature extraction (steps 1–3):
  - `7z` for AES-encrypted archives
  - `diec` (Detect It Easy CLI) for packer detection
  - `floss` is optional: strings currently come from the LIEF section scan in step 2
  - IDA Pro 9.x with Hex-Rays (`idat.exe`) for step 3
- An API key for an OpenAI-compatible `/chat/completions` endpoint

```bash
pip install -r requirements.txt
```

## Layout

| Path | Contents |
| --- | --- |
| `1.extract_archives.py` … `4.assess_LLMs_fewshot_ablation.py` | Extraction and LLM evaluation pipeline |
| `5.revision_stats.py` … `10.anti_analysis.py` | Offline analysis, with no API calls |
| `Revision_Stats/` | Outputs of scripts 5–10. Every number in the paper traces back to a file here |
| `Results_Dike_150_150/` | Original result batch: `full`, `no_hash`, `no_hash_imports`, `no_hash_cfgs` |
| `Results_Dike_150_150_rev*/` | Revision batch: `no_imports`, `no_graphs`, and a rerun of `full` |
| `Processed_Dike_full/`, `Processed_Dike_1000_1000/` | Feature JSONs extracted from DikeDataset |
| `Processed_TestDB_10/`, `Results_TestDB_10/` | 10-file set for a quick end-to-end check |
| `Database_Real/`, `Database_TestPEs/` | Raw samples |
| `Scripts_Test/` | Some of my test module|


## Pipeline

```bash
# 1. Unpack archives (zip/tar/7z) and keep only files with an MZ header
python 1.extract_archives.py <dataset_dir> -o ./extracted_archives [-p infected]

# 2. Static "general info" per PE -> <sha256>.general.json
#    Expects <dir>/<family>/<file>; pass --flat for <dir>/<file>
python 2.extract_general_pe_info.py <extracted_dir> -o ./pe_general_info [--flat]

# 3. IDA Pro headless "reversed info" -> <sha256>_reversed.json
python 3.extract_reversed_pe_info.py batch \
    --ida "C:\Program Files\IDA Professional 9.2\idat.exe" \
    --input <dir> --output <out> [--flat] [--workers 1] [--timeout 180]

# 4. LLM evaluation (few-shot ratio x feature-set ablation)
python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --models claude \
    --shot-pcts 0 --feature-set full no_hash no_cfgs \
    --max-samples 150 --output Results_X
```

### Feature sets

Each configuration removes one feature group from the prompt.

| Name | Removed |
| --- | --- |
| `full` | Nothing (baseline) |
| `no_hash` | MD5 / SHA-1 / SHA-256 |
| `no_hash_imports`, `no_hash_cfgs` | The two named groups together |

Reversed info is cut to 60,000 characters. `no_cfgs` strips the graphs first, so more functions can survive the cut than in `full`. `no_graphs` truncates first, so it keeps exactly the functions of `full` and differs only by the graphs.

## Reproducing the paper's numbers

The test set is a fixed 300 samples from DikeDataset (150 benign, 150 malware), listed in `Revision_Stats/test_manifest.csv`. Of these, 43 are not valid PE files, so results are reported on `all` (N=300) and on `pe_only` (N=257).

With the result logs in place, these scripts regenerate everything in `Revision_Stats/` without calling any API.

```bash
python 5.revision_stats.py        # metrics, coverage, bootstrap CIs, McNemar + Holm
python 6.audit_prompt_payload.py  # rebuilds the prompts and measures what the LLM received
python 7.baseline_ml.py           # Random Forest + XGBoost on the same features
python 8.error_analysis.py        # TP/FP/TN/FN/FAIL inventory, error taxonomy, groundedness
python 9.case_study.py            # per-sample write-ups -> Revision_Stats/case_studies/
python 10.anti_analysis.py        # packing / anti-debug / anti-VM strata vs. recall and FPR
```

To rerun the LLM evaluation on exactly the same 300 samples:

```bash
python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --shot-pcts 0 \
    --manifest Revision_Stats/test_manifest.csv --output Results_new
```

`--manifest` overrides `--max-samples` and aborts if a sample is missing or its label does not match.

### Reading the results

- Metrics are computed over valid responses only, meaning a parsed `VERDICT: YES` or `VERDICT: NO`. Coverage and end-to-end accuracy (failures counted as wrong) are reported separately.
- Compare configurations only within a batch. `full` against `full_rev` (the rerun in the revision batch) measures run-to-run agreement.
- The models evaluated are Claude Opus 4.7, Gemini 3.5 Flash and GPT-5.5.
- Some JSONL lines hold two records stuck together. Read the logs with `read_jsonl` from `5.revision_stats.py`.

## Quick check

The 10-file set exercises step 4 end to end with only a handful of API calls:

```bash
python 4.assess_LLMs_fewshot_ablation.py --api-key KEY --models claude --shot-pcts 0 \
    --benign-general  Processed_TestDB_10/benign_pe_general_info \
    --benign-reversed Processed_TestDB_10/benign_pe_reversed_info \
    --malware-general  Processed_TestDB_10/malware_10_pe_general_info \
    --malware-reversed Processed_TestDB_10/malware_10_pe_reversed_info \
    --output Results_check
```
