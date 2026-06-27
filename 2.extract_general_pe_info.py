#!/usr/bin/env python3
"""
General PE Information Extractor
Reads extracted PE files and extracts static analysis features.
Includes enhanced packer detection with confidence scoring.
"""

import os
import sys
import json
import hashlib
import struct
import subprocess
import re
import shutil
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Tuple, Dict, Set, List
import traceback

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False
    print("[WARN] pefile not installed. PE parsing will be limited.")

try:
    import magic
    HAS_MAGIC = True
except ImportError:
    HAS_MAGIC = False

try:
    import lief
    HAS_LIEF = True
except Exception:
    HAS_LIEF = False

# try:
#     # Check if flare-floss is available
#     result = subprocess.run(['floss', '--version'], capture_output=True, timeout=5)
#     HAS_FLOSS = result.returncode == 0
#     if HAS_FLOSS:
#         print("[INFO] flare-floss detected and available")
# except Exception:
#     HAS_FLOSS = False
#     print("[WARN] flare-floss not found. Install with: pip install flare-floss")

# ── Constants ──────────────────────────────────────────────────────────────────
PE_MAGIC = [b'MZ', b'ZM']


# ── Helpers ────────────────────────────────────────────────────────────────────

def compute_hashes(filepath: Path) -> dict:
    """Compute MD5, SHA1, SHA256 hashes of file."""
    h_md5    = hashlib.md5()
    h_sha1   = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h_md5.update(chunk)
                h_sha1.update(chunk)
                h_sha256.update(chunk)
        return {
            'md5':    h_md5.hexdigest(),
            'sha1':   h_sha1.hexdigest(),
            'sha256': h_sha256.hexdigest(),
        }
    except Exception as e:
        return {'md5': None, 'sha1': None, 'sha256': None, 'error': str(e)}


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Kill a process and all its children (important on Windows where floss spawns child procs)."""
    try:
        if sys.platform == 'win32':
            # taskkill /F /T kills the whole process tree
            subprocess.run(
                ['taskkill', '/F', '/T', '/PID', str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        else:
            import signal
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        pass
    finally:
        try:
            proc.kill()
        except Exception:
            pass


def _run_subprocess_capture_output(cmd: List[str], timeout: int) -> Tuple[int, str, str]:
    """Run a subprocess command and return (returncode, stdout, stderr).

    After a timeout, the entire process tree is killed (critical on Windows
    where floss may spawn child processes), then the pipes are drained with a
    short safety timeout so this function never hangs indefinitely.
    """
    kwargs = {}
    if sys.platform != 'win32':
        # Put process in its own group so we can kill the whole tree on Unix
        kwargs['start_new_session'] = True

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kwargs
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        # Drain remaining pipe data with a short safety timeout; discard output
        try:
            proc.communicate(timeout=5)
        except Exception:
            pass
        raise
    return proc.returncode, out, err


def _parse_die_cli_packer(die_json: dict) -> Tuple[Optional[bool], Optional[str]]:
    packed = None
    packer_name = None

    if isinstance(die_json, dict):
        status = die_json.get('status')
        if isinstance(status, str):
            packed = status.lower() == 'packed'

        detects = die_json.get('detects')
        if isinstance(detects, (list, tuple)):
            for detect in detects:
                if not isinstance(detect, dict):
                    continue
                if detect.get('type') == 'packer' or 'packer' in str(detect.get('string', '')).lower():
                    name = str(detect.get('name', '')).strip()
                    version = str(detect.get('version', '')).strip()
                    if name:
                        packer_name = f"{name} {version}".strip() if version else name
                        break
    return packed, packer_name


def _lief_extract_import_dlls(binary) -> List[str]:
    """Return a list of imported DLL names (from test_lief_extractor logic)."""
    dlls: List[str] = []
    for imp in getattr(binary, 'imports', []) or []:
        name = getattr(imp, 'name', None)
        if name and name not in dlls:
            dlls.append(name)
    return dlls


def _lief_extract_import_apis(binary) -> List[dict]:
    """
    Return imported functions as list of dicts:
        {'dll': str, 'name': str|None, 'ordinal': int|None}
    """
    apis: List[dict] = []
    seen: set = set()
    for imp in getattr(binary, 'imports', []) or []:
        dll = getattr(imp, 'name', '') or ''
        for entry in getattr(imp, 'entries', []) or []:
            fn_name = None
            ordinal = None
            if hasattr(entry, 'name') and entry.name:
                fn_name = str(entry.name)
            if hasattr(entry, 'ordinal'):
                ordinal = int(entry.ordinal)
            display = fn_name or (f"Ordinal_{ordinal}" if ordinal is not None else None)
            if display is None:
                continue
            key = (dll.lower(), display.lower())
            if key not in seen:
                seen.add(key)
                apis.append({'dll': dll, 'name': fn_name, 'ordinal': ordinal})
    return apis


def _lief_extract_export_functions(binary) -> List[dict]:
    """
    Return exported symbols as list of dicts:
        {'name': str|None, 'ordinal': int|None, 'address': str}
    """
    exports: List[dict] = []

    # Method 1: binary.exported_functions (LIEF >= 0.12)
    exp_funcs = getattr(binary, 'exported_functions', None)
    if exp_funcs:
        for e in exp_funcs:
            name    = e if isinstance(e, str) else getattr(e, 'name', None)
            ordinal = getattr(e, 'ordinal', None)
            addr    = getattr(e, 'address', None)
            exports.append({
                'name':    str(name) if name else None,
                'ordinal': int(ordinal) if ordinal is not None else None,
                'address': hex(addr) if addr is not None else '0x0',
            })
        return exports

    # Method 2: binary.get_export() -> lief.PE.Export object
    try:
        exp_obj = binary.get_export()
        if exp_obj is not None:
            for entry in getattr(exp_obj, 'entries', []) or []:
                name    = getattr(entry, 'name', None)
                ordinal = getattr(entry, 'ordinal', None)
                addr    = getattr(entry, 'address', None)
                exports.append({
                    'name':    str(name) if name else None,
                    'ordinal': int(ordinal) if ordinal is not None else None,
                    'address': hex(addr) if addr is not None else '0x0',
                })
    except Exception:
        pass

    return exports


def _lief_extract_strings(binary, min_len: int = 4) -> List[str]:
    """
    Extract printable strings from raw section data via LIEF.
    Covers ASCII and UTF-16 LE runs of at least min_len characters.
    """
    strings: List[str] = []
    seen: set = set()

    ascii_re = re.compile(rb'[ -~]{' + str(min_len).encode() + rb',}')
    utf16_re = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_len).encode() + rb',}')

    for section in getattr(binary, 'sections', []) or []:
        try:
            raw: bytes = bytes(section.content)
        except Exception:
            continue

        for m in ascii_re.finditer(raw):
            try:
                s = m.group().decode('ascii', errors='ignore').strip()
                if s and s not in seen:
                    seen.add(s)
                    strings.append(s)
            except Exception:
                pass

        for m in utf16_re.finditer(raw):
            try:
                s = m.group().decode('utf-16-le', errors='ignore').strip()
                if s and s not in seen:
                    seen.add(s)
                    strings.append(s)
            except Exception:
                pass

    return strings


def _lief_parse_safe(filepath: Path):
    """
    Parse a PE with LIEF, working around its inability to handle
    non-ASCII / Unicode paths on Windows by copying the file to a
    temporary ASCII-safe location first.
    Returns the lief binary object, or None on failure.
    """
    # Fast path: try the original path first
    try:
        binary = lief.parse(str(filepath))
        if binary is not None:
            return binary
    except Exception:
        pass

    # Slow path: copy to a temp file with a plain ASCII name
    try:
        suffix = filepath.suffix or '.bin'
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
            tmp_path = tmp.name
        shutil.copy2(str(filepath), tmp_path)
        try:
            binary = lief.parse(tmp_path)
            return binary
        finally:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
    except Exception:
        return None


def extract_imports_exports_strings_lief(filepath: Path) -> Tuple[List[str], List[dict], List[dict], List[str]]:
    """
    Use LIEF to extract:
      - import_dlls       : List[str]
      - import_apis       : List[{'dll', 'name', 'ordinal'}]
      - export_functions  : List[{'name', 'ordinal', 'address'}]
      - strings           : List[str]  (from section raw data)
    """
    empty: Tuple[List[str], List[dict], List[dict], List[str]] = ([], [], [], [])
    if not HAS_LIEF:
        return empty

    try:
        binary = _lief_parse_safe(filepath)
        if binary is None:
            return empty

        import_dlls      = _lief_extract_import_dlls(binary)
        import_apis      = _lief_extract_import_apis(binary)
        export_functions = _lief_extract_export_functions(binary)
        strings          = _lief_extract_strings(binary)

        return import_dlls, import_apis, export_functions, strings

    except Exception:
        return empty


def extract_die_info(filepath: Path) -> dict:
    """Extract packer/import/export metadata from diec CLI only."""
    result = {
        'is_packed': None,
        'packer_name': None,
        'import_dlls': [],
        'import_apis': [],
        'export_functions': [],
    }

    try:
        proc = subprocess.run(
            ['diec', '-d', '-j', str(filepath)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0 and proc.stdout:
            die_json = json.loads(proc.stdout)
            packed, packer_name = _parse_die_cli_packer(die_json)
            if packed is not None:
                result['is_packed'] = packed
            if packer_name:
                result['packer_name'] = packer_name

            # Extract import names if present in diec JSON
            if isinstance(die_json, dict):
                imports = die_json.get('imports')
                if isinstance(imports, (list, tuple)):
                    result['import_apis'] = [str(x) for x in imports if x is not None]
                exports = die_json.get('exports')
                if isinstance(exports, (list, tuple)):
                    result['export_functions'] = [str(x) for x in exports if x is not None]
    except Exception:
        pass

    return result


def extract_strings_with_floss(filepath: Path, floss_timeout: int) -> Tuple[List[str], str]:
    """
    Extract strings using flare-floss.
    Returns (strings_list, method_used).
    Falls back to LIEF section scan if flare-floss is unavailable or fails.

    Automatically copies the file to a temp ASCII path when the original
    path contains non-ASCII characters (floss / underlying C lib limitation).

    Install flare-floss with: pip install flare-floss
    """
    if not HAS_FLOSS:
        return [], 'no_floss'

    # Ensure floss receives an ASCII-safe path
    orig_str = str(filepath)
    try:
        orig_str.encode('ascii')
        run_path = orig_str
        tmp_path = None
    except UnicodeEncodeError:
        # Copy to a temp file with an ASCII-only name
        try:
            suffix = filepath.suffix or '.bin'
            fd, tmp_path = tempfile.mkstemp(suffix=suffix)
            os.close(fd)
            shutil.copy2(orig_str, tmp_path)
            run_path = tmp_path
        except Exception as exc:
            return [], f'flare-floss_copy_error: {str(exc)[:80]}'

    try:
        returncode, stdout, stderr = _run_subprocess_capture_output(
            ['floss', run_path],
            floss_timeout,
        )
        if returncode == 0 and stdout.strip():
            strings = [s.strip() for s in stdout.splitlines() if s.strip()]
            return strings, 'flare-floss'
        else:
            err_hint = (stderr or stdout or '').strip().splitlines()
            err_msg  = err_hint[0][:120] if err_hint else 'unknown'
            return [], f'flare-floss_failed: {err_msg}'
    except subprocess.TimeoutExpired:
        return [], 'flare-floss_timeout'
    except Exception as exc:
        return [], f'flare-floss_error: {str(exc)[:80]}'
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass


# ── Main extraction ────────────────────────────────────────────────────────────

def extract_general_info(filepath: Path, floss_timeout: int) -> dict:
    """Extract general (static) info from a PE file."""
    info = {
        'file_name': filepath.name,
        'raw_size_bytes': 0,
        'hashes': {},
        'file_type': 'PE',
        'is_packed': False,
        'packer_name': None,
        'pe_info': {},
        'sections': [],
        'import_dlls': [],
        'import_apis': [],
        'export_functions': [],
        'strings': [],
        'strings_count': 0,
        'strings_method': None,
        'timestamp_extracted': datetime.now(timezone.utc).isoformat(),
        'errors': [],
        'warnings': [],
    }

    try:
        info['raw_size_bytes'] = filepath.stat().st_size
    except Exception as e:
        info['errors'].append(f'stat: {e}')

    info['hashes'] = compute_hashes(filepath)

    if HAS_MAGIC:
        try:
            info['file_type_magic'] = magic.from_file(str(filepath))
        except Exception:
            pass

    if not HAS_PEFILE:
        info['errors'].append('pefile not available')
        return info

    try:
        raw_data = filepath.read_bytes()
    except Exception as e:
        info['errors'].append(f'read: {e}')
        return info

    if len(raw_data) < 64:
        info['errors'].append('file_too_small: < 64 bytes')
        return info
    
    if raw_data[:2] not in PE_MAGIC:
        info['errors'].append('no_pe_magic_header')
        return info

    die_info = extract_die_info(filepath)
    if die_info.get('is_packed') is not None:
        info['is_packed'] = die_info['is_packed']
    if die_info.get('packer_name'):
        info['packer_name'] = die_info['packer_name']
        # set packed True when a packer name is present
        info['is_packed'] = True

    pe = None

    # Try PE parsing
    try:
        pe = pefile.PE(data=raw_data, fast_load=True)
    except (pefile.PEFormatError, OSError, ValueError, struct.error) as e:
        info['warnings'] = info.get('warnings', [])
        info['warnings'].append(f'standard_parse_failed: {str(e)[:80]}')
        
        try:
            pe_sig = b'PE\x00\x00'
            for offset in range(0, min(len(raw_data) - 4, 512)):
                if raw_data[offset:offset+4] == pe_sig:
                    info['pe_info']['pe_offset_found'] = hex(offset)
                    break
            
            if hasattr(pefile, 'PE'):
                try:
                    pe = pefile.PE(data=raw_data, fast_load=True, force=True)
                except Exception:
                    pass
        except Exception:
            pass
    except Exception as e:
        info['warnings'] = info.get('warnings', [])
        info['warnings'].append(f'unexpected_error: {str(e)[:80]}')
    
    if pe is None:
        info['warnings'].append('pe_parsing_failed_using_heuristics_only')
        return info

    # PE header info
    try:
        pe_info = {}
        if hasattr(pe, 'FILE_HEADER'):
            pe_info['machine'] = hex(pe.FILE_HEADER.Machine)
            pe_info['machine_name'] = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, 'UNKNOWN')
            pe_info['num_sections'] = pe.FILE_HEADER.NumberOfSections
            pe_info['characteristics'] = hex(pe.FILE_HEADER.Characteristics)
            if pe.FILE_HEADER.TimeDateStamp:
                try:
                    pe_info['compile_time'] = datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, tz=timezone.utc).isoformat()
                except (OSError, ValueError, OverflowError):
                    pe_info['compile_time'] = None
        if hasattr(pe, 'OPTIONAL_HEADER'):
            pe_info['optional_magic'] = hex(pe.OPTIONAL_HEADER.Magic) if hasattr(pe.OPTIONAL_HEADER, 'Magic') else None
            pe_info['subsystem'] = pe.OPTIONAL_HEADER.Subsystem if hasattr(pe.OPTIONAL_HEADER, 'Subsystem') else None
            pe_info['entry_point'] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint) if hasattr(pe.OPTIONAL_HEADER, 'AddressOfEntryPoint') else None
            pe_info['image_base'] = hex(pe.OPTIONAL_HEADER.ImageBase) if hasattr(pe.OPTIONAL_HEADER, 'ImageBase') else None
        if hasattr(pe, 'FILE_HEADER'):
            pe_info['dll'] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        info['pe_info'] = pe_info
    except Exception as e:
        info['errors'].append(f'pe_header: {str(e)[:100]}')

    # Sections
    try:
        if hasattr(pe, 'sections'):
            for s in pe.sections:
                try:
                    info['sections'].append({
                        'name':             s.Name.rstrip(b'\x00').decode('utf-8', errors='replace') if hasattr(s, 'Name') else 'UNKNOWN',
                        'virtual_address':  hex(s.VirtualAddress) if hasattr(s, 'VirtualAddress') else '0x0',
                        'virtual_size':     s.Misc_VirtualSize if hasattr(s, 'Misc_VirtualSize') else 0,
                        'raw_size':         s.SizeOfRawData if hasattr(s, 'SizeOfRawData') else 0,
                        'entropy':          round(s.get_entropy(), 4) if hasattr(s, 'get_entropy') else 0.0,
                        'characteristics':  hex(s.Characteristics) if hasattr(s, 'Characteristics') else '0x0',
                    })
                except Exception:
                    pass
    except Exception as e:
        info['errors'].append(f'sections: {str(e)[:100]}')

    # Packer detection is provided by diec only.

    # Extract imports / exports / strings via LIEF
    try:
        import_dlls, import_apis, export_functions, lief_strings = \
            extract_imports_exports_strings_lief(filepath)
        info['import_dlls']      = import_dlls       # List[str]
        info['import_apis']      = import_apis        # List[{'dll','name','ordinal'}]
        info['export_functions'] = export_functions   # List[{'name','ordinal','address'}]
    except Exception as e:
        info['errors'].append(f'imports_exports_lief: {str(e)[:100]}')
        lief_strings = []

    # # Strings: prefer FLOSS (deobfuscated), fall back to LIEF section scan
    # try:
    #     floss_strings, extraction_method = extract_strings_with_floss(filepath, floss_timeout=floss_timeout)
    #     if floss_strings:
    #         info['strings'] = floss_strings
    #         info['strings_method'] = extraction_method
    #     else:
    #         # floss unavailable / failed / returned nothing → use LIEF scan
    #         if extraction_method not in ('no_floss', 'flare-floss'):
    #             info['warnings'].append(f'floss_fallback: {extraction_method}')
    #         info['strings'] = lief_strings
    #         info['strings_method'] = 'lief_section_scan'
    # except Exception as e:
    #     info['errors'].append(f'strings_extraction: {str(e)[:100]}')
    #     info['strings'] = lief_strings
    #     info['strings_method'] = 'lief_section_scan_fallback'

    # # Update final count
    # info['strings_count'] = len(info['strings'])

    # Strings: dùng LIEF trước (nhanh hơn), fallback về FLOSS nếu LIEF trả về rỗng hoặc lỗi
    if lief_strings:
        info['strings'] = lief_strings
        info['strings_method'] = 'lief_section_scan'
    # else:
        # try:
        #     floss_strings, extraction_method = extract_strings_with_floss(filepath, floss_timeout=floss_timeout)
        #     if floss_strings:
        #         info['strings'] = floss_strings
        #         info['strings_method'] = extraction_method
        #     else:
        #         if extraction_method not in ('no_floss', 'flare-floss'):
        #             info['warnings'].append(f'floss_fallback: {extraction_method}')
        #         info['strings'] = []
        #         info['strings_method'] = extraction_method
        # except Exception as e:
        #     info['errors'].append(f'strings_extraction_floss: {str(e)[:100]}')
        #     info['strings'] = []
        #     info['strings_method'] = 'floss_error'
    info['strings_count'] = len(info['strings'])

    try:
        pe.close()
    except Exception:
        pass
    
    return info


def process_flat_folder(input_dir: Path, output_dir: Path, floss_timeout: int):
    """
    Process a flat folder where PE files sit directly inside input_dir.
    Structure: input_dir/file.exe  →  output_dir/file.general.json

    Use this for the 'benign' folder (no family subfolders).
    """
    input_dir  = input_dir.resolve()
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    stats = {
        'start_time': datetime.now(timezone.utc).isoformat(),
        'input_dir': str(input_dir),
        'total_pe_files': 0,
        'processed_ok': 0,
        'packed_count': 0,
        'packer_distribution': {},
        'errors': {},
        'warnings': {},
    }

    print(f"\n{'='*60}")
    print(f"  General PE Info Extractor  [flat mode]")
    print(f"  Input  : {input_dir}")
    print(f"  Output : {output_dir}")
    print(f"{'='*60}\n")

    for pe_file in sorted(input_dir.iterdir()):
        if not pe_file.is_file():
            continue
        stats['total_pe_files'] += 1
        safe_stem = pe_file.stem[:200]
        out_json  = output_dir / f'{safe_stem}.general.json'
        try:
            info = extract_general_info(pe_file, floss_timeout=floss_timeout)
            with open(out_json, 'w', encoding='utf-8') as f:
                json.dump(info, f, indent=2, ensure_ascii=False)
            stats['processed_ok'] += 1
            if info.get('is_packed'):
                stats['packed_count'] += 1
                pname = info.get('packer_name') or 'Unknown'
                stats['packer_distribution'][pname] = stats['packer_distribution'].get(pname, 0) + 1
            if info.get('errors'):
                stats['errors'][pe_file.name] = info['errors']
            if info.get('warnings'):
                stats['warnings'][pe_file.name] = info['warnings']
            print(f"  ✓ {pe_file.name}")
        except Exception as e:
            stats['errors'][pe_file.name] = [str(e)]
            traceback.print_exc()

    stats['end_time'] = datetime.now(timezone.utc).isoformat()

    summary_path = output_dir / 'SUMMARY.json'
    with open(summary_path, 'w', encoding='utf-8') as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)

    print(f"\n{'='*60}")
    print(f"  SUMMARY")
    print(f"{'='*60}")
    print(f"  Total PE files : {stats['total_pe_files']}")
    print(f"  Processed OK   : {stats['processed_ok']}")
    print(f"  Packed         : {stats['packed_count']}")
    if stats['packer_distribution']:
        print(f"\n  Packer distribution:")
        for pname, cnt in sorted(stats['packer_distribution'].items(), key=lambda x: -x[1]):
            print(f"    {pname:<30} {cnt}")
    print(f"\n  Output folder  : {output_dir}")
    print(f"{'='*60}\n")


def process_extracted_folder(extracted_dir: Path, output_dir: Path, floss_timeout: int):
    """
    Process all PE files in extracted folder and save general info JSON files.
    Organized by subfolder (archive name).
    """
    extracted_dir = extracted_dir.resolve()
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    
    stats = {
        'start_time': datetime.now(timezone.utc).isoformat(),
        'extracted_dir': str(extracted_dir),
        'total_pe_files': 0,
        'processed_ok': 0,
        'packed_count': 0,
        'packer_distribution': {},
        
        'errors': {},
        'warnings': {},
    }
    
    print(f"\n{'='*60}")
    print(f"  General PE Info Extractor")
    print(f"  Input  : {extracted_dir}")
    print(f"  Output : {output_dir}")
    print(f"{'='*60}\n")
    
    # Find all PE files organized by archive folders
    # no packer confidence tracking
    
    for archive_folder in sorted(extracted_dir.iterdir()):
            if not archive_folder.is_dir():
                continue
            
            family_name = archive_folder.name
            family_out = output_dir / family_name
            family_out.mkdir(parents=True, exist_ok=True)
            
            print(f"[→] Processing: {family_name}")
            
            for pe_file in sorted(archive_folder.rglob('*')):
                if not pe_file.is_file():
                    continue
                stats['total_pe_files'] += 1
                rel_path = pe_file.relative_to(archive_folder)
                safe_stem = rel_path.with_suffix('').as_posix().replace('/', '_').replace('\\', '_')[:200]
                out_json = family_out / f'{safe_stem}.general.json'
                try:
                    info = extract_general_info(pe_file, floss_timeout=floss_timeout)
                    with open(out_json, 'w', encoding='utf-8') as f:
                        json.dump(info, f, indent=2, ensure_ascii=False)
                    stats['processed_ok'] += 1
                    if info.get('is_packed'):
                        stats['packed_count'] += 1
                        pname = info.get('packer_name') or 'Unknown'
                        stats['packer_distribution'][pname] = stats['packer_distribution'].get(pname, 0) + 1
                        # packer confidence removed
                    if info.get('errors'):
                        stats['errors'][pe_file.name] = info['errors']
                    if info.get('warnings'):
                        stats['warnings'][pe_file.name] = info['warnings']
                    print(f"    ✓ {pe_file.name}")
                except Exception as e:
                    stats['errors'][pe_file.name] = [str(e)]
                    traceback.print_exc()
    
    # Calculate average confidence
    # avg_packer_confidence removed
    
    stats['end_time'] = datetime.now(timezone.utc).isoformat()
    
    # Save summary
    summary_path = output_dir / 'SUMMARY.json'
    with open(summary_path, 'w', encoding='utf-8') as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)
    
    # Print summary
    print(f"\n{'='*60}")
    print(f"  SUMMARY")
    print(f"{'='*60}")
    print(f"  Total PE files     : {stats['total_pe_files']}")
    print(f"  Processed OK       : {stats['processed_ok']}")
    print(f"  Packed             : {stats['packed_count']}")
    # avg packer confidence removed
    if stats['packer_distribution']:
        print(f"\n  Packer distribution:")
        for pname, cnt in sorted(stats['packer_distribution'].items(), key=lambda x: -x[1]):
            print(f"    {pname:<30} {cnt}")
    print(f"\n  Output folder : {output_dir}")
    print(f"{'='*60}\n")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Extract general PE information from extracted folder',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        'extracted_dir',
        nargs='?',
        default='./extracted_archives',
        help='Path to extracted PE files folder (default: ./extracted_archives)'
    )
    parser.add_argument(
        '-o', '--output',
        default='./pe_general_info',
        help='Output directory for JSON files (default: ./pe_general_info)'
    )
    parser.add_argument(
        '--flat',
        action='store_true',
        help='Flat mode: files sit directly in input folder (e.g. benign/file.exe). '
             'Default mode expects family subfolders (folder/family/file.exe).'
    )
    parser.add_argument(
        '--floss-timeout',
        type=int,
        default=5,
        help='Timeout in seconds for floss per file (default: 20 seconds)'
    )
    
    args = parser.parse_args()
    
    extracted_dir = Path(args.extracted_dir)
    if not extracted_dir.exists():
        print(f"[ERROR] Extracted directory not found: {extracted_dir}")
        sys.exit(1)
    
    if args.flat:
        process_flat_folder(extracted_dir, Path(args.output), floss_timeout=args.floss_timeout)
    else:
        process_extracted_folder(extracted_dir, Path(args.output), floss_timeout=args.floss_timeout)
    sys.exit(0)


if __name__ == '__main__':
    main()

# python39 .\2.extract_general_pe_info.py --flat TestLLM_10files\benign -o .\TestLLM_10files\benign_pe_general_info