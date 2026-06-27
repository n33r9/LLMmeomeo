#!/usr/bin/env python3
"""
Test: LIEF-based PE feature extractor
Extracts import DLLs, import APIs, export functions, and strings from PE files.

Usage:
    python test_lief_extractor.py                        # scan default samples
    python test_lief_extractor.py path/to/file.exe       # single file
    python test_lief_extractor.py path/to/dir/           # all PE files in dir
"""

import sys
import re
from pathlib import Path

try:
    import lief
except ImportError:
    print("[ERROR] lief is not installed. Run: pip install lief")
    sys.exit(1)

# ── Constants ──────────────────────────────────────────────────────────────────
MIN_STRING_LEN = 4          # minimum printable character run to capture
MAX_STRINGS_DISPLAY = 30    # lines shown in console output (full list in result)
PE_MAGIC = (b'MZ', b'ZM')


# ── Core extractor ─────────────────────────────────────────────────────────────

def is_pe_file(path: Path) -> bool:
    """Quick check for MZ magic bytes."""
    try:
        with open(path, 'rb') as f:
            return f.read(2) in PE_MAGIC
    except OSError:
        return False


def extract_import_dlls(binary) -> list[str]:
    """Return a list of imported DLL names."""
    dlls = []
    for imp in getattr(binary, 'imports', []) or []:
        name = getattr(imp, 'name', None)
        if name and name not in dlls:
            dlls.append(name)
    return dlls


def extract_import_apis(binary) -> list[dict]:
    """
    Return imported functions as a list of dicts:
        {'dll': str, 'name': str|None, 'ordinal': int|None}
    """
    apis = []
    seen = set()
    for imp in getattr(binary, 'imports', []) or []:
        dll = getattr(imp, 'name', '') or ''
        for entry in getattr(imp, 'entries', []) or []:
            fn_name = None
            ordinal  = None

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


def extract_export_functions(binary) -> list[dict]:
    """
    Return exported symbols as a list of dicts:
        {'name': str|None, 'ordinal': int|None, 'address': str}
    """
    exports = []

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


def extract_strings_lief(binary, min_len: int = MIN_STRING_LEN) -> list[str]:
    """
    Extract printable strings from the PE's raw section data via LIEF.
    Covers both ASCII and UTF-16 LE runs of at least `min_len` characters.
    """
    strings: list[str] = []
    seen: set[str] = set()

    ascii_re  = re.compile(rb'[ -~]{' + str(min_len).encode() + rb',}')
    utf16_re  = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_len).encode() + rb',}')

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


def analyse_pe(filepath: Path) -> dict:
    """
    Full LIEF-based analysis of a single PE file.
    Returns a result dict with all extracted features.
    """
    result = {
        'file': str(filepath),
        'size_bytes': 0,
        'is_pe': False,
        'is_dll': False,
        'architecture': None,
        'entry_point': None,
        'import_dlls': [],
        'import_apis': [],
        'export_functions': [],
        'strings': [],
        'strings_count': 0,
        'errors': [],
    }

    try:
        result['size_bytes'] = filepath.stat().st_size
    except OSError as e:
        result['errors'].append(f'stat: {e}')
        return result

    if not is_pe_file(filepath):
        result['errors'].append('not a PE file (bad magic)')
        return result

    try:
        binary = lief.parse(str(filepath))
    except Exception as e:
        result['errors'].append(f'lief.parse: {e}')
        return result

    if binary is None:
        result['errors'].append('lief.parse returned None')
        return result

    result['is_pe'] = True

    # Basic header info
    try:
        header = getattr(binary, 'header', None)
        if header:
            machine = getattr(header, 'machine', None)
            if machine is not None:
                result['architecture'] = str(machine)
            chars = getattr(header, 'characteristics', 0)
            # LIEF >= 0.14 may return an int bitmask; IMAGE_FILE_DLL = 0x2000
            if isinstance(chars, int):
                result['is_dll'] = bool(chars & 0x2000)
            else:
                result['is_dll'] = any('DLL' in str(c) for c in (chars or []))
    except Exception as e:
        result['errors'].append(f'header: {e}')

    try:
        opt = getattr(binary, 'optional_header', None)
        if opt:
            ep = getattr(opt, 'addressof_entrypoint', None)
            result['entry_point'] = hex(ep) if ep is not None else None
    except Exception as e:
        result['errors'].append(f'optional_header: {e}')

    # Imports
    try:
        result['import_dlls'] = extract_import_dlls(binary)
    except Exception as e:
        result['errors'].append(f'import_dlls: {e}')

    try:
        result['import_apis'] = extract_import_apis(binary)
    except Exception as e:
        result['errors'].append(f'import_apis: {e}')

    # Exports
    try:
        result['export_functions'] = extract_export_functions(binary)
    except Exception as e:
        result['errors'].append(f'export_functions: {e}')

    # Strings
    try:
        result['strings'] = extract_strings_lief(binary)
        result['strings_count'] = len(result['strings'])
    except Exception as e:
        result['errors'].append(f'strings: {e}')

    return result


# ── Pretty printer ─────────────────────────────────────────────────────────────

def print_result(r: dict) -> None:
    sep = '-' * 60
    print(f'\n{"=" * 60}')
    print(f'  File : {Path(r["file"]).name}')
    print(f'  Size : {r["size_bytes"]:,} bytes')
    print(f'  PE   : {r["is_pe"]}   DLL: {r["is_dll"]}   '
          f'Arch: {r["architecture"]}   EP: {r["entry_point"]}')
    print('=' * 60)

    if r['errors']:
        print('  [!] Errors:')
        for e in r['errors']:
            print(f'      {e}')

    # ── Import DLLs ──────────────────────────────────────────
    print(f'\n  Import DLLs  [{len(r["import_dlls"])}]')
    print(sep)
    if r['import_dlls']:
        for dll in r['import_dlls']:
            print(f'    {dll}')
    else:
        print('    (none)')

    # -- Import APIs -----------------------------------------------------
    print(f'\n  Import APIs  [{len(r["import_apis"])}]')
    print(sep)
    if r['import_apis']:
        for api in r['import_apis']:
            label = api['name'] or f"Ordinal_{api['ordinal']}"
            print(f'    [{api["dll"]}]  {label}')
    else:
        print('    (none)')

    # -- Export Functions ------------------------------------------------
    print(f'\n  Export Functions  [{len(r["export_functions"])}]')
    print(sep)
    if r['export_functions']:
        for exp in r['export_functions']:
            label = exp['name'] or '<unnamed>'
            ord_  = f"  @{exp['ordinal']}" if exp['ordinal'] is not None else ''
            print(f'    {label}{ord_}  {exp["address"]}')
    else:
        print('    (none)')

    # -- Strings ---------------------------------------------------------
    print(f'\n  Strings  [{r["strings_count"]}]')
    print(sep)
    if r['strings']:
        for s in r['strings'][:MAX_STRINGS_DISPLAY]:
            # encode safely so cp1252 terminals don't crash
            safe = s.encode(sys.stdout.encoding, errors='replace').decode(sys.stdout.encoding)
            print(f'    {safe!r}')
        if r['strings_count'] > MAX_STRINGS_DISPLAY:
            print(f'    ... ({r["strings_count"] - MAX_STRINGS_DISPLAY} more)')
    else:
        print('    (none)')


# ── Entry point ────────────────────────────────────────────────────────────────

def collect_targets(args: list[str]) -> list[Path]:
    """Build a list of PE files to analyse from CLI args or defaults."""
    targets: list[Path] = []

    if not args:
        # Default: scan the script's own directory for known test binaries
        here = Path(__file__).parent
        candidates = sorted(here.glob('*.exe')) + sorted(here.glob('*.dll'))
        for p in candidates:
            if is_pe_file(p):
                targets.append(p)
        if not targets:
            print('[WARN] No PE files found in current directory.')
            print('       Pass a file or directory as argument:')
            print(f'         python {Path(__file__).name} path/to/file.exe')
        return targets

    for arg in args:
        p = Path(arg)
        if p.is_dir():
            for sub in sorted(p.rglob('*')):
                if sub.is_file() and is_pe_file(sub):
                    targets.append(sub)
        elif p.is_file():
            targets.append(p)
        else:
            print(f'[WARN] Not found: {p}')

    return targets


def main() -> None:
    targets = collect_targets(sys.argv[1:])

    if not targets:
        sys.exit(0)

    print(f'\n[INFO] lief version : {lief.__version__}')
    print(f'[INFO] Targets found: {len(targets)}')

    all_results = []
    for path in targets:
        print(f'\n[*] Analysing: {path}')
        r = analyse_pe(path)
        all_results.append(r)
        print_result(r)

    # ── Summary table ────────────────────────────────────────────────────────
    print(f'\n\n{"=" * 60}')
    print('  SUMMARY')
    print('=' * 60)
    print(f'  {"File":<30} {"DLLs":>5} {"APIs":>6} {"Exports":>8} {"Strings":>8}')
    print('-' * 60)
    for r in all_results:
        name = Path(r['file']).name[:30]
        print(f'  {name:<30} {len(r["import_dlls"]):>5} '
              f'{len(r["import_apis"]):>6} {len(r["export_functions"]):>8} '
              f'{r["strings_count"]:>8}')
    print('=' * 60)


if __name__ == '__main__':
    main()
