#!/usr/bin/env python3
"""
Archive Extraction Module
Handles ZIP, TAR, 7Z archives and saves extracted PE files to a new folder.
"""

import os
import sys
import zipfile
import tarfile
import hashlib
import subprocess
from pathlib import Path
from typing import Optional, List, Tuple


PE_MAGIC = [b'MZ', b'ZM']
ARCHIVE_EXTS = {'.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar'}


def is_pe_file(filepath: Path) -> bool:
    """Check if file has PE magic bytes (MZ)."""
    try:
        with open(filepath, 'rb') as f:
            magic = f.read(2)
        return magic in PE_MAGIC
    except Exception:
        return False


def find_7z_executable() -> Optional[str]:
    """Find 7z executable in system PATH and common installation paths."""
    import shutil
    
    # First try system PATH
    exe = shutil.which('7z')
    if exe:
        return exe
    
    # Common Windows installation paths
    common_paths = [
        r'C:\Program Files\7-Zip\7z.exe',
        r'C:\Program Files (x86)\7-Zip\7z.exe',
        r'C:\Program Files\7-Zip\7zG.exe',
    ]
    
    for path in common_paths:
        if os.path.exists(path):
            return path
    
    return None


def extract_archive(archive_path: Path, dest_dir: Path, password: Optional[str] = None) -> List[Path]:
    """
    Extract zip/tar archives, return list of extracted PE file paths.
    Handles standard compression and attempts fallback for unsupported formats like WinZip AES.
    """
    extracted = []
    try:
        if zipfile.is_zipfile(archive_path):
            with zipfile.ZipFile(archive_path, 'r') as zf:
                pwd = password.encode('utf-8') if password else None
                zf.extractall(dest_dir, pwd=pwd)
                extracted = [dest_dir / name for name in zf.namelist()]
        elif tarfile.is_tarfile(archive_path):
            with tarfile.open(archive_path, 'r:*') as tf:
                tf.extractall(dest_dir)
                extracted = [dest_dir / m.name for m in tf.getmembers() if m.isfile()]
    except RuntimeError as e:
        # Handle unsupported compression types (e.g., WinZip AES, type 99)
        if 'compression type' in str(e).lower() or 'unsupported' in str(e).lower():
            print(f"  [WARN] {archive_path.name}: {e} (attempting 7z extraction)")
            # Try to extract with 7z if available
            try:
                seven_z = find_7z_executable()
                if not seven_z:
                    print(f"  [SKIP] {archive_path.name}: 7z not found in PATH or common locations")
                    return extracted
                
                cmd = [seven_z, 'x', f'-o{dest_dir}', str(archive_path)]
                if password:
                    cmd.insert(2, f'-p{password}')
                
                result = subprocess.run(cmd, capture_output=True, timeout=120, text=True)
                if result.returncode == 0:
                    extracted = [p for p in dest_dir.rglob('*') if p.is_file()]
                    print(f"  [OK] Extracted with 7z: {archive_path.name}")
                else:
                    print(f"  [WARN] 7z extraction failed for {archive_path.name}: {result.stderr[:100]}")
            except subprocess.TimeoutExpired:
                print(f"  [SKIP] {archive_path.name}: 7z extraction timed out (120s)")
            except Exception as ex:
                print(f"  [WARN] 7z extraction error: {ex}")
        else:
            print(f"  [WARN] Cannot extract {archive_path.name}: {e}")
    except Exception as e:
        print(f"  [WARN] Cannot extract {archive_path.name}: {e}")
    return [p for p in extracted if p.is_file()]


def extract_all_archives(dataset_dir: Path, output_dir: Path, password: Optional[str] = None) -> int:
    """
    Recursively extract all archives from dataset_dir.
    Preserves original folder structure: dataset_dir/family/archive → output_dir/family/pe_files
    Returns total number of PE files extracted.
    """
    dataset_dir = dataset_dir.resolve()
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    
    pe_count = 0
    archive_count = 0
    
    print(f"\n{'='*60}")
    print(f"  Archive Extractor (Preserve Folder Structure)")
    print(f"  Input  : {dataset_dir}")
    print(f"  Output : {output_dir}")
    print(f"{'='*60}\n")
    
    # Find all archives recursively
    for archive_path in sorted(dataset_dir.rglob('*')):
        if not archive_path.is_file() or archive_path.suffix.lower() not in ARCHIVE_EXTS:
            continue
        
        archive_count += 1
        
        # Calculate relative path from dataset_dir and preserve folder structure
        try:
            rel_path = archive_path.relative_to(dataset_dir)
            # Get parent folder(s) - this is the family name (and any subfolders)
            family_parts = rel_path.parent.parts
            if family_parts:
                family_output = output_dir / Path(*family_parts)
            else:
                family_output = output_dir
            family_output.mkdir(parents=True, exist_ok=True)
        except ValueError:
            # Fallback if relative_to fails
            family_output = output_dir
        
        print(f"[→] Extracting: {archive_path.relative_to(dataset_dir)}")
        
        tmp_extract = output_dir / '__tmp__' / hashlib.md5(str(archive_path).encode()).hexdigest()[:8]
        tmp_extract.mkdir(parents=True, exist_ok=True)
        
        try:
            extracted_files = extract_archive(archive_path, tmp_extract, password=password)
            
            # Find PE files and move them to family folder
            for file_path in extracted_files:
                if is_pe_file(file_path):
                    dest = family_output / file_path.name
                    # Handle duplicate names
                    if dest.exists():
                        stem = dest.stem
                        suffix = dest.suffix
                        counter = 1
                        while dest.exists():
                            dest = family_output / f"{stem}_{counter}{suffix}"
                            counter += 1
                    file_path.rename(dest)
                    pe_count += 1
                    print(f"    ✓ {file_path.name} → {family_output.name}/")
        except Exception as e:
            print(f"  [ERROR] Failed to extract {archive_path.name}: {e}")
        finally:
            # Clean up temp extraction folder
            try:
                import shutil
                if tmp_extract.exists():
                    shutil.rmtree(tmp_extract)
            except Exception:
                pass
    
    # Clean up temp root
    try:
        import shutil
        tmp_root = output_dir / '__tmp__'
        if tmp_root.exists():
            shutil.rmtree(tmp_root)
    except Exception:
        pass
    
    # Print summary
    print(f"\n{'='*60}")
    print(f"  SUMMARY")
    print(f"{'='*60}")
    print(f"  Archives processed : {archive_count}")
    print(f"  PE files extracted : {pe_count}")
    print(f"  Output folder      : {output_dir}")
    print(f"  Folder structure   : Preserved (dataset_dir/family → output_dir/family)")
    print(f"{'='*60}\n")
    
    return pe_count


def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Extract archives and save PE files to organized folders',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        'input_dir',
        help='Path to dataset with archive files'
    )
    parser.add_argument(
        '-o', '--output',
        default='./extracted_archives',
        help='Output directory for extracted PE files (default: ./extracted_archives)'
    )
    parser.add_argument(
        '-p', '--password',
        default=None,
        help='Password for encrypted archives'
    )
    
    args = parser.parse_args()
    
    input_dir = Path(args.input_dir)
    if not input_dir.exists():
        print(f"[ERROR] Input directory not found: {input_dir}")
        sys.exit(1)
    
    pe_count = extract_all_archives(input_dir, Path(args.output), password=args.password)
    sys.exit(0 if pe_count > 0 else 1)


if __name__ == '__main__':
    main()
