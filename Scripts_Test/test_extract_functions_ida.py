"""
extract_functions_ida.py
========================
IDA Pro Python script - Extract all functions with:
  - Function name, start/end address
  - Assembly code (ASM)
  - Pseudo-code (Hex-Rays decompiler)
  - Basic block info (CFG nodes)

Usage:
  Open IDA Pro → File → Script file → pick this script
  Or: Alt+F7 → pick the file
  Or run in the IDA console: exec(open('extract_functions_ida.py').read())

Output: <binary_name>_functions.json  (same directory as the binary)
"""

import idc
import idaapi
import idautils
import ida_hexrays
import ida_funcs
import ida_gdl
import ida_allins
import json
import os
import time

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────
OUTPUT_JSON   = True          # Save as JSON
OUTPUT_TXT    = True          # Save as TXT (human-readable)
SKIP_THUNKS   = True          # Skip short thunk functions (wrappers)
MAX_FUNCTIONS = 0             # 0 = take all; set a number to limit (debug)
INCLUDE_CFG   = True          # Also record basic-block information


# ─────────────────────────────────────────────
# HELPER: get the ASM of a function
# ─────────────────────────────────────────────
def get_asm(func_ea):
    """
    Returns the instructions as a list of dicts:
      { addr, mnemonic, operands, full_disasm, bytes }
    """
    instructions = []
    func = ida_funcs.get_func(func_ea)
    if not func:
        return instructions

    for head in idautils.Heads(func.start_ea, func.end_ea):
        if not idc.is_code(idc.get_full_flags(head)):
            continue

        disasm  = idc.generate_disasm_line(head, 0)
        mnem    = idc.print_insn_mnem(head)
        op_str  = " , ".join(
            idc.print_operand(head, i)
            for i in range(8)
            if idc.print_operand(head, i)
        )
        raw_bytes = " ".join(
            f"{b:02X}" for b in idc.get_bytes(head, idc.get_item_size(head))
        )
        comment = idc.get_cmt(head, 0) or idc.get_cmt(head, 1) or ""

        instructions.append({
            "addr"     : f"0x{head:X}",
            "mnemonic" : mnem,
            "operands" : op_str,
            "disasm"   : disasm,
            "bytes"    : raw_bytes,
            "comment"  : comment,
        })

    return instructions


# ─────────────────────────────────────────────
# HELPER: get the pseudo-code (Hex-Rays)
# ─────────────────────────────────────────────
def get_pseudocode(func_ea):
    """
    Returns the pseudo-code string.
    Requires the Hex-Rays decompiler plugin (IDA Pro).
    """
    if not ida_hexrays.init_hexrays_plugin():
        return "[!] Hex-Rays decompiler unavailable"

    try:
        cfunc = ida_hexrays.decompile(func_ea)
        if cfunc is None:
            return "[!] Decompilation failed"
        sv = cfunc.get_pseudocode()
        lines = []
        for sline in sv:
            # Strip IDA's color tags
            line = ida_lines.tag_remove(sline.line)
            lines.append(line)
        return "\n".join(lines)
    except ida_hexrays.DecompilationFailure as e:
        return f"[!] DecompilationFailure: {e}"
    except Exception as e:
        return f"[!] Error: {e}"


# ─────────────────────────────────────────────
# HELPER: get CFG information (basic blocks)
# ─────────────────────────────────────────────
def get_cfg_info(func_ea):
    """
    Returns the list of basic blocks with start/end addresses and predecessors/successors.
    """
    blocks = []
    try:
        fc = ida_gdl.FlowChart(ida_funcs.get_func(func_ea),
                               flags=ida_gdl.FC_PREDS)
        for block in fc:
            preds = [f"0x{p.start_ea:X}" for p in block.preds()]
            succs = [f"0x{s.start_ea:X}" for s in block.succs()]
            blocks.append({
                "start"        : f"0x{block.start_ea:X}",
                "end"          : f"0x{block.end_ea:X}",
                "predecessors" : preds,
                "successors"   : succs,
            })
    except Exception as e:
        blocks = [{"error": str(e)}]
    return blocks


# ─────────────────────────────────────────────
# HELPER: get cross-references to a function
# ─────────────────────────────────────────────
def get_xrefs_to(func_ea):
    return [f"0x{xref.frm:X}" for xref in idautils.XrefsTo(func_ea, 0)]


# ─────────────────────────────────────────────
# MAIN FUNCTION
# ─────────────────────────────────────────────
def extract_all_functions():
    import ida_lines  # imported here to avoid errors when run outside IDA

    # Make sure IDA has finished its analysis
    idaapi.auto_wait()

    binary_path = idc.get_input_file_path()
    binary_name = os.path.splitext(os.path.basename(binary_path))[0]
    out_dir     = os.path.dirname(binary_path)

    all_funcs    = list(idautils.Functions())
    total        = len(all_funcs)
    results      = []
    errors       = []

    if MAX_FUNCTIONS > 0:
        all_funcs = all_funcs[:MAX_FUNCTIONS]

    print(f"[*] Binary  : {binary_path}")
    print(f"[*] Total functions found: {total}")
    print(f"[*] Starting extraction...\n")

    start_time = time.time()

    for idx, func_ea in enumerate(all_funcs, 1):
        func_name  = idc.get_func_name(func_ea)
        func_obj   = ida_funcs.get_func(func_ea)
        func_size  = func_obj.size() if func_obj else 0
        func_flags = func_obj.flags if func_obj else 0

        # Skip thunks if the option is on
        is_thunk = bool(func_flags & ida_funcs.FUNC_THUNK)
        if SKIP_THUNKS and is_thunk:
            continue

        print(f"  [{idx:>4}/{total}] 0x{func_ea:X}  {func_name} ({func_size} bytes)")

        try:
            asm_data  = get_asm(func_ea)
            pseudo    = get_pseudocode(func_ea)
            cfg_data  = get_cfg_info(func_ea) if INCLUDE_CFG else []
            xrefs     = get_xrefs_to(func_ea)

            entry = {
                "index"          : idx,
                "name"           : func_name,
                "start_ea"       : f"0x{func_ea:X}",
                "end_ea"         : f"0x{func_obj.end_ea:X}" if func_obj else "?",
                "size_bytes"     : func_size,
                "is_thunk"       : is_thunk,
                "xrefs_to"       : xrefs,
                "asm"            : asm_data,
                "pseudocode"     : pseudo,
                "cfg_blocks"     : cfg_data,
            }
            results.append(entry)

        except Exception as e:
            err_msg = f"[!] Error at 0x{func_ea:X} ({func_name}): {e}"
            print(err_msg)
            errors.append(err_msg)

    elapsed = time.time() - start_time
    print(f"\n[✓] Done: {len(results)} functions in {elapsed:.1f}s")

    # ── Save JSON ─────────────────────────────
    if OUTPUT_JSON:
        json_path = os.path.join(out_dir, f"{binary_name}_functions.json")
        payload = {
            "binary"      : binary_path,
            "total_funcs" : total,
            "extracted"   : len(results),
            "errors"      : errors,
            "functions"   : results,
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        print(f"[✓] JSON saved: {json_path}")

    # ── Save TXT ──────────────────────────────
    if OUTPUT_TXT:
        txt_path = os.path.join(out_dir, f"{binary_name}_functions.txt")
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write(f"Binary: {binary_path}\n")
            f.write(f"Extracted: {len(results)} / {total} functions\n")
            f.write("=" * 80 + "\n\n")

            for entry in results:
                f.write(f"{'='*80}\n")
                f.write(f"[{entry['index']}] FUNCTION: {entry['name']}\n")
                f.write(f"    Address : {entry['start_ea']} → {entry['end_ea']}\n")
                f.write(f"    Size    : {entry['size_bytes']} bytes\n")
                f.write(f"    XRefs   : {', '.join(entry['xrefs_to']) or 'none'}\n")
                f.write(f"{'─'*80}\n")

                # ASM
                f.write("  [ASM]\n")
                for ins in entry["asm"]:
                    cmt = f"  ; {ins['comment']}" if ins['comment'] else ""
                    f.write(f"    {ins['addr']:>12}  {ins['disasm']:<50}{cmt}\n")
                f.write("\n")

                # Pseudo-code
                f.write("  [PSEUDO-CODE]\n")
                for line in entry["pseudocode"].splitlines():
                    f.write(f"    {line}\n")
                f.write("\n")

                # CFG
                if INCLUDE_CFG and entry["cfg_blocks"]:
                    f.write("  [CFG BASIC BLOCKS]\n")
                    for bb in entry["cfg_blocks"]:
                        if "error" in bb:
                            f.write(f"    Error: {bb['error']}\n")
                        else:
                            f.write(f"    Block {bb['start']} → {bb['end']}\n")
                            f.write(f"      Preds: {bb['predecessors']}\n")
                            f.write(f"      Succs: {bb['successors']}\n")
                f.write("\n")

        print(f"[✓] TXT saved : {txt_path}")

    return results


# ─────────────────────────────────────────────
# RUN
# ─────────────────────────────────────────────
if __name__ == "__main__" or True:
    # "or True" so the script runs when exec()'d in the IDA console
    import ida_lines
    results = extract_all_functions()
    print(f"\n[*] Done. {len(results)} functions extracted.")
