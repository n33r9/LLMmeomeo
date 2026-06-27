"""
extract_functions_ida.py
========================
IDA Pro Python script - Extract all functions with:
  - Function name, start/end address
  - Assembly code (ASM)
  - Pseudo-code (Hex-Rays decompiler)
  - Basic block info (CFG nodes)

Usage:
  Mở IDA Pro → File → Script file → chọn script này
  Hoặc: Alt+F7 → chọn file
  Hoặc chạy trong IDA console: exec(open('extract_functions_ida.py').read())

Output: <binary_name>_functions.json  (cùng thư mục với binary)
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
# CẤU HÌNH
# ─────────────────────────────────────────────
OUTPUT_JSON   = True          # Lưu ra JSON
OUTPUT_TXT    = True          # Lưu ra TXT (dễ đọc)
SKIP_THUNKS   = True          # Bỏ qua hàm thunk ngắn (wrapper)
MAX_FUNCTIONS = 0             # 0 = lấy tất cả; đặt số để giới hạn (debug)
INCLUDE_CFG   = True          # Ghi thêm thông tin basic block


# ─────────────────────────────────────────────
# HELPER: lấy ASM của một function
# ─────────────────────────────────────────────
def get_asm(func_ea):
    """
    Trả về list các instruction dạng dict:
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
# HELPER: lấy pseudo-code (Hex-Rays)
# ─────────────────────────────────────────────
def get_pseudocode(func_ea):
    """
    Trả về pseudo-code string.
    Yêu cầu Hex-Rays decompiler plugin (IDA Pro).
    """
    if not ida_hexrays.init_hexrays_plugin():
        return "[!] Hex-Rays decompiler không khả dụng"

    try:
        cfunc = ida_hexrays.decompile(func_ea)
        if cfunc is None:
            return "[!] Không decompile được"
        sv = cfunc.get_pseudocode()
        lines = []
        for sline in sv:
            # Loại bỏ color tags của IDA
            line = ida_lines.tag_remove(sline.line)
            lines.append(line)
        return "\n".join(lines)
    except ida_hexrays.DecompilationFailure as e:
        return f"[!] DecompilationFailure: {e}"
    except Exception as e:
        return f"[!] Error: {e}"


# ─────────────────────────────────────────────
# HELPER: lấy thông tin CFG (basic blocks)
# ─────────────────────────────────────────────
def get_cfg_info(func_ea):
    """
    Trả về list basic blocks với địa chỉ start/end và predecessors/successors.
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
# HELPER: lấy cross-references đến function
# ─────────────────────────────────────────────
def get_xrefs_to(func_ea):
    return [f"0x{xref.frm:X}" for xref in idautils.XrefsTo(func_ea, 0)]


# ─────────────────────────────────────────────
# HÀM CHÍNH
# ─────────────────────────────────────────────
def extract_all_functions():
    import ida_lines  # import ở đây để tránh lỗi nếu chạy ngoài IDA

    # Đảm bảo IDA đã phân tích xong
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
    print(f"[*] Tổng số function phát hiện: {total}")
    print(f"[*] Bắt đầu extract...\n")

    start_time = time.time()

    for idx, func_ea in enumerate(all_funcs, 1):
        func_name  = idc.get_func_name(func_ea)
        func_obj   = ida_funcs.get_func(func_ea)
        func_size  = func_obj.size() if func_obj else 0
        func_flags = func_obj.flags if func_obj else 0

        # Bỏ qua thunk nếu cấu hình bật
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
            err_msg = f"[!] Lỗi tại 0x{func_ea:X} ({func_name}): {e}"
            print(err_msg)
            errors.append(err_msg)

    elapsed = time.time() - start_time
    print(f"\n[✓] Hoàn thành: {len(results)} functions trong {elapsed:.1f}s")

    # ── Lưu JSON ──────────────────────────────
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

    # ── Lưu TXT ───────────────────────────────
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
# CHẠY
# ─────────────────────────────────────────────
if __name__ == "__main__" or True:
    # "or True" để script chạy khi được exec() trong IDA console
    import ida_lines
    results = extract_all_functions()
    print(f"\n[*] Done. {len(results)} functions extracted.")
