"""
Reversed Info Extractor via IDA Pro Python API
===============================================
Output structure (mirror cấu trúc thư mục input):
  output_dir/
    <family_or_subfolder>/
      <sha256>_reversed.json     ← mirror theo relative path của input
    _pipeline_summary.json       ← ghi SAU KHI toàn bộ pipeline kết thúc

Ví dụ:
  input:  extracted_archives/.apk/Hydra_007b5f.exe
  output: pe_reversed_info/.apk/007b5f..._reversed.json

  input:  extracted_archives/AgentTesla/sample.exe
  output: pe_reversed_info/AgentTesla/<sha256>_reversed.json

Mỗi JSON chứa:
  - file_call_graph: inter-procedural call graph toàn file
      nodes: [{id, func_ea, func_name, is_entrypoint, depth, caller_count, callee_count}]
      edges: [{src, dst, call_ea, call_order}]  — có thứ tự gọi trong caller
      entrypoints: [func_ea, ...]   — WinMain/main/DllEntryPoint/TLS/...
  - functions: [{func_ea, func_name, func_size, cfg}]
      cfg: Basic Block graph của từng function
           nodes: [{id, start_ea, end_ea, calls: [{callee_ea, callee_name}]}]
           edges: [{src, dst}]

ASM và pseudocode: BẬT mặc định cho user-defined functions, TẮT cho built-in/imported.
Dùng --no-asm / --no-pcode để tắt hoàn toàn.

CÁCH CHẠY:
  # Xuất IDAPython script
  python39 reversed_info_extractor_ida.py gen-script --out ida_extractor.py

  # Batch run
  python39 reversed_info_extractor_ida.py batch --ida "C:\Program Files\IDA Professional 9.2\idat.exe" --input extracted_archives --output pe_reversed_info

  # Rebuild summary từ JSONs có sẵn
  python39 reversed_info_extractor_ida.py summary --dir pe_reversed_info
"""

# ════════════════════════════════════════════════════
# PHẦN A — IDAPython script (chạy BÊN TRONG IDA Pro)
# ════════════════════════════════════════════════════

IDAPYTHON_SCRIPT = r'''
"""
IDA Pro extraction script — chạy sau khi autoanalysis hoàn thành.
Ghi <sha256>_reversed.json vào IDA_OUTPUT_SUBDIR (đã tính sẵn bởi batch runner).

Tập trung vào:
  - file_call_graph phong phú: entrypoint, depth BFS, thứ tự call, caller/callee count
  - CFG từng function: basic blocks + các lời gọi hàm bên trong mỗi block
  - ASM / Pseudocode: tắt mặc định, bật bằng env IDA_ASM=1 / IDA_PCODE=1
"""

import idc
import idaapi
import idautils
import ida_gdl
import ida_nalt
import hashlib
import json
import os
import time
from pathlib import Path
from datetime import datetime, timezone
from collections import deque

# ── Config từ environment (set bởi batch runner) ────────────────────────────
OUTPUT_SUBDIR = os.environ.get("IDA_OUTPUT_SUBDIR", ".")
MAX_FUNCS     = int(os.environ.get("IDA_MAX_FUNCS", "0"))   # 0 = all
# ASM/Pseudocode: chỉ áp dụng cho user-defined functions (không phải built-in)
INCLUDE_ASM   = os.environ.get("IDA_ASM",   "1") == "1"    # bật mặc định cho user funcs
INCLUDE_PCODE = os.environ.get("IDA_PCODE", "1") == "1"    # bật mặc định cho user funcs
INCLUDE_CFG   = os.environ.get("IDA_CFG",   "1") == "1"
SKIP_THUNKS   = os.environ.get("IDA_SKIP_THUNKS", "1") == "1"
# Built-in/imported functions: GIỮ trong danh sách (để call graph đầy đủ)
# nhưng KHÔNG trích ASM/pseudocode — chỉ ghi tên + địa chỉ + is_builtin=True


# ─── Helpers ─────────────────────────────────────────────────────────────────

def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_builtin_func(func_ea):
    """
    Trả về True nếu đây là library/imported/compiler-generated function.
    Những hàm này vẫn được GHI vào JSON (để call graph đầy đủ)
    nhưng KHÔNG trích ASM/pseudocode.
    Tiêu chí:
      - Hàm nằm trong import segment (extern / .idata / SEG_XTRN)
      - Tên bắt đầu bằng __ (compiler intrinsic: __alloca, __security_check, ...)
      - Tên bắt đầu bằng j_ (thunk jump wrapper)
    """
    name = idc.get_func_name(func_ea) or ""

    # Thunk jump wrappers
    if name.startswith("j_"):
        return True

    # Compiler intrinsics / CRT internals
    if name.startswith("__"):
        return True

    # Kiểm tra segment type: extern / import
    seg = idaapi.getseg(func_ea)
    if seg:
        seg_name = idc.get_segm_name(func_ea) or ""
        # .idata, extern, INIT (import tables)
        if seg_name.lower() in (".idata", "extern", ".plt", ".plt.got"):
            return True
        # SEG_XTRN = external / imported
        if seg.type == idaapi.SEG_XTRN:
            return True

    return False


def get_entrypoints(all_func_eas_set):
    """
    Tìm các entrypoint thực sự của file:
      1. Entry point chính (AddressOfEntryPoint của PE)
      2. WinMain / wWinMain / main / wmain / DllMain / DllEntryPoint
      3. TLS callbacks (ida_nalt.get_tls_callback)
    Trả về set(func_ea).
    """
    eps = set()

    # 1. IDA entry points (GetEntries)
    n = idaapi.get_entry_qty()
    for i in range(n):
        ordinal = idaapi.get_entry_ordinal(i)
        ea      = idaapi.get_entry(ordinal)
        if ea != idaapi.BADADDR:
            func = idaapi.get_func(ea)
            if func and func.start_ea in all_func_eas_set:
                eps.add(func.start_ea)

    # 2. Tên đặc biệt
    KNOWN_ENTRY_NAMES = {
        "WinMain", "wWinMain", "main", "wmain",
        "DllMain", "DllEntryPoint", "_DllMainCRTStartup",
        "WinMainCRTStartup", "mainCRTStartup",
        "start", "_start",
    }
    for name in KNOWN_ENTRY_NAMES:
        ea = idc.get_name_ea_simple(name)
        if ea != idaapi.BADADDR:
            func = idaapi.get_func(ea)
            if func and func.start_ea in all_func_eas_set:
                eps.add(func.start_ea)

    # 3. TLS callbacks
    try:
        tls_ea = ida_nalt.get_tls_callback(0, 0)
        idx = 0
        while tls_ea and tls_ea != idaapi.BADADDR:
            func = idaapi.get_func(tls_ea)
            if func and func.start_ea in all_func_eas_set:
                eps.add(func.start_ea)
            idx += 1
            tls_ea = ida_nalt.get_tls_callback(0, idx)
    except Exception:
        pass

    return eps


def bfs_depth(entrypoints, adj):
    """
    BFS từ tất cả entrypoints để tính depth (khoảng cách ngắn nhất từ ep).
    adj: dict {func_ea: [callee_func_ea, ...]}
    Trả về dict {func_ea: depth}. Hàm không reachable từ ep → depth = -1.
    """
    depth = {}
    queue = deque()
    for ep in entrypoints:
        if ep not in depth:
            depth[ep] = 0
            queue.append(ep)
    while queue:
        cur = queue.popleft()
        for nxt in adj.get(cur, []):
            if nxt not in depth:
                depth[nxt] = depth[cur] + 1
                queue.append(nxt)
    return depth


# ─── ASM (optional) ──────────────────────────────────────────────────────────

def get_asm(func):
    lines = []
    for head in idautils.Heads(func.start_ea, func.end_ea):
        try:
            ops_parts = []
            for op_idx in range(3):
                op_str = idc.print_operand(head, op_idx)
                if op_str:
                    ops_parts.append(op_str)
            lines.append({
                "ea":     hex(head),
                "mnem":   idc.print_insn_mnem(head),
                "ops":    ", ".join(ops_parts),
                "disasm": idc.GetDisasm(head),
            })
        except Exception as e:
            lines.append({"ea": hex(head), "error": str(e)})
    return lines


# ─── Pseudocode (optional) ───────────────────────────────────────────────────

def get_pseudocode(func_ea):
    try:
        import ida_hexrays
        cfunc = ida_hexrays.decompile(func_ea)
        return str(cfunc) if cfunc else None
    except Exception as e:
        return f"// error: {e}"


# ─── CFG per-function ─────────────────────────────────────────────────────────

def get_cfg(func, ea_to_name):
    """
    Basic Block CFG của 1 function (intra-procedural).
    Mỗi node có thêm danh sách 'calls': [{callee_ea, callee_name}]
    để biết block đó gọi hàm nào ra ngoài.
    """
    nodes = []
    edges = []

    try:
        fc    = ida_gdl.FlowChart(func)
        block_map = {}

        for block in fc:
            bid = len(nodes)
            block_map[block.start_ea] = bid

            # Thu thập lời gọi hàm bên ngoài từ block này
            calls_out = []
            for h in idautils.Heads(block.start_ea, block.end_ea):
                try:
                    for xref in idautils.XrefsFrom(h, 0):
                        if xref.type not in (idaapi.fl_CN, idaapi.fl_CF):
                            continue
                        callee_func = idaapi.get_func(xref.to)
                        if not callee_func:
                            continue
                        callee_start = callee_func.start_ea
                        if callee_start == func.start_ea:
                            continue   # self-call, bỏ qua
                        callee_name = ea_to_name.get(callee_start) or \
                                      idc.get_func_name(callee_start) or \
                                      f"sub_{callee_start:X}"
                        entry = {"callee_ea": hex(callee_start), "callee_name": callee_name}
                        if entry not in calls_out:
                            calls_out.append(entry)
                except Exception:
                    pass

            nodes.append({
                "id":       bid,
                "start_ea": hex(block.start_ea),
                "end_ea":   hex(block.end_ea),
                "calls":    calls_out,     # lời gọi từ block này sang hàm khác
            })

        for block in fc:
            src = block_map.get(block.start_ea)
            for succ in block.succs():
                dst = block_map.get(succ.start_ea)
                if src is not None and dst is not None:
                    edges.append({"src": src, "dst": dst})

    except Exception as e:
        return {"nodes": nodes, "edges": edges, "error": str(e)}

    return {"nodes": nodes, "edges": edges}


# ─── File-level Call Graph ────────────────────────────────────────────────────

def get_file_call_graph(valid_func_eas, entrypoints):
    """
    Call graph toàn file (inter-procedural) với thông tin phong phú:

    nodes: [
      {
        id, func_ea, func_name,
        is_entrypoint,   ← True nếu là WinMain/main/DllMain/EP/TLS
        depth,           ← BFS depth từ entrypoint (-1 nếu unreachable)
        caller_count,    ← số hàm gọi vào nó
        callee_count,    ← số hàm nó gọi ra
      }
    ]
    edges: [
      {
        src, dst,        ← index trong nodes
        call_ea,         ← địa chỉ instruction CALL
        call_order,      ← thứ tự call trong hàm caller (0-based)
      }
    ]
    entrypoint_ids: [node_id, ...]   ← để LLM dễ tìm điểm bắt đầu
    """
    ea_to_id   = {}
    ea_to_name = {}
    nodes_raw  = []

    for func_ea in valid_func_eas:
        nid  = len(nodes_raw)
        name = idc.get_func_name(func_ea) or f"sub_{func_ea:X}"
        ea_to_id[func_ea]   = nid
        ea_to_name[func_ea] = name
        nodes_raw.append({
            "id":           nid,
            "func_ea":      hex(func_ea),
            "func_name":    name,
            "is_entrypoint": func_ea in entrypoints,
        })

    # ── Thu thập edges có call_order ──────────────────────────────────────
    edges       = []
    seen_edges  = set()
    # caller_count / callee_count
    callee_cnt  = {nid: 0 for nid in range(len(nodes_raw))}
    caller_cnt  = {nid: 0 for nid in range(len(nodes_raw))}
    # Adjacency cho BFS
    adj         = {func_ea: [] for func_ea in valid_func_eas}

    for func_ea in valid_func_eas:
        src_id = ea_to_id.get(func_ea)
        if src_id is None:
            continue
        func = idaapi.get_func(func_ea)
        if not func:
            continue

        # Duyệt instruction theo thứ tự address → xác định call_order
        call_order_counter = 0
        for head in sorted(idautils.Heads(func.start_ea, func.end_ea)):
            try:
                for xref in idautils.XrefsFrom(head, 0):
                    if xref.type not in (idaapi.fl_CN, idaapi.fl_CF):
                        continue
                    callee_func = idaapi.get_func(xref.to)
                    if not callee_func:
                        continue
                    callee_start = callee_func.start_ea
                    dst_id = ea_to_id.get(callee_start)
                    if dst_id is None:
                        continue
                    # Đếm call_order (mỗi cạnh unique src→dst chỉ ghi 1 lần,
                    # nhưng call_order theo lần gọi đầu tiên)
                    key = (src_id, dst_id)
                    if key not in seen_edges:
                        seen_edges.add(key)
                        edges.append({
                            "src":        src_id,
                            "dst":        dst_id,
                            "call_ea":    hex(head),
                            "call_order": call_order_counter,
                        })
                        callee_cnt[src_id] += 1
                        caller_cnt[dst_id] += 1
                        if callee_start not in adj[func_ea]:
                            adj[func_ea].append(callee_start)
                    call_order_counter += 1
            except Exception:
                pass

    # ── BFS để tính depth từ entrypoints ──────────────────────────────────
    depth_map = bfs_depth(entrypoints, adj)

    # ── Gán caller/callee count + depth vào nodes ─────────────────────────
    nodes_out = []
    ep_ids    = []
    for nr in nodes_raw:
        nid      = nr["id"]
        func_ea  = int(nr["func_ea"], 16)
        dep      = depth_map.get(func_ea, -1)
        node = {
            "id":            nid,
            "func_ea":       nr["func_ea"],
            "func_name":     nr["func_name"],
            "is_entrypoint": nr["is_entrypoint"],
            "depth":         dep,
            "caller_count":  caller_cnt[nid],
            "callee_count":  callee_cnt[nid],
        }
        nodes_out.append(node)
        if nr["is_entrypoint"]:
            ep_ids.append(nid)

    return {
        "entrypoint_ids": ep_ids,
        "nodes":          nodes_out,
        "edges":          edges,
    }, ea_to_name


# ─── Main extraction ──────────────────────────────────────────────────────────

def extract_all():

    print("[IDA] Waiting autoanalysis...")
    idaapi.auto_wait()
    print("[IDA] Autoanalysis done")

    # Khởi Hex-Rays (cần cho user-defined funcs dù INCLUDE_PCODE có thể tắt)
    hexrays_ok = False
    try:
        import ida_hexrays
        if ida_hexrays.init_hexrays_plugin():
            hexrays_ok = True
            print("[IDA] Hex-Rays initialized")
        else:
            print("[IDA] Hex-Rays unavailable")
    except Exception as e:
        print(f"[IDA] Hex-Rays init error: {e}")

    input_file = idc.get_input_file_path()
    out_dir    = Path(OUTPUT_SUBDIR)
    out_dir.mkdir(parents=True, exist_ok=True)

    sha256   = sha256_of_file(input_file)
    out_path = out_dir / f"{sha256}_reversed.json"

    if out_path.exists():
        print(f"[IDA] SKIP (exists): {out_path}")
        idc.qexit(0)
        return

    all_funcs = list(idautils.Functions())
    if MAX_FUNCS > 0:
        all_funcs = all_funcs[:MAX_FUNCS]

    print(f"[IDA] Input file    : {input_file}")
    print(f"[IDA] Output JSON   : {out_path}")
    print(f"[IDA] Total funcs   : {len(all_funcs)}")
    print(f"[IDA] INCLUDE_ASM   : {INCLUDE_ASM}  (user-defined funcs only)")
    print(f"[IDA] INCLUDE_PCODE : {INCLUDE_PCODE}  (user-defined funcs only)")
    print(f"[IDA] INCLUDE_CFG   : {INCLUDE_CFG}")

    # ── Lọc thunks, phân loại built-in vs user-defined ───────────────────
    valid_func_eas = []     # tất cả hàm hợp lệ (kể cả built-in)
    builtin_set    = set()  # subset là built-in
    n_thunk        = 0

    for func_ea in all_funcs:
        func = idaapi.get_func(func_ea)
        if not func:
            continue
        if SKIP_THUNKS and (func.flags & idaapi.FUNC_THUNK):
            n_thunk += 1
            continue
        valid_func_eas.append(func_ea)
        if is_builtin_func(func_ea):
            builtin_set.add(func_ea)

    n_user = len(valid_func_eas) - len(builtin_set)
    print(f"[IDA] Valid funcs   : {len(valid_func_eas)}  "
          f"(user={n_user}, built-in={len(builtin_set)}, thunk-skip={n_thunk})")

    # ── Tìm entrypoints ───────────────────────────────────────────────────
    all_func_eas_set = set(valid_func_eas)
    entrypoints      = get_entrypoints(all_func_eas_set)
    print(f"[IDA] Entrypoints   : {len(entrypoints)}  → " +
          ", ".join(idc.get_func_name(e) or hex(e) for e in sorted(entrypoints)))

    # ── Build file-level call graph (inter-procedural) ────────────────────
    print("[IDA] Building file-level call graph...")
    if INCLUDE_CFG:
        file_call_graph, ea_to_name = get_file_call_graph(valid_func_eas, entrypoints)
        print(f"[IDA] Call graph     : {len(file_call_graph['nodes'])} nodes, "
              f"{len(file_call_graph['edges'])} edges")
    else:
        file_call_graph = None
        ea_to_name      = {
            func_ea: (idc.get_func_name(func_ea) or f"sub_{func_ea:X}")
            for func_ea in valid_func_eas
        }

    # ── Extract per-function info ─────────────────────────────────────────
    functions = []

    for i, func_ea in enumerate(valid_func_eas):
        func = idaapi.get_func(func_ea)
        if not func:
            continue

        name = ea_to_name.get(func_ea) or idc.get_func_name(func_ea) or f"sub_{func_ea:X}"
        is_builtin = func_ea in builtin_set

        try:
            record = {
                "func_ea":       hex(func_ea),
                "func_name":     name,
                "func_size":     func.size(),
                "is_entrypoint": func_ea in entrypoints,
                "is_builtin":    is_builtin,
                # ASM + pseudocode: chỉ cho user-defined functions
                # Built-in functions chỉ cần tên/địa chỉ trong call graph
            }
            if not is_builtin:
                if INCLUDE_ASM:
                    record["asm"] = get_asm(func)
                if INCLUDE_PCODE and hexrays_ok:
                    record["pseudocode"] = get_pseudocode(func_ea)
            if INCLUDE_CFG:
                record["cfg"] = get_cfg(func, ea_to_name)

            functions.append(record)

        except Exception as e:
            print(f"[IDA] ERROR extracting {name}: {e}")

        if (i + 1) % 50 == 0:
            print(f"[IDA] Progress: {i+1}/{len(valid_func_eas)}")

    output = {
        "file_name":       Path(input_file).name,
        "sha256":          sha256,
        "extracted_at":    datetime.now(timezone.utc).isoformat(),
        "total_funcs":     len(functions),
        # Call graph toàn file — điểm bắt đầu phân tích cho LLM
        "file_call_graph": file_call_graph,
        "functions":       functions,
    }

    print(f"[IDA] Writing JSON → {out_path}")
    out_path.write_text(
        json.dumps(output, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )
    print("[IDA] JSON write complete")

    try:
        size_mb = round(out_path.stat().st_size / (1024 * 1024), 2)
        print(f"[IDA] JSON size : {size_mb} MB")
    except Exception:
        pass

    time.sleep(2)
    print("[IDA] Exiting IDA...")
    idc.qexit(0)


extract_all()
'''

# ════════════════════════════════════════════════════
# PHẦN B — Batch runner (Python bên ngoài IDA)
# ════════════════════════════════════════════════════

import os
import json
import subprocess
import argparse
import time
import hashlib
import signal
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ProcessPoolExecutor, as_completed

_SCRIPT_NAME = "_ida_extractor.py"

# ── Ensure Ctrl+C (SIGINT) hoạt động đúng với multiprocessing ──
signal.signal(signal.SIGINT, signal.default_int_handler)


def write_ida_script(dest: str):
    """Ghi IDAPython script ra disk."""
    with open(dest, "w", encoding="utf-8") as f:
        f.write(IDAPYTHON_SCRIPT)
    print(f"[+] IDAPython script → {dest}")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_output_subdir(binary_path: Path, input_dir: Path, output_dir: Path) -> Path:
    """
    Mirror relative path của binary vào output_dir.

    Ví dụ:
      binary_path : extracted_archives/.apk/Hydra.exe
      input_dir   : extracted_archives
      output_dir  : pe_reversed_info
      → return    : pe_reversed_info/.apk/
    """
    try:
        rel = binary_path.parent.relative_to(input_dir)
    except ValueError:
        rel = Path("_unknown")
    return output_dir / rel


def kill_process_tree(proc):
    """Kill toàn bộ process tree của IDA (Windows: taskkill /T /F)."""
    if not proc:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        pass


def run_ida_on_file(args_tuple) -> dict:
    """Chạy IDA headless trên 1 binary. Trả về status dict."""

    ida_bin, binary_path, input_dir, output_dir, ida_script, timeout, env_extra = args_tuple

    ida_bin     = Path(ida_bin)
    binary_path = Path(binary_path)
    input_dir   = Path(input_dir)
    output_dir  = Path(output_dir)

    out_subdir = resolve_output_subdir(binary_path, input_dir, output_dir)

    try:
        sha256   = sha256_file(str(binary_path))
        out_json = out_subdir / f"{sha256}_reversed.json"
        if out_json.exists():
            return {
                "file":    binary_path.name,
                "family":  binary_path.parent.relative_to(input_dir).as_posix(),
                "sha256":  sha256,
                "status":  "skipped",
                "output":  str(out_json),
                "elapsed": 0,
            }
    except Exception as e:
        return {"file": binary_path.name, "status": "failed", "error": f"sha256 error: {e}"}

    out_subdir.mkdir(parents=True, exist_ok=True)
    idb_path = out_subdir / (binary_path.stem + ".i64")

    ida_dir = ida_bin.parent   # thư mục chứa idat.exe — IDA cần cwd ở đây để tìm DLLs

    env = os.environ.copy()
    env["IDA_OUTPUT_SUBDIR"] = str(out_subdir.resolve())
    # Đảm bảo IDA tìm được các DLL của nó (quan trọng khi cwd khác thư mục IDA)
    env["PATH"] = str(ida_dir) + os.pathsep + env.get("PATH", "")
    env.update(env_extra)

    cmd = [
        str(ida_bin),
        "-A",                          # autonomous: không hiện dialog
        "-c",                          # tạo DB mới (xóa cũ nếu có)
        f"-o{idb_path.resolve()}",     # đường dẫn tuyệt đối cho IDB
        f"-S{Path(ida_script).resolve()}",  # đường dẫn tuyệt đối cho script
        str(binary_path.resolve()),    # đường dẫn tuyệt đối cho binary
    ]

    print(f"[RUN] Binary     : {binary_path.name}")
    print(f"[RUN] Output dir : {out_subdir}")
    print(f"[RUN] JSON path  : {out_json}")
    print(f"[RUN] Timeout    : {timeout}s")
    print(f"[RUN] Launching IDA...")

    start = time.time()
    proc  = None

    try:
        creationflags = 0
        preexec_fn    = None
        if os.name == "nt":
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            preexec_fn = os.setsid

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=str(ida_dir),          # IDA phải chạy từ thư mục của nó để tìm DLL/lib
            creationflags=creationflags,
            preexec_fn=preexec_fn,
        )
        print(f"[RUN] IDA PID    : {proc.pid}")

        stdout, stderr = proc.communicate(timeout=timeout)
        elapsed = round(time.time() - start, 2)

        print(f"[RUN] IDA exited : ret={proc.returncode}  elapsed={elapsed}s")
        print(f"[RUN] Waiting for JSON flush...")

        # Đợi JSON flush ra disk (tối đa 15s)
        json_found = False
        for i in range(30):
            if out_json.exists():
                json_found = True
                print(f"[RUN] JSON detected after {i * 0.5:.1f}s")
                break
            time.sleep(0.5)

        if not json_found:
            print(f"[WARN] JSON NOT FOUND — expected: {out_json}")
            if stdout:
                print("\n========== IDA STDOUT ==========")
                print(stdout[-6000:])
            if stderr:
                print("\n========== IDA STDERR ==========")
                print(stderr[-4000:])
        else:
            try:
                size_mb = round(out_json.stat().st_size / (1024 * 1024), 2)
                print(f"[RUN] JSON size : {size_mb} MB")
            except Exception:
                pass

        return {
            "file":    binary_path.name,
            "family":  binary_path.parent.relative_to(input_dir).as_posix(),
            "sha256":  sha256,
            "status":  "ok" if json_found else "ida_no_output",
            "output":  str(out_json) if json_found else None,
            "elapsed": elapsed,
            "retcode": proc.returncode,
            "stderr":  stderr[-300:] if stderr else "",
        }

    except subprocess.TimeoutExpired:
        print(f"\n[!] TimeoutExpired ({timeout}s) — {binary_path.name}")
        print(f"[!] Killing IDA process tree...")
        kill_process_tree(proc)
        return {
            "file":    binary_path.name,
            "family":  binary_path.parent.relative_to(input_dir).as_posix(),
            "sha256":  sha256,
            "status":  "timeout",
            "elapsed": timeout,
        }

    except KeyboardInterrupt:
        print(f"\n[!] Ctrl+C — {binary_path.name}")
        kill_process_tree(proc)
        raise

    except Exception as e:
        print(f"\n[!] Exception — {binary_path.name}: {e}")
        kill_process_tree(proc)
        return {
            "file":   binary_path.name,
            "sha256": sha256,
            "status": "exception",
            "error":  str(e),
        }


def run_pipeline(ida_bin: str,
                 input_dir: str,
                 output_dir: str,
                 workers: int = 1,
                 timeout: int = 180,
                 extensions: list = None,
                 ida_env: dict = None,
                 flat: bool = False) -> None:
    """
    Pipeline chính:
      1. Scan input_dir
         - flat=False (default): recursive, mirror subfolder structure
           e.g. input_dir/family/sample.exe → output_dir/family/<sha256>_reversed.json
         - flat=True: files sit directly in input_dir (e.g. benign/file.exe)
           e.g. input_dir/file.exe → output_dir/<sha256>_reversed.json
      2. Mỗi binary → IDA headless → output JSON
      3. Sau khi TẤT CẢ xong → _pipeline_summary.json
    """
    input_dir  = Path(input_dir)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    ida_script = str(output_dir / _SCRIPT_NAME)
    write_ida_script(ida_script)

    # Extension của IDA artifact + file script — loại khỏi danh sách scan
    SKIP_EXTENSIONS = {
        ".i64", ".id0", ".id1", ".id2", ".nam",  # IDA database
        ".json",                                   # output JSON
        ".py",                                     # Python scripts
        ".idb",                                    # IDA 32-bit DB
    }

    all_files = [
        f for f in (input_dir.iterdir() if flat else input_dir.rglob("*"))
        if f.is_file()
        and f.name != _SCRIPT_NAME
        and f.suffix.lower() not in SKIP_EXTENSIONS
    ]
    if extensions:
        all_files = [f for f in all_files if f.suffix.lower() in extensions]

    families = sorted(set(f.parent.relative_to(input_dir).as_posix() for f in all_files))

    print(f"\n[*] IDA binary : {ida_bin}")
    print(f"[*] Input dir  : {input_dir}")
    print(f"[*] Output dir : {output_dir}")
    print(f"[*] Samples    : {len(all_files)} files across {len(families)} subfolder(s)")
    print(f"[*] Subfolders : {', '.join(families[:8])}{'...' if len(families) > 8 else ''}")
    print(f"[*] Workers    : {workers}  ⚠ max 1 nếu license đơn")
    print(f"[*] Timeout    : {timeout}s/file  ({timeout//60}m{timeout%60:02d}s)")
    print(f"[*] Output structure preview:")
    for fam in families[:5]:
        print(f"      {output_dir}/{fam}/<sha256>_reversed.json")
    if len(families) > 5:
        print(f"      ... và {len(families) - 5} subfolder khác")
    print()

    env_extra = ida_env or {}
    task_args = [
        (ida_bin, str(f), str(input_dir), str(output_dir), ida_script, timeout, env_extra)
        for f in all_files
    ]

    all_results = []
    with ProcessPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(run_ida_on_file, arg): arg[1] for arg in task_args}
        for i, future in enumerate(as_completed(futures), 1):
            res = future.result()
            all_results.append(res)
            icon     = {"ok": "✓", "skipped": "↩", "timeout": "⏱",
                        "failed": "✗", "ida_no_output": "?"}.get(res["status"], "?")
            family   = res.get("family", "?")
            out_name = Path(res["output"]).name if res.get("output") else "N/A"
            print(f"[{i:>4}/{len(all_files)}] {icon} [{family}] {res['file']}"
                  f"  ({res.get('elapsed', '?')}s) → {out_name}")

    write_summary(output_dir, all_results, pipeline="reversed_info")


def write_summary(output_dir: Path, all_results: list, pipeline: str = "reversed_info"):
    ok_list      = [r for r in all_results if r["status"] == "ok"]
    skipped_list = [r for r in all_results if r["status"] == "skipped"]
    failed_list  = [r for r in all_results if r["status"] not in ("ok", "skipped")]

    from collections import defaultdict
    family_stats = defaultdict(lambda: {"ok": 0, "skipped": 0, "failed": 0})
    for r in all_results:
        fam = r.get("family", "_unknown")
        if r["status"] == "ok":
            family_stats[fam]["ok"] += 1
        elif r["status"] == "skipped":
            family_stats[fam]["skipped"] += 1
        else:
            family_stats[fam]["failed"] += 1

    summary = {
        "pipeline":    pipeline,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "output_dir":  str(output_dir),
        "total":       len(all_results),
        "ok":          len(ok_list),
        "skipped":     len(skipped_list),
        "failed":      len(failed_list),
        "by_family": {
            fam: stats for fam, stats in sorted(family_stats.items())
        },
        "failed_files": [
            {
                "file":   r["file"],
                "family": r.get("family", "?"),
                "status": r["status"],
                "error":  r.get("error") or r.get("stderr", ""),
            }
            for r in failed_list
        ],
        "index": {
            r["sha256"]: {
                "file":   r["file"],
                "family": r.get("family", "?"),
                "output": r.get("output"),
                "status": r["status"],
            }
            for r in all_results if r.get("sha256")
        },
    }

    summary_path = output_dir / "_pipeline_summary.json"
    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print(f"\n{'─'*60}")
    print(f"[+] Pipeline finished ({pipeline}).")
    print(f"    ✓ OK      : {len(ok_list)}")
    print(f"    ↩ Skipped : {len(skipped_list)}")
    print(f"    ✗ Failed  : {len(failed_list)}")
    print(f"\n    By family:")
    for fam, stats in sorted(family_stats.items()):
        print(f"      [{fam}]  ok={stats['ok']}  skip={stats['skipped']}  fail={stats['failed']}")
    print(f"\n[+] Summary → {summary_path}")
    print(f"[+] JSONs   → {output_dir}/<family>/<sha256>_reversed.json")


# ════════════════════════════════════════════════════
# PHẦN C — CLI
# ════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Reversed Info Extractor via IDA Pro — mirror folder structure"
    )
    sub = parser.add_subparsers(dest="cmd")

    # batch
    pb = sub.add_parser("batch", help="Chạy IDA headless, output mirror cấu trúc input")
    pb.add_argument("--ida",      required=True, help="Đường dẫn idat64.exe")
    pb.add_argument("--input",    required=True, help="Thư mục malware samples (có subfolders)")
    pb.add_argument("--output",   default="./reversed_out", help="Thư mục output (sẽ mirror input)")
    pb.add_argument("--workers",  type=int, default=1,
                    help="Số IDA processes song song (default 1 — license đơn)")
    pb.add_argument("--timeout",  type=int, default=180,
                    help="Timeout mỗi file (giây), default=180 (3 phút)")
    pb.add_argument("--ext",      nargs="*", help="Filter extension: .exe .dll ...")
    # ASM / pseudocode: BẬT mặc định cho user-defined functions, dùng flag để TẮT
    pb.add_argument("--no-asm",   action="store_true",
                    help="Tắt trích xuất ASM cho user-defined functions")
    pb.add_argument("--no-pcode", action="store_true",
                    help="Tắt Hex-Rays pseudocode cho user-defined functions")
    pb.add_argument("--no-cfg",   action="store_true", help="Tắt CFG")
    pb.add_argument("--flat",     action="store_true",
                    help="Flat mode: file.exe nằm thẳng trong --input (e.g. benign/file.exe). "
                         "Mặc định: scan recursive theo subfolders.")

    # gen-script
    pg = sub.add_parser("gen-script", help="Chỉ xuất IDAPython script ra file")
    pg.add_argument("--out", default="ida_extractor.py")

    # summary
    ps = sub.add_parser("summary", help="Rebuild _pipeline_summary.json từ JSONs có sẵn")
    ps.add_argument("--dir", required=True, help="Thư mục output chứa các <sha256>_reversed.json")

    args = parser.parse_args()

    if args.cmd == "batch":
        exts = None
        if args.ext:
            exts = [e if e.startswith(".") else f".{e}" for e in args.ext]
        ida_env = {
            "IDA_ASM":   "0" if args.no_asm   else "1",
            "IDA_PCODE": "0" if args.no_pcode else "1",
            "IDA_CFG":   "0" if args.no_cfg   else "1",
        }
        run_pipeline(
            ida_bin=args.ida,
            input_dir=args.input,
            output_dir=args.output,
            workers=args.workers,
            timeout=args.timeout,
            extensions=exts,
            ida_env=ida_env,
            flat=args.flat,
        )

    elif args.cmd == "gen-script":
        write_ida_script(args.out)
        print("[*] Dùng trong IDA: File → Script file → ida_extractor.py")
        print("[*] Hoặc headless : idat64 -A -Sida_extractor.py sample.exe")

    elif args.cmd == "summary":
        out_dir  = Path(args.dir)
        existing = list(out_dir.rglob("*_reversed.json"))
        results  = []
        for j in existing:
            sha256 = j.stem.replace("_reversed", "")
            try:
                rel_family = j.parent.relative_to(out_dir).as_posix()
            except ValueError:
                rel_family = "_unknown"
            try:
                data = json.loads(j.read_text(encoding="utf-8"))
                results.append({
                    "file":   data.get("file_name", j.name),
                    "family": rel_family,
                    "sha256": sha256,
                    "status": "ok",
                    "output": str(j),
                })
            except Exception:
                results.append({
                    "file":   j.name,
                    "family": rel_family,
                    "sha256": sha256,
                    "status": "json_error",
                    "output": str(j),
                })
        write_summary(out_dir, results)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
