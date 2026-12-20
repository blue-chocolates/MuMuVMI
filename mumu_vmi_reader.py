# -*- coding: utf-8 -*-
"""
MuMuVMI 独立 Python VMI 只读读取库与命令行查询工具。
默认读取仓库内置的 offsets/kernel_offsets_5_4_32.json，支持自动查找 MuMuVMMHeadless.exe。
"""
import argparse
import array
import ctypes as C
from ctypes import wintypes as W
import json
import ntpath
from pathlib import Path
import re
import struct
import sys
import time

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_OFFSETS_PATH = REPO_ROOT / "offsets" / "kernel_offsets_5_4_32.json"
TARGET_PROCESS_NAME = "MuMuVMMHeadless.exe"
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_ALL_RO = 0x0400 | 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
CHUNK_SIZE = 2 * 1024 * 1024
VMCOREINFO_RE = re.compile(rb"(?:\A|(?<=[\n\x00]))OSRELEASE=5\.4\.32[^\r\n]*\r?\n")


class MBI(C.Structure):
    _fields_ = [
        ("BaseAddress", C.c_void_p),
        ("AllocationBase", C.c_void_p),
        ("AllocationProtect", W.DWORD),
        ("PartitionId", W.WORD),
        ("RegionSize", C.c_size_t),
        ("State", W.DWORD),
        ("Protect", W.DWORD),
        ("Type", W.DWORD),
    ]


class PROCESSENTRY32W(C.Structure):
    _fields_ = [
        ("dwSize", W.DWORD),
        ("cntUsage", W.DWORD),
        ("th32ProcessID", W.DWORD),
        ("th32DefaultHeapID", C.c_size_t),
        ("th32ModuleID", W.DWORD),
        ("cntThreads", W.DWORD),
        ("th32ParentProcessID", W.DWORD),
        ("pcPriClassBase", W.LONG),
        ("dwFlags", W.DWORD),
        ("szExeFile", W.WCHAR * 260),
    ]


k32 = C.WinDLL("kernel32", use_last_error=True)
k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
k32.OpenProcess.restype = W.HANDLE
k32.CloseHandle.argtypes = [W.HANDLE]
k32.CloseHandle.restype = W.BOOL
k32.VirtualQueryEx.argtypes = [W.HANDLE, C.c_void_p, C.POINTER(MBI), C.c_size_t]
k32.VirtualQueryEx.restype = C.c_size_t
k32.ReadProcessMemory.argtypes = [W.HANDLE, C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
k32.ReadProcessMemory.restype = W.BOOL
k32.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD)]
k32.QueryFullProcessImageNameW.restype = W.BOOL
k32.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
k32.CreateToolhelp32Snapshot.restype = W.HANDLE
k32.Process32FirstW.argtypes = [W.HANDLE, C.POINTER(PROCESSENTRY32W)]
k32.Process32FirstW.restype = W.BOOL
k32.Process32NextW.argtypes = [W.HANDLE, C.POINTER(PROCESSENTRY32W)]
k32.Process32NextW.restype = W.BOOL


def find_mumu_pid():
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())
    pids = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = C.sizeof(pe)
        ok = k32.Process32FirstW(snap, C.byref(pe))
        while ok:
            if pe.szExeFile.casefold() == TARGET_PROCESS_NAME.casefold():
                pids.append(int(pe.th32ProcessID))
            ok = k32.Process32NextW(snap, C.byref(pe))
    finally:
        k32.CloseHandle(snap)
    if not pids:
        raise RuntimeError(f"未找到运行中的 {TARGET_PROCESS_NAME}，请先启动模拟器。")
    if len(pids) > 1:
        raise RuntimeError(f"检测到多个 {TARGET_PROCESS_NAME} 实例 PID={pids}，请通过 --pid 指定目标 PID。")
    return pids[0]


def is_kptr(v):
    return 0xFFFF800000000000 <= v <= 0xFFFFFFFFFFFFFFFF


class MuMuVMIReader:
    def __init__(self, pid=None, offsets_path=None):
        self.pid = find_mumu_pid() if pid is None else pid
        offsets_file = DEFAULT_OFFSETS_PATH if offsets_path is None else Path(offsets_path)
        self.off = json.loads(offsets_file.read_text(encoding="utf-8"))
        self.h = k32.OpenProcess(PROCESS_ALL_RO, False, self.pid)
        if not self.h:
            raise C.WinError(C.get_last_error())

        buf = C.create_unicode_buffer(32768)
        ln = W.DWORD(len(buf))
        if not k32.QueryFullProcessImageNameW(self.h, 0, buf, C.byref(ln)):
            raise C.WinError(C.get_last_error())
        if ntpath.basename(buf.value).casefold() != TARGET_PROCESS_NAME.casefold():
            raise RuntimeError(f"PID {self.pid} 不是 {TARGET_PROCESS_NAME}: {buf.value}")

        self.id_to_hva = {}
        self.ram_ranges = []   # (gcphys, gcphys_last, arr_hva, arr_bytes)
        self.chunk_2mb = []
        self._pt_cache = {}
        self._gpa_page_cache = {}  # 仅在批量遍历(find_process/get_maps)期间临时启用
        self._use_gpa_cache = False
        self._scan_ba = bytearray(CHUNK_SIZE)
        self._scan_cbuf = (C.c_ubyte * CHUNK_SIZE).from_buffer(self._scan_ba)

        self.refresh_phys_map()
        self.kernel_cr3, self.init_task_gva = self._locate_live_kernel()

    def close(self):
        if getattr(self, "h", None):
            k32.CloseHandle(self.h)
            self.h = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _read_raw(self, hva, size):
        if size <= CHUNK_SIZE:
            read = C.c_size_t(0)
            if not k32.ReadProcessMemory(self.h, C.c_void_p(hva), self._scan_cbuf, size, C.byref(read)) or read.value == 0:
                return b""
            return bytes(self._scan_ba[:read.value])
        buf = (C.c_ubyte * size)()
        read = C.c_size_t(0)
        if not k32.ReadProcessMemory(self.h, C.c_void_p(hva), buf, size, C.byref(read)) or read.value == 0:
            return b""
        return bytes(buf[:read.value])

    def _read_chunk_2mb_inplace(self, hva):
        read = C.c_size_t(0)
        if not k32.ReadProcessMemory(self.h, C.c_void_p(hva), self._scan_cbuf, CHUNK_SIZE, C.byref(read)):
            return 0
        return read.value

    def _enum_regions(self):
        regions, addr, mbi = [], 0x10000, MBI()
        while addr < 0x7FFFFFFFFFFF:
            if not k32.VirtualQueryEx(self.h, C.c_void_p(addr), C.byref(mbi), C.sizeof(mbi)):
                break
            base, size = int(mbi.BaseAddress or 0), int(mbi.RegionSize)
            if size <= 0:
                break
            regions.append((base, size, int(mbi.AllocationBase or 0), int(mbi.State), int(mbi.Protect), int(mbi.Type)))
            addr = base + size
        return regions

    def refresh_phys_map(self):
        regions = self._enum_regions()
        chunk_set = {
            b for (b, s, ab, st, pr, tp) in regions
            if st == MEM_COMMIT and pr == 0x04 and tp == MEM_PRIVATE and s == CHUNK_SIZE and b == ab and (b & 0xFFFF) == 0
        }
        self.chunk_2mb = sorted(chunk_set)
        self.id_to_hva.clear()
        self.ram_ranges.clear()
        self._pt_cache.clear()
        self._gpa_page_cache.clear()

        for (base, size, ab, state, protect, typ) in regions:
            if not (state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE and typ == MEM_PRIVATE and base not in chunk_set):
                continue
            # PGMCHUNKR3MAP 节点和 PGMRAMRANGE 数组都在 16MB 以内区域
            if size > 16 * 1024 * 1024:
                continue
            data = self._read_raw(base, size)
            if not data:
                continue
            if size <= 4 * 1024 * 1024 and len(data) >= 64:
                n = (len(data) // 8) * 8
                arr = array.array("Q")
                arr.frombytes(data[:n])
                if not (set(arr) & chunk_set):
                    continue
                for i, v in enumerate(arr):
                    if v in chunk_set and 6 <= i < len(arr) - 1:
                        if arr[i - 6] == 0x50 and arr[i - 1] == 0 and arr[i + 1] == 0:
                            h_node, id_chunk = arr[i - 3] >> 32, arr[i - 3] & 0xFFFFFFFF
                            if 1 <= h_node <= 32 and id_chunk < 0x100000:
                                self.id_to_hva[id_chunk] = v
            if size == 2363392 or 14000000 <= size <= 15000000:
                gcphys, _, _, _, _, gcphys_last, _, _, psz_desc = struct.unpack_from("<9Q", data, 0)
                desc = self._read_raw(psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                if (gcphys == 0x200000 and "Extended" in desc) or (gcphys == 0x100000000 and "Above 4GB" in desc):
                    self.ram_ranges.append((gcphys, gcphys_last, base + 0x70, data[0x70:]))

    def gpa_to_hva(self, gpa, live_check=False):
        page_gpa = gpa & ~0xFFF
        for start, end_inc, arr_hva, arr_bytes in self.ram_ranges:
            if start <= page_gpa <= end_inc:
                off = ((page_gpa - start) >> 12) * 16
                if off + 16 <= len(arr_bytes):
                    s1 = struct.unpack_from("<Q", arr_bytes, off + 8)[0]
                    u32_id = s1 & 0xFFFFFFFF
                    if u32_id == 0 or live_check:
                        raw = self._read_raw(arr_hva + off, 16)
                        if len(raw) == 16:
                            u32_id = struct.unpack_from("<Q", raw, 8)[0] & 0xFFFFFFFF
                    if u32_id:
                        chunk_hva = self.id_to_hva.get(u32_id >> 9)
                        if chunk_hva:
                            return chunk_hva + ((u32_id & 0x1FF) << 12) + (gpa & 0xFFF)
        return None

    def read_gpa(self, gpa, size):
        out = bytearray()
        cur, rem = gpa, size
        while rem > 0:
            pg_gpa = cur & ~0xFFF
            if self._use_gpa_cache:
                pg = self._gpa_page_cache.get(pg_gpa)
                if pg is None:
                    hva = self.gpa_to_hva(pg_gpa)
                    if hva is None:
                        return None
                    pg = self._read_raw(hva, 0x1000)
                    if len(pg) != 0x1000:
                        return None
                    self._gpa_page_cache[pg_gpa] = pg
                off = cur & 0xFFF
                n = min(rem, 0x1000 - off)
                out.extend(pg[off:off + n])
            else:
                hva = self.gpa_to_hva(cur)
                if hva is None:
                    return None
                n = min(rem, 0x1000 - (cur & 0xFFF))
                chunk = self._read_raw(hva, n)
                if len(chunk) != n:
                    return None
                out.extend(chunk)
            cur += n
            rem -= n
        return bytes(out)

    def _read_gpa_u64(self, gpa):
        raw = self.read_gpa(gpa, 8)
        return struct.unpack("<Q", raw)[0] if raw else None

    def gva_to_gpa(self, cr3_gpa, gva, use_cache=True):
        page_gva = gva & 0xFFFFFFFFF000
        key = (cr3_gpa, page_gva)
        if use_cache and key in self._pt_cache:
            return self._pt_cache[key] + (gva & 0xFFF)

        pml4e = self._read_gpa_u64((cr3_gpa & ~0xFFF) + ((page_gva >> 39) & 0x1FF) * 8)
        if not pml4e or not (pml4e & 1):
            return None
        pdpte = self._read_gpa_u64((pml4e & 0x000FFFFFFFFFF000) + ((page_gva >> 30) & 0x1FF) * 8)
        if not pdpte or not (pdpte & 1):
            return None
        if pdpte & (1 << 7):
            gpa_page = (pdpte & 0x000FFFFFC0000000) + (page_gva & 0x3FFFF000)
            if use_cache:
                self._pt_cache[key] = gpa_page
            return gpa_page + (gva & 0xFFF)
        pde = self._read_gpa_u64((pdpte & 0x000FFFFFFFFFF000) + ((page_gva >> 21) & 0x1FF) * 8)
        if not pde or not (pde & 1):
            return None
        if pde & (1 << 7):
            gpa_page = (pde & 0x000FFFFFFFE00000) + (page_gva & 0x1FF000)
            if use_cache:
                self._pt_cache[key] = gpa_page
            return gpa_page + (gva & 0xFFF)
        pte = self._read_gpa_u64((pde & 0x000FFFFFFFFFF000) + ((page_gva >> 12) & 0x1FF) * 8)
        if not pte or not (pte & 1):
            return None
        gpa_page = pte & 0x000FFFFFFFFFF000
        if use_cache:
            self._pt_cache[key] = gpa_page
        return gpa_page + (gva & 0xFFF)

    def read_gva(self, cr3_gpa, gva, size, use_cache=True):
        out = bytearray()
        cur, rem = gva, size
        while rem > 0:
            gpa = self.gva_to_gpa(cr3_gpa, cur, use_cache=use_cache)
            if gpa is None:
                return None
            n = min(rem, 0x1000 - (cur & 0xFFF))
            chunk = self.read_gpa(gpa, n)
            if chunk is None:
                return None
            out.extend(chunk)
            cur += n
            rem -= n
        return bytes(out)

    def read_u64(self, cr3, gva):
        b = self.read_gva(cr3, gva, 8)
        return struct.unpack("<Q", b)[0] if b else None

    def _locate_live_kernel(self):
        comm_off = self.off["task_struct"]["comm"]
        delta = self.off["init_task_from_uts_delta"]
        # 零拷贝原地扫描 2MB 块
        for base in self.chunk_2mb:
            n = self._read_chunk_2mb_inplace(base)
            if n < 256:
                continue
            pos = self._scan_ba.find(b"OSRELEASE=5.4.32", 0, n)
            while pos != -1:
                raw = bytes(self._scan_ba[pos:min(n, pos + 4096)]).split(b"\x00", 1)[0]
                if b"NUMBER(phys_base)=" in raw and b"SYMBOL(swapper_pg_dir)=" in raw:
                    fields = dict(ln.split("=", 1) for ln in raw.decode("ascii", "replace").splitlines() if "=" in ln)
                    phys_base = int(fields["NUMBER(phys_base)"], 10)
                    kcr3 = (int(fields["SYMBOL(swapper_pg_dir)"], 16) - 0xFFFFFFFF80000000 + phys_base) & 0xFFFFFFFFFFFFFFFF
                    init_task = int(fields["SYMBOL(init_uts_ns)"], 16) + delta
                    if self.read_gva(kcr3, init_task + comm_off, 10) == b"swapper/0\x00":
                        return kcr3, init_task
                pos = self._scan_ba.find(b"OSRELEASE=5.4.32", pos + 16, n)
        raise RuntimeError("未定位到活跃内核")

    def find_process(self, package_substr):
        ts, mm = self.off["task_struct"], self.off["mm_struct"]
        self._use_gpa_cache = True
        self._gpa_page_cache.clear()
        try:
            cur = self.init_task_gva
            for _ in range(3000):
                buf = self.read_gva(self.kernel_cr3, cur, ts["comm"] + 16)
                if not buf:
                    break
                g_pid = struct.unpack_from("<i", buf, ts["pid"])[0]
                g_mm = struct.unpack_from("<Q", buf, ts["mm"])[0]
                p_next = struct.unpack_from("<Q", buf, ts["tasks"])[0]
                if is_kptr(g_mm):
                    pgd_gva = self.read_u64(self.kernel_cr3, g_mm + mm["pgd"])
                    u_cr3 = self.gva_to_gpa(self.kernel_cr3, pgd_gva) if pgd_gva else None
                    if u_cr3:
                        a_s = self.read_u64(self.kernel_cr3, g_mm + mm["arg_start"])
                        a_e = self.read_u64(self.kernel_cr3, g_mm + mm["arg_end"])
                        if a_s and a_e and a_s < a_e:
                            cmd = (self.read_gva(u_cr3, a_s, min(256, a_e - a_s)) or b"").split(b"\x00", 1)[0].decode("utf-8", "replace")
                            if package_substr in cmd:
                                return {"pid": g_pid, "cmdline": cmd, "mm_gva": g_mm, "cr3": u_cr3}
                nxt = p_next - ts["tasks"]
                if nxt == self.init_task_gva or not is_kptr(nxt):
                    break
                cur = nxt
            return None
        finally:
            self._use_gpa_cache = False
            self._gpa_page_cache.clear()

    def get_maps(self, proc_info):
        voff, foff = self.off["vm_area_struct"], self.off["file_dentry"]
        dentry_cache = {}
        self._use_gpa_cache = True
        self._gpa_page_cache.clear()
        try:
            vma = self.read_u64(self.kernel_cr3, proc_info["mm_gva"] + self.off["mm_struct"]["mmap"])
            maps = []
            while vma and is_kptr(vma):
                vb = self.read_gva(self.kernel_cr3, vma, 0xE0)
                if not vb:
                    break
                vs, ve, vn = struct.unpack_from("<3Q", vb, voff["vm_start"])
                vf = struct.unpack_from("<Q", vb, voff["vm_flags"])[0]
                vfile = struct.unpack_from("<Q", vb, voff["vm_file"])[0]
                path = ""
                if is_kptr(vfile):
                    dentry = self.read_u64(self.kernel_cr3, vfile + foff["file_dentry"])
                    if dentry in dentry_cache:
                        path = dentry_cache[dentry]
                    elif dentry and is_kptr(dentry):
                        chain, cur = [], dentry
                        for _ in range(16):
                            if cur in dentry_cache:
                                chain.append(dentry_cache[cur])
                                break
                            db = self.read_gva(self.kernel_cr3, cur, 0x60)
                            if not db:
                                break
                            parent = struct.unpack_from("<Q", db, foff["d_parent"])[0]
                            nlen = struct.unpack_from("<I", db, foff["d_name_len"])[0]
                            nptr = struct.unpack_from("<Q", db, foff["d_name_ptr"])[0]
                            if parent == cur or not (0 < nlen <= 255) or not is_kptr(nptr):
                                break
                            nm = self.read_gva(self.kernel_cr3, nptr, nlen)
                            if not nm:
                                break
                            chain.append(nm.decode("utf-8", "replace"))
                            cur = parent
                        if chain:
                            if chain[-1].startswith("/"):
                                path = chain[-1].rstrip("/") + "/" + "/".join(reversed(chain[:-1])) if len(chain) > 1 else chain[-1]
                            else:
                                path = "/" + "/".join(reversed(chain))
                        dentry_cache[dentry] = path
                maps.append((vs, ve, vf, path))
                vma = vn
            return maps
        finally:
            self._use_gpa_cache = False
            self._gpa_page_cache.clear()


    def list_processes(self):
        ts, mm = self.off["task_struct"], self.off["mm_struct"]
        self._use_gpa_cache = True
        self._gpa_page_cache.clear()
        procs = []
        seen = set()
        try:
            cur = self.init_task_gva
            for _ in range(3000):
                if cur in seen:
                    break
                seen.add(cur)
                buf = self.read_gva(self.kernel_cr3, cur, ts["comm"] + 16)
                if not buf:
                    break
                g_pid = struct.unpack_from("<i", buf, ts["pid"])[0]
                g_comm = buf[ts["comm"]:ts["comm"] + 16].split(b"\x00", 1)[0].decode("utf-8", "replace")
                g_mm = struct.unpack_from("<Q", buf, ts["mm"])[0]
                p_next = struct.unpack_from("<Q", buf, ts["tasks"])[0]
                if is_kptr(g_mm) and g_pid > 0:
                    pgd_gva = self.read_u64(self.kernel_cr3, g_mm + mm["pgd"])
                    u_cr3 = self.gva_to_gpa(self.kernel_cr3, pgd_gva) if pgd_gva else None
                    if u_cr3:
                        cmd = g_comm
                        a_s = self.read_u64(self.kernel_cr3, g_mm + mm["arg_start"])
                        a_e = self.read_u64(self.kernel_cr3, g_mm + mm["arg_end"])
                        if a_s and a_e and a_s < a_e:
                            raw_cmd = (self.read_gva(u_cr3, a_s, min(256, a_e - a_s)) or b"").split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
                            if raw_cmd:
                                cmd = raw_cmd
                        procs.append({"pid": g_pid, "cmdline": cmd, "mm_gva": g_mm, "cr3": u_cr3})
                nxt = p_next - ts["tasks"]
                if nxt == self.init_task_gva or not is_kptr(nxt):
                    break
                cur = nxt
            return procs
        finally:
            self._use_gpa_cache = False
            self._gpa_page_cache.clear()


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="基于宿主机 VMI 查询 MuMu Android 内部进程与内存映射（纯只读）。"
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="目标 Android 进程名/包名子串；如不提供则默认列出全部用户态进程。",
    )
    parser.add_argument(
        "--pid",
        type=int,
        default=None,
        help="指定宿主机 MuMuVMMHeadless.exe PID（默认自动查找）。",
    )
    parser.add_argument(
        "--offsets",
        type=Path,
        default=DEFAULT_OFFSETS_PATH,
        help="内核偏移 JSON 路径（默认使用仓库内 offsets/kernel_offsets_5_4_32.json）。",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="列出模拟器内全部用户态进程。",
    )
    return parser.parse_args(argv)


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    args = _parse_args(argv)
    t0 = time.perf_counter()
    with MuMuVMIReader(pid=args.pid, offsets_path=args.offsets) as vmi:
        t1 = time.perf_counter()
        if args.list or not args.target:
            procs = vmi.list_processes()
            t2 = time.perf_counter()
            print(f"[耗时] 初始化={t1-t0:.2f}s, 枚举进程={t2-t1:.3f}s | 共 {len(procs)} 个用户态进程")
            for p in procs:
                print(f"  PID={p['pid']:6d}  CR3=0x{p['cr3']:09X}  {p['cmdline']}")
            return 0

        proc = vmi.find_process(args.target)
        t2 = time.perf_counter()
        print(f"[耗时] 初始化={t1-t0:.2f}s, 找进程={t2-t1:.3f}s | 进程={proc}")
        if not proc:
            print(f"未找到包含 {args.target!r} 的 Android 进程。")
            return 1
        maps = vmi.get_maps(proc)
        t3 = time.perf_counter()
        print(f"[耗时] 枚举 {len(maps)} 条 VMA={t3-t2:.3f}s")
        # 按文件汇总大小，找出最大的核心 .so 库
        mods = {}
        for vs, ve, vf, path in maps:
            if path.endswith(".so"):
                if path not in mods:
                    mods[path] = [vs, ve, ve - vs]
                else:
                    mods[path][1] = max(mods[path][1], ve)
                    mods[path][2] += (ve - vs)
        print("\n体积最大的前 20 个 .so 模块:")
        for path, (s, e, sz) in sorted(mods.items(), key=lambda x: x[1][2], reverse=True)[:20]:
            print(f"  0x{s:012X}-0x{e:012X} ({sz/1048576:6.2f} MiB)  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())