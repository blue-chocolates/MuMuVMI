# -*- coding: utf-8 -*-
"""
MuMuVMI — MuMuPlayer (Android 12 / Linux 5.4.32 x86_64) 宿主机外置只读 CEServer
- 无需命令行参数，内置默认内核偏移配置，单文件开箱即用
- 区间级批量 4 级页表遍历 + 4KB 页表整页缓存 + 稀疏空洞整块跳过
- 请求内 PGMPAGE 实时分块缓存，避免旧 backing 与逐页查询开销
- 响应头部预留原地写入 + memoryview 零拷贝 TCP 发送 + 大包 Socket 缓冲调优
- 内核 GVA 页缓存 + vfile 路径缓存，加速进程枚举与 VMA 区域同步
"""
from bisect import bisect_right
import ctypes as C
from ctypes import wintypes as W
import ntpath
import socket
import socketserver
import struct
import sys
import threading
import time
import zlib

# ---------------- 固定服务配置 ----------------
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 52736
VERBOSE = False

# ---------------- 内嵌内核偏移 (5.4.32-perf-gda349bfae95e) ----------------
KERNEL_OFFSETS = {
    "kernel_release": "5.4.32-perf-gda349bfae95e",
    "init_task_from_uts_delta": 640,
    "task_struct": {
        "tasks": 1064,
        "pid": 1320,
        "comm": 1776,
        "mm": 1144,
    },
    "mm_struct": {
        "mmap": 0,
        "pgd": 80,
        "arg_start": 312,
        "arg_end": 320,
    },
    "vm_area_struct": {
        "vm_start": 0,
        "vm_end": 8,
        "vm_next": 16,
        "vm_flags": 80,
        "vm_file": 160,
    },
    "file_dentry": {
        "file_dentry": 24,
        "d_parent": 24,
        "d_name_len": 36,
        "d_name_ptr": 40,
    },
}

# ---------------- WinAPI 常量与结构 ----------------
PROCESS_ALL_RO = 0x0400 | 0x0010
TH32CS_SNAPPROCESS_WIN = 0x00000002
MEM_COMMIT = 0x1000
MEM_FREE = 0x10000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
CHUNK_SIZE = 2 * 1024 * 1024
HVA_CACHE_LIMIT = 1_000_000
HVA_CACHE_TTL = 1.0

# 预编译 struct 解包器
_UNPACK_U32 = struct.Struct("<I").unpack_from
_UNPACK_U64 = struct.Struct("<Q").unpack_from
_UNPACK_512Q = struct.Struct("<512Q").unpack_from
_UNPACK_6Q = struct.Struct("<6Q").unpack_from
_UNPACK_9Q = struct.Struct("<9Q").unpack_from
_UNPACK_3Q = struct.Struct("<3Q").unpack_from

# ---------------- CEServer 协议常量 (CE 7.5 兼容 Version 5) ----------------
CESERVER_VERSION = 5
CESERVER_VERSION_STR = b"CHEATENGINE Network 2.2"
CESERVER_REQUEST_TIMEOUT = 15.0
CESERVER_MAX_STRING = 64 * 1024

CMD_GETVERSION = 0
CMD_CLOSECONNECTION = 1
CMD_TERMINATESERVER = 2
CMD_OPENPROCESS = 3
CMD_CREATETOOLHELP32SNAPSHOT = 4
CMD_PROCESS32FIRST = 5
CMD_PROCESS32NEXT = 6
CMD_CLOSEHANDLE = 7
CMD_VIRTUALQUERYEX = 8
CMD_READPROCESSMEMORY = 9
CMD_WRITEPROCESSMEMORY = 10
CMD_STARTDEBUG = 11
CMD_GETARCHITECTURE = 21
CMD_MODULE32FIRST = 22
CMD_MODULE32NEXT = 23
CMD_GETSYMBOLLISTFROMFILE = 24
CMD_LOADEXTENSION = 25
CMD_VIRTUALQUERYEXFULL = 31
CMD_GETREGIONINFO = 32
CMD_GETABI = 33
CMD_SET_CONNECTION_NAME = 34
CMD_CREATETOOLHELP32SNAPSHOTEX = 35
CMD_GETOPTIONS = 37
CMD_GETCESERVERPATH = 44
CMD_ISANDROID = 45

CE_TH32CS_SNAPPROCESS = 0x2
CE_TH32CS_SNAPTHREAD = 0x4
CE_TH32CS_SNAPMODULE = 0x8


class VMIReadError(RuntimeError):
    """Host read/backing lookup failed; not a proven guest non-present page."""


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

_RPM = k32.ReadProcessMemory


def find_mumu_pid():
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS_WIN, 0)
    if snap == C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())
    pids = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = C.sizeof(pe)
        ok = k32.Process32FirstW(snap, C.byref(pe))
        while ok:
            if pe.szExeFile.casefold() == "MuMuVMMHeadless.exe".casefold():
                pids.append(int(pe.th32ProcessID))
            ok = k32.Process32NextW(snap, C.byref(pe))
    finally:
        k32.CloseHandle(snap)
    if not pids:
        raise RuntimeError("未找到运行中的 MuMuVMMHeadless.exe，请先启动模拟器。")
    if len(pids) > 1:
        raise RuntimeError(f"检测到多个 MuMuVMMHeadless.exe PID={pids}，请只保留一个实例。")
    return pids[0]


def is_kptr(v):
    return 0xFFFF800000000000 <= v <= 0xFFFFFFFFFFFFFFFF


def vmflags_to_win_protect(vf):
    r, w, x = bool(vf & 1), bool(vf & 2), bool(vf & 4)
    if x and w and r:
        return PAGE_EXECUTE_READWRITE
    if x and r:
        return PAGE_EXECUTE_READ
    if x:
        return PAGE_EXECUTE
    if w and r:
        return PAGE_READWRITE
    if r:
        return PAGE_READONLY
    return PAGE_NOACCESS


def _build_ram_range_entry(gcphys, gcphys_last, arr_hva, arr_bytes):
    num_entries = len(arr_bytes) >> 4
    arr_u32 = memoryview(arr_bytes[:num_entries << 4]).cast("I")
    return (gcphys, gcphys_last, arr_hva, arr_u32, num_entries)


class MuMuVMI:
    def __init__(self, pid):
        self.pid = pid
        self.off = KERNEL_OFFSETS
        self.h = k32.OpenProcess(PROCESS_ALL_RO, False, pid)
        if not self.h:
            raise C.WinError(C.get_last_error())

        buf = C.create_unicode_buffer(32768)
        ln = W.DWORD(len(buf))
        if not k32.QueryFullProcessImageNameW(self.h, 0, buf, C.byref(ln)):
            raise C.WinError(C.get_last_error())
        if ntpath.basename(buf.value).casefold() != "MuMuVMMHeadless.exe".casefold():
            raise RuntimeError(f"PID {pid} 不是 MuMuVMMHeadless.exe: {buf.value}")

        self._tls = threading.local()
        self._map_lock = threading.Lock()
        self.id_to_hva = {}
        self.ram_ranges = []       # (gcphys, gcphys_last, arr_hva, arr_u32, num_entries)
        self.ram_range_bases = []  # (base, size, gcphys, gcphys_last)
        self.chunk_2mb = []
        self._chunk_set = set()
        self.map_epoch = 0
        self.scan_epoch = 0
        self._last_auto_refresh = 0.0

        t0 = time.perf_counter()
        self.refresh_phys_map()
        t1 = time.perf_counter()
        self.kernel_cr3, self.init_task_gva = self._locate_live_kernel()
        t2 = time.perf_counter()
        print(
            f"[VMI] 初始化完成: PID={pid}, Chunks={len(self.id_to_hva)}/{len(self.chunk_2mb)}, "
            f"映射表={t1 - t0:.2f}s, 定位内核={t2 - t1:.2f}s, CR3=0x{self.kernel_cr3:X}"
        )

    def close(self):
        if getattr(self, "h", None):
            k32.CloseHandle(self.h)
            self.h = None

    def _get_tls_state(self, min_scan_size=CHUNK_SIZE):
        tls = self._tls
        if not hasattr(tls, "ba"):
            tls.ba = bytearray(CHUNK_SIZE)
            tls.cbuf = (C.c_ubyte * CHUNK_SIZE).from_buffer(tls.ba)
            tls.cbuf_addr = C.addressof(tls.cbuf)
            tls.read_cnt = C.c_size_t(0)
            tls.read_cnt_ref = C.byref(tls.read_cnt)
            tls.u64_buf = C.c_uint64(0)
            tls.u64_addr = C.addressof(tls.u64_buf)
            tls.hva_caches = {}
            tls.hva_count = 0
            tls.hva_cache_ts = time.monotonic()
            tls.pt_buf = (C.c_ubyte * 0x1000)()
            tls.pt_addr = C.addressof(tls.pt_buf)
            tls.map_epoch = -1
            tls.scan_epoch = -1
        need_scan = min_scan_size + 4
        if not hasattr(tls, "scan_buf") or len(tls.scan_buf) < need_scan:
            sb = (C.c_ubyte * need_scan)()
            tls.scan_buf = sb
            tls.scan_addr = C.addressof(sb)
            tls.scan_mv = memoryview(sb)
        if tls.map_epoch != self.map_epoch or tls.scan_epoch != self.scan_epoch:
            tls.hva_caches.clear()
            tls.hva_count = 0
            tls.hva_cache_ts = time.monotonic()
            tls.map_epoch = self.map_epoch
            tls.scan_epoch = self.scan_epoch
        return tls

    def _read_inplace(self, hva, size):
        tls = self._get_tls_state()
        if size > len(tls.ba):
            tls.ba = bytearray(size)
            tls.cbuf = (C.c_ubyte * size).from_buffer(tls.ba)
            tls.cbuf_addr = C.addressof(tls.cbuf)
        tls.read_cnt.value = 0
        if not _RPM(self.h, hva, tls.cbuf_addr, size, tls.read_cnt_ref):
            return tls.ba, 0
        return tls.ba, min(size, tls.read_cnt.value)

    def _read_raw(self, hva, size):
        if size <= 0:
            return b""
        ba, n = self._read_inplace(hva, size)
        return bytes(ba[:n]) if n else b""

    def _enum_regions(self):
        regions, addr, mbi = [], 0x10000, MBI()
        vq = k32.VirtualQueryEx
        sz_mbi = C.sizeof(mbi)
        mbi_ref = C.byref(mbi)
        while addr < 0x7FFFFFFFFFFF:
            if not vq(self.h, addr, mbi_ref, sz_mbi):
                break
            base, size = int(mbi.BaseAddress or 0), int(mbi.RegionSize)
            if size <= 0:
                break
            regions.append((base, size, int(mbi.AllocationBase or 0), int(mbi.State), int(mbi.Protect), int(mbi.Type)))
            addr = base + size
        return regions

    def _refresh_unlocked(self, regions, chunk_set):
        new_id_to_hva = {}
        new_ram_ranges = []
        new_ram_bases = []
        magic_0x50 = b"\x50\x00\x00\x00\x00\x00\x00\x00"

        for (base, size, ab, state, protect, typ) in regions:
            if not (state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE and typ == MEM_PRIVATE and base not in chunk_set):
                continue
            is_ram_range = (size == 2363392 or 14000000 <= size <= 15000000)
            if size <= 4 * 1024 * 1024:
                ba, n = self._read_inplace(base, size)
                if n >= 64:
                    pos = ba.find(magic_0x50, 0, n)
                    while pos != -1:
                        if (pos & 7) == 0 and pos + 0x40 <= n:
                            pv = _UNPACK_U64(ba, pos + 0x30)[0]
                            if pv in chunk_set:
                                _, q_node, _, q_zero1, _, q_zero2 = _UNPACK_6Q(ba, pos + 0x10)
                                h_node, id_chunk = q_node >> 32, q_node & 0xFFFFFFFF
                                if q_zero1 == 0 and q_zero2 == 0 and 1 <= h_node <= 32 and id_chunk < 0x100000:
                                    new_id_to_hva[id_chunk] = pv
                        pos = ba.find(magic_0x50, pos + 8, n)
                if is_ram_range and n >= 0x70:
                    gcphys, _, _, _, _, gcphys_last, _, _, psz_desc = _UNPACK_9Q(ba, 0)
                    ram_copy = bytes(ba[0x70:n])
                    desc = self._read_raw(psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                    if (gcphys == 0x200000 and "Extended" in desc) or (gcphys == 0x100000000 and "Above 4GB" in desc):
                        new_ram_ranges.append(_build_ram_range_entry(gcphys, gcphys_last, base + 0x70, ram_copy))
                        new_ram_bases.append((base, size, gcphys, gcphys_last))
            elif is_ram_range:
                data = self._read_raw(base, size)
                if len(data) >= 0x70:
                    gcphys, _, _, _, _, gcphys_last, _, _, psz_desc = _UNPACK_9Q(data, 0)
                    desc = self._read_raw(psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                    if (gcphys == 0x200000 and "Extended" in desc) or (gcphys == 0x100000000 and "Above 4GB" in desc):
                        new_ram_ranges.append(_build_ram_range_entry(gcphys, gcphys_last, base + 0x70, data[0x70:]))
                        new_ram_bases.append((base, size, gcphys, gcphys_last))

        self._chunk_set = chunk_set
        self.chunk_2mb = sorted(chunk_set)
        self.id_to_hva = new_id_to_hva
        self.ram_ranges = new_ram_ranges
        self.ram_range_bases = new_ram_bases
        self.map_epoch += 1
        self.scan_epoch += 1

    def refresh_phys_map(self):
        with self._map_lock:
            regions = self._enum_regions()
            chunk_set = {
                b for (b, s, ab, st, pr, tp) in regions
                if st == MEM_COMMIT and pr == 0x04 and tp == MEM_PRIVATE and s == CHUNK_SIZE and b == ab and (b & 0xFFFF) == 0
            }
            self._refresh_unlocked(regions, chunk_set)

    def ensure_fresh_before_scan(self):
        """
        每次附加或首次扫描前自动检测：
        1. 用 VirtualQueryEx (~2ms) 检查是否有新 2MB Chunk 出现；有则自动全量刷新；
        2. 否则仅用 ~15ms 刷新两块 PGMRAMRANGE 页数组，保证新缺页调入立刻可见。
        """
        with self._map_lock:
            regions = self._enum_regions()
            chunk_set = {
                b for (b, s, ab, st, pr, tp) in regions
                if st == MEM_COMMIT and pr == 0x04 and tp == MEM_PRIVATE and s == CHUNK_SIZE and b == ab and (b & 0xFFFF) == 0
            }
            if chunk_set != self._chunk_set:
                old_n = len(self._chunk_set)
                self._refresh_unlocked(regions, chunk_set)
                print(f"[VMI] 检测到新物理块 ({old_n} -> {len(chunk_set)})，已自动刷新映射表")
                return

            # Chunk 集合未变，仅更新 PGMRAMRANGE aPages 快照 (~15ms)
            updated = []
            for base, size, gcphys, gcphys_last in self.ram_range_bases:
                data = self._read_raw(base, size)
                if len(data) >= 0x70:
                    updated.append(_build_ram_range_entry(gcphys, gcphys_last, base + 0x70, data[0x70:]))
            if len(updated) == len(self.ram_range_bases):
                self.ram_ranges = updated
            self.scan_epoch += 1

    def _maybe_auto_refresh_chunk(self):
        now = time.monotonic()
        if now - self._last_auto_refresh < 1.0:
            return False
        with self._map_lock:
            now = time.monotonic()
            if now - self._last_auto_refresh < 1.0:
                return False
            self._last_auto_refresh = now
            regions = self._enum_regions()
            chunk_set = {
                b for (b, s, ab, st, pr, tp) in regions
                if st == MEM_COMMIT and pr == 0x04 and tp == MEM_PRIVATE and s == CHUNK_SIZE and b == ab and (b & 0xFFFF) == 0
            }
            old_n = len(self._chunk_set)
            self._refresh_unlocked(regions, chunk_set)
            if len(chunk_set) != old_n:
                print(f"[VMI] 运行中检测到新 2MB Chunk ({old_n} -> {len(chunk_set)})，已自动刷新")
            return True

    def _read_live_page_id(self, arr_hva, offset, total_bytes, mapping_cache=None, strict=False):
        # This cache belongs to one CE request only. Never reuse backing IDs across requests.
        if mapping_cache is None:
            raw = self._read_raw(arr_hva + offset + 8, 4)
            if len(raw) == 4:
                return struct.unpack_from("<I", raw)[0]
        else:
            block = offset & ~0xFFF
            length = min(0x1000, total_bytes - block)
            key = (arr_hva, block, length)
            raw = mapping_cache.get(key)
            if raw is None:
                raw = self._read_raw(arr_hva + block, length)
                if len(raw) == length:
                    mapping_cache[key] = raw
            if len(raw) == length and offset - block + 12 <= length:
                return struct.unpack_from("<I", raw, offset - block + 8)[0]
        if strict:
            raise VMIReadError("Failed to read live PGMPAGE backing metadata")
        return None


    def _gpa_page_to_hva(self, page_gpa, live_fallback=True, strict=False, mapping_cache=None):
        for start, end_inc, arr_hva, arr_u32, num_entries in self.ram_ranges:
            if start <= page_gpa <= end_inc:
                idx = (page_gpa - start) >> 12
                count = min(num_entries, ((end_inc - start) >> 12) + 1)
                if idx < count:
                    if live_fallback or strict:
                        u32_id = self._read_live_page_id(arr_hva, idx << 4, count << 4, mapping_cache, strict)
                    else:
                        u32_id = arr_u32[(idx << 2) + 2]
                    if u32_id:
                        id_chunk = u32_id >> 9
                        chunk_hva = self.id_to_hva.get(id_chunk)
                        if chunk_hva is None and (live_fallback or strict):
                            if self._maybe_auto_refresh_chunk():
                                if mapping_cache is not None:
                                    mapping_cache.clear()
                                chunk_hva = self.id_to_hva.get(id_chunk)
                        if chunk_hva:
                            return chunk_hva + ((u32_id & 0x1FF) << 12)
                break
        if strict:
            raise VMIReadError("No readable host backing for GPA 0x{:X}".format(page_gpa))
        return None

    def gpa_to_hva(self, gpa, live_fallback=True, strict=False, mapping_cache=None):
        hva_pg = self._gpa_page_to_hva(gpa & ~0xFFF, live_fallback=live_fallback,
                                       strict=strict, mapping_cache=mapping_cache)
        return (hva_pg + (gpa & 0xFFF)) if hva_pg is not None else None

    def read_gpa(self, gpa, size, page_cache=None, live_fallback=True):
        if size <= 0:
            return b""
        off0 = gpa & 0xFFF
        if page_cache is not None and off0 + size <= 0x1000:
            pg_gpa = gpa & ~0xFFF
            pg = page_cache.get(pg_gpa)
            if pg is None:
                hva = self._gpa_page_to_hva(pg_gpa, live_fallback=live_fallback)
                if hva is None:
                    return None
                pg = self._read_raw(hva, 0x1000)
                if len(pg) != 0x1000:
                    return None
                page_cache[pg_gpa] = pg
            return pg[off0:off0 + size]

        out = bytearray()
        cur, rem = gpa, size
        while rem > 0:
            pg_gpa = cur & ~0xFFF
            off = cur & 0xFFF
            n = min(rem, 0x1000 - off)
            if page_cache is not None:
                pg = page_cache.get(pg_gpa)
                if pg is None:
                    hva = self._gpa_page_to_hva(pg_gpa, live_fallback=live_fallback)
                    if hva is None:
                        return None
                    pg = self._read_raw(hva, 0x1000)
                    if len(pg) != 0x1000:
                        return None
                    page_cache[pg_gpa] = pg
                out.extend(pg[off:off + n])
            else:
                hva_pg = self._gpa_page_to_hva(pg_gpa, live_fallback=live_fallback)
                if hva_pg is None:
                    return None
                chunk = self._read_raw(hva_pg + off, n)
                if len(chunk) != n:
                    return None
                out.extend(chunk)
            cur += n
            rem -= n
        return bytes(out)

    def _read_gpa_u64(self, gpa, page_cache=None, live_fallback=True):
        raw = self.read_gpa(gpa, 8, page_cache=page_cache, live_fallback=live_fallback)
        return _UNPACK_U64(raw)[0] if raw else None

    def gva_to_gpa(self, cr3_gpa, gva, page_cache=None, live_fallback=True):
        page_gva = gva & 0xFFFFFFFFF000
        pml4e = self._read_gpa_u64((cr3_gpa & ~0xFFF) + ((page_gva >> 39) & 0x1FF) * 8, page_cache, live_fallback)
        if not pml4e or not (pml4e & 1):
            return None
        pdpte = self._read_gpa_u64((pml4e & 0x000FFFFFFFFFF000) + ((page_gva >> 30) & 0x1FF) * 8, page_cache, live_fallback)
        if not pdpte or not (pdpte & 1):
            return None
        if pdpte & (1 << 7):
            gpa_page = (pdpte & 0x000FFFFFC0000000) + (page_gva & 0x3FFFF000)
        else:
            pde = self._read_gpa_u64((pdpte & 0x000FFFFFFFFFF000) + ((page_gva >> 21) & 0x1FF) * 8, page_cache, live_fallback)
            if not pde or not (pde & 1):
                return None
            if pde & (1 << 7):
                gpa_page = (pde & 0x000FFFFFFFE00000) + (page_gva & 0x1FF000)
            else:
                pte = self._read_gpa_u64((pde & 0x000FFFFFFFFFF000) + ((page_gva >> 12) & 0x1FF) * 8, page_cache, live_fallback)
                if not pte or not (pte & 1):
                    return None
                gpa_page = pte & 0x000FFFFFFFFFF000
        return gpa_page + (gva & 0xFFF)

    def read_gva(self, cr3_gpa, gva, size, page_cache=None):
        out = bytearray()
        cur, rem = gva, size
        while rem > 0:
            gpa = self.gva_to_gpa(cr3_gpa, cur, page_cache=page_cache)
            if gpa is None:
                return None
            n = min(rem, 0x1000 - (cur & 0xFFF))
            chunk = self.read_gpa(gpa, n, page_cache=page_cache)
            if chunk is None:
                return None
            out.extend(chunk)
            cur += n
            rem -= n
        return bytes(out)

    def _read_gva_cached(self, cr3_gpa, gva, size, gpa_pc, gva_pc):
        if size <= 0:
            return b""
        off0 = gva & 0xFFF
        if off0 + size <= 0x1000:
            pg = gva & ~0xFFF
            key = (cr3_gpa, pg)
            page_bytes = gva_pc.get(key)
            if page_bytes is None:
                gpa = self.gva_to_gpa(cr3_gpa, pg, page_cache=gpa_pc)
                if gpa is None:
                    return None
                page_bytes = self.read_gpa(gpa, 0x1000, page_cache=gpa_pc)
                if not page_bytes or len(page_bytes) != 0x1000:
                    return None
                gva_pc[key] = page_bytes
            return page_bytes[off0:off0 + size]

        out = bytearray()
        cur, rem = gva, size
        while rem > 0:
            pg = cur & ~0xFFF
            off = cur & 0xFFF
            n = min(rem, 0x1000 - off)
            key = (cr3_gpa, pg)
            page_bytes = gva_pc.get(key)
            if page_bytes is None:
                gpa = self.gva_to_gpa(cr3_gpa, pg, page_cache=gpa_pc)
                if gpa is None:
                    return None
                page_bytes = self.read_gpa(gpa, 0x1000, page_cache=gpa_pc)
                if not page_bytes or len(page_bytes) != 0x1000:
                    return None
                gva_pc[key] = page_bytes
            out.extend(page_bytes[off:off + n])
            cur += n
            rem -= n
        return bytes(out)

    def _read_u64_cached(self, cr3_gpa, gva, gpa_pc, gva_pc):
        b = self._read_gva_cached(cr3_gpa, gva, 8, gpa_pc, gva_pc)
        return _UNPACK_U64(b)[0] if b else None

    def _get_pt_page(self, table_gpa, tls, pt_cache, live_fallback=False, mapping_cache=None):
        table_gpa &= ~0xFFF
        cached = pt_cache.get(table_gpa)
        if cached is not None:
            return cached
        hva = self._gpa_page_to_hva(table_gpa, live_fallback=live_fallback,
                                    strict=True, mapping_cache=mapping_cache)
        tls.read_cnt.value = 0
        if not _RPM(self.h, hva, tls.pt_addr, 0x1000, tls.read_cnt_ref) or tls.read_cnt.value != 0x1000:
            raise VMIReadError("Failed to read a page-table page")
        res = (_UNPACK_512Q(tls.pt_buf), hva)
        pt_cache[table_gpa] = res
        return res

    def _walk_page_with_chain(self, cr3_gpa, pg, tls, pt_cache, live_fallback=True, mapping_cache=None):
        pg &= ~0xFFF
        pml4_res = self._get_pt_page(cr3_gpa, tls, pt_cache, live_fallback=live_fallback, mapping_cache=mapping_cache)
        if pml4_res is None:
            raise VMIReadError("Page-table lookup failed")
        pml4, pml4_hva = pml4_res
        pml4e_idx = (pg >> 39) & 0x1FF
        pml4e = pml4[pml4e_idx]
        if not (pml4e & 1):
            return None
        c0 = ((cr3_gpa & ~0xFFF) + pml4e_idx * 8, pml4e)

        pdpt_res = self._get_pt_page(pml4e & 0x000FFFFFFFFFF000, tls, pt_cache, live_fallback=live_fallback, mapping_cache=mapping_cache)
        if pdpt_res is None:
            raise VMIReadError("Page-table lookup failed")
        pdpt, pdpt_hva = pdpt_res
        pdpte_idx = (pg >> 30) & 0x1FF
        pdpte = pdpt[pdpte_idx]
        if not (pdpte & 1):
            return None
        c1 = ((pml4e & 0x000FFFFFFFFFF000) + pdpte_idx * 8, pdpte)
        if pdpte & 0x80:
            gpa_pg = (pdpte & 0x000FFFFFC0000000) + (pg & 0x3FFFF000)
            hva_pg = self._gpa_page_to_hva(gpa_pg, live_fallback=live_fallback, strict=True, mapping_cache=mapping_cache)
            return hva_pg, ((c0, c1), gpa_pg)

        pd_res = self._get_pt_page(pdpte & 0x000FFFFFFFFFF000, tls, pt_cache, live_fallback=live_fallback, mapping_cache=mapping_cache)
        if pd_res is None:
            raise VMIReadError("Page-table lookup failed")
        pd, pd_hva = pd_res
        pde_idx = (pg >> 21) & 0x1FF
        pde = pd[pde_idx]
        if not (pde & 1):
            return None
        c2 = ((pdpte & 0x000FFFFFFFFFF000) + pde_idx * 8, pde)
        if pde & 0x80:
            gpa_pg = (pde & 0x000FFFFFFFE00000) + (pg & 0x1FF000)
            hva_pg = self._gpa_page_to_hva(gpa_pg, live_fallback=live_fallback, strict=True, mapping_cache=mapping_cache)
            return hva_pg, ((c0, c1, c2), gpa_pg)

        pt_res = self._get_pt_page(pde & 0x000FFFFFFFFFF000, tls, pt_cache, live_fallback=live_fallback, mapping_cache=mapping_cache)
        if pt_res is None:
            raise VMIReadError("Page-table lookup failed")
        pt, pt_hva = pt_res
        pte_idx = (pg >> 12) & 0x1FF
        pte = pt[pte_idx]
        if not (pte & 1):
            return None
        c3 = ((pde & 0x000FFFFFFFFFF000) + pte_idx * 8, pte)
        gpa_pg = pte & 0x000FFFFFFFFFF000
        hva_pg = self._gpa_page_to_hva(gpa_pg, live_fallback=live_fallback, strict=True, mapping_cache=mapping_cache)
        return hva_pg, ((c0, c1, c2, c3), gpa_pg)

    def _verify_hva_entry(self, tls, entry, mapping_cache=None):
        chain, data_gpa = entry
        for entry_gpa, entry_val in chain:
            # The table page itself can have a new host backing while old HVA stays readable.
            entry_hva = self.gpa_to_hva(entry_gpa, strict=True, mapping_cache=mapping_cache)
            tls.read_cnt.value = 0
            if not _RPM(self.h, entry_hva, tls.u64_addr, 8, tls.read_cnt_ref) or tls.read_cnt.value != 8:
                raise VMIReadError("Failed to verify a page-table entry")
            if tls.u64_buf.value != entry_val:
                return None
        # A valid guest PTE chain does not imply the data page's old HVA is still current.
        return self.gpa_to_hva(data_gpa, strict=True, mapping_cache=mapping_cache)

    def read_gva_for_ce_into_tls(self, cr3_gpa, gva, size):
        """
        高速只读接口（供 CE 扫描 / 监控使用，零拷贝写入 tls.scan_mv[4:4+actual_len]）：
        - 单页路径：线程局部按 CR3 分表缓存 (GPA chain, data_gpa) + 整条页表路径 8 字节实时校验
        - 多页/大块路径：单次调用局部页表缓存 + 区间级批量 4 级页表遍历 + 稀疏空洞整块跳过
        - <=16KB 小块读取统一启用实时 live_fallback 兜底
        """
        tls = self._get_tls_state(size)
        mapping_cache = {}
        if size <= 0:
            return tls.scan_mv, 0

        off0 = gva & 0xFFF
        # 单页及页内快速路径（Next Scan / 实时监视命中率最高）
        if off0 + size <= 0x1000:
            try:
                now = time.monotonic()
                if now - tls.hva_cache_ts > HVA_CACHE_TTL or tls.hva_count >= HVA_CACHE_LIMIT:
                    tls.hva_caches.clear()
                    tls.hva_count = 0
                    tls.hva_cache_ts = now

                cr3_cache = tls.hva_caches.get(cr3_gpa)
                if cr3_cache is None:
                    cr3_cache = {}
                    tls.hva_caches[cr3_gpa] = cr3_cache

                pg = gva & ~0xFFF
                entry = cr3_cache.get(pg)
                if entry is not None:
                    try:
                        hva_pg = self._verify_hva_entry(tls, entry, mapping_cache)
                    except VMIReadError:
                        # Nested metadata reads may have cleared/replaced this TLS cache.
                        if tls.hva_caches.get(cr3_gpa) is cr3_cache and cr3_cache.pop(pg, None) is not None:
                            tls.hva_count -= 1
                        raise
                else:
                    hva_pg = None
                if hva_pg is None:
                    if entry is not None:
                        if tls.hva_caches.get(cr3_gpa) is cr3_cache and cr3_cache.pop(pg, None) is not None:
                            tls.hva_count -= 1
                    walk_epoch = (self.map_epoch, self.scan_epoch)
                    res = self._walk_page_with_chain(cr3_gpa, pg, tls, {}, live_fallback=True, mapping_cache=mapping_cache)
                    if res is None:
                        return tls.scan_mv, 0
                    hva_pg, cache_entry = res
                    # Publish only into the current generation, never a detached local dict.
                    tls = self._get_tls_state(size)
                    if (walk_epoch == (self.map_epoch, self.scan_epoch)
                            and walk_epoch == (tls.map_epoch, tls.scan_epoch)):
                        current_cache = tls.hva_caches.setdefault(cr3_gpa, {})
                        if pg not in current_cache:
                            tls.hva_count += 1
                        current_cache[pg] = cache_entry

                tls.read_cnt.value = 0
                _RPM(self.h, hva_pg + off0, tls.scan_addr + 4, size, tls.read_cnt_ref)
                return tls.scan_mv, min(size, tls.read_cnt.value)

            except VMIReadError:
                return tls.scan_mv, 0

        # 跨页/大块扫描路径：单次调用局部页表缓存 + 批量页表遍历 + 空洞跳过 + 合并连续 HVA 段
        live_fb = (size <= 16384)
        pt_cache = {}
        spans = []
        span_hva = -1
        span_len = 0
        any_valid = False

        cur = gva
        end = gva + size
        cr3_aligned = cr3_gpa & ~0xFFF

        try:
            while cur < end:
                pg = cur & ~0xFFF
                pml4_res = self._get_pt_page(cr3_aligned, tls, pt_cache, live_fallback=live_fb, mapping_cache=mapping_cache)
                if pml4_res is None:
                    raise VMIReadError("Page-table lookup failed")

                pml4, _ = pml4_res
                pml4e = pml4[(pg >> 39) & 0x1FF]
                if not (pml4e & 1):
                    next_cur = min(end, ((cur >> 39) + 1) << 39)
                    n = next_cur - cur
                    if span_len == 0:
                        span_hva = None
                        span_len = n
                    elif span_hva is None:
                        span_len += n
                    else:
                        spans.append((span_hva, span_len))
                        span_hva = None
                        span_len = n
                    cur = next_cur
                    continue

                pdpt_res = self._get_pt_page(pml4e & 0x000FFFFFFFFFF000, tls, pt_cache, live_fallback=live_fb, mapping_cache=mapping_cache)
                if pdpt_res is None:
                    raise VMIReadError("Page-table lookup failed")

                pdpt, _ = pdpt_res
                pdpte = pdpt[(pg >> 30) & 0x1FF]
                if not (pdpte & 1):
                    next_cur = min(end, ((cur >> 30) + 1) << 30)
                    n = next_cur - cur
                    if span_len == 0:
                        span_hva = None
                        span_len = n
                    elif span_hva is None:
                        span_len += n
                    else:
                        spans.append((span_hva, span_len))
                        span_hva = None
                        span_len = n
                    cur = next_cur
                    continue

                if pdpte & 0x80:
                    pdpt_end = min(end, ((cur >> 30) + 1) << 30)
                    huge_base = pdpte & 0x000FFFFFC0000000
                    while cur < pdpt_end:
                        pg = cur & ~0xFFF
                        off = cur & 0xFFF
                        n = min(pdpt_end - cur, 0x1000 - off)
                        hva_pg = self._gpa_page_to_hva(huge_base + (pg & 0x3FFFF000), live_fallback=live_fb, strict=True, mapping_cache=mapping_cache)
                        if hva_pg is not None:
                            hva = hva_pg + off
                            any_valid = True
                        else:
                            hva = None
                        if span_len == 0:
                            span_hva = hva
                            span_len = n
                        elif span_hva is not None and hva == span_hva + span_len:
                            span_len += n
                        elif span_hva is None and hva is None:
                            span_len += n
                        else:
                            spans.append((span_hva, span_len))
                            span_hva = hva
                            span_len = n
                        cur += n
                    continue

                pd_res = self._get_pt_page(pdpte & 0x000FFFFFFFFFF000, tls, pt_cache, live_fallback=live_fb, mapping_cache=mapping_cache)
                if pd_res is None:
                    raise VMIReadError("Page-table lookup failed")

                pd, _ = pd_res
                pde = pd[(pg >> 21) & 0x1FF]
                if not (pde & 1):
                    next_cur = min(end, ((cur >> 21) + 1) << 21)
                    n = next_cur - cur
                    if span_len == 0:
                        span_hva = None
                        span_len = n
                    elif span_hva is None:
                        span_len += n
                    else:
                        spans.append((span_hva, span_len))
                        span_hva = None
                        span_len = n
                    cur = next_cur
                    continue

                if pde & 0x80:
                    pd_end = min(end, ((cur >> 21) + 1) << 21)
                    huge_base = pde & 0x000FFFFFFFE00000
                    while cur < pd_end:
                        pg = cur & ~0xFFF
                        off = cur & 0xFFF
                        n = min(pd_end - cur, 0x1000 - off)
                        hva_pg = self._gpa_page_to_hva(huge_base + (pg & 0x1FF000), live_fallback=live_fb, strict=True, mapping_cache=mapping_cache)
                        if hva_pg is not None:
                            hva = hva_pg + off
                            any_valid = True
                        else:
                            hva = None
                        if span_len == 0:
                            span_hva = hva
                            span_len = n
                        elif span_hva is not None and hva == span_hva + span_len:
                            span_len += n
                        elif span_hva is None and hva is None:
                            span_len += n
                        else:
                            spans.append((span_hva, span_len))
                            span_hva = hva
                            span_len = n
                        cur += n
                    continue

                pt_res = self._get_pt_page(pde & 0x000FFFFFFFFFF000, tls, pt_cache, live_fallback=live_fb, mapping_cache=mapping_cache)
                if pt_res is None:
                    raise VMIReadError("Page-table lookup failed")

                pt, _ = pt_res
                pd_end = min(end, ((cur >> 21) + 1) << 21)
                while cur < pd_end:
                    pg = cur & ~0xFFF
                    off = cur & 0xFFF
                    n = min(pd_end - cur, 0x1000 - off)
                    pte = pt[(pg >> 12) & 0x1FF]
                    hva_pg = self._gpa_page_to_hva(pte & 0x000FFFFFFFFFF000, live_fallback=live_fb, strict=True, mapping_cache=mapping_cache) if (pte & 1) else None
                    if hva_pg is not None:
                        hva = hva_pg + off
                        any_valid = True
                    else:
                        hva = None
                    if span_len == 0:
                        span_hva = hva
                        span_len = n
                    elif span_hva is not None and hva == span_hva + span_len:
                        span_len += n
                    elif span_hva is None and hva is None:
                        span_len += n
                    else:
                        spans.append((span_hva, span_len))
                        span_hva = hva
                        span_len = n
                    cur += n
        except VMIReadError:
            pass  # Stop conversion at the failure; do not append a zero-filled hole.

        if not any_valid:
            return tls.scan_mv, 0

        if span_len > 0:
            spans.append((span_hva, span_len))

        h_proc = self.h
        base_addr = tls.scan_addr + 4
        read_cnt = tls.read_cnt
        read_cnt_ref = tls.read_cnt_ref
        memset = C.memset
        any_read = False
        out_off = 0
        for hva, length in spans:
            dst = base_addr + out_off
            if hva is None:
                memset(dst, 0, length)
                out_off += length
            else:
                read_cnt.value = 0
                ok = _RPM(h_proc, hva, dst, length, read_cnt_ref)
                got = min(length, read_cnt.value)
                if got > 0:
                    any_read = True
                out_off += got
                if not ok or got < length:
                    break
        if not any_read:
            return tls.scan_mv, 0
        return tls.scan_mv, out_off

    def read_gva_for_ce(self, cr3_gpa, gva, size):
        if size <= 0:
            return b""
        mv, actual_len = self.read_gva_for_ce_into_tls(cr3_gpa, gva, size)
        return bytes(mv[4:4 + actual_len]) if actual_len else b""

    def read_u64(self, cr3, gva, page_cache=None):
        b = self.read_gva(cr3, gva, 8, page_cache=page_cache)
        return _UNPACK_U64(b)[0] if b else None

    def _locate_live_kernel(self):
        comm_off = self.off["task_struct"]["comm"]
        delta = self.off["init_task_from_uts_delta"]
        marker = b"OSRELEASE=5.4.32"
        for base in self.chunk_2mb:
            ba, n = self._read_inplace(base, CHUNK_SIZE)
            if n < 256:
                continue
            pos = ba.find(marker, 0, n)
            if pos == -1:
                continue
            chunk_data = bytes(ba[:n])
            while pos != -1:
                raw = chunk_data[pos:min(n, pos + 4096)].split(b"\x00", 1)[0]
                if (
                    b"\nNUMBER(phys_base)=" in raw
                    and b"\nSYMBOL(swapper_pg_dir)=" in raw
                    and b"\nSYMBOL(init_uts_ns)=" in raw
                ):
                    fields = {}
                    for ln in raw.decode("ascii", "replace").splitlines():
                        if "=" in ln:
                            k, v = ln.split("=", 1)
                            fields[k.strip()] = v.strip()
                    try:
                        phys_base = int(fields["NUMBER(phys_base)"], 10)
                        kcr3 = (int(fields["SYMBOL(swapper_pg_dir)"], 16) - 0xFFFFFFFF80000000 + phys_base) & 0xFFFFFFFFFFFFFFFF
                        init_task = int(fields["SYMBOL(init_uts_ns)"], 16) + delta
                    except (KeyError, ValueError):
                        pass
                    else:
                        if self.read_gva(kcr3, init_task + comm_off, 10) == b"swapper/0\x00":
                            return kcr3, init_task
                pos = chunk_data.find(marker, pos + 16, n)
        raise RuntimeError("未在物理内存中定位到活跃 Linux 内核")

    def list_processes(self):
        ts, mm = self.off["task_struct"], self.off["mm_struct"]
        pc = {}
        gva_pc = {}
        procs = []
        seen = set()
        cur = self.init_task_gva
        ts_comm = ts["comm"]
        ts_pid = ts["pid"]
        ts_mm = ts["mm"]
        ts_tasks = ts["tasks"]
        mm_pgd = mm["pgd"]
        mm_arg_start = mm["arg_start"]
        mm_arg_end = mm["arg_end"]
        kcr3 = self.kernel_cr3

        for _ in range(3000):
            if cur in seen:
                break
            seen.add(cur)
            buf = self._read_gva_cached(kcr3, cur, ts_comm + 16, pc, gva_pc)
            if not buf:
                break
            g_pid = struct.unpack_from("<i", buf, ts_pid)[0]
            g_comm = buf[ts_comm:ts_comm + 16].split(b"\x00", 1)[0].decode("utf-8", "replace")
            g_mm = _UNPACK_U64(buf, ts_mm)[0]
            p_next = _UNPACK_U64(buf, ts_tasks)[0]
            if is_kptr(g_mm) and g_pid > 0:
                pgd_gva = self._read_u64_cached(kcr3, g_mm + mm_pgd, pc, gva_pc)
                u_cr3 = self.gva_to_gpa(kcr3, pgd_gva, page_cache=pc) if pgd_gva else None
                if u_cr3:
                    name = g_comm
                    a_s = self._read_u64_cached(kcr3, g_mm + mm_arg_start, pc, gva_pc)
                    a_e = self._read_u64_cached(kcr3, g_mm + mm_arg_end, pc, gva_pc)
                    if a_s and a_e and a_s < a_e:
                        raw_cmd = self._read_gva_cached(u_cr3, a_s, min(256, a_e - a_s), pc, gva_pc)
                        if raw_cmd:
                            cmd = raw_cmd.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
                            if cmd:
                                name = cmd
                    procs.append({"pid": g_pid, "name": name, "mm_gva": g_mm, "cr3": u_cr3})
            nxt = p_next - ts_tasks
            if nxt == self.init_task_gva or not is_kptr(nxt):
                break
            cur = nxt
        return procs

    def get_vmas_and_modules(self, proc):
        voff, foff = self.off["vm_area_struct"], self.off["file_dentry"]
        pc = {}
        gva_pc = {}
        dentry_cache = {}
        file_path_cache = {}
        kcr3 = self.kernel_cr3
        vma = self._read_u64_cached(kcr3, proc["mm_gva"] + self.off["mm_struct"]["mmap"], pc, gva_pc)

        regions = []
        modules = []
        mod_parts = {}
        seen_vmas = set()

        v_start_off = voff["vm_start"]
        v_flags_off = voff["vm_flags"]
        v_file_off = voff["vm_file"]
        f_dentry_off = foff["file_dentry"]
        d_parent_off = foff["d_parent"]
        d_nlen_off = foff["d_name_len"]
        d_nptr_off = foff["d_name_ptr"]

        for _ in range(30000):
            if not vma or not is_kptr(vma) or vma in seen_vmas:
                break
            seen_vmas.add(vma)
            vb = self._read_gva_cached(kcr3, vma, 0xE0, pc, gva_pc)
            if not vb:
                break
            vs, ve, vn = _UNPACK_3Q(vb, v_start_off)
            vf = _UNPACK_U64(vb, v_flags_off)[0]
            vfile = _UNPACK_U64(vb, v_file_off)[0]
            path = ""
            if is_kptr(vfile):
                path = file_path_cache.get(vfile)
                if path is None:
                    path = ""
                    dentry = self._read_u64_cached(kcr3, vfile + f_dentry_off, pc, gva_pc)
                    if dentry in dentry_cache:
                        path = dentry_cache[dentry]
                    elif dentry and is_kptr(dentry):
                        chain, cur = [], dentry
                        seen_d = set()
                        for _ in range(16):
                            if cur in dentry_cache:
                                chain.append(dentry_cache[cur])
                                break
                            if cur in seen_d:
                                break
                            seen_d.add(cur)
                            db = self._read_gva_cached(kcr3, cur, 0x60, pc, gva_pc)
                            if not db:
                                break
                            parent = _UNPACK_U64(db, d_parent_off)[0]
                            nlen = _UNPACK_U32(db, d_nlen_off)[0]
                            nptr = _UNPACK_U64(db, d_nptr_off)[0]
                            if parent == cur or not (0 < nlen <= 255) or not is_kptr(nptr):
                                break
                            nm = self._read_gva_cached(kcr3, nptr, nlen, pc, gva_pc)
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
                    file_path_cache[vfile] = path

            if 0 < vs < ve < 0x800000000000 and (vs & 0xFFF) == 0 and (ve & 0xFFF) == 0:
                prot = vmflags_to_win_protect(vf)
                if path and (path.endswith(".so") or "/bin/" in path or path.endswith((".oat", ".odex", ".vdex"))):
                    mtype = MEM_IMAGE
                elif vf & 8:
                    mtype = MEM_MAPPED
                else:
                    mtype = MEM_PRIVATE
                regions.append((prot, mtype, vs, ve - vs, path))

                if path and (path.endswith(".so") or path.startswith("/bin/")):
                    if modules and modules[-1][3] == path and 0 <= vs - (modules[-1][0] + modules[-1][2]) <= 0x10000:
                        m_base, m_part, m_sz, _ = modules[-1]
                        modules[-1] = (m_base, m_part, ve - m_base, path)
                    else:
                        part = mod_parts.get(path, 0)
                        mod_parts[path] = part + 1
                        modules.append((vs, part, ve - vs, path))
            vma = vn

        regions.sort(key=lambda r: r[2])
        return regions, modules


# ---------------- TCP CEServer 服务端 ----------------
class CEServerState:
    def __init__(self, vmi, verbose=False):
        self.vmi = vmi
        self.verbose = verbose
        self.lock = threading.Lock()
        self.next_handle = 100
        self.proc_handles = {}
        self.pid_to_proc = {}
        self.snapshots = {}

    def alloc_handle(self):
        with self.lock:
            self.next_handle += 1
            return self.next_handle

    def _refresh_process_map(self):
        procs = self.vmi.list_processes()
        fresh = {item["pid"]: item for item in procs}
        with self.lock:
            self.pid_to_proc = fresh
        return procs, fresh

    def get_proc_by_pid(self, pid):
        _, fresh = self._refresh_process_map()
        return fresh.get(pid)

    def open_process(self, pid):
        self.vmi.ensure_fresh_before_scan()
        _, fresh = self._refresh_process_map()
        p = fresh.get(pid)
        if p:
            h = self.alloc_handle()
            with self.lock:
                self.proc_handles[h] = p
            print(f"[CE] 已附加进程: PID={pid}, cr3=0x{p['cr3']:X}, name={p['name']}")
            return h
        return 0

    def close_handle(self, h):
        with self.lock:
            self.proc_handles.pop(h, None)
            self.snapshots.pop(h, None)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


class CEServerHandler(socketserver.BaseRequestHandler):
    _PACK_I_INTO = struct.Struct("<i").pack_into
    _PACK_I = struct.Struct("<I").pack
    _PACK_VQEFULL_INTO = struct.Struct("<QQII").pack_into
    _UNPACK_RPM_REQ = struct.Struct("<IQIB").unpack

    def handle(self):
        sock = self.request
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        except OSError:
            pass

        state = self.server.ce_state
        vmi = state.vmi
        peer_port = self.client_address[1]
        region_cache = {}
        pack_i_into = self._PACK_I_INTO
        pack_u32 = self._PACK_I
        pack_vqefull_into = self._PACK_VQEFULL_INTO
        unpack_rpm_req = self._UNPACK_RPM_REQ
        zero_4 = b"\x00\x00\x00\x00"

        try:
            while True:
                sock.settimeout(None)
                cmd_b = recv_exact(sock, 1)
                if not cmd_b:
                    break
                cmd = cmd_b[0]
                sock.settimeout(CESERVER_REQUEST_TIMEOUT)

                if cmd == CMD_GETVERSION:
                    sock.sendall(struct.pack("<iB", CESERVER_VERSION, len(CESERVER_VERSION_STR)) + CESERVER_VERSION_STR)

                elif cmd == CMD_GETABI:
                    sock.sendall(b"\x01")

                elif cmd == CMD_ISANDROID:
                    sock.sendall(b"\x01")

                elif cmd == CMD_GETOPTIONS:
                    sock.sendall(b"\x00\x00")

                elif cmd == CMD_GETCESERVERPATH:
                    sock.sendall(b"\x00\x00")

                elif cmd == CMD_SET_CONNECTION_NAME:
                    raw = recv_exact(sock, 4)
                    if not raw:
                        break
                    nlen = struct.unpack("<I", raw)[0]
                    if nlen > CESERVER_MAX_STRING:
                        break
                    cname = recv_exact(sock, nlen) if nlen else b""
                    if cname is None:
                        break
                    if state.verbose:
                        print(f"[CMD:{peer_port}] SET_CONNECTION_NAME: {cname!r}")

                elif cmd in (CMD_CLOSECONNECTION, CMD_TERMINATESERVER):
                    break

                elif cmd == CMD_OPENPROCESS:
                    raw = recv_exact(sock, 4)
                    if not raw:
                        break
                    pid = struct.unpack("<i", raw)[0]
                    h = state.open_process(pid)
                    sock.sendall(struct.pack("<i", h))

                elif cmd == CMD_CLOSEHANDLE:
                    raw = recv_exact(sock, 4)
                    if not raw:
                        break
                    h = struct.unpack("<I", raw)[0]
                    state.close_handle(h)
                    region_cache.pop(h, None)
                    sock.sendall(struct.pack("<i", 1))

                elif cmd in (CMD_CREATETOOLHELP32SNAPSHOT, CMD_CREATETOOLHELP32SNAPSHOTEX):
                    raw = recv_exact(sock, 8)
                    if not raw:
                        break
                    flags, th_pid = struct.unpack("<II", raw)

                    if cmd == CMD_CREATETOOLHELP32SNAPSHOTEX and (flags & CE_TH32CS_SNAPTHREAD):
                        sock.sendall(zero_4)
                        continue

                    if cmd == CMD_CREATETOOLHELP32SNAPSHOTEX and (flags & CE_TH32CS_SNAPMODULE):
                        target_proc = state.get_proc_by_pid(th_pid)
                        chunks = []
                        mod_cnt = 0
                        if target_proc:
                            _, mods = vmi.get_vmas_and_modules(target_proc)
                            mod_cnt = len(mods)
                            for m_base, m_part, m_sz, m_path in mods:
                                nb = m_path.encode("utf-8", "replace")
                                chunks.append(struct.pack("<iqiii", 1, m_base, m_part, min(m_sz, 0x7FFFFFFF), len(nb)) + nb)
                        chunks.append(struct.pack("<iqiii", 0, 0, 0, 0, 0))
                        sock.sendall(b"".join(chunks))
                        if state.verbose:
                            print(f"[CMD:{peer_port}] SNAPSHOTEX(MODULE, pid={th_pid}) -> {mod_cnt} modules")
                        continue

                    snap_h = state.alloc_handle()
                    if flags & CE_TH32CS_SNAPPROCESS:
                        procs, _ = state._refresh_process_map()
                        items = [(p["pid"], p["name"].encode("utf-8", "replace")) for p in procs]
                        with state.lock:
                            state.snapshots[snap_h] = {"type": "proc", "items": items, "idx": 0}
                    elif flags & CE_TH32CS_SNAPMODULE:
                        target_proc = state.get_proc_by_pid(th_pid)
                        items = []
                        if target_proc:
                            _, mods = vmi.get_vmas_and_modules(target_proc)
                            items = [(b, pt, sz, pth.encode("utf-8", "replace")) for (b, pt, sz, pth) in mods]
                        with state.lock:
                            state.snapshots[snap_h] = {"type": "mod", "items": items, "idx": 0}
                    else:
                        with state.lock:
                            state.snapshots[snap_h] = {"type": "empty", "items": [], "idx": 0}
                    sock.sendall(pack_u32(snap_h))

                elif cmd in (CMD_PROCESS32FIRST, CMD_PROCESS32NEXT):
                    raw = recv_exact(sock, 4)
                    if not raw:
                        break
                    snap_h = struct.unpack("<I", raw)[0]
                    with state.lock:
                        snap = state.snapshots.get(snap_h)
                        if not snap or snap["type"] != "proc":
                            item = None
                        else:
                            if cmd == CMD_PROCESS32FIRST:
                                snap["idx"] = 0
                            idx = snap["idx"]
                            item = snap["items"][idx] if idx < len(snap["items"]) else None
                            if item:
                                snap["idx"] = idx + 1
                    if item:
                        pid, nb = item
                        sock.sendall(struct.pack("<iii", 1, pid, len(nb)) + nb)
                    else:
                        sock.sendall(struct.pack("<iii", 0, 0, 0))

                elif cmd in (CMD_MODULE32FIRST, CMD_MODULE32NEXT):
                    raw = recv_exact(sock, 4)
                    if not raw:
                        break
                    snap_h = struct.unpack("<I", raw)[0]
                    with state.lock:
                        snap = state.snapshots.get(snap_h)
                        if not snap or snap["type"] != "mod":
                            item = None
                        else:
                            if cmd == CMD_MODULE32FIRST:
                                snap["idx"] = 0
                            idx = snap["idx"]
                            item = snap["items"][idx] if idx < len(snap["items"]) else None
                            if item:
                                snap["idx"] = idx + 1
                    if item:
                        m_base, m_part, m_sz, nb = item
                        sock.sendall(struct.pack("<iqiii", 1, m_base, m_part, min(m_sz, 0x7FFFFFFF), len(nb)) + nb)
                    else:
                        sock.sendall(struct.pack("<iqiii", 0, 0, 0, 0, 0))

                elif cmd == CMD_VIRTUALQUERYEXFULL:
                    raw = recv_exact(sock, 5)
                    if not raw:
                        break
                    h, _flags = struct.unpack("<IB", raw)
                    proc = state.proc_handles.get(h)
                    if not proc:
                        sock.sendall(zero_4)
                        continue
                    t0 = time.perf_counter()
                    # 每次全量扫描前自动更新 PGMRAMRANGE / 检测新增 2MB Chunk
                    vmi.ensure_fresh_before_scan()
                    regs, _ = vmi.get_vmas_and_modules(proc)
                    region_cache[h] = ([r[2] for r in regs], regs)
                    n_regs = len(regs)
                    payload = bytearray(4 + 24 * n_regs)
                    pack_i_into(payload, 0, n_regs)
                    off = 4
                    for prot, mtype, base, sz, _ in regs:
                        pack_vqefull_into(payload, off, base, sz, prot, mtype)
                        off += 24
                    sock.sendall(memoryview(payload))
                    if state.verbose:
                        print(f"[CE] 扫描区域同步: {n_regs} 块 ({time.perf_counter()-t0:.2f}s)")

                elif cmd in (CMD_VIRTUALQUERYEX, CMD_GETREGIONINFO):
                    raw = recv_exact(sock, 12)
                    if not raw:
                        break
                    h, addr = struct.unpack("<IQ", raw)
                    proc = state.proc_handles.get(h)
                    if not proc:
                        sock.sendall(struct.pack("<BIIQQ", 0, 0, 0, 0, 0))
                        if cmd == CMD_GETREGIONINFO:
                            sock.sendall(b"\x00")
                        continue

                    if h not in region_cache:
                        regs, _ = vmi.get_vmas_and_modules(proc)
                        region_cache[h] = ([r[2] for r in regs], regs)
                    starts, regs = region_cache[h]

                    res, prot, mtype, rbase, rsz, desc = 0, PAGE_NOACCESS, MEM_FREE, addr & ~0xFFF, 0x1000, b""
                    if regs:
                        pos = bisect_right(starts, addr) - 1
                        if pos >= 0:
                            p, mt, rb, rsize, path = regs[pos]
                            if rb <= addr < rb + rsize:
                                res, prot, mtype, rbase, rsz = 1, p, mt, rb, rsize
                                desc = path.encode("utf-8", "replace")[:200]
                            elif pos + 1 < len(regs):
                                next_base = regs[pos + 1][2]
                                gap_start = max(addr & ~0xFFF, rb + rsize)
                                if next_base > gap_start:
                                    res, prot, mtype, rbase, rsz = 1, PAGE_NOACCESS, MEM_FREE, gap_start, next_base - gap_start
                        elif addr < regs[0][2]:
                            gap_start = addr & ~0xFFF
                            if regs[0][2] > gap_start:
                                res, prot, mtype, rbase, rsz = 1, PAGE_NOACCESS, MEM_FREE, gap_start, regs[0][2] - gap_start

                    sock.sendall(struct.pack("<BIIQQ", res, prot, mtype, rbase, rsz))
                    if cmd == CMD_GETREGIONINFO:
                        sock.sendall(struct.pack("<B", len(desc)) + desc)

                elif cmd == CMD_READPROCESSMEMORY:
                    raw = recv_exact(sock, 17)
                    if not raw:
                        break
                    h, addr, size, compress = unpack_rpm_req(raw)
                    proc = state.proc_handles.get(h)
                    if not proc or size == 0 or size > 64 * 1024 * 1024:
                        if compress:
                            comp = zlib.compress(b"", max(1, min(9, compress)))
                            sock.sendall(struct.pack("<II", 0, len(comp)) + comp)
                        else:
                            sock.sendall(zero_4)
                        continue

                    mv, actual_len = vmi.read_gva_for_ce_into_tls(proc["cr3"], addr, size)
                    if compress:
                        level = max(1, min(9, compress))
                        comp = zlib.compress(mv[4:4 + actual_len], level) if actual_len else zlib.compress(b"", level)
                        sock.sendall(struct.pack("<II", actual_len, len(comp)) + comp)
                    else:
                        if actual_len == 0:
                            sock.sendall(zero_4)
                        else:
                            pack_i_into(mv, 0, actual_len)
                            sock.sendall(mv[:4 + actual_len])

                elif cmd == CMD_WRITEPROCESSMEMORY:
                    raw = recv_exact(sock, 16)
                    if not raw:
                        break
                    _h, _addr, size = struct.unpack("<IqI", raw)
                    if size > 0:
                        recv_exact(sock, size)
                    sock.sendall(zero_4)

                elif cmd == CMD_GETARCHITECTURE:
                    raw = recv_exact(sock, 4)
                    if not raw:
                        break
                    sock.sendall(b"\x03")

                elif cmd == CMD_GETSYMBOLLISTFROMFILE:
                    raw = recv_exact(sock, 4)
                    if raw is None:
                        break
                    path_sz = struct.unpack("<I", raw)[0]
                    if path_sz > CESERVER_MAX_STRING:
                        break
                    if path_sz and recv_exact(sock, path_sz) is None:
                        break
                    sock.sendall(struct.pack("<Q", 0))

                elif cmd == CMD_LOADEXTENSION:
                    if not recv_exact(sock, 4):
                        break
                    sock.sendall(zero_4)

                elif cmd == CMD_STARTDEBUG:
                    if not recv_exact(sock, 4):
                        break
                    sock.sendall(zero_4)

                else:
                    print(f"[警告:{peer_port}] 收到未支持命令 cmd={cmd}，断开该连接")
                    break
        except (socket.timeout, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            if state.verbose:
                print(f"[NET] 连接断开: port={peer_port}")


class ThreadedCEServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

    pid = find_mumu_pid()
    vmi = MuMuVMI(pid)
    state = CEServerState(vmi, verbose=VERBOSE)
    server = ThreadedCEServer((SERVER_HOST, SERVER_PORT), CEServerHandler)
    server.ce_state = state

    print(f"[CE] MuMuVMI 只读 CEServer 已启动 -> {SERVER_HOST}:{SERVER_PORT} (自动块同步已开启)")
    print("[提示] 日常无需手动输入命令；输入 q 回车退出，输入 r 可强制手动刷新")

    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        while True:
            cmd = input().strip().lower()
            if cmd == "r":
                vmi.refresh_phys_map()
                print(f"[VMI] 手动刷新完成 (2MB Chunks={len(vmi.chunk_2mb)}, id_to_hva={len(vmi.id_to_hva)})")
            elif cmd == "q":
                break
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        server.shutdown()
        server.server_close()
        vmi.close()
        print("[CE] 服务已安全退出。")


if __name__ == "__main__":
    main()
