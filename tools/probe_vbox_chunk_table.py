# -*- coding: utf-8 -*-
"""
扫描 MuMuVMMHeadless.exe 的非 2MB Chunk 可读区域，定位指向 2MB 物理内存块的指针表候选结构。
"""
import array
import ctypes as C
from ctypes import wintypes as W
import struct
import sys

TARGET_NAME = "MuMuVMMHeadless.exe"
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_IMAGE = 0x1000000
PAGE_READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}  # RO, RW, WC, ER, ERW, EWC
CHUNK_SIZE = 2 * 1024 * 1024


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
            if pe.szExeFile.casefold() == TARGET_NAME.casefold():
                pids.append(int(pe.th32ProcessID))
            ok = k32.Process32NextW(snap, C.byref(pe))
    finally:
        k32.CloseHandle(snap)
    if not pids:
        raise RuntimeError(f"未找到运行中的 {TARGET_NAME}，请先启动模拟器。")
    if len(pids) > 1:
        raise RuntimeError(f"检测到多个 {TARGET_NAME} 实例 PID={pids}，请传入目标 PID。")
    return pids[0]


def enum_regions(h):
    regions = []
    addr = 0x10000
    mbi = MBI()
    while addr < 0x7FFFFFFFFFFF:
        if not k32.VirtualQueryEx(h, C.c_void_p(addr), C.byref(mbi), C.sizeof(mbi)):
            break
        base = int(mbi.BaseAddress or 0)
        size = int(mbi.RegionSize)
        if size <= 0:
            break
        regions.append((base, size, int(mbi.AllocationBase or 0), int(mbi.State), int(mbi.Protect), int(mbi.Type)))
        addr = base + size
    return regions


def read_mem(h, addr, size):
    buf = (C.c_ubyte * size)()
    read = C.c_size_t(0)
    if not k32.ReadProcessMemory(h, C.c_void_p(addr), buf, size, C.byref(read)) or read.value == 0:
        return b""
    return bytes(buf[:read.value])


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help")):
        print("用法: python tools/probe_vbox_chunk_table.py [MuMuVMMHeadless_PID]")
        return 0 if len(sys.argv) == 2 else 2
    pid = int(sys.argv[1]) if len(sys.argv) == 2 else find_mumu_pid()
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        raise C.WinError(C.get_last_error())
    try:
        regions = enum_regions(h)
        chunk_2mb = {
            base for (base, size, alloc_base, state, protect, typ) in regions
            if state == MEM_COMMIT and protect == 0x04 and typ == MEM_PRIVATE
            and size == CHUNK_SIZE and base == alloc_base and (base & 0xFFFF) == 0
        }
        print(f"识别出独立 2MB Chunk 数量: {len(chunk_2mb)}")

        scan_targets = [
            (base, size, typ) for (base, size, alloc_base, state, protect, typ) in regions
            if state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE
            and typ in (MEM_PRIVATE, MEM_IMAGE) and base not in chunk_2mb
            and size <= 32 * 1024 * 1024
        ]
        print(f"待扫描非 Chunk 可读区域: {len(scan_targets)} 个，共 {sum(s for _, s, _ in scan_targets)/1048576:.1f} MiB")

        for base, size, typ in scan_targets:
            data = read_mem(h, base, size)
            n = (len(data) // 8) * 8
            if n < 64:
                continue
            arr = array.array("Q")
            arr.frombytes(data[:n])
            hits = set(arr) & chunk_2mb
            if len(hits) >= 20:
                idxs = [i for i, v in enumerate(arr) if v in chunk_2mb]
                strides = sorted(set(idxs[k+1] - idxs[k] for k in range(min(30, len(idxs)-1))))
                tname = "MEM_IMAGE" if typ == MEM_IMAGE else "MEM_PRIVATE"
                print(f"\n[命中] {tname} 0x{base:016X} (size={size} bytes) | 命中指针数={len(hits)} | 步长(qwords)={strides[:8]}")
                for i in idxs[:6]:
                    ctx_start = max(0, (i - 2) * 8)
                    ctx_end = min(n, (i + 4) * 8)
                    qwords = struct.unpack_from("<" + "Q" * ((ctx_end - ctx_start) // 8), data, ctx_start)
                    print(f"  +0x{i*8:06X}: " + " ".join(f"0x{q:016X}" for q in qwords))
    finally:
        k32.CloseHandle(h)


if __name__ == "__main__":
    main()