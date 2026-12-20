# -*- coding: utf-8 -*-
"""
解析 MuMuVMMHeadless.exe 中 PGMRAMRANGE 的 16 字节 PGMPAGE 数组编码与 Base RAM 节点。
"""
import array
import ctypes as C
from ctypes import wintypes as W
import ntpath
import struct
import sys

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_IMAGE = 0x1000000
PAGE_READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
CHUNK_SIZE = 2 * 1024 * 1024
TARGET_NAME = "MuMuVMMHeadless.exe"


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
        print("用法: python tools/decode_pgmpage.py [MuMuVMMHeadless_PID]")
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

        id_to_hva = {}
        hva_to_id = {}
        ext_ram_hva = None
        high_ram_hva = None

        for (base, size, alloc_base, state, protect, typ) in regions:
            if not (state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE and typ == MEM_PRIVATE and base not in chunk_2mb):
                continue
            data = read_mem(h, base, min(size, 32 * 1024 * 1024))
            if not data:
                continue
            n = (len(data) // 8) * 8
            if n >= 64:
                arr = array.array("Q")
                arr.frombytes(data[:n])
                for i, v in enumerate(arr):
                    if v in chunk_2mb and i >= 6 and i + 1 < len(arr):
                        if arr[i - 6] == 0x50 and arr[i - 1] == 0 and arr[i + 1] == 0:
                            h_node = arr[i - 3] >> 32
                            id_chunk = arr[i - 3] & 0xFFFFFFFF
                            if 1 <= h_node <= 32 and id_chunk < 0x100000:
                                id_to_hva[id_chunk] = v
                                hva_to_id[v] = id_chunk

            if size == 2363392 or 14000000 <= size <= 15000000:
                gcphys, cb, _, _, _, gcphys_last, _, _, psz_desc = struct.unpack_from("<9Q", data, 0)
                desc = read_mem(h, psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                if gcphys == 0x200000 and "Extended" in desc:
                    ext_ram_hva = base
                elif gcphys == 0x100000000 and "Above 4GB" in desc:
                    high_ram_hva = base

        print(f"id_to_hva 数量: {len(id_to_hva)}, ext_ram=0x{ext_ram_hva or 0:X}, high_ram=0x{high_ram_hva or 0:X}")

        # 查找头部为 Extended RAM (0x200000) 的前驱节点 (即 0..2MB Base RAM)
        if ext_ram_hva:
            ext_q = ext_ram_hva
            for (base, size, alloc_base, state, protect, typ) in regions:
                if state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE and typ == MEM_PRIVATE and base not in chunk_2mb and size <= 8 * 1024 * 1024:
                    data = read_mem(h, base, size)
                    pos = data.find(struct.pack("<Q", ext_q))
                    while pos != -1:
                        if pos >= 0x10:
                            cand = pos - 0x10
                            gcphys, cb, p_next, _, _, gcphys_last, _, _, psz_desc = struct.unpack_from("<9Q", data, cand)
                            if gcphys == 0 and cb == 0x200000 and p_next == ext_q:
                                desc = read_mem(h, psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                                print(f"找到 Base RAM (0..2MB)! HVA=0x{base + cand:016X} desc={desc!r}")
                        pos = data.find(struct.pack("<Q", ext_q), pos + 8)

        # 打印 Extended RAM 的前 10 页、第 512..516 页，以及从后往前看已分配页特征
        for label, r_hva, gcphys in [("Extended RAM (>2MB)", ext_ram_hva, 0x200000), ("Above 4GB Base RAM", high_ram_hva, 0x100000000)]:
            if not r_hva:
                continue
            print(f"\n=== {label} (HVA=0x{r_hva:016X}) aPages 解析 ===")
            for idx_start, count in [(0, 8), (512, 5)]:
                raw = read_mem(h, r_hva + 0x70 + idx_start * 16, count * 16)
                for k in range(len(raw) // 16):
                    idx = idx_start + k
                    s0, s1 = struct.unpack_from("<2Q", raw, k * 16)
                    print(f"  [{idx:4d}] GPA=0x{gcphys + idx*4096:09X} | s0=0x{s0:016X} | s1=0x{s1:016X}")

        # 输出前 3 条已解析的 HVA -> idChunk 映射样例
        if hva_to_id:
            print("\nHVA -> idChunk 映射样例:")
            for sample_hva in sorted(hva_to_id)[:3]:
                print(f"  HVA=0x{sample_hva:016X} -> idChunk=0x{hva_to_id[sample_hva]:X}")
    finally:
        k32.CloseHandle(h)


if __name__ == "__main__":
    sys.exit(main())