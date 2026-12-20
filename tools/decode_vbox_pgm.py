# -*- coding: utf-8 -*-
"""
解析 MuMuVMMHeadless.exe 中的完整 VMCOREINFO、PGMCHUNKR3MAP (idChunk -> HVA) 与 PGMRAMRANGE 链表。
"""
import array
import ctypes as C
from ctypes import wintypes as W
import ntpath
import re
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

KERNEL_RELEASE = rb"[0-9]+\.[0-9]+(?:\.[0-9]+)?[A-Za-z0-9._+-]*"
VMCOREINFO_START_RE = re.compile(rb"(?:\A|(?<=[\n\x00]))OSRELEASE=" + KERNEL_RELEASE + rb"\r?\n")
VMCOREINFO_LINE_RE = re.compile(rb"[A-Z][A-Z0-9_-]*(?:\([A-Za-z0-9_.$]+\))?=[\x20-\x7E]+")
VMCOREINFO_METADATA_RE = re.compile(rb"(?:SYMBOL|SIZE|OFFSET|NUMBER)\([A-Za-z0-9_.$]+\)=-?(?:0[xX])?[0-9A-Fa-f]+")


def configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="backslashreplace")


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


def query_target_image(h):
    buf = C.create_unicode_buffer(32768)
    length = W.DWORD(len(buf))
    if not k32.QueryFullProcessImageNameW(h, 0, buf, C.byref(length)):
        raise C.WinError(C.get_last_error())
    if ntpath.basename(buf.value).casefold() != TARGET_NAME.casefold():
        raise ValueError(f"PID 对应的不是 {TARGET_NAME}，实际为 {buf.value}")
    return buf.value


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


def find_full_vmcoreinfo(data):
    blocks = []
    for m in VMCOREINFO_START_RE.finditer(data):
        raw = data[m.start():m.start() + 65536].split(b"\x00", 1)[0]
        lines = [ln.rstrip(b"\r") for ln in raw.split(b"\n") if VMCOREINFO_LINE_RE.fullmatch(ln.rstrip(b"\r"))]
        if any(VMCOREINFO_METADATA_RE.fullmatch(ln) for ln in lines):
            blocks.append((m.start(), "\n".join(ln.decode("ascii") for ln in lines)))
    return blocks


def main():
    configure_stdio()
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help")):
        print("用法: python tools/decode_vbox_pgm.py [MuMuVMMHeadless_PID]")
        return 0 if len(sys.argv) == 2 else 2
    pid = int(sys.argv[1]) if len(sys.argv) == 2 else find_mumu_pid()
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        raise C.WinError(C.get_last_error())
    try:
        print(f"[目标] PID={pid} {query_target_image(h)}")
        regions = enum_regions(h)
        chunk_2mb = {
            base for (base, size, alloc_base, state, protect, typ) in regions
            if state == MEM_COMMIT and protect == 0x04 and typ == MEM_PRIVATE
            and size == CHUNK_SIZE and base == alloc_base and (base & 0xFFFF) == 0
        }

        print("\n=== 1. 打印完整 VMCOREINFO ===")
        for base in sorted(chunk_2mb):
            data = read_mem(h, base, CHUNK_SIZE)
            if not data:
                continue
            for pos, text in find_full_vmcoreinfo(data):
                print(f"[VMCOREINFO] HVA=0x{base:016X}+0x{pos:06X} (len={len(text)}):\n{text}\n---")

        print("\n=== 2. 提取所有 PGMCHUNKR3MAP (idChunk -> HVA) ===")
        id_to_hva = {}
        hva_to_id = {}
        scan_targets = [
            (base, size, typ) for (base, size, alloc_base, state, protect, typ) in regions
            if state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE
            and typ in (MEM_PRIVATE, MEM_IMAGE) and base not in chunk_2mb
        ]
        ram_ranges = []  # (hva, gcphys, cb, next_r3, gcphys_last, psz_desc)

        for base, size, typ in scan_targets:
            data = read_mem(h, base, min(size, 64 * 1024 * 1024))
            if not data:
                continue
            if typ == MEM_PRIVATE:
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

            # 识别 PGMRAMRANGE 区域头部（Low RAM / High RAM 大块）
            if typ == MEM_PRIVATE and (size == 2363392 or 14000000 <= size <= 15000000):
                gcphys, cb, p_next_r3, _, _, gcphys_last, _, _, psz_desc = struct.unpack_from("<9Q", data, 0)
                desc = read_mem(h, psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                ram_ranges.append((base, gcphys, cb, p_next_r3, gcphys_last, desc))

        print(f"成功提取 PGMCHUNKR3MAP 节点数: {len(id_to_hva)} (覆盖唯一HVA: {len(hva_to_id)} / {len(chunk_2mb)})")
        if id_to_hva:
            ids = sorted(id_to_hva)
            print(f"idChunk 范围: 0x{ids[0]:X} .. 0x{ids[-1]:X}，前 5 项: {[(hex(k), hex(id_to_hva[k])) for k in ids[:5]]}")

        print("\n=== 3. 检查 PGMRAMRANGE 链表与 PGMPAGE (16B) 编码 ===")
        # 也顺着 p_next_r3 找出其它段（如 0..2MB 段）
        seen_ranges = {r[0] for r in ram_ranges}
        queue = [r[3] for r in ram_ranges if r[3]]
        while queue:
            ptr = queue.pop(0)
            if ptr in seen_ranges or ptr < 0x10000:
                continue
            hdr = read_mem(h, ptr, 0x70)
            if len(hdr) < 0x70:
                continue
            gcphys, cb, p_next_r3, _, _, gcphys_last, _, _, psz_desc = struct.unpack_from("<9Q", hdr, 0)
            if gcphys_last == gcphys + cb - 1 and 0 < cb <= 0x100000000:
                desc = read_mem(h, psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                seen_ranges.add(ptr)
                ram_ranges.append((ptr, gcphys, cb, p_next_r3, gcphys_last, desc))
                if p_next_r3:
                    queue.append(p_next_r3)

        for hva, gcphys, cb, p_next_r3, gcphys_last, desc in sorted(ram_ranges, key=lambda x: x[1]):
            print(f"  [RAMRange] HVA=0x{hva:016X} GPA=[0x{gcphys:09X}..0x{gcphys_last:09X}] cb=0x{cb:09X} next=0x{p_next_r3:016X} desc={desc!r}")
            if desc.startswith("Base RAM"):
                # 打印 aPages[0..3] 和 aPages[512..514] (跨越第1个2MB边界)
                pages_head = read_mem(h, hva + 0x70, 4 * 16)
                pages_next2m = read_mem(h, hva + 0x70 + 512 * 16, 3 * 16) if cb > 0x200000 else b""
                print("    aPages[0..3] (起始 4 页):")
                for idx in range(len(pages_head) // 16):
                    s0, s1 = struct.unpack_from("<2Q", pages_head, idx * 16)
                    print(f"      [{idx}] GPA=0x{gcphys + idx*4096:09X} | s0=0x{s0:016X} s1=0x{s1:016X}")
                if pages_next2m:
                    print("    aPages[512..514] (第 2 个 2MB 块前 3 页):")
                    for idx in range(len(pages_next2m) // 16):
                        s0, s1 = struct.unpack_from("<2Q", pages_next2m, idx * 16)
                        print(f"      [{512+idx}] GPA=0x{gcphys + (512+idx)*4096:09X} | s0=0x{s0:016X} s1=0x{s1:016X}")
    finally:
        k32.CloseHandle(h)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        sys.exit(1)