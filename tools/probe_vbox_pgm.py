# -*- coding: utf-8 -*-
"""
探测 MuMuVMMHeadless.exe 中的 Linux Banner、VMCOREINFO、2MB Chunk 指针表及 PGMRAMRANGE 候选区域。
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

# 不能仅凭短字符串命中就把源码、日志或缓存认作内核数据。
KERNEL_RELEASE = rb"[0-9]+\.[0-9]+(?:\.[0-9]+)?[A-Za-z0-9._+-]*"
LINUX_BANNER_RE = re.compile(
    rb"Linux version " + KERNEL_RELEASE
    + rb"[ \t]+\([^()\r\n\x00]{1,160}@[^()\r\n\x00]{1,160}\)[ \t]+\("
)
VMCOREINFO_START_RE = re.compile(
    rb"(?:\A|(?<=[\n\x00]))OSRELEASE=" + KERNEL_RELEASE + rb"\r?\n"
)
VMCOREINFO_LINE_RE = re.compile(
    rb"[A-Z][A-Z0-9_-]*(?:\([A-Za-z0-9_.$]+\))?=[\x20-\x7E]+"
)
VMCOREINFO_METADATA_RE = re.compile(
    rb"(?:SYMBOL|SIZE|OFFSET|NUMBER)\([A-Za-z0-9_.$]+\)=-?(?:0[xX])?[0-9A-Fa-f]+"
)


def configure_stdio():
    """Python 3.9: 控制台和重定向输出统一使用 UTF-8。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="backslashreplace")


def find_linux_banners(data):
    """返回格式符合的 (offset, bytes) 候选；字符串本身不是归属证明。"""
    candidates = []
    for match in LINUX_BANNER_RE.finditer(data):
        start = match.start()
        line = data[start:start + 1024].split(b"\x00", 1)[0].split(b"\n", 1)[0].rstrip(b"\r")
        candidates.append((start, line))
    return candidates


def find_vmcoreinfo_blocks(data):
    """至少要求完整 OSRELEASE 行、有效 PAGESIZE 和一条结构/符号记录。"""
    candidates = []
    for match in VMCOREINFO_START_RE.finditer(data):
        start = match.start()
        raw = data[start:start + 64 * 1024].split(b"\x00", 1)[0]
        lines = []
        for line in raw.split(b"\n"):
            line = line.rstrip(b"\r")
            if not VMCOREINFO_LINE_RE.fullmatch(line):
                break
            lines.append(line)
        fields = dict(line.split(b"=", 1) for line in lines)
        page_size_text = fields.get(b"PAGESIZE", b"")
        if not re.fullmatch(rb"[0-9]+", page_size_text):
            continue
        page_size = int(page_size_text, 10)
        if page_size <= 0 or page_size & (page_size - 1):
            continue
        if not any(VMCOREINFO_METADATA_RE.fullmatch(line) for line in lines):
            continue
        candidates.append((start, b"\n".join(lines).decode("ascii")))
    return candidates


def validate_target_image(image):
    if ntpath.basename(image).casefold() != TARGET_NAME.casefold():
        raise ValueError("PID 对应的不是 {}，实际为 {}；请重新确认 PID。".format(TARGET_NAME, image))
    return image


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
    buffer = C.create_unicode_buffer(32768)
    length = W.DWORD(len(buffer))
    if not k32.QueryFullProcessImageNameW(h, 0, buffer, C.byref(length)):
        raise C.WinError(C.get_last_error())
    return validate_target_image(buffer.value)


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
    configure_stdio()
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help")):
        print("用法: python tools/probe_vbox_pgm.py [MuMuVMMHeadless_PID]")
        return 0 if len(sys.argv) == 2 else 2
    if C.sizeof(C.c_void_p) != 8:
        raise ValueError("请使用 64 位 Python；32 位 Python 无法完整枚举 64 位地址空间。")
    pid = int(sys.argv[1]) if len(sys.argv) == 2 else find_mumu_pid()
    if not 0 < pid <= 0xFFFFFFFF:
        raise ValueError("PID 必须为有效的正整数 DWORD。")
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        raise C.WinError(C.get_last_error())
    try:
        print("[目标] PID={} {}".format(pid, query_target_image(h)))
        regions = enum_regions(h)
        chunk_2mb = {
            base for (base, size, alloc_base, state, protect, typ) in regions
            if state == MEM_COMMIT and protect == 0x04 and typ == MEM_PRIVATE
            and size == CHUNK_SIZE and base == alloc_base and (base & 0xFFFF) == 0
        }
        print(f"=== 1. 扫描 {len(chunk_2mb)} 个 2MB Chunk 中的内核与 VMCOREINFO ===")
        banner_count = vmcoreinfo_count = 0
        rejected_banners = rejected_vmcoreinfo = 0
        for base in sorted(chunk_2mb):
            data = read_mem(h, base, CHUNK_SIZE)
            if not data:
                continue
            banners = find_linux_banners(data)
            vmcoreinfo_blocks = find_vmcoreinfo_blocks(data)
            banner_count += len(banners)
            vmcoreinfo_count += len(vmcoreinfo_blocks)
            rejected_banners += data.count(b"Linux version ") - len(banners)
            rejected_vmcoreinfo += data.count(b"OSRELEASE=") - len(vmcoreinfo_blocks)
            for pos, snippet in banners:
                print(f"  [Linux Banner 候选] HVA=0x{base:016X} + 0x{pos:06X}: {snippet!r}")
            for pos2, snippet2 in vmcoreinfo_blocks:
                preview = snippet2[:900]
                if len(snippet2) > 900:
                    preview += "\n...（显示已截断）"
                print(f"  [VMCOREINFO 候选]   HVA=0x{base:016X} + 0x{pos2:06X}:\n{preview}\n---")

        print(f"  格式校验通过: Linux Banner={banner_count}, VMCOREINFO={vmcoreinfo_count}")
        print(f"  未通过格式校验的文本命中: Linux={rejected_banners}, VMCOREINFO={rejected_vmcoreinfo}")
        print("  注: 字符串格式通过仍不等于已确认内核归属；未找到完整 VMCOREINFO 也不是运行错误。")

        print("=== 2. 统计所有指向 2MB Chunk 的非 Chunk 区域并展开 96B 结构 ===")
        scan_targets = [
            (base, size, typ) for (base, size, alloc_base, state, protect, typ) in regions
            if state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE
            and typ in (MEM_PRIVATE, MEM_IMAGE) and base not in chunk_2mb
        ]
        total_unique_ptrs = set()
        dumped_regions = 0
        base_ram_strs = []

        for base, size, typ in scan_targets:
            data = read_mem(h, base, min(size, 64 * 1024 * 1024))
            if not data:
                continue
            # 顺便找 "Base RAM\x00" 字符串定位 PGMRAMRANGE
            p = data.find(b"Base RAM\x00")
            while p != -1:
                base_ram_strs.append(base + p)
                p = data.find(b"Base RAM\x00", p + 1)

            n = (len(data) // 8) * 8
            if n < 64:
                continue
            arr = array.array("Q")
            arr.frombytes(data[:n])
            hits = set(arr) & chunk_2mb
            if hits:
                total_unique_ptrs |= hits
                if len(hits) >= 200 and typ == MEM_PRIVATE and dumped_regions < 2:
                    dumped_regions += 1
                    idxs = [i for i, v in enumerate(arr) if v in chunk_2mb]
                    print(f"  [Chunk表候选] HVA=0x{base:016X} size={size} 命中={len(hits)}")
                    for i in idxs[:4]:
                        s = max(0, (i - 8) * 8)
                        e = min(n, (i + 4) * 8)
                        qs = struct.unpack_from("<" + "Q" * ((e - s) // 8), data, s)
                        print(f"    hit@+0x{i*8:06X} [-0x40..+0x20]: " + " ".join(f"{q:016X}" for q in qs))

        print(f"  所有区域累计覆盖到的唯一 2MB Chunk 指针数: {len(total_unique_ptrs)} / {len(chunk_2mb)}")
        print(f"  找到 'Base RAM\\0' 字符串地址: {[hex(x) for x in base_ram_strs[:10]]}")

        print("=== 3. 查看疑似 PGMRAMRANGE / PGMPAGE 数组区域头部 ===")
        for (base, size, alloc_base, state, protect, typ) in regions:
            if state == MEM_COMMIT and typ == MEM_PRIVATE and (
                size in (2359296, 2363392) or 14000000 <= size <= 15000000
            ):
                head = read_mem(h, base, 128)
                if len(head) == 128:
                    qs = struct.unpack("<16Q", head)
                    print(f"  HVA=0x{base:016X} size={size}: " + " ".join(f"{q:016X}" for q in qs[:8]))
                    print(f"    +0x40: " + " ".join(f"{q:016X}" for q in qs[8:]))
    finally:
        k32.CloseHandle(h)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print("[ERROR] {}".format(error), file=sys.stderr)
        sys.exit(1)
