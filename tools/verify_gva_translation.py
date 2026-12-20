# -*- coding: utf-8 -*-
"""
验证 MuMuVMMHeadless.exe 的四级页表翻译闭环 (GVA -> GPA -> HVA)，并尝试读取内核 init_uts_ns 与 _stext。
"""
import array
import ctypes as C
from ctypes import wintypes as W
import re
import struct
import sys

TARGET_NAME = "MuMuVMMHeadless.exe"
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
CHUNK_SIZE = 2 * 1024 * 1024

VMCOREINFO_START_RE = re.compile(rb"(?:\A|(?<=[\n\x00]))OSRELEASE=5\.4\.32[^\r\n]*\r?\n")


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


class MuMuGuestMemory:
    def __init__(self, h):
        self.h = h
        self.regions = enum_regions(h)
        self.chunk_2mb = {
            base for (base, size, alloc_base, state, protect, typ) in self.regions
            if state == MEM_COMMIT and protect == 0x04 and typ == MEM_PRIVATE
            and size == CHUNK_SIZE and base == alloc_base and (base & 0xFFFF) == 0
        }
        self.id_to_hva = {}
        self.hva_to_id = {}
        self.ram_ranges = []  # (gcphys, gcphys_last, pages_bytes)
        self._discover()

    def _discover(self):
        ext_ram_hva = None
        high_ram_hva = None
        for (base, size, alloc_base, state, protect, typ) in self.regions:
            if not (state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE and typ == MEM_PRIVATE and base not in self.chunk_2mb):
                continue
            data = read_mem(self.h, base, min(size, 32 * 1024 * 1024))
            if not data:
                continue
            n = (len(data) // 8) * 8
            if n >= 64:
                arr = array.array("Q")
                arr.frombytes(data[:n])
                for i, v in enumerate(arr):
                    if v in self.chunk_2mb and i >= 6 and i + 1 < len(arr):
                        if arr[i - 6] == 0x50 and arr[i - 1] == 0 and arr[i + 1] == 0:
                            h_node = arr[i - 3] >> 32
                            id_chunk = arr[i - 3] & 0xFFFFFFFF
                            if 1 <= h_node <= 32 and id_chunk < 0x100000:
                                self.id_to_hva[id_chunk] = v
                                self.hva_to_id[v] = id_chunk

            if size == 2363392 or 14000000 <= size <= 15000000:
                gcphys, cb, _, _, _, gcphys_last, _, _, psz_desc = struct.unpack_from("<9Q", data, 0)
                desc = read_mem(self.h, psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                if gcphys == 0x200000 and "Extended" in desc:
                    ext_ram_hva = base
                    self.ram_ranges.append((gcphys, gcphys_last, data[0x70:]))
                elif gcphys == 0x100000000 and "Above 4GB" in desc:
                    high_ram_hva = base
                    self.ram_ranges.append((gcphys, gcphys_last, data[0x70:]))

        # 补充查找 0..2MB Base RAM (pNextR3 == ext_ram_hva)
        if ext_ram_hva:
            needle = struct.pack("<Q", ext_ram_hva)
            for (base, size, alloc_base, state, protect, typ) in self.regions:
                if state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE and typ == MEM_PRIVATE and base not in self.chunk_2mb:
                    data = read_mem(self.h, base, min(size, 32 * 1024 * 1024))
                    pos = data.find(needle)
                    while pos != -1:
                        if pos >= 0x10 and pos + 0x70 + 512 * 16 <= len(data):
                            cand = pos - 0x10
                            gcphys, cb, p_next, _, _, gcphys_last, _, _, psz_desc = struct.unpack_from("<9Q", data, cand)
                            if gcphys == 0 and cb == 0x200000 and p_next == ext_ram_hva:
                                desc = read_mem(self.h, psz_desc, 64).split(b"\x00", 1)[0].decode("ascii", "replace")
                                print(f"[补充] 找到 Base RAM (0..2MB): desc={desc!r}")
                                self.ram_ranges.append((gcphys, gcphys_last, data[cand + 0x70:cand + 0x70 + 512 * 16]))
                                break
                        pos = data.find(needle, pos + 8)

    def get_pgmpage(self, gpa):
        page_gpa = gpa & ~0xFFF
        for start, end_inc, pages in self.ram_ranges:
            if start <= page_gpa <= end_inc:
                idx = (page_gpa - start) >> 12
                off = idx * 16
                if off + 16 <= len(pages):
                    return struct.unpack_from("<2Q", pages, off)
        return None

    def gpa_to_hva(self, gpa):
        entry = self.get_pgmpage(gpa)
        if not entry:
            return None
        s0, s1 = entry
        u32_id = s1 & 0xFFFFFFFF
        if u32_id == 0:
            return None
        id_chunk = u32_id >> 9
        i_page = u32_id & 0x1FF
        hva_chunk = self.id_to_hva.get(id_chunk)
        if not hva_chunk:
            return None
        return hva_chunk + (i_page << 12) + (gpa & 0xFFF)

    def read_gpa(self, gpa, size):
        out = bytearray()
        cur = gpa
        rem = size
        while rem > 0:
            hva = self.gpa_to_hva(cur)
            if hva is None:
                return None
            chunk = min(rem, 0x1000 - (cur & 0xFFF))
            data = read_mem(self.h, hva, chunk)
            if len(data) != chunk:
                return None
            out.extend(data)
            cur += chunk
            rem -= chunk
        return bytes(out)

    def gva_to_gpa(self, cr3_gpa, gva):
        gva &= 0xFFFFFFFFFFFF
        pml4_i = (gva >> 39) & 0x1FF
        pdpt_i = (gva >> 30) & 0x1FF
        pd_i = (gva >> 21) & 0x1FF
        pt_i = (gva >> 12) & 0x1FF

        raw = self.read_gpa((cr3_gpa & ~0xFFF) + pml4_i * 8, 8)
        if not raw:
            return None
        pml4e = struct.unpack("<Q", raw)[0]
        if not (pml4e & 1):
            return None

        raw = self.read_gpa((pml4e & 0x000FFFFFFFFFF000) + pdpt_i * 8, 8)
        if not raw:
            return None
        pdpte = struct.unpack("<Q", raw)[0]
        if not (pdpte & 1):
            return None
        if pdpte & (1 << 7):  # 1GB 大页
            return (pdpte & 0x000FFFFFC0000000) + (gva & 0x3FFFFFFF)

        raw = self.read_gpa((pdpte & 0x000FFFFFFFFFF000) + pd_i * 8, 8)
        if not raw:
            return None
        pde = struct.unpack("<Q", raw)[0]
        if not (pde & 1):
            return None
        if pde & (1 << 7):  # 2MB 大页
            return (pde & 0x000FFFFFFFE00000) + (gva & 0x1FFFFF)

        raw = self.read_gpa((pde & 0x000FFFFFFFFFF000) + pt_i * 8, 8)
        if not raw:
            return None
        pte = struct.unpack("<Q", raw)[0]
        if not (pte & 1):
            return None
        return (pte & 0x000FFFFFFFFFF000) + (gva & 0xFFF)

    def read_gva(self, cr3_gpa, gva, size):
        out = bytearray()
        cur = gva
        rem = size
        while rem > 0:
            gpa = self.gva_to_gpa(cr3_gpa, cur)
            if gpa is None:
                return None
            chunk = min(rem, 0x1000 - (cur & 0xFFF))
            data = self.read_gpa(gpa, chunk)
            if data is None:
                return None
            out.extend(data)
            cur += chunk
            rem -= chunk
        return bytes(out)


def find_best_vmcoreinfo(mem):
    for base in sorted(mem.chunk_2mb):
        data = read_mem(mem.h, base, CHUNK_SIZE)
        for m in VMCOREINFO_START_RE.finditer(data):
            raw = data[m.start():m.start() + 4096].split(b"\x00", 1)[0]
            if b"NUMBER(phys_base)=" in raw and b"SYMBOL(swapper_pg_dir)=" in raw:
                fields = {}
                for ln in raw.decode("ascii", "replace").splitlines():
                    if "=" in ln:
                        k, v = ln.split("=", 1)
                        fields[k] = v
                return base, m.start(), fields
    return None


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help")):
        print("用法: python tools/verify_gva_translation.py [MuMuVMMHeadless_PID]")
        return 0 if len(sys.argv) == 2 else 2
    pid = int(sys.argv[1]) if len(sys.argv) == 2 else find_mumu_pid()
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        raise C.WinError(C.get_last_error())
    try:
        mem = MuMuGuestMemory(h)
        print(f"加载完成: id_to_hva={len(mem.id_to_hva)}, ram_ranges={len(mem.ram_ranges)}")

        res = find_best_vmcoreinfo(mem)
        if not res:
            print("未找到完整 VMCOREINFO")
            return 1
        vm_hva, vm_off, fields = res
        vm_id = mem.hva_to_id.get(vm_hva)
        expected_u32 = (vm_id << 9) | (vm_off >> 12)
        print(f"VMCOREINFO: HVA=0x{vm_hva:X}+0x{vm_off:X}, idChunk=0x{vm_id:X}, 预期 s1 低32位=0x{expected_u32:X}")

        # 反向查一下 aPages 中哪一个 GPA 对应 expected_u32
        for start, end_inc, pages in mem.ram_ranges:
            arr = array.array("Q")
            arr.frombytes(pages[:(len(pages) // 16) * 16])
            for idx in range(len(arr) // 2):
                s1 = arr[idx * 2 + 1]
                if (s1 & 0xFFFFFFFF) == expected_u32:
                    gpa_hit = start + idx * 4096
                    print(f"  [反向验证命中!] GPA=0x{gpa_hit:09X} 的 s1 == 0x{s1:016X}")

        swapper_gva = int(fields["SYMBOL(swapper_pg_dir)"], 16)
        stext_gva = int(fields["SYMBOL(_stext)"], 16)
        uts_gva = int(fields["SYMBOL(init_uts_ns)"], 16)
        phys_base = int(fields["NUMBER(phys_base)"], 10)

        cr3_gpa = (swapper_gva - 0xFFFFFFFF80000000 + phys_base) & 0xFFFFFFFFFFFFFFFF
        stext_gpa = (stext_gva - 0xFFFFFFFF80000000 + phys_base) & 0xFFFFFFFFFFFFFFFF
        print(f"\n计算得到: _stext_GPA=0x{stext_gpa:09X}, swapper_pg_dir(CR3)_GPA=0x{cr3_gpa:09X}")
        print(f"  检查 CR3 所在 PGMPAGE: {mem.get_pgmpage(cr3_gpa)}")

        print("\n=== 4级页表翻译闭环测试 (GVA -> GPA -> HVA) ===")
        uts_gpa = mem.gva_to_gpa(cr3_gpa, uts_gva)
        print(f"  init_uts_ns GVA=0x{uts_gva:016X} -> GPA={hex(uts_gpa) if uts_gpa else None}")
        if uts_gpa:
            uts_raw = mem.read_gva(cr3_gpa, uts_gva, 390)
            if uts_raw:
                # struct uts_namespace { kref(4), new_utsname(65*6 bytes) } -> 从 +4 开始每 65 字节一个字段
                strs = [uts_raw[4 + i*65 : 4 + (i+1)*65].split(b"\x00", 1)[0].decode("ascii", "replace") for i in range(5)]
                print(f"  读出 init_uts_ns: {strs}")

        # 顺便测试读 _stext 开头机器码（确认内核代码段可读）
        stext_bytes = mem.read_gva(cr3_gpa, stext_gva, 16)
        print(f"  读出 _stext 前16字节: {stext_bytes.hex() if stext_bytes else None}")
    finally:
        k32.CloseHandle(h)


if __name__ == "__main__":
    sys.exit(main())