# -*- coding: utf-8 -*-
"""
自动标定 MuMu Linux 内核结构偏移、导出 JSON 配置，并外置还原 Android 进程列表与 init VMA。
"""
import argparse
import array
import ctypes as C
from ctypes import wintypes as W
import json
from pathlib import Path
import re
import struct
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OFFSETS_OUT = REPO_ROOT / "offsets" / "kernel_offsets_5_4_32.json"
TARGET_PROCESS_NAME = "MuMuVMMHeadless.exe"
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
CHUNK_SIZE = 2 * 1024 * 1024
INIT_TASK_FROM_UTS_DELTA = 0x280  # init_task 与 init_uts_ns 符号偏移差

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
            if pe.szExeFile.casefold() == TARGET_PROCESS_NAME.casefold():
                pids.append(int(pe.th32ProcessID))
            ok = k32.Process32NextW(snap, C.byref(pe))
    finally:
        k32.CloseHandle(snap)
    if not pids:
        raise RuntimeError(f"未找到运行中的 {TARGET_PROCESS_NAME}，请先启动模拟器。")
    if len(pids) > 1:
        raise RuntimeError(f"检测到多个 {TARGET_PROCESS_NAME} 实例 PID={pids}，请传入目标 PID。")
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
        self.ram_ranges = []
        self.gpa_page_cache = {}
        self._discover()

    def _discover(self):
        ext_ram_hva = None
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
                    self.ram_ranges.append((gcphys, gcphys_last, data[0x70:]))

        if ext_ram_hva:
            needle = struct.pack("<Q", ext_ram_hva)
            for (base, size, alloc_base, state, protect, typ) in self.regions:
                if state == MEM_COMMIT and (protect & 0xFF) in PAGE_READABLE and typ == MEM_PRIVATE and base not in self.chunk_2mb:
                    data = read_mem(self.h, base, min(size, 32 * 1024 * 1024))
                    pos = data.find(needle)
                    while pos != -1:
                        if pos >= 0x10:
                            cand = pos - 0x10
                            gcphys, cb, p_next, _, _, gcphys_last, _, _, _ = struct.unpack_from("<9Q", data, cand)
                            if p_next == ext_ram_hva and gcphys == 0 and 0 < cb <= 0x200000:
                                pages_len = (cb // 4096) * 16
                                if cand + 0x70 + pages_len <= len(data):
                                    self.ram_ranges.append((gcphys, gcphys_last, data[cand + 0x70:cand + 0x70 + pages_len]))
                                    break
                        pos = data.find(needle, pos + 8)

    def gpa_to_hva(self, gpa):
        page_gpa = gpa & ~0xFFF
        for start, end_inc, pages in self.ram_ranges:
            if start <= page_gpa <= end_inc:
                off = ((page_gpa - start) >> 12) * 16
                if off + 16 <= len(pages):
                    _, s1 = struct.unpack_from("<2Q", pages, off)
                    u32_id = s1 & 0xFFFFFFFF
                    if u32_id == 0:
                        return None
                    hva_chunk = self.id_to_hva.get(u32_id >> 9)
                    if hva_chunk:
                        return hva_chunk + ((u32_id & 0x1FF) << 12) + (gpa & 0xFFF)
        return None

    def read_gpa_page(self, page_gpa):
        cached = self.gpa_page_cache.get(page_gpa)
        if cached is not None:
            return cached
        hva = self.gpa_to_hva(page_gpa)
        if hva is None:
            return None
        data = read_mem(self.h, hva, 0x1000)
        if len(data) != 0x1000:
            return None
        self.gpa_page_cache[page_gpa] = data
        return data

    def read_gpa(self, gpa, size):
        out = bytearray()
        cur, rem = gpa, size
        while rem > 0:
            pg = self.read_gpa_page(cur & ~0xFFF)
            if pg is None:
                return None
            off = cur & 0xFFF
            n = min(rem, 0x1000 - off)
            out.extend(pg[off:off + n])
            cur += n
            rem -= n
        return bytes(out)

    def read_gpa_u64(self, gpa):
        pg = self.read_gpa_page(gpa & ~0xFFF)
        if pg is None:
            return None
        return struct.unpack_from("<Q", pg, gpa & 0xFF8)[0]

    def gva_to_gpa(self, cr3_gpa, gva):
        gva &= 0xFFFFFFFFFFFF
        pml4e = self.read_gpa_u64((cr3_gpa & ~0xFFF) + ((gva >> 39) & 0x1FF) * 8)
        if not pml4e or not (pml4e & 1):
            return None
        pdpte = self.read_gpa_u64((pml4e & 0x000FFFFFFFFFF000) + ((gva >> 30) & 0x1FF) * 8)
        if not pdpte or not (pdpte & 1):
            return None
        if pdpte & (1 << 7):
            return (pdpte & 0x000FFFFFC0000000) + (gva & 0x3FFFFFFF)
        pde = self.read_gpa_u64((pdpte & 0x000FFFFFFFFFF000) + ((gva >> 21) & 0x1FF) * 8)
        if not pde or not (pde & 1):
            return None
        if pde & (1 << 7):
            return (pde & 0x000FFFFFFFE00000) + (gva & 0x1FFFFF)
        pte = self.read_gpa_u64((pde & 0x000FFFFFFFFFF000) + ((gva >> 12) & 0x1FF) * 8)
        if not pte or not (pte & 1):
            return None
        return (pte & 0x000FFFFFFFFFF000) + (gva & 0xFFF)

    def read_gva(self, cr3_gpa, gva, size):
        out = bytearray()
        cur, rem = gva, size
        while rem > 0:
            gpa = self.gva_to_gpa(cr3_gpa, cur)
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

    def read_gva_u64(self, cr3_gpa, gva):
        raw = self.read_gva(cr3_gpa, gva, 8)
        return struct.unpack("<Q", raw)[0] if raw else None

    def read_gva_cstr(self, cr3_gpa, gva, maxlen=256):
        raw = self.read_gva(cr3_gpa, gva, maxlen)
        if not raw:
            return ""
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def find_vmcoreinfo(mem):
    for base in sorted(mem.chunk_2mb):
        data = read_mem(mem.h, base, CHUNK_SIZE)
        for m in VMCOREINFO_START_RE.finditer(data):
            raw = data[m.start():m.start() + 4096].split(b"\x00", 1)[0]
            if b"NUMBER(phys_base)=" in raw and b"SYMBOL(swapper_pg_dir)=" in raw:
                fields = dict(ln.split("=", 1) for ln in raw.decode("ascii", "replace").splitlines() if "=" in ln)
                return fields
    return None


def is_kptr(v):
    return 0xFFFF800000000000 <= v <= 0xFFFFFFFFFFFFFFFF


def calibrate_offsets(mem, kernel_cr3, init_task_gva, kernel_release="5.4.32-perf-gda349bfae95e"):
    t0 = mem.read_gva(kernel_cr3, init_task_gva, 0x1000)
    assert t0 and len(t0) == 0x1000, "无法读取 init_task"

    comm_off = t0.find(b"swapper/0\x00")
    assert comm_off != -1, "未在 init_task 中找到 swapper/0"

    # 1. task_struct.tasks (双链表自洽验证: init_task -> init -> kthreadd)
    tasks_off = None
    t1_gva = t2_gva = None
    for off in range(0x100, comm_off, 8):
        p_next, p_prev = struct.unpack_from("<2Q", t0, off)
        if not (is_kptr(p_next) and is_kptr(p_prev)):
            continue
        cand_t1 = p_next - off
        c1 = mem.read_gva(kernel_cr3, cand_t1 + comm_off, 16)
        b_prev = mem.read_gva_u64(kernel_cr3, p_next + 8)
        if c1 and c1.startswith(b"init\x00") and b_prev == init_task_gva + off:
            p_next2 = mem.read_gva_u64(kernel_cr3, p_next)
            if p_next2 and is_kptr(p_next2):
                cand_t2 = p_next2 - off
                c2 = mem.read_gva(kernel_cr3, cand_t2 + comm_off, 16)
                if c2 and c2.startswith(b"kthreadd\x00"):
                    tasks_off = off
                    t1_gva, t2_gva = cand_t1, cand_t2
                    break
    assert tasks_off is not None, "未能标定 task_struct.tasks"

    t1 = mem.read_gva(kernel_cr3, t1_gva, comm_off + 32)
    t2 = mem.read_gva(kernel_cr3, t2_gva, comm_off + 32)

    # 2. task_struct.pid (0, 1, 2 三任务校验)
    pid_off = None
    for off in range(tasks_off + 16, comm_off, 4):
        p0, g0 = struct.unpack_from("<2i", t0, off)
        p1, g1 = struct.unpack_from("<2i", t1, off)
        p2, g2 = struct.unpack_from("<2i", t2, off)
        if (p0, g0, p1, g1, p2, g2) == (0, 0, 1, 1, 2, 2):
            pid_off = off
            break
    assert pid_off is not None, "未能标定 task_struct.pid"

    # 3. task_struct.mm 与 mm_struct.pgd
    swapper_pgd_page = mem.read_gpa_page(kernel_cr3)
    swapper_511 = struct.unpack_from("<Q", swapper_pgd_page, 511 * 8)[0]

    mm_off = pgd_off = None
    mm1_gva = mm1_raw = pid1_cr3 = None
    for off in range(tasks_off + 16, comm_off, 8):
        m0 = struct.unpack_from("<Q", t0, off)[0]
        m2 = struct.unpack_from("<Q", t2, off)[0]
        m1 = struct.unpack_from("<Q", t1, off)[0]
        if m0 == 0 and m2 == 0 and is_kptr(m1):
            cand_mm = mem.read_gva(kernel_cr3, m1, 0x400)
            if not cand_mm:
                continue
            for p_off in range(0, 0x100, 8):
                pgd_gva = struct.unpack_from("<Q", cand_mm, p_off)[0]
                if is_kptr(pgd_gva) and (pgd_gva & 0xFFF) == 0:
                    pgd_gpa = mem.gva_to_gpa(kernel_cr3, pgd_gva)
                    if pgd_gpa:
                        pgd_page = mem.read_gpa_page(pgd_gpa)
                        if pgd_page and struct.unpack_from("<Q", pgd_page, 511 * 8)[0] == swapper_511:
                            mm_off, pgd_off = off, p_off
                            mm1_gva, mm1_raw, pid1_cr3 = m1, cand_mm, pgd_gpa
                            break
            if mm_off is not None:
                break
    assert mm_off is not None, "未能标定 task_struct.mm / mm_struct.pgd"

    # 4. mm_struct.arg_start / arg_end
    arg_start_off = None
    for off in range(0, len(mm1_raw) - 16, 8):
        a_s, a_e = struct.unpack_from("<2Q", mm1_raw, off)
        if 0x700000000000 <= a_s < a_e < a_s + 4096:
            cmd = mem.read_gva(pid1_cr3, a_s, 32)
            if cmd and cmd.startswith(b"/system/bin/init"):
                arg_start_off = off
                break
    assert arg_start_off is not None, "未能标定 mm_struct.arg_start"

    # 5. mm_struct.mmap & vm_area_struct 字段
    mmap_off = vm_start_off = vm_end_off = vm_next_off = None
    vma0_gva = vma0_raw = vma1_raw = None
    for off in range(0, 0x80, 8):
        cand_vma0 = struct.unpack_from("<Q", mm1_raw, off)[0]
        if is_kptr(cand_vma0):
            raw0 = mem.read_gva(kernel_cr3, cand_vma0, 0x100)
            if raw0 and len(raw0) == 0x100:
                s0, e0, nxt0 = struct.unpack_from("<3Q", raw0, 0)
                if 0x500000000000 <= s0 < e0 < s0 + 0x10000000 and (s0 & 0xFFF) == 0 and (e0 & 0xFFF) == 0 and is_kptr(nxt0):
                    raw1 = mem.read_gva(kernel_cr3, nxt0, 0x100)
                    if raw1:
                        s1, e1 = struct.unpack_from("<2Q", raw1, 0)
                        if s1 == e0 and s1 < e1:
                            mmap_off = off
                            vm_start_off, vm_end_off, vm_next_off = 0, 8, 16
                            vma0_gva, vma0_raw, vma1_raw = cand_vma0, raw0, raw1
                            break
    assert mmap_off is not None, "未能标定 mm_struct.mmap / vm_area_struct"

    # 6. vm_area_struct.vm_flags 与 vm_file
    vm_flags_off = None
    for off in range(0x20, 0xC0, 8):
        f0 = struct.unpack_from("<Q", vma0_raw, off)[0]
        f1 = struct.unpack_from("<Q", vma1_raw, off)[0]
        # /system/bin/init 前两段分别是 r--p (VM_READ=1) 和 r-xp (VM_READ|VM_EXEC=5)
        if (f0 & 0xF) == 1 and (f1 & 0xF) == 5 and f0 < 0x100000000 and f1 < 0x100000000:
            vm_flags_off = off
            break

    # 找匿名 VMA ([heap]) 来区分 vm_file (init VMA 非 0，匿名 VMA 为 0)
    anon_raw = None
    cur_vma = struct.unpack_from("<Q", vma1_raw, vm_next_off)[0]
    for _ in range(12):
        r = mem.read_gva(kernel_cr3, cur_vma, 0x100)
        if not r:
            break
        s_a, e_a, nxt_a = struct.unpack_from("<3Q", r, 0)
        if s_a >= 0x700000000000:
            anon_raw = r
            break
        cur_vma = nxt_a

    vm_file_off = file_dentry_off = d_parent_off = d_name_ptr_off = d_name_len_off = None
    for off in range(0x50, 0xE0, 8):
        fp0 = struct.unpack_from("<Q", vma0_raw, off)[0]
        fp_anon = struct.unpack_from("<Q", anon_raw, off)[0] if anon_raw else 0
        if is_kptr(fp0) and fp_anon == 0:
            fraw = mem.read_gva(kernel_cr3, fp0, 0x60)
            if not fraw:
                continue
            for doff in range(0x08, 0x40, 8):
                d_gva = struct.unpack_from("<Q", fraw, doff)[0]
                if not is_kptr(d_gva):
                    continue
                draw = mem.read_gva(kernel_cr3, d_gva, 0x60)
                if not draw:
                    continue
                # 查找 qstr { u32 hash; u32 len==4; u64 name -> "init\0" }
                for qoff in range(0x10, 0x50, 8):
                    _, qlen, qptr = struct.unpack_from("<IIQ", draw, qoff)
                    if qlen == 4 and is_kptr(qptr):
                        nm = mem.read_gva(kernel_cr3, qptr, 8)
                        if nm and nm.startswith(b"init\x00"):
                            # d_parent 就在 qstr 前面不远，指向 "bin"
                            for poff in range(0x08, qoff, 8):
                                p_gva = struct.unpack_from("<Q", draw, poff)[0]
                                if is_kptr(p_gva) and p_gva != d_gva:
                                    praw = mem.read_gva(kernel_cr3, p_gva, 0x60)
                                    if praw:
                                        _, plen, pptr = struct.unpack_from("<IIQ", praw, qoff)
                                        if plen == 3 and is_kptr(pptr):
                                            pnm = mem.read_gva(kernel_cr3, pptr, 8)
                                            if pnm and pnm.startswith(b"bin\x00"):
                                                vm_file_off = off
                                                file_dentry_off = doff
                                                d_parent_off = poff
                                                d_name_len_off = qoff + 4
                                                d_name_ptr_off = qoff + 8
                                                break
                    if vm_file_off is not None:
                        break
                if vm_file_off is not None:
                    break
        if vm_file_off is not None:
            break

    return {
        "kernel_release": kernel_release,
        "init_task_from_uts_delta": INIT_TASK_FROM_UTS_DELTA,
        "task_struct": {"tasks": tasks_off, "pid": pid_off, "comm": comm_off, "mm": mm_off},
        "mm_struct": {"mmap": mmap_off, "pgd": pgd_off, "arg_start": arg_start_off, "arg_end": arg_start_off + 8},
        "vm_area_struct": {"vm_start": vm_start_off, "vm_end": vm_end_off, "vm_next": vm_next_off,
                           "vm_flags": vm_flags_off, "vm_file": vm_file_off},
        "file_dentry": {"file_dentry": file_dentry_off, "d_parent": d_parent_off,
                        "d_name_len": d_name_len_off, "d_name_ptr": d_name_ptr_off},
    }


def resolve_dentry_path(mem, kcr3, dentry_gva, off):
    if not dentry_gva or not is_kptr(dentry_gva):
        return ""
    fd = off["file_dentry"]
    parts = []
    cur = dentry_gva
    for _ in range(16):
        raw = mem.read_gva(kcr3, cur, 0x60)
        if not raw:
            break
        parent = struct.unpack_from("<Q", raw, fd["d_parent"])[0]
        nlen = struct.unpack_from("<I", raw, fd["d_name_len"])[0]
        nptr = struct.unpack_from("<Q", raw, fd["d_name_ptr"])[0]
        if parent == cur or nlen == 0 or nlen > 255 or not is_kptr(nptr):
            break
        name = mem.read_gva(kcr3, nptr, nlen)
        if not name:
            break
        parts.append(name.decode("utf-8", "replace"))
        cur = parent
    return "/" + "/".join(reversed(parts)) if parts else ""


def fmt_flags(f):
    if f is None:
        return "----"
    return (
        ("r" if f & 1 else "-")
        + ("w" if f & 2 else "-")
        + ("x" if f & 4 else "-")
        + ("s" if f & 8 else "p")
    )


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(
        description="自动标定 MuMu Linux 内核结构偏移并输出 Guest 进程列表与 init VMA。"
    )
    parser.add_argument(
        "pid",
        nargs="?",
        type=int,
        default=None,
        help="宿主机 MuMuVMMHeadless.exe PID（省略则自动查找）。",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OFFSETS_OUT,
        help="导出的偏移 JSON 路径（默认 offsets/kernel_offsets_5_4_32.json）。",
    )
    args = parser.parse_args()
    pid = find_mumu_pid() if args.pid is None else args.pid
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        raise C.WinError(C.get_last_error())
    try:
        mem = MuMuGuestMemory(h)
        fields = find_vmcoreinfo(mem)
        assert fields, "未找到 VMCOREINFO"
        kernel_release = fields.get("OSRELEASE", "5.4.32-perf-gda349bfae95e")
        swapper_gva = int(fields["SYMBOL(swapper_pg_dir)"], 16)
        uts_gva = int(fields["SYMBOL(init_uts_ns)"], 16)
        phys_base = int(fields["NUMBER(phys_base)"], 10)
        kernel_cr3 = (swapper_gva - 0xFFFFFFFF80000000 + phys_base) & 0xFFFFFFFFFFFFFFFF
        init_task_gva = uts_gva + INIT_TASK_FROM_UTS_DELTA

        offsets = calibrate_offsets(mem, kernel_cr3, init_task_gva, kernel_release=kernel_release)
        out_json = args.out
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(offsets, indent=2) + "\n", encoding="utf-8")
        print(f"已自动标定并保存偏移配置 -> {out_json.resolve()}")
        print(json.dumps(offsets, indent=2))

        # 使用标定好的偏移遍历全部进程
        ts_off = offsets["task_struct"]
        mm_off = offsets["mm_struct"]
        vma_off = offsets["vm_area_struct"]

        print("\n=== 纯外侧还原当前 Android 虚拟机进程列表 ===")
        print(f"{'PID':>6}  {'comm':<16}  {'CR3_GPA':<13}  {'cmdline / package'}")
        cur_task = init_task_gva
        pid1_mm = pid1_cr3 = None
        for _ in range(2000):
            tbuf = mem.read_gva(kernel_cr3, cur_task, ts_off["comm"] + 16)
            if not tbuf:
                break
            g_pid = struct.unpack_from("<i", tbuf, ts_off["pid"])[0]
            g_comm = tbuf[ts_off["comm"]:ts_off["comm"] + 16].split(b"\x00", 1)[0].decode("utf-8", "replace")
            g_mm = struct.unpack_from("<Q", tbuf, ts_off["mm"])[0]
            p_next = struct.unpack_from("<Q", tbuf, ts_off["tasks"])[0]

            cmdline = ""
            u_cr3 = 0
            if is_kptr(g_mm):
                pgd_gva = mem.read_gva_u64(kernel_cr3, g_mm + mm_off["pgd"])
                if pgd_gva:
                    u_cr3 = mem.gva_to_gpa(kernel_cr3, pgd_gva) or 0
                if u_cr3:
                    a_s = mem.read_gva_u64(kernel_cr3, g_mm + mm_off["arg_start"])
                    a_e = mem.read_gva_u64(kernel_cr3, g_mm + mm_off["arg_end"])
                    if a_s and a_e and a_s < a_e:
                        raw_cmd = mem.read_gva(u_cr3, a_s, min(128, a_e - a_s))
                        if raw_cmd:
                            cmdline = raw_cmd.replace(b"\x00", b" ").strip().decode("utf-8", "replace")
                if g_pid == 1:
                    pid1_mm, pid1_cr3 = g_mm, u_cr3

            if g_mm != 0 or g_pid <= 2:
                print(f"{g_pid:6d}  {g_comm:<16}  0x{u_cr3:09X}  {cmdline}")

            nxt_task = p_next - ts_off["tasks"]
            if nxt_task == init_task_gva or not is_kptr(nxt_task):
                break
            cur_task = nxt_task

        if pid1_mm:
            print("\n=== 纯外侧还原 PID 1 (/system/bin/init) 前 10 条 VMA (对照 /proc/1/maps) ===")
            vma = mem.read_gva_u64(kernel_cr3, pid1_mm + mm_off["mmap"])
            for _ in range(10):
                if not vma or not is_kptr(vma):
                    break
                vbuf = mem.read_gva(kernel_cr3, vma, 0xE0)
                if not vbuf:
                    break
                vs = struct.unpack_from("<Q", vbuf, vma_off["vm_start"])[0]
                ve = struct.unpack_from("<Q", vbuf, vma_off["vm_end"])[0]
                vn = struct.unpack_from("<Q", vbuf, vma_off["vm_next"])[0]
                vf = struct.unpack_from("<Q", vbuf, vma_off["vm_flags"])[0] if vma_off["vm_flags"] is not None else None
                vfile = struct.unpack_from("<Q", vbuf, vma_off["vm_file"])[0] if vma_off["vm_file"] is not None else 0
                path = ""
                if is_kptr(vfile) and offsets["file_dentry"]["file_dentry"] is not None:
                    dptr = mem.read_gva_u64(kernel_cr3, vfile + offsets["file_dentry"]["file_dentry"])
                    path = resolve_dentry_path(mem, kernel_cr3, dptr, offsets)
                print(f"  {vs:012x}-{ve:012x} {fmt_flags(vf)}  {path}")
                vma = vn
    finally:
        k32.CloseHandle(h)


if __name__ == "__main__":
    sys.exit(main())