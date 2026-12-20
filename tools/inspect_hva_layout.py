# -*- coding: utf-8 -*-

import argparse
import csv
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import sys


MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_FREE = 0x10000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000
PAGE_READWRITE = 0x04
PROCESS_QUERY_INFORMATION = 0x0400
TH32CS_SNAPPROCESS = 0x00000002
ERROR_NO_MORE_FILES = 18
ERROR_INVALID_PARAMETER = 87
STILL_ACTIVE = 259
MIB = 1024 * 1024
DEFAULT_NAME = "MuMuVMMHeadless.exe"
REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = REPO_ROOT / "output" / "hva_layout"


class MEMORY_BASIC_INFORMATION(C.Structure):
    # Native 64-bit layout: sizeof == 48; RegionSize.offset == 24.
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


class SYSTEM_INFO(C.Structure):
    _fields_ = [
        ("wProcessorArchitecture", W.WORD),
        ("wReserved", W.WORD),
        ("dwPageSize", W.DWORD),
        ("lpMinimumApplicationAddress", C.c_void_p),
        ("lpMaximumApplicationAddress", C.c_void_p),
        ("dwActiveProcessorMask", C.c_size_t),
        ("dwNumberOfProcessors", W.DWORD),
        ("dwProcessorType", W.DWORD),
        ("dwAllocationGranularity", W.DWORD),
        ("wProcessorLevel", W.WORD),
        ("wProcessorRevision", W.WORD),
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


def hex_address(value):
    return "0x{:016X}".format(value)


@dataclass(frozen=True)
class Region:
    base: int
    size: int
    allocation_base: int
    allocation_protect: int
    state: int
    protect: int
    memory_type: int

    @property
    def end(self):
        return self.base + self.size

    def to_record(self):
        # Fields documented as undefined must not be interpreted for free pages.
        allocated = self.state != MEM_FREE
        committed = self.state == MEM_COMMIT
        return {
            "start": hex_address(self.base),
            "end_exclusive": hex_address(self.end),
            "size_bytes": self.size,
            "size_mib": round(self.size / MIB, 6),
            "allocation_base": hex_address(self.allocation_base) if allocated else "",
            "allocation_protect": "0x{:08X}".format(self.allocation_protect) if allocated else "",
            "state": {MEM_COMMIT: "MEM_COMMIT", MEM_RESERVE: "MEM_RESERVE", MEM_FREE: "MEM_FREE"}.get(self.state, hex(self.state)),
            "protect": "PAGE_READWRITE" if committed and self.protect == PAGE_READWRITE else ("0x{:08X}".format(self.protect) if committed else ""),
            "memory_type": {MEM_PRIVATE: "MEM_PRIVATE", MEM_MAPPED: "MEM_MAPPED", MEM_IMAGE: "MEM_IMAGE"}.get(self.memory_type, hex(self.memory_type)) if allocated else "",
        }


def is_candidate(region, min_bytes):
    return (
        region.state == MEM_COMMIT
        and region.protect == PAGE_READWRITE  # Exact equality, not a bit test.
        and region.memory_type in (MEM_PRIVATE, MEM_MAPPED)
        and region.size >= min_bytes
    )


class WinAPI:
    def __init__(self):
        if os.name != "nt" or C.sizeof(C.c_void_p) != 8:
            raise RuntimeError("Use 64-bit Python 3.9+ on Windows; 32-bit Python cannot enumerate a 64-bit address space.")
        if C.sizeof(MEMORY_BASIC_INFORMATION) != 48 or MEMORY_BASIC_INFORMATION.RegionSize.offset != 24:
            raise RuntimeError("Unexpected MEMORY_BASIC_INFORMATION ABI layout.")
        self.k32 = C.WinDLL("kernel32", use_last_error=True)
        signatures = {
            "OpenProcess": ([W.DWORD, W.BOOL, W.DWORD], W.HANDLE),
            "CloseHandle": ([W.HANDLE], W.BOOL),
            "VirtualQueryEx": ([W.HANDLE, C.c_void_p, C.POINTER(MEMORY_BASIC_INFORMATION), C.c_size_t], C.c_size_t),
            "GetNativeSystemInfo": ([C.POINTER(SYSTEM_INFO)], None),
            "GetExitCodeProcess": ([W.HANDLE, C.POINTER(W.DWORD)], W.BOOL),
            "QueryFullProcessImageNameW": ([W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD)], W.BOOL),
            "CreateToolhelp32Snapshot": ([W.DWORD, W.DWORD], W.HANDLE),
            "Process32FirstW": ([W.HANDLE, C.POINTER(PROCESSENTRY32W)], W.BOOL),
            "Process32NextW": ([W.HANDLE, C.POINTER(PROCESSENTRY32W)], W.BOOL),
        }
        for name, (args, result) in signatures.items():
            function = getattr(self.k32, name)
            function.argtypes = args
            function.restype = result

    def find_processes(self, name):
        snapshot = self.k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snapshot == C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = C.sizeof(entry)
            matches = []
            ok = self.k32.Process32FirstW(snapshot, C.byref(entry))
            while ok:
                if entry.szExeFile.casefold() == name.casefold():
                    matches.append(int(entry.th32ProcessID))
                ok = self.k32.Process32NextW(snapshot, C.byref(entry))
            error = C.get_last_error()
            if error != ERROR_NO_MORE_FILES:
                raise C.WinError(error)
            return sorted(matches)
        finally:
            self.k32.CloseHandle(snapshot)

    def address_limits(self):
        info = SYSTEM_INFO()
        self.k32.GetNativeSystemInfo(C.byref(info))
        return int(info.lpMinimumApplicationAddress), int(info.lpMaximumApplicationAddress)

    def image_path(self, handle):
        buffer = C.create_unicode_buffer(32768)
        length = W.DWORD(len(buffer))
        if not self.k32.QueryFullProcessImageNameW(handle, 0, buffer, C.byref(length)):
            raise C.WinError(C.get_last_error())
        return buffer.value

    def ensure_running(self, handle):
        code = W.DWORD()
        if not self.k32.GetExitCodeProcess(handle, C.byref(code)):
            raise C.WinError(C.get_last_error())
        if code.value != STILL_ACTIVE:
            raise RuntimeError("Target exited during enumeration; exit code {}.".format(code.value))

    def query_region(self, handle, address):
        info = MEMORY_BASIC_INFORMATION()
        returned = self.k32.VirtualQueryEx(handle, C.c_void_p(address), C.byref(info), C.sizeof(info))
        if not returned:
            raise C.WinError(C.get_last_error())
        if returned != C.sizeof(info):
            raise RuntimeError("VirtualQueryEx returned {} bytes, expected {}.".format(returned, C.sizeof(info)))
        return Region(
            int(info.BaseAddress or 0), int(info.RegionSize),
            int(info.AllocationBase or 0), int(info.AllocationProtect),
            int(info.State), int(info.Protect), int(info.Type),
        )


def walk_regions(api, handle, minimum, maximum):
    regions = []
    address = minimum
    termination = "system_maximum_reached"
    while address <= maximum:
        try:
            region = api.query_region(handle, address)
        except OSError as error:
            # A process can have a lower address-space ceiling than the host.
            # Never silently skip an access/query failure in the middle of a scan.
            if getattr(error, "winerror", None) == ERROR_INVALID_PARAMETER and regions:
                termination = "ERROR_INVALID_PARAMETER_at_{}".format(hex_address(address))
                break
            raise
        if region.size <= 0 or not (region.base <= address < region.end):
            raise RuntimeError("Invalid/non-progressing region at {}.".format(hex_address(address)))
        regions.append(region)
        address = region.end  # Skip the entire region, not one page at a time.
    return regions, termination


def write_csv(path, regions):
    fields = ["start", "end_exclusive", "size_bytes", "size_mib", "allocation_base",
              "allocation_protect", "state", "protect", "memory_type"]
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(region.to_record() for region in regions)


def inspect_process(api, pid, min_bytes, output_dir):
    # Query metadata only: deliberately do not request PROCESS_VM_READ/WRITE.
    handle = api.k32.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        raise C.WinError(C.get_last_error())
    started = datetime.now(timezone.utc)
    try:
        image = api.image_path(handle)
        api.ensure_running(handle)
        minimum, maximum = api.address_limits()
        regions, termination = walk_regions(api, handle, minimum, maximum)
        api.ensure_running(handle)
    finally:
        api.k32.CloseHandle(handle)
    candidates = [region for region in regions if is_candidate(region, min_bytes)]
    total_bytes = sum(region.size for region in candidates)
    result = {
        "pid": pid,
        "image_path": image,
        "started_at_utc": started.isoformat(),
        "finished_at_utc": datetime.now(timezone.utc).isoformat(),
        "interval_convention": "[start, end_exclusive)",
        "classification": "heuristic_candidates_not_confirmed_guest_ram",
        "atomic_snapshot": False,
        "filter": {"state": "MEM_COMMIT", "protect": "PAGE_READWRITE (exact equality)",
                   "types": ["MEM_PRIVATE", "MEM_MAPPED"], "min_size_bytes": min_bytes},
        "scan": {"minimum_address": hex_address(minimum), "system_maximum_address": hex_address(maximum),
                 "queried_regions": len(regions), "termination": termination},
        "candidate_count": len(candidates),
        "total_candidate_bytes": total_bytes,
        "hva_ranges": [[hex_address(region.base), hex_address(region.end)] for region in candidates],
        "candidates": [region.to_record() for region in candidates],
        "notes": [
            "VirtualQueryEx metadata cannot identify guest-RAM ownership or provide GPA-to-HVA mappings.",
            "Strict protection/size filtering can exclude fragmented guest RAM or pages with protection modifiers.",
            "Total bytes sum HVA ranges; aliases may refer to the same backing pages.",
        ],
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = output_dir / "{}_{}_{}".format(Path(image).stem, pid, started.strftime("%Y%m%dT%H%M%S%fZ"))
    json_path = Path(str(stem) + ".candidates.json")
    candidate_csv = Path(str(stem) + ".candidates.csv")
    layout_csv = Path(str(stem) + ".layout.csv")
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_csv(candidate_csv, candidates)
    write_csv(layout_csv, regions)

    print("\nPID {}  {}".format(pid, image))
    print("Queried: {} regions; candidates: {}; total: {:.2f} MiB".format(len(regions), len(candidates), total_bytes / MIB))
    print("HVA start           HVA end (exclusive)    Size MiB  Type         AllocationBase")
    for region in candidates:
        print("{}  {}  {:10.2f}  {:11s}  {}".format(
            hex_address(region.base), hex_address(region.end), region.size / MIB,
            "MEM_PRIVATE" if region.memory_type == MEM_PRIVATE else "MEM_MAPPED",
            hex_address(region.allocation_base)))
    print("Candidates only; not confirmed guest RAM. Enumeration is not atomic.")
    print("JSON: {}\nCandidates CSV: {}\nFull layout CSV: {}".format(json_path, candidate_csv, layout_csv))
    return result


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(description="Enumerate MuMu HVA candidates with VirtualQueryEx (Windows, 64-bit Python).")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--pid", type=int, help="Inspect this PID instead of matching a process name.")
    target.add_argument("--name", default=DEFAULT_NAME, help="Exact executable name; all matches are inspected.")
    parser.add_argument("--min-mb", type=float, default=2.0, help="Minimum individual region size in MiB; default 2. Use 0 to disable the size cutoff.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory; default <repo>/output/hva_layout.")
    args = parser.parse_args(argv)
    if args.pid is not None and not (0 < args.pid <= 0xFFFFFFFF):
        parser.error("--pid must be a positive DWORD.")
    if not math.isfinite(args.min_mb) or not (0 <= args.min_mb <= (2 ** 64 - 1) / MIB):
        parser.error("--min-mb must be finite, non-negative, and within the 64-bit address range.")
    args.min_bytes = math.ceil(args.min_mb * MIB)
    return args


def main(argv=None):
    args = parse_arguments(argv)
    try:
        api = WinAPI()
        pids = [args.pid] if args.pid is not None else api.find_processes(args.name)
        if not pids:
            print("Process not found: {}".format(args.name), file=sys.stderr)
            return 2
        failures = 0
        for pid in pids:
            try:
                inspect_process(api, pid, args.min_bytes, args.out_dir.resolve())
            except (OSError, RuntimeError) as error:
                failures += 1
                print("PID {} failed: {}".format(pid, error), file=sys.stderr)
        return 1 if failures else 0
    except (OSError, RuntimeError) as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
