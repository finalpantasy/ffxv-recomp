"""Capture process memory, thread contexts, TEB offsets, and game-frame threads.

Use only with a process you are authorized to inspect. Threads are suspended during
the capture for consistency and resumed afterward. No debugger is attached.
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import struct
import sys
import time

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
k32.OpenProcess.restype = wt.HANDLE
k32.OpenThread.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.GetCurrentProcess.restype = wt.HANDLE

MEM_COMMIT = 0x1000
MAX_ADDR = 0x7FFFFFFEFFFF


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", wt.LPVOID), ("AllocationBase", wt.LPVOID),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD)]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                ("th32ThreadID", wt.DWORD), ("th32OwnerProcessID", wt.DWORD),
                ("tpBasePri", wt.LONG), ("tpDeltaPri", wt.LONG),
                ("dwFlags", wt.DWORD)]


k32.SetPriorityClass.argtypes = [wt.HANDLE, wt.DWORD]
k32.SetPriorityClass.restype = wt.BOOL
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadId.argtypes = [wt.HANDLE]
k32.GetThreadId.restype = wt.DWORD
k32.GetThreadContext.argtypes = [wt.HANDLE, wt.LPVOID]
k32.VirtualQueryEx.argtypes = [wt.HANDLE, wt.LPVOID, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, wt.LPVOID, wt.LPVOID,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CloseHandle.argtypes = [wt.HANDLE]


def threads_of(pid):
    snap = k32.CreateToolhelp32Snapshot(0x4, 0)
    te = THREADENTRY32()
    te.dwSize = ctypes.sizeof(te)
    out = []
    if k32.Thread32First(snap, ctypes.byref(te)):
        while True:
            if te.th32OwnerProcessID == pid:
                out.append(te.th32ThreadID)
            if not k32.Thread32Next(snap, ctypes.byref(te)):
                break
    k32.CloseHandle(snap)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--image-base", type=lambda s: int(s, 0))
    ap.add_argument("--image-size", type=lambda s: int(s, 0), default=0)
    args = ap.parse_args()
    if bool(args.image_base) != bool(args.image_size):
        ap.error("--image-base and --image-size must be supplied together")
    os.makedirs(args.out, exist_ok=False)
    k32.SetPriorityClass(k32.GetCurrentProcess(), 0x00004000)

    h = k32.OpenProcess(0x0410, False, args.pid)
    if not h:
        print("OpenProcess failed", ctypes.GetLastError())
        return 1
    tids = threads_of(args.pid)
    print("threads:", len(tids), flush=True)
    handles = []
    suspended = []
    for tid in tids:
        th = k32.OpenThread(0x005A, False, tid)
        if th:
            handles.append(th)
            if k32.SuspendThread(th) != 0xFFFFFFFF:
                suspended.append(th)
    print("suspended:", len(suspended), flush=True)
    time.sleep(0.05)

    ctxdir = os.path.join(args.out, "threads")
    os.makedirs(ctxdir)
    contexts = {}
    teb_bases = {}
    query_thread = ntdll.NtQueryInformationThread
    query_thread.argtypes = [wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPVOID]
    query_thread.restype = ctypes.c_long
    for th in suspended:
        tid = k32.GetThreadId(th)
        ctx = ctypes.create_string_buffer(0x1000)
        struct.pack_into("<I", ctx, 0x30, 0x10001F)
        if k32.GetThreadContext(th, ctx):
            contexts[tid] = ctx.raw
            with open(os.path.join(ctxdir, f"{tid}.ctx"), "wb") as f:
                f.write(ctx.raw)
        else:
            print("GetThreadContext failed for", tid, ctypes.GetLastError(), flush=True)
        tbi = ctypes.create_string_buffer(48)
        if query_thread(th, 0, tbi, len(tbi), None) == 0:
            teb_bases[tid] = struct.unpack_from("<Q", tbi, 8)[0]

    regions = []
    combined = open(os.path.join(args.out, "memory.bin"), "wb")
    addr = 0
    buf = ctypes.create_string_buffer(0x100000)
    got = ctypes.c_size_t()
    total = 0
    while addr < MAX_ADDR:
        mbi = MBI()
        result = k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                                    ctypes.sizeof(mbi))
        if result == 0:
            addr += 0x10000
            continue
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if (mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) != 0x01
                and not (mbi.Protect & 0x100)):
            off = 0
            written = 0
            while off < size:
                n = min(size - off, 0x100000)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n,
                                         ctypes.byref(got)) and got.value:
                    combined.write(buf.raw[:got.value])
                    written += got.value
                    off += got.value
                else:
                    off += 0x1000
            regions.append({"base": base, "size": size, "protect": mbi.Protect,
                            "type": mbi.Type, "file_offset": total,
                            "bytes": written})
            total += written
        addr = base + size if size else addr + 0x10000
    combined.close()
    with open(os.path.join(args.out, "manifest.bin"), "wb") as manifest:
        manifest.write(struct.pack("<II", 0x4B504354, len(regions)))
        for region in regions:
            manifest.write(struct.pack(
                "<QQIIQII", region["base"], region["size"], region["protect"],
                region["type"], region["file_offset"], region["bytes"], 0))

    def region_at(address):
        for region in regions:
            if region["base"] <= address < region["base"] + region["bytes"]:
                return region
        return None

    with open(os.path.join(args.out, "tebs.bin"), "wb") as tebs:
        for tid in tids:
            offset = 0xFFFFFFFFFFFFFFFF
            teb = teb_bases.get(tid, 0)
            region = region_at(teb) if teb else None
            if region and teb + 0x1000 <= region["base"] + region["bytes"]:
                offset = region["file_offset"] + teb - region["base"]
            tebs.write(struct.pack("<IQ", tid, offset))

    selected = []
    if args.image_base:
        with open(os.path.join(args.out, "image.txt"), "w") as image_file:
            image_file.write(f"{args.image_base:#x} {args.image_size:#x}\n")
        image_end = args.image_base + args.image_size
        with open(os.path.join(args.out, "memory.bin"), "rb") as memory:
            for tid, ctx in contexts.items():
                rsp = struct.unpack_from("<Q", ctx, 0x98)[0]
                rip = struct.unpack_from("<Q", ctx, 0xF8)[0]
                found = args.image_base <= rip < image_end
                region = region_at(rsp)
                if region:
                    amount = min(0x10000, region["base"] + region["bytes"] - rsp)
                    memory.seek(region["file_offset"] + rsp - region["base"])
                    stack = memory.read(amount)
                    for pos in range(0, len(stack) - 7, 8):
                        value = struct.unpack_from("<Q", stack, pos)[0]
                        if args.image_base <= value < image_end:
                            found = True
                            break
                if found:
                    selected.append(tid)
        with open(os.path.join(args.out, "restore_threads.txt"), "w") as selected_file:
            selected_file.write("".join(f"{tid}\n" for tid in selected))

    for th in suspended:
        k32.ResumeThread(th)
    for th in handles:
        k32.CloseHandle(th)
    k32.CloseHandle(h)
    with open(os.path.join(args.out, "regions.json"), "w") as region_file:
        json.dump({"pid": args.pid, "regions": regions}, region_file)
    print("checkpoint complete:", total, "bytes in", len(regions), "regions;",
          sum(1 for tid in tids if teb_bases.get(tid)), "TEBs;",
          len(selected), "game-frame threads ->", args.out, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
