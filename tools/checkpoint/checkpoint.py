"""checkpoint.py -- full-process checkpoint of a running ffxv_s.exe (read-only-ish).

Captures every committed memory region (not just the image) plus per-thread
CONTEXT records, so a later restore can map the regions and resume the threads.
Threads are suspended for a few milliseconds for a consistent snapshot, then
resumed. No debugger attach (Denuvo anti-debug is not tripped).

Usage:
  python -I checkpoint.py --pid 23272 --out F:\path\to\ckpt
"""
import argparse, ctypes, ctypes.wintypes as wt, json, os, struct, sys, time

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

MEM_COMMIT = 0x1000
MAX_ADDR = 0x7FFFFFFEFFFF

class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", wt.LPVOID), ("AllocationBase", wt.LPVOID),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD)]

class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ThreadID", wt.DWORD),
                ("th32OwnerProcessID", wt.DWORD), ("tpBasePri", wt.LONG), ("tpDeltaPri", wt.LONG),
                ("dwFlags", wt.DWORD)]

def threads_of(pid):
    snap = k32.CreateToolhelp32Snapshot(0x4, 0)  # TH32CS_SNAPTHREAD
    te = THREADENTRY32(); te.dwSize = ctypes.sizeof(te)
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
    ap.add_argument('--pid', type=int, required=True)
    ap.add_argument('--out', required=True)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    h = k32.OpenProcess(0x0410, False, args.pid)  # QUERY_INFORMATION|VM_READ
    if not h:
        print('OpenProcess failed', ctypes.GetLastError()); return 1
    tids = threads_of(args.pid)
    print('threads:', len(tids))
    handles = []
    suspended = []
    for tid in tids:
        th = k32.OpenThread(0x0002 | 0x0008 | 0x0020, False, tid)  # SUSPEND_RESUME|GET_CONTEXT|SET_CONTEXT? GET=0x0008, SET=0x0010, SUSPEND=0x0002
        if th:
            handles.append(th)
            if k32.SuspendThread(th) != 0xFFFFFFFF:
                suspended.append(th)
    time.sleep(0.05)
    # thread contexts
    ctxdir = os.path.join(args.out, 'threads')
    os.makedirs(ctxdir, exist_ok=True)
    for th in suspended:
        tid = k32.GetThreadId(th)
        # CONTEXT: allocate 0x1000 zeroed, ContextFlags=CONTEXT_FULL|DEBUG_REGISTERS
        ctx = ctypes.create_string_buffer(0x1000)
        struct.pack_into("<I", ctx, 0x30, 0x10001F)  # ContextFlags offset 0x30 on x64 CONTEXT
        if k32.GetThreadContext(th, ctx):
            open(os.path.join(ctxdir, f'{tid}.ctx'), 'wb').write(ctx.raw)
        else:
            print('GetThreadContext failed for', tid, ctypes.GetLastError())
    # memory dump
    regions = []
    combined = open(os.path.join(args.out, 'memory.bin'), 'wb')
    addr = 0
    buf = ctypes.create_string_buffer(0x100000)
    got = ctypes.c_size_t()
    total = 0
    while addr < MAX_ADDR:
        mbi = MBI()
        r = k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if r == 0:
            addr += 0x10000
            continue
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if mbi.State == MEM_COMMIT and (mbi.Protect & 0xff) != 0x01 and not (mbi.Protect & 0x100):
            off = 0
            written = 0
            while off < size:
                n = min(size - off, 0x100000)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n, ctypes.byref(got)) and got.value:
                    combined.write(buf.raw[:got.value])
                    written += got.value
                    off += got.value
                else:
                    off += 0x1000
            regions.append({'base': base, 'size': size, 'protect': mbi.Protect,
                            'type': mbi.Type, 'file_offset': total, 'bytes': written})
            total += written
        addr = base + size if size else addr + 0x10000
    combined.close()
    for th in suspended:
        k32.ResumeThread(th)
    for th in handles:
        k32.CloseHandle(th)
    k32.CloseHandle(h)
    json.dump({'pid': args.pid, 'regions': regions}, open(os.path.join(args.out, 'regions.json'), 'w'))
    print('checkpoint complete:', total, 'bytes in', len(regions), 'regions ->', args.out)
    return 0

if __name__ == '__main__':
    sys.exit(main())
