"""Dump per-process kernel-handle metadata for an authorized local process."""

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import struct

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
k32.GetCurrentProcess.restype = wt.HANDLE
k32.SetPriorityClass.argtypes = [wt.HANDLE, wt.DWORD]
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenProcess.restype = wt.HANDLE
k32.CloseHandle.argtypes = [wt.HANDLE]
query = ntdll.NtQueryInformationProcess
query.argtypes = [wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD)]
query.restype = ctypes.c_long


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    k32.SetPriorityClass(k32.GetCurrentProcess(), 0x00004000)
    process = k32.OpenProcess(0x0400, False, args.pid)
    if not process:
        raise RuntimeError(f"OpenProcess failed: {ctypes.GetLastError()}")

    size = 0x10000
    while size <= 1 << 26:
        buf = ctypes.create_string_buffer(size)
        needed = wt.DWORD()
        status = query(process, 51, buf, size, ctypes.byref(needed))
        if status == 0:
            break
        if (status & 0xFFFFFFFF) != 0xC0000004:
            k32.CloseHandle(process)
            raise RuntimeError(f"NtQueryInformationProcess failed: 0x{status & 0xFFFFFFFF:08x}")
        size = max(size * 2, needed.value + 0x1000)
    else:
        k32.CloseHandle(process)
        raise RuntimeError(f"process handle table exceeded 64 MiB (reported {needed.value} bytes)")
    k32.CloseHandle(process)

    count = struct.unpack_from("<Q", buf, 0)[0]
    handles = []
    for index in range(count):
        off = 16 + index * 40
        if off + 40 > size:
            raise RuntimeError("truncated process handle table")
        value, references, pointers, access, type_index, attributes, reserved = \
            struct.unpack_from("<QQQIIII", buf, off)
        handles.append({
            "handle": value,
            "access": access,
            "type_index": type_index,
            "attributes": attributes,
            "handle_references": references,
            "pointer_references": pointers,
        })
    with open(args.out, "x") as output:
        json.dump({"pid": args.pid, "handles": handles}, output, indent=2)
    print(f"captured {len(handles)} handles for pid {args.pid} -> {args.out}")


if __name__ == "__main__":
    main()
