"""Locate selected rendering exports and RIP-relative references in a checkpoint."""

import argparse
import bisect
import json
import mmap
import os
import struct

MEM_IMAGE = 0x1000000
EXECUTE_PROTECTIONS = {0x10, 0x20, 0x40, 0x80}
EXPORTS = {
    "d3d11.dll": {
        "D3D11CreateDevice": 0x831A0,
        "D3D11CreateDeviceAndSwapChain": 0x81920,
    },
    "dxgi.dll": {
        "CreateDXGIFactory": 0x112C0,
        "CreateDXGIFactory1": 0x10110,
        "CreateDXGIFactory2": 0x56E80,
    },
}


class Checkpoint:
    def __init__(self, root):
        self.root = root
        data = open(os.path.join(root, "manifest.bin"), "rb").read()
        magic, count = struct.unpack_from("<II", data)
        if magic != 0x4B504354:
            raise ValueError("bad checkpoint manifest")
        self.regions = sorted(
            (dict(zip(("base", "size", "protect", "type", "offset", "bytes", "pad"),
                      struct.unpack_from("<QQIIQII", data, 8 + i * 40)))
             for i in range(count)),
            key=lambda r: r["base"],
        )
        self.bases = [r["base"] for r in self.regions]
        self.file = open(os.path.join(root, "memory.bin"), "rb")
        self.memory = mmap.mmap(self.file.fileno(), 0, access=mmap.ACCESS_READ)

    def region(self, address):
        index = bisect.bisect_right(self.bases, address) - 1
        if index < 0:
            return None
        region = self.regions[index]
        if region["base"] <= address < region["base"] + region["bytes"]:
            return region
        return None

    def read(self, address, size):
        region = self.region(address)
        if not region or address + size > region["base"] + region["bytes"]:
            return None
        offset = region["offset"] + address - region["base"]
        return self.memory[offset:offset + size]

    def region_bytes(self, region):
        return self.memory[region["offset"]:region["offset"] + region["bytes"]]


def pe_facts(checkpoint, base):
    header = checkpoint.read(base, 0x1000)
    if not header or header[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", header, 0x3C)[0]
    if pe + 0x108 > len(header) or header[pe:pe + 4] != b"PE\0\0":
        return None
    optional = pe + 24
    image_size = struct.unpack_from("<I", header, optional + 56)[0]
    export_rva = struct.unpack_from("<I", header, optional + 112)[0]
    name = None
    if export_rva:
        export = checkpoint.read(base + export_rva, 40)
        if export:
            name_rva = struct.unpack_from("<I", export, 12)[0]
            raw = checkpoint.read(base + name_rva, 256)
            if raw:
                name = raw.split(bytes([0]))[0].decode("ascii", "replace").lower()
    return {"base": base, "image_size": image_size, "name": name}


def occurrences(data, needle):
    offset = 0
    while True:
        offset = data.find(needle, offset)
        if offset < 0:
            return
        yield offset
        offset += 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkpoint", required=True)
    parser.add_argument("--image-base", type=lambda s: int(s, 0), required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    checkpoint = Checkpoint(args.checkpoint)
    game = pe_facts(checkpoint, args.image_base)
    if not game:
        raise ValueError("game PE header not found in checkpoint")

    modules = {}
    for region in checkpoint.regions:
        if region["type"] != MEM_IMAGE or region["bytes"] < 0x1000:
            continue
        facts = pe_facts(checkpoint, region["base"])
        if facts and facts["name"] in EXPORTS:
            modules[facts["name"]] = facts

    game_regions = [r for r in checkpoint.regions
                    if args.image_base <= r["base"] < args.image_base + game["image_size"]]
    targets = []
    for module_name, exports in EXPORTS.items():
        module = modules.get(module_name)
        for export_name, rva in exports.items():
            target = {"module": module_name, "export": export_name,
                      "export_rva": rva, "address": None, "slots": [], "references": [],
                      "callers": []}
            if module:
                target["address"] = module["base"] + rva
            targets.append(target)
    by_address = {t["address"]: t for t in targets if t["address"]}

    region_data = []
    for region in game_regions:
        data = checkpoint.region_bytes(region)
        region_data.append((region, data))
        for address, target in by_address.items():
            needle = struct.pack("<Q", address)
            for offset in occurrences(data, needle):
                target["slots"].append(region["base"] + offset)
    slots = {slot: target for target in targets for slot in target["slots"]}

    for region, data in region_data:
        if (region["protect"] & 0xFF) not in EXECUTE_PROTECTIONS:
            continue
        for opcode, kind in ((b"\xff\x15", "call"), (b"\xff\x25", "jump")):
            for offset in occurrences(data, opcode):
                if offset + 6 > len(data):
                    continue
                displacement = struct.unpack_from("<i", data, offset + 2)[0]
                next_address = region["base"] + offset + 6
                slot = next_address + displacement
                target = slots.get(slot)
                if target:
                    target["references"].append({
                        "address": region["base"] + offset,
                        "rva": region["base"] + offset - args.image_base,
                        "kind": kind,
                        "slot": slot,
                    })

    thunks = {}
    for target in targets:
        for reference in target["references"]:
            if reference["kind"] == "jump":
                thunks[reference["address"]] = (target, reference)
    for region, data in region_data:
        if (region["protect"] & 0xFF) not in EXECUTE_PROTECTIONS:
            continue
        for opcode, kind in ((b"\xe8", "call"), (b"\xe9", "jump")):
            for offset in occurrences(data, opcode):
                if offset + 5 > len(data):
                    continue
                displacement = struct.unpack_from("<i", data, offset + 1)[0]
                destination = region["base"] + offset + 5 + displacement
                found = thunks.get(destination)
                if found:
                    target, thunk = found
                    target["callers"].append({
                        "address": region["base"] + offset,
                        "rva": region["base"] + offset - args.image_base,
                        "kind": kind,
                        "thunk_rva": thunk["rva"],
                    })

    result = {"checkpoint": os.path.abspath(args.checkpoint), "game": game,
              "modules": modules, "targets": targets}
    with open(args.out, "x") as output:
        json.dump(result, output, indent=2)
    for target in targets:
        print(target["module"], target["export"],
              "address", hex(target["address"]) if target["address"] else None,
              "slots", [hex(x) for x in target["slots"]],
              "references", [(hex(x["rva"]), x["kind"]) for x in target["references"]],
              "callers", [(hex(x["rva"]), x["kind"]) for x in target["callers"]])
    print("wrote", args.out)


if __name__ == "__main__":
    main()
