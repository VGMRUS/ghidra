"""Neutral corpus: leaf x86-64 functions taken from libc.a relocatable objects.

Selection (seeded, deterministic): FUNC symbols in .text, size 8..96 bytes,
no `call`, no branch leaving the function, no RIP-relative operand (unresolved
relocations), ends in `ret`. Output: JSON name -> {arch, hex, origin}.
Usage: corpus_build.py <objs_dir> <out.json> <count> <seed>
"""
import json, random, re, struct, subprocess, sys, pathlib

def text_functions(path):
    data = pathlib.Path(path).read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2:
        return []
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(shnum):
        s = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
        secs.append(s)
    shstr = secs[shstrndx]
    def name_of(off):
        end = data.index(b"\0", shstr[4] + off)
        return data[shstr[4] + off:end].decode()
    text_idx = None
    for i, s in enumerate(secs):
        if name_of(s[0]) == ".text":
            text_idx = i
    if text_idx is None:
        return []
    text = secs[text_idx]
    symtab = next((s for s in secs if s[1] == 2), None)
    if symtab is None:
        return []
    strtab = secs[symtab[6]]
    out = []
    for k in range(symtab[5] // 24):
        st_name, st_info, _o, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, symtab[4] + k * 24)
        if st_info & 0xF != 2 or st_shndx != text_idx or not (8 <= st_size <= 96):
            continue
        end = data.index(b"\0", strtab[4] + st_name)
        name = data[strtab[4] + st_name:end].decode()
        off = text[4] + st_value
        out.append((name, data[off:off + st_size]))
    return out

def leaf_ok(blob):
    tmp = pathlib.Path("/home/user/ghidra_diff/corpus/leaf.bin")
    tmp.write_bytes(blob)
    dis = subprocess.run(["objdump", "-D", "-b", "binary", "-mi386:x86-64", "-M", "intel",
                          str(tmp)], capture_output=True).stdout.decode()
    rows = [l.split("\t")[-1] for l in dis.splitlines() if re.match(r"\s+[0-9a-f]+:", l)]
    if not rows or rows[-1].split()[0] != "ret":
        return False
    for r in rows:
        mnem = r.split()[0]
        if mnem.startswith("call") or "rip" in r:
            return False
        if mnem.startswith("j") and "0x" in r:
            target = int(re.search(r"0x([0-9a-f]+)", r).group(1), 16)
            if target >= len(blob):
                return False
    return True

def main():
    objs, out_path, count, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    pool = []
    for obj in sorted(pathlib.Path(objs).glob("*.o")):
        for name, blob in text_functions(obj):
            pool.append((f"{obj.name}:{name}", blob))
    random.Random(seed).shuffle(pool)
    chosen = {}
    for origin, blob in pool:
        if len(chosen) >= count:
            break
        if leaf_ok(blob):
            chosen[f"c{len(chosen):03d}"] = {"arch": "x86_64", "hex": blob.hex(), "origin": origin}
    pathlib.Path(out_path).write_text(json.dumps(chosen, indent=1))
    print("pool", len(pool), "chosen", len(chosen))

if __name__ == "__main__":
    main()
