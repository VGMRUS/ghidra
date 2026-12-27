"""Componentwise comparison of mini vs Ghidra on a spec (neutral corpus, s33).

Metrics per case: exact text match; signature parts (return type, parameter
count); the same parts on the body are not compared. Reads <spec>.mini.txt /
<spec>.cmp.txt written by mini_spec_run.py.
"""
import json, re, sys, pathlib

def parse_sig(line: str):
    m = re.match(r"\s*(.*?)\s+(\w+)\((.*?)\)\s*\{", line)
    if not m:
        return None
    ret, name, params = m.group(1), m.group(2), m.group(3).strip()
    count = 0 if params in ("", "void") else params.count(",") + 1
    return ret, name, count

def param_types(line: str):
    m = re.match(r"\s*.*?\s+\w+\((.*?)\)\s*\{", line)
    if not m:
        return None
    params = m.group(1).strip()
    if params in ("", "void"):
        return []
    out = []
    for part in params.split(","):
        part = part.strip()
        # type is everything before the trailing identifier (param_N)
        typ = re.sub(r"\s*\w+\s*$", "", part).strip()
        out.append(re.sub(r"\s+", " ", typ))
    return out

def main(spec_path: str):
    spec = json.loads(pathlib.Path(spec_path).read_text())
    mini_txt = pathlib.Path(spec_path.replace(".json", ".mini.txt")).read_text()
    rows = {}
    for block in mini_txt.split("\n"):
        if "\t" in block:
            name, *_ = block.split("\t", 1)
            rows[name] = block.split("\t")[-1]
    stats = {"cases": 0, "exact": 0, "ret_ok": 0, "nparams_ok": 0, "exception": 0, "sig_parsed": 0}
    for name, case in spec.items():
        stats["cases"] += 1
        mini = rows.get(name, "")
        if mini.startswith("EXCEPCION"):
            stats["exception"] += 1
        truth = " ".join(case["ghidra"].split())
        if " ".join(mini.split()) == truth:
            stats["exact"] += 1
        ts, ms = parse_sig(truth), parse_sig(mini)
        if ts and ms:
            stats["sig_parsed"] += 1
            stats["ret_ok"] += ts[0] == ms[0]
            stats["nparams_ok"] += ts[2] == ms[2]
            gt, mt = param_types(truth), param_types(mini)
            if gt is not None and mt is not None:
                stats.setdefault("ptypes_ok_fn", 0)
                stats.setdefault("ptypes_total", 0)
                stats["ptypes_total"] += len(gt)
                stats["ptypes_ok_fn"] += sum(a == b for a, b in zip(gt, mt))
                stats["sig_types_all_ok"] = stats.get("sig_types_all_ok", 0) + (gt == mt)
    print(json.dumps(stats))

if __name__ == "__main__":
    main(sys.argv[1])
