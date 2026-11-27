#!/usr/bin/env python3
"""Real-malware recall benchmark against the DataDog malicious-software-packages-dataset (RECALL.md).

STATIC ONLY. Samples are the dataset's ZipCrypto archives (password `infected`); each is decrypted
in memory with the stdlib `zipfile` inside its own `python3 -I` subprocess, nothing is written to
disk, extracted, installed, imported or executed. Never commit samples.

  git clone --filter=blob:none --sparse https://github.com/DataDog/malicious-software-packages-dataset ds
  git -C ds ls-tree -r --name-only HEAD samples/pypi/ > tree.txt
  python3 scripts/recall_bench.py --select tree.txt 1000 > selected.txt   # 1 sample/package, by year
  git -C ds sparse-checkout set --no-cone --stdin < <(sed 's#^#/#' selected.txt)
  python3 scripts/recall_bench.py --scan <engine dir> ds selected.txt out.jsonl [workers<=3]
  python3 scripts/recall_bench.py --split out.jsonl > split.json            # family-disjoint 60/40
  python3 scripts/recall_bench.py --report out.jsonl split.json
"""
import collections
import concurrent.futures as cf
import hashlib
import io
import json
import os
import random
import re
import subprocess
import sys
import zipfile

O = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "SAFE": 0}
STR_RE = re.compile(r"(?s)(?:[rbuRBUfF]{0,2})(?:'''.*?'''|\"\"\".*?\"\"\"|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\")")


def select(tree, n, seed=5):
    pk = collections.defaultdict(list)
    for p in (ln.strip() for ln in open(tree)):
        if p.endswith(".zip"):
            parts = p.split("/")
            pk[(parts[2], parts[3])].append(p)
    rnd = random.Random(seed)
    byyear = collections.defaultdict(list)
    for k, ps in pk.items():
        p = rnd.choice(sorted(ps))
        byyear[re.search(r"/(20\d\d)-", p).group(1)].append(p)
    tot = sum(len(v) for v in byyear.values())
    out = []
    for y, ps in sorted(byyear.items()):
        out += rnd.sample(sorted(ps), min(round(n * len(ps) / tot), len(ps)))
    return sorted(out)


def _norm(text, names):
    for nm in names:
        if len(nm) >= 3:
            text = re.sub(re.escape(nm), "PKG", text, flags=re.I)
    return re.sub(r"\s+", " ", re.sub(r"\d+(?:\.\d+)+", "V", text)).strip()


def worker(engine, zp):
    """Runs inside `python3 -I`: decrypt one sample in memory and scan it with pypi_audit.audit_tree."""
    sys.path.insert(0, engine)
    import pypi_audit as pa
    raw = open(zp, "rb").read()
    m = re.search(r"samples/pypi/(\w+)/([^/]+)/(?:([^/]+)/)?([^/]+\.zip)$", zp)
    kind, pkg, ver, fn = m.group(1), m.group(2), m.group(3) or "", m.group(4)
    files, archives = {}, []
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        zf.setpassword(b"infected")
        for zi in zf.infolist():
            low = zi.filename.lower()
            if zi.is_dir():
                continue
            if low.endswith(pa.ARCHIVE_EXT) and zi.file_size <= pa.MAX_SDIST:
                archives.append((zi.filename, zf.read(zi)))
            elif pa._size_ok(zi.filename, zi.file_size) and pa._want(zi.filename) and not low.endswith(".pyi"):
                files[zi.filename] = pa._clip(zf.read(zi).decode("utf-8", "replace"))
    names = {pkg, pkg.replace("-", "_"), pkg.replace("_", "-")}
    code = {p: t for p, t in (pa._strip_common(dict(files)) if files else {}).items() if p.endswith(pa.CODE_EXT + (".pth",))}
    for an, data in archives:
        try:
            code.update({"A!" + p: t for p, t in pa.files_from_archive(data, an).items() if p.endswith(pa.CODE_EXT + (".pth",))})
        except Exception:
            pass
    h, sk = hashlib.sha256(), hashlib.sha256()
    for p in sorted(code, key=lambda p: _norm(p, names)):
        h.update(_norm(p, names).encode() + b"\0" + _norm(code[p], names).encode() + b"\0")
        sk.update(STR_RE.sub("S", _norm(code[p], names)).encode() + b"\0")
    r = pa.audit_tree(files, fn, pkg, archives=archives)
    return {"sample": zp.split("samples/pypi/")[1], "kind": kind, "package": pkg, "version": ver, "year": int(fn[:4]),
            "zip_sha256": hashlib.sha256(raw).hexdigest(), "content_hash": h.hexdigest()[:20],
            "skeleton_hash": sk.hexdigest()[:20], "n_code_files": len(code), "risk_level": r["risk_level"],
            "findings": [{k: f.get(k) for k in ("severity", "id", "file", "line", "runs_at")} for f in r["findings"]][:40]}


def scan(engine, root, lst, out, workers=3):
    done = set()
    if os.path.exists(out):
        done = {json.loads(ln)["sample"] for ln in open(out) if '"error"' not in ln}
    todo = [p.strip() for p in open(lst) if p.strip() and p.strip().split("samples/pypi/")[1] not in done]

    def run(p):
        try:
            r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--worker", engine, os.path.join(root, p)],
                               capture_output=True, text=True, timeout=300, cwd=os.path.dirname(os.path.abspath(__file__)))
            return r.stdout.strip() or json.dumps({"sample": p.split("samples/pypi/")[1], "error": r.stderr[-200:]})
        except subprocess.TimeoutExpired:
            return json.dumps({"sample": p.split("samples/pypi/")[1], "error": "timeout"})

    with cf.ThreadPoolExecutor(min(3, workers)) as ex, open(out, "a") as fh:
        for line in ex.map(run, todo):
            fh.write(line + "\n")
            fh.flush()


def _rows(out):
    return {r["sample"]: r for r in map(json.loads, open(out)) if not r.get("error")}


def split(out):
    """Families = union of samples sharing a normalised content hash or a string-stripped skeleton.
    Families in sha256 order fill the tune split to 60% of the DEDUPLICATED samples."""
    rows, par = _rows(out), {}

    def f(x):
        par.setdefault(x, x)
        while par[x] != x:
            par[x] = par[par[x]]
            x = par[x]
        return x
    for s, r in rows.items():
        par[f("s:" + s)] = f("c:" + r["content_hash"])
        if r["n_code_files"]:
            par[f("s:" + s)] = f("k:" + r["skeleton_hash"])
    fam = collections.defaultdict(list)
    for s in rows:
        fam[f("s:" + s)].append(s)
    fams = sorted(fam.values(), key=lambda m: hashlib.sha256(min(m).encode()).hexdigest())
    uniq = lambda m: len({rows[s]["content_hash"] for s in m})
    total, n, tune = sum(uniq(m) for m in fams), 0, set()
    for m in fams:
        if n + uniq(m) <= 0.6 * total + 0.5:
            tune.update(m)
            n += uniq(m)
    return {"split": {s: "tune" if s in tune else "heldout" for s in rows},
            "family": {s: i for i, m in enumerate(fams) for s in m}}


def report(out, sp):
    rows, sp = _rows(out), json.load(open(sp))
    for w in ("tune", "heldout"):
        sel = [r for r in rows.values() if sp["split"].get(r["sample"]) == w]
        dd = list({r["content_hash"]: r for r in sel[::-1]}.values())
        pct = lambda xs, t: "%d/%d (%.1f%%)" % (sum(O[r["risk_level"]] >= t for r in xs), len(xs),
                                                100.0 * sum(O[r["risk_level"]] >= t for r in xs) / max(1, len(xs)))
        print("%-8s raw HIGH+ %s MED+ %s | dedup HIGH+ %s MED+ %s" % (w, pct(sel, 3), pct(sel, 2), pct(dd, 3), pct(dd, 2)))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "--worker":
        try:
            print(json.dumps(worker(a[1], a[2])))
        except Exception as e:
            print(json.dumps({"sample": a[2].split("samples/pypi/")[-1], "error": "%s: %s" % (type(e).__name__, e)}))
    elif a and a[0] == "--select":
        print("\n".join(select(a[1], int(a[2]))))
    elif a and a[0] == "--scan":
        scan(a[1], a[2], a[3], a[4], int(a[5]) if len(a) > 5 else 3)
    elif a and a[0] == "--split":
        json.dump(split(a[1]), sys.stdout)
    elif a and a[0] == "--report":
        report(a[1], a[2])
    else:
        print(__doc__)
