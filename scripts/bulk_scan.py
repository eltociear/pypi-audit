#!/usr/bin/env python3
"""Reproduce the corpus run: scan a ranked list of PyPI projects with pypi_audit.

Each package is scanned in its own subprocess (`python3 -I pypi_audit.py <name> --json --naive`)
with a hard timeout, because a C-level regex match cannot be interrupted by a signal. Nothing
is installed or executed; sdists and wheels are read into memory by pypi_audit itself.
Resumable: names already in out.jsonl are skipped (errors are retried on the next run).

  # build the ranked corpus (hugovk/top-pypi-packages, 30-day downloads)
  python3 scripts/bulk_scan.py --list top.json --from 1 --to 1200 > calib.txt
  python3 scripts/bulk_scan.py --scan calib.txt calib.jsonl [--workers 4] [--timeout 600]
  python3 scripts/bulk_scan.py --report calib.jsonl
  # "install-time population": ranks >= N that are sdist-only or whose wheel ships a .pth
  python3 scripts/bulk_scan.py --install-pop top.json 2001 5000 > extra.txt
"""
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import pypi_audit as pa  # noqa: E402

TOP_URL = "https://hugovk.dev/top-pypi-packages/top-pypi-packages-30-days.min.json"
PY = sys.executable


def ranked(path):
    if not os.path.exists(path):
        with open(path, "wb") as fh:
            fh.write(pa._get(TOP_URL))
    return [r["project"] for r in json.load(open(path))["rows"]]


def scan_one(name, timeout):
    t0 = time.time()
    env = dict(os.environ, PYPI_AUDIT_IPV4="1")
    for attempt in range(2):
        try:
            p = subprocess.run([PY, "-I", os.path.join(ROOT, "pypi_audit.py"), name, "--json", "--naive"],
                               capture_output=True, text=True, timeout=timeout, env=env)
            r = json.loads(p.stdout)
        except subprocess.TimeoutExpired:
            r = {"target": name, "error": "timeout", "risk_level": "SAFE", "findings": []}
        except ValueError:
            r = {"target": name, "error": "bad output: " + p.stderr[-200:], "risk_level": "SAFE", "findings": []}
        if not r.get("error") or r["error"] == "timeout" or "404" in r["error"]:
            break
        time.sleep(10)
    r["name"] = name
    r["secs"] = round(time.time() - t0, 1)
    r["info"] = [i for i in r.get("info", []) if i["id"] in ("pth_exec", "build_hook", "pyarmor", "embedded_blob", "truncated")]
    return r


def do_scan(listfile, out, workers=4, timeout=600):
    names = [ln.strip() for ln in open(listfile) if ln.strip()]
    done = set()
    if os.path.exists(out):
        for ln in open(out):
            try:
                r = json.loads(ln)
            except ValueError:
                continue
            if not r.get("error") or "404" in r["error"]:
                done.add(r["name"])
    todo = [n for n in names if n not in done]
    print("%d to scan (%d done)" % (len(todo), len(done)), file=sys.stderr)
    lock = threading.Lock()
    with cf.ThreadPoolExecutor(workers) as ex, open(out, "a") as fh:
        futs = {ex.submit(scan_one, n, timeout): n for n in todo}
        for i, f in enumerate(cf.as_completed(futs), 1):
            r = f.result()
            with lock:
                fh.write(json.dumps(r) + "\n")
                fh.flush()
            lvl = r.get("risk_level")
            print("[%d/%d] %-8s %s %s %ss" % (i, len(todo), "ERR" if r.get("error") else lvl, r["name"],
                                              (r.get("error") or "")[:60], r["secs"]), file=sys.stderr, flush=True)


def report(out):
    rows = {}
    for ln in open(out):
        r = json.loads(ln)
        rows[r["name"]] = r  # last record wins
    ok = [r for r in rows.values() if not r.get("error")]
    hi = [r for r in ok if pa.SEV_ORDER.get(r["risk_level"], 0) >= 3]
    naive = [r for r in ok if r.get("naive")]
    print("scanned %d, errors %d" % (len(ok), len(rows) - len(ok)))
    print("naive (context-free) flagged: %d (%.1f%%)" % (len(naive), 100.0 * len(naive) / max(1, len(ok))))
    print("HIGH+: %d (%.2f%%)" % (len(hi), 100.0 * len(hi) / max(1, len(ok))))
    for r in hi:
        print("  %s %s %s" % (r["risk_level"], r["target"], sorted({(f["id"], f["file"]) for f in r["findings"]
                                                                   if pa.SEV_ORDER[f["severity"]] >= 3})[:4]))
    pth = [r for r in ok if r.get("pth_files")]
    pthx = [r for r in ok if any(i["id"] == "pth_exec" for i in r.get("info", []))]
    sd_only = [r for r in ok if r.get("sdist") and not r.get("wheel")]
    print("ships .pth: %d (with executable import line: %d); sdist-only: %d; has sdist build code: %d" % (
        len(pth), len(pthx), len(sd_only), sum(1 for r in ok if r.get("build_files"))))


def install_pop(top, lo, hi, workers=4):
    """Names in ranks lo..hi that are sdist-only, or whose (best) wheel ships a .pth file.
    The .pth check reads only the wheel's zip central directory over HTTP range requests."""
    names = ranked(top)[lo - 1:hi]

    def check(n):
        try:
            meta = pa.pypi_meta(n)
        except Exception:
            return None
        sd, wh = pa.pick_files(meta)
        if wh is None:
            return n if sd else None
        try:
            rf = pa.RangeFile(wh["url"], int(wh["size"]))
            rf.BLOCK = 1 << 18
            with zipfile.ZipFile(rf) as zf:
                if any(i.filename.endswith(".pth") for i in zf.infolist()):
                    return n
        except Exception:
            return None
        return None

    with cf.ThreadPoolExecutor(workers) as ex:
        for i, r in enumerate(ex.map(check, names), 1):
            if r:
                print(r, flush=True)
            if i % 100 == 0:
                print("..%d" % i, file=sys.stderr, flush=True)


def main(a):
    if a[0] == "--list":
        names = ranked(a[1])
        lo, hi = int(a[a.index("--from") + 1]), int(a[a.index("--to") + 1])
        print("\n".join(names[lo - 1:hi]))
    elif a[0] == "--scan":
        w = int(a[a.index("--workers") + 1]) if "--workers" in a else 4
        t = int(a[a.index("--timeout") + 1]) if "--timeout" in a else 600
        do_scan(a[1], a[2], min(w, 4), t)
    elif a[0] == "--report":
        report(a[1])
    elif a[0] == "--install-pop":
        install_pop(a[1], int(a[2]), int(a[3]))
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:] or ["-h"])
