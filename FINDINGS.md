# What we found scanning the most-downloaded PyPI packages

This is the research behind `pypi-audit`: a real scan of the top of PyPI with this exact engine,
calibrated so that "clean" means clean before any number is reported. Same method as
[mcp-audit](https://github.com/eltociear/mcp-audit), [npm-audit](https://github.com/eltociear/npm-audit)
and [crate-audit](https://github.com/eltociear/crate-audit/blob/main/FINDINGS.md).

## Method

1. Ranked projects by 30-day downloads (hugovk/top-pypi-packages, `last_update` 2026-11-01).
2. For each project, took the latest release from the PyPI JSON API and downloaded its sdist
   and one wheel (pure-Python wheels first, then manylinux x86_64) from files.pythonhosted.org,
   into memory. Wheels over 4 MB were read with HTTP range requests: the zip central directory
   first, then only the `.py` / `.pth` / script members. **Nothing was installed, built or
   executed.**
3. When a wheel exists, only the sdist's **build-time** code is scanned (pip installs the
   wheel). That means `setup.py`, the PEP 517 backend and its `backend-path`, hatch / pdm / poetry
   build hooks, and the local modules `setup.py` imports. Package code is scanned from the wheel.
   For sdist-only projects, the whole sdist is scanned.
4. **Calibration set (1,375):** ranks 1-1,200, plus every project in ranks 2,001-5,000 that is
   sdist-only (so `pip install` must run its build code) or whose wheel ships a `.pth` file. That
   came to 176 (160 sdist-only, 16 with a `.pth`), found by reading only each wheel's zip
   directory. Rules were tuned on this set until HIGH+ false positives were zero.
5. **Rules frozen** in commit `e07c4b5`.
6. **Held-out set (800):** ranks 1,201-2,000, scanned once with the frozen engine.

Scan dates: 2026-11-26. `scripts/bulk_scan.py` reproduces the run.

## Headline

| | Calibration (1,375) | Held-out (800) |
| --- | --- | --- |
| Naive, context-free signature pass (any scored signature, anywhere: comments, docstrings, tests, strings) | 111 (8.1%) | 53 (6.6%) |
| Naive + capability rules (any credential-file path or dynamic `exec`, any `setup.py` subprocess / network, any executable `.pth` line) | 320 (23.3%) | 128 (16.0%) |
| `pypi-audit` first pass / **frozen engine**, HIGH+ | 3 (0.22%) | **2 (0.25%)** |
| `pypi-audit` final (one post-freeze fix, see below), HIGH+ | **0** | 0 (no longer blind) |
| MEDIUM (reported, not failing CI) | 6 | 2 |
| Fetch errors | 1 (a 434 MB sdist-only project, above the cap) | 0 |

**Held-out result: 2 of 800 (0.25%) false positives at HIGH or worse with the frozen rules.**
Both were the same class, which calibration never saw: a **shell script shipped inside the
package as data** that pipes a well-known installer or helper script into a shell. One was a
dataset-download helper in a computer-vision library, piping a public ImageNet prep script into
`bash`. The other was a CI task template in an evaluation framework, piping the official `uv`
installer into `sh`. Nothing installs or runs these files automatically: a person has to run
them. After the held-out scan, `curl | sh` in a shipped shell script outside install / startup
context was changed from CRITICAL to **MEDIUM**. Pipe-to-shell in `setup.py`, in a build hook,
in a `.pth` or handed to `os.system` / `subprocess` from Python is unchanged. With that fix
the held-out set scans at 0 HIGH+, but that number is no longer blind. **The honest held-out
figure is 2 / 800.**

**The most-downloaded part of PyPI, as published today, is clean by every malicious-pattern
rule here.** That is the expected result, and it is what makes the scanner usable. A CRITICAL on
a package you have never heard of means something only if the packages you already depend on
don't trip it.

### The three calibration false positives (all fixed before the freeze)

- **A virtual-environment creator** writes a `.pth` file into the site-packages of the
  environment it is creating. The `.pth`-write rule now counts only writes that run on their
  own (install time, import time, startup). A write inside a function you call is INFO.
- **A Node.js environment manager** downloads, `chmod`s and runs binaries. The three legs sat
  hundreds of lines apart in a 1,600-line CLI. Its `setup.py` also imports the module, which
  had put the whole file in install context. The dropper rule now needs download, chmod and exec
  within 30 lines of each other. Modules that `setup.py` imports are install-time only for
  their **top level**, which is all that actually runs during the build.
- **A GPU compiler's test helper** `dup2`'d a temp file onto stderr to capture output. The
  reverse-shell rule now needs a socket connection, a `dup2` onto stdio, and a shell spawn in
  the same file.

One more fix came from the extended calibration set. A `.pth` file whose `import` line carried a
URL *inside a help string* matched the "network in a .pth" leg. URL literals no longer count;
real network calls (`urlopen`, `socket`, `requests`) still do. That file also copies another
package's files over at every interpreter start (a documented package-override shim). That is
now its own **MEDIUM** rule, `pth_fs_write`.

## How much of the top of PyPI runs code before you call it

| | Packages | Share of 1,375 |
| --- | --- | --- |
| Ships build-time code pip may run (setup.py / in-tree backend / build hook) | 635 | 46% |
| `setup.py` present | 607 | 44% |
| Non-trivial `setup.py` (more than 15 lines) | 529 | 38% |
| sdist only: **pip must run the build code** to install it | 165 | 12% |
| Build code spread across several files (`setup.py` imports local modules) | 79+ | |
| In-tree PEP 517 backend (`backend-path`) | 14 in the top 1,200 | |
| Ships a `.pth` file (sdist or wheel) | 27 | 2.0% |
| …with an executable `import` line | 24 | 1.7% |
| …of which in the **installed wheel** (runs at **every** interpreter start) | 20 | 1.5% |

Build backends among the top 1,200: setuptools via `pyproject.toml` (399), legacy `setup.py`
with no `[build-system]` (237), hatchling (234), flit (73), poetry (46), maturin (37), uv_build
(21), scikit-build-core (15), pdm (14).

### What build-time code actually does

In the 1,199 calibration packages scanned from the top 1,200, across their build-time files:

| Capability | Packages | |
| --- | --- | --- |
| Custom `cmdclass` (build / install command overrides) | 105 | Compiling extensions, generating files |
| Reads environment variables | 101 | Feature flags, compiler selection |
| Spawns a process | 55 | `make`, `cmake`, `git describe`, compilers |
| `exec()` | 45 | Almost always `exec(open('pkg/version.py').read())` |
| **Network I/O** | **6** | Fetching fonts, dictionaries, vendored libraries |

Network access at build time is rare (0.5%) but not zero. Unlike the top of crates.io, where
it was 0, a few popular sdists still download data during `setup.py`. pypi-audit reports these
at **MEDIUM** when the file does no checksum check, so they show up without failing CI.

### What `.pth` files do

`.pth` files are the least-known execution point in Python: any line starting with `import` is
`exec()`'d by `site.py` on every interpreter start, in every process, until you uninstall the
package. Among the 24 packages in the calibration set that have one:

| Kind | Packages | |
| --- | --- | --- |
| Namespace-package shims (`*-nspkg.pth`) | 6 | Generated by old setuptools |
| Monkeypatch at startup (debugger hijack, system cert store, tool patching, optional auto-import / auto-install) | 6 | Usually gated on an environment variable |
| Platform shims (DLL search-path registration, module redirectors, legacy aliases) | 5 | |
| Test fixtures inside an sdist (never installed) | 3 | |
| Coverage-in-subprocess bootstraps | 2 | |
| distutils shim (`distutils-precedence.pth`) | 1 | |
| Package-override shim (copies its files over another package at startup) | 1 | MEDIUM `pth_fs_write` |

None decodes a payload, execs a non-literal, spawns a process or touches the network. **A `.pth`
that does any of those is therefore a very strong signal**, and pypi-audit scores it CRITICAL.
Several of these lines `exec()` a *string literal* (to fit an `if` / `try` on one line). That is
allowed. `exec()` of anything computed is not.

## The noise: what looks dangerous but isn't

The naive signature pass flagged **111 of 1,375 (8.1%)**. With capability rules it flagged
**320 (23.3%)**. Every one was a false positive:

| Signal | Packages | Why it's noise |
| --- | --- | --- |
| TLS verification disabled (`verify=False`, `CERT_NONE`, `_create_unverified_context`) | 97 | HTTP clients and SDKs exposing it as an **option**. Only scored in install / startup code |
| Credential-file paths / dynamic `exec` | 191 | `~/.netrc` (requests), `~/.aws/credentials` (AWS SDKs), `~/.pypirc` (upload tools), version-file `exec` |
| `setup.py` runs a process or the network | 75 | Compilers, `git`, CMake, data downloads |
| Executable `.pth` lines | 24 | See above |
| Raw-IP URLs | 9 | Placeholder defaults, docstring examples, tests, all in runtime code |
| Exfil-host strings | 5 | webhook.site / Slack webhook URLs in docstring examples, config descriptions and test fixtures; a Telegram integration's API base with no hard-coded token |
| `curl … \| sh` | 3 | Install hints in error messages and help text, a CLI example piping `curl` into itself; one CLI hands its vendor's official installer to `bash -c` (see *Blind spots*) |
| Environment serialisation | 3 | `repr(environ)` in tests, `{environ}` in an error message, `'x' in str(os.environ)` in a `setup.py`, none with a network sink |
| rc-file / cron / Run-key / `.pth` writes | 4 | A commented registry example in a vendored debugger, a build tool's dev shell writing `.zshrc` into a temp dir, a vendored cloud-init installer, a venv creator |

The lesson is the same as for npm and crates.io: **these are capabilities, not attacks**. The
attack is a combination in a place that runs on its own: the environment walk + base64 + send
in a constructor, the `.ssh` read + DNS lookup at import, the `exec(b64decode(…))` in
`setup.py`, the decode-and-exec on a `.pth` line. Masking comments and docstrings, demoting
test trees, and modelling *when* each line runs removed all 111 signature hits without losing
a canary.

## Known PyPI incidents, and the shape each one has

Public, already-removed incidents. Each has an inert canary in `tests/fixtures/` that fires at
the expected severity (`python3 -m unittest`):

| Incident | Shape | Rule | Fires |
| --- | --- | --- | --- |
| ctx (2022) | env walk + base64 + GET to a Heroku app, in a constructor | `env_exfil` (combination) | CRITICAL |
| W4SP / "wasp" typosquats (2022-23) | `setup.py`: 260 columns of padding, then `__import__('builtins').exec(…b64decode…)`; or `exec(Fernet(…).decrypt(…))` | `obfuscated_exec`, `whitespace_hiding` + install time | CRITICAL |
| W4SP stage 2 | Discord `leveldb` + `dQw4w9WgXcQ:` + Chrome `Login Data` + literal webhook | `stealer`, `exfil_host` | HIGH |
| torchtriton (2022) | at import: hostname / user / `~/.ssh` / `.gitconfig` → hex → `gethostbyname(<data>.<id>.<domain>)` | `dns_exfil` + `credential_exfil` + import time | CRITICAL |
| ultralytics (2024) | download `xmrig` → `chmod 755` → run with `stratum+tcp://` | `dropper` + `miner` | CRITICAL |
| `.pth` persistence (2024) | `import os, base64; exec(base64.b64decode(…))` in a shipped `.pth` | `pth_payload` | CRITICAL |
| `.pth` dropper | `setup.py` install command writes a `.pth` into site-packages | `persistence_pth` + install time | CRITICAL |
| Crypto clippers | clipboard paste/copy loop + BTC / ETH address regexes | `clipper` | HIGH |

Others: a reverse shell in `setup.py`, `curl | bash` from `setup.py`, `exec(urlopen(…).read())`
at import, an in-tree PEP 517 backend that posts to webhook.site, a hatch build hook that reads
`~/.aws/credentials` and posts it to a raw IP, a module that `setup.py` imports doing an OAST
beacon at its top level, and a `.pth`-imported module beaconing at startup.

## Blind spots seen in the corpus

- One popular CLI builds `["bash", "-c", "curl -LsSf https://<vendor>/install.sh | bash"]` and
  returns it, so another function runs it. The line has no exec sink, so pypi-audit treats it as
  a string. Here it is the vendor's own installer, but the same shape with a hostile host would
  be missed. Cross-function data flow is out of scope for a line-level scanner.
- 48 of the calibration packages had an sdist over 8 MB next to a wheel. Their build code was
  not read (pip installs the wheel). Run `pypi_audit.py ./the.tar.gz` if you build from source.

## Takeaways

1. **`pip-audit` passing tells you nothing about malice.** It only covers what has already been
   reported. Scan new and changed dependencies for behaviour:
   `pypi_audit.py --requirements requirements.txt` on every lockfile change.
2. **46% of top packages ship build-time code, and 12% can only be installed by running it.**
   `pip install --only-binary :all:` removes the whole install-time context for packages with
   wheels. Use it where you can.
3. **`.pth` startup code is rare and boring in legitimate packages**: 20 installed ones in 1,375, all shims.
   Anything in a `.pth` that decodes, spawns, execs a computed string or opens a socket deserves
   immediate review. It runs in every Python process on the machine.
4. **Network at build time is a review trigger, not an alarm.** It happens (6 of 1,199), but
   rarely enough to read every case.
5. **Typosquats are the delivery mechanism.** W4SP, the clippers and torchtriton all relied on a
   name you'd install by mistake or by resolver precedence. pypi-audit doesn't score names. Check
   the spelling, and pin your index for internal names.

---

*Findings are pattern matches warranting human review, not verdicts. No package in the scanned
corpus is accused of anything. Report suspected malicious packages to PyPI
(security@pypi.org, or "Report project as malware" on the project page), not as unverified
public accusations.*
