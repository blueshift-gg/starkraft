#!/usr/bin/env python3
"""Mutation testing of the on-chain programs (see README "Checks").

The Mollusk tests load `target/deploy/*.so`, so every mutant needs its own
sBPF build, which `cargo mutants` cannot do. This driver takes the mutant list
(and diffs) from `cargo mutants --list` (honouring `.cargo/mutants.toml`) and
runs each mutant in one of `--jobs` private copies of the tree: apply the
diff, rebuild the affected program(s) with `cargo-build-sbf`, run the tests,
restore the file. Outcomes go to `<out>/{caught,missed,unviable,timeout}.txt`
(as cargo-mutants writes them), with the test log of every missed mutant.

Every job proves (the program tests use the streaming prover) and builds
with cargo-build-sbf, so this is meant for a many-core machine; cap the
load with CARGO_BUILD_JOBS, RAYON_NUM_THREADS and RUST_TEST_THREADS.

    scripts/mutants-programs.py [--jobs 8] [--out mutants-programs.out] \\
        [--package starkraft-verifier --package starkraft-registry ...]
"""

import argparse
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Tests run for each package's mutants. The interface crate is compiled into
# both programs. `buffered_verification_key` proves four key proofs and adds
# nothing the registry tests (buffered key sessions) do not cover.
PROGRAM_TESTS = ["-p", "starkraft-verifier", "--test", "adversarial", "--test", "substitution", "--test", "mollusk", "--test", "buffered"]
PROGRAM_SKIP = ["--skip", "buffered_verification_key"]
REGISTRY_TESTS = ["-p", "starkraft-registry", "--test", "register", "--test", "substitution"]
# Host-side checks of the interface's layout helpers (chunk table, ranges).
INTERFACE_TESTS = ["-p", "starkraft-verifier-interface", "--test", "helpers", "--test", "layout"]
PACKAGES = {
    "starkraft-verifier": {"sbf": ["program"], "tests": [(PROGRAM_TESTS, PROGRAM_SKIP)]},
    "starkraft-registry": {"sbf": ["registry"], "tests": [(REGISTRY_TESTS, [])]},
    "starkraft-verifier-interface": {
        "sbf": ["program", "registry"],
        "tests": [(INTERFACE_TESTS, []), (PROGRAM_TESTS, PROGRAM_SKIP), (REGISTRY_TESTS, [])],
    },
}


def run(cmd, cwd, timeout=None, log=None):
    env = dict(os.environ, CARGO_TERM_COLOR="never")
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        out = p.stdout.decode(errors="replace")
        code = p.returncode
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode(errors="replace") + "\n[timeout]\n"
        code = None
    if log is not None:
        with open(log, "a") as f:
            f.write(f"$ {' '.join(cmd)}\n{out}\n")
    return code, out


def sbf(work, dirs, log):
    for d in dirs:
        code, _ = run(["cargo-build-sbf", "--manifest-path", f"{d}/Cargo.toml"], work, timeout=1800, log=log)
        if code != 0:
            return False
    return True


def tests(work, spec, timeout, log):
    for args, extra in spec["tests"]:
        code, _ = run(["cargo", "test", "--profile", "mutants", *args, "--", *extra], work, timeout=timeout, log=log)
        if code is None:
            return "timeout"
        if code != 0:
            return "caught"
    return "missed"


def apply(work, m):
    """Applies a mutant's diff; returns the original file contents."""
    path = os.path.join(work, m["file"])
    with open(path) as f:
        orig = f.read()
    lines = m["diff"].splitlines(keepends=True)
    diff = f"--- {m['file']}\n+++ {m['file']}\n" + "".join(lines[2:])
    p = subprocess.run(["patch", "-p0", "--quiet", "--no-backup-if-mismatch"], cwd=work, input=diff.encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if p.returncode != 0:
        raise RuntimeError(f"patch failed for {m['name']}: {p.stdout.decode()}")
    return path, orig


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--out", default=os.path.join(ROOT, "mutants-programs.out"))
    ap.add_argument("--package", action="append", choices=sorted(PACKAGES))
    ap.add_argument("--timeout", type=int, default=900, help="seconds per test command")
    ap.add_argument("--re", help="only mutants whose name matches")
    a = ap.parse_args()
    pkgs = a.package or ["starkraft-verifier", "starkraft-registry"]

    os.makedirs(a.out, exist_ok=True)
    mutants = []
    for pkg in pkgs:
        listing = subprocess.run(["cargo", "mutants", "--list", "--json", "--diff", "-p", pkg] + (["--re", a.re] if a.re else []), cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout
        for m in json.loads(listing):
            m["pkg"] = pkg
            mutants.append(m)
    print(f"{len(mutants)} mutants in {', '.join(pkgs)}", flush=True)

    # Private copies of the tree, each with a baseline build.
    works = []
    for i in range(a.jobs):
        w = os.path.join(a.out, f"work-{i}")
        os.makedirs(w, exist_ok=True)
        subprocess.run(["rsync", "-a", "--delete", "--exclude", "target/", "--exclude", ".git/", "--exclude", "node_modules/",
                        "--exclude", os.path.relpath(a.out, ROOT) + "/", "--exclude", "mutants.out*/", ROOT + "/", w + "/"], check=True)
        works.append(w)

    failed = []

    def baseline(w):
        log = os.path.join(w, "baseline.log")
        if not sbf(w, ["program", "registry"], log):
            failed.append(f"baseline sBPF build failed in {w} (see {log})")
            return
        for pkg in pkgs:
            r = tests(w, PACKAGES[pkg], 3 * a.timeout, log)
            if r != "missed":
                failed.append(f"baseline tests failed ({r}) in {w} (see {log})")
                return

    t0 = time.time()
    # The first build also installs the platform tools: not concurrently.
    baseline(works[0])
    ths = [threading.Thread(target=baseline, args=(w,)) for w in works[1:]]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    if failed:
        sys.exit("\n".join(failed))
    print(f"baselines ok in {time.time() - t0:.0f}s", flush=True)

    q = queue.Queue()
    for m in mutants:
        q.put(m)
    results = {k: [] for k in ["caught", "missed", "unviable", "timeout"]}
    lock = threading.Lock()
    os.makedirs(os.path.join(a.out, "log"), exist_ok=True)

    def worker(w):
        while True:
            try:
                m = q.get_nowait()
            except queue.Empty:
                return
            spec = PACKAGES[m["pkg"]]
            log = os.path.join(a.out, "log", m["name"].replace("/", "__").replace(" ", "_")[:200] + ".log")
            if os.path.exists(log):
                os.remove(log)
            path, orig = apply(w, m)
            t = time.time()
            try:
                outcome = tests(w, spec, a.timeout, log) if sbf(w, spec["sbf"], log) else "unviable"
            finally:
                with open(path, "w") as f:
                    f.write(orig)
            with lock:
                results[outcome].append(m["name"])
                print(f"{outcome.upper():<9}{m['name']} in {time.time() - t:.0f}s", flush=True)
            if outcome != "missed":
                os.remove(log)

    ths = [threading.Thread(target=worker, args=(w,)) for w in works]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    for k, v in results.items():
        with open(os.path.join(a.out, f"{k}.txt"), "w") as f:
            f.writelines(n + "\n" for n in sorted(v))
    print(f"{len(mutants)} mutants tested in {(time.time() - t0) / 60:.0f}m: "
          + ", ".join(f"{len(v)} {k}" for k, v in results.items()), flush=True)
    for w in works:
        shutil.rmtree(w, ignore_errors=True)


if __name__ == "__main__":
    main()
