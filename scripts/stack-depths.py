#!/usr/bin/env python3
"""How deep each operation under a stack wipe writes, against its wipe.

The residue test's ignored `stack_depths` (crates/oxi-ssl-conformance/
tests/residue.rs) runs every depth case in a child that paints its stack,
and prints how deep the operation wrote and where its wipe's zeros lie, in
bytes below the paint's top. With the wipes in place the operation's own
depth is hidden under the zeros, so this script also runs it on a copy of
the tree whose stack wipes are emptied, as docs/research/residue.md's wipe
removal does. For each build it prints a table: each case's wipe, how deep
the operation writes below the top of its wipe with the wipes emptied, and
how much of the wipe that leaves.

    python3 -I scripts/stack-depths.py [--scratch DIR] [BUILD ...]

BUILD is `release`, `test` (cargo test's build), or `v3` (cargo test's
build for x86-64-v3); all three by default. The copy is made under
DIR, ~/.cache/oxi-ssl-stack-depths by default, with its own target
directory. Linux only, as the residue test is.
"""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Each file with a stack wipe, and the two lines that write it.
WIPES = {
    "crates/oxi-ssl-pkey/src/stack.rs": "WORDS",
    "crates/oxi-ssl-hash/src/stack.rs": "WORDS",
    "crates/oxi-ssl-symm/src/stack.rs": "WORDS",
    "crates/oxi-ssl-pkcs/src/pkcs12/scheme.rs": "STACK_WORDS",
    "crates/oxi-ssl-tls/src/tls12/cbc.rs": "STACK_WORDS",
}

BUILDS = {
    "release": (["--release"], {}),
    "test": ([], {}),
    "v3": ([], {"RUSTFLAGS": "-C target-cpu=x86-64-v3"}),
}


def emptied_copy(scratch):
    """A copy of the files git tracks, as the working tree holds them, with
    every stack wipe emptied."""
    tree = scratch / "tree"
    if tree.exists():
        shutil.rmtree(tree)
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    for name in listed.decode().split("\0"):
        source = ROOT / name
        if name and (source.is_file() or source.is_symlink()):
            copy = tree / name
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, copy, follow_symlinks=False)
    for relative, words in WIPES.items():
        path = tree / relative
        text = path.read_text()
        wipe = f"    let mut stack = [0u64; {words}];\n    stack.zeroize();\n"
        if text.count(wipe) != 1:
            sys.exit(f"{relative}: the wipe is not where this script looks for it")
        path.write_text(text.replace(wipe, "", 1))
    return tree


def measure(tree, build, target):
    """Each case's (wipe, deepest, band top, band bottom) in `tree`."""
    args, env = BUILDS[build]
    env = {**os.environ, **env, "CARGO_TARGET_DIR": str(target)}
    command = [
        "cargo", "test", *args, "-p", "oxi-ssl-conformance", "--test", "residue",
        "stack_depths", "--", "--ignored", "--nocapture", "--test-threads=1",
    ]
    print(f"== {build}: {tree}", file=sys.stderr, flush=True)
    # A build and run take minutes; an hour means something hangs.
    run = subprocess.run(command, cwd=tree, env=env, capture_output=True, text=True,
                         check=False, timeout=3600)
    if run.returncode != 0:
        sys.exit(f"{' '.join(command)} in {tree} failed:\n{run.stdout}\n{run.stderr}")
    if "SKIP stack depth" in run.stderr:
        sys.exit("the kernel refused to let the test read the child's memory")
    cases = {}
    for line in run.stdout.splitlines():
        fields = line.split("\t")
        if fields[0] != "stack depth":
            continue
        name, wipe, deepest, top, bottom = fields[1:]
        number = lambda field: None if field == "-" else int(field)
        cases[name] = (int(wipe), int(deepest), number(top), number(bottom))
    if not cases:
        sys.exit(f"no measurements from {tree}")
    return cases


def table(build, wiped, emptied):
    print(f"\n### {build}\n")
    print("| Operation | Wipe | Written below the wipe's top, wipes emptied | Left of the wipe |")
    print("| --- | ---: | ---: | ---: |")
    for name, (wipe, _, _, bottom) in wiped.items():
        if wipe == 0:
            continue
        deepest = emptied[name][1]
        if bottom is None:
            print(f"| {name} | {wipe} | {deepest} from the paint's top | no wipe found |")
            continue
        # The wipe's zeros end at `bottom` and start `wipe` bytes above.
        depth = deepest - (bottom - wipe)
        print(f"| {name} | {wipe} | {depth} | {wipe - depth} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--scratch", type=pathlib.Path,
                        default=pathlib.Path.home() / ".cache" / "oxi-ssl-stack-depths")
    parser.add_argument("builds", nargs="*", default=list(BUILDS), choices=list(BUILDS))
    options = parser.parse_args()
    options.scratch.mkdir(parents=True, exist_ok=True)
    tree = emptied_copy(options.scratch)
    for build in options.builds:
        # RUSTFLAGS differ for v3, so it builds in its own target directory.
        suffix = "/v3" if build == "v3" else ""
        wiped = measure(ROOT, build, pathlib.Path(f"{ROOT / 'target'}{suffix}"))
        emptied = measure(tree, build, pathlib.Path(f"{tree / 'target'}{suffix}"))
        table(build, wiped, emptied)


if __name__ == "__main__":
    main()
