#!/usr/bin/env python3
"""Which fuzz targets reach each parser (docs/research/fuzz-coverage.md).

Replays each target's seed files, the seeds it makes itself, its committed
corpus, and the corpus of any run folders given through the coverage build
scripts/fuzz.sh makes, counts the calls of every function from the raw
profiles, and prints the table of scripts/fuzz-parsers.tsv: each parser with
the targets that called it. A target with no input to replay reaches
nothing, and says so.

    scripts/fuzz-reach.py [--runs DIR]... [--keep DIR] [target...]

--runs names a folder of `fuzz.sh <target> ... --out DIR/<target>` runs,
whose DIR/<target>/corpus/ joins the replay. --keep writes each target's
calls there as <target>.fn and reads the ones it finds there for targets not
named, so one target's table can be redone alone. Needs llvm-tools
(rustup component add llvm-tools) and llvm-cxxfilt or rustfilt, and runs on
Linux, as the fuzzer does.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target/fuzz/release/oxi-ssl-fuzz")
IGNORE = r"(/rustc/|/\.cargo/|crates/oxi-ssl-fuzz/)"


def llvm_tool(name):
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    host = next(
        line.split(": ", 1)[1]
        for line in subprocess.check_output(["rustc", "-vV"], text=True).splitlines()
        if line.startswith("host: ")
    )
    path = os.path.join(sysroot, "lib/rustlib", host, "bin", name)
    if not os.access(path, os.X_OK):
        sys.exit(f"needs {name}: rustup component add llvm-tools")
    return path


def demangler():
    for tool in ("llvm-cxxfilt", "rustfilt"):
        if shutil.which(tool):
            return tool
    sys.exit("needs llvm-cxxfilt or rustfilt to read function names")


def calls(target, runs, work, profdata, cov, demangle):
    """The functions the target's replay calls: (file, name) -> calls."""
    generated = os.path.join(work, "generated")
    files = subprocess.check_output(
        [BIN, "seeds", target, "--generated", generated], text=True
    ).splitlines()
    for run in runs:
        corpus = os.path.join(run, target, "corpus")
        if os.path.isdir(corpus):
            files += [os.path.join(corpus, name) for name in sorted(os.listdir(corpus))]
    if not files:
        return []
    env = dict(os.environ, LLVM_PROFILE_FILE=os.path.join(work, "replay-%p.profraw"))
    for start in range(0, len(files), 400):
        subprocess.run(
            [BIN, "replay", target, *files[start : start + 400]],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    raws = [os.path.join(work, name) for name in os.listdir(work) if name.endswith(".profraw")]
    if not raws:
        return []
    merged = os.path.join(work, "merged.profdata")
    subprocess.run([profdata, "merge", "-sparse", *raws, "-o", merged], check=True)
    for raw in raws:
        os.remove(raw)
    lcov = subprocess.check_output(
        [cov, "export", "-format=lcov", BIN, f"-instr-profile={merged}",
         f"-ignore-filename-regex={IGNORE}"],
        text=True,
    )
    counts, current, file_of = {}, None, {}
    for line in lcov.splitlines():
        if line.startswith("SF:"):
            current = os.path.relpath(line[3:], ROOT)
        elif line.startswith("FN:"):
            file_of[line.split(",", 1)[1]] = current
        elif line.startswith("FNDA:"):
            count, name = line[5:].split(",", 1)
            if int(count):
                key = (file_of.get(name, current), name)
                counts[key] = counts.get(key, 0) + int(count)
    names = list({name for _, name in counts})
    readable = subprocess.run(
        [demangle], input="\n".join(names), capture_output=True, text=True, check=True
    ).stdout.splitlines()
    plain = dict(zip(names, readable))
    return [(file, plain[name], count) for (file, name), count in counts.items()]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", action="append", default=[])
    parser.add_argument("--keep")
    parser.add_argument("targets", nargs="*")
    options = parser.parse_args()
    # The fuzzer is instrumented too: its own profiles go here, not into
    # the working directory.
    os.environ["LLVM_PROFILE_FILE"] = os.path.join(ROOT, "target/fuzz/reach-%p.profraw")
    subprocess.run([os.path.join(ROOT, "scripts/fuzz.sh"), "list"], check=True,
                   stdout=subprocess.DEVNULL)
    targets = options.targets or [
        line.split()[0] for line in subprocess.check_output([BIN, "list"], text=True).splitlines()
    ]
    profdata, cov, demangle = llvm_tool("llvm-profdata"), llvm_tool("llvm-cov"), demangler()
    found = {}
    if options.keep:
        os.makedirs(options.keep, exist_ok=True)
        for name in os.listdir(options.keep):
            if name.endswith(".fn"):
                with open(os.path.join(options.keep, name)) as kept:
                    found[name[:-3]] = [
                        (file, function, int(count))
                        for file, count, function in (
                            row.rstrip("\n").split("\t", 2) for row in kept
                        )
                    ]
    for target in targets:
        with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, "target/fuzz")) as work:
            found[target] = calls(target, options.runs, work, profdata, cov, demangle)
        if found[target]:
            print(f"{target}: {len(found[target])} functions called", file=sys.stderr)
        else:
            print(f"{target}: no inputs replayed, so it reaches nothing", file=sys.stderr)
        if options.keep:
            with open(os.path.join(options.keep, f"{target}.fn"), "w") as kept:
                for file, function, count in sorted(found[target]):
                    kept.write(f"{file}\t{count}\t{function}\n")
    print("| Crate | Parser | Input | Targets that call it (calls) |")
    print("|---|---|---|---|")
    with open(os.path.join(ROOT, "scripts/fuzz-parsers.tsv")) as table:
        for row in table:
            if not row.strip() or row.startswith("#"):
                continue
            crate, label, path, needle, source = row.rstrip("\n").split("\t")
            hits = sorted(
                (
                    (sum(c for f, n, c in functions if f == path and needle in n), target)
                    for target, functions in found.items()
                ),
                reverse=True,
            )
            cell = ", ".join(f"`{t}` ({c:,})" for c, t in hits if c) or "none"
            print(f"| {crate} | {label} | {source} | {cell} |")
    build = os.path.join(ROOT, "target/fuzz")
    for name in os.listdir(build):
        if name.startswith("reach-") and name.endswith(".profraw"):
            os.remove(os.path.join(build, name))


if __name__ == "__main__":
    main()
