#!/usr/bin/env python3
"""Measure oxi-ssl: the instruction-count regression gate, and timings set
beside OpenSSL's (docs/PERFORMANCE.md, docs/adr/0011).

Usage: python3 -I scripts/perf.py COMMAND [options]

  gate      Count each gated operation's instructions with callgrind and
            compare them with crates/oxi-ssl-bench/baseline.tsv. Fails when
            any operation takes more than 10% more instructions than its
            baseline. Options: --jobs N, --filter TEXT.
  record    Count and write the baseline. An operation whose count rises by
            more than 10% needs --note saying why (a security fix, a
            toolchain change). Options: --jobs N, --filter TEXT, --note TEXT.
  selftest  Plant a 15% slowdown in X25519 in a scratch worktree and check
            that the gate fails on it.
  compare   Time every operation in the default build, the x86-64-v3 build,
            and `openssl speed`, interleaved, pinned to one core, the minimum
            of --runs runs, by time on a CPU (compare.tsv) and by the wall
            clock with `openssl speed -elapsed` (compare-wall.tsv). Options:
            --seconds S, --runs N, --filter TEXT, --core C, --openssl PATH.
  tls       Time TLS handshakes over loopback TCP: each role's CPU time per
            handshake, oxi-ssl against `openssl s_server` and `s_time`.
            Options: --seconds S, --runs N, --openssl PATH.
  cli       Time command lines of the oxi-ssl and openssl binaries.
            Options: --runs N, --openssl PATH.
  ab        Time two harness builds against each other, A and B
            alternating: --base PATH --new PATH, --filter TEXT, --runs N.
  table     Print the markdown table of docs/PERFORMANCE.md from the results
            of compare, tls, and cli.

Results go to target/perf/ as tab-separated files, with the load average
taken beside each measurement. Callgrind's counts do not depend on load; the
wall-clock figures do, so read them with the load they carry.
"""

import argparse
import concurrent.futures
import os
import pathlib
import re
import resource
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = ROOT / "crates/oxi-ssl-bench/baseline.tsv"
OUT = ROOT / "target/perf"
NATIVE_FLAGS = "-C target-cpu=x86-64-v3"
NATIVE_DIR = ROOT / "target/x86-64-v3"
DEFAULT_OPENSSL = "/home/linuxbrew/.linuxbrew/Cellar/openssl@4/4.1.1/bin/openssl"
THRESHOLD = 1.10
# Where `openssl speed -mr` puts the first figure on each kind of line.
SPEED_OFFSET = {"F": 2, "F2": 2, "F4": 2, "F5": 2, "F7": 2, "F8": 1, "F9": 1}

# A prime search takes as long as the candidates it tries, so a one-second
# run of RSA key generation times the one or two keys it reaches on either
# side. These groups time at least this many seeded keys in the harness and
# give `openssl speed` this many seconds, about as many fresh keys again.
PRIME_SEARCH = {"speed rsa2048": (64, 4), "speed rsa3072": (48, 6), "speed rsa4096": (32, 12)}


def log(message):
    print(message, file=sys.stderr, flush=True)


def load():
    return float(pathlib.Path("/proc/loadavg").read_text().split()[0])


def build(native=False, packages=("oxi-ssl-bench",)):
    env = dict(os.environ)
    env.setdefault("CARGO_BUILD_JOBS", "4")
    command = ["cargo", "build", "--release", "-q"]
    for package in packages:
        command += ["-p", package]
    if native:
        env["RUSTFLAGS"] = (env.get("RUSTFLAGS", "") + " " + NATIVE_FLAGS).strip()
        command += ["--target-dir", str(NATIVE_DIR)]
    log(f"building {' '.join(packages)}{' for x86-64-v3' if native else ''}")
    subprocess.run(command, cwd=ROOT, env=env, check=True)
    return (NATIVE_DIR if native else ROOT / "target") / "release"


def operations(harness):
    out = subprocess.run([str(harness), "list"], capture_output=True, text=True, check=True)
    ops = []
    for line in out.stdout.splitlines():
        name, size, gate_calls, openssl = line.split("\t")
        ops.append({"name": name, "bytes": int(size), "gate": int(gate_calls), "openssl": openssl})
    return ops


def rustc_version():
    return subprocess.run(["rustc", "--version"], capture_output=True, text=True, check=True).stdout.strip()


# ---------------------------------------------------------------- the gate


def count(harness, op):
    """Instructions per call of `op`, counted by callgrind."""
    command = [
        "valgrind", "--tool=callgrind", "--callgrind-out-file=/dev/null",
        "--collect-atstart=no", "--toggle-collect=*bench_measured*",
        "--toggle-collect=*bench_excluded*",
        str(harness), "run", op["name"], str(op["gate"]),
    ]
    out = subprocess.run(command, capture_output=True, text=True)
    match = re.search(r"Collected : (\d+)", out.stderr)
    if out.returncode != 0 or not match:
        raise RuntimeError(f"{op['name']}: callgrind failed\n{out.stderr[-2000:]}")
    return int(match.group(1)) // op["gate"]


def count_all(harness, ops, jobs):
    gated = [op for op in ops if op["gate"]]
    counts = {}
    started = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        futures = {pool.submit(count, harness, op): op["name"] for op in gated}
        for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
            counts[futures[future]] = future.result()
            if done % 20 == 0 or done == len(gated):
                log(f"counted {done}/{len(gated)} in {time.monotonic() - started:.0f} s")
    return counts


def read_baseline(path=BASELINE):
    rows, header = {}, []
    if not path.exists():
        return rows, header
    for line in path.read_text().splitlines():
        if line.startswith("#"):
            header.append(line)
            continue
        name, instructions, note = (line.split("\t") + [""])[:3]
        rows[name] = (int(instructions), note)
    return rows, header


def write_baseline(rows, path=BASELINE):
    lines = [
        "# Instructions per call of each gated operation, counted by callgrind",
        "# (python3 -I scripts/perf.py record). The gate fails when a count rises",
        "# by more than 10%; the note says why a count was allowed to rise.",
        f"# {rustc_version()}; {subprocess.run(['valgrind', '--version'], capture_output=True, text=True).stdout.strip()}",
        "# operation\tinstructions\tnote",
    ]
    for name in sorted(rows):
        instructions, note = rows[name]
        lines.append(f"{name}\t{instructions}\t{note}".rstrip("\t"))
    path.write_text("\n".join(lines) + "\n")


def matches(op, filters):
    return not filters or any(text in op["name"] for text in filters)


def gate(args, harness=None, baseline_path=BASELINE):
    harness = harness or build() / "oxi-ssl-bench"
    ops = [op for op in operations(harness) if matches(op, args.filter)]
    baseline, header = read_baseline(baseline_path)
    recorded_with = next((line[2:] for line in header if line.startswith("# rustc")), "")
    if recorded_with and not recorded_with.startswith(rustc_version()):
        log(f"warning: the baseline was recorded with {recorded_with}; this is {rustc_version()}")
    counts = count_all(harness, ops, args.jobs)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "gate.tsv").write_text("".join(f"{name}\t{value}\n" for name, value in sorted(counts.items())))
    identical = sum(1 for name, value in counts.items() if name in baseline and baseline[name][0] == value)
    failures, faster, missing = [], [], []
    for name, instructions in sorted(counts.items()):
        if name not in baseline:
            missing.append(name)
            continue
        before = baseline[name][0]
        ratio = instructions / before
        if ratio > THRESHOLD:
            failures.append((name, before, instructions, ratio))
        elif ratio < 1 / THRESHOLD:
            faster.append((name, before, instructions, ratio))
    names = {op["name"] for op in ops if op["gate"]}
    stale = [name for name in baseline if name not in names and matches({"name": name}, args.filter)]
    for name, before, after, ratio in faster:
        print(f"faster  {name}: {before} -> {after} ({ratio:.3f}); record it to keep the gain")
    for name in missing:
        print(f"MISSING {name}: no baseline; run record --filter {name}")
    for name in stale:
        print(f"STALE   {name}: in the baseline but not in the harness; run record")
    for name, before, after, ratio in failures:
        print(f"SLOWER  {name}: {before} -> {after} instructions ({ratio:.3f})")
    print(f"gate: {len(counts)} operations, {identical} identical to the baseline, {len(failures)} slower "
          f"by more than {THRESHOLD - 1:.0%}, {len(missing)} missing, {len(stale)} stale, {len(faster)} faster")
    return 1 if failures or missing or stale else 0


def record(args):
    harness = build() / "oxi-ssl-bench"
    ops = [op for op in operations(harness) if matches(op, args.filter)]
    rows, _ = read_baseline()
    counts = count_all(harness, ops, args.jobs)
    rises = [name for name, value in counts.items()
             if name in rows and value > rows[name][0] * THRESHOLD]
    if rises and not args.note:
        for name in rises:
            print(f"{name}: {rows[name][0]} -> {counts[name]}")
        print("record: these counts rise by more than 10%; say why with --note")
        return 1
    names = {op["name"] for op in operations(harness) if op["gate"]}
    rows = {name: row for name, row in rows.items() if name in names}
    for name, value in counts.items():
        note = args.note if name in rises else (rows[name][1] if name in rows else "")
        rows[name] = (value, note)
    write_baseline(rows)
    print(f"record: {len(counts)} operations written to {BASELINE.relative_to(ROOT)}")
    return 0


# The plant: 15% more work in X25519 agreement, as a busy loop at the top of
# `diffie_hellman` whose length is set from the baseline.
PLANT_FILE = "crates/oxi-ssl-pkey/src/x25519.rs"
PLANT_ANCHOR = "    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<SharedSecret, Error> {\n"


def selftest(args):
    baseline, _ = read_baseline()
    target = "pkey/X25519/derive"
    if target not in baseline:
        print(f"selftest: {target} has no baseline")
        return 1
    # Each turn of the loop below runs four instructions.
    turns = int(baseline[target][0] * 0.15 / 4)
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="oxi-ssl-plant-", dir=ROOT / "target"))
    worktree = scratch / "tree"
    subprocess.run(["git", "worktree", "add", "-q", "--detach", str(worktree), "HEAD"], cwd=ROOT, check=True)
    try:
        path = worktree / PLANT_FILE
        text = path.read_text()
        if PLANT_ANCHOR not in text:
            print("selftest: the plant's anchor is gone from " + PLANT_FILE)
            return 1
        plant = ("        let mut spin = 0u64;\n"
                 f"        for turn in 0..{turns}u64 {{\n"
                 "            spin = core::hint::black_box(spin ^ turn);\n"
                 "        }\n")
        path.write_text(text.replace(PLANT_ANCHOR, PLANT_ANCHOR + plant, 1))
        env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target/plant"))
        env.setdefault("CARGO_BUILD_JOBS", "4")
        log(f"building the planted tree ({turns} extra turns in X25519)")
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "oxi-ssl-bench"],
                       cwd=worktree, env=env, check=True)
        harness = ROOT / "target/plant/release/oxi-ssl-bench"
        planted = argparse.Namespace(filter=[target], jobs=1)
        status = gate(planted, harness=harness)
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(worktree)], cwd=ROOT, check=True)
        shutil.rmtree(scratch, ignore_errors=True)
    if status == 0:
        print("selftest: FAILED, the gate passed a planted 15% slowdown")
        return 1
    print("selftest: OK, the gate failed on the planted 15% slowdown")
    return 0


# ------------------------------------------------------- wall-clock timing


COLUMNS = ("default", "native", "openssl")


class Results:
    """Every run's figure per operation and column, and the load average
    beside each. Writes the minimum and the spread (largest over smallest,
    less one) of each column."""

    def __init__(self):
        self.rows = {}

    def row(self, name, size=0):
        return self.rows.setdefault(name, {"bytes": size, "loads": [], **{c: [] for c in COLUMNS}})

    def add(self, name, column, value):
        if value is not None and value > 0:
            self.row(name)[column].append(value)

    def note_load(self, name):
        self.row(name)["loads"].append(load())

    def write(self, path):
        OUT.mkdir(parents=True, exist_ok=True)
        header = ["operation", "bytes"] + [f"{c}_ns" for c in COLUMNS] + [f"{c}_spread" for c in COLUMNS]
        lines = ["\t".join(header + ["load_min", "load_max"])]
        for name, row in self.rows.items():
            best = [f"{min(row[c]):.1f}" if row[c] else "-" for c in COLUMNS]
            spread = [f"{max(row[c]) / min(row[c]) - 1:.3f}" if row[c] else "-" for c in COLUMNS]
            loads = row["loads"] or [load()]
            lines.append("\t".join([name, str(row["bytes"])] + best + spread
                                   + [f"{min(loads):.1f}", f"{max(loads):.1f}"]))
        path.write_text("\n".join(lines) + "\n")


def pinned(core, command):
    return ["taskset", "-c", str(core)] + command


def openssl_speed(openssl, core, seconds, args, elapsed):
    """Runs `openssl speed`, timing by the wall clock with `elapsed` and by
    user CPU time without; returns {kind: [values]} from its -mr lines."""
    timing = ["-elapsed"] if elapsed else []
    command = pinned(core, [openssl, "speed"] + timing + ["-seconds", str(seconds), "-mr"] + args.split())
    out = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    figures = {}
    for line in out.stdout.splitlines():
        kind, _, rest = line[1:].partition(":")
        if line.startswith("+F") and kind in SPEED_OFFSET:
            figures[kind] = [float(v) for v in rest.split(":")[SPEED_OFFSET[kind]:] if v]
    return figures


def time_ours(harness, core, seconds, names, least=1):
    """Nanoseconds per call of each operation, {name: {"wall": ns, "cpu":
    ns}}: by the wall clock, as `openssl speed -elapsed` counts, and by the
    time the thread spent on a CPU, as `openssl speed` counts without it.
    Each operation runs for `seconds` and at least `least` calls."""
    calls = ["--calls", str(least)] if least > 1 else []
    command = pinned(core, [str(harness), "time", str(seconds)] + calls + names)
    out = subprocess.run(command, capture_output=True, text=True, check=True)
    figures = {}
    for line in out.stdout.splitlines():
        name, wall_ns, _, cpu_ns = line.split("\t")
        figures[name] = {"wall": float(wall_ns), "cpu": float(cpu_ns) if cpu_ns != "-" else None}
    return figures


def wall(command, stdin=subprocess.DEVNULL):
    start = time.perf_counter()
    subprocess.run(command, stdin=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    return time.perf_counter() - start


def big_files():
    OUT.mkdir(parents=True, exist_ok=True)
    big, empty = OUT / "big.bin", OUT / "empty.bin"
    if not big.exists() or big.stat().st_size != 64 << 20:
        big.write_bytes(os.urandom(64 << 20))
    empty.write_bytes(b"")
    return {"big": str(big), "empty": str(empty)}


def openssl_cli(openssl, core, spec, files):
    calls, heavy, light = (part.strip() for part in spec[len("cli"):].split("|"))
    heavy, light = heavy.format(**files).split(), light.format(**files).split()
    seconds = wall(pinned(core, [openssl] + heavy)) - wall(pinned(core, [openssl] + light))
    return max(seconds, 0.0) * 1e9 / int(calls)


def compare(args):
    default = build() / "oxi-ssl-bench"
    native = build(native=True) / "oxi-ssl-bench"
    ops = [op for op in operations(default) if matches(op, args.filter) and op["openssl"] != "tls"]
    files = big_files()
    groups = {}
    for op in ops:
        key = op["openssl"].split("=>")[0].strip() if op["openssl"].startswith("speed") else op["name"]
        groups.setdefault(key, []).append(op)
    # Two tables: time on a CPU, which leaves out waiting for one, and
    # wall-clock time, as `openssl speed -elapsed` counts.
    results = {"cpu": Results(), "wall": Results()}
    for table in results.values():
        for op in ops:
            table.row(op["name"], op["bytes"])

    for run in range(args.runs):
        for number, (key, members) in enumerate(groups.items(), 1):
            names = [op["name"] for op in members]
            least, speed_seconds = PRIME_SEARCH.get(key, (1, 0))
            for column, harness in (("default", default), ("native", native)):
                for name, figures in time_ours(harness, args.core, args.seconds, names, least).items():
                    for clock in ("cpu", "wall"):
                        results[clock].add(name, column, figures[clock])
            spec = members[0]["openssl"]
            if spec.startswith("speed"):
                for clock in ("cpu", "wall"):
                    figures = openssl_speed(args.openssl, args.core, max(1, round(args.seconds), speed_seconds),
                                            key[len("speed"):], clock == "wall")
                    for op in members:
                        kind, field = op["openssl"].split("=>")[1].strip().split(":")
                        values = figures.get(kind, [])
                        if int(field) < len(values) and values[int(field)] > 0:
                            rate = values[int(field)]
                            results[clock].add(op["name"], "openssl",
                                               (op["bytes"] if kind == "F" else 1) / rate * 1e9)
            elif spec.startswith("cli"):
                # A command line's own time on a CPU is not taken apart from
                # its wall time here; both tables carry the wall figure.
                ns = openssl_cli(args.openssl, args.core, spec, files)
                for clock in ("cpu", "wall"):
                    results[clock].add(names[0], "openssl", ns)
            for name in names:
                for table in results.values():
                    table.note_load(name)
            if number % 10 == 0:
                log(f"run {run + 1}/{args.runs}: {number}/{len(groups)} groups, load {load():.1f}")
    path = OUT / "compare.tsv"
    results["cpu"].write(path)
    results["wall"].write(OUT / "compare-wall.tsv")
    print(f"compare: {len(ops)} operations written to {path.relative_to(ROOT)}")
    return 0


def ab(args):
    """Times two harness builds against each other, alternating A and B."""
    harnesses = {"A": pathlib.Path(args.base), "B": pathlib.Path(args.new)}
    names = [op["name"] for op in operations(harnesses["A"]) if matches(op, args.filter)]
    runs = {name: {"A": [], "B": []} for name in names}
    loads = []
    for _ in range(args.runs):
        for side in ("A", "B"):
            for name, figures in time_ours(harnesses[side], args.core, args.seconds, names).items():
                runs[name][side].append(figures["cpu"] or figures["wall"])
        loads.append(load())
    print(f"A = {args.base}\nB = {args.new}\n{args.runs} alternating runs of {args.seconds} s per side, "
          f"core {args.core}, time on a CPU, load {min(loads):.1f} to {max(loads):.1f}")
    print("operation\tA min\tA median\tB min\tB median\tA/B by min\tA/B by median")
    for name in names:
        a, b = sorted(runs[name]["A"]), sorted(runs[name]["B"])
        print(f"{name}\t{human(a[0])}\t{human(a[len(a) // 2])}\t{human(b[0])}\t{human(b[len(b) // 2])}"
              f"\t{a[0] / b[0]:.2f}\t{a[len(a) // 2] / b[len(b) // 2]:.2f}")
    return 0


# ------------------------------------------------------------- TLS over TCP


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def cpu_seconds(pid):
    fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def start_server(command, ready, core, port=None):
    """Starts a server and waits up to 30 s until it prints `ready`, or,
    with `port`, until it accepts a connection there."""
    # The standard input stays open: `openssl s_server` shuts down when it
    # reads the end of its input.
    process = subprocess.Popen(pinned(core, command), stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    deadline = time.monotonic() + 30
    while port and time.monotonic() < deadline and process.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
        except OSError:
            time.sleep(0.05)
            continue
        threading.Thread(target=process.stdout.read, daemon=True).start()
        return process
    while not port and time.monotonic() < deadline:
        readable, _, _ = select.select([process.stdout], [], [], deadline - time.monotonic())
        line = process.stdout.readline() if readable else ""
        if not line:
            break
        if ready in line:
            # Drain the rest, so a full pipe never stalls the server.
            threading.Thread(target=process.stdout.read, daemon=True).start()
            return process
    process.kill()
    process.wait()
    raise RuntimeError(f"server did not start: {' '.join(command)}")


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def client_cpu(command, core, deadline):
    """Runs a client to completion; returns (its output, its user and
    system CPU seconds). The clients stop themselves after --seconds; one
    that runs past `deadline` seconds is killed and counts nothing."""
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    process = subprocess.Popen(pinned(core, command), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        out, _ = process.communicate(timeout=deadline)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        log(f"killed after {deadline} s: {' '.join(command)}")
        return "", 0.0
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return out, (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)


def s_time(openssl, config, port, seconds, verify):
    command = [openssl, "s_time", "-connect", f"127.0.0.1:{port}", "-new", "-time", str(round(seconds))]
    if config["version"] == "1.2":
        command += ["-tls1_2", "-cipher", config["suite"]]
    else:
        command += ["-tls1_3"]
    if verify:
        command += ["-CAfile", config["cert"], "-verify", "1"]
    return command


def s_time_count(out):
    match = re.search(r"(\d+) connections in [\d.]+ real seconds", out)
    return int(match.group(1)) if match else 0


def tls(args):
    harnesses = {"default": build() / "oxi-ssl-bench", "native": build(native=True) / "oxi-ssl-bench"}
    listing = subprocess.run([str(harnesses["default"]), "tls-configs"], capture_output=True, text=True, check=True)
    configs = []
    for line in listing.stdout.splitlines():
        name, version, group, cert, key, suite = line.split("\t")
        if matches({"name": name}, args.filter):
            configs.append({"name": name, "version": version, "group": group, "cert": cert, "key": key,
                            "suite": suite})
    server_core, client_core = args.core, args.client_core
    results = Results()

    def openssl_server(config, port):
        command = [args.openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", config["cert"],
                   "-key", config["key"], "-groups", config["group"], "-naccept", "1000000", "-quiet"]
        command += ["-tls1_2"] if config["version"] == "1.2" else ["-tls1_3"]
        return start_server(command, None, server_core, port)

    for run in range(args.runs):
        for config in configs:
            name = config["name"]
            # Server role: one driver, s_time, against each server.
            servers = [("default", lambda port, c=config: start_server(
                           [str(harnesses["default"]), "tls-server", c["name"], str(port)], "ready", server_core)),
                       ("native", lambda port, c=config: start_server(
                           [str(harnesses["native"]), "tls-server", c["name"], str(port)], "ready", server_core)),
                       ("openssl", lambda port, c=config: openssl_server(c, port))]
            for column, start in servers:
                port = free_port()
                server = start(port)
                try:
                    before = cpu_seconds(server.pid)
                    out, _ = client_cpu(s_time(args.openssl, config, port, args.seconds, False), client_core,
                                        args.seconds + 60)
                    used = cpu_seconds(server.pid) - before
                finally:
                    stop(server)
                handshakes = s_time_count(out)
                if handshakes:
                    results.add(f"tls/{name}/server", column, used / handshakes * 1e9)
            # Client role: each client against one server, openssl s_server.
            port = free_port()
            server = openssl_server(config, port)
            try:
                for column in ("default", "native"):
                    out, used = client_cpu([str(harnesses[column]), "tls-client", name, str(port),
                                            str(args.seconds)], client_core, args.seconds + 60)
                    handshakes = int(out.strip() or 0)
                    if handshakes:
                        results.add(f"tls/{name}/client", column, used / handshakes * 1e9)
                out, used = client_cpu(s_time(args.openssl, config, port, args.seconds, True), client_core,
                                       args.seconds + 60)
                handshakes = s_time_count(out)
                if handshakes:
                    results.add(f"tls/{name}/client", "openssl", used / handshakes * 1e9)
            finally:
                stop(server)
            for role in ("client", "server"):
                results.note_load(f"tls/{name}/{role}")
            log(f"run {run + 1}/{args.runs}: {name}, load {load():.1f}")
    path = OUT / "tls.tsv"
    results.write(path)
    print(f"tls: {len(results.rows)} rows written to {path.relative_to(ROOT)}")
    return 0


# ------------------------------------------------------------ command lines

KEYS = ROOT / "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys"

# Each row: a label, and the arguments both binaries take. `{big}` is a
# 64 MiB file, `{small}` a 64-byte one, `{null}` the null device.
COMMANDS = [
    ("rand -hex 32", "rand -hex 32"),
    ("dgst -sha256, 64 bytes", "dgst -sha256 {small}"),
    ("dgst -sha256, 64 MiB", "dgst -sha256 {big}"),
    ("dgst -sha3-256, 64 MiB", "dgst -sha3-256 {big}"),
    ("enc -aes-256-cbc -pbkdf2, 64 MiB", "enc -aes-256-cbc -pbkdf2 -pass pass:benchmark -in {big} -out {null}"),
    ("enc -chacha20 -pbkdf2, 64 MiB", "enc -chacha20 -pbkdf2 -pass pass:benchmark -in {big} -out {null}"),
    ("genpkey Ed25519", "genpkey -algorithm ED25519 -out {null}"),
    ("genpkey EC P-256", "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out {null}"),
    ("genpkey ML-DSA-65", "genpkey -algorithm ML-DSA-65 -out {null}"),
    ("genpkey ML-KEM-768", "genpkey -algorithm ML-KEM-768 -out {null}"),
    ("genpkey SLH-DSA-SHA2-128f", "genpkey -algorithm SLH-DSA-SHA2-128f -out {null}"),
    ("genpkey RSA-2048", "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out {null}"),
    ("genpkey RSA-3072", "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out {null}"),
    ("pkey -pubout ML-DSA-65", "pkey -in {keys}/ML-DSA-65/priv.pem -pubout -out {null}"),
    ("pkeyutl -sign Ed25519", "pkeyutl -sign -rawin -inkey {keys}/ED25519/priv.pem -in {small} -out {null}"),
    ("pkeyutl -sign ML-DSA-65", "pkeyutl -sign -rawin -inkey {keys}/ML-DSA-65/priv.pem -in {small} -out {null}"),
    ("pkeyutl -sign SLH-DSA-SHA2-128s", "pkeyutl -sign -rawin -inkey {keys}/SLH-DSA-SHA2-128s/priv.pem -in {small} -out {null}"),
    ("dgst -sha256 -sign RSA-2048", "dgst -sha256 -sign {keys}/RSA-2048/priv.pem -out {null} {small}"),
    ("pkeyutl -sign P-256", "pkeyutl -sign -rawin -digest sha256 -inkey {keys}/P-256/priv.pem -in {small} -out {null}"),
]


def cli(args):
    binaries = {
        "default": build(packages=("oxi-ssl-cli",)) / "oxi-ssl",
        "native": build(native=True, packages=("oxi-ssl-cli",)) / "oxi-ssl",
        "openssl": pathlib.Path(args.openssl),
    }
    files = big_files()
    small = OUT / "small.bin"
    small.write_bytes(bytes(range(64)))
    files.update(small=str(small), null=os.devnull, keys=str(KEYS))
    results = Results()
    for run in range(args.runs):
        for label, template in COMMANDS:
            arguments = template.format(**files).split()
            for column, binary in binaries.items():
                try:
                    results.add(f"cli/{label}", column, wall(pinned(args.core, [str(binary)] + arguments)) * 1e9)
                except subprocess.CalledProcessError:
                    log(f"failed: {column} {label}")
            results.note_load(f"cli/{label}")
        log(f"run {run + 1}/{args.runs}, load {load():.1f}")
    path = OUT / "cli.tsv"
    results.write(path)
    print(f"cli: {len(COMMANDS)} rows written to {path.relative_to(ROOT)}")
    return 0


# -------------------------------------------------------------------- table


def human(ns):
    if ns >= 1e9:
        return f"{ns / 1e9:.2f} s"
    if ns >= 1e6:
        return f"{ns / 1e6:.2f} ms"
    if ns >= 1e3:
        return f"{ns / 1e3:.1f} µs"
    return f"{ns:.0f} ns"


def throughput(size, ns):
    return f"{size / ns * 1e9 / 1e6:,.0f} MB/s"


# What limits each family where OpenSSL is faster, as docs/PERFORMANCE.md
# names it: the first pattern that matches an operation wins.
LIMITS = [
    (r"^tls-record/ChaCha.*/receive", "ChaCha20, receive"),
    (r"^tls-record/AES.*/receive", "AES-NI, receive"),
    (r"^(digest/(SHA1|SHA2-224|SHA2-256|SHA2-256-192|MD5-SHA1)/|mac/HMAC-(SHA1|SHA2-256)/"
     r"|kdf/(PBKDF2|HKDF|SSKDF|X963KDF|X942KDF|TLS1-PRF|KBKDF|SSHKDF)|sig/SLH-DSA-SHA2)", "SHA-NI"),
    (r"^(digest/SHA2-(384|512)|mac/HMAC-SHA2-(384|512)/)", "SHA-512"),
    (r"^(aead/AES|cipher/AES|mac/CMAC|tls-record/AES)", "AES-NI"),
    (r"^(aead/ChaCha|cipher/ChaCha20|tls-record/ChaCha|mac/POLY1305)", "ChaCha20"),
    (r"^cipher/DES-EDE3", "Triple DES"),
    (r"^(sig/RSA|pkey/RSA|pkey/DH|tls/.*RSA.*/server)", "bignum"),
    (r"(ECDSA-P-256|ECDH-P-256)", "P-256"),
    (r"X25519/", "X25519"),
    (r"(Ed448|X448)", "curve448"),
    (r"RIPEMD", "RIPEMD-160"),
    (r"(SHA3|SHAKE|KECCAK|KMAC|SLH-DSA-SHAKE)", "Keccak"),
    (r"^cli/(dgst -sha256, 64 MiB|pkeyutl -sign SLH)", "SHA-NI"),
    (r"^cli/enc -aes", "AES-NI"),
    (r"^cli/enc -chacha20", "ChaCha20"),
    (r"^cli/genpkey RSA", "bignum"),
]

# Rows a person or a service feels directly (ADR 0011); the rest are parts
# of them, such as the 64-byte digests inside a handshake.
FELT = r"^(tls/|tls-record/|sig/|pkey/|kem/|cipher/|aead/.*/(1024|16384)$|digest/.*/16384$|mac/.*/16384$|kdf/(PBKDF2|SCRYPT|ARGON2ID/m65536)|cli/)"


def noticeable(name, default, openssl):
    """Whether a person or a service would notice the gap (ADR 0011)."""
    if openssl is None or default is None:
        return "-"
    if not re.search(FELT, name):
        return "part"
    ratio = default / openssl
    if name.startswith("cli/"):
        return "yes" if ratio > 1.5 and default - openssl >= 0.1e9 else "no"
    return "yes" if ratio > 1.5 else "no"


def table(args):
    """Prints the per-operation table: the minimum of the runs in each
    column, OpenSSL's time over ours as `x`, whether the gap is felt, and
    what limits it."""
    rows = []
    for name in ("compare.tsv", "tls.tsv", "cli.tsv"):
        path = OUT / name
        if path.exists():
            rows += [line.split("\t") for line in path.read_text().splitlines()[1:]]
    print("| Operation | Default | x86-64-v3 | OpenSSL 4.1.1 | Ours / OpenSSL | Noticeable | Limit | Load |")
    print("|---|---|---|---|---|---|---|---|")
    for name, size, default, native, openssl, _, _, _, load_min, load_max in rows:
        size = int(size)
        values = [None if value == "-" else float(value) for value in (default, native, openssl)]

        def cell(ns):
            if ns is None:
                return "-"
            return throughput(size, ns) if size else human(ns)

        ratio = f"{values[0] / values[2]:.2f}" if values[0] and values[2] else "-"
        felt = noticeable(name, values[0], values[2])
        limit = next((label for pattern, label in LIMITS if re.search(pattern, name)), "")
        if values[0] and values[2] and values[0] <= values[2] * 1.1:
            limit = ""
        print(f"| {name} | {cell(values[0])} | {cell(values[1])} | {cell(values[2])} | {ratio} | {felt} "
              f"| {limit} | {load_min}–{load_max} |")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("gate", "record"):
        command = sub.add_parser(name)
        command.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
        command.add_argument("--filter", action="append", default=[])
        if name == "record":
            command.add_argument("--note", default="")
    sub.add_parser("selftest")
    for name in ("compare", "tls", "cli"):
        command = sub.add_parser(name)
        command.add_argument("--runs", type=int, default=3 if name != "cli" else 10)
        command.add_argument("--seconds", type=float, default=1.0 if name == "compare" else 3.0)
        command.add_argument("--core", type=int, default=13)
        command.add_argument("--client-core", type=int, default=11)
        command.add_argument("--filter", action="append", default=[])
        command.add_argument("--openssl", default=os.environ.get("OPENSSL", DEFAULT_OPENSSL))
    command = sub.add_parser("ab")
    command.add_argument("--base", required=True)
    command.add_argument("--new", required=True)
    command.add_argument("--runs", type=int, default=7)
    command.add_argument("--seconds", type=float, default=1.0)
    command.add_argument("--core", type=int, default=13)
    command.add_argument("--filter", action="append", default=[])
    sub.add_parser("table")
    args = parser.parse_args()
    handlers = {"gate": gate, "record": record, "selftest": selftest, "compare": compare,
                "tls": tls, "cli": cli, "ab": ab, "table": table}
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
