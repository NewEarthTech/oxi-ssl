#!/usr/bin/env python3
"""The self-test of the constant-time scanner, scripts/ct-taint.py.

    ct-selftest.py [--scanner PATH] [PROBE...]
    ct-selftest.py --mutants
    ct-selftest.py --mutant NAME OUT
    ct-selftest.py --list-mutants [--gate]

Builds the optimized LLVM IR of crates/oxi-ssl-ct-probes for riscv64 and
x86_64, as scripts/ct-check.sh builds a scanned crate, beside that of
crates/oxi-ssl-ct-outside, which the probes call into, and scans each probe
on its own, plain and with --strict-calls, with scope src/lib.rs of the
probe crate. Each probe's `ct-selftest:` line, described in the crate's
documentation, says what the scan must report; the fixtures in
scripts/ct-selftest/ are hand-written IR for what Rust code cannot produce,
each with the same line in a comment. Prints one row per probe and the runs
that differ, and exits 1 if any does. --scanner scans with another copy of
the scanner, such as an older one; PROBE names limit the run.

Each mutant of the scanner (MUTANTS) deletes one of its checks or one way it
follows a secret. --mutants runs the self-test on each and exits 1 if any
passes it; --mutant writes one to OUT; --list-mutants names them, or with
--gate only those the coverage gate's plants must catch
(scripts/ct-coverage.sh --mutants), the review's of 2026-12-05.
"""

import concurrent.futures
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRATE = 'oxi-ssl-ct-probes'
OUTSIDE = 'oxi-ssl-ct-outside'
SCOPE = CRATE + '/src/lib.rs'
SOURCE = os.path.join(ROOT, 'crates', CRATE, 'src', 'lib.rs')
FIXTURES = os.path.join(ROOT, 'scripts', 'ct-selftest')
TARGETS = ('riscv64gc-unknown-linux-gnu', 'x86_64-unknown-linux-gnu')
MODES = ('plain', 'strict')
QUALIFIERS = {'plain', 'strict', 'riscv64', 'x86_64'}
SPEC = re.compile(r'ct-selftest:\s*(\S+)((?:\s+--[\w-]+\s+\S+)*)\s*=>\s*(.*)$')
FINDING = re.compile(r'^  \S+:\d+ in .*?: (.*)$')
LISTED = re.compile(r'^    (.*) x\d+: (.*)$')

CONDITION = """                if secret(condition):
                    flag("""
# (name, the gate's plants must catch it, the text of ct-taint.py it
# replaces, the replacement)
MUTANTS = (
    ('br', True, CONDITION, CONDITION.replace('condition):', "condition) and kind != 'branch':")),
    ('select', True, CONDITION, CONDITION.replace('condition):', "condition) and kind != 'select':")),
    ('switch', True, CONDITION, CONDITION.replace('condition):', "condition) and kind != 'switch':")),
    ('divide', True, "flag(inst, 'division by or of a secret')", 'pass'),
    ('intrinsic', True, "ops.flag(inst, '%s of a secret' % name.rsplit('.', 1)[0])", 'pass'),
    ('load-address', True, "flag(inst, 'load from a secret address')", 'pass'),
    ('store-address', True, """                    flag(inst, 'store to a secret address')
                store(inst, secret(value), regions(value), regions(address),""", """                    pass
                store(inst, secret(value), regions(value), regions(address),"""),
    ('memory-length', True, "ops.flag(inst, '%s with a secret address or length' % base)", 'pass'),
    ('param-secret', True, 'if secret(rs) and not target.param_secret[i]:', 'if False:'),
    ('return-secret', True, 'ops.define(res, target.ret_secret and not released, frozenset(pointed))',
     'ops.define(res, False, frozenset(pointed))'),
    ('outside-return', True, 'ops.define(res, bool(carriers) and not returns_ptr and not released,',
     'ops.define(res, False,'),
    ('heap', True, """            if r == HEAP:
                return True
            if r == GLOBAL:
                return False
            kind, key = r
            if kind == 'slot':""", """            if r == HEAP:
                return False
            if r == GLOBAL:
                return False
            kind, key = r
            if kind == 'slot':"""),
    ('param-pointee', True, 'if is_ptr and ops.pointee(regions(rs)) and not target.param_pointee[i]:',
     'if False:'),
    ('slots', True, 'fn.slots[key] = changed = True', 'pass'),
    ('strict', True, "flag(inst, 'call to %s, which no scan roots, with a secret' % shown)", 'pass'),
    ('variable-time', True, "flag(inst, 'variable-time %s on a secret' % shown)", 'pass'),
    ('writes', True, """            elif target.writes[i]:
                ops.mark(regions(rs), inst)""", """            elif False:
                ops.mark(regions(rs), inst)"""),
    ('inline-chain', False, """                return frame, frames[: i + 1]
            if self.m.crate""", """                return frame, frames[: i + 1]
            if not frame[1].startswith('/rustc/'):
                return None, frames
            if self.m.crate"""),
    ('out-of-line', False, 'for frame, target in sites:', 'for frame, target in []:'),
    ('standard-library', False, 'if not scans and name and standard(path):', 'if False:'),
    ('static', False, "flag(inst, 'a secret stored to a static')", 'pass'),
    ('direct-memory', False, 'if base in MEMORY and len(args) >= 3:',
     "if base in MEMORY and len(args) >= 3 and name.startswith('llvm.'):"),
    ('carried', False, 'if secret(rs) or (is_ptr and ops.reaches(regions(rs)))]',
     'if secret(rs) or (is_ptr and ops.pointee(regions(rs)))]'),
    ('stored-pointer', False, """            if reaches(pointed):
                mark_refs(address)""", """            if False:
                mark_refs(address)"""),
    ('loaded-pointer', False, """                if target.writes_deref[i]:
                    ops.mark(near)""", """                if False:
                    ops.mark(near)"""),
    ('returned-pointer', False, """                    pointed |= regions(args[r[1]][1])
                elif r[1] < len(args):
                    pointed |= ops.targets(regions(args[r[1]][1]))
            ops.define(res, target.ret_secret""", """                    pass
                elif r[1] < len(args):
                    pointed |= ops.targets(regions(args[r[1]][1]))
            ops.define(res, target.ret_secret"""),
    ('escaped', False, 'return bool(fn.slots.get(key)) or key in fn.escaped', 'return bool(fn.slots.get(key))'),
    ('drop-glue', False, "if name in DROP_GLUE and f[1].startswith('/rustc/'):", 'if False:'),
    ('declassify', False, 'released = self.m.source_name(target) in self.declassify', 'released = False'),
    ('declassify-outside', False, 'released = bool(path) and path[-1] in self.declassify', 'released = False'),
    ('rooted-params', False, 'scans = sorted({scan for scan, taint in roots if carriers <= taint})',
     'scans = sorted({scan for scan, taint in roots})'),
    ('alias', False, 'self.funcs.setdefault(alias, self.funcs[target])', 'pass'),
    ('outside-summary', False, 'summary = self.outside_summary(name, given)', 'summary = None'),
    ('summary-writes', False, """            elif writes[i]:
                ops.mark(regions(rs), inst)""", """            elif False:
                ops.mark(regions(rs), inst)"""),
    ('declassify-memory', False, "if target.writes[i] and released and 'sret' in attrs[i]:", 'if False:'),
    ('shared-reference', False, "if kind == 'param' and not fn.writes[key] and not fn.param_fixed[key]:",
     "if kind == 'param' and not fn.writes[key]:"),
    ('shared-escape', False, '(fn.escapes[key] and not fn.param_fixed[key])', 'fn.escapes[key]'),
    ('canonical-names', False, 'own = self.canonical.get(canonical(name))', 'own = None'),
    ('field-offsets', False, "out.add(('field', (place[1], place[2])))", "out.add(('deref', place[1]))"),
    ('given-nothing', False, 'if carriers and name and not (allowed(path) or variable_time(path)):',
     'if name and not (allowed(path) or variable_time(path)):'),
    ('far-writes', False, """                if target.writes_deref2[i]:
                    ops.mark(far)""", """                if False:
                    ops.mark(far)"""),
    ('far-escape', False, """                    ops.escape(far)
                ops.escape(ops.targets(far, False))
        if target.name""", """                    ops.escape(far)
                ops.escape(far)
        if target.name"""),
)


def probes():
    """(name, parameters, scanner options, clauses, ir) for each probe in the
    crate's source, whose IR is the crate's (None), and in each fixture,
    whose IR is its own file."""
    out, spec = [], None
    for line in open(SOURCE):
        m = SPEC.search(line) if line.lstrip().startswith('///') else None
        if m:
            spec = m.groups()
            continue
        fn = re.match(r'\s*pub fn (\w+)', line)
        if fn and spec:
            out.append((fn.group(1), spec[0], spec[1].split(), clauses(spec[2]), None))
        if not line.lstrip().startswith(('///', '#')):
            spec = None
    for name in sorted(os.listdir(FIXTURES)) if os.path.isdir(FIXTURES) else []:
        path = os.path.join(FIXTURES, name)
        for line in open(path):
            m = re.match(r'; ct-selftest (\S+): (.*)$', line)
            if m:
                symbol, rest = m.groups()
                m = SPEC.search('ct-selftest: ' + rest)
                out.append((symbol, m.group(1), m.group(2).split(), clauses(m.group(3)), path))
    return out


def clauses(text):
    out = []
    for clause in text.split(';'):
        words = clause.split()
        qualifiers = set()
        while words and words[0] in QUALIFIERS:
            qualifiers.add(words.pop(0))
        out.append((qualifiers, ' '.join(words)))
    return out


def build():
    """The IR of the probe crate per target, built and named as ct-check.sh
    builds and names a scanned crate's, beside the IR of the crate its probes
    call into, which the scanner reads for what those calls do."""
    out = os.path.join(ROOT, 'target', 'ct-selftest')
    os.makedirs(out, exist_ok=True)
    env = dict(os.environ, CARGO_BUILD_JOBS=os.environ.get('CARGO_BUILD_JOBS', '4'))
    irs = {}
    for target in TARGETS:
        for crate in (OUTSIDE, CRATE):
            ir = os.path.join(out, '%s-%s.ll' % (target, crate))
            subprocess.run(['cargo', 'rustc', '-q', '-p', crate, '--release', '--lib',
                            '--target', target, '--target-dir', out, '--',
                            '--emit', 'llvm-ir=' + ir, '-C', 'debuginfo=line-tables-only'],
                           cwd=ROOT, env=env, check=True)
        irs[target] = ir
    return irs


def scan(scanner, ir, name, params, options, strict, fixture):
    """The findings and the listed calls of one probe's scan, or the
    scanner's error."""
    root = name if fixture else '%d%s%d%s' % (len(CRATE.replace('-', '_')),
                                              CRATE.replace('-', '_'), len(name), name)
    scope = 'ct-selftest/' if fixture else SCOPE
    command = [sys.executable, scanner, ir, scope] + options + (['--strict-calls'] if strict else [])
    command.append('%s:%s' % (root, params))
    run = subprocess.run(command, capture_output=True, text=True)
    findings, listed = [], []
    for line in run.stdout.splitlines():
        m = FINDING.match(line)
        if m:
            findings.append(m.group(1))
        m = LISTED.match(line)
        if m:
            listed.append(m.group(1))
    error = run.stderr.strip() if run.returncode not in (0, 1) or run.stderr.strip() else None
    return findings, listed, error


def check(clause_list, target, mode, findings, listed, error):
    """The clauses of a probe that one run breaks, or the run's error."""
    if error:
        return ['error: ' + error.splitlines()[-1]]
    tags = {mode, target.split('-', 1)[0].replace('riscv64gc', 'riscv64')}
    broken, applied = [], 0
    for qualifiers, spec in clause_list:
        if not qualifiers <= tags:
            continue
        applied += 1
        if spec == 'clean':
            ok = not findings
        elif spec.startswith('lists '):
            ok = any(spec[len('lists '):] in callee for callee in listed)
        elif spec.startswith('no '):
            ok = not any(spec[len('no '):] in finding for finding in findings)
        else:
            ok = any(spec in finding for finding in findings)
        if not ok:
            broken.append(spec)
    return broken if applied else ['no clause covers %s, %s' % (target, mode)]


def mutant(name, out):
    """Writes the scanner with mutant `name` applied to `out`."""
    source = open(os.path.join(ROOT, 'scripts', 'ct-taint.py')).read()
    for mutant_name, _, old, new in MUTANTS:
        if mutant_name == name:
            if source.count(old) != 1:
                sys.exit('ct-selftest: mutant %s: its text is in ct-taint.py %d times, not once'
                         % (name, source.count(old)))
            with open(out, 'w') as f:
                f.write(source.replace(old, new))
            return
    sys.exit('ct-selftest: no mutant named %s' % name)


def mutants():
    """Runs the self-test on every mutant; each must fail it."""
    folder = os.path.join(ROOT, 'target', 'ct-selftest', 'mutants')
    os.makedirs(folder, exist_ok=True)
    survivors = []
    print('%-17s %s' % ('mutant', 'verdict'))
    for name, _, _, _ in MUTANTS:
        path = os.path.join(folder, name + '.py')
        mutant(name, path)
        run = subprocess.run([sys.executable, os.path.abspath(__file__), '--scanner', path],
                             capture_output=True, text=True)
        failed = [line.split(',')[0] for line in run.stdout.splitlines() if ': wanted ' in line]
        if run.returncode == 0:
            survivors.append(name)
        print('%-17s %s' % (name, ('killed by %s' % ', '.join(sorted(set(failed))))
                            if run.returncode else 'SURVIVED'))
    print('ct-selftest: %d mutants, %d survived' % (len(MUTANTS), len(survivors)))
    sys.exit(1 if survivors else 0)


def main():
    args, scanner = sys.argv[1:], os.path.join(ROOT, 'scripts', 'ct-taint.py')
    if args[:1] == ['--mutants']:
        return mutants()
    if args[:1] == ['--mutant'] and len(args) == 3:
        return mutant(args[1], args[2])
    if args[:1] == ['--list-mutants']:
        for name, gate, _, _ in MUTANTS:
            if gate or args[1:] != ['--gate']:
                print(name)
        return None
    if args[:1] == ['--scanner']:
        scanner, args = os.path.abspath(args[1]), args[2:]
    selected = [p for p in probes() if not args or p[0] in args]
    if not selected:
        sys.exit('ct-selftest: no probe named %s' % ' '.join(args))
    irs = build()
    runs = [(probe, target, mode) for probe in selected for target in TARGETS for mode in MODES]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
        results = list(pool.map(
            lambda run: scan(scanner, run[0][4] or irs[run[1]], run[0][0], run[0][1], run[0][2],
                             run[2] == 'strict', run[0][4]), runs))
    failures, rows = [], {}
    for (probe, target, mode), (findings, listed, error) in zip(runs, results):
        broken = check(probe[3], target, mode, findings, listed, error)
        rows.setdefault(probe[0], []).append('ok' if not broken else 'FAIL')
        if broken:
            got = sorted(set(findings)) or ['no finding']
            failures.append('%s, %s, %s: wanted %s; got %s' % (
                probe[0], target, mode, ' and '.join(broken), '; '.join(got)))
    print('%-22s %-8s %-8s %-8s %-8s' % ('probe', 'rv plain', 'rv strict', 'x86 plain', 'x86 strict'))
    for name, cells in rows.items():
        print('%-22s %-8s %-8s %-8s %-8s' % (name, *cells))
    for line in failures:
        print(line)
    print('ct-selftest: %d probes, %d runs, %d failed' % (len(rows), len(runs), len(failures)))
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
