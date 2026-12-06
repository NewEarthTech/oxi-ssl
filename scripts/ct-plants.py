#!/usr/bin/env python3
"""The plants of the constant-time coverage gate (scripts/ct-coverage.sh).

    ct-plants.py apply TREE [SCAN...]
        plant the rows of the tables in TREE/crates and print each plant's id
        and FILE:LINE, or its id and why its anchor does not resolve
    ct-plants.py match LINES LOG [SCAN...]
        read the findings of scripts/ct-check.sh in LOG, print which scan
        caught each plant on each target, and exit 1 if an anchor did not
        resolve, a plant with a scan was not caught by it on both targets, a
        clean plant was flagged, or a scan did not run

The tables are scripts/ct-plants.tsv, a plant per secret entry point, and
scripts/ct-plants-checks.tsv, a plant per check of scripts/ct-taint.py, so
that losing a check fails the gate. The header of ct-plants.tsv describes
their columns. LINES is the output of apply. With SCAN names, only the
plants tied to those scans count.
"""

import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TABLES = (os.path.join(HERE, 'ct-plants.tsv'), os.path.join(HERE, 'ct-plants-checks.tsv'))
TARGETS = ('riscv64gc-unknown-linux-gnu', 'x86_64-unknown-linux-gnu')
COLUMNS = ('id', 'scan', 'owner', 'file', 'mode', 'occurrence', 'anchor', 'expr')
OPTIONS = ('in', 'hits', 'check')
MODES = ('after', 'before', 'rawafter', 'rawbefore')
MARK = ' // PLANT:'


def table(scans=()):
    rows = []
    for path in TABLES:
        for number, line in enumerate(open(path), 1):
            if not line.strip() or line.startswith('#'):
                continue
            fields = line.rstrip('\n').split('\t')
            if len(fields) < len(COLUMNS) or fields[4] not in MODES:
                sys.exit('%s:%d: want %d tab-separated columns (%s) and a mode in %s'
                         % (path, number, len(COLUMNS), ', '.join(COLUMNS), ', '.join(MODES)))
            row = dict(zip(COLUMNS, fields))
            for option in fields[len(COLUMNS) :]:
                key, _, value = option.partition(': ')
                if key not in OPTIONS or not value:
                    sys.exit('%s:%d: an optional column is `KEY: VALUE`, with KEY in %s'
                             % (path, number, ', '.join(OPTIONS)))
                row[key] = value
            rows.append(row)
    ids = [row['id'] for row in rows]
    if len(set(ids)) != len(ids):
        sys.exit('ct-plants: an id repeats: %s' % ' '.join(sorted({i for i in ids if ids.count(i) > 1})))
    return [row for row in rows if not scans or row['scan'] in scans]


def body(lines, name):
    """The line indexes of the body of the one function `name` defines in
    lines, which rustfmt laid out, or why there is none."""
    starts = [i for i, line in enumerate(lines)
              if re.search(r'\bfn %s\b' % re.escape(name), line) and not line.rstrip().endswith(';')]
    if len(starts) != 1:
        return None, 'fn %s is defined %d times' % (name, len(starts))
    start = starts[0]
    if lines[start].rstrip().endswith('}'):
        return range(start, start + 1), None
    indent = lines[start][: len(lines[start]) - len(lines[start].lstrip())]
    for end in range(start + 1, len(lines)):
        if lines[end].rstrip() == indent + '}':
            return range(start, end + 1), None
    return None, 'fn %s does not end' % name


def anchor(row, lines):
    """The line index a row's plant goes at, or why it does not resolve.
    An anchor must match one line, unless the row names the function that
    holds it (in:) or the count of lines it matches (hits:)."""
    span = range(len(lines))
    if 'in' in row:
        span, error = body(lines, row['in'])
        if error:
            return None, error
    hits = [i for i in span if row['anchor'] in lines[i]]
    occurrence = int(row['occurrence'])
    where = ('fn %s' % row['in']) if 'in' in row else row['file']
    if 'hits' in row and len(hits) != int(row['hits']):
        return None, 'the anchor is in %s %d times, not %s' % (where, len(hits), row['hits'])
    if 'in' not in row and 'hits' not in row and len(hits) > 1:
        return None, 'the anchor is in %s %d times; say which with in: or hits:' % (where, len(hits))
    if len(hits) < occurrence:
        return None, 'the anchor is in %s %d times, want occurrence %d' % (where, len(hits), occurrence)
    return hits[occurrence - 1], None


def apply(tree, scans):
    by_file = collections.defaultdict(list)
    for row in table(scans):
        by_file[row['file']].append(row)
    placed, errors = [], []
    for file, rows in sorted(by_file.items()):
        path = '%s/crates/%s' % (tree, file)
        if not os.path.exists(path):
            errors.extend((row['id'], 'no file %s' % file) for row in rows)
            continue
        lines = open(path).read().split('\n')
        inserts = []
        for row in rows:
            at, error = anchor(row, lines)
            if error:
                errors.append((row['id'], '%s: %s' % (error, row['anchor'])))
                continue
            indent = lines[at][: len(lines[at]) - len(lines[at].lstrip())]
            after = row['mode'].endswith('after')
            if after and lines[at].rstrip().endswith('{'):
                indent += '    '
            if row['mode'].startswith('raw'):
                statement = row['expr']
            else:
                statement = 'if (%s) == 0x5a { core::hint::black_box(()); }' % row['expr']
            inserts.append((at + 1 if after else at, indent + statement + MARK + row['id']))
        for at, text in sorted(inserts, reverse=True):
            lines.insert(at, text)
        with open(path, 'w') as f:
            f.write('\n'.join(lines))
        for number, line in enumerate(lines, 1):
            if MARK in line:
                placed.append((line.split(MARK)[1], file, number))
    for pid, file, number in sorted(placed):
        print('%s\t%s:%d' % (pid, file, number))
    for pid, error in sorted(errors):
        print('%s\terror\t%s' % (pid, error))


def match(lines_path, log_path, scans):
    rows = table(scans)
    where, unresolved = {}, {}
    for line in open(lines_path):
        fields = line.rstrip('\n').split('\t')
        if len(fields) == 3 and fields[1] == 'error':
            unresolved[fields[0]] = fields[2]
            continue
        file, number = fields[1].rsplit(':', 1)
        where[(file, int(number))] = fields[0]
    caught = collections.defaultdict(lambda: collections.defaultdict(list))
    ran, errors, stray = set(), [], []
    scan = target = None
    for line in open(log_path):
        header = re.match(r'^(\S+), (\S+):$', line.rstrip('\n'))
        if header:
            scan, target = header.groups()
            ran.add((scan, target))
            continue
        finding = re.match(r'^  (\S+):(\d+) in (.*?): (.*)$', line.rstrip('\n'))
        if finding and scan:
            path, number = finding.group(1), int(finding.group(2))
            hit = [pid for (file, n), pid in where.items() if n == number and path.endswith(file)]
            # A plant in code that a scan reaches outside its scope shows at
            # the scoped call, with the plant's own line at the end.
            away = re.search(r' at (\S+):(\d+)$', finding.group(4))
            if not hit and away:
                hit = [pid for (file, n), pid in where.items()
                       if n == int(away.group(2)) and away.group(1).endswith(file)]
            for pid in hit:
                caught[pid][(scan, target)].append(finding.group(4))
            if not hit:
                stray.append('%s, %s: %s' % (scan, target, line.strip()))
        elif line.startswith(('ct-taint:', 'ct-check:', 'error')):
            errors.append('%s, %s: %s' % (scan, target, line.strip()))
    scans = sorted({row['scan'] for row in rows} - {'-', 'clean'})
    missing_runs = ['%s, %s' % (s, t) for s in scans for t in TARGETS if (s, t) not in ran]
    failed = []
    print('%-5s %-15s %-9s %-7s %-7s %s' % ('plant', 'scan', 'owner', 'riscv64', 'x86_64', 'verdict'))
    for row in rows:
        pid, want, check = row['id'], row['scan'], row.get('check')
        by = {key: [m for m in found if not check or check in m]
              for key, found in caught.get(pid, {}).items()}
        by = {key: found for key, found in by.items() if found}
        flags = []
        for t in TARGETS:
            scans_here = sorted(s for s, tt in by if tt == t)
            flags.append('C' if (want in scans_here if want not in ('-', 'clean') else scans_here) else '-')
        others = sorted({s for s, _ in by} - {want})
        if pid in unresolved:
            verdict, ok = 'ANCHOR: ' + unresolved[pid], False
        elif want == 'clean':
            verdict = 'clean' if not by else 'FLAGGED by ' + ', '.join(others)
            ok = not by
        elif want == '-':
            verdict = ('expected miss (%s)' % row['owner']) if not by else (
                'expected miss, now caught by ' + ', '.join(others))
            ok = True
        else:
            ok = flags == ['C', 'C']
            verdict = ('caught' if ok else 'MISSED') + (' by %s' % check if check else '')
            if others:
                verdict += ' (also %s)' % ', '.join(others)
        if not ok:
            failed.append(pid)
        print('%-5s %-15s %-9s %-7s %-7s %s' % (pid, want, row['owner'], flags[0], flags[1], verdict))
    covered = sum(1 for row in rows if row['scan'] not in ('-', 'clean'))
    misses = sum(1 for row in rows if row['scan'] == '-')
    print('%d plants: %d must be caught, %d expected misses, %d clean; %d failed, %d anchor errors'
          % (len(rows), covered, misses, len(rows) - covered - misses, len(failed),
             sum(1 for row in rows if row['id'] in unresolved)))
    for line in stray:
        print('finding at no plant: ' + line)
    for line in errors:
        print('scan error: ' + line)
    for run in missing_runs:
        print('scan did not run: ' + run)
    for pid in sorted(p for p in unresolved if p in {row['id'] for row in rows}):
        print('anchor error: %s: %s' % (pid, unresolved[pid]))
    sys.exit(1 if failed or errors or missing_runs else 0)


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == 'apply':
        apply(sys.argv[2], sys.argv[3:])
    elif len(sys.argv) >= 4 and sys.argv[1] == 'match':
        match(sys.argv[2], sys.argv[3], sys.argv[4:])
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
