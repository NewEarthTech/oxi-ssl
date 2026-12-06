#!/usr/bin/env python3
"""The plants of the constant-time coverage gate (scripts/ct-coverage.sh).

    ct-plants.py apply TABLE TREE [SCAN...]
        plant the rows of TABLE in TREE/crates and print each plant's id and
        FILE:LINE
    ct-plants.py match TABLE LINES LOG [SCAN...]
        read the findings of scripts/ct-check.sh in LOG, print which scan
        caught each plant on each target, and exit 1 if a plant with a scan
        was not caught by it on both targets, a clean plant was flagged, or a
        scan did not run

TABLE is scripts/ct-plants.tsv, whose header describes its columns; LINES is
the output of apply. With SCAN names, only the plants tied to those scans
count.
"""

import collections
import re
import sys

TARGETS = ('riscv64gc-unknown-linux-gnu', 'x86_64-unknown-linux-gnu')
COLUMNS = ('id', 'scan', 'owner', 'file', 'mode', 'occurrence', 'anchor', 'expr')
MODES = ('after', 'before', 'rawafter', 'rawbefore')
MARK = ' // PLANT:'


def table(path, scans=()):
    rows = []
    for number, line in enumerate(open(path), 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.rstrip('\n').split('\t')
        if len(fields) != len(COLUMNS) or fields[4] not in MODES:
            sys.exit('%s:%d: want %d tab-separated columns (%s) and a mode in %s'
                     % (path, number, len(COLUMNS), ', '.join(COLUMNS), ', '.join(MODES)))
        rows.append(dict(zip(COLUMNS, fields)))
    ids = [row['id'] for row in rows]
    if len(set(ids)) != len(ids):
        sys.exit('%s: an id repeats' % path)
    return [row for row in rows if not scans or row['scan'] in scans]


def apply(table_path, tree, scans):
    by_file = collections.defaultdict(list)
    for row in table(table_path, scans):
        by_file[row['file']].append(row)
    placed = []
    for file, rows in sorted(by_file.items()):
        path = '%s/crates/%s' % (tree, file)
        lines = open(path).read().split('\n')
        inserts = []
        for row in rows:
            hits = [i for i, line in enumerate(lines) if row['anchor'] in line]
            occurrence = int(row['occurrence'])
            if len(hits) < occurrence:
                sys.exit('%s: the anchor is in %s %d times, want occurrence %d: %s'
                         % (row['id'], file, len(hits), occurrence, row['anchor']))
            at = hits[occurrence - 1]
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


def match(table_path, lines_path, log_path, scans):
    rows = table(table_path, scans)
    where = {}
    for line in open(lines_path):
        pid, location = line.rstrip('\n').split('\t')
        file, number = location.rsplit(':', 1)
        where[(file, int(number))] = pid
    caught = collections.defaultdict(set)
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
            for pid in hit:
                caught[pid].add((scan, target))
            if not hit:
                stray.append('%s, %s: %s' % (scan, target, line.strip()))
        elif line.startswith(('ct-taint:', 'ct-check:', 'error')):
            errors.append('%s, %s: %s' % (scan, target, line.strip()))
    scans = sorted({row['scan'] for row in rows} - {'-', 'clean'})
    missing_runs = ['%s, %s' % (s, t) for s in scans for t in TARGETS if (s, t) not in ran]
    failed = []
    print('%-5s %-15s %-9s %-7s %-7s %s' % ('plant', 'scan', 'owner', 'riscv64', 'x86_64', 'verdict'))
    for row in rows:
        pid, want = row['id'], row['scan']
        by = caught.get(pid, set())
        flags = []
        for t in TARGETS:
            scans_here = sorted(s for s, tt in by if tt == t)
            flags.append('C' if (want in scans_here if want not in ('-', 'clean') else scans_here) else '-')
        others = sorted({s for s, _ in by} - {want})
        if want == 'clean':
            verdict = 'clean' if not by else 'FLAGGED by ' + ', '.join(others)
            ok = not by
        elif want == '-':
            verdict = ('expected miss (%s)' % row['owner']) if not by else (
                'expected miss, now caught by ' + ', '.join(others))
            ok = True
        else:
            ok = flags == ['C', 'C']
            verdict = 'caught' if ok else 'MISSED'
            if others:
                verdict += ' (also %s)' % ', '.join(others)
        if not ok:
            failed.append(pid)
        print('%-5s %-15s %-9s %-7s %-7s %s' % (pid, want, row['owner'], flags[0], flags[1], verdict))
    covered = sum(1 for row in rows if row['scan'] not in ('-', 'clean'))
    misses = sum(1 for row in rows if row['scan'] == '-')
    print('%d plants: %d must be caught, %d expected misses, %d clean; %d failed'
          % (len(rows), covered, misses, len(rows) - covered - misses, len(failed)))
    for line in stray:
        print('finding at no plant: ' + line)
    for line in errors:
        print('scan error: ' + line)
    for run in missing_runs:
        print('scan did not run: ' + run)
    sys.exit(1 if failed or errors or missing_runs else 0)


def main():
    if len(sys.argv) >= 4 and sys.argv[1] == 'apply':
        apply(sys.argv[2], sys.argv[3], sys.argv[4:])
    elif len(sys.argv) >= 5 and sys.argv[1] == 'match':
        match(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:])
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
