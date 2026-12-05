#!/usr/bin/env python3
"""Static stack bound of oxi-ssl-pkey's functions on thumbv7em-none-eabi.

    scripts/stack-bound.py [--sum-tail-calls] [--exclude TEXT]...
                           [--recursion TEXT=LEVELS]... ROOT...

Builds oxi-ssl-pkey and the workspace crates it uses for thumbv7em-none-eabi
(release, no default features) with their assembly kept, in
target/stack-bound, then prints for each function whose symbol contains a
ROOT the most stack, in bytes, that a call to it can use below the caller's
stack pointer, and the call chain that uses it.

A function's frame is what its own instructions take from the stack: the
registers push, vpush, and pre-indexed str or strd save, and every
immediate subtracted from sp. Frames add along a call chain:

- bl and blx to a function: the callee runs below the caller's frame, so
  the bound is the frame plus the deepest callee.
- b to a function is a tail call: the caller pops its frame before the
  branch, so the callee runs from the caller's own entry stack pointer and
  the bound is the larger of the frame (with its bl callees) and the
  callee, not their sum. --sum-tail-calls adds them instead, a looser
  bound that does not rely on the frame being popped. A symbol the
  assembler defines as another (`a = b`) is a tail call to it.

--exclude drops calls to every function whose symbol contains TEXT, to
bound one curve's path through code that dispatches on the curve at run
time (`--exclude 4P384 --exclude 4P521` for P-256) or to leave out one
size of stack wipe (`wipe_stackKj4c0_` for 1216 words).

--recursion bounds a function that calls itself: every function whose
symbol contains TEXT has at most LEVELS frames of itself on one chain, a
depth the caller derives from the code (a tree height, a sort's recursion
limit). Its bound is LEVELS frames above the deepest of its other callees.

What it does not handle, and says when it meets:
- indirect calls (blx or bx through a register, such as a call through a
  `dyn` trait object): the callee is unknown, so it counts 0, and the
  number of indirect calls reached is printed;
- functions outside the build: the compiler's runtime helpers
  (__aeabi_memcpy and the like), memcmp, the allocator, and the
  precompiled core and alloc, which on these paths are reached only by a
  panic. They count 0 and are listed;
- recursion: a cycle in the call graph has no static bound, and the script
  stops with the cycle, unless it is a function calling itself that
  --recursion bounds;
- an instruction that moves sp other than by an immediate: the script
  stops with the line.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
TARGET = 'thumbv7em-none-eabi'
TARGET_DIR = ROOT_DIR / 'target' / 'stack-bound'

COND = r'(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?'
LABEL = re.compile(r'^([^\s.:][^\s:]*):')
ALIAS = re.compile(r'^([^\s.=][^\s=]*) = (\S+)$')
FUNCTION_TYPE = re.compile(r'^\s*\.type\s+([^,\s]+),\s*%function')
INSTRUCTION = re.compile(r'^\s+([a-z][a-z0-9.]*)\s*(.*)$')
PUSH = re.compile(r'^(?:push|vpush|stmdb|vstmdb)' + COND + r'(?:\.w)?$')
SUB = re.compile(r'^subw?' + COND + r'(?:\.w)?$')
ADD = re.compile(r'^addw?' + COND + r'(?:\.w)?$')
POP = re.compile(r'^(?:pop|vpop|ldm|ldmia|vldmia|ldr|ldrd)' + COND + r'(?:\.w)?$')
BRANCH = re.compile(r'^b' + COND + r'(?:\.w|\.n)?$')
CALL = re.compile(r'^blx?' + COND + r'$')
REGISTER = re.compile(r'^(?:r\d+|lr|ip|sp|pc|fp)$')


def register_count(listing):
    """Bytes taken by a register list such as {r4-r7, lr} or {d8-d15}."""
    total = 0
    for item in listing.strip('{} ').split(','):
        item = item.strip()
        match = re.fullmatch(r'([rsd])(\d+)-[rsd](\d+)', item)
        if match:
            kind, low, high = match.group(1), int(match.group(2)), int(match.group(3))
            total += (high - low + 1) * (8 if kind == 'd' else 4)
        elif item:
            total += 8 if item.startswith('d') else 4
    return total


class Function:
    def __init__(self, name):
        self.name = name
        self.frame = 0
        self.calls = set()
        self.tails = set()
        self.indirect = 0


def parse(path, functions):
    kinds = set()
    current = None
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.split('@', 1)[0].rstrip()
        typed = FUNCTION_TYPE.match(line)
        if typed:
            kinds.add(typed.group(1))
            continue
        alias = ALIAS.match(line)
        if alias and alias.group(1) in kinds:
            functions.setdefault(alias.group(1), Function(alias.group(1))).tails.add(alias.group(2))
            continue
        label = LABEL.match(line)
        if label:
            name = label.group(1)
            if name in kinds:
                current = functions.setdefault(name, Function(name))
            continue
        inst = INSTRUCTION.match(line)
        if current is None or not inst or inst.group(1).startswith('.'):
            continue
        op, operands = inst.group(1), inst.group(2).strip()
        args = [a.strip() for a in re.split(r',(?![^{]*\})', operands)]
        where = '%s:%d: %s' % (path.name, number, raw.strip())
        if PUSH.match(op) and ('{' in operands):
            if op.startswith(('stmdb', 'vstmdb')) and not args[0] == 'sp!':
                continue
            current.frame += register_count(operands[operands.index('{'):])
        elif re.match(r'^strd?(?:\.w)?$', op) and re.search(r'\[sp, #-\d+\]!$', operands):
            current.frame += int(re.search(r'#-(\d+)\]!$', operands).group(1))
        elif args[0] == 'sp' and SUB.match(op):
            immediate = re.fullmatch(r'(?:sp, )?#(\d+)', ', '.join(args[1:]))
            if not immediate:
                sys.exit('stack-bound: sp moved by a register at ' + where)
            current.frame += int(immediate.group(1))
        elif CALL.match(op):
            target = args[0]
            if REGISTER.match(target):
                current.indirect += 1
            else:
                current.calls.add(target)
        elif BRANCH.match(op) or op.startswith('bx'):
            target = args[0]
            if op.startswith('bx'):
                if target != 'lr':
                    current.indirect += 1
            elif not target.startswith('.'):
                current.tails.add(target)
        elif writes_sp(op, args) and not (
            ADD.match(op) or POP.match(op) or op.startswith(('pop', 'vpop'))
        ):
            sys.exit('stack-bound: unrecognized change to sp at ' + where)


def writes_sp(op, args):
    text = ', '.join(args)
    if 'sp!' in text or re.search(r'\[sp(?:, #-?\d+)?\]!', text) or '[sp], #' in text:
        return True
    return args[0] == 'sp' and not op.startswith(('stm', 'str', 'cmp', 'cmn', 'tst', 'vst'))


def build():
    env = dict(os.environ, RUSTFLAGS='--emit=asm,link')
    env.setdefault('CARGO_BUILD_JOBS', '4')
    subprocess.run(
        ['cargo', 'build', '-q', '-p', 'oxi-ssl-pkey', '--release', '--no-default-features',
         '--target', TARGET, '--target-dir', str(TARGET_DIR)],
        cwd=ROOT_DIR, env=env, check=True)
    newest = {}
    for path in (TARGET_DIR / TARGET / 'release').rglob('*.s'):
        crate = path.name.rsplit('-', 1)[0]
        if crate not in newest or path.stat().st_mtime > newest[crate].stat().st_mtime:
            newest[crate] = path
    return sorted(newest.values())


def short(name):
    return re.sub(r'Cs[0-9A-Za-z_]+?_\d+oxi_ssl_(\w+?)(?=\d|_|$)', r'\1:', name)[:110]


class Bound:
    def __init__(self, functions, excludes, sum_tails, recursion):
        self.functions = functions
        self.excludes = excludes
        self.recursion = recursion
        self.recursive = set()
        self.sum_tails = sum_tails
        self.memo = {}
        self.outside = set()
        self.indirect = set()

    def kept(self, callees):
        return [c for c in callees if not any(text in c for text in self.excludes)]

    def depth(self, name, chain=()):
        """(bytes, [(function, frame), ...]) for the deepest path from name."""
        if name in chain:
            cycle = chain[chain.index(name):] + (name,)
            sys.exit('stack-bound: recursion: ' + ' -> '.join(short(c) for c in cycle))
        function = self.functions.get(name)
        if function is None:
            self.outside.add(name)
            return 0, []
        if name in self.memo:
            return self.memo[name]
        if function.indirect:
            self.indirect.add(name)
        chain = chain + (name,)
        levels = max((n for text, n in self.recursion if text in name), default=None)
        calls, tails = self.kept(function.calls), self.kept(function.tails)
        recurses = levels is not None and name in calls + tails
        if recurses:
            self.recursive.add((name, levels))
            calls = [c for c in calls if c != name]
            tails = [c for c in tails if c != name]
        below = max((self.depth(c, chain) for c in calls),
                    default=(0, []), key=lambda d: d[0])
        tail = max((self.depth(c, chain) for c in tails),
                   default=(0, []), key=lambda d: d[0])
        own = (function.frame + below[0], [(name, function.frame)] + below[1])
        if self.sum_tails:
            deeper = below if below[0] >= tail[0] else tail
            result = (function.frame + deeper[0], [(name, function.frame)] + deeper[1])
        else:
            result = own if own[0] >= tail[0] else (tail[0], [(name, 0)] + tail[1])
        if recurses:
            extra = levels - 1
            result = (result[0] + extra * function.frame,
                      [(name, function.frame)] * extra + result[1])
        self.memo[name] = result
        return result


def main():
    args, excludes, sum_tails, roots, recursion = sys.argv[1:], [], False, [], []
    while args:
        arg = args.pop(0)
        if arg == '--exclude':
            excludes.append(args.pop(0))
        elif arg == '--recursion':
            text, _, levels = args.pop(0).rpartition('=')
            recursion.append((text, int(levels)))
        elif arg == '--sum-tail-calls':
            sum_tails = True
        else:
            roots.append(arg)
    if not roots:
        sys.exit(__doc__)
    functions = {}
    for path in build():
        parse(path, functions)
    bound = Bound(functions, excludes, sum_tails, recursion)
    for root in roots:
        matches = sorted(name for name in functions if root in name)
        if not matches:
            sys.exit('stack-bound: no function matches ' + root)
        for name in matches:
            total, path = bound.depth(name)
            print('%6d bytes  %s' % (total, short(name)))
            for callee, frame in path[1:]:
                print('       %6d  %s' % (frame, short(callee)))
    if bound.recursive:
        print('recursion bounded by --recursion: ' + ', '.join(
            sorted('%s (%d levels)' % (short(n), levels) for n, levels in bound.recursive)))
    if bound.indirect:
        print('not counted: indirect calls in ' + ', '.join(sorted(short(n) for n in bound.indirect)))
    if bound.outside:
        print('not counted, outside the build: ' + ', '.join(sorted(short(n) for n in bound.outside)))


if __name__ == '__main__':
    main()
