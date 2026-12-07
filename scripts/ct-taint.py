#!/usr/bin/env python3
"""Find branches, selects, memory indexes and divisions on secret values in
the optimized LLVM IR of one crate.

    ct-taint.py IR SCOPE [--scope SCOPE]... [--public FUNCTION]...
                [--declassify FUNCTION]... [--strict-calls]
                [--rooted SCAN:CRATE:SYMBOL:INDEXES]... ROOT[:PARAM,...]...
    ct-taint.py --resolve IR ROOT[:PARAM,...]...

Each ROOT is a substring of the symbol of a function in IR, in which a `*`
stands for any run of characters; the memory behind each named PARAM of a
root holds secrets, or for a PARAM that is not a pointer, its value is
secret. A PARAM is the parameter's name in the IR, such as `key.0` for the
pointer of a slice `key`, or `#N` for the N-th parameter counted from 0,
which survives a rename. Written `&PARAM`, a pointer parameter points to
memory that holds pointers to secrets and no secret of its own, such as a
closure that captures a secret's address beside public lengths. The scan
starts at the roots and follows every call to a function the module defines;
LLVM keeps a function it merged into another as an alias, which stands for
that function.

It reports what code written in a file whose path contains a SCOPE does with
a secret, and exits 1 if there is anything. An instruction counts as the
code of the innermost function of its inline chain written in scope, so code
inlined into scoped code from the standard library, a dependency or another
crate is reported at the scoped line that runs it; code of another file of
the IR's own crate is left to the scans whose scope holds that file. A call
from scoped code, given a secret, to a function the module defines from the
standard library, a dependency or another crate is reported at the call when
that function, or one it calls from outside the crate, does what would be
reported in scope. Code of a function named by --public reads only public
data that this scan cannot tell from a secret, and is not reported, nor is
code it inlines from outside the scope; a name without generic arguments
covers every instantiation of a generic function. Neither is the standard
library's drop glue, which frees and wipes memory whose size is public, as
the allowlist takes allocation to be, when all the code inside the frame in
scope is the standard library's or zeroize's, the crate that wipes secrets;
a Drop impl written in scope, in another crate or in another dependency is
reported. A function named by --declassify is public too, and its callers,
in the module or out of it, take the value it returns as public, in a
register or in memory: it is where the code releases an outcome its
specification lets show, such as a rejected candidate or a refused key, or a
counter that only the length of the input decides.

A call to a function the module does not define, or through a pointer, that
is given a secret, as an argument or in memory an argument reaches through
any number of pointers, is listed after the summary with what covers it: a
root of another scan of the crate that defines the function, or of the
crate that compiled it when it is generic, whose IR holds that copy (each
--rooted names one, with its crate and the indexes of the parameters that
root holds secret, an index written &N for a parameter named &PARAM), the
allowlist (allocation, black_box, the panic functions), or nothing. A root
covers a call only if it holds secret every parameter the call gives a
secret, so a scan cannot pass a secret where the callee's scan assumed
public data, and names it as PARAM, not &PARAM, when the call gives it
secret memory or a secret value, not only pointers to secrets. A call
into the standard library or its runtime that nothing covers is a finding in
every scan; with --strict-calls, so is any other call that nothing covers. A
call to bcmp, memcmp, strcmp, strncmp, strlen, strnlen, memchr or memrchr, or
to core's own memchr and memrchr, whose time depends on the bytes it reads,
is a finding in every scan.

--resolve prints each ROOT as SYMBOL:INDEXES, its parameters as indexes
counted from 0, which is the form --rooted takes.

What counts as secret:
- the memory behind a root's named parameters;
- all memory reached through a pointer loaded from memory, returned by a
  call, or made from an integer: the heap, where every secret of the scoped
  code lives;
- a stack slot, or a caller's memory, once a secret is stored or copied into
  it, or written into it by a callee, directly or through a pointer the
  callee loads from it; but not the memory behind a shared reference, which
  rustc marks noalias and readonly, and which nothing writes;
- a stack slot, or the memory behind a parameter other than a shared
  reference, whose address escapes: stored anywhere but a stack slot the
  scan follows, or given to a function that lets it escape, or three
  pointers away from what a call is given (two, when the scan cannot read
  the callee), after which a secret can reach it through a pointer the
  scan cannot follow;
- every value computed from a secret, and what a function the module does
  not define returns or writes when it is given a secret; given none, it
  writes and returns none. When that function is another workspace crate's
  and that crate's IR sits beside IR, compiled for the same target
  (TARGET-PACKAGE.ll, as scripts/ct-check.sh names it), the scan reads what
  it does there, with the secrets this call gives it, finding it by its
  symbol without the crates' hashes, which differ from build to build; what
  it lets escape escapes, whether or not it is given a secret. Otherwise
  the scan assumes what it cannot check: that the function may write a
  secret into an argument's memory when the secret comes from another
  argument, except through a pointer that it or the call marks readonly or
  readnone; that given a secret only behind pointers, it returns no secret
  by value in memory (CONTRIBUTING.md, rule 2: secrets are built in place
  behind a pointer); and that given no secret, it keeps no pointer it is
  given but in the pointer it returns.
A pointer stored in a stack slot is remembered there, by the byte offset it
was stored at when that is a constant, and a pointer loaded back from the
slot points where the ones stored at that offset did, as well as to the
heap. A slot that holds a pointer to secret memory carries that secret to
any call it is given to, while its other contents stay public. A function
that writes through a pointer it loads from a parameter's memory at a
constant offset writes, in its caller, only where the pointers stored at
that offset point: a closure's captures stay apart. What a function writes
or lets escape two pointers away from a parameter, its callers apply too.

What is reported, when the operand named is secret: the condition of a br,
switch or select; the address of a load or store; the address or length of
memcpy, memmove or memset, called or as intrinsics; either operand of a
division or remainder; the operand of llvm.umin, umax, smin, smax, abs, ctlz
or cttz, and of the vector reductions llvm.vector.reduce.umin, umax, smin
and smax, which targets without those instructions lower to branches or
table lookups; a secret argument of a variable-time routine; a secret
stored to a static, where no secret belongs, by the code or by a callee
through any number of pointers; a secret given to the standard
library or its runtime outside the allowlist; and, with --strict-calls, a
secret given to any call nothing covers.
"""

import os
import re
import sys
import types

NAME = r'(?:[-\w.$]+|"[^"]*")'
REF = re.compile(r'(?<![-\w.$])([%@]' + NAME + ')')
LABEL = re.compile(r'label\s+%' + NAME)
ATTACHMENT = re.compile(r',\s*![A-Za-z_.]+\s')
CALLEE = re.compile(r'([@%]' + NAME + r')\(')
ALIAS = re.compile(r'^@(' + NAME + r') = .*\balias\b.*, ptr @(' + NAME + r')\s*$')
ASM = re.compile(r'\basm\b[^"]*"(?:[^"\\]|\\.)*",\s*"(?:[^"\\]|\\.)*"\(')
META = re.compile(
    r'^!(\d+) = (?:distinct )?!(DILocation|DISubprogram|DILexicalBlockFile'
    r'|DILexicalBlock|DIFile)\((.*)\)\s*$'
)
FIELD = re.compile(r'(\w+): (!\d+|"(?:[^"\\]|\\.)*"|-?\d+)')
KEEPS = re.compile(r'\bcaptures\(([^)]*)\)')
CHECKED_INTRINSICS = ('umin', 'umax', 'smin', 'smax', 'abs', 'ctlz', 'cttz')
REDUCTION = 'llvm.vector.reduce.'
DIVISIONS = ('udiv', 'sdiv', 'urem', 'srem')
MEMORY = ('memcpy', 'memmove', 'memset')
HEAP, GLOBAL = 'heap', 'global'
EMPTY = frozenset()
VARIABLE_TIME = ('bcmp', 'memcmp', 'strcmp', 'strncmp', 'strlen', 'strnlen', 'memchr', 'memrchr')
CORE_VARIABLE_TIME = (('core', 'slice', 'memchr'), ('memchr', 'memchr_aligned', 'memrchr'))
STANDARD = ('core', 'alloc', 'std')
DROP_GLUE = ('drop_glue', 'drop_in_place')
# The folder of zeroize's source in cargo's registry, the crate that wipes
# secrets (CONTRIBUTING.md, rule 2).
WIPING = re.compile(r'/zeroize-\d[^/]*$')
ALLOWED_ALLOC = ('__rust_alloc', '__rust_dealloc', '__rust_realloc', '__rust_alloc_zeroed',
                 '__rust_no_alloc_shim_is_unstable_v2', 'handle_alloc_error')
BASE62 = re.compile(r'[0-9A-Za-z]*_')
CRATE_ROOT = re.compile(r'C(?:s[0-9A-Za-z]*_)?(\d+)_?([0-9A-Za-z_]+)')
CONST_DATA = re.compile(r'n?[0-9a-f]*_')
NUMBERED = {'!%d' % digit for digit in range(10)}
OFFSET = re.compile(r'getelementptr\s+(?:(?:inbounds|nuw|nusw)\s+)*i8,\s*ptr\s+(%' + NAME +
                    r'),\s*i64\s+(-?\d+)\s*$')


def path_of(symbol):
    """The identifiers of a Rust v0 symbol in order, its crate first, with
    disambiguators, back references and constants skipped: a readable name,
    not a full demangling."""
    if not symbol.startswith('_R'):
        return [symbol]
    symbol = symbol.split('.', 1)[0]
    # A crate root after the path is the crate that instantiated a generic.
    # V0 tells where the path ends, though a crate's hash may hold what reads
    # as a crate root, such as `C48`; a symbol V0 cannot read is cut at the
    # last crate root whose name runs to its end.
    end = path_end(symbol)
    for at in range(len(symbol) - 1, 2, -1) if end is None else ():
        tail = CRATE_ROOT.fullmatch(symbol, at) if symbol[at] == 'C' else None
        if tail and len(tail.group(2)) == int(tail.group(1)):
            end = at
            break
    symbol = symbol[:end]
    out, i, n = [], 2, len(symbol)
    while i < n:
        ch = symbol[i]
        if ch.isdigit():
            j = i
            while j < n and symbol[j].isdigit():
                j += 1
            length = int(symbol[i:j])
            if j < n and symbol[j] == '_':
                j += 1
            out.append(symbol[j : j + length])
            i = j + length
        elif ch in 'sBLG' or (ch == 'C' and symbol[i + 1 : i + 2] == 's'):
            i += 2 if ch == 'C' else 1
            m = BASE62.match(symbol, i)
            i = m.end() if m else i
        elif ch == 'K' and i + 1 < n and symbol[i + 1].islower():
            m = CONST_DATA.match(symbol, i + 2)
            i = m.end() if m else i + 2
        else:
            i += 1
    return [p for p in out if p]


class V0:
    """A parser of a Rust v0 symbol, past its _R, that writes each part
    back out without the hashes of its crate roots and with each back
    reference replaced by what it refers to: the same text for the same
    item in every build of the workspace, whose crates' hashes differ."""

    DIGITS = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    BASIC = 'abcdefhijlmnopstuvxyz'

    def __init__(self, text):
        self.s, self.seen = text, {}

    def number(self, i):
        """A base-62 number and where it ends."""
        if self.s[i] == '_':
            return 0, i + 1
        value = 0
        while self.s[i] != '_':
            value = value * 62 + self.DIGITS.index(self.s[i])
            i += 1
        return value + 1, i + 1

    def tagged(self, tag, i):
        value, i = self.number(i + 1)
        return '%s%d_' % (tag, value), i

    def ident(self, i, hashed=False):
        s, out = self.s, ''
        if s[i] == 's':
            out, i = self.tagged('s', i)
            out = '' if hashed else out
        if s[i] == 'u':
            out, i = out + 'u', i + 1
        j = i
        while s[j].isdigit():
            j += 1
        length = int(s[i:j])
        j += s[j] == '_'
        return out + '%d_%s' % (length, s[j : j + length]), j + length

    def back(self, i, parse):
        target, end = self.number(i + 1)
        if target >= i:
            raise ValueError('a back reference that points forward')
        key = (parse.__name__, target)
        if key not in self.seen:
            self.seen[key] = parse(target)[0]
        return self.seen[key], end

    def items(self, i, parse, out=''):
        while self.s[i] != 'E':
            part, i = parse(i)
            out += part
        return out + 'E', i + 1

    def path(self, i):
        s, tag = self.s, self.s[i]
        if tag == 'C':
            name, i = self.ident(i + 1, hashed=True)
            return 'C' + name, i
        if tag in 'MX':
            out, i = tag, i + 1
            if s[i] == 's':
                part, i = self.tagged('s', i)
                out += part
            for parse in (self.path, self.type) + ((self.path,) if tag == 'X' else ()):
                part, i = parse(i)
                out += part
            return out, i
        if tag == 'Y':
            kind, i = self.type(i + 1)
            trait, i = self.path(i)
            return 'Y' + kind + trait, i
        if tag == 'N':
            parent, j = self.path(i + 2)
            name, j = self.ident(j)
            return 'N' + s[i + 1] + parent + name, j
        if tag == 'I':
            base, i = self.path(i + 1)
            return self.items(i, self.arg, 'I' + base)
        if tag == 'B':
            return self.back(i, self.path)
        raise ValueError('no path at %d' % i)

    def arg(self, i):
        if self.s[i] == 'L':
            return self.tagged('L', i)
        if self.s[i] == 'K':
            value, i = self.const(i + 1)
            return 'K' + value, i
        return self.type(i)

    def type(self, i):
        s, tag = self.s, self.s[i]
        if tag in self.BASIC:
            return tag, i + 1
        if tag in 'CMXYNI':
            return self.path(i)
        if tag == 'B':
            return self.back(i, self.type)
        if tag == 'A':
            element, i = self.type(i + 1)
            length, i = self.const(i)
            return 'A' + element + length, i
        if tag in 'SPO':
            inner, i = self.type(i + 1)
            return tag + inner, i
        if tag in 'RQ':
            out, i = tag, i + 1
            if s[i] == 'L':
                part, i = self.tagged('L', i)
                out += part
            inner, i = self.type(i)
            return out + inner, i
        if tag == 'F':
            out, i = 'F', i + 1
            if s[i] == 'G':
                part, i = self.tagged('G', i)
                out += part
            if s[i] == 'U':
                out, i = out + 'U', i + 1
            if s[i] == 'K' and s[i + 1] == 'C':
                out, i = out + 'KC', i + 2
            elif s[i] == 'K':
                abi, i = self.ident(i + 1)
                out += 'K' + abi
            out, i = self.items(i, self.type, out)
            result, i = self.type(i)
            return out + result, i
        if tag == 'D':
            out, i = 'D', i + 1
            if s[i] == 'G':
                part, i = self.tagged('G', i)
                out += part
            while s[i] != 'E':
                trait, i = self.path(i)
                out += trait
                while s[i] == 'p':
                    name, i = self.ident(i + 1)
                    bound, i = self.type(i)
                    out += 'p' + name + bound
            lifetime, i = self.tagged('L', i + 1)
            return out + 'E' + lifetime, i
        if tag == 'T':
            return self.items(i + 1, self.type, 'T')
        raise ValueError('no type at %d' % i)

    def const(self, i):
        s, tag = self.s, self.s[i]
        if tag == 'p':
            return 'p', i + 1
        if tag == 'B':
            return self.back(i, self.const)
        if tag in 'RQ':
            inner, i = self.const(i + 1)
            return tag + inner, i
        if tag in 'AT':
            return self.items(i + 1, self.const, tag)
        if tag == 'V':
            out, i = self.path(i + 1)
            out, fields = 'V' + out + s[i], s[i]
            if fields == 'U':
                return out, i + 1
            i += 1
            while s[i] != 'E':
                if fields == 'S':
                    name, i = self.ident(i)
                    out += name
                value, i = self.const(i)
                out += value
            return out + 'E', i + 1
        kind, i = self.type(i)
        j = i + (s[i] == 'n')
        while s[j] != '_':
            j += 1
        return kind + s[i : j + 1], j + 1


def v0_parts(symbol):
    """The path of a v0 symbol and the crate root that instantiated it, if
    it names one, each without hashes and back references (V0); None when
    V0 cannot read the symbol."""
    text = symbol[2:].split('.', 1)[0] if symbol.startswith('_R') else ''
    try:
        parser, i = V0(text), 0
        while text[i].isdigit():
            i += 1
        path, i = parser.path(i)
        crate = ''
        if i < len(text):
            crate, i = parser.path(i)
        return (path, crate) if i == len(text) else None
    except (IndexError, ValueError):
        return None


def path_end(symbol):
    """Where the path of a v0 symbol ends, before the crate root that
    instantiated it if it names one, or None when V0 cannot read it."""
    text = symbol[2:]
    try:
        parser, i = V0(text), 0
        while text[i].isdigit():
            i += 1
        return parser.path(i)[1] + 2
    except (IndexError, ValueError):
        return None


def canonical(symbol):
    """The symbol without its crates' hashes and back references, the same
    in every build of the workspace, or the symbol itself when it is not
    one V0 reads."""
    parts = v0_parts(symbol)
    return parts[0] + parts[1] if parts else symbol


def instantiator(symbol):
    """The crate that instantiated a generic, which its symbol names at the
    end, or None."""
    parts = v0_parts(symbol)
    m = re.fullmatch(r'C\d+_(\w+)', parts[1]) if parts else None
    return m.group(1) if m else None


def allowed(path):
    """Whether a callee is on the allowlist: allocation, black_box and the
    panic functions."""
    last, first = path[-1], path[0]
    if len(path) == 1:
        return last in ALLOWED_ALLOC
    if last in ALLOWED_ALLOC or (first == 'alloc' and 'raw_vec' in path):
        return True
    if last == 'black_box' and first in ('core', 'subtle'):
        return True
    return first in ('core', 'alloc') and (
        'panicking' in path or last.endswith(('_fail', '_failed')) or last.startswith('panic_'))


def variable_time(path):
    if len(path) == 1:
        return path[0] in VARIABLE_TIME
    return tuple(path[:3]) == CORE_VARIABLE_TIME[0] and path[-1] in CORE_VARIABLE_TIME[1]


def standard(path):
    """Whether a callee is in the standard library, or in its runtime, whose
    symbols are C names."""
    return len(path) == 1 or path[0] in STANDARD


def split_top(text):
    parts, depth, start, quoted = [], 0, 0, False
    for i, ch in enumerate(text):
        if ch == '"':
            quoted = not quoted
        elif quoted:
            continue
        elif ch in '([{<':
            depth += 1
        elif ch in ')]}>':
            depth -= 1
        elif ch == ',' and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return [p.strip() for p in parts]


def closing(text, open_at):
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == '(':
            depth += 1
        elif text[i] == ')':
            depth -= 1
            if depth == 0:
                return i
    raise ValueError(text)


def refs(text):
    return REF.findall(LABEL.sub('', text))


def has_ptr(type_text):
    return re.search(r'\bptr\b', type_text) is not None


def attributes(arg_text):
    """What a call's argument says of a pointer: `keeps`, the callee may
    keep it, and write through it, after it returns, unless LLVM's captures
    attribute says the callee keeps no provenance; `sret`, it is where the
    callee writes its return value; `readonly`, the callee does not write
    through it."""
    out = set()
    if re.search(r'\b(?:readonly|readnone)\b', arg_text):
        out.add('readonly')
    m = KEEPS.search(arg_text)
    if m is None or re.search(r'(?<!read_)provenance', m.group(1)) is not None:
        out.add('keeps')
    if re.search(r'\bsret\(', arg_text):
        out.add('sret')
    return out


class Function:
    def __init__(self, header, body):
        open_at = CALLEE.search(header).end() - 1
        self.name = CALLEE.search(header).group(1)[1:]
        params = split_top(header[open_at + 1 : closing(header, open_at)])
        params = [p for p in params if p and p != '...']
        self.params = [p.split()[-1] for p in params]
        self.param_is_ptr = [p.split()[0] == 'ptr' for p in params]
        # A shared reference without interior mutability, which rustc marks
        # noalias and readonly: nothing writes the memory behind it while the
        # function runs.
        self.param_fixed = [re.search(r'\bnoalias\b', p) is not None and
                            re.search(r'\breadonly\b', p) is not None for p in params]
        dbg = re.search(r'!dbg !(\d+)', header[closing(header, open_at) :])
        self.dbg = int(dbg.group(1)) if dbg else None
        self.body, self.compiled = body, None
        self.reset()

    @property
    def insts(self):
        """The instructions, compiled when first read, since a scan reaches
        few of a module's functions."""
        if self.compiled is None:
            self.compiled = [compile_inst(text) for text in join_lines(self.body)]
            self.body = None
            # Each pointer that is a stack slot or a pointer parameter plus
            # a constant number of bytes, as (slot or parameter, offset).
            self.allocas = {inst[1] for inst in self.compiled if inst[0] == 'alloca'}
            self.base = {}
            for inst in self.compiled:
                if inst[0] == 'value' and inst[4]:
                    base, offset = inst[4]
                    first = self.base.get(base, (base, 0))
                    self.base[inst[1]] = (first[0], first[1] + offset)
        return self.compiled

    def place(self, name):
        """Where the pointer `name` points, as ('slot', slot, offset) or
        ('param', index, offset), when that is a stack slot or a pointer
        parameter plus a constant; None otherwise."""
        if self.compiled is None:
            self.insts
        base, offset = self.base.get(name, (name, 0))
        if base in self.allocas:
            return ('slot', base, offset)
        if base in self.params and self.param_is_ptr[self.params.index(base)]:
            return ('param', self.params.index(base), offset)
        return None

    def reset(self):
        """Clears what an analysis found, for another analysis of the module."""
        n = len(self.params)
        # What callers pass: a secret value, and memory behind the pointer
        # that holds secrets or pointers to them.
        self.param_secret = [False] * n
        self.param_pointee = [False] * n
        self.param_refs = [False] * n
        # What the function does with each pointer parameter, which its
        # callers apply to what they pass: writes a secret or a pointer to
        # one through it, or lets it escape; and writes a secret through, or
        # lets escape, a pointer it loads from the memory behind it: from
        # anywhere in it (the region ('deref', i)), or from the byte offsets
        # it names (the regions ('field', (i, offset))).
        self.writes = [False] * n
        self.writes_refs = [False] * n
        self.escapes = [False] * n
        self.writes_deref = [False] * n
        self.escapes_deref = [False] * n
        self.writes_field = [frozenset()] * n
        self.escapes_field = [frozenset()] * n
        # And through, or of, a pointer it loads from the memory such a
        # pointer points to, two pointers away (the region ('deref2', i)).
        self.writes_deref2 = [False] * n
        self.escapes_deref2 = [False] * n
        # What it returns: a secret value, and the memory a returned pointer
        # may point into, a caller's (('param', i)), the heap, or a static.
        self.ret_secret = False
        self.ret_regions = set()
        self.vals = {}
        # Each stack slot: whether it holds a secret, a pointer to secret
        # memory, the regions the pointers stored in it point into, and
        # whether its address escaped, after which the scan cannot follow it.
        # The pointers stored in a slot are also kept by the byte offset
        # they were stored at, when it is known, and apart when it is not.
        self.slots = {}
        self.slot_refs = {}
        self.pts = {}
        self.pts_at = {}
        self.pts_loose = {}
        self.escaped = set()
        self.callers = set()

    def summary(self):
        return (list(self.writes), list(self.writes_refs), list(self.escapes),
                list(self.writes_deref), list(self.escapes_deref), list(self.writes_field),
                list(self.escapes_field), list(self.writes_deref2), list(self.escapes_deref2),
                self.ret_secret, frozenset(self.ret_regions))


def join_lines(body):
    insts, current = [], None
    for line in body:
        stripped = line.strip()
        if not stripped or stripped.startswith(';') or not line.startswith(' '):
            continue
        if line.startswith('    ') or stripped.startswith(']'):
            current += ' ' + stripped
        else:
            if current is not None:
                insts.append(current)
            current = stripped
    if current is not None:
        insts.append(current)
    return insts


def compile_inst(text):
    dbg = re.search(r'!dbg !(\d+)', text)
    dbg = int(dbg.group(1)) if dbg else None
    body = ATTACHMENT.split(text, 1)[0]
    result = re.match(r'(%' + NAME + r') = (.*)$', body)
    res, rest = (result.group(1), result.group(2)) if result else (None, body)
    words = rest.split()
    op = words[1] if words[0] in ('tail', 'musttail', 'notail') else words[0]
    if op in ('call', 'invoke'):
        asm = ASM.search(rest)
        if asm:
            callee, open_at, prefix = None, asm.end() - 1, rest[: asm.start()]
        else:
            m = CALLEE.search(rest)
            callee, open_at, prefix = m.group(1), m.end() - 1, rest[: m.start()]
        texts = [a for a in split_top(rest[open_at + 1 : closing(rest, open_at)]) if a]
        args = [(a.split()[0] == 'ptr', refs(a)) for a in texts]
        attrs = [attributes(a) for a in texts]
        ret_type = prefix.rstrip()
        ret_type = ret_type[ret_type.rfind('{') :] if ret_type.endswith('}') else ret_type.split()[-1]
        return ('call', res, dbg, callee, args, res is not None and has_ptr(ret_type), attrs)
    if op == 'alloca':
        return ('alloca', res, dbg)
    if op == 'load':
        loaded = re.sub(r'^load\s+(?:atomic\s+)?(?:volatile\s+)?', '', rest)
        loaded_type, address = split_top(loaded)[:2]
        return ('load', res, dbg, refs(address), has_ptr(loaded_type), loaded_type.strip() == 'ptr')
    if op == 'store':
        value, address = split_top(re.sub(r'^store\s+(?:atomic\s+)?(?:volatile\s+)?', '', rest))[:2]
        return ('store', res, dbg, refs(value), refs(address), value.split()[0] == 'ptr')
    if op in ('atomicrmw', 'cmpxchg'):
        # Reads and writes memory: the address, then the value written last,
        # before the alignment LLVM prints after it.
        parts = split_top(re.sub(r'^\w+\s+(?:weak\s+)?(?:volatile\s+)?(?:\w+\s+(?=ptr))?', '', rest))
        parts = [part for part in parts if not part.startswith('align ')]
        return ('exchange', res, dbg, refs(parts[0]), refs(parts[-1]))
    if op == 'phi':
        incoming = re.findall(r'\[([^\[\]]*)\]', rest)
        return ('phi', res, dbg, [r for group in incoming for r in refs(group)[:-1]])
    if op in ('select', 'switch'):
        parts = split_top(rest)
        return (op, res, dbg, refs(parts[0]), [r for p in parts[1:] for r in refs(p)])
    if op == 'br':
        return ('branch', res, dbg, refs(rest))
    if op == 'ret':
        return ('ret', res, dbg, refs(rest))
    if op in ('landingpad', 'resume', 'unreachable', 'fence'):
        return ('skip', res, dbg)
    if op in DIVISIONS:
        return ('divide', res, dbg, refs(rest))
    if op == 'inttoptr':
        return ('inttoptr', res, dbg, refs(rest))
    offset = OFFSET.match(rest)
    return ('value', res, dbg, refs(rest), (offset.group(1), int(offset.group(2))) if offset else None)


class Module:
    def __init__(self, path):
        self.path, self.siblings, self.canonical = path, {}, None
        self.funcs, self.meta, self.chains, self.readonly, aliases = {}, {}, {}, {}, {}
        with open(path) as f:
            lines = f.read().split('\n')
        # The folder of the crate the module compiles, from its source file
        # name (oxi_ssl_hash.<hash>-cgu.0 is crates/oxi-ssl-hash/).
        self.crate = None
        for line in lines[:5]:
            m = re.match(r'source_filename = "(\w+?)\.', line)
            if m:
                self.crate = 'crates/%s/' % m.group(1).replace('_', '-')
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.startswith('define '):
                start = i
                while lines[i] != '}':
                    i += 1
                fn = Function(line, lines[start + 1 : i])
                self.funcs[fn.name] = fn
            elif line[:2] in NUMBERED:
                # Read when first asked for (node).
                self.meta[int(line[1 : line.index(' ')])] = line
            elif line.startswith('@'):
                m = ALIAS.match(line)
                if m:
                    aliases[m.group(1)] = m.group(2)
            elif line.startswith('declare '):
                m = CALLEE.search(line)
                if m:
                    open_at = m.end() - 1
                    params = [p for p in split_top(line[open_at + 1 : closing(line, open_at)]) if p]
                    self.readonly[m.group(1)[1:]] = ['readonly' in attributes(p) for p in params]
            i += 1
        # LLVM merges functions with the same body and keeps each other
        # name as an alias of the one it kept, which a call or a root may
        # name: each alias stands for that function.
        for alias, target in aliases.items():
            while target in aliases and aliases[target] != target:
                target = aliases[target]
            if target in self.funcs:
                self.funcs.setdefault(alias, self.funcs[target])

    def function(self, name):
        """The function the module defines under `name`, or under the name
        another build of its crate gives the same item (canonical)."""
        if name in self.funcs:
            return self.funcs[name]
        if self.canonical is None:
            self.canonical = {}
            for own in sorted(self.funcs):
                self.canonical.setdefault(canonical(own), own)
        own = self.canonical.get(canonical(name))
        return self.funcs[own] if own else None

    def sibling(self, crate):
        """The module of another crate of the workspace, `crate` as a v0
        symbol names it, compiled for the same target into the same folder
        as this one (scripts/ct-check.sh names each `TARGET-PACKAGE.ll`),
        or None."""
        if crate not in self.siblings:
            self.siblings[crate] = None
            folder, name = self.path.rsplit('/', 1) if '/' in self.path else ('.', self.path)
            own = self.crate.split('/')[1] if self.crate else None
            if own and name.endswith('-%s.ll' % own) and crate.startswith('oxi_ssl_'):
                other = '%s/%s-%s.ll' % (folder, name[: -len('-%s.ll' % own)], crate.replace('_', '-'))
                if os.path.exists(other):
                    self.siblings[crate] = Module(other)
        return self.siblings[crate]

    def node(self, number):
        """The kind and fields of metadata node !number, a location, a scope
        or a file, or None."""
        found = self.meta.get(number)
        if isinstance(found, str):
            m = META.match(found)
            found = self.meta[number] = (m.group(2), dict(FIELD.findall(m.group(3)))) if m else None
        return found

    def source_name(self, fn):
        """The name the debug information gives `fn`, such as `release_if`
        or `absorb<136>`, without generic arguments; None without it."""
        kind, fields = self.node(fn.dbg) or (None, {})
        if kind != 'DISubprogram' or 'name' not in fields:
            return None
        return fields['name'].strip('"').split('<', 1)[0]

    def frames(self, dbg):
        """(file, directory, line, function) per frame, innermost first."""
        if dbg in self.chains:
            return self.chains[dbg]
        out, start = [], dbg
        while dbg is not None:
            kind, fields = self.node(dbg)
            if kind == 'DILocation':
                line, scope, dbg = fields.get('line', '0'), fields['scope'], fields.get('inlinedAt')
            else:
                line, scope, dbg = fields.get('line', '0'), '!%d' % dbg, None
            node, function = int(scope[1:]), '?'
            while True:
                skind, sfields = self.node(node)
                if skind == 'DISubprogram':
                    function = sfields.get('name', '"?"').strip('"')
                    break
                node = int(sfields['scope'][1:])
            _, ffields = self.node(int(self.node(int(scope[1:]))[1]['file'][1:]))
            out.append((ffields['filename'].strip('"'), ffields['directory'].strip('"'), line, function))
            dbg = int(dbg[1:]) if dbg else None
        self.chains[start] = out
        return out


class Analysis:
    def __init__(self, module, scopes, public, strict=False, rooted=(), declassify=(), depth=0):
        self.m, self.declassify, self.depth = module, set(declassify), depth
        # What a function of another crate does when called with given
        # secrets, by (crate, symbol, secrets), from its own crate's module.
        self.outside, self.dirty = {}, {}
        self.public = set(public) | self.declassify
        self.scopes = (scopes,) if isinstance(scopes, str) else tuple(scopes)
        self.strict, self.rooted = strict, list(rooted)
        self.queue, self.reached = [], set()
        self.findings, self.secret_in_scope = [], 0
        self.calls, self.reporting = {}, False
        # What the reporting pass sees: every instruction it would flag, and
        # every call given a secret to a function the module defines.
        self.flagged, self.module_calls = [], []

    def enqueue(self, fn):
        self.reached.add(fn.name)
        if fn not in self.queue:
            self.queue.append(fn)

    def run(self, roots):
        for fn, secret_params in roots:
            for i, pointers in secret_params:
                if pointers:
                    fn.param_refs[i] = True
                    continue
                fn.param_pointee[i] = True
                fn.param_secret[i] = fn.param_secret[i] or not fn.param_is_ptr[i]
            self.enqueue(fn)
        self.settle()
        for name in sorted(self.reached):
            self.step(self.m.funcs[name], True)
        self.report()

    def settle(self):
        while self.queue:
            fn = self.queue.pop(0)
            before = fn.summary()
            while self.step(fn, False):
                pass
            if fn.summary() != before:
                for caller in fn.callers:
                    self.enqueue(caller)

    def outside_summary(self, name, given):
        """What the function `name` of another crate of the workspace does
        when its parameters get `given`, (secret, pointee, refs) each: the
        same summary a function of this module has, found by analysing it
        in its own crate's module beside this one; None when that module
        is not there or the function is not in it."""
        if self.depth >= 2:
            return None
        # A generic lives in the crate that instantiated it, which a symbol
        # names at its end.
        module = fn = None
        for crate in [instantiator(name) or '', path_of(name)[0]]:
            module = self.m.sibling(crate) if crate.startswith('oxi_ssl_') else None
            fn = module.function(name) if module else None
            if fn:
                break
        if fn is None:
            return None
        key = (crate, name, given)
        if key not in self.outside:
            for other in self.dirty.pop(crate, ()):
                module.funcs[other].reset()
            sub = Analysis(module, (), set(), False, (), self.declassify, self.depth + 1)
            sub.outside, sub.dirty = self.outside, self.dirty
            for i, (is_secret, pointee, refs) in enumerate(given[: len(fn.params)]):
                fn.param_secret[i] = is_secret
                fn.param_pointee[i] = pointee
                fn.param_refs[i] = refs
            sub.enqueue(fn)
            sub.settle()
            self.dirty[crate] = set(sub.reached)
            self.outside[key] = fn.summary() + (len(fn.params),)
        return self.outside[key]

    def step(self, fn, report):
        changed = False
        self.reporting = report

        def val(name):
            if name[0] == '@':
                return False, frozenset([GLOBAL])
            if name in fn.params:
                i = fn.params.index(name)
                return fn.param_secret[i], frozenset([('param', i)]) if fn.param_is_ptr[i] else EMPTY
            return fn.vals.get(name, (False, EMPTY))

        def secret(names):
            return any(val(n)[0] for n in names)

        def regions(names):
            out = set()
            for n in names:
                out |= val(n)[1]
            return frozenset(out)

        def holds(r):
            """Whether loads from region r read a secret."""
            if r == HEAP:
                return True
            if r == GLOBAL:
                return False
            kind, key = r
            if kind == 'slot':
                return bool(fn.slots.get(key)) or key in fn.escaped
            if kind == 'param':
                return (fn.param_pointee[key] or fn.writes[key] or
                        (fn.escapes[key] and not fn.param_fixed[key]))
            return True

        def pointee(regs):
            return any(holds(r) for r in regs)

        def reaches(regs):
            """Whether memory in regs holds a secret or a pointer to one."""
            for r in regs:
                if holds(r):
                    return True
                if r != GLOBAL:
                    kind, key = r
                    if fn.slot_refs.get(key) if kind == 'slot' else (
                            fn.param_refs[key] or fn.writes_refs[key]):
                        return True
            return False

        def targets(regs, unknown=True):
            """Where a pointer loaded from memory in regs may point: what was
            stored in a slot the scan follows, what a caller's pointers point
            to, and the heap, unless `unknown` is false."""
            out = {HEAP} if unknown else set()
            for r in regs:
                if r in (HEAP, GLOBAL):
                    continue
                kind, key = r
                if kind == 'slot' and key not in fn.escaped:
                    out |= fn.pts.get(key, set())
                elif kind == 'param':
                    out.add(('deref', key))
                elif kind in ('deref', 'field'):
                    out.add(('deref2', key if kind == 'deref' else key[0]))
            return out if unknown else out - {HEAP}

        def loaded(names):
            """Where a pointer loaded from the addresses `names` may point:
            for a slot or a parameter at a known offset, only where the
            pointers stored there point."""
            out = {HEAP}
            for name in names:
                place = fn.place(name)
                if place and place[0] == 'slot' and place[1] not in fn.escaped:
                    out |= fn.pts_at.get(place[1], {}).get(place[2], set())
                    out |= fn.pts_loose.get(place[1], set())
                elif place and place[0] == 'param':
                    out.add(('field', (place[1], place[2])))
                else:
                    out |= targets(regions([name]))
            return out

        def fields(names, offsets):
            """Where the pointers at the byte `offsets` of the memory at
            `names` point."""
            out = set()
            for name in names:
                place = fn.place(name)
                if place and place[0] == 'slot' and place[1] not in fn.escaped:
                    at = fn.pts_at.get(place[1], {})
                    for offset in offsets:
                        out |= at.get(place[2] + offset, set())
                    out |= fn.pts_loose.get(place[1], set())
                elif place and place[0] == 'param':
                    out |= {('field', (place[1], place[2] + offset)) for offset in offsets}
                else:
                    out |= targets(regions([name]), False)
            return out

        def mark(regs, inst=None):
            """A secret is written into regs: a stack slot or a caller's
            memory now holds one, and a static must never."""
            nonlocal changed
            for r in regs:
                if r == HEAP:
                    continue
                if r == GLOBAL:
                    if inst is not None:
                        flag(inst, 'a secret stored to a static')
                    continue
                kind, key = r
                if kind == 'slot' and not fn.slots.get(key):
                    fn.slots[key] = changed = True
                if kind == 'param' and not fn.writes[key] and not fn.param_fixed[key]:
                    fn.writes[key] = changed = True
                if kind == 'deref' and not fn.writes_deref[key]:
                    fn.writes_deref[key] = changed = True
                if kind == 'field' and key[1] not in fn.writes_field[key[0]]:
                    fn.writes_field[key[0]] |= {key[1]}
                    changed = True
                if kind == 'deref2' and not fn.writes_deref2[key]:
                    fn.writes_deref2[key] = changed = True

        def mark_refs(regs):
            """A pointer to secret memory is written into regs."""
            nonlocal changed
            for r in regs:
                if r in (HEAP, GLOBAL):
                    continue
                kind, key = r
                if kind == 'slot' and not fn.slot_refs.get(key):
                    fn.slot_refs[key] = changed = True
                if kind == 'param' and not fn.writes_refs[key] and not fn.param_fixed[key]:
                    fn.writes_refs[key] = changed = True

        def escape(regs):
            """The address of memory in regs escapes the scan's tracking, and
            so do the pointers stored in it."""
            nonlocal changed
            todo = list(regs)
            while todo:
                r = todo.pop()
                if r in (HEAP, GLOBAL):
                    continue
                kind, key = r
                if kind == 'slot' and key not in fn.escaped:
                    fn.escaped.add(key)
                    changed = True
                    todo.extend(fn.pts.get(key, ()))
                if kind == 'param' and not fn.escapes[key]:
                    fn.escapes[key] = changed = True
                if kind == 'deref' and not fn.escapes_deref[key]:
                    fn.escapes_deref[key] = changed = True
                if kind == 'field' and key[1] not in fn.escapes_field[key[0]]:
                    fn.escapes_field[key[0]] |= {key[1]}
                    changed = True
                if kind == 'deref2' and not fn.escapes_deref2[key]:
                    fn.escapes_deref2[key] = changed = True

        def define(res, is_secret, regs):
            nonlocal changed
            old = fn.vals.get(res, (False, EMPTY))
            new = (old[0] or is_secret, old[1] | regs)
            if new != old:
                fn.vals[res] = new
                changed = True

        def flag(inst, what):
            if report:
                self.flagged.append((fn, inst, what))

        def store(inst, secret_value, pointed, address, at=()):
            """A store, or a copy, into the memory in `address` of a value
            that is secret or not and may point into the regions `pointed`.
            A pointer stored in a stack slot the scan follows is remembered
            there, by its offset when `at`, the address stored to, gives it;
            stored anywhere else, what it points to escapes."""
            nonlocal changed
            if secret_value:
                mark(address, inst)
            if not pointed:
                return
            if reaches(pointed):
                mark_refs(address)
            place = fn.place(at[0]) if len(at) == 1 else None
            for r in address or {HEAP}:
                if r != HEAP and r != GLOBAL and r[0] == 'slot' and r[1] not in fn.escaped:
                    for held in (fn.pts.setdefault(r[1], set()),
                                 fn.pts_at.setdefault(r[1], {}).setdefault(place[2], set())
                                 if place and place[:2] == ('slot', r[1]) else
                                 fn.pts_loose.setdefault(r[1], set())):
                        if not pointed <= held:
                            held |= pointed
                            changed = True
                else:
                    escape(pointed)

        ops = types.SimpleNamespace(secret=secret, regions=regions, pointee=pointee, reaches=reaches,
                                    targets=targets, fields=fields, mark=mark, mark_refs=mark_refs,
                                    escape=escape, define=define, flag=flag, store=store)
        for inst in fn.insts:
            kind, res = inst[0], inst[1]
            if report and kind != 'skip' and self.in_scope(fn, inst):
                operands = [r for part in inst[3:] if isinstance(part, list) for r in part]
                if kind == 'call':
                    operands = [r for _, rs in inst[4] for r in rs]
                if (secret(operands) or (kind in ('load', 'exchange') and pointee(regions(inst[3])))
                        or (kind == 'call' and any(reaches(regions(rs)) for _, rs in inst[4]))):
                    self.secret_in_scope += 1
            if kind == 'alloca':
                define(res, False, frozenset([('slot', res)]))
            elif kind == 'load':
                _, _, _, address, loads_ptr, one_ptr = inst
                if secret(address):
                    flag(inst, 'load from a secret address')
                if loads_ptr:
                    # A load of more than one pointer reads them at offsets
                    # the scan does not follow.
                    define(res, False, frozenset(loaded(address) if one_ptr else
                                                 targets(regions(address))))
                else:
                    define(res, secret(address) or pointee(regions(address)), EMPTY)
            elif kind == 'store':
                _, _, _, value, address, one_ptr = inst
                if secret(address):
                    flag(inst, 'store to a secret address')
                store(inst, secret(value), regions(value), regions(address),
                      address if one_ptr else ())
            elif kind == 'exchange':
                _, _, _, address, value = inst
                if secret(address):
                    flag(inst, 'store to a secret address')
                define(res, secret(value) or secret(address) or pointee(regions(address)), EMPTY)
                store(inst, secret(value), regions(value), regions(address))
            elif kind in ('select', 'switch', 'branch'):
                condition = inst[3]
                if secret(condition):
                    flag(inst, '%s on a secret condition' % ('br' if kind == 'branch' else kind))
                if kind == 'select':
                    define(res, secret(condition) or secret(inst[4]), regions(inst[4]))
            elif kind == 'ret':
                if secret(inst[3]) and not fn.ret_secret:
                    fn.ret_secret = changed = True
                returned = {HEAP if r not in (HEAP, GLOBAL) and r[0] in ('slot', 'deref2') else
                            ('deref', r[1][0]) if r not in (HEAP, GLOBAL) and r[0] == 'field' else r
                            for r in regions(inst[3])}
                if not returned <= fn.ret_regions:
                    fn.ret_regions |= returned
                    changed = True
            elif kind == 'divide':
                if secret(inst[3]):
                    flag(inst, 'division by or of a secret')
                define(res, secret(inst[3]), EMPTY)
            elif kind == 'inttoptr':
                define(res, secret(inst[3]), frozenset([HEAP]))
            elif kind in ('value', 'phi'):
                define(res, secret(inst[3]), regions(inst[3]))
            elif kind == 'call':
                self.call(fn, inst, ops)
        return changed

    def call(self, fn, inst, ops):
        _, res, _, callee, args, returns_ptr, attrs = inst
        secret, regions = ops.secret, ops.regions
        name = callee[1:] if callee and callee[0] == '@' else None
        base = name.split('.')[1] if name and name.startswith('llvm.') else name
        if name and name.startswith(REDUCTION):
            base = name[len(REDUCTION) :].split('.')[0]
        if base in MEMORY and len(args) >= 3:
            # The intrinsics and the C functions alike.
            dst, src, length = args[0][1], args[1][1], args[2][1]
            if secret(dst) or secret(length) or (base != 'memset' and secret(src)):
                ops.flag(inst, '%s with a secret address or length' % base)
            if base == 'memset':
                ops.store(inst, secret(src), EMPTY, regions(dst))
            else:
                ops.store(inst, ops.pointee(regions(src)),
                          frozenset(ops.targets(regions(src))) if ops.reaches(regions(src)) else
                          frozenset(ops.targets(regions(src), False)), regions(dst))
            if res:
                ops.define(res, False, regions(dst))
            return
        if name and name.startswith('llvm.'):
            if base in ('lifetime', 'experimental', 'assume', 'dbg'):
                return
            operands = [r for _, rs in args for r in rs]
            if base in CHECKED_INTRINSICS and secret(operands):
                ops.flag(inst, '%s of a secret' % name.rsplit('.', 1)[0])
            if res:
                ops.define(res, secret(operands), regions(operands) if returns_ptr else EMPTY)
            return
        target = self.m.funcs.get(name) if name else None
        carriers = [i for i, (is_ptr, rs) in enumerate(args)
                    if secret(rs) or (is_ptr and ops.reaches(regions(rs)))]
        if target is None:
            if callee and callee[0] == '%' and secret([callee]):
                ops.flag(inst, 'call through a secret pointer')
            path = path_of(name) if name else None
            released = bool(path) and path[-1] in self.declassify
            if carriers and callee:
                strong = {i for i, (is_ptr, rs) in enumerate(args)
                          if secret(rs) or (is_ptr and ops.pointee(regions(rs)))}
                self.extern_call(fn, inst, name, ops.flag, set(carriers), strong)
            # What the callee does is read in its own crate's IR. Given no
            # secret, it writes and returns none, whatever it reads behind
            # its pointers, but what it lets escape still escapes.
            if name and not (allowed(path) or variable_time(path)):
                given = tuple((secret(rs), is_ptr and ops.pointee(regions(rs)),
                               is_ptr and ops.reaches(regions(rs))) for is_ptr, rs in args)
                summary = self.outside_summary(name, given)
                if summary:
                    self.apply(inst, args, attrs, returns_ptr, summary, ops, released,
                               bool(carriers))
                    return
            declared = self.m.readonly.get(name, []) if name else []
            # The scan cannot read the callee, and assumes what it cannot
            # check. It may write a secret it is given through the pointers
            # it finds behind its arguments, and into an argument's memory
            # when the secret comes from another argument. A secret given
            # only behind pointers goes into a value returned in memory
            # (sret) as a pointer, never as a value: secrets are built in
            # place behind a pointer (CONTRIBUTING.md, rule 2). Allocation,
            # the panics and the variable-time routines write no secret.
            # Anything two pointers away escapes.
            values = [secret(rs) or (is_ptr and ops.pointee(regions(rs))) for is_ptr, rs in args]
            writes = carriers and callee and not (path and (allowed(path) or variable_time(path)))
            for i, ((is_ptr, rs), attr) in enumerate(zip(args, attrs)):
                if not is_ptr:
                    continue
                near = ops.targets(regions(rs), False)
                ops.escape(ops.targets(near, False))
                if not writes:
                    continue
                ops.mark(near, inst)
                if 'readonly' in attr or (i < len(declared) and declared[i]):
                    continue
                from_values = any(v for j, v in enumerate(values) if j != i)
                from_refs = any(j != i for j in carriers)
                if 'sret' in attr and released:
                    ops.mark_refs(regions(rs))
                elif from_values or (from_refs and 'sret' not in attr):
                    ops.mark(regions(rs), inst)
                elif from_refs or i in carriers:
                    ops.mark_refs(regions(rs))
            if res:
                # A returned pointer may point into what any pointer it was
                # given points to, as well as anywhere else.
                pointed = {HEAP} if returns_ptr else set()
                for (is_ptr, rs), attr in zip(args, attrs):
                    if returns_ptr and is_ptr and 'keeps' in attr:
                        pointed |= regions(rs)
                ops.define(res, bool(carriers) and not returns_ptr and not released,
                           frozenset(pointed))
            return
        target.callers.add(fn)
        released = self.m.source_name(target) in self.declassify
        for i, (is_ptr, rs) in enumerate(args[: len(target.params)]):
            if secret(rs) and not target.param_secret[i]:
                target.param_secret[i] = True
                self.enqueue(target)
            if is_ptr and ops.pointee(regions(rs)) and not target.param_pointee[i]:
                target.param_pointee[i] = True
                self.enqueue(target)
            if is_ptr and ops.reaches(regions(rs)) and not target.param_refs[i]:
                target.param_refs[i] = True
                self.enqueue(target)
            if target.writes[i] and released and 'sret' in attrs[i]:
                ops.mark_refs(regions(rs))
            elif target.writes[i]:
                ops.mark(regions(rs), inst)
            if target.writes_refs[i]:
                ops.mark_refs(regions(rs))
            if target.escapes[i]:
                ops.escape(regions(rs))
            if is_ptr:
                near = ops.targets(regions(rs), False)
                if target.writes_deref[i]:
                    ops.mark(near, inst)
                elif target.writes_field[i]:
                    ops.mark(ops.fields(rs, target.writes_field[i]), inst)
                if target.escapes_deref[i]:
                    ops.escape(near)
                elif target.escapes_field[i]:
                    ops.escape(ops.fields(rs, target.escapes_field[i]))
                # What lies two pointers away the callee writes or lets
                # escape as it says; anything further away escapes.
                far = ops.targets(near, False)
                if target.writes_deref2[i]:
                    ops.mark(far, inst)
                if target.escapes_deref2[i]:
                    ops.escape(far)
                ops.escape(ops.targets(far, False))
        if target.name not in self.reached:
            self.enqueue(target)
        if self.reporting and carriers:
            self.module_calls.append((fn, inst, target))
        if res:
            pointed = set()
            for r in target.ret_regions if returns_ptr else ():
                if r in (HEAP, GLOBAL):
                    pointed.add(r)
                elif r[1] < len(args) and r[0] == 'param':
                    pointed |= regions(args[r[1]][1])
                elif r[1] < len(args):
                    pointed |= ops.targets(regions(args[r[1]][1]))
            ops.define(res, target.ret_secret and not released, frozenset(pointed))

    def apply(self, inst, args, attrs, returns_ptr, summary, ops, released, carried):
        """Applies to a call what the callee does, from its summary; to a call
        given no secret (not `carried`), only what the callee lets escape."""
        (writes, writes_refs, escapes, writes_deref, escapes_deref, writes_field, escapes_field,
         writes_deref2, escapes_deref2, ret_secret, ret_regions, n) = summary
        if not carried:
            writes = writes_refs = writes_deref = writes_deref2 = [False] * n
            writes_field, ret_secret = [EMPTY] * n, False
        regions = ops.regions
        for i, (is_ptr, rs) in enumerate(args[:n]):
            if writes[i] and released and 'sret' in attrs[i]:
                ops.mark_refs(regions(rs))
            elif writes[i]:
                ops.mark(regions(rs), inst)
            if writes_refs[i]:
                ops.mark_refs(regions(rs))
            if escapes[i]:
                ops.escape(regions(rs))
            if is_ptr:
                near = ops.targets(regions(rs), False)
                if writes_deref[i]:
                    ops.mark(near, inst)
                elif writes_field[i]:
                    ops.mark(ops.fields(rs, writes_field[i]), inst)
                if escapes_deref[i]:
                    ops.escape(near)
                elif escapes_field[i]:
                    ops.escape(ops.fields(rs, escapes_field[i]))
                far = ops.targets(near, False)
                if writes_deref2[i]:
                    ops.mark(far, inst)
                if escapes_deref2[i]:
                    ops.escape(far)
                ops.escape(ops.targets(far, False))
        res = inst[1]
        if res:
            pointed = set()
            for r in ret_regions if returns_ptr else ():
                if r in (HEAP, GLOBAL):
                    pointed.add(r)
                elif r[1] < len(args) and r[0] == 'param':
                    pointed |= regions(args[r[1]][1])
                elif r[1] < len(args):
                    pointed |= ops.targets(regions(args[r[1]][1]))
            ops.define(res, ret_secret and not released, frozenset(pointed))

    def extern_call(self, fn, inst, name, flag, carriers, strong):
        """Records a secret given to a function the module does not define,
        or through a pointer (name None), in the parameters `carriers`, of
        which `strong` get a secret value or secret memory rather than only
        pointers to secrets, and flags it if it must be."""
        path = path_of(name) if name else ['(through a pointer)']
        shown = '::'.join(path)
        if variable_time(path):
            flag(inst, 'variable-time %s on a secret' % shown)
            cover = 'variable time'
        elif name and allowed(path):
            cover = 'allowed'
        else:
            roots = [(scan, held, pointers) for scan, crate, symbol, held, pointers in self.rooted
                     if name and crate in (path[0], instantiator(name)) and names(symbol, name)]
            # What each root leaves uncovered: parameters it holds public,
            # and parameters given secret memory that it holds as pointers.
            holes = [(scan, carriers - held - pointers, (strong - held) & pointers)
                     for scan, held, pointers in roots]
            scans = sorted({scan for scan, public, as_pointers in holes if not public | as_pointers})
            public, as_pointers = min(((p, a) for _, p, a in holes), key=lambda h: len(h[0] | h[1])) \
                if holes else (EMPTY, EMPTY)
            missing = ', '.join('#%d' % i for i in sorted(public or as_pointers))
            held_as = 'public' if public else 'as pointers to secrets only'
            if scans:
                cover = 'root of ' + ', '.join(scans)
            elif roots:
                cover = 'root of %s, which holds %s %s' % (
                    ', '.join(sorted({scan for scan, _, _ in holes})), missing, held_as)
            else:
                cover = 'not scanned'
            if not scans and name and standard(path):
                flag(inst, 'call to %s, which the allowlist does not name, with a secret' % shown)
            elif self.strict and roots and not scans:
                flag(inst, 'call to %s with a secret in %s, which its root holds %s'
                     % (shown, missing, held_as))
            elif self.strict and not scans:
                flag(inst, 'call to %s, which no scan roots, with a secret' % shown)
        if self.reporting:
            key = (shown, cover)
            self.calls[key] = self.calls.get(key, 0) + 1

    def attribution(self, fn, inst):
        """The frame of the instruction's inline chain that its code counts
        as, and the frames from the instruction out to it. Walking out from
        the instruction, that is the first frame in scope. Code of the
        standard library, a dependency or another crate counts as the code of
        the frame that runs it; code of another file of the module's own
        crate counts as that file's, which the scans whose scope holds it
        cover, so the frame is None and no frames are given. With no frame in
        scope, the frame is None and all the frames are given."""
        frames = self.m.frames(inst[2] if inst[2] is not None else fn.dbg)
        for i, frame in enumerate(frames):
            if any(scope in frame[0] for scope in self.scopes):
                return frame, frames[: i + 1]
            if self.m.crate and frame[0].startswith(self.m.crate):
                return None, []
        return None, frames

    def in_scope(self, fn, inst):
        return self.attribution(fn, inst)[0] is not None

    def exempt(self, frames):
        """Whether the code of these frames, from an instruction out to the
        frame it counts as, is a --public function's, or the standard
        library's drop glue: freeing and wiping memory, whose size is public,
        as the allowlist takes allocation to be. Glue is exempt only when
        every frame inside the one the code counts as is the standard
        library's or zeroize's, which wipes memory of the size it is given,
        so a Drop impl of another crate or dependency that the glue runs is
        reported."""
        standard_only = all(f[1].startswith('/rustc/') or WIPING.search(f[1]) for f in frames[:-1])
        for f in frames:
            name = f[3].split('<', 1)[0]
            if f[3] in self.public or name in self.public:
                return True
            if standard_only and name in DROP_GLUE and f[1].startswith('/rustc/'):
                return True
        return False

    def report(self):
        """Turns what the reporting pass flagged into findings: in scope at
        the frame the code counts as, and outside it at the scoped calls
        that reach it, through callees outside the scope."""
        outside = {}
        for fn, inst, what in self.flagged:
            frame, frames = self.attribution(fn, inst)
            if self.exempt(frames):
                continue
            if frame:
                self.findings.append('%s:%s in %s: %s' % (frame[0], frame[2], frame[3], what))
            elif frames and fn.name not in outside:
                outside[fn.name] = '%s at %s:%s' % (what, frames[0][0], frames[0][2])
        edges, sites = {}, []
        for fn, inst, target in self.module_calls:
            frame, frames = self.attribution(fn, inst)
            if frame:
                if not self.exempt(frames):
                    sites.append((frame, target))
            elif frames:
                edges.setdefault(fn.name, set()).add(target.name)
        changed = True
        while changed:
            changed = False
            for name, callees in edges.items():
                for callee in sorted(callees):
                    if name not in outside and callee in outside:
                        outside[name] = outside[callee]
                        changed = True
        for frame, target in sites:
            hit = outside.get(target.name)
            if hit:
                self.findings.append('%s:%s in %s: call to %s, outside the scope: %s' % (
                    frame[0], frame[2], frame[3], '::'.join(path_of(target.name)), hit))


def parameter(fn, symbol, name):
    """The index of a root's parameter given by its IR name or as #N."""
    if name.startswith('#') and name[1:].isdigit():
        if int(name[1:]) < len(fn.params):
            return int(name[1:])
    elif '%' + name in fn.params:
        return fn.params.index('%' + name)
    sys.exit('ct-taint: %s has no parameter %s (it has %s)' % (symbol, name, ', '.join(fn.params)))


def names(symbol, name):
    """Whether the root symbol `symbol` names the function `name`: it is a
    substring of it, where each `*` stands for any run of characters, such as
    the disambiguator of another crate, which differs between targets."""
    if '*' not in symbol:
        return symbol in name
    return re.search('.*'.join(map(re.escape, symbol.split('*'))), name) is not None


def resolve(module, path, specs):
    """Each root spec's function, and the index of each of its secret
    parameters with whether it holds only pointers to secrets (&PARAM)."""
    roots = []
    for spec in specs:
        symbol, _, names_ = spec.partition(':')
        matches = list({id(module.funcs[name]): module.funcs[name] for name in module.funcs
                        if names(symbol, name)}.values())
        if len(matches) != 1:
            sys.exit('ct-taint: %d functions match %s in %s' % (len(matches), symbol, path))
        fn, params = matches[0], []
        for name in names_.split(','):
            if name:
                index = parameter(fn, symbol, name.lstrip('&'))
                if name.startswith('&') and not fn.param_is_ptr[index]:
                    sys.exit('ct-taint: %s: %s is not a pointer' % (symbol, name))
                params.append((index, name.startswith('&')))
        roots.append((symbol, fn, params))
    return roots


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == '--resolve':
        path = sys.argv[2]
        for symbol, _, params in resolve(Module(path), path, sys.argv[3:]):
            print('%s:%s' % (symbol, ','.join('&%d' % i if pointers else str(i)
                                              for i, pointers in params)))
        return
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    path, args = sys.argv[1], sys.argv[3:]
    scopes, public, rooted, root_specs, strict = [sys.argv[2]], set(), [], [], False
    declassify = set()
    while args:
        if args[0] in ('--public', '--scope', '--rooted', '--declassify'):
            option, value, args = args[0], args[1], args[2:]
            if option == '--public':
                public.add(value)
            elif option == '--declassify':
                declassify.add(value)
            elif option == '--scope':
                scopes.append(value)
            else:
                scan, crate, symbol, indexes = value.split(':', 3)
                indexes = [i for i in indexes.split(',') if i]
                rooted.append((scan, crate, symbol,
                               frozenset(int(i) for i in indexes if not i.startswith('&')),
                               frozenset(int(i[1:]) for i in indexes if i.startswith('&'))))
        elif args[0] == '--strict-calls':
            strict, args = True, args[1:]
        else:
            root_specs.append(args.pop(0))
    module = Module(path)
    roots = [(fn, indexes) for _, fn, indexes in resolve(module, path, root_specs)]
    analysis = Analysis(module, scopes, public, strict, rooted, declassify)
    analysis.run(roots)
    findings = sorted(set(analysis.findings))
    shown = ', '.join(scopes)
    print('%s: %d functions reached, %d instructions in %s handle a secret, %d findings'
          % (path.rsplit('/', 1)[-1], len(analysis.reached), analysis.secret_in_scope, shown, len(findings)))
    for finding in findings:
        print('  ' + finding)
    allowed_calls = sum(n for (_, cover), n in analysis.calls.items() if cover == 'allowed')
    print('  calls out of the module given a secret%s: %d to the allowlist'
          % (' (strict)' if strict else '', allowed_calls))
    for (callee, cover), n in sorted(analysis.calls.items()):
        if cover != 'allowed':
            print('    %s x%d: %s' % (callee, n, cover))
    if analysis.secret_in_scope == 0:
        sys.exit('ct-taint: no secret reaches %s; the roots do not match the code' % shown)
    sys.exit(1 if findings else 0)


if __name__ == '__main__':
    main()
