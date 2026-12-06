#!/usr/bin/env python3
"""Find branches, selects, memory indexes and divisions on secret values in
the optimized LLVM IR of one crate.

    ct-taint.py IR SCOPE [--scope SCOPE]... [--public FUNCTION]...
                [--declassify FUNCTION]... [--strict-calls]
                [--rooted SCAN:CRATE:SYMBOL:INDEXES]... ROOT[:PARAM,...]...
    ct-taint.py --resolve IR ROOT[:PARAM,...]...

Each ROOT is a substring of the symbol of a function in IR, in which a `*`
stands for any run of characters; the memory behind
each named PARAM of a root holds secrets, or for a PARAM that is not a
pointer, its value is secret. A PARAM is the parameter's name in
the IR, such as `key.0` for the pointer of a slice `key`, or `#N` for the
N-th parameter counted from 0, which survives a rename. The scan starts at
the roots and follows every call to a function the module defines. It
reports each instruction whose code is written in a file whose path contains
a SCOPE, or in the standard library called from such a file, and exits 1 if
there is any. Code of a function named by --public reads only public data
that this scan cannot tell from a secret, and is not reported; a name without
generic arguments covers every instantiation of a generic function. A
function named by --declassify is public too, and its caller takes the value
it returns as public: it is where the code releases an outcome its
specification lets show, such as a rejected candidate or a refused key, or a
counter that only the length of the input decides.

A call to a function the module does not define, or through a pointer, that
is given a secret is listed after the summary with what covers it: a root of
another scan (each --rooted names one, with its crate and the indexes of the
parameters that root holds secret), the allowlist (allocation, black_box,
the panic functions, memcpy, memmove, memset), or nothing. A root covers a
call only if it holds secret every parameter the call gives a secret, so a
scan cannot pass a secret where the callee's scan assumed public data. With
--strict-calls, a call that nothing covers is a finding. A call to bcmp,
memcmp, strcmp, strncmp, strlen, strnlen, memchr or memrchr, or to core's
own memchr and memrchr, whose time depends on the bytes it reads, is a
finding in every scan when any argument or the memory behind one is secret.

--resolve prints each ROOT as SYMBOL:INDEXES, its parameters as indexes
counted from 0, which is the form --rooted takes.

What counts as secret:
- the memory behind a root's named parameters;
- all memory reached through a pointer loaded from memory or returned by a
  call: the heap, where every secret of the scoped code lives;
- a stack slot, once a secret is stored or copied into it, or a call that
  sees a secret writes through it;
- every value computed from a secret, and everything a function the module
  does not define returns or writes when it is given a secret: what is
  behind each pointer it is given, except a pointer that it or the call
  marks readonly or readnone, which it does not write through.

What is reported, when the operand named is secret: the condition of a br,
switch or select; the address of a load or store; the address or length of
memcpy, memmove or memset; either operand of a division or remainder; the
operand of llvm.umin, umax, smin, smax, abs, ctlz or cttz, and of the vector
reductions llvm.vector.reduce.umin, umax, smin and smax, which targets
without those instructions lower to branches or table lookups; a secret
argument of a variable-time routine; and, with --strict-calls, a secret given
to a call nothing covers.
"""

import re
import sys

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
CHECKED_INTRINSICS = ('umin', 'umax', 'smin', 'smax', 'abs', 'ctlz', 'cttz')
REDUCTION = 'llvm.vector.reduce.'
DIVISIONS = ('udiv', 'sdiv', 'urem', 'srem')
HEAP, GLOBAL = 'heap', 'global'
EMPTY = frozenset()
VARIABLE_TIME = ('bcmp', 'memcmp', 'strcmp', 'strncmp', 'strlen', 'strnlen', 'memchr', 'memrchr')
CORE_VARIABLE_TIME = (('core', 'slice', 'memchr'), ('memchr', 'memchr_aligned', 'memrchr'))
ALLOWED_C = ('memcpy', 'memmove', 'memset')
ALLOWED_ALLOC = ('__rust_alloc', '__rust_dealloc', '__rust_realloc', '__rust_alloc_zeroed',
                 '__rust_no_alloc_shim_is_unstable_v2', 'handle_alloc_error')
BASE62 = re.compile(r'[0-9A-Za-z]*_')
CRATE_ROOT = re.compile(r'C(?:s[0-9A-Za-z]*_)?(\d+)_?([0-9A-Za-z_]+)')
CONST_DATA = re.compile(r'n?[0-9a-f]*_')


def path_of(symbol):
    """The identifiers of a Rust v0 symbol in order, its crate first, with
    disambiguators, back references and constants skipped: a readable name,
    not a full demangling."""
    if not symbol.startswith('_R'):
        return [symbol]
    symbol = symbol.split('.', 1)[0]
    # A crate root at the end is the crate that instantiated a generic.
    for at in range(len(symbol) - 1, 2, -1):
        tail = CRATE_ROOT.fullmatch(symbol, at) if symbol[at] == 'C' else None
        if tail and len(tail.group(2)) == int(tail.group(1)):
            symbol = symbol[:at]
            break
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


def allowed(path):
    """Whether a callee is on the allowlist: allocation, black_box, the panic
    functions, memcpy, memmove and memset."""
    last, first = path[-1], path[0]
    if len(path) == 1:
        return last in ALLOWED_C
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


def read_only(param_text):
    """Whether a parameter or argument carries LLVM's readonly or readnone:
    the function does not write through the pointer."""
    return re.search(r'\b(?:readonly|readnone)\b', param_text) is not None


class Function:
    def __init__(self, header, body):
        open_at = CALLEE.search(header).end() - 1
        self.name = CALLEE.search(header).group(1)[1:]
        params = split_top(header[open_at + 1 : closing(header, open_at)])
        params = [p for p in params if p and p != '...']
        self.params = [p.split()[-1] for p in params]
        self.param_is_ptr = [p.split()[0] == 'ptr' for p in params]
        dbg = re.search(r'!dbg !(\d+)', header[closing(header, open_at) :])
        self.dbg = int(dbg.group(1)) if dbg else None
        self.insts = [compile_inst(text) for text in join_lines(body)]
        n = len(self.params)
        self.param_secret = [False] * n
        self.param_pointee = [False] * n
        self.writes = [False] * n
        self.ret_secret = False
        self.vals = {}
        self.slots = {}
        self.callers = set()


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
        args = [a for a in split_top(rest[open_at + 1 : closing(rest, open_at)]) if a]
        readonly = [read_only(a) for a in args]
        args = [(a.split()[0] == 'ptr', refs(a)) for a in args]
        ret_type = prefix.rstrip()
        ret_type = ret_type[ret_type.rfind('{') :] if ret_type.endswith('}') else ret_type.split()[-1]
        return ('call', res, dbg, callee, args, res is not None and has_ptr(ret_type), readonly)
    if op == 'alloca':
        return ('alloca', res, dbg)
    if op == 'load':
        loaded = re.sub(r'^load\s+(?:atomic\s+)?(?:volatile\s+)?', '', rest)
        loaded_type, address = split_top(loaded)[:2]
        return ('load', res, dbg, refs(address), has_ptr(loaded_type))
    if op == 'store':
        value, address = split_top(re.sub(r'^store\s+(?:atomic\s+)?(?:volatile\s+)?', '', rest))[:2]
        return ('store', res, dbg, refs(value), refs(address))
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
    return ('value', res, dbg, refs(rest))


class Module:
    def __init__(self, path):
        self.funcs, self.meta, self.readonly, aliases = {}, {}, {}, {}
        with open(path) as f:
            lines = f.read().split('\n')
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.startswith('define '):
                start = i
                while lines[i] != '}':
                    i += 1
                fn = Function(line, lines[start + 1 : i])
                self.funcs[fn.name] = fn
            elif line.startswith('!'):
                m = META.match(line)
                if m:
                    self.meta[int(m.group(1))] = (m.group(2), dict(FIELD.findall(m.group(3))))
            elif line.startswith('@'):
                m = ALIAS.match(line)
                if m:
                    aliases[m.group(1)] = m.group(2)
            elif line.startswith('declare '):
                m = CALLEE.search(line)
                if m:
                    open_at = m.end() - 1
                    params = [p for p in split_top(line[open_at + 1 : closing(line, open_at)]) if p]
                    self.readonly[m.group(1)[1:]] = [read_only(p) for p in params]
            i += 1
        # LLVM merges functions with the same body and keeps each other
        # name as an alias of the one it kept, which a call or a root may
        # name: each alias stands for that function.
        for alias, target in aliases.items():
            while target in aliases and aliases[target] != target:
                target = aliases[target]
            if target in self.funcs:
                self.funcs.setdefault(alias, self.funcs[target])

    def source_name(self, fn):
        """The name the debug information gives `fn`, such as `release_if`
        or `absorb<136>`, without generic arguments; None without it."""
        kind, fields = self.meta.get(fn.dbg, (None, {}))
        if kind != 'DISubprogram' or 'name' not in fields:
            return None
        return fields['name'].strip('"').split('<', 1)[0]

    def frames(self, dbg):
        """(file, directory, line, function) per frame, innermost first."""
        out = []
        while dbg is not None:
            kind, fields = self.meta[dbg]
            if kind == 'DILocation':
                line, scope, dbg = fields.get('line', '0'), fields['scope'], fields.get('inlinedAt')
            else:
                line, scope, dbg = fields.get('line', '0'), '!%d' % dbg, None
            node, function = int(scope[1:]), '?'
            while True:
                skind, sfields = self.meta[node]
                if skind == 'DISubprogram':
                    function = sfields.get('name', '"?"').strip('"')
                    break
                node = int(sfields['scope'][1:])
            _, ffields = self.meta[int(self.meta[int(scope[1:])][1]['file'][1:])]
            out.append((ffields['filename'].strip('"'), ffields['directory'].strip('"'), line, function))
            dbg = int(dbg[1:]) if dbg else None
        return out


class Analysis:
    def __init__(self, module, scopes, public, strict=False, rooted=(), declassify=()):
        self.m, self.declassify = module, set(declassify)
        self.public = set(public) | self.declassify
        self.scopes = (scopes,) if isinstance(scopes, str) else tuple(scopes)
        self.strict, self.rooted = strict, list(rooted)
        self.queue, self.reached = [], set()
        self.findings, self.secret_in_scope = [], 0
        self.calls, self.reporting = {}, False

    def enqueue(self, fn):
        self.reached.add(fn.name)
        if fn not in self.queue:
            self.queue.append(fn)

    def run(self, roots):
        for fn, secret_params in roots:
            for i in secret_params:
                fn.param_pointee[i] = True
                fn.param_secret[i] = fn.param_secret[i] or not fn.param_is_ptr[i]
            self.enqueue(fn)
        while self.queue:
            fn = self.queue.pop(0)
            before = (list(fn.writes), fn.ret_secret)
            while self.step(fn, False):
                pass
            if (fn.writes, fn.ret_secret) != before:
                for caller in fn.callers:
                    self.enqueue(caller)
        for name in sorted(self.reached):
            self.step(self.m.funcs[name], True)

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

        def pointee(regs):
            for r in regs:
                if r == HEAP:
                    return True
                if r == GLOBAL:
                    continue
                kind, key = r
                if kind == 'slot' and fn.slots.get(key):
                    return True
                if kind == 'param' and (fn.param_pointee[key] or fn.writes[key]):
                    return True
            return False

        def mark(regs):
            nonlocal changed
            for r in regs:
                if r in (HEAP, GLOBAL):
                    continue
                kind, key = r
                if kind == 'slot' and not fn.slots.get(key):
                    fn.slots[key] = changed = True
                if kind == 'param' and not fn.writes[key]:
                    fn.writes[key] = changed = True

        def define(res, is_secret, regs):
            nonlocal changed
            old = fn.vals.get(res, (False, EMPTY))
            new = (old[0] or is_secret, old[1] | regs)
            if new != old:
                fn.vals[res] = new
                changed = True

        def flag(inst, what):
            if report:
                self.flag(fn, inst, what)

        for inst in fn.insts:
            kind, res = inst[0], inst[1]
            if report and kind != 'skip' and self.in_scope(fn, inst):
                operands = [r for part in inst[3:] if isinstance(part, list) for r in part]
                if kind == 'call':
                    operands = [r for _, rs in inst[4] for r in rs]
                if secret(operands) or (kind == 'load' and pointee(regions(inst[3]))):
                    self.secret_in_scope += 1
            if kind == 'alloca':
                define(res, False, frozenset([('slot', res)]))
            elif kind == 'load':
                _, _, _, address, loads_ptr = inst
                if secret(address):
                    flag(inst, 'load from a secret address')
                if loads_ptr:
                    define(res, False, frozenset([HEAP]))
                else:
                    define(res, secret(address) or pointee(regions(address)), EMPTY)
            elif kind == 'store':
                _, _, _, value, address = inst
                if secret(address):
                    flag(inst, 'store to a secret address')
                if secret(value):
                    mark(regions(address))
            elif kind in ('select', 'switch', 'branch'):
                condition = inst[3]
                if secret(condition):
                    flag(inst, '%s on a secret condition' % ('br' if kind == 'branch' else kind))
                if kind == 'select':
                    define(res, secret(condition) or secret(inst[4]), regions(inst[4]))
            elif kind == 'ret':
                if secret(inst[3]) and not fn.ret_secret:
                    fn.ret_secret = changed = True
            elif kind == 'divide':
                if secret(inst[3]):
                    flag(inst, 'division by or of a secret')
                define(res, secret(inst[3]), EMPTY)
            elif kind == 'inttoptr':
                define(res, secret(inst[3]), frozenset([HEAP]))
            elif kind in ('value', 'phi'):
                define(res, secret(inst[3]), regions(inst[3]))
            elif kind == 'call':
                self.call(fn, inst, secret, regions, pointee, mark, define, flag)
        return changed

    def call(self, fn, inst, secret, regions, pointee, mark, define, flag):
        _, res, _, callee, args, returns_ptr, readonly = inst
        name = callee[1:] if callee and callee[0] == '@' else None
        if name and name.startswith('llvm.'):
            base = name.split('.')[1]
            if name.startswith(REDUCTION):
                base = name[len(REDUCTION) :].split('.')[0]
            if base in ('lifetime', 'experimental', 'assume', 'dbg'):
                return
            if base in ('memcpy', 'memmove', 'memset'):
                dst, src, length = args[0][1], args[1][1], args[2][1]
                if secret(dst) or secret(length) or (base != 'memset' and secret(src)):
                    flag(inst, '%s with a secret address or length' % base)
                if secret(src) if base == 'memset' else pointee(regions(src)):
                    mark(regions(dst))
                return
            operands = [r for _, rs in args for r in rs]
            if base in CHECKED_INTRINSICS and secret(operands):
                flag(inst, '%s of a secret' % name.rsplit('.', 1)[0])
            if res:
                define(res, secret(operands), regions(operands) if returns_ptr else EMPTY)
            return
        target = self.m.funcs.get(name) if name else None
        if target is None:
            carriers = {i for i, (is_ptr, rs) in enumerate(args)
                        if secret(rs) or (is_ptr and pointee(regions(rs)))}
            any_secret = bool(carriers)
            if callee and callee[0] == '%' and secret([callee]):
                flag(inst, 'call through a secret pointer')
            if any_secret and callee:
                self.extern_call(fn, inst, name, flag, carriers)
            if any_secret:
                declared = self.m.readonly.get(name, []) if name else []
                for i, (is_ptr, rs) in enumerate(args):
                    if is_ptr and not readonly[i] and not (i < len(declared) and declared[i]):
                        mark(regions(rs))
            if res:
                define(res, any_secret and not returns_ptr, frozenset([HEAP]) if returns_ptr else EMPTY)
            return
        target.callers.add(fn)
        for i, (is_ptr, rs) in enumerate(args[: len(target.params)]):
            if secret(rs) and not target.param_secret[i]:
                target.param_secret[i] = True
                self.enqueue(target)
            if is_ptr and pointee(regions(rs)) and not target.param_pointee[i]:
                target.param_pointee[i] = True
                self.enqueue(target)
            if target.writes[i]:
                mark(regions(rs))
        if target.name not in self.reached:
            self.enqueue(target)
        if res:
            released = self.m.source_name(target) in self.declassify
            define(res, target.ret_secret and not released,
                   frozenset([HEAP]) if returns_ptr else EMPTY)

    def extern_call(self, fn, inst, name, flag, carriers):
        """Records a secret given to a function the module does not define,
        or through a pointer (name None), in the parameters `carriers`, and
        flags it if it must be."""
        path = path_of(name) if name else ['(through a pointer)']
        shown = '::'.join(path)
        if variable_time(path):
            flag(inst, 'variable-time %s on a secret' % shown)
            cover = 'variable time'
        elif name and allowed(path):
            cover = 'allowed'
        else:
            roots = [(scan, taint) for scan, crate, symbol, taint in self.rooted
                     if crate == path[0] and names(symbol, name)]
            scans = sorted({scan for scan, taint in roots if carriers <= taint})
            missing = sorted(min((carriers - taint for _, taint in roots), key=len)) if roots else []
            if scans:
                cover = 'root of ' + ', '.join(scans)
            elif roots:
                cover = 'root of %s, which holds %s public' % (
                    ', '.join(sorted({scan for scan, _ in roots})),
                    ', '.join('#%d' % i for i in missing))
            else:
                cover = 'not scanned'
            if self.strict and not scans:
                if roots:
                    flag(inst, 'call to %s with a secret in %s, which its root holds public'
                         % (shown, ', '.join('#%d' % i for i in missing)))
                else:
                    flag(inst, 'call to %s, which no scan roots, with a secret' % shown)
        if self.reporting:
            key = (shown, cover)
            self.calls[key] = self.calls.get(key, 0) + 1

    def attribution(self, fn, inst):
        frames = self.m.frames(inst[2] if inst[2] is not None else fn.dbg)
        for frame in frames:
            if not frame[1].startswith('/rustc/'):
                return frame if any(scope in frame[0] for scope in self.scopes) else None
        return None

    def in_scope(self, fn, inst):
        return self.attribution(fn, inst) is not None

    def flag(self, fn, inst, what):
        frame = self.attribution(fn, inst)
        if frame and not {frame[3], frame[3].split('<', 1)[0]} & self.public:
            file, _, line, function = frame
            self.findings.append('%s:%s in %s: %s' % (file, line, function, what))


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
    """Each root spec's function and the indexes of its secret parameters."""
    roots = []
    for spec in specs:
        symbol, _, names_ = spec.partition(':')
        matches = list({id(fn): fn for name, fn in module.funcs.items() if names(symbol, name)}.values())
        if len(matches) != 1:
            sys.exit('ct-taint: %d functions match %s in %s' % (len(matches), symbol, path))
        fn = matches[0]
        roots.append((symbol, fn, [parameter(fn, symbol, n) for n in names_.split(',') if n]))
    return roots


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == '--resolve':
        path = sys.argv[2]
        for symbol, _, indexes in resolve(Module(path), path, sys.argv[3:]):
            print('%s:%s' % (symbol, ','.join(str(i) for i in indexes)))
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
                rooted.append((scan, crate, symbol,
                               frozenset(int(i) for i in indexes.split(',') if i)))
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
