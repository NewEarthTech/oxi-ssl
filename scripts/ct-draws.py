#!/usr/bin/env python3
"""The draw check of the constant-time step: every public function that
takes a random generator, in a crate a scan reads, hands its draw to scanned
code.

    ct-draws.py TARGET...

A generic function's body is in no library IR, so no scan can see what it
does with the bytes it draws. So a `pub fn` whose signature names `Rng`
must either take `&mut dyn Rng` and be a root of a scan of its crate that
holds the generator secret (`root ...NAME:rng.0`, its data pointer, which
makes the bytes it draws secret), or be generic and do nothing but pass the
generator on: its body is one call, with the generator among the arguments,
to such a `dyn` function defined in the same file. Functions in
scripts/ct-draws.tsv are listed with the owner who is to make them comply,
and an entry that matches no function, or one that complies, fails too.

It prints a header per TARGET, as scripts/ct-check.sh prints a scan's, so
the coverage gate (scripts/ct-coverage.sh) can match its findings with a
plant, and exits 1 on any finding.
"""

import os
import re
import sys

SCANS = 'scripts/ct-scans'
TABLE = 'scripts/ct-draws.tsv'
FN = re.compile(r'^(\s*)pub fn (\w+)')
IMPL = re.compile(r'^\s*impl\b[^{;]*?\b(\w+)(?:<[^{;]*>)?\s*(?:where\b[^{]*)?\{\s*$')


def scans():
    """Package -> root specs of every scan of it."""
    out = {}
    for name in sorted(os.listdir(SCANS)):
        if not name.endswith('.scan'):
            continue
        package, roots = None, []
        for line in open(os.path.join(SCANS, name)):
            key, _, value = line.strip().partition(' ')
            if key == 'package':
                package = value
            elif key == 'root':
                roots.append(value)
        out.setdefault(package, []).extend(roots)
    return out


def blank(text):
    """`text` with comments, strings and char literals blanked to spaces,
    so braces and parentheses can be counted; offsets and lines kept."""
    out, i, n = list(text), 0, len(text)
    while i < n:
        two = text[i:i + 2]
        if two == '//':
            while i < n and text[i] != '\n':
                out[i] = ' '
                i += 1
        elif two == '/*':
            depth = 0
            while i < n:
                if text[i:i + 2] == '/*':
                    depth += 1
                    out[i] = out[i + 1] = ' '
                    i += 2
                elif text[i:i + 2] == '*/':
                    depth -= 1
                    out[i] = out[i + 1] = ' '
                    i += 2
                    if depth == 0:
                        break
                else:
                    out[i] = ' ' if text[i] != '\n' else '\n'
                    i += 1
        elif text[i] == '"' or (text[i] == 'r' and re.match(r'r#*"', text[i:])):
            hashes = 0
            if text[i] == 'r':
                j = i + 1
                while text[j] == '#':
                    hashes += 1
                    j += 1
                end = '"' + '#' * hashes
                k = text.index(end, j + 1) + len(end)
            else:
                k = i + 1
                while text[k] != '"':
                    k += 2 if text[k] == '\\' else 1
                k += 1
            for m in range(i, k):
                if out[m] != '\n':
                    out[m] = ' '
            i = k
        elif text[i] == "'" and re.match(r"'(\\.|[^\\'])'|'\\u\{[0-9a-fA-F]+\}'", text[i:]):
            k = i + len(re.match(r"'(\\.|[^\\'])'|'\\u\{[0-9a-fA-F]+\}'", text[i:]).group(0))
            for m in range(i, k):
                out[m] = ' '
            i = k
        else:
            i += 1
    return ''.join(out)


def closing(code, at, open_ch, close_ch):
    depth = 0
    for i in range(at, len(code)):
        if code[i] == open_ch:
            depth += 1
        elif code[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    raise ValueError('unbalanced %s at %d' % (open_ch, at))


def without_tests(code):
    """`code` with each `#[cfg(test)]` item blanked."""
    out = code
    for m in re.finditer(r'#\[cfg\(test\)\]', code):
        brace = code.find('{', m.end())
        semi = code.find(';', m.end())
        if brace < 0 or (0 <= semi < brace):
            continue
        end = closing(code, brace, '{', '}')
        out = out[:m.start()] + re.sub(r'[^\n]', ' ', out[m.start():end + 1]) + out[end + 1:]
    return out


def functions(path):
    """(name, line, impl type or None, signature, body) of each `pub fn`."""
    code = without_tests(blank(open(path).read()))
    lines = code.split('\n')
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    impls = []
    for number, line in enumerate(lines):
        m = IMPL.match(line)
        if m:
            at = starts[number] + line.rindex('{')
            impls.append((at, closing(code, at, '{', '}'), m.group(1)))
    out = []
    for number, line in enumerate(lines):
        m = FN.match(line)
        if not m:
            continue
        at = starts[number] + m.end()
        paren = code.index('(', at)
        brace = code.index('{', closing(code, paren, '(', ')'))
        semi = code.find(';', closing(code, paren, '(', ')'))
        if 0 <= semi < brace:
            continue
        end = closing(code, brace, '{', '}')
        owner = None
        for start, stop, name in impls:
            if start < at < stop:
                owner = name
        out.append((m.group(2), number + 1, owner, code[at:brace], code[brace + 1:end]))
    return out


def rng_param(signature):
    m = re.search(r'(\w+)\s*:\s*&\s*mut\s+dyn\s+(?:\w+::)*Rng\b', signature)
    return m.group(1) if m else None


def generic_rng(signature):
    m = re.search(r'(\w+)\s*:\s*&\s*mut\s+impl\s+(?:\w+::)*Rng\b', signature)
    if m:
        return m.group(1)
    bound = re.search(r'\b(\w+)\s*:\s*(?:\?Sized\s*\+\s*)?(?:\w+::)*Rng\b', signature)
    if bound:
        m = re.search(r'(\w+)\s*:\s*&\s*mut\s+' + bound.group(1) + r'\b', signature)
        if m:
            return m.group(1)
    return None


def ident(name):
    return '%d%s' % (len(name), name)


def module(path):
    """The innermost module a source file is: its stem, or for mod.rs and
    lib.rs, its directory's name (a crate's name with `_` for `-`)."""
    directory, file = os.path.split(path)
    stem = file[:-3]
    if stem in ('mod', 'lib'):
        stem = os.path.basename(directory)
        if stem == 'src':
            stem = os.path.basename(os.path.dirname(directory)).replace('-', '_')
    return stem


def rooted(roots, path, name, owner, param):
    """Whether a root names the function, in its module and impl, and holds
    `param` secret."""
    for spec in roots:
        symbol, _, params = spec.partition(':')
        names = [ident(module(path)), ident(name)] + ([ident(owner)] if owner else [])
        if all(n in symbol for n in names) and '%s.0' % param in params.split(','):
            return True
    return False


def check(package, roots):
    """(file, line, name, problem) for each function of `package` that does
    not hand its draw to scanned code."""
    src = 'crates/%s/src' % package
    found = []
    for directory, _, files in sorted(os.walk(src)):
        for file in sorted(files):
            if not file.endswith('.rs'):
                continue
            path = os.path.join(directory, file)
            fns = functions(path)
            private = {}
            code = without_tests(blank(open(path).read()))
            for m in re.finditer(r'\bfn (\w+)\s*(?:<[^>]*>)?\s*\(', code):
                signature = code[m.end():closing(code, m.end() - 1, '(', ')')]
                private.setdefault(m.group(1), []).append(rng_param(signature))
            for name, line, owner, signature, body in fns:
                if not re.search(r'\bRng\b', signature):
                    continue
                dyn = rng_param(signature)
                generic = generic_rng(signature)
                if dyn and not generic:
                    if not rooted(roots, path, name, owner, dyn):
                        found.append((path, line, name, 'takes `&mut dyn Rng` but no scan roots it '
                                      'with %s.0 secret' % dyn))
                    continue
                if not generic:
                    found.append((path, line, name, 'takes a generator this check cannot read'))
                    continue
                call = re.fullmatch(r'\s*(?:Self::|self\.|(?:\w+::)*)(\w+)\s*\((.*)\)\s*', body, re.S)
                args = call and [a.strip() for a in call.group(2).split(',')]
                if not call or generic not in args or ';' in body:
                    found.append((path, line, name, 'draws in a generic body, which no scan sees; '
                                  'pass the generator to a `dyn` function a scan roots'))
                    continue
                target = call.group(1)
                params = [p for p in private.get(target, []) if p]
                if not params or not rooted(roots, path, target, owner, params[0]):
                    found.append((path, line, name, 'passes the generator to %s, which no scan '
                                  'roots with the generator secret' % target))
    return found


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    listed = {}
    for number, line in enumerate(open(TABLE), 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.rstrip('\n').split('\t')
        if len(fields) != 4:
            sys.exit('%s:%d: want 4 tab-separated columns (file, function, owner, reason)'
                     % (TABLE, number))
        listed[(fields[0], fields[1])] = fields[2]
    findings, expected = [], []
    seen = set()
    for package, roots in sorted(scans().items()):
        for path, line, name, problem in check(package, roots):
            key = (path[len('crates/'):], name)
            if key in listed:
                seen.add(key)
                expected.append('%s:%d %s (%s)' % (path, line, name, listed[key]))
            else:
                findings.append('%s:%d in %s: %s' % (path, line, name, problem))
    for (file, name), owner in sorted(listed.items()):
        if (file, name) not in seen:
            findings.append('%s:1 in %s: listed in %s for %s, but it complies or is gone; '
                            'drop the entry' % ('crates/' + file, name, TABLE, owner))
    for target in sys.argv[1:]:
        print('draws, %s:' % target)
        print('%s: %d public functions take a generator outside scanned code, %d of them listed'
              % (TABLE, len(findings) + len(expected), len(expected)))
        for finding in findings:
            print('  ' + finding)
        for entry in expected:
            print('    listed: ' + entry)
    sys.exit(1 if findings else 0)


if __name__ == '__main__':
    main()
