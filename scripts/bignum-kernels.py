#!/usr/bin/env python3
"""Writes crates/oxi-ssl-bignum/src/digits/kernels.rs: the Montgomery
products and squares in digits below 2^64 that the exponentiations modulo
RSA's primes and 2048- and 3072-bit moduli run on, and the plain products
and squares of halves that the 6144-bit Montgomery products take by
Karatsuba's method, written out product by product, then formats it with
rustfmt.

Each shape's product and square follow the finely integrated product
scanning method of Koc, Acar, and Kaliski ("Analyzing and Comparing
Montgomery Multiplication Algorithms", IEEE Micro, 1996), as the 64-bit
kernels of kernel.rs do, but in digits of `bits` bits, so that a column's
sum of products fits in 128 bits (the bound is in digits.rs). The script
lists each column's products, so a kernel is straight code whatever the
compiler's unrolling limits; the macros it calls are in digits.rs.

    scripts/bignum-kernels.py
    scripts/bignum-kernels.py --check

With --check it writes nothing and fails when the file differs from what it
would write, as CI's fmt job and scripts/check.sh run it.
"""

import os
import re
import subprocess
import sys

# (64-bit words of the modulus, bits per digit, digits, split): digits.rs's
# SHAPES, in the same order.
SHAPES = [(16, 61, 17, False), (24, 61, 26, False), (32, 61, 34, True), (48, 61, 51, True)]

# (64-bit words of each half, bits per digit, digits): digits.rs's
# PLAIN_SHAPES, the plain products and squares that the 64-bit kernels'
# Karatsuba step takes of the halves of its operands.
PLAIN_SHAPES = [(48, 61, 51)]

# Products summed between two pins of a column's sum.
GROUP = 4

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..',
                   'crates', 'oxi-ssl-bignum', 'src', 'digits', 'kernels.rs')


def pairs(digits, k):
    """The index pairs (i, k - i) of column k of a product of `digits`."""
    low, high = max(0, k - digits + 1), min(k, digits - 1)
    return [(i, k - i) for i in range(low, high + 1)]


def products(acc, terms):
    """A products! call over `x i y j` terms, a group of GROUP to a line."""
    chunks = [', '.join(terms[s:s + GROUP]) for s in range(0, len(terms), GROUP)]
    if len(chunks) == 1:
        return [f'products!({acc}; {chunks[0]});']
    return ([f'products!({acc}, pin;']
            + [f'    {chunk};' for chunk in chunks[:-1]]
            + [f'    {chunks[-1]}', ');'])


def column(digits, bits, split, k, square):
    """Column k's statements on locals: its products, then the end of the
    column. A split column sums the operands' products in `ab` and the
    modulus's in `mn`; an unsplit one sums both in `acc`."""
    ab, mn = ('ab', 'mn') if split else ('acc', 'acc')
    lines, operands, reduction = [], [], []
    if square:
        cross = [f'a {i} a {j}' for (i, j) in pairs(digits, k) if i < j]
        if cross:
            lines += ['let mut cross = 0u128;', *products('cross', cross), f'{ab} += cross << 1;']
        if k % 2 == 0:
            operands.append(f'a {k // 2} a {k // 2}')
    else:
        operands += [f'a {i} b {j}' for (i, j) in pairs(digits, k)]
    # Below column `digits`, m_k n_0 is added once m_k is found.
    reduction += [f'm {i} n {j}' for (i, j) in pairs(digits, k) if k >= digits or i < k]
    if split:
        for acc, terms in ((ab, operands), (mn, reduction)):
            if terms:
                lines += products(acc, terms)
    elif operands + reduction:
        lines += products('acc', operands + reduction)
    if k < digits:
        lines.append(f'split_multiplier!(ab, mn, m, n, n0inv, {bits}, {k});' if split
                     else f'multiplier!(acc, m, n, n0inv, {bits}, {k});')
    elif split:
        last = 'split_last' if k == 2 * digits - 2 else 'split_digit'
        lines.append(f'{last}!(ab, mn, out, {bits}, {k - digits});')
    else:
        lines.append(f'digit!(acc, out, {bits}, {k - digits});')
    return lines


def column_fn(name, digits, bits, split, k, square):
    """Column k as a function of the scan's state and the operands, inlined
    into the kernel in a build without debug assertions. A build with them,
    unoptimized by default, gives every temporary its own stack slot, so
    each column there is a call of its own and the deepest frame is one
    column's, not the whole kernel's."""
    body = column(digits, bits, split, k, square)
    text = ' '.join(body)
    used = lambda word: re.search(r'(^|[^a-z0-9_])' + word + r'([^a-z0-9_]|$)', text) is not None
    result = f', out: &mut [u64; {digits}]' if used('out') else ''
    lines = ['#[cfg_attr(not(debug_assertions), inline(always))]',
             f'fn {name}_{k}(s: &mut Scan<{digits}>, x: &Operands<\'_, {digits}>{result}) {{']
    for word in ('a', 'b', 'n', 'pin'):
        if used(word):
            lines.append(f'    let {word} = x.{word};')
    if used('n0inv'):
        lines.append('    let n0inv = s.n0inv;')
    if used('m'):
        lines.append('    let m = &mut s.m;')
    if split:
        lines.append('    let (mut ab, mut mn) = (s.ab, s.acc);')
    else:
        lines.append('    let mut acc = s.acc;')
    lines += ['    ' + line for line in body]
    if split:
        lines += ['    s.ab = ab;', '    s.acc = mn;']
    else:
        lines.append('    s.acc = acc;')
    lines.append('}')
    return lines


def kernel(words, bits, digits, split, square):
    """The product, or the square, of a shape, and its columns."""
    name = f'{"sqr" if square else "mul"}{digits}'
    operands = [f'    a: &[u64; {digits}],'] + ([] if square else [f'    b: &[u64; {digits}],'])
    what = ('`out = a^2 / R mod n`, below `2 n`, for `a < 2 n`' if square
            else '`out = a b / R mod n`, below `2 n`, for `a < R` and `b < 2 n`')
    lines = [f'/// {what}, in {digits} digits',
             f'/// of {bits} bits (`R = 2^{bits * digits}`): the moduli of {64 * words} bits.',
             f'pub(super) fn {name}(',
             f'    n: &[u64; {digits}],',
             '    n0inv: u64,',
             f'    out: &mut [u64; {digits}],',
             *operands,
             ') {',
             f'    let x = Operands {{ n, a, {"b: a" if square else "b"}, pin: pin() }};',
             f'    let mut s = Scan {{ acc: 0, ab: 0, m: [0; {digits}], n0inv }};']
    for k in range(2 * digits - 1):
        lines.append(f'    {name}_{k}(&mut s, &x{", out" if k >= digits else ""});')
    if not split:
        lines.append(f'    out[{digits - 1}] = s.acc as u64;')
    lines.append('}')
    for k in range(2 * digits - 1):
        lines.append('')
        lines += column_fn(name, digits, bits, split, k, square)
    return '\n'.join(lines)


def plain_column_fn(name, digits, bits, k, square):
    """Column k of a plain product (no reduction) as a function, inlined
    into its kernel without debug assertions, as column_fn's are."""
    body = []
    if square:
        cross = [f'a {i} a {j}' for (i, j) in pairs(digits, k) if i < j]
        if cross:
            body += ['let mut cross = 0u128;', *products('cross', cross), 'acc += cross << 1;']
        if k % 2 == 0:
            body += products('acc', [f'a {k // 2} a {k // 2}'])
    else:
        body += products('acc', [f'a {i} b {j}' for (i, j) in pairs(digits, k)])
    body.append(f'digit!(acc, out, {bits}, {k});')
    text = ' '.join(body)
    used = lambda word: re.search(r'(^|[^a-z0-9_])' + word + r'([^a-z0-9_]|$)', text) is not None
    lines = ['#[cfg_attr(not(debug_assertions), inline(always))]',
             f'fn {name}_{k}(sum: &mut u128, x: &Factors<\'_, {digits}>, out: &mut [u64; {2 * digits}]) {{']
    for word in ('a', 'b', 'pin'):
        if used(word):
            lines.append(f'    let {word} = x.{word};')
    lines.append('    let mut acc = *sum;')
    lines += ['    ' + line for line in body]
    lines += ['    *sum = acc;', '}']
    return lines


def plain_kernel(words, bits, digits, square):
    """The plain product, or square, of a half: every column's digit."""
    name = f'{"plain_sqr" if square else "plain_mul"}{digits}'
    operands = [f'    a: &[u64; {digits}],'] + ([] if square else [f'    b: &[u64; {digits}],'])
    what = '`out = a^2`' if square else '`out = a b`'
    lines = [f'/// {what}, all {2 * digits} digits, for factors in {digits} digits',
             f'/// of {bits} bits: the halves of the {2 * 64 * words}-bit moduli\'s products.',
             f'pub(super) fn {name}(',
             f'    out: &mut [u64; {2 * digits}],',
             *operands,
             ') {',
             f'    let x = Factors {{ a, {"b: a" if square else "b"}, pin: pin() }};',
             '    let mut sum = 0u128;']
    for k in range(2 * digits - 1):
        lines.append(f'    {name}_{k}(&mut sum, &x, out);')
    lines += [f'    out[{2 * digits - 1}] = sum as u64;', '}']
    for k in range(2 * digits - 1):
        lines.append('')
        lines += plain_column_fn(name, digits, bits, k, square)
    return '\n'.join(lines)


def main():
    parts = ['//! The Montgomery products and squares of each shape of digits.rs, and the',
             '//! plain ones of its plain shapes, a statement per run of products.',
             '//! Generated by `scripts/bignum-kernels.py`; edit the script, not this file.',
             '',
             'use super::{Factors, Operands, Scan, pin};',
             '']
    for (words, bits, digits, split) in SHAPES:
        for square in (False, True):
            parts.append(kernel(words, bits, digits, split, square))
            parts.append('')
    for (words, bits, digits) in PLAIN_SHAPES:
        for square in (False, True):
            parts.append(plain_kernel(words, bits, digits, square))
            parts.append('')
    formatted = subprocess.run(['rustfmt', '--edition', '2024', '--emit', 'stdout'],
                               input='\n'.join(parts), capture_output=True, text=True,
                               check=True).stdout
    if sys.argv[1:] == ['--check']:
        with open(OUT) as f:
            if f.read() != formatted:
                sys.exit(f'{os.path.relpath(OUT)} is not what scripts/bignum-kernels.py '
                         'writes: run the script and commit its output')
        print('bignum kernels: match scripts/bignum-kernels.py')
        return
    with open(OUT, 'w') as f:
        f.write(formatted)


if __name__ == '__main__':
    main()
