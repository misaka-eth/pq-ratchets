#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0 OR MIT OR Apache-2.0
"""Parameter audit: pinned upstream leanSPHINCS (leanVM@b813e679) vs the enrolled
leansphincs-144bit-wotsc-leaf-evm reference. Reads files only; asserts their SHA-256 pins.

Usage: python3 -I audit.py UPSTREAM_DIR TARGET_DIR
  UPSTREAM_DIR: LeanSphincs.lean, HashSignatures.lean, lib.rs, main.tex fetched at b813e679
  TARGET_DIR:   pq-ratchets baselines/leansphincs-144bit-wotsc-leaf-evm (Reference.sol, reference.hex, target.json)
"""
import hashlib
import json
import math
import os
import re
import sys

PINS = {
    'LeanSphincs.lean': '98a2c767a6464c4e3452ca18e855c4ed0b518d9c91e5150b91dd85671df2707c',
    'Reference.sol': '0c159eb71be094896d3905c1bcc4bf6142d0aa86babad08def666584cd71141a',
    'target.json': '642904cfe870fb8d01157491178b6fdfcf8129c9288fede3a62b906c2d26f5db',
}


def read(d, name):
    data = open(os.path.join(d, name), 'rb').read()
    if name in PINS:
        assert hashlib.sha256(data).hexdigest() == PINS[name], name + ' does not match its pin'
    return data.decode()


def grab(pattern, text, cast=int):
    m = re.search(pattern, text, re.M)
    assert m, pattern
    return cast(m.group(1))


up, tg = sys.argv[1], sys.argv[2]
lean, hs, rs, tex = (read(up, f) for f in ('LeanSphincs.lean', 'HashSignatures.lean', 'lib.rs', 'main.tex'))
sol, tj = read(tg, 'Reference.sol'), json.loads(read(tg, 'target.json'))

U = {
    'n (digest bytes)': grab(r'^def digestBits : Nat := (\d+)', hs) // 8,
    'v (chains)': grab(r'^def chainCount : Nat := (\d+)', lean),
    'w (bits per digit)': grab(r'^def winternitzBits : Nat := (\d+)', hs),
    'T (target sum)': grab(r'^def targetSum : Nat := (\d+)', lean),
}
assert U['n (digest bytes)'] == grab(r'pub const N: usize = (\d+);', rs)
assert U['v (chains)'] == grab(r'pub const V: usize = (\d+);', rs)
assert U['T (target sum)'] == grab(r'pub const TARGET_SUM: usize = (\d+);', rs)
assert grab(r'\\textbf\{Signature: (\d+) bytes', tex) == 7740
# Non-codewords: otsLeaf returns none (verification fails), never a leaf.
assert re.search(r'let some encoding ← encode .*\| return none', lean)
assert re.search(r'if Valid \(base2bDigits digest\) then some \(base2bDigits digest\) else none', lean)
steps_doc = re.search(r'walks \$\(2\^w-1\)v-T=(\d+)\$ chain steps per layer', tex)
assert steps_doc and int(steps_doc.group(1)) == 3 * U['v (chains)'] - U['T (target sum)']

R = {
    'n (digest bytes)': 18 if 'bytes18(' in sol and grab(r'LOW_112_MASK = 0x(f+);', sol, len) * 4 == 112 else None,
    'v (chains)': grab(r'packedEnds = new bytes\((\d+) \* 18\)', sol),
    'w (bits per digit)': 2 if '>> (254 - 2 * i)) & 3' in sol else None,
    'T (target sum)': grab(r'validSum = \(digitSum == (\d+)\)', sol),
}
assert 'returns (bytes32 otsLeaf, bool validSum)' in sol and 'require(digitSum' not in sol

def lens(n, v):
    return {'F input': n + 32 + n, 'enc input': n + 32 + n + 4, 'T_v input': n + 32 + v * n}

print('%-22s %22s %22s' % ('', 'upstream @b813e679', 'enrolled reference'))
for k in U:
    print('%-22s %22s %22s' % (k, U[k], R[k]))
for k, a in lens(U['n (digest bytes)'], U['v (chains)']).items():
    print('%-22s %22s %22s' % (k + ' (B)', a, lens(R['n (digest bytes)'], R['v (chains)'])[k]))
for name, p in (('upstream', U), ('reference', R)):
    v, w, t = p['v (chains)'], p['w (bits per digit)'], p['T (target sum)']
    # number of codewords: digit vectors in [0, 2^w)^v with sum t (coefficient extraction)
    poly = [1]
    for _ in range(v):
        nxt = [0] * (len(poly) + (1 << w) - 1)
        for i, c in enumerate(poly):
            for d in range(1 << w):
                nxt[i + d] += c
        poly = nxt
    print('%-9s: encoding bits v*w = %d; codewords = %d (2^%.2f); verifier opens exactly %d chain steps;'
          ' 2nd-message forgery reusing a signature needs digits == x exactly: p = 2^-%d per trial'
          % (name, v * w, poly[t], math.log2(poly[t]), (2 ** w - 1) * v - t, v * w))
print('non-codeword: upstream otsLeaf = none (Ver = false); reference returns (leaf, validSum = false)')
print('target.json upstream pin:', tj['upstream']['repository'], tj['upstream']['commit'], tj['upstream']['path'])
