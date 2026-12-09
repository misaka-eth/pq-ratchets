#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0 OR MIT OR Apache-2.0
"""Independent Python transcription of leanEthereum/leanVM@b813e679
formal/Statement/LeanSphincs.lean `Verification.verify` (and its `otsLeaf`), checked against the
upstream known-answer vectors in crates/lean_sphincs/tests/lean_sphincs/ethlib/verify/.

Usage: python3 -I upstream_model.py KAT_DIR [KAT_DIR ...]   (each KAT_DIR holds data.yaml)
Prints, per vector: expected output, model output, and for every layer the WOTS+C digit sum,
the number of chain steps walked and the byte lengths of every Keccak-256 input.
"""
import re
import sys

from Crypto.Hash import keccak as _keccak

N = 16                      # digestBits = 128 -> Trunc_16
V, W_BITS, T = 64, 2, 128   # chainCount, winternitzBits, targetSum
CHAIN_LEN = 1 << W_BITS     # 4 positions, 3 steps
LAYER_H = (8, 8, 10)
K_FORS, A_FORS = 24, 10
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_ENC = 0, 1, 2, 3, 4, 7

LOG = []                    # (tag, input length) of every Keccak-256 call


def keccak(tag, data):
    LOG.append((tag, len(data)))
    h = _keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def be(n, k):
    return n.to_bytes(k, 'big')


def adrs(layer, tree, typ, keypair, chain_or_height, hash_or_index):
    # Address.toBytes: BE4 layer ++ BE4 0 ++ BE8 tree ++ BE4 type ++ BE4 keyPair ++ BE4 c ++ BE4 h
    return (be(layer, 4) + be(0, 4) + be(tree, 8) + be(typ, 4) + be(keypair, 4)
            + be(chain_or_height, 4) + be(hash_or_index, 4))


def thash(tag, seed, address, payload):
    # Trunc_16(H(PK.seed ++ ADRS ++ M)); digests are serialized littleEndianBytes 16 of the low
    # 128 bits of the little-endian hash output, i.e. the first 16 output bytes unchanged.
    return keccak(tag, seed + address + payload)[:N]


def tree_of(layer, idx):
    return idx >> (8 * layer + LAYER_H[layer])


def leaf_of(layer, idx):
    return (idx >> (8 * layer)) % (1 << LAYER_H[layer])


def ots_leaf(seed, layer, tree, leaf, message, counter4, chain_values, stats):
    """Verification.otsLeaf: None unless the counter encodes `message` as a codeword."""
    enc = thash('enc', seed, adrs(layer, tree, WOTS_ENC, leaf, 0, 0), message + counter4)
    digits = [(enc[i // 4] >> (6 - 2 * (i % 4))) & 3 for i in range(V)]   # base_2b
    stats['digit_sum'] = sum(digits)
    if sum(digits) != T:                                                  # decodeDigest
        stats['steps'] = 0
        return None                                                       # `| return none`
    ends, steps = [], 0
    for i, d in enumerate(digits):
        y = chain_values[i]
        for t in range(d, CHAIN_LEN - 1):          # recoverChain: walk 3 - d steps from d
            y = thash('F', seed, adrs(layer, tree, WOTS_HASH, leaf, i, t), y)
            steps += 1
        ends.append(y)
    stats['steps'] = steps
    return thash('T_v', seed, adrs(layer, tree, WOTS_PK, leaf, 0, 0), b''.join(ends))


def fold(tag, node_addr, seed, leaf_index, path, value):
    for lvl, sib in enumerate(path):               # foldPath
        payload = (sib + value) if (leaf_index >> lvl) & 1 else (value + sib)
        value = thash(tag, seed, node_addr(lvl, leaf_index >> (lvl + 1)), payload)
    return value


def verify(pk, msg, sig):
    seed, root = pk[:16], pk[16:32]
    r = sig[:16]
    d = b''.join(keccak('H_msg', r + seed + root + msg + be(c, 4)) for c in range(2))[:34]
    idx = (int.from_bytes(d[30:33], 'big') % (1 << 18)) * 256 + d[33]
    bits = int.from_bytes(d[:30], 'big')
    fors_leaves = [(bits >> (240 - A_FORS * (k + 1))) & ((1 << A_FORS) - 1) for k in range(K_FORS)]
    t0, e0 = tree_of(0, idx), leaf_of(0, idx)
    roots, off = [], 16
    for k, s in enumerate(fors_leaves):
        secret = sig[off:off + 16]
        path = [sig[off + 16 + 16 * z: off + 32 + 16 * z] for z in range(A_FORS)]
        off += 16 * (1 + A_FORS)
        v = thash('F_fors', seed, adrs(0, t0, FORS_TREE, e0, 0, k * 2 ** A_FORS + s), secret)
        roots.append(fold('H_fors', lambda lvl, node, k=k: adrs(
            0, t0, FORS_TREE, e0, lvl + 1, k * 2 ** (A_FORS - lvl - 1) + node), seed, s, path, v))
    message = thash('T_k', seed, adrs(0, t0, FORS_ROOTS, e0, 0, 0), b''.join(roots))
    layers = []
    for layer, h in enumerate(LAYER_H):
        tree, leaf = tree_of(layer, idx), leaf_of(layer, idx)
        counter4 = sig[off:off + 4]
        chains = [sig[off + 4 + 16 * i: off + 20 + 16 * i] for i in range(V)]
        path = [sig[off + 4 + 16 * V + 16 * z: off + 20 + 16 * V + 16 * z] for z in range(h)]
        off += 4 + 16 * (V + h)
        stats = {'layer': layer}
        value = ots_leaf(seed, layer, tree, leaf, message, counter4, chains, stats)
        layers.append(stats)
        if value is None:
            return False, layers
        message = fold('H', lambda lvl, node, layer=layer, tree=tree: adrs(
            layer, tree, TREE, 0, lvl + 1, node), seed, leaf, path, value)
    assert off == len(sig) == 7740
    return message == root, layers


def load_kat(path):
    text = open(path, encoding='ascii').read()
    get = lambda key: bytes.fromhex(re.search(key + r": '0x([0-9a-f]*)'", text).group(1))
    out = re.search(r'^output: (\w+)', text, re.M).group(1)
    return get('public_key'), get('message'), get('signature'), out


if __name__ == '__main__':
    for kat in sys.argv[1:]:
        pk, msg, sig, want = load_kat(kat.rstrip('/') + '/data.yaml')
        LOG.clear()
        if (len(pk), len(msg), len(sig)) != (32, 32, 7740):   # inputs of any other length
            print('%s: expected=%s model=null (length)' % (kat.rstrip('/').split('/')[-1], want))
            assert want == 'null', 'model disagrees with upstream KAT'
            continue
        ok, layers = verify(pk, msg, sig)
        lens = {}
        for tag, n in LOG:
            lens.setdefault(tag, set()).add(n)
        print('%s: expected=%s model=%s' % (kat.rstrip('/').split('/')[-1], want, str(ok).lower()))
        for st in layers:
            print('  layer %d: digit_sum=%d chain_steps=%d' % (st['layer'], st['digit_sum'], st['steps']))
        print('  keccak input bytes: ' + ', '.join('%s=%s' % (t, sorted(v)) for t, v in sorted(lens.items())))
        assert str(ok).lower() == want, 'model disagrees with upstream KAT'
