#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0 OR MIT OR Apache-2.0
"""Run the enrolled leansphincs-144bit-wotsc-leaf-evm reference (and optionally the live frontier)
on revm (anvil, Prague) and log every KECCAK256 input length, the return data and the frame gas.

Usage: python3 -I ref_trace.py ANVIL_BIN REFERENCE_HEX [FRONTIER_ARTIFACT_JSON [FORGED_LASTBYTE:COUNTER]]
With FORGED_LASTBYTE:COUNTER (from forge_search), also replay the second message M' (msg with its
last byte replaced) under the honest chain values and compare the returned (otsLeaf, validSum).
"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

from Crypto.Hash import keccak as _keccak

SEL = bytes.fromhex('1b2cacbb')
TARGET = '0x00000000000000000000000000000000000c0de0'
SENDER = '0x0000000000000000000000000000000000005e4d'


def keccak(data):
    h = _keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def b32(x):
    return x.to_bytes(32, 'big')


def reference_model(seed32, adrs, msg32, counter, chains32):
    """Line-by-line port of Reference.sol verifyWotsC144 (success path)."""
    seed18, msg18 = seed32[:18], msg32[:18]
    enc = int.from_bytes(keccak(seed18 + b32(adrs | (7 << 96)) + msg18 + counter.to_bytes(4, 'big')), 'big')
    digits = [(enc >> (254 - 2 * i)) & 3 for i in range(16)]
    ends = []
    for i, d in enumerate(digits):
        y = chains32[i][:18]
        for s in range(3):
            nxt = keccak(seed18 + b32(adrs | (i << 32) | s) + y)[:18]
            if s >= d:                       # keep = (s + 4 - d) / 4
                y = nxt
        ends.append(y)
    leaf = keccak(seed18 + b32(adrs | (1 << 96)) + b''.join(ends))[:18] + bytes(14)
    return leaf + b32(int(sum(digits) == 24)), digits


def calldata(seed32, adrs, msg32, counter, chains32):
    return SEL + seed32 + b32(adrs) + msg32 + b32(counter) + b''.join(chains32)


class Anvil:
    def __init__(self, binary):
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        self.proc = subprocess.Popen([binary, '--host', '127.0.0.1', '--port', str(port), '--hardfork', 'prague',
                                      '--silent', '--no-mining', '--accounts', '0', '--gas-limit', '60000000',
                                      '--chain-id', '31337', '--disable-default-create2-deployer'],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.url = 'http://127.0.0.1:%d' % port
        for _ in range(300):
            try:
                self.rpc('eth_chainId', [])
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError('anvil did not start')

    def rpc(self, method, params):
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
        req = urllib.request.Request(self.url, data=body, headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=120) as r:
            reply = json.loads(r.read())
        if 'error' in reply:
            raise RuntimeError(str(reply['error'])[:300])
        return reply['result']

    def trace(self, code, data):
        t = self.rpc('debug_traceCall', [
            {'from': SENDER, 'to': TARGET, 'data': '0x' + data.hex(), 'gas': hex(30_000_000), 'value': '0x0'},
            'latest', {'stateOverrides': {TARGET: {'code': '0x' + code.hex()}},
                       'disableStack': False, 'disableStorage': True, 'enableMemory': False}])
        logs = t['structLogs']
        gas = int(logs[0]['gas']) - (int(logs[-1]['gas']) - int(logs[-1]['gasCost']))
        sizes = [int(st['stack'][-2], 16) for st in logs if st['op'] == 'KECCAK256']
        ret = bytes.fromhex((t.get('returnValue') or '')[2:] if (t.get('returnValue') or '').startswith('0x')
                            else (t.get('returnValue') or ''))
        return (not t.get('failed', False)), ret, gas, sizes

    def close(self):
        self.proc.kill()
        self.proc.wait(timeout=10)


def digit_sums(seed32, adrs, msg32, limit):
    for ctr in range(limit):
        e = int.from_bytes(keccak(seed32[:18] + b32(adrs | (7 << 96)) + msg32[:18] + ctr.to_bytes(4, 'big')), 'big')
        yield sum((e >> (254 - 2 * i)) & 3 for i in range(16)), ctr


def summarize(sizes):
    out = {}
    for n in sizes:
        out[n] = out.get(n, 0) + 1
    return ', '.join('%d B x %d' % (n, c) for n, c in sorted(out.items()))


if __name__ == '__main__':
    anvil_bin, ref_hex = sys.argv[1], sys.argv[2]
    ref = bytes.fromhex(open(ref_hex).read().strip().removeprefix('0x'))
    codes = [('reference', ref)]
    if len(sys.argv) > 3:
        art = json.load(open(sys.argv[3]))
        codes.append(('frontier', bytes.fromhex(art['bytecode'].removeprefix('0x'))))
    seed32 = keccak(b'rnote seed')[:18] + bytes(14)
    msg32 = keccak(b'rnote msg')[:18] + bytes(14)
    adrs = (0 << 224) | (5 << 128) | (17 << 64)          # layer 0, tree 5, key pair 17
    chains = [keccak(b'rnote chain %d' % i)[:18] + bytes(14) for i in range(16)]

    s24, c24 = next(sc for sc in digit_sums(seed32, adrs, msg32, 1 << 22) if sc[0] == 24)
    slo, clo = min(digit_sums(seed32, adrs, msg32, 1 << 20))   # lowest digit sum, first counter
    cases = [('codeword (sum %d, counter %d)' % (s24, c24), c24),
             ('non-codeword (sum %d, counter %d = lowest of 2^20)' % (slo, clo), clo)]
    a = Anvil(anvil_bin)
    try:
        for label, ctr in cases:
            want, digits = reference_model(seed32, adrs, msg32, ctr, chains)
            steps_ref = 3 * 16                        # reference walks every step, selects after
            steps_needed = sum(3 - d for d in digits)  # steps the codeword actually opens
            print('%s: digits=%s' % (label, ''.join(map(str, digits))))
            print('  chain steps the digits open: %d; validSum returned: %d' % (steps_needed, want[-1]))
            for name, code in codes:
                ok, ret, gas, sizes = a.trace(code, calldata(seed32, adrs, msg32, ctr, chains))
                print('  %-9s ok=%s ret==model:%s otsLeaf=0x%s.. gas=%d keccak calls=%d [%s]' % (
                    name, ok, ret == want, ret[:18].hex()[:16], gas, len(sizes), summarize(sizes)))
                assert ok and ret == want
        if len(sys.argv) > 4:
            last, fctr = sys.argv[4].split(':')
            msg2 = msg32[:17] + bytes.fromhex(last) + bytes(14)
            assert msg2 != msg32
            honest = calldata(seed32, adrs, msg32, c24, chains)
            forged = calldata(seed32, adrs, msg2, int(fctr), chains)
            print('forgery: M  = 0x%s counter %d' % (msg32[:18].hex(), c24))
            print('         M\' = 0x%s counter %s, same 16 chain values' % (msg2[:18].hex(), fctr))
            want2, digits2 = reference_model(seed32, adrs, msg2, int(fctr), chains)
            print('         digits(M\') = %s' % ''.join(map(str, digits2)))
            for name, code in codes:
                r1 = a.trace(code, honest)
                r2 = a.trace(code, forged)
                same = r1[0] and r2[0] and r1[1] == r2[1] == want2
                print('  %-9s (otsLeaf, validSum) M: 0x%s,%d  M\': 0x%s,%d  identical=%s' % (
                    name, r1[1][:18].hex(), r1[1][-1], r2[1][:18].hex(), r2[1][-1], same))
                assert same and r2[1][-1] == 1
    finally:
        a.close()
