// SPDX-License-Identifier: CC0-1.0 OR MIT OR Apache-2.0
// Second-message search against the enrolled leansphincs-144bit-wotsc-leaf-evm encoding.
// enc = keccak256(seed18 || adrs32 (type 7) || msg18 || BE32(counter)); the 16 base-4 digits are
// the top 32 bits of enc, i.e. its first 4 output bytes. Given the 72-byte preimage prefix
// (seed18 || adrs32 || msg'18) and a 4-byte target, scan all 2^32 counters for a match.
// Build: gcc -O3 -march=native -fopenmp -o forge_search forge_search.c
// Usage: forge_search PREFIX68_HEX TARGET4_HEX   -> prints matching counters (decimal)
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const int ROT[25] = {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};
#define ROL(x, n) ((n) ? (((x) << (n)) | ((x) >> (64 - (n)))) : (x))

static void keccakf(uint64_t a[25]) {
    for (int r = 0; r < 24; r++) {
        uint64_t c[5], d[5], b[25];
        for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ ROL(c[(x + 1) % 5], 1);
        for (int i = 0; i < 25; i++) a[i] ^= d[i % 5];
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = ROL(a[x + 5 * y], ROT[x + 5 * y]);
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++)
                a[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
        a[0] ^= RC[r];
    }
}

static int hexb(const char *h, uint8_t *out, size_t n) {
    if (strlen(h) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) if (sscanf(h + 2 * i, "%2hhx", &out[i]) != 1) return -1;
    return 0;
}

int main(int argc, char **argv) {
    uint8_t prefix[68], target[4];
    if (argc != 3 || hexb(argv[1], prefix, 68) || hexb(argv[2], target, 4)) {
        fprintf(stderr, "usage: forge_search PREFIX68_HEX TARGET4_HEX\n");
        return 2;
    }
    uint8_t block[136] = {0};
    memcpy(block, prefix, 68);
    block[72] = 0x01;      // keccak256 padding (pad10*1, domain 0x01) of a 72-byte message
    block[135] |= 0x80;
    uint64_t base[25] = {0};
    for (int i = 0; i < 17; i++) { uint64_t w = 0; for (int j = 7; j >= 0; j--) w = (w << 8) | block[8 * i + j]; base[i] = w; }
    uint32_t want = (uint32_t)target[0] | (uint32_t)target[1] << 8 | (uint32_t)target[2] << 16 | (uint32_t)target[3] << 24;
    long long found = 0;
#pragma omp parallel for schedule(static, 1 << 16) reduction(+ : found)
    for (long long c = 0; c < (1LL << 32); c++) {
        uint64_t a[25];
        memcpy(a, base, sizeof a);
        // counter bytes 68..71 (big-endian) live in lane 8, bytes 4..7 (little-endian lane layout)
        uint32_t ctr = (uint32_t)c;
        uint64_t be = ((uint64_t)(ctr >> 24) & 0xff) | ((uint64_t)(ctr >> 16) & 0xff) << 8 |
                      ((uint64_t)(ctr >> 8) & 0xff) << 16 | ((uint64_t)ctr & 0xff) << 24;
        a[8] ^= be << 32;
        keccakf(a);
        if ((uint32_t)a[0] == want) {
#pragma omp critical
            { printf("%lld\n", c); fflush(stdout); }
            found++;
        }
    }
    fprintf(stderr, "matches: %lld\n", found);
    return 0;
}
