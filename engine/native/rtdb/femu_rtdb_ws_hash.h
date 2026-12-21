#ifndef FEMU_RTDB_WS_HASH_H
#define FEMU_RTDB_WS_HASH_H

/* C-with-PAL kernel: SipHash-1-3, the keyed hash of the child index of the onDisconnect tree
 * (femu_rtdb_ws_pending.inc). The keys come from the client, so the hash is keyed with random bytes; the glue draws
 * the key and sequences these steps. Rotations are written as arithmetic so that the proof can read them (clang emits
 * one rotate instruction for each). */

#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_RTDB_SIP_W64 18446744073709551616
/* x rotated left by s bits, given lo = 2^(64-s) and hi = 2^s. */
#define FEMU_RTDB_SIP_ROTL(x, lo, hi) ((((_specint)(x)) % (lo)) * (hi) + ((_specint)(x)) / (lo))
#define FEMU_RTDB_SIP_R13(x) FEMU_RTDB_SIP_ROTL(x, 2251799813685248, 8192)
#define FEMU_RTDB_SIP_R16(x) FEMU_RTDB_SIP_ROTL(x, 281474976710656, 65536)
#define FEMU_RTDB_SIP_R17(x) FEMU_RTDB_SIP_ROTL(x, 140737488355328, 131072)
#define FEMU_RTDB_SIP_R21(x) FEMU_RTDB_SIP_ROTL(x, 8796093022208, 2097152)
#define FEMU_RTDB_SIP_R32(x) FEMU_RTDB_SIP_ROTL(x, 4294967296, 4294967296)
#define FEMU_RTDB_SIP_ADD(a, b) (((_specint)(a) + (_specint)(b)) % FEMU_RTDB_SIP_W64)
#define FEMU_RTDB_SIP_XOR(a, b) ((_specint)((uint64_t)(a) ^ (uint64_t)(b)))

/* One SipRound of the state (a0, a1, a2, a3): the four words it leaves, built from the intermediate values. */
#define FEMU_RTDB_SIP_A(a0, a1) FEMU_RTDB_SIP_ADD(a0, a1)
#define FEMU_RTDB_SIP_B(a0, a1) FEMU_RTDB_SIP_XOR(FEMU_RTDB_SIP_R13(a1), FEMU_RTDB_SIP_A(a0, a1))
#define FEMU_RTDB_SIP_C(a2, a3) FEMU_RTDB_SIP_ADD(a2, a3)
#define FEMU_RTDB_SIP_D(a2, a3) FEMU_RTDB_SIP_XOR(FEMU_RTDB_SIP_R16(a3), FEMU_RTDB_SIP_C(a2, a3))
#define FEMU_RTDB_SIP_E(a0, a1, a2, a3) FEMU_RTDB_SIP_ADD(FEMU_RTDB_SIP_C(a2, a3), FEMU_RTDB_SIP_B(a0, a1))
#define FEMU_RTDB_SIP_V0(a0, a1, a2, a3) FEMU_RTDB_SIP_ADD(FEMU_RTDB_SIP_R32(FEMU_RTDB_SIP_A(a0, a1)), FEMU_RTDB_SIP_D(a2, a3))
#define FEMU_RTDB_SIP_V1(a0, a1, a2, a3) \
  FEMU_RTDB_SIP_XOR(FEMU_RTDB_SIP_R17(FEMU_RTDB_SIP_B(a0, a1)), FEMU_RTDB_SIP_E(a0, a1, a2, a3))
#define FEMU_RTDB_SIP_V2(a0, a1, a2, a3) FEMU_RTDB_SIP_R32(FEMU_RTDB_SIP_E(a0, a1, a2, a3))
#define FEMU_RTDB_SIP_V3(a0, a1, a2, a3) \
  FEMU_RTDB_SIP_XOR(FEMU_RTDB_SIP_R21(FEMU_RTDB_SIP_D(a2, a3)), FEMU_RTDB_SIP_V0(a0, a1, a2, a3))

static inline uint64_t femu_rtdb_sip_rotl13(uint64_t x)
  _ensures((_specint)return == FEMU_RTDB_SIP_R13(x))
{
  return (x % 2251799813685248U) * 8192U + x / 2251799813685248U;
}

static inline uint64_t femu_rtdb_sip_rotl16(uint64_t x)
  _ensures((_specint)return == FEMU_RTDB_SIP_R16(x))
{
  return (x % 281474976710656U) * 65536U + x / 281474976710656U;
}

static inline uint64_t femu_rtdb_sip_rotl17(uint64_t x)
  _ensures((_specint)return == FEMU_RTDB_SIP_R17(x))
{
  return (x % 140737488355328U) * 131072U + x / 140737488355328U;
}

static inline uint64_t femu_rtdb_sip_rotl21(uint64_t x)
  _ensures((_specint)return == FEMU_RTDB_SIP_R21(x))
{
  return (x % 8796093022208U) * 2097152U + x / 8796093022208U;
}

static inline uint64_t femu_rtdb_sip_rotl32(uint64_t x)
  _ensures((_specint)return == FEMU_RTDB_SIP_R32(x))
{
  return (x % 4294967296U) * 4294967296U + x / 4294967296U;
}

/* Addition modulo 2^64. */
static inline uint64_t femu_rtdb_sip_add(uint64_t a, uint64_t b)
  _ensures((_specint)return == FEMU_RTDB_SIP_ADD(a, b))
{
  return a + b;
}

/* One SipRound of the state `v` (four words). */
static inline void femu_rtdb_sip_round(uint64_t *v _array)
  _requires(v._length == 4)
  _ensures(v._length == 4)
  _ensures((_specint)v[0] == FEMU_RTDB_SIP_V0(_old(v[0]), _old(v[1]), _old(v[2]), _old(v[3])))
  _ensures((_specint)v[1] == FEMU_RTDB_SIP_V1(_old(v[0]), _old(v[1]), _old(v[2]), _old(v[3])))
  _ensures((_specint)v[2] == FEMU_RTDB_SIP_V2(_old(v[0]), _old(v[1]), _old(v[2]), _old(v[3])))
  _ensures((_specint)v[3] == FEMU_RTDB_SIP_V3(_old(v[0]), _old(v[1]), _old(v[2]), _old(v[3])))
{
  uint64_t a = femu_rtdb_sip_add(v[0], v[1]);
  uint64_t b = femu_rtdb_sip_rotl13(v[1]) ^ a;
  a = femu_rtdb_sip_rotl32(a);
  uint64_t c = femu_rtdb_sip_add(v[2], v[3]);
  uint64_t d = femu_rtdb_sip_rotl16(v[3]) ^ c;
  a = femu_rtdb_sip_add(a, d);
  d = femu_rtdb_sip_rotl21(d) ^ a;
  c = femu_rtdb_sip_add(c, b);
  b = femu_rtdb_sip_rotl17(b) ^ c;
  c = femu_rtdb_sip_rotl32(c);
  v[0] = a;
  v[1] = b;
  v[2] = c;
  v[3] = d;
}

/* One message word `m` absorbed by SipHash-1-3: v3 ^= m, one SipRound, v0 ^= m. */
static inline void femu_rtdb_sip_absorb(uint64_t *v _array, uint64_t m)
  _requires(v._length == 4)
  _ensures(v._length == 4)
  _ensures((_specint)v[0] ==
           FEMU_RTDB_SIP_XOR(FEMU_RTDB_SIP_V0(_old(v[0]), _old(v[1]), _old(v[2]), FEMU_RTDB_SIP_XOR(_old(v[3]), m)), m))
  _ensures((_specint)v[1] == FEMU_RTDB_SIP_V1(_old(v[0]), _old(v[1]), _old(v[2]), FEMU_RTDB_SIP_XOR(_old(v[3]), m)))
  _ensures((_specint)v[2] == FEMU_RTDB_SIP_V2(_old(v[0]), _old(v[1]), _old(v[2]), FEMU_RTDB_SIP_XOR(_old(v[3]), m)))
  _ensures((_specint)v[3] == FEMU_RTDB_SIP_V3(_old(v[0]), _old(v[1]), _old(v[2]), FEMU_RTDB_SIP_XOR(_old(v[3]), m)))
{
  v[3] = v[3] ^ m;
  femu_rtdb_sip_round(v);
  v[0] = v[0] ^ m;
}

/* The little-endian word of the eight bytes at `at`. */
static inline uint64_t femu_rtdb_sip_le64(const uint8_t *bytes _array, size_t at)
  _requires((_specint)at + 8 <= bytes._length)
  _ensures((_specint)return == (_specint)bytes[at] + 256 * (_specint)bytes[at + 1] + 65536 * (_specint)bytes[at + 2] +
                               16777216 * (_specint)bytes[at + 3] + 4294967296 * (_specint)bytes[at + 4] +
                               1099511627776 * (_specint)bytes[at + 5] + 281474976710656 * (_specint)bytes[at + 6] +
                               72057594037927936 * (_specint)bytes[at + 7])
{
  return (uint64_t)bytes[at] + (uint64_t)bytes[at + 1U] * 256U + (uint64_t)bytes[at + 2U] * 65536U +
         (uint64_t)bytes[at + 3U] * 16777216U + (uint64_t)bytes[at + 4U] * 4294967296U +
         (uint64_t)bytes[at + 5U] * 1099511627776U + (uint64_t)bytes[at + 6U] * 281474976710656U +
         (uint64_t)bytes[at + 7U] * 72057594037927936U;
}

/* The last message word: the bytes after the last whole word (`tail`, fewer than eight, little-endian) under the
 * length's low byte in the top byte. */
static inline uint64_t femu_rtdb_sip_last(uint64_t tail, uint64_t len)
  _requires((_specint)tail < 72057594037927936)
  _ensures((_specint)return == (_specint)tail + ((_specint)len % 256) * 72057594037927936)
{
  return tail + (len % 256U) * 72057594037927936U;
}

#endif
