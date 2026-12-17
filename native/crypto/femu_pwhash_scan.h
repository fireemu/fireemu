#ifndef FEMU_PWHASH_SCAN_H
#define FEMU_PWHASH_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static uint64_t pw_rotr64(uint64_t x, unsigned n)
  _requires(n > 0 && n < 64)
  _ensures(return == ((x >> n) | (x << (64 - n))))
{
  return (x >> n) | (x << (64U - n));
}

static uint32_t pw_rotl32(uint32_t x, unsigned n)
  _requires(n > 0 && n < 32)
  _ensures(return == ((x << n) | (x >> (32 - n))))
{
  return (x << n) | (x >> (32U - n));
}

/* The value of one character of either alphabet, or 64. */
static uint32_t pw_base64_value(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) ? c - 65 : ((c >= 97 && c <= 122) ? c - 71 :
                      ((c >= 48 && c <= 57) ? c + 4 : ((c == 43 || c == 45) ? 62 : ((c == 47 || c == 95) ? 63 : 64))))))
{
  if (c >= 'A' && c <= 'Z') return (uint32_t)(c - 'A');
  if (c >= 'a' && c <= 'z') return 26U + (uint32_t)(c - 'a');
  if (c >= '0' && c <= '9') return 52U + (uint32_t)(c - '0');
  if (c == '+' || c == '-') return 62U;
  if (c == '/' || c == '_') return 63U;
  return 64U;
}


/* Little-endian and big-endian words in and out of byte arrays. Multiplications and divisions by powers of two compile
 * to the same shifts; none depends on secret data by branch or index. */
static uint32_t pw_le32(_array const uint8_t *p)
  _requires(p._length >= 4)
  _ensures(return == p[0] + 256 * p[1] + 65536 * p[2] + 16777216 * p[3])
{
  return (uint32_t)p[0] + (uint32_t)p[1] * 256U + (uint32_t)p[2] * 65536U + (uint32_t)p[3] * 16777216U;
}

static void pw_put_le32(_array uint8_t *p, uint32_t v)
  _requires(p._length >= 4)
  _ensures(p._length == _old(p._length))
  _ensures(p[0] == v % 256 && p[1] == (v / 256) % 256 && p[2] == (v / 65536) % 256 && p[3] == v / 16777216)
  _ensures(_forall(size_t j, (4 <= j && j < p._length) ==> p[j] == _old(p[j])))
{
  p[0] = (uint8_t)(v % 256U);
  p[1] = (uint8_t)((v / 256U) % 256U);
  p[2] = (uint8_t)((v / 65536U) % 256U);
  p[3] = (uint8_t)(v / 16777216U);
}

static uint64_t pw_le64(_array const uint8_t *p)
  _requires(p._length >= 8)
  _ensures(return == p[0] + 256 * p[1] + 65536 * p[2] + 16777216 * p[3] +
                     4294967296 * (p[4] + 256 * p[5] + 65536 * p[6] + 16777216 * p[7]))
{
  return (uint64_t)pw_le32(p) + (uint64_t)pw_le32(p + 4) * 4294967296ULL;
}

static void pw_put_le64(_array uint8_t *p, uint64_t v)
  _requires(p._length >= 8)
  _ensures(p._length == _old(p._length))
  _ensures(p[0] == v % 256 && p[1] == (v / 256) % 256 && p[2] == (v / 65536) % 256 && p[3] == (v / 16777216) % 256)
  _ensures(p[4] == (v / 4294967296) % 256 && p[5] == (v / 1099511627776) % 256 &&
           p[6] == (v / 281474976710656) % 256 && p[7] == v / 72057594037927936)
  _ensures(_forall(size_t j, (8 <= j && j < p._length) ==> p[j] == _old(p[j])))
{
  p[0] = (uint8_t)(v % 256U);
  p[1] = (uint8_t)((v / 256U) % 256U);
  p[2] = (uint8_t)((v / 65536U) % 256U);
  p[3] = (uint8_t)((v / 16777216U) % 256U);
  p[4] = (uint8_t)((v / 4294967296ULL) % 256U);
  p[5] = (uint8_t)((v / 1099511627776ULL) % 256U);
  p[6] = (uint8_t)((v / 281474976710656ULL) % 256U);
  p[7] = (uint8_t)(v / 72057594037927936ULL);
}

static uint64_t pw_be64(_array const uint8_t *p)
  _requires(p._length >= 8)
  _ensures(return == 72057594037927936 * p[0] + 281474976710656 * p[1] + 1099511627776 * p[2] + 4294967296 * p[3] +
                     16777216 * p[4] + 65536 * p[5] + 256 * p[6] + p[7])
{
  return (uint64_t)p[0] * 72057594037927936ULL + (uint64_t)p[1] * 281474976710656ULL +
         (uint64_t)p[2] * 1099511627776ULL + (uint64_t)p[3] * 4294967296ULL + (uint64_t)p[4] * 16777216ULL +
         (uint64_t)p[5] * 65536ULL + (uint64_t)p[6] * 256ULL + (uint64_t)p[7];
}

static void pw_put_be32(_array uint8_t *p, uint32_t v)
  _requires(p._length >= 4)
  _ensures(p._length == _old(p._length))
  _ensures(p[3] == v % 256 && p[2] == (v / 256) % 256 && p[1] == (v / 65536) % 256 && p[0] == v / 16777216)
  _ensures(_forall(size_t j, (4 <= j && j < p._length) ==> p[j] == _old(p[j])))
{
  p[0] = (uint8_t)(v / 16777216U);
  p[1] = (uint8_t)((v / 65536U) % 256U);
  p[2] = (uint8_t)((v / 256U) % 256U);
  p[3] = (uint8_t)(v % 256U);
}

static void pw_put_be64(_array uint8_t *p, uint64_t v)
  _requires(p._length >= 8)
  _ensures(p._length == _old(p._length))
  _ensures(p[7] == v % 256 && p[6] == (v / 256) % 256 && p[5] == (v / 65536) % 256 && p[4] == (v / 16777216) % 256)
  _ensures(p[3] == (v / 4294967296) % 256 && p[2] == (v / 1099511627776) % 256 &&
           p[1] == (v / 281474976710656) % 256 && p[0] == v / 72057594037927936)
  _ensures(_forall(size_t j, (8 <= j && j < p._length) ==> p[j] == _old(p[j])))
{
  p[0] = (uint8_t)(v / 72057594037927936ULL);
  p[1] = (uint8_t)((v / 281474976710656ULL) % 256U);
  p[2] = (uint8_t)((v / 1099511627776ULL) % 256U);
  p[3] = (uint8_t)((v / 4294967296ULL) % 256U);
  p[4] = (uint8_t)((v / 16777216U) % 256U);
  p[5] = (uint8_t)((v / 65536U) % 256U);
  p[6] = (uint8_t)((v / 256U) % 256U);
  p[7] = (uint8_t)(v % 256U);
}

/* BLAKE2b's multiply-add of Argon2 (RFC 9106 section 3.5): x + y + 2 * lo32(x) * lo32(y), modulo 2^64. */
static uint64_t pw_bla(uint64_t x, uint64_t y)
  _ensures(return == (x + y + 2 * (x % 4294967296) * (y % 4294967296)) % 18446744073709551616)
{
  return x + y + 2ULL * (x % 4294967296ULL) * (y % 4294967296ULL);
}

_include_pulse(FemuSha512Sched,
  module U64 = FStar.UInt64
  (* FIPS 180-4 section 6.4.2 step 1: the SHA-512 message schedule recurrence for t from 16 to 79. *)
  let rotr (x: U64.t) (n: nat) : U64.t =
    if 0 < n && n < 64 then U64.uint_to_t (FStar.UInt.logor #64 (FStar.UInt.shift_right #64 (U64.v x) n) (FStar.UInt.shift_left #64 (U64.v x) (64 - n))) else x
  let sig0 (x: U64.t) : U64.t = U64.logxor (U64.logxor (rotr x 1) (rotr x 8)) (U64.shift_right x 7ul)
  let sig1 (x: U64.t) : U64.t = U64.logxor (U64.logxor (rotr x 19) (rotr x 61)) (U64.shift_right x 6ul)
  let next (w16 w15 w7 w2: U64.t) : U64.t =
    Pulse.Lib.C.UInt64.add_wrap (Pulse.Lib.C.UInt64.add_wrap (Pulse.Lib.C.UInt64.add_wrap w16 (sig0 w15)) w7) (sig1 w2)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

static inline uint64_t pw_sha512_sig0(uint64_t x)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha512Sched.sig0 $(x)))
{
  return pw_rotr64(x, 1U) ^ pw_rotr64(x, 8U) ^ (x >> 7U);
}

static inline uint64_t pw_sha512_sig1(uint64_t x)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha512Sched.sig1 $(x)))
{
  return pw_rotr64(x, 19U) ^ pw_rotr64(x, 61U) ^ (x >> 6U);
}

/* Expand the 16 message words in w[0..16) into the whole SHA-512 schedule, as FemuSha512Sched.next. */
static inline void pw_sha512_schedule(_array uint64_t *w)
  _requires(w._length == 80)
  _ensures(w._length == 80)
  _ensures(_forall(size_t k, k < 16 ==> w[k] == _old(w[k])))
  _ensures(_forall(size_t k, (k >= 16 && k < 80) ==>
                   (_Bool)_inline_pulse($(w[k]) == FemuSha512Sched.next $(w[k - 16]) $(w[k - 15]) $(w[k - 7]) $(w[k - 2]))))
{
  size_t i = 16U;
  while (i < 80U)
    _invariant(i >= 16U && i <= 80U && w._length == 80)
    _invariant(_forall(size_t k, k < 16 ==> w[k] == _old(w[k])))
    _invariant(_forall(size_t k, (k >= 16 && k < i) ==>
                   (_Bool)_inline_pulse($(w[k]) == FemuSha512Sched.next $(w[k - 16]) $(w[k - 15]) $(w[k - 7]) $(w[k - 2]))))
  {
    uint64_t w16 = w[i - 16U];
    uint64_t s0 = pw_sha512_sig0(w[i - 15U]);
    uint64_t w7 = w[i - 7U];
    uint64_t s1 = pw_sha512_sig1(w[i - 2U]);
    w[i] = w16 + s0 + w7 + s1;
    i = i + 1U;
  }
}

#endif
