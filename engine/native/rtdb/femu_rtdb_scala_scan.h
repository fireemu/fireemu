#ifndef FEMU_RTDB_SCALA_SCAN_H
#define FEMU_RTDB_SCALA_SCAN_H
/* What the contract of femu_rtdb_scala_hash (femu_rtdb_rest.c) says: Java's `String.hashCode` over the UTF-16 units
 * of a key, which orders the children of a REST answer as Scala's hash map does. */

#include <stddef.h>
#include <stdint.h>

#include "femu_slice.h"
#include "pal.h"

_include_pulse(RtdbScalaHash,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else 0
  let cont (b: int) = 128 <= b && b <= 191
  let is2 (a b: int) = 194 <= a && a <= 223 && cont b
  let is3 (a b c: int) = 224 <= a && a <= 239 && cont b && cont c && (a <> 224 || b >= 160) && (a <> 237 || b <= 159)
  let is4 (a b c d: int) = 240 <= a && a <= 244 && cont b && cont c && cont d && (a <> 240 || b >= 144) && (a <> 244 || b <= 143)
  (* The width of the well-formed sequence at `i`; 1 for ASCII or a byte that starts none. *)
  let width (s: S.seq FStar.UInt8.t) (len i: nat) : pos =
    let a = ch s i in
    if a < 128 then 1
    else if len - i >= 2 && is2 a (ch s (i + 1)) then 2
    else if len - i >= 3 && is3 a (ch s (i + 1)) (ch s (i + 2)) then 3
    else if len - i >= 4 && is4 a (ch s (i + 1)) (ch s (i + 2)) (ch s (i + 3)) then 4
    else 1
  (* The code point it stands for (the byte itself for width 1). *)
  let point (s: S.seq FStar.UInt8.t) (len i: nat) : int =
    let w = width s len i in
    let a = ch s i in
    if w = 2 then (a % 32) * 64 + ch s (i + 1) % 64
    else if w = 3 then (a % 16) * 4096 + (ch s (i + 1) % 64) * 64 + ch s (i + 2) % 64
    else if w = 4 then (a % 8) * 262144 + (ch s (i + 1) % 64) * 4096 + (ch s (i + 2) % 64) * 64 + ch s (i + 3) % 64
    else a
  let mix (h x: int) : int = (h * 31 + x) % 4294967296
  (* One code point into the hash: as two surrogates above the Basic Multilingual Plane. *)
  let mix_point (h cp: int) : int =
    if cp >= 65536 then mix (mix h (55296 + (cp - 65536) / 1024)) (56320 + (cp - 65536) % 1024) else mix h cp
  let rec hash_from (s: S.seq FStar.UInt8.t) (len i: nat) (h: int) : Tot int (decreases (if i < len then len - i else 0)) =
    if i >= len then h else hash_from s len (i + width s len i) (mix_point h (point s len i))
  (* Scala HashMap improve. *)
  let improve (h: FStar.UInt32.t) : FStar.UInt32.t =
    let open FStar.UInt32 in
    let h1 = add_mod h (sub_mod 4294967295ul (shift_left h 9ul)) in
    let h2 = logxor h1 (shift_right h1 14ul) in
    let h3 = add_mod h2 (shift_left h2 4ul) in
    logxor h3 (shift_right h3 10ul)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The code point at `i` as the hash reads it, and in `*width` how many bytes it takes. */
static inline uint32_t femu_rtdb_scala_point(_array const uint8_t *key, size_t len, size_t i, _out size_t *width)
  _requires(key._length == len && i < len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(*width) = RtdbScalaHash.width (reveal val_key) (SizeT.v $(len)) (SizeT.v $(i))))
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbScalaHash.point (reveal val_key) (SizeT.v $(len)) (SizeT.v $(i))))
  _ensures(*width >= 1 && *width <= len - i && return <= 2097151)
{
  size_t step = femu_utf8_step(key, len, i);
  uint32_t b0 = key[i];
  if (step == 2U) {
    *width = 2U;
    return (b0 % 32U) * 64U + key[i + 1U] % 64U;
  }
  if (step == 3U) {
    *width = 3U;
    return (b0 % 16U) * 4096U + (key[i + 1U] % 64U) * 64U + key[i + 2U] % 64U;
  }
  if (step == 4U) {
    *width = 4U;
    return (b0 % 8U) * 262144U + (key[i + 1U] % 64U) * 4096U + (key[i + 2U] % 64U) * 64U + key[i + 3U] % 64U;
  }
  *width = 1U; /* ASCII, or a byte that is not UTF-8 (no key holds one) */
  return b0;
}

/* One UTF-16 unit `x` into the hash: `h * 31 + x` modulo 2^32. */
static inline uint32_t femu_rtdb_scala_mix(uint32_t h, uint32_t x)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbScalaHash.mix (UInt32.v $(h)) (UInt32.v $(x))))
{
  uint64_t whole = (uint64_t)h * 31U + x;
  return (uint32_t)(whole % 4294967296U);
}

/* One code point into the hash, as two surrogates above the Basic Multilingual Plane. */
static inline uint32_t femu_rtdb_scala_mix_point(uint32_t h, uint32_t cp)
  _requires(cp <= 2097151)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbScalaHash.mix_point (UInt32.v $(h)) (UInt32.v $(cp))))
{
  if (cp >= 65536U) {
    uint32_t v = cp - 65536U;
    return femu_rtdb_scala_mix(femu_rtdb_scala_mix(h, 55296U + v / 1024U), 56320U + v % 1024U);
  }
  return femu_rtdb_scala_mix(h, cp);
}

#endif
