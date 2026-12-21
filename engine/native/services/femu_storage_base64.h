#ifndef FEMU_STORAGE_BASE64_H
#define FEMU_STORAGE_BASE64_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Standard padded base64 (RFC 4648 section 4) of Storage's hashes and bucket etags (femu_storage_production.c,
 * femu_storage_versions.c). */

_include_pulse(FemuStorageBase64,
  let b64 (v: nat) : nat =
    if v < 26 then 65 + v else if v < 52 then 71 + v else if v < 62 then v - 4 else if v = 62 then 43 else 47

  let byte_at (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    if i < n && i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0

  let chunk (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    byte_at s n i * 65536 + byte_at s n (i + 1) * 256 + byte_at s n (i + 2)

  let enc_r (s: Seq.seq FStar.UInt8.t) (n: nat) (g: nat) (r: nat) : nat =
    let i = 3 * g in
    let c = chunk s n i in
    if r = 0 then b64 (c / 262144)
    else if r = 1 then b64 ((c / 4096) % 64)
    else if r = 2 then (if i + 1 < n then b64 ((c / 64) % 64) else 61)
    else (if i + 2 < n then b64 (c % 64) else 61)

  let enc (s: Seq.seq FStar.UInt8.t) (n: nat) (k: nat) : nat = enc_r s n (k / 4) (k % 4)

  let enc_group (s: Seq.seq FStar.UInt8.t) (n: nat) (g: nat) (r: nat)
    : Lemma (requires r < 4) (ensures enc s n (4 * g + r) == enc_r s n g r) =
    FStar.Math.Lemmas.lemma_div_plus r g 4;
    FStar.Math.Lemmas.lemma_mod_plus r g 4

  let enc_at (s: Seq.seq FStar.UInt8.t) (n: nat) (o: nat) (i: nat) (r: nat)
    : Lemma (requires r < 4 /\ o % 4 == 0 /\ 3 * (o / 4) == i)
            (ensures enc s n (o + r) == enc_r s n (o / 4) r /\ 3 * (o / 4) == i) =
    enc_group s n (o / 4) r

  let group_chars (s: Seq.seq FStar.UInt8.t) (n o i: nat) (cv c0 c1 c2 c3: nat)
    : Lemma (requires o % 4 == 0 /\ 3 * (o / 4) == i /\ cv == chunk s n i /\ c0 == b64 (cv / 262144)
                      /\ c1 == b64 ((cv / 4096) % 64) /\ c2 == (if i + 1 < n then b64 ((cv / 64) % 64) else 61)
                      /\ c3 == (if i + 2 < n then b64 (cv % 64) else 61))
            (ensures c0 == enc s n o /\ c1 == enc s n (o + 1) /\ c2 == enc s n (o + 2) /\ c3 == enc s n (o + 3)) =
    enc_group s n (o / 4) 0;
    enc_group s n (o / 4) 1;
    enc_group s n (o / 4) 2;
    enc_group s n (o / 4) 3

  let chunk_val (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) (b0 b1 b2: nat)
    : Lemma (requires i < n /\ n <= Seq.length s /\ b0 == FStar.UInt8.v (Seq.index s i)
                      /\ b1 == (if i + 1 < n then FStar.UInt8.v (Seq.index s (i + 1)) else 0)
                      /\ b2 == (if i + 2 < n then FStar.UInt8.v (Seq.index s (i + 2)) else 0))
            (ensures chunk s n i == b0 * 65536 + b1 * 256 + b2) = ()
)

#define FEMU_STORAGE_B64(v) (_specint)_inline_pulse(FemuStorageBase64.b64 $((_specint)(v)))
#define FEMU_STORAGE_B64_ENC(s, n, k) \
  (_specint)_inline_pulse(FemuStorageBase64.enc (reveal val_##s) $((_specint)(n)) $((_specint)(k)))

/* The base64 character of a 6-bit value. */
static inline uint8_t femu_storage_b64_char(uint32_t v)
  _requires(v < 64)
  _ensures((_specint)return == FEMU_STORAGE_B64(v))
{
  if (v < 26U) return (uint8_t)(65U + v);
  if (v < 52U) return (uint8_t)(71U + v);
  if (v < 62U) return (uint8_t)(v - 4U);
  return v == 62U ? 43U : 47U;
}

/* The base64 character of a 6-bit value when its byte is there, else the pad `=`. */
static inline uint8_t femu_storage_b64_or_pad(uint8_t present, uint32_t v)
  _requires(v < 64)
  _ensures((_specint)return == (present != 0 ? FEMU_STORAGE_B64(v) : 61))
{
  if (present == 0U) return 61U;
  return femu_storage_b64_char(v);
}

/* Writes the base64 of the `n` bytes of `raw` to `out`, four characters per three bytes (`=` pads the last group),
 * while a whole group and one byte more fit in `cap`. Returns the characters written; the caller ends the text. */
static inline size_t femu_storage_base64(_array const uint8_t *raw, size_t n, _array uint8_t *out, size_t cap)
  _requires(n <= raw._length && cap <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return % 4 == 0 && return <= cap && (return == 0 || return < cap))
  _ensures(return == 0 || 3 * ((_specint)return / 4 - 1) < (_specint)n)
  _ensures(3 * ((_specint)return / 4) >= (_specint)n || (_specint)return + 4 >= (_specint)cap)
  _ensures(_forall(size_t k, k < return ==> (_specint)out[k] == FEMU_STORAGE_B64_ENC(raw, n, k)))
{
  size_t i = 0U;
  size_t o = 0U;
  while (i < n && cap - o > 4U)
    _invariant(n <= raw._length && cap <= out._length && out._length == _old(out._length))
    _invariant(o <= cap && 3 * ((_specint)o / 4) == (_specint)i && o % 4 == 0 && (o == 0 || (o < cap && i - 3 < n)))
    _invariant(_forall(size_t k, k < o ==> (_specint)out[k] == FEMU_STORAGE_B64_ENC(raw, n, k)))
    _decreases(cap - o)
  {
    uint32_t b0 = raw[i];
    uint32_t b1 = 0U;
    uint32_t b2 = 0U;
    if (n - i > 1U) b1 = raw[i + 1U];
    if (n - i > 2U) b2 = raw[i + 2U];
    uint32_t chunk = b0 * 65536U + b1 * 256U + b2;
    _ghost_stmt(FemuStorageBase64.chunk_val (reveal val_raw) (SizeT.v $(n)) (SizeT.v $(i)) (UInt32.v $(b0)) (UInt32.v $(b1)) (UInt32.v $(b2)));
    _assert((_specint)chunk == (_specint)b0 * 65536 + (_specint)b1 * 256 + (_specint)b2);
    uint8_t c0 = femu_storage_b64_char(chunk / 262144U);
    uint8_t c1 = femu_storage_b64_char((chunk / 4096U) % 64U);
    uint8_t has1 = n - i > 1U ? 1U : 0U;
    uint8_t has2 = n - i > 2U ? 1U : 0U;
    uint8_t c2 = femu_storage_b64_or_pad(has1, (chunk / 64U) % 64U);
    uint8_t c3 = femu_storage_b64_or_pad(has2, chunk % 64U);
    _ghost_stmt(FemuStorageBase64.group_chars (reveal val_raw) (SizeT.v $(n)) (SizeT.v $(o)) (SizeT.v $(i)) (UInt32.v $(chunk))
                  (UInt8.v $(c0)) (UInt8.v $(c1)) (UInt8.v $(c2)) (UInt8.v $(c3)));
    out[o] = c0;
    out[o + 1U] = c1;
    out[o + 2U] = c2;
    out[o + 3U] = c3;
    i += 3U;
    o += 4U;
  }
  return o;
}

#endif
