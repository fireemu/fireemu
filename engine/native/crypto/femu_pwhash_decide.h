#ifndef FEMU_PWHASH_DECIDE_H
#define FEMU_PWHASH_DECIDE_H
/* Decisions of femu_pwhash.c over option names, parameters, lengths and Argon2 indexes, proved with C-with-PAL
 * (scripts/verify-pal.sh). They read public parameters only, never the password, salt or key. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuPwhashDecide,
  (* The reference block index of Argon2 (RFC 9106 3.4.1.2), over integers. *)
  let area (ll sl pass slice index: int) (same: int) : int =
    if pass = 0 then (if slice = 0 then index - 1 else if same <> 0 then slice * sl + index - 1
                      else slice * sl - (if index = 0 then 1 else 0))
    else if same <> 0 then ll - sl + index - 1 else ll - sl - (if index = 0 then 1 else 0)
  let ref_index (ll sl pass slice index j1: int) (same: int) : int =
    let a = area ll sl pass slice index same in
    let x = (if j1 >= 0 then (j1 * j1) / pow2 32 else 0) in
    let rel = a - 1 - (if a >= 0 && x >= 0 then (a * x) / pow2 32 else 0) in
    let st = if pass <> 0 && slice <> 3 then (slice + 1) * sl else 0 in
    if ll > 0 then (st + rel) % ll else 0
  let below (a x: nat) : Lemma (requires a >= 1 /\ x < pow2 32) (ensures (a * x) / pow2 32 <= a - 1) =
    assert_norm (pow2 32 = 4294967296);
    FStar.Math.Lemmas.lemma_mult_lt_left a x (pow2 32);
    FStar.Math.Lemmas.lemma_div_le (a * x) (a * pow2 32 - 1) (pow2 32);
    FStar.Math.Lemmas.lemma_div_plus (0 - 1) a (pow2 32)
  let sq (j1: nat) : Lemma (requires j1 < pow2 32) (ensures (j1 * j1) / pow2 32 < pow2 32) =
    FStar.Math.Lemmas.lemma_mult_lt_sqr j1 j1 (pow2 32);
    FStar.Math.Lemmas.pow2_plus 32 32;
    FStar.Math.Lemmas.lemma_div_lt_nat (j1 * j1) 64 32
  (* The byte at i, or 256 past the end. *)
  let at (s: Seq.seq FStar.UInt8.t) (i: nat) : int = if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 256
  (* The code of an option name, as pw_name_code numbers them. *)
  let name_code (s: Seq.seq FStar.UInt8.t) : nat =
    if Seq.length s = 3 && at s 0 = 77 && at s 1 = 68 && at s 2 = 53 then 1
    else if Seq.length s = 4 && at s 0 = 83 && at s 1 = 72 && at s 2 = 65 && at s 3 = 49 then 2
    else if Seq.length s = 6 && at s 0 = 83 && at s 1 = 72 && at s 2 = 65 && at s 3 = 50 && at s 4 = 53 && at s 5 = 54 then 3
    else if Seq.length s = 6 && at s 0 = 83 && at s 1 = 72 && at s 2 = 65 && at s 3 = 53 && at s 4 = 49 && at s 5 = 50 then 4
    else if Seq.length s = 8 && at s 0 = 72 && at s 1 = 77 && at s 2 = 65 && at s 3 = 67 && at s 4 = 95 && at s 5 = 77 && at s 6 = 68 && at s 7 = 53 then 5
    else if Seq.length s = 9 && at s 0 = 72 && at s 1 = 77 && at s 2 = 65 && at s 3 = 67 && at s 4 = 95 && at s 5 = 83 && at s 6 = 72 && at s 7 = 65 && at s 8 = 49 then 6
    else if Seq.length s = 11 && at s 0 = 72 && at s 1 = 77 && at s 2 = 65 && at s 3 = 67 && at s 4 = 95 && at s 5 = 83 && at s 6 = 72 && at s 7 = 65 && at s 8 = 50 && at s 9 = 53 && at s 10 = 54 then 7
    else if Seq.length s = 11 && at s 0 = 72 && at s 1 = 77 && at s 2 = 65 && at s 3 = 67 && at s 4 = 95 && at s 5 = 83 && at s 6 = 72 && at s 7 = 65 && at s 8 = 53 && at s 9 = 49 && at s 10 = 50 then 8
    else if Seq.length s = 10 && at s 0 = 80 && at s 1 = 66 && at s 2 = 75 && at s 3 = 68 && at s 4 = 70 && at s 5 = 95 && at s 6 = 83 && at s 7 = 72 && at s 8 = 65 && at s 9 = 49 then 9
    else if Seq.length s = 13 && at s 0 = 80 && at s 1 = 66 && at s 2 = 75 && at s 3 = 68 && at s 4 = 70 && at s 5 = 50 && at s 6 = 95 && at s 7 = 83 && at s 8 = 72 && at s 9 = 65 && at s 10 = 50 && at s 11 = 53 && at s 12 = 54 then 10
    else if Seq.length s = 6 && at s 0 = 83 && at s 1 = 67 && at s 2 = 82 && at s 3 = 89 && at s 4 = 80 && at s 5 = 84 then 11
    else if Seq.length s = 15 && at s 0 = 83 && at s 1 = 84 && at s 2 = 65 && at s 3 = 78 && at s 4 = 68 && at s 5 = 65 && at s 6 = 82 && at s 7 = 68 && at s 8 = 95 && at s 9 = 83 && at s 10 = 67 && at s 11 = 82 && at s 12 = 89 && at s 13 = 80 && at s 14 = 84 then 12
    else if Seq.length s = 6 && at s 0 = 66 && at s 1 = 67 && at s 2 = 82 && at s 3 = 89 && at s 4 = 80 && at s 5 = 84 then 13
    else if Seq.length s = 6 && at s 0 = 65 && at s 1 = 82 && at s 2 = 71 && at s 3 = 79 && at s 4 = 78 && at s 5 = 50 then 14
    else if Seq.length s = 9 && at s 0 = 65 && at s 1 = 82 && at s 2 = 71 && at s 3 = 79 && at s 4 = 78 && at s 5 = 50 && at s 6 = 95 && at s 7 = 73 && at s 8 = 68 then 15
    else if Seq.length s = 8 && at s 0 = 65 && at s 1 = 82 && at s 2 = 71 && at s 3 = 79 && at s 4 = 78 && at s 5 = 50 && at s 6 = 95 && at s 7 = 73 then 16
    else if Seq.length s = 8 && at s 0 = 65 && at s 1 = 82 && at s 2 = 71 && at s 3 = 79 && at s 4 = 78 && at s 5 = 50 && at s 6 = 95 && at s 7 = 68 then 17
    else if Seq.length s = 10 && at s 0 = 86 && at s 1 = 69 && at s 2 = 82 && at s 3 = 83 && at s 4 = 73 && at s 5 = 79 && at s 6 = 78 && at s 7 = 95 && at s 8 = 49 && at s 9 = 48 then 18
    else if Seq.length s = 17 && at s 0 = 83 && at s 1 = 65 && at s 2 = 76 && at s 3 = 84 && at s 4 = 95 && at s 5 = 65 && at s 6 = 78 && at s 7 = 68 && at s 8 = 95 && at s 9 = 80 && at s 10 = 65 && at s 11 = 83 && at s 12 = 83 && at s 13 = 87 && at s 14 = 79 && at s 15 = 82 && at s 16 = 68 then 19
    else if Seq.length s = 17 && at s 0 = 80 && at s 1 = 65 && at s 2 = 83 && at s 3 = 83 && at s 4 = 87 && at s 5 = 79 && at s 6 = 82 && at s 7 = 68 && at s 8 = 95 && at s 9 = 65 && at s 10 = 78 && at s 11 = 68 && at s 12 = 95 && at s 13 = 83 && at s 14 = 65 && at s 15 = 76 && at s 16 = 84 then 20
    else 0
  let md (a b: int) : int = if b > 0 then a % b else 0
  let dv (a b: int) : int = if b > 0 then a / b else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define PW_MD(a, b) ((_specint)_inline_pulse(FemuPwhashDecide.md $((_specint)(a)) $((_specint)(b))))
#define PW_POW2(k) ((_specint)_inline_pulse(pow2 (UInt8.v $(k))))

/* `MD5` */
#define PW_NAME_1(s, len) ((len) == 3 && (s)[0] == 77 && (s)[1] == 68 && (s)[2] == 53)
/* `SHA1` */
#define PW_NAME_2(s, len) ((len) == 4 && (s)[0] == 83 && (s)[1] == 72 && (s)[2] == 65 && (s)[3] == 49)
/* `SHA256` */
#define PW_NAME_3(s, len) ((len) == 6 && (s)[0] == 83 && (s)[1] == 72 && (s)[2] == 65 && (s)[3] == 50 && (s)[4] == 53 && (s)[5] == 54)
/* `SHA512` */
#define PW_NAME_4(s, len) ((len) == 6 && (s)[0] == 83 && (s)[1] == 72 && (s)[2] == 65 && (s)[3] == 53 && (s)[4] == 49 && (s)[5] == 50)
/* `HMAC_MD5` */
#define PW_NAME_5(s, len) ((len) == 8 && (s)[0] == 72 && (s)[1] == 77 && (s)[2] == 65 && (s)[3] == 67 && (s)[4] == 95 && (s)[5] == 77 && (s)[6] == 68 && (s)[7] == 53)
/* `HMAC_SHA1` */
#define PW_NAME_6(s, len) ((len) == 9 && (s)[0] == 72 && (s)[1] == 77 && (s)[2] == 65 && (s)[3] == 67 && (s)[4] == 95 && (s)[5] == 83 && (s)[6] == 72 && (s)[7] == 65 && (s)[8] == 49)
/* `HMAC_SHA256` */
#define PW_NAME_7(s, len) ((len) == 11 && (s)[0] == 72 && (s)[1] == 77 && (s)[2] == 65 && (s)[3] == 67 && (s)[4] == 95 && (s)[5] == 83 && (s)[6] == 72 && (s)[7] == 65 && (s)[8] == 50 && (s)[9] == 53 && (s)[10] == 54)
/* `HMAC_SHA512` */
#define PW_NAME_8(s, len) ((len) == 11 && (s)[0] == 72 && (s)[1] == 77 && (s)[2] == 65 && (s)[3] == 67 && (s)[4] == 95 && (s)[5] == 83 && (s)[6] == 72 && (s)[7] == 65 && (s)[8] == 53 && (s)[9] == 49 && (s)[10] == 50)
/* `PBKDF_SHA1` */
#define PW_NAME_9(s, len) ((len) == 10 && (s)[0] == 80 && (s)[1] == 66 && (s)[2] == 75 && (s)[3] == 68 && (s)[4] == 70 && (s)[5] == 95 && (s)[6] == 83 && (s)[7] == 72 && (s)[8] == 65 && (s)[9] == 49)
/* `PBKDF2_SHA256` */
#define PW_NAME_10(s, len) ((len) == 13 && (s)[0] == 80 && (s)[1] == 66 && (s)[2] == 75 && (s)[3] == 68 && (s)[4] == 70 && (s)[5] == 50 && (s)[6] == 95 && (s)[7] == 83 && (s)[8] == 72 && (s)[9] == 65 && (s)[10] == 50 && (s)[11] == 53 && (s)[12] == 54)
/* `SCRYPT` */
#define PW_NAME_11(s, len) ((len) == 6 && (s)[0] == 83 && (s)[1] == 67 && (s)[2] == 82 && (s)[3] == 89 && (s)[4] == 80 && (s)[5] == 84)
/* `STANDARD_SCRYPT` */
#define PW_NAME_12(s, len) ((len) == 15 && (s)[0] == 83 && (s)[1] == 84 && (s)[2] == 65 && (s)[3] == 78 && (s)[4] == 68 && (s)[5] == 65 && (s)[6] == 82 && (s)[7] == 68 && (s)[8] == 95 && (s)[9] == 83 && (s)[10] == 67 && (s)[11] == 82 && (s)[12] == 89 && (s)[13] == 80 && (s)[14] == 84)
/* `BCRYPT` */
#define PW_NAME_13(s, len) ((len) == 6 && (s)[0] == 66 && (s)[1] == 67 && (s)[2] == 82 && (s)[3] == 89 && (s)[4] == 80 && (s)[5] == 84)
/* `ARGON2` */
#define PW_NAME_14(s, len) ((len) == 6 && (s)[0] == 65 && (s)[1] == 82 && (s)[2] == 71 && (s)[3] == 79 && (s)[4] == 78 && (s)[5] == 50)
/* `ARGON2_ID` */
#define PW_NAME_15(s, len) ((len) == 9 && (s)[0] == 65 && (s)[1] == 82 && (s)[2] == 71 && (s)[3] == 79 && (s)[4] == 78 && (s)[5] == 50 && (s)[6] == 95 && (s)[7] == 73 && (s)[8] == 68)
/* `ARGON2_I` */
#define PW_NAME_16(s, len) ((len) == 8 && (s)[0] == 65 && (s)[1] == 82 && (s)[2] == 71 && (s)[3] == 79 && (s)[4] == 78 && (s)[5] == 50 && (s)[6] == 95 && (s)[7] == 73)
/* `ARGON2_D` */
#define PW_NAME_17(s, len) ((len) == 8 && (s)[0] == 65 && (s)[1] == 82 && (s)[2] == 71 && (s)[3] == 79 && (s)[4] == 78 && (s)[5] == 50 && (s)[6] == 95 && (s)[7] == 68)
/* `VERSION_10` */
#define PW_NAME_18(s, len) ((len) == 10 && (s)[0] == 86 && (s)[1] == 69 && (s)[2] == 82 && (s)[3] == 83 && (s)[4] == 73 && (s)[5] == 79 && (s)[6] == 78 && (s)[7] == 95 && (s)[8] == 49 && (s)[9] == 48)
/* `SALT_AND_PASSWORD` */
#define PW_NAME_19(s, len) ((len) == 17 && (s)[0] == 83 && (s)[1] == 65 && (s)[2] == 76 && (s)[3] == 84 && (s)[4] == 95 && (s)[5] == 65 && (s)[6] == 78 && (s)[7] == 68 && (s)[8] == 95 && (s)[9] == 80 && (s)[10] == 65 && (s)[11] == 83 && (s)[12] == 83 && (s)[13] == 87 && (s)[14] == 79 && (s)[15] == 82 && (s)[16] == 68)
/* `PASSWORD_AND_SALT` */
#define PW_NAME_20(s, len) ((len) == 17 && (s)[0] == 80 && (s)[1] == 65 && (s)[2] == 83 && (s)[3] == 83 && (s)[4] == 87 && (s)[5] == 79 && (s)[6] == 82 && (s)[7] == 68 && (s)[8] == 95 && (s)[9] == 65 && (s)[10] == 78 && (s)[11] == 68 && (s)[12] == 95 && (s)[13] == 83 && (s)[14] == 65 && (s)[15] == 76 && (s)[16] == 84)

/* The code of an option name the password hash options use, 1 to 20 as the PW_NAME_ macros number them, or 0. */
static inline uint8_t pw_name_code(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuPwhashDecide.name_code (reveal val_s)))
  _ensures(return <= 20)
{
  if (len == 3U) {
    if (PW_NAME_1(s, len)) return 1U;
    return 0U;
  }
  if (len == 4U) {
    if (PW_NAME_2(s, len)) return 2U;
    return 0U;
  }
  if (len == 6U) {
    if (PW_NAME_3(s, len)) return 3U;
    if (PW_NAME_4(s, len)) return 4U;
    if (PW_NAME_11(s, len)) return 11U;
    if (PW_NAME_13(s, len)) return 13U;
    if (PW_NAME_14(s, len)) return 14U;
    return 0U;
  }
  if (len == 8U) {
    if (PW_NAME_5(s, len)) return 5U;
    if (PW_NAME_16(s, len)) return 16U;
    if (PW_NAME_17(s, len)) return 17U;
    return 0U;
  }
  if (len == 9U) {
    if (PW_NAME_6(s, len)) return 6U;
    if (PW_NAME_15(s, len)) return 15U;
    return 0U;
  }
  if (len == 10U) {
    if (PW_NAME_9(s, len)) return 9U;
    if (PW_NAME_18(s, len)) return 18U;
    return 0U;
  }
  if (len == 11U) {
    if (PW_NAME_7(s, len)) return 7U;
    if (PW_NAME_8(s, len)) return 8U;
    return 0U;
  }
  if (len == 13U) {
    if (PW_NAME_10(s, len)) return 10U;
    return 0U;
  }
  if (len == 15U) {
    if (PW_NAME_12(s, len)) return 12U;
    return 0U;
  }
  if (len == 17U) {
    if (PW_NAME_19(s, len)) return 19U;
    if (PW_NAME_20(s, len)) return 20U;
    return 0U;
  }
  return 0U;
}

/* Which Argon2 parameter is refused first, each read as a whole number within its bound and not zero: 0 none,
 * 1 memory cost, 2 iterations, 3 parallelism, 4 hash length. */
static inline uint8_t pw_argon2_refusal(bool memory_read, uint64_t memory, bool iterations_read, uint64_t iterations,
                                        bool parallelism_read, uint64_t parallelism, bool length_read, uint64_t length)
  _ensures(return == (!(memory_read && memory != 0) ? 1 : !(iterations_read && iterations != 0) ? 2 :
                      !(parallelism_read && parallelism != 0) ? 3 : !(length_read && length != 0) ? 4 : 0))
{
  if (!memory_read || memory == 0U) return 1U;
  if (!iterations_read || iterations == 0U) return 2U;
  if (!parallelism_read || parallelism == 0U) return 3U;
  if (!length_read || length == 0U) return 4U;
  return 0U;
}

/* A count option read as a whole number within its bound and not zero. */
static inline bool pw_count_ok(bool read, uint64_t n)
  _ensures(return == (read && n != 0))
{
  return read && n != 0U;
}

/* Production refuses an HMAC hash without a key, except HMAC_SHA512 (accepted at import, failing at sign-in). */
static inline bool pw_hmac_key_missing(size_t key_len, bool sha512)
  _ensures(return == (key_len == 0 && !sha512))
{
  return key_len == 0U && !sha512;
}

/* scrypt's parameters within RFC 7914 and the work bound (128 MiB): r, p and the output not zero, N = 2^log_n
 * below 2^(16 r), r p below 2^30, and the memory 128 r N + 128 r p + 256 r within the bound. */
static inline bool pw_scrypt_params_ok(uint8_t log_n, uint32_t r, uint32_t p, size_t out_len)
  _ensures(return == (r != 0 && p != 0 && out_len != 0 && log_n < 64 && (_specint)log_n < (_specint)r * 16 &&
                      (_specint)r * (_specint)p < 1073741824 && 128 * (_specint)r <= 134217728 &&
                      PW_POW2(log_n) <= (_specint)_inline_pulse(FemuPwhashDecide.dv 134217728 (128 * UInt32.v $(r))) &&
                      128 * (_specint)r * (_specint)p <= 134217728 &&
                      128 * (_specint)r * PW_POW2(log_n) + 128 * (_specint)r * (_specint)p + 256 * (_specint)r <= 134217728))
{
  if (r == 0U || p == 0U || out_len == 0U || log_n >= 64U) return false;
  if ((uint64_t)log_n >= (uint64_t)r * 16U || (uint64_t)r * (uint64_t)p >= 1073741824U) return false;
  uint64_t chunk = 128U * (uint64_t)r;
  if (chunk > 134217728U) return false;
  uint64_t n = 1U;
  uint8_t k = 0U;
  while (k < log_n)
    _invariant(k <= log_n && log_n < 64 && (_specint)n == PW_POW2(k))
    _invariant(n <= 9223372036854775808)
    _decreases(log_n - k)
  {
    _ghost_stmt(FStar.Math.Lemmas.pow2_le_compat 62 (UInt8.v $(k)));
    _ghost_stmt(FStar.Math.Lemmas.pow2_double_mult (UInt8.v $(k)));
    n = n * 2U;
    k = k + 1U;
  }
  if (n > 134217728U / chunk) return false;
  uint64_t v_bytes = chunk * n;
  uint64_t b_bytes = chunk * (uint64_t)p;
  if (b_bytes > 134217728U || v_bytes + b_bytes + 2U * chunk > 134217728U) return false;
  return true;
}

/* k when `cost` is 2^k, or 64 when it is no power of two. */
static inline uint8_t pw_log2_exact(uint64_t cost)
  _ensures(return <= 64)
  _ensures(return < 64 ==> PW_POW2(return) == (_specint)cost)
  _ensures(return == 64 ==> _forall(uint8_t j, j < 64 ==> PW_POW2(j) != (_specint)cost))
{
  uint64_t n = 1U;
  uint8_t k = 0U;
  while (k < 64U)
    _invariant(k <= 64 && (k < 64 ==> (_specint)n == PW_POW2(k)))
    _invariant(_forall(uint8_t j, j < k ==> PW_POW2(j) != (_specint)cost))
    _decreases(64 - k)
  {
    if (n == cost) return k;
    if (k < 63U) {
      _ghost_stmt(FStar.Math.Lemmas.pow2_le_compat 62 (UInt8.v $(k)));
      _ghost_stmt(FStar.Math.Lemmas.pow2_double_mult (UInt8.v $(k)));
      n = n * 2U;
    }
    k = k + 1U;
  }
  return 64U;
}

/* Whether two lengths and a terminating byte fit in a size_t. */
static inline bool pw_concat_fits(size_t a, size_t b)
  _ensures(return == ((_specint)a + (_specint)b + 1 <= 18446744073709551615))
{
  uint64_t a64 = (uint64_t)a;
  uint64_t b64 = (uint64_t)b;
  if (b64 == 18446744073709551615ULL) return false;
  return a64 <= 18446744073709551614ULL - b64;
}

/* The bytes of keystream the next CTR block applies to: the rest of the data, at most a block of 16. */
static inline size_t pw_ctr_take(size_t len, size_t off)
  _requires(off < len)
  _ensures(return == (len - off < 16 ? len - off : 16))
  _ensures(return >= 1 && return <= 16)
{
  size_t rest = len - off;
  if (rest < 16U) return rest;
  return 16U;
}

/* The next non-empty `$`-separated token of `s` at or after `start`: its first byte is returned (`len` when there
 * is none) and `*end` is the byte after it. */
static inline size_t pw_token_at(_array const uint8_t *s, size_t len, size_t start, _out size_t *end)
  _requires(s._length == len && start <= len)
  _ensures(start <= return && return <= *end && *end <= len)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> s[j] == 36))
  _ensures(return < len ==> s[return] != 36)
  _ensures(_forall(size_t j, (return <= j && j < *end) ==> s[j] != 36))
  _ensures(*end < len ==> s[*end] == 36)
{
  size_t i = start;
  while (i < len && s[i] == 36U)
    _invariant(s._length == len && start <= i && i <= len)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> s[j] == 36))
    _decreases(len - i)
  {
    i = i + 1U;
  }
  size_t e = i;
  while (e < len && s[e] != 36U)
    _invariant(s._length == len && start <= i && i <= e && e <= len)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> s[j] == 36))
    _invariant(i < len ==> s[i] != 36)
    _invariant(_forall(size_t j, (i <= j && j < e) ==> s[j] != 36))
    _decreases(len - e)
  {
    e = e + 1U;
  }
  *end = e;
  return i;
}

/* Where Blowfish key expansion writes the pair at step `i` (even, below 1042): the P-array below 18, otherwise
 * S-box `*box` at `*index` and `*index + 1`. */
static inline bool pw_blowfish_in_p(size_t i, _out size_t *box, _out size_t *index)
  _requires(i < 1042 && i % 2 == 0)
  _ensures(return == (i < 18))
  _ensures(return ==> (*box == 0 && *index == i))
  _ensures(!return ==> (*box == (i - 18) / 256 && *index == (i - 18) % 256 && *box < 4 && *index + 1 < 256))
{
  if (i < 18U) {
    *box = 0U;
    *index = i;
    return true;
  }
  *box = (i - 18U) / 256U;
  *index = (i - 18U) % 256U;
  return false;
}

/* Whether an Argon2 segment takes its reference addresses from the data-independent generator: Argon2i always,
 * Argon2id in the first half of the first pass (variants: 0 d, 1 i, 2 id). */
static inline bool pw_argon2_independent(uint32_t variant, uint32_t pass, uint32_t slice)
  _ensures(return == (variant == 1 || (variant == 2 && pass == 0 && slice < 2)))
{
  return variant == 1U || (variant == 2U && pass == 0U && slice < 2U);
}

/* Whether version 1.3 XORs the new block into the old one (every pass but the first); 1.0 overwrites. */
static inline bool pw_argon2_xor_into(uint32_t version, uint32_t pass)
  _ensures(return == (version != 16 && pass != 0))
{
  return version != 16U && pass != 0U;
}

/* All ones when `on`, zero otherwise: selects XOR into the old block without a branch in the word loop. */
static inline uint64_t pw_select_mask(bool on)
  _ensures(return == (on ? 18446744073709551615 : 0))
{
  if (on) return 18446744073709551615U;
  return 0U;
}

/* The block before `current` in its lane: the lane's last block for its first. */
static inline uint32_t pw_argon2_previous(uint32_t current, uint32_t lane_length)
  _requires(lane_length > 0 && (_specint)current + (_specint)lane_length <= 4294967295)
  _ensures(return == (PW_MD(current, lane_length) == 0 ? current + lane_length - 1 : current - 1))
{
  if (current % lane_length == 0U) return current + lane_length - 1U;
  return current - 1U;
}

/* The lane of the reference block: the current lane in the first slice of the first pass, else J2 mod lanes. */
static inline uint32_t pw_argon2_ref_lane(uint64_t random, uint32_t lanes, uint32_t lane, bool first)
  _requires(lanes > 0)
  _ensures(return == (first ? lane : PW_MD(random / 4294967296, lanes)))
{
  if (first) return lane;
  return (uint32_t)((random / 4294967296U) % lanes);
}

/* The reference block index within its lane (RFC 9106 3.4.1.2) for block `index` of segment `slice` in `pass`. */
static inline uint32_t pw_argon2_ref_index(uint32_t lane_length, uint32_t segment_length, uint32_t pass,
                                           uint32_t slice, uint32_t index, uint32_t j1, bool same_lane)
  _requires(segment_length >= 2 && segment_length <= 16777216 && lane_length == 4 * segment_length && slice < 4)
  _requires(index < segment_length && ((pass == 0 && slice == 0) ==> index >= 2))
  _ensures((_specint)return == (_specint)_inline_pulse(FemuPwhashDecide.ref_index (UInt32.v $(lane_length))
             (UInt32.v $(segment_length)) (UInt32.v $(pass)) (UInt32.v $(slice)) (UInt32.v $(index)) (UInt32.v $(j1))
             (if $(same_lane) then 1 else 0)))
  _ensures(return < lane_length)
{
  uint32_t area;
  if (pass == 0U) {
    if (slice == 0U) {
      area = index - 1U;
    } else if (same_lane) {
      area = slice * segment_length + index - 1U;
    } else if (index == 0U) {
      area = slice * segment_length - 1U;
    } else {
      area = slice * segment_length;
    }
  } else if (same_lane) {
    area = lane_length - segment_length + index - 1U;
  } else if (index == 0U) {
    area = lane_length - segment_length - 1U;
  } else {
    area = lane_length - segment_length;
  }
  uint64_t x = ((uint64_t)j1 * (uint64_t)j1) / 4294967296U;
  _ghost_stmt(FemuPwhashDecide.sq (UInt32.v $(j1)));
  _ghost_stmt(FemuPwhashDecide.below (UInt32.v $(area)) (UInt64.v $(x)));
  uint64_t relative = (uint64_t)area - 1U - ((uint64_t)area * x) / 4294967296U;
  uint64_t start = 0U;
  if (pass != 0U && slice != 3U) start = (uint64_t)(slice + 1U) * segment_length;
  return (uint32_t)((start + relative) % lane_length);
}

#endif
