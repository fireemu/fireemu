#ifndef FEMU_CRYPTO_DECIDE_H
#define FEMU_CRYPTO_DECIDE_H
/* Decisions of femu_crypto.c over public lengths, shapes and codes, proved with C-with-PAL (scripts/verify-pal.sh).
 * None of them reads key material: they decide on lengths, padding, separators and algorithm names only. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuCryptoDecide,
  (* The number of bytes equal to 46 (a dot) among the first n bytes of s. *)
  let rec dots (s: Seq.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 || n > Seq.length s then 0
    else dots s (n - 1) + (if FStar.UInt8.v (Seq.index s (n - 1)) = 46 then 1 else 0)
  let dots_step (s: Seq.seq FStar.UInt8.t) (k: nat)
    : Lemma (requires k < Seq.length s)
            (ensures dots s (k + 1) == dots s k + (if FStar.UInt8.v (Seq.index s k) = 46 then 1 else 0)) = ()
  let rec dots_grow (s: Seq.seq FStar.UInt8.t) (k: nat) (n: nat)
    : Lemma (requires k <= n /\ n <= Seq.length s) (ensures dots s k <= dots s n) (decreases n) =
    if k = n then () else dots_grow s k (n - 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_CRYPTO_DOTS(s, n) ((_specint)_inline_pulse(FemuCryptoDecide.dots (reveal val_##s) (SizeT.v $(n))))

/* How many input bytes a hash's 64-byte block buffer takes next: the rest of the block or all the input. */
static inline size_t femu_crypto_block_take(size_t used, size_t len)
  _requires(used < 64)
  _ensures(return == (len < 64 - used ? len : 64 - used))
  _ensures(len > 0 ==> return > 0)
{
  size_t room = 64U - used;
  if (len < room) return len;
  return room;
}

/* Whether a whole 64-byte block of input can be compressed without going through the buffer. */
static inline bool femu_crypto_block_direct(size_t used, size_t len)
  _ensures(return == (used == 0 && len >= 64))
{
  return used == 0U && len >= 64U;
}

/* The bytes of the padded tail of an MD5 or SHA message: the tail, 0x80 and the 8-byte length fit one block when
 * the tail is at most 55 bytes. */
static inline size_t femu_crypto_md_tail_len(size_t rest)
  _requires(rest < 64)
  _ensures(return == (rest < 56 ? 64 : 128))
  _ensures(rest + 9 <= return)
{
  if (rest < 56U) return 64U;
  return 128U;
}

/* The `=` padding of standard base64 text whose length is a positive multiple of 4: 0, 1 or 2. */
static inline size_t femu_crypto_b64_pad(_array const uint8_t *s, size_t len)
  _requires(s._length == len && len >= 4 && len % 4 == 0)
  _ensures(return == (s[len - 1] == 61 ? (s[len - 2] == 61 ? 2 : 1) : 0))
{
  if (s[len - 1U] != 61U) return 0U;
  if (s[len - 2U] != 61U) return 1U;
  return 2U;
}

/* The decoded length of standard base64 text of `len` bytes ending in `pad` `=`. */
static inline size_t femu_crypto_b64_decoded_len(size_t len, size_t pad)
  _requires(len >= 4 && len % 4 == 0 && pad <= 2)
  _ensures(return == len / 4 * 3 - pad)
  _ensures(return >= 1)
{
  return len / 4U * 3U - pad;
}

/* Whether `len` bytes can be base32 encoded without the length `(len + 4) / 5 * 8` overflowing 64 bits. */
static inline bool femu_crypto_b32_fits(uint64_t len)
  _ensures(return == (len <= 2305843009213693946))
  _ensures(return ==> ((_specint)len + 4) / 5 * 8 <= 18446744073709551615)
{
  return len <= 2305843009213693946ULL;
}

/* The value of a base32 symbol (`A`..`Z` then `2`..`7`), or 32 for any other byte. */
static inline uint32_t femu_crypto_b32_value(uint8_t ch)
  _ensures(return <= 32)
  _ensures((ch >= 65 && ch <= 90) ==> return == ch - 65)
  _ensures((ch >= 50 && ch <= 55) ==> return == ch - 24)
  _ensures(!((ch >= 65 && ch <= 90) || (ch >= 50 && ch <= 55)) ==> return == 32)
{
  if (ch >= 65U && ch <= 90U) return (uint32_t)ch - 65U;
  if (ch >= 50U && ch <= 55U) return (uint32_t)ch - 24U;
  return 32U;
}

/* The length of `s` without its trailing `byte`s. */
static inline size_t femu_crypto_trim_end(_array const uint8_t *s, size_t len, uint8_t byte)
  _requires(s._length == len)
  _ensures(return <= len)
  _ensures(_forall(size_t j, (return <= j && j < len) ==> s[j] == byte))
  _ensures(_forall(size_t j, (j + 1 == return) ==> s[j] != byte))
{
  size_t r = len;
  while (r > 0U && s[r - 1U] == byte)
    _invariant(s._length == len && r <= len)
    _invariant(_forall(size_t j, (r <= j && j < len) ==> s[j] == byte))
    _decreases(r)
  {
    r = r - 1U;
  }
  return r;
}

/* How HMAC turns its key into a block: 0 no key (all zero), 1 copied and zero-padded, 2 hashed first. */
static inline uint8_t femu_crypto_hmac_key_mode(size_t key_len, size_t block)
  _ensures(return == (key_len > block ? 2 : key_len > 0 ? 1 : 0))
{
  if (key_len > block) return 2U;
  if (key_len > 0U) return 1U;
  return 0U;
}

/* Whether HMAC-SHA256's key and message stay within SHA-256's input bound (2^61 - 1 bytes), the message leaving
 * room for the 64-byte inner pad. */
static inline bool femu_crypto_hmac_sha256_sizes_ok(uint64_t key_len, uint64_t msg_len)
  _ensures(return == (key_len <= 2305843009213693951 && msg_len <= 2305843009213693887))
{
  return key_len <= 2305843009213693951ULL && msg_len <= 2305843009213693887ULL;
}

/* The two separators of a compact JWS `header.payload.signature`. True when the token has exactly two dots, the
 * header is not empty and neither is the payload; `*dot1` and `*dot2` are then the dots. */
static inline bool femu_crypto_jwt_split(_array const uint8_t *t, size_t len, _out size_t *dot1, _out size_t *dot2)
  _requires(t._length == len)
  _ensures(return == (FEMU_CRYPTO_DOTS(t, len) == 2 && *dot1 > 0 && *dot1 + 1 < *dot2))
  _ensures(return ==> (*dot2 < len && t[*dot1] == 46 && t[*dot2] == 46 &&
                       _forall(size_t j, (j < len && j != *dot1 && j != *dot2) ==> t[j] != 46)))
{
  size_t first = len;
  size_t second = len;
  size_t i = 0U;
  *dot1 = 0U;
  *dot2 = 0U;
  while (i < len)
    _invariant(t._length == len && i <= len && *dot1 == 0 && *dot2 == 0)
    _invariant(FEMU_CRYPTO_DOTS(t, i) <= 2)
    _invariant(FEMU_CRYPTO_DOTS(t, i) == 0 ==> (first == len && second == len))
    _invariant(FEMU_CRYPTO_DOTS(t, i) == 1 ==> (first < i && t[first] == 46 && second == len))
    _invariant(FEMU_CRYPTO_DOTS(t, i) == 2 ==> (first < second && second < i && t[first] == 46 && t[second] == 46))
    _invariant(_forall(size_t j, (j < i && j != first && j != second) ==> t[j] != 46))
    _decreases(len - i)
  {
    _ghost_stmt(FemuCryptoDecide.dots_step (reveal val_t) (SizeT.v $(i)));
    if (t[i] == 46U) {
      if (first == len) {
        first = i;
      } else if (second == len) {
        second = i;
      } else {
        _ghost_stmt(FemuCryptoDecide.dots_grow (reveal val_t) (SizeT.v $(i) + 1) (SizeT.v $(len)));
        return false;
      }
    }
    i = i + 1U;
  }
  if (second == len || first == 0U || second == first + 1U) return false;
  *dot1 = first;
  *dot2 = second;
  return true;
}

/* Whether an HS256 secret has the 256 bits RFC 7518 3.2 asks for. */
static inline bool femu_crypto_hs256_secret_ok(size_t len)
  _ensures(return == (len >= 32))
{
  return len >= 32U;
}

/* Whether a token of a 36-byte header, its dot, the payload, a dot and a 43-byte signature fits in 64 bits. */
static inline bool femu_crypto_jwt_token_fits(uint64_t payload_len)
  _ensures(return == ((_specint)payload_len + 81 <= 18446744073709551615))
{
  return payload_len <= 18446744073709551534ULL;
}

/* The whole 64-byte blocks of input left after `used` of `len` bytes, which the SIMD decoder takes at once. */
static inline size_t femu_crypto_simd_blocks(size_t len, size_t used)
  _requires(used <= len)
  _ensures(return == (len - used) / 64)
  _ensures(return * 64 <= len - used && len - used < return * 64 + 64)
{
  return (len - used) / 64U;
}

/* The JWS algorithms the verifier knows: 1 `HS256`, 2 `none`, 0 any other name. */
static inline uint8_t femu_crypto_jwt_alg(_array const uint8_t *a, size_t len)
  _requires(a._length == len)
  _ensures(return == ((len == 5 && a[0] == 72 && a[1] == 83 && a[2] == 50 && a[3] == 53 && a[4] == 54) ? 1 :
                      (len == 4 && a[0] == 110 && a[1] == 111 && a[2] == 110 && a[3] == 101) ? 2 : 0))
{
  if (len == 5U && a[0] == 72U && a[1] == 83U && a[2] == 50U && a[3] == 53U && a[4] == 54U) return 1U;
  if (len == 4U && a[0] == 110U && a[1] == 111U && a[2] == 110U && a[3] == 101U) return 2U;
  return 0U;
}

/* The state of a JWS header's "crit" member (RFC 7515 4.1.11): 0 absent, 1 malformed (not an array, empty, or with a
 * member that is not a non-empty string), 2 well formed. `named` counts the non-empty strings that lead its array. */
static inline uint8_t femu_crypto_jwt_crit(bool present, bool is_array, size_t count, size_t named)
  _requires(named <= count)
  _ensures(return == (!present ? 0 : (is_array && count > 0 && named == count) ? 2 : 1))
{
  if (!present) return 0U;
  if (!is_array || count == 0U || named < count) return 1U;
  return 2U;
}

/* What a JWT whose header and payload are JSON objects comes to, as femu_crypto_err_t, or 7 when its HS256 signature
 * decides. `crit` is femu_crypto_jwt_crit and `alg` is femu_crypto_jwt_alg of an "alg" that is a string (`has_alg`).
 * Every critical extension is refused, since none is known. An unsecured token passes only when allowed and unsigned. */
static inline uint32_t femu_crypto_jwt_verdict(uint8_t crit, bool has_alg, uint8_t alg, bool allow_none, size_t secret_len,
                                               size_t sig_len)
  _requires(crit <= 2 && alg <= 2)
  _ensures(return == (crit == 1 ? 4 : crit == 2 ? 5 : !has_alg ? 4 :
                      alg == 1 ? (secret_len >= 32 ? 7 : 2) :
                      alg == 2 ? (!allow_none ? 5 : sig_len != 0 ? 4 : 0) : 5))
  _ensures(return == 0 ==> (crit == 0 && has_alg && alg == 2 && allow_none && sig_len == 0))
{
  if (crit == 1U) return 4U;
  if (crit == 2U) return 5U;
  if (!has_alg) return 4U;
  if (alg == 1U) return femu_crypto_hs256_secret_ok(secret_len) ? 7U : 2U;
  if (alg != 2U || !allow_none) return 5U;
  return sig_len != 0U ? 4U : 0U;
}

/* A failed decode or parse inside JWT verification keeps out of memory (1) and reads as a malformed token (4). */
static inline uint32_t femu_crypto_jwt_part_error(bool out_of_memory)
  _ensures(return == (out_of_memory ? 1 : 4))
{
  if (out_of_memory) return 1U;
  return 4U;
}

/* One read(2) of the entropy source: 0 retry (interrupted before any byte), 1 fail (error or end of file),
 * 2 progress. */
static inline uint8_t femu_crypto_read_step(int64_t r, bool interrupted)
  _ensures(return == (r < 0 && interrupted ? 0 : r <= 0 ? 1 : 2))
{
  if (r < 0 && interrupted) return 0U;
  if (r <= 0) return 1U;
  return 2U;
}

/* Whether no prime from 3 to 53 divides `v`: the step of the seeded prime search. */
static inline bool femu_crypto_small_prime_free(uint64_t v)
  _ensures(return == (v % 3 != 0 && v % 5 != 0 && v % 7 != 0 && v % 11 != 0 && v % 13 != 0 && v % 17 != 0 &&
                      v % 19 != 0 && v % 23 != 0 && v % 29 != 0 && v % 31 != 0 && v % 37 != 0 && v % 41 != 0 &&
                      v % 43 != 0 && v % 47 != 0 && v % 53 != 0))
{
  if (v % 3U == 0U) return false;
  if (v % 5U == 0U) return false;
  if (v % 7U == 0U) return false;
  if (v % 11U == 0U) return false;
  if (v % 13U == 0U) return false;
  if (v % 17U == 0U) return false;
  if (v % 19U == 0U) return false;
  if (v % 23U == 0U) return false;
  if (v % 29U == 0U) return false;
  if (v % 31U == 0U) return false;
  if (v % 37U == 0U) return false;
  if (v % 41U == 0U) return false;
  if (v % 43U == 0U) return false;
  if (v % 47U == 0U) return false;
  if (v % 53U == 0U) return false;
  return true;
}

/* Whether an RSA prime candidate that passed trial division goes on to Miller-Rabin: a random candidate must
 * also leave remainder other than 1 modulo e (so that p - 1 is prime to e); a seeded one was adjusted already. */
static inline bool femu_crypto_prime_worth_testing(bool divisible, bool seeded, uint64_t rem_e)
  _ensures(return == (!divisible && (seeded || rem_e != 1)))
{
  if (divisible) return false;
  return seeded || rem_e != 1U;
}

#endif
