#ifndef FEMU_PWHASH_STEP_H
#define FEMU_PWHASH_STEP_H
/* Parameter checks and buffer steps of femu_pwhash.c, proved with C-with-PAL (scripts/verify-pal.sh). The checks read
 * public parameters only; the buffer steps touch every byte of their range whatever its value is. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Whether Argon2 takes these parameters (RFC 9106 3.1, and 128 MiB of work memory at most). When it does, `*segment`
 * is the blocks of a segment: a lane has four, and all lanes fit in `memory_kib` blocks. */
static inline bool pw_argon2_geometry(uint32_t version, uint32_t iterations, uint32_t memory_kib, uint32_t parallelism, uint64_t salt_len,
                                      uint64_t out_len, uint64_t password_len, uint64_t secret_len, uint64_t data_len,
                                      _out uint32_t *segment)
  _ensures(return == ((version == 16 || version == 19) && iterations != 0 && parallelism != 0 && parallelism <= 16777215 &&
                      memory_kib >= 8 && (_specint)parallelism * 8 <= memory_kib && memory_kib <= 131072 &&
                      salt_len >= 8 && salt_len <= 4294967295 && out_len >= 4 && out_len <= 4294967295 &&
                      password_len <= 4294967295 && secret_len <= 4294967295 && data_len <= 4294967295))
  _ensures(return ==> (*segment >= 2 && *segment <= 32768 && (_specint)*segment * (4 * (_specint)parallelism) <= memory_kib &&
                       memory_kib < ((_specint)*segment + 1) * (4 * (_specint)parallelism)))
{
  *segment = 0U;
  if (version != 16U && version != 19U) return false;
  if (iterations == 0U || parallelism == 0U || parallelism > 16777215U) return false;
  if (memory_kib < 8U || memory_kib > 131072U || (uint64_t)parallelism * 8U > (uint64_t)memory_kib) return false;
  if (salt_len < 8U || salt_len > 4294967295ULL || out_len < 4U || out_len > 4294967295ULL) return false;
  if (password_len > 4294967295ULL || secret_len > 4294967295ULL || data_len > 4294967295ULL) return false;
  *segment = memory_kib / (parallelism * 4U);
  return true;
}

/* Whether PBKDF2 takes these parameters: rounds and output not empty, and at most 2^32 - 1 blocks of `digest` bytes. */
static inline bool pw_pbkdf2_params_ok(uint32_t rounds, uint64_t out_len, uint64_t digest)
  _requires(digest >= 1 && digest <= 64)
  _ensures(return == (rounds != 0 && out_len != 0 && (_specint)out_len <= 4294967295 * (_specint)digest))
{
  return rounds != 0U && out_len != 0U && out_len <= 4294967295ULL * digest;
}

/* Whether a bcrypt hash has a version this build reads (`2a`, `2b`, `2x` or `2y`), a cost from 4 to 31 and 53
 * characters of salt and digest. */
static inline bool pw_bcrypt_shape_ok(_array const uint8_t *version, size_t version_len, bool cost_read, uint32_t cost, size_t text_len)
  _requires(version._length == version_len)
  _ensures(return == (version_len == 2 && version[0] == 50 &&
                      (version[1] == 97 || version[1] == 98 || version[1] == 120 || version[1] == 121) &&
                      cost_read && cost >= 4 && cost <= 31 && text_len == 53))
{
  if (version_len != 2U || !cost_read || cost < 4U || cost > 31U || text_len != 53U) return false;
  if (version[0] != 50U) return false;
  uint8_t letter = version[1];
  return letter == 97U || letter == 98U || letter == 120U || letter == 121U;
}

/* The bcrypt key: the password and a terminating zero byte, cut to 72 bytes; the rest of `key` is zero. Answers the
 * length of the key. */
static inline size_t pw_bcrypt_key(_array const uint8_t *password, size_t len, _array uint8_t *key)
  _requires(password._length == len && key._length == 72)
  _ensures(key._length == 72)
  _ensures(return == (len < 72 ? len + 1 : 72))
  _ensures(_forall(size_t j, j < 72 ==> key[j] == (j < len ? password[j] : 0)))
{
  for (size_t i = 0U; i < 72U; i++)
    _invariant(i <= 72 && key._length == 72)
    _invariant(_forall(size_t j, j < i ==> key[j] == (j < len ? password[j] : 0)))
    _decreases(72 - i)
  {
    uint8_t b = 0U;
    if (i < len) b = password[i];
    key[i] = b;
  }
  return len < 72U ? len + 1U : 72U;
}

/* The lower-case hex text of `n` bytes, without a branch on them. */
static inline void pw_lower_hex(_array const uint8_t *bytes, size_t n, _array uint8_t *text)
  _requires(n <= 64 && bytes._length >= n && text._length == 2 * n)
  _ensures(text._length == 2 * n)
  _ensures(_forall(size_t j, j < n ==> (text[2 * j] == (bytes[j] / 16 < 10 ? 48 + bytes[j] / 16 : 87 + bytes[j] / 16) &&
                                        text[2 * j + 1] == (bytes[j] % 16 < 10 ? 48 + bytes[j] % 16 : 87 + bytes[j] % 16))))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && bytes._length >= n && text._length == 2 * n)
    _invariant(_forall(size_t j, j < i ==> (text[2 * j] == (bytes[j] / 16 < 10 ? 48 + bytes[j] / 16 : 87 + bytes[j] / 16) &&
                                            text[2 * j + 1] == (bytes[j] % 16 < 10 ? 48 + bytes[j] % 16 : 87 + bytes[j] % 16))))
    _decreases(n - i)
  {
    uint32_t hi = (uint32_t)bytes[i] / 16U;
    uint32_t lo = (uint32_t)bytes[i] % 16U;
    text[2U * i] = (uint8_t)(48U + hi + hi / 10U * 39U);
    text[2U * i + 1U] = (uint8_t)(48U + lo + lo / 10U * 39U);
  }
}

/* The HMAC pad block: every byte of the key block xor `pad`. Bytes of `out` past `n` stay. */
static inline void pw_xor_pad(_array const uint8_t *key, size_t n, uint8_t pad, _array uint8_t *out)
  _requires(key._length >= n && out._length >= n)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t j, j < n ==> out[j] == (uint8_t)((uint32_t)key[j] ^ (uint32_t)pad)))
  _ensures(_forall(size_t j, (j >= n && j < out._length) ==> out[j] == _old(out[j])))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && key._length >= n && out._length >= n && out._length == _old(out._length))
    _invariant(_forall(size_t j, j < i ==> out[j] == (uint8_t)((uint32_t)key[j] ^ (uint32_t)pad)))
    _invariant(_forall(size_t j, (j >= i && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(n - i)
  {
    out[i] = (uint8_t)((uint32_t)key[i] ^ (uint32_t)pad);
  }
}

/* dst ^= src over `n` bytes. */
static inline void pw_xor_bytes(_array uint8_t *dst, _array const uint8_t *src, size_t n)
  _requires(dst._length >= n && src._length >= n)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t j, j < n ==> dst[j] == (uint8_t)((uint32_t)_old(dst[j]) ^ (uint32_t)src[j])))
  _ensures(_forall(size_t j, (j >= n && j < dst._length) ==> dst[j] == _old(dst[j])))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && src._length >= n && dst._length >= n && dst._length == _old(dst._length))
    _invariant(_forall(size_t j, j < i ==> dst[j] == (uint8_t)((uint32_t)_old(dst[j]) ^ (uint32_t)src[j])))
    _invariant(_forall(size_t j, (j >= i && j < dst._length) ==> dst[j] == _old(dst[j])))
    _decreases(n - i)
  {
    dst[i] = (uint8_t)((uint32_t)dst[i] ^ (uint32_t)src[i]);
  }
}

/* dst ^= src over the 128 words of an Argon2 block. */
static inline void pw_xor_block(_array uint64_t *dst, _array const uint64_t *src)
  _requires(dst._length == 128 && src._length >= 128)
  _ensures(dst._length == 128)
  _ensures(_forall(size_t j, j < 128 ==> dst[j] == (_old(dst[j]) ^ src[j])))
{
  for (size_t i = 0U; i < 128U; i++)
    _invariant(i <= 128 && src._length >= 128 && dst._length == 128)
    _invariant(_forall(size_t j, j < i ==> dst[j] == (_old(dst[j]) ^ src[j])))
    _invariant(_forall(size_t j, (j >= i && j < 128) ==> dst[j] == _old(dst[j])))
    _decreases(128 - i)
  {
    dst[i] = dst[i] ^ src[i];
  }
}

#define PW_LE_WORD(b, i) \
  (b[8 * (i)] + 256 * (_specint)b[8 * (i) + 1] + 65536 * (_specint)b[8 * (i) + 2] + 16777216 * (_specint)b[8 * (i) + 3] + \
   4294967296 * (_specint)b[8 * (i) + 4] + 1099511627776 * (_specint)b[8 * (i) + 5] + 281474976710656 * (_specint)b[8 * (i) + 6] + \
   72057594037927936 * (_specint)b[8 * (i) + 7])
#define PW_SAME(j, r) (bytes[8 * (j) + (r)] == _old(bytes[8 * (j) + (r)]))

/* The 32-bit little-endian number at `at`. */
static inline uint32_t pw_load_u32(_array const uint8_t *bytes, size_t at)
  _requires(bytes._length >= 4 && at <= bytes._length - 4)
  _ensures(return == bytes[at] + 256 * (_specint)bytes[at + 1] + 65536 * (_specint)bytes[at + 2] + 16777216 * (_specint)bytes[at + 3])
{
  return (uint32_t)bytes[at] + 256U * (uint32_t)bytes[at + 1U] + 65536U * (uint32_t)bytes[at + 2U] + 16777216U * (uint32_t)bytes[at + 3U];
}

/* Write `w` as word `i` of the block, little-endian. The other words stay as they were. */
static inline void pw_store_word(_array uint8_t *bytes, size_t i, uint64_t w)
  _requires(bytes._length == 1024 && i < 128)
  _ensures(bytes._length == 1024)
  _ensures(w == PW_LE_WORD(bytes, i))
  _ensures(_forall(size_t j, (j < 128 && j != i) ==> (PW_SAME(j, 0) && PW_SAME(j, 1) && PW_SAME(j, 2) && PW_SAME(j, 3) &&
                                                      PW_SAME(j, 4) && PW_SAME(j, 5) && PW_SAME(j, 6) && PW_SAME(j, 7))))
{
  uint64_t w1 = w / 256U;
  uint64_t w2 = w1 / 256U;
  uint64_t w3 = w2 / 256U;
  uint64_t w4 = w3 / 256U;
  uint64_t w5 = w4 / 256U;
  uint64_t w6 = w5 / 256U;
  uint64_t w7 = w6 / 256U;
  size_t at = 8U * i;
  bytes[at] = (uint8_t)(w % 256U);
  bytes[at + 1U] = (uint8_t)(w1 % 256U);
  bytes[at + 2U] = (uint8_t)(w2 % 256U);
  bytes[at + 3U] = (uint8_t)(w3 % 256U);
  bytes[at + 4U] = (uint8_t)(w4 % 256U);
  bytes[at + 5U] = (uint8_t)(w5 % 256U);
  bytes[at + 6U] = (uint8_t)(w6 % 256U);
  bytes[at + 7U] = (uint8_t)(w7 % 256U);
}

/* The 128 little-endian words of an Argon2 block's 1024 bytes. */
static inline void pw_load_block(_array const uint8_t *bytes, _array uint64_t *words)
  _requires(bytes._length == 1024 && words._length >= 128)
  _ensures(words._length == _old(words._length))
  _ensures(_forall(size_t j, j < 128 ==> words[j] == PW_LE_WORD(bytes, j)))
  _ensures(_forall(size_t j, (j >= 128 && j < words._length) ==> words[j] == _old(words[j])))
{
  for (size_t i = 0U; i < 128U; i++)
    _invariant(i <= 128 && bytes._length == 1024 && words._length >= 128 && words._length == _old(words._length))
    _invariant(_forall(size_t j, j < i ==> words[j] == PW_LE_WORD(bytes, j)))
    _invariant(_forall(size_t j, (j >= i && j < words._length) ==> words[j] == _old(words[j])))
    _decreases(128 - i)
  {
    uint64_t low = pw_load_u32(bytes, 8U * i);
    uint64_t high = pw_load_u32(bytes, 8U * i + 4U);
    words[i] = low + 4294967296U * high;
  }
}

/* The 1024 bytes of an Argon2 block, its words little-endian. */
static inline void pw_store_block(_array const uint64_t *words, _array uint8_t *bytes)
  _requires(words._length == 128 && bytes._length == 1024)
  _ensures(bytes._length == 1024)
  _ensures(_forall(size_t j, j < 128 ==> words[j] == PW_LE_WORD(bytes, j)))
{
  for (size_t i = 0U; i < 128U; i++)
    _invariant(i <= 128 && words._length == 128 && bytes._length == 1024)
    _invariant(_forall(size_t j, j < i ==> words[j] == PW_LE_WORD(bytes, j)))
    _decreases(128 - i)
  {
    pw_store_word(bytes, i, words[i]);
  }
}

#endif
