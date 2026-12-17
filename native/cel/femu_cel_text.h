#ifndef FEMU_CEL_TEXT_H
#define FEMU_CEL_TEXT_H
/* CEL decisions over source and string bytes: trivia, integer literals, hexadecimal escapes, lone surrogates in
 * WTF-8 text, the cut halves of a surrogate pair, the day of a timestamp and the shape of a document path, proved
 * with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_cel_lex.h"

/* What starts at `pos`: 1 white space, 2 a line comment, 3 a block comment, 0 a token. */
static inline uint8_t femu_cel_trivia_at(_array const uint8_t *s, size_t n, size_t pos)
  _requires(pos < n && n <= s._length)
  _ensures(return == (FEMU_CEL_SPACE(s[pos]) ? 1 : ((s[pos] == 47 && pos + 1 < n && s[pos + 1] == 47) ? 2 :
                      ((s[pos] == 47 && pos + 1 < n && s[pos + 1] == 42) ? 3 : 0))))
{
  uint8_t b = s[pos];
  if (b == ' ' || b == '\t' || b == '\n' || b == '\r') return 1U;
  if (b != '/' || n - pos < 2U) return 0U;
  if (s[pos + 1U] == '/') return 2U;
  if (s[pos + 1U] == '*') return 3U;
  return 0U;
}

/* Where lexing resumes after a block comment opened at `start` whose `*` `/` is at `close` (`n` when unclosed). */
static inline size_t femu_cel_block_resume(size_t close, size_t n, size_t start)
  _requires(close <= n && start <= n && n - start >= 2 && (close == n || close + 2 <= n))
  _ensures(close < n ==> return == close + 2)
  _ensures(close == n ==> return == (n > start + 2 ? n - 1 : start + 2))
{
  if (close < n) return close + 2U;
  return n - start > 2U ? n - 1U : start + 2U;
}

/* The value of a decimal literal, as a function for the contract below: once it passes 2^63 it is kept. */
_include_pulse(CelDecimal,
  module S = FStar.Seq
  let rec value (s: S.seq FStar.UInt8.t) (i e: nat) (acc: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if acc > 9223372036854775808 || i >= e || i >= S.length s then acc
    else value s (i + 1) e (acc * 10 + FStar.UInt8.v (S.index s i) - 48)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The digits `start..end` of an integer literal, refused when they pass 2^63 (the magnitude of i64's minimum). */
static inline bool femu_cel_decimal_value(_array const uint8_t *s, size_t start, size_t end, _out uint64_t *value)
  _requires(start <= end && end <= s._length && _forall(size_t j, (start <= j && j < end) ==> FEMU_CEL_DIGIT(s[j])))
  _ensures((_Bool)_inline_pulse($(return) == (CelDecimal.value (reveal val_s) (SizeT.v $(start)) (SizeT.v $(end)) 0 <= 9223372036854775808)))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*value) == CelDecimal.value (reveal val_s) (SizeT.v $(start)) (SizeT.v $(end)) 0))
{
  *value = 0U;
  uint64_t acc = 0U;
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= s._length && _forall(size_t j, (start <= j && j < end) ==> FEMU_CEL_DIGIT(s[j])))
    _invariant(acc <= 9223372036854775808ULL)
    _invariant((_Bool)_inline_pulse(CelDecimal.value (reveal val_s) (SizeT.v $(start)) (SizeT.v $(end)) 0 == CelDecimal.value (reveal val_s) (SizeT.v $(i)) (SizeT.v $(end)) (UInt64.v $(acc))))
    _decreases(end - i)
  {
    uint64_t next = 0U;
    if (!femu_cel_int_step(acc, (uint64_t)(s[i] - '0'), &next)) {
      *value = acc;
      return false;
    }
    acc = next;
    i++;
  }
  *value = acc;
  return true;
}

#define FEMU_CEL_HV(s, k) ((_specint)FEMU_CEL_HEX_VALUE(s[k]))
#define FEMU_CEL_H2(s, z) (FEMU_CEL_HV(s, z) * 16 + FEMU_CEL_HV(s, z + 1))
#define FEMU_CEL_H3(s, z) (FEMU_CEL_H2(s, z) * 16 + FEMU_CEL_HV(s, z + 2))
#define FEMU_CEL_H4(s, z) (FEMU_CEL_H3(s, z) * 16 + FEMU_CEL_HV(s, z + 3))
#define FEMU_CEL_H5(s, z) (FEMU_CEL_H4(s, z) * 16 + FEMU_CEL_HV(s, z + 4))
#define FEMU_CEL_H6(s, z) (FEMU_CEL_H5(s, z) * 16 + FEMU_CEL_HV(s, z + 5))
#define FEMU_CEL_H7(s, z) (FEMU_CEL_H6(s, z) * 16 + FEMU_CEL_HV(s, z + 6))
#define FEMU_CEL_H8(s, z) (FEMU_CEL_H7(s, z) * 16 + FEMU_CEL_HV(s, z + 7))
#define FEMU_CEL_HEXN(s, z, k) (k == 1 ? FEMU_CEL_HV(s, z) : k == 2 ? FEMU_CEL_H2(s, z) : k == 3 ? FEMU_CEL_H3(s, z) : \
  k == 4 ? FEMU_CEL_H4(s, z) : k == 5 ? FEMU_CEL_H5(s, z) : k == 6 ? FEMU_CEL_H6(s, z) : \
  k == 7 ? FEMU_CEL_H7(s, z) : FEMU_CEL_H8(s, z))

/* The `width` hexadecimal digits of a `\x`, `\u` or `\U` escape at `at`: returns where the first byte that is no
 * digit (or the end) is, or `at + width` when all are; then `*cp` is their value. */
static inline size_t femu_cel_hex_digits(_array const uint8_t *s, size_t at, size_t n, size_t width, _out uint32_t *cp)
  _requires(n <= s._length && at <= n && width >= 1 && width <= 8)
  _ensures(at <= return && (_specint)return <= (_specint)at + (_specint)width && return <= n)
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_CEL_HEX(s[j])))
  _ensures((_specint)return < (_specint)at + (_specint)width ==> (return == n || !FEMU_CEL_HEX(s[return])))
  _ensures((_specint)return == (_specint)at + (_specint)width ==> (_specint)*cp == FEMU_CEL_HEXN(s, at, width))
{
  *cp = 0U;
  uint32_t v = 0U;
  size_t i = 0U;
  while (i < width)
    _invariant(i <= width && width <= 8 && n <= s._length && at <= n && i <= n - at)
    _invariant(_forall(size_t j, (at <= j && j < at + i) ==> FEMU_CEL_HEX(s[j])))
    _invariant(i == 0 ==> v == 0)
    _invariant((_specint)v < (i == 0 ? 1 : (i == 1 ? 16 : (i == 2 ? 256 : (i == 3 ? 4096 : (i == 4 ? 65536 :
               (i == 5 ? 1048576 : (i == 6 ? 16777216 : (i == 7 ? 268435456 : 4294967296)))))))))
    _invariant(i > 0 ==> (_specint)v == FEMU_CEL_HEXN(s, at, i))
    _decreases(width - i)
  {
    if (i == n - at) {
      *cp = v;
      return n;
    }
    uint32_t hv = 0U;
    if (!femu_cel_hex_val(s[at + i], &hv)) {
      *cp = v;
      return at + i;
    }
    v = femu_cel_hex_step(v, hv);
    i++;
  }
  *cp = v;
  return at + i;
}

#define FEMU_CEL_LONE(s, n, at) (at <= n && n - at >= 3 && s[at] == 237 && s[at + 1] >= 160 && s[at + 1] <= 191 && \
  s[at + 2] >= 128 && s[at + 2] <= 191)

/* The first lone surrogate (its WTF-8 form `ED A0..BF 80..BF`) in a text, or `n`. */
static inline size_t femu_cel_lone_unit_find(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < return ==> !FEMU_CEL_LONE(s, n, j)))
  _ensures(return < n ==> FEMU_CEL_LONE(s, n, return))
{
  size_t at = 0U;
  while (at < n)
    _invariant(at <= n && n <= s._length)
    _invariant(_forall(size_t j, j < at ==> !FEMU_CEL_LONE(s, n, j)))
    _decreases(n - at)
  {
    if (femu_cel_lone_unit_at(s, n, at)) return at;
    at++;
  }
  return n;
}

/* A high surrogate followed by a low one, both in WTF-8, at `at`: the pair a text must join into one character. */
#define FEMU_CEL_SPLIT_PAIR(s, n, at) (at <= n && n - at >= 6 && s[at] == 237 && s[at + 1] >= 160 && \
  s[at + 1] <= 175 && s[at + 2] >= 128 && s[at + 2] <= 191 && s[at + 3] == 237 && s[at + 4] >= 176 && \
  s[at + 4] <= 191 && s[at + 5] >= 128 && s[at + 5] <= 191)

/* Whether a split surrogate pair starts at `at`. */
static inline bool femu_cel_split_pair_at(_array const uint8_t *s, size_t n, size_t at)
  _requires(at < n && n <= s._length)
  _ensures(return == FEMU_CEL_SPLIT_PAIR(s, n, at))
{
  if (n - at < 6U) return false;
  return s[at] == 0xEDU && s[at + 1U] >= 0xA0U && s[at + 1U] <= 0xAFU && s[at + 2U] >= 0x80U && s[at + 2U] <= 0xBFU &&
         s[at + 3U] == 0xEDU && s[at + 4U] >= 0xB0U && s[at + 4U] <= 0xBFU && s[at + 5U] >= 0x80U && s[at + 5U] <= 0xBFU;
}

/* The first split surrogate pair in a text, or `n`. */
static inline size_t femu_cel_split_pair_find(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < return ==> !FEMU_CEL_SPLIT_PAIR(s, n, j)))
  _ensures(return < n ==> FEMU_CEL_SPLIT_PAIR(s, n, return))
{
  size_t at = 0U;
  while (at < n)
    _invariant(at <= n && n <= s._length)
    _invariant(_forall(size_t j, j < at ==> !FEMU_CEL_SPLIT_PAIR(s, n, j)))
    _decreases(n - at)
  {
    if (femu_cel_split_pair_at(s, n, at)) return at;
    at++;
  }
  return n;
}

/* The code point of a four-byte UTF-8 character at `at`. */
#define FEMU_CEL_CP4(s, at) ((s[at] % 8) * 262144 + (s[at + 1] % 64) * 4096 + (s[at + 2] % 64) * 64 + s[at + 3] % 64)

/* The UTF-16 unit a slice keeps of a supplementary character it cuts: the low surrogate when it starts inside the
 * character (`low`), else the high one. */
static inline uint16_t femu_cel_cut_unit(_array const uint8_t *s, size_t at, bool low)
  _requires(at <= s._length && s._length - at >= 4 && FEMU_CEL_CP4(s, at) >= 65536)
  _ensures(low ==> return == 56320 + (FEMU_CEL_CP4(s, at) - 65536) % 1024)
  _ensures(!low ==> return == 55296 + (FEMU_CEL_CP4(s, at) - 65536) / 1024)
{
  uint32_t cp = (uint32_t)(s[at] % 8U) * 262144U + (uint32_t)(s[at + 1U] % 64U) * 4096U +
                (uint32_t)(s[at + 2U] % 64U) * 64U + (uint32_t)(s[at + 3U] % 64U);
  uint32_t v = cp - 65536U;
  if (low) return (uint16_t)(56320U + v % 1024U);
  return (uint16_t)(55296U + v / 1024U);
}

/* The day of `secs` (seconds from the epoch), rounded down, and the seconds into it. */
static inline int64_t femu_cel_day_split(int64_t secs, _out int64_t *sod)
  _ensures((_specint)secs == (_specint)return * 86400 + (_specint)*sod)
  _ensures(*sod >= 0 && *sod < 86400)
{
  int64_t days = secs / 86400;
  int64_t rest = secs % 86400;
  if (rest < 0) {
    days = days - 1;
    rest = rest + 86400;
  }
  *sod = rest;
  return days;
}

/* Whether a path of `count` segments names a document under `databases/{db}/documents`: an odd count of at least 5. */
static inline bool femu_cel_document_path_count(size_t count)
  _ensures(return == (count >= 5 && (count - 3) % 2 == 0))
{
  return count >= 5U && (count - 3U) % 2U == 0U;
}

/* Whether appending the code point `cp` to the WTF-8 text `buf[0..len)` joins a surrogate pair: `cp` is a low
 * surrogate and the text ends with a high one. */
static inline bool femu_cel_joins_high(_array const uint8_t *buf, size_t len, uint32_t cp)
  _requires(len <= buf._length)
  _ensures(return == (cp >= 56320 && cp <= 57343 && len >= 3 && buf[len - 3] == 237 && buf[len - 2] >= 160 &&
                      buf[len - 2] <= 175 && buf[len - 1] >= 128 && buf[len - 1] <= 191))
{
  return cp >= 0xDC00U && cp <= 0xDFFFU && femu_cel_ends_with_high_unit(buf, len);
}

/* A value in four-valued Kleene logic: 0 false, 1 true, 2 a soft error or a value that is no boolean, 3 a hard
 * error. */
static inline uint8_t femu_cel_kleene4_of(bool hard, bool boolean, bool value)
  _ensures(return == (hard ? 3 : (boolean ? (value ? 1 : 0) : 2)))
{
  if (hard) return 3U;
  if (!boolean) return 2U;
  return value ? 1U : 0U;
}

#endif
