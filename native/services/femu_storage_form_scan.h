#ifndef FEMU_STORAGE_FORM_SCAN_H
#define FEMU_STORAGE_FORM_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The byte-level decisions of a Storage POST form (femu_storage_form.c): Rust's `str::trim` White_Space, the length of
 * a malformed UTF-8 prefix as `Utf8Error::error_len` reports it, `trim_matches` and a substring search. */

#define FEMU_FORM_CONT(c) (c >= 128 && c <= 191)
#define FEMU_FORM_SPACE1(c) (c == 32 || (c >= 9 && c <= 13))
#define FEMU_FORM_SPACE3_E2_80(c) ((c >= 128 && c <= 138) || c == 168 || c == 169 || c == 175)

/* The length of the White_Space character that starts at `at` (before `hi`), 0 when another character starts there. */
static inline size_t femu_storage_form_space_len(_array const uint8_t *p, size_t at, size_t hi)
  _requires(at <= hi && hi <= p._length)
  _ensures(return <= 3 && return <= hi - at)
  _ensures(return == (at == hi ? 0 :
                      FEMU_FORM_SPACE1(p[at]) ? 1 :
                      (hi - at >= 2 && p[at] == 194 && (p[at + 1] == 133 || p[at + 1] == 160)) ? 2 :
                      (hi - at >= 3 && p[at] == 225 && p[at + 1] == 154 && p[at + 2] == 128) ? 3 :
                      (hi - at >= 3 && p[at] == 226 && p[at + 1] == 128 && FEMU_FORM_SPACE3_E2_80(p[at + 2])) ? 3 :
                      (hi - at >= 3 && p[at] == 226 && p[at + 1] == 129 && p[at + 2] == 159) ? 3 :
                      (hi - at >= 3 && p[at] == 227 && p[at + 1] == 128 && p[at + 2] == 128) ? 3 : 0))
{
  if (at == hi) return 0U;
  uint8_t b = p[at];
  if (b == 32U || (b >= 9U && b <= 13U)) return 1U;
  size_t room = hi - at;
  if (room >= 2U && b == 194U && (p[at + 1U] == 133U || p[at + 1U] == 160U)) return 2U;
  if (room < 3U) return 0U;
  uint8_t b1 = p[at + 1U], b2 = p[at + 2U];
  if (b == 225U && b1 == 154U && b2 == 128U) return 3U;
  if (b == 226U && b1 == 128U && ((b2 >= 128U && b2 <= 138U) || b2 == 168U || b2 == 169U || b2 == 175U)) return 3U;
  if (b == 226U && b1 == 129U && b2 == 159U) return 3U;
  if (b == 227U && b1 == 128U && b2 == 128U) return 3U;
  return 0U;
}

/* The start of the last character of the bytes from `lo` to `hi`: back over at most three continuation bytes. */
static inline size_t femu_storage_form_last_char_start(_array const uint8_t *p, size_t lo, size_t hi)
  _requires(lo < hi && hi <= p._length)
  _ensures(lo <= return && return < hi && hi - return <= 4)
  _ensures(_forall(size_t k, (return < k && k < hi) ==> FEMU_FORM_CONT(p[k])))
  _ensures(return == lo || hi - return == 4 || !FEMU_FORM_CONT(p[return]))
{
  size_t i = hi - 1U;
  while (i > lo && hi - i < 4U)
    _invariant(lo <= i && i < hi && hi <= p._length && hi - i <= 4)
    _invariant(_forall(size_t k, (i < k && k < hi) ==> FEMU_FORM_CONT(p[k])))
    _decreases(i)
  {
    if (p[i] < 128U || p[i] > 191U) return i;
    i--;
  }
  return i;
}

/* The length of a UTF-8 sequence its lead byte announces (1 for ASCII and for a stray byte below 0xE0 counts 2). */
static inline size_t femu_storage_form_char_len(uint8_t lead)
  _ensures(return == (lead < 128 ? 1 : lead < 224 ? 2 : lead < 240 ? 3 : 4))
{
  if (lead < 128U) return 1U;
  if (lead < 224U) return 2U;
  if (lead < 240U) return 3U;
  return 4U;
}

/* The lowest and highest second byte a lead byte allows. */
#define FEMU_FORM_LO(b) (b == 224 ? 160 : b == 240 ? 144 : 128)
#define FEMU_FORM_HI(b) (b == 237 ? 159 : b == 244 ? 143 : 191)
#define FEMU_FORM_NEED(b) (b >= 194 && b <= 223 ? 2 : b >= 224 && b <= 239 ? 3 : 4)
#define FEMU_FORM_LEAD(b) (b >= 194 && b <= 244)

/* The length of the malformed part that starts at `at` (`at` < `hi`), as Rust's `Utf8Error::error_len` reports it; 0
 * when a well-formed character starts there. A sequence cut by the end is malformed to the end. */
static inline size_t femu_storage_form_malformed_len(_array const uint8_t *p, size_t at, size_t hi)
  _requires(at < hi && hi <= p._length)
  _ensures(return <= 3 && return <= hi - at)
  _ensures(p[at] < 128 ==> return == 0)
  _ensures((p[at] >= 128 && !FEMU_FORM_LEAD(p[at])) ==> return == 1)
  _ensures((FEMU_FORM_LEAD(p[at]) && (hi - at < 2 || p[at + 1] < FEMU_FORM_LO(p[at]) || p[at + 1] > FEMU_FORM_HI(p[at]))) ==>
           return == 1)
  _ensures((FEMU_FORM_LEAD(p[at]) && hi - at >= 2 && p[at + 1] >= FEMU_FORM_LO(p[at]) && p[at + 1] <= FEMU_FORM_HI(p[at])) ==>
           return == (FEMU_FORM_NEED(p[at]) == 2 ? 0 :
                      (hi - at < 3 || !FEMU_FORM_CONT(p[at + 2])) ? 2 :
                      FEMU_FORM_NEED(p[at]) == 3 ? 0 :
                      (hi - at < 4 || !FEMU_FORM_CONT(p[at + 3])) ? 3 : 0))
{
  uint8_t lead = p[at];
  if (lead < 128U) return 0U;
  if (lead < 194U || lead > 244U) return 1U;
  size_t need = lead <= 223U ? 2U : lead <= 239U ? 3U : 4U;
  uint8_t lo = lead == 224U ? 160U : lead == 240U ? 144U : 128U;
  uint8_t hi_byte = lead == 237U ? 159U : lead == 244U ? 143U : 191U;
  size_t room = hi - at;
  if (room < 2U) return 1U;
  if (p[at + 1U] < lo || p[at + 1U] > hi_byte) return 1U;
  if (need == 2U) return 0U;
  if (room < 3U || p[at + 2U] < 128U || p[at + 2U] > 191U) return 2U;
  if (need == 3U) return 0U;
  if (room < 4U || p[at + 3U] < 128U || p[at + 3U] > 191U) return 3U;
  return 0U;
}

/* Past the bytes `ch` that start the bytes from `lo` to `hi`. */
static inline size_t femu_storage_form_lead_end(_array const uint8_t *p, size_t lo, size_t hi, uint8_t ch)
  _requires(lo <= hi && hi <= p._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> p[return] != ch)
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> p[k] == ch))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= p._length)
    _invariant(_forall(size_t k, (lo <= k && k < i) ==> p[k] == ch))
    _decreases(hi - i)
  {
    if (p[i] != ch) return i;
    i++;
  }
  return hi;
}

/* Where the bytes `ch` that end the bytes from `lo` to `hi` begin. */
static inline size_t femu_storage_form_trail_start(_array const uint8_t *p, size_t lo, size_t hi, uint8_t ch)
  _requires(lo <= hi && hi <= p._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return > lo ==> p[return - 1] != ch)
  _ensures(_forall(size_t k, (return <= k && k < hi) ==> p[k] == ch))
{
  size_t i = hi;
  while (i > lo)
    _invariant(lo <= i && i <= hi && hi <= p._length)
    _invariant(_forall(size_t k, (i <= k && k < hi) ==> p[k] == ch))
    _decreases(i)
  {
    if (p[i - 1U] != ch) return i;
    i--;
  }
  return lo;
}

/* Whether `needle` (`n` > 0 bytes) is at `at`. */
static inline bool femu_storage_form_at(_array const uint8_t *hay, size_t len, size_t at, _array const uint8_t *needle, size_t n)
  _requires(len <= hay._length && n <= needle._length && at <= len && n <= len - at)
  _ensures(return == _forall(size_t j, j < n ==> hay[at + j] == needle[j]))
{
  (void)len; /* only the contract reads it */
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= needle._length && at <= len && n <= len - at && len <= hay._length)
    _invariant(_forall(size_t j, j < i ==> hay[at + j] == needle[j]))
    _decreases(n - i)
  {
    if (hay[at + i] != needle[i]) return false;
    i++;
  }
  return true;
}

/* The first place `needle` occurs, or `len` when it does not. */
static inline size_t femu_storage_form_find(_array const uint8_t *hay, size_t len, _array const uint8_t *needle, size_t n)
  _requires(len <= hay._length && n <= needle._length && n > 0)
  _ensures(return <= len)
  _ensures(return < len ==> (n <= len - return && _forall(size_t j, j < n ==> hay[return + j] == needle[j])))
  _ensures(_forall(size_t p, (p < return && n <= len - p) ==> !_forall(size_t j, j < n ==> hay[p + j] == needle[j])))
  _ensures(return == len ==> _forall(size_t p, (p < len && n <= len - p) ==> !_forall(size_t j, j < n ==> hay[p + j] == needle[j])))
{
  size_t at = 0U;
  while (at < len && n <= len - at)
    _invariant(at <= len && len <= hay._length && n <= needle._length && n > 0)
    _invariant(_forall(size_t p, (p < at && n <= len - p) ==> !_forall(size_t j, j < n ==> hay[p + j] == needle[j])))
    _decreases(len - at)
  {
    if (femu_storage_form_at(hay, len, at, needle, n)) return at;
    at++;
  }
  return len;
}

#endif
