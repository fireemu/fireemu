#ifndef FEMU_HOSTING_REQUEST_SCAN_H
#define FEMU_HOSTING_REQUEST_SCAN_H
/* Proved decisions of the Hosting server: request header names and values, Range arithmetic, plain host names and
 * dot segments. The callers in femu_hosting.c pass C strings with their strlen. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The value of one hex digit, or -1. */
static inline int hosting_hex_value(uint8_t c)
  _ensures(return == ((c >= 48 && c <= 57) ? c - 48 : ((c >= 97 && c <= 102) ? c - 87 : ((c >= 65 && c <= 70) ? c - 55 : -1))))
{
  if (c >= 48U && c <= 57U) return (int)c - 48;
  if (c >= 97U && c <= 102U) return (int)c - 87;
  if (c >= 65U && c <= 70U) return (int)c - 55;
  return -1;
}

/* RFC 9110 section 5.6.2 `tchar` (ASCII letters and digits in the C locale, and the listed marks). */
#define FEMU_HOSTING_TCHAR(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || \
                               (c) == 33 || ((c) >= 35 && (c) <= 39) || (c) == 42 || (c) == 43 || (c) == 45 || (c) == 46 || \
                               (c) == 94 || (c) == 95 || (c) == 96 || (c) == 124 || (c) == 126)
/* A control character other than tab. */
#define FEMU_HOSTING_CTL(c) (((c) < 32 && (c) != 9) || (c) == 127)
/* What a plain host name may not hold: controls, space, DEL and the URL delimiters / \ @ ? # %. */
#define FEMU_HOSTING_NOT_HOST(c) ((c) <= 32 || (c) == 127 || (c) == 47 || (c) == 92 || (c) == 64 || (c) == 63 || (c) == 35 || (c) == 37)

/* Whether a header name is one or more `tchar`. */
static inline bool hosting_token_ok(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (n > 0 && _forall(size_t j, j < n ==> FEMU_HOSTING_TCHAR(p[j]))))
{
  if (n == 0U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_HOSTING_TCHAR(p[j])))
    _decreases(n - i)
  {
    if (!FEMU_HOSTING_TCHAR(p[i])) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether a header value holds no control character other than tab. */
static inline bool hosting_field_ok(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == _forall(size_t j, j < n ==> !FEMU_HOSTING_CTL(p[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_HOSTING_CTL(p[j])))
    _decreases(n - i)
  {
    if (FEMU_HOSTING_CTL(p[i])) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether a host is a plain name: not empty, and none of the bytes FEMU_HOSTING_NOT_HOST refuses. */
static inline bool hosting_plain_host(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (n > 0 && _forall(size_t j, j < n ==> !FEMU_HOSTING_NOT_HOST(p[j]))))
{
  if (n == 0U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_HOSTING_NOT_HOST(p[j])))
    _decreases(n - i)
  {
    if (FEMU_HOSTING_NOT_HOST(p[i])) return false;
    i = i + 1U;
  }
  return true;
}

/* RFC 9110 section 14.1.2: a parsed `bytes=first-last` (`suffix` for `bytes=-last`, `last` UINT64_MAX when open)
 * against a file of `size` bytes (`first` is 0 for a suffix). 416 when it cannot be satisfied, else 206 with the offset and length of the part. */
static inline uint32_t hosting_range_resolve(uint64_t first, uint64_t last, bool suffix, uint64_t size,
                                             _out uint64_t *offset, _out uint64_t *length)
  _requires(first <= last)
  _ensures(return == 206 || return == 416)
  _ensures((return == 416) == (size == 0 || first >= size || (suffix && last == 0)))
  _ensures(return == 206 && suffix ==> (*offset == (last >= size ? 0 : size - last) && *offset + *length == size))
  _ensures(return == 206 && !suffix ==> (*offset == first && *length == (last >= size ? size - first : last - first + 1)))
{
  *offset = 0U;
  *length = 0U;
  if (size == 0U || first >= size || (suffix && last == 0U)) return 416U;
  if (suffix) {
    uint64_t start = last >= size ? 0U : size - last;
    *offset = start;
    *length = size - start;
    return 206U;
  }
  uint64_t end = last >= size ? size - 1U : last;
  *offset = first;
  *length = end - first + 1U;
  return 206U;
}


_include_pulse(FemuHostingDots,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let hexv (c: int) : int = if c >= 48 && c <= 57 then c - 48 else if c >= 97 && c <= 102 then c - 87 else if c >= 65 && c <= 70 then c - 55 else -1
  (* A percent escape starts at `i`: a `%` with two more bytes before `n`. *)
  let pct (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) = byte s i = 37 && i + 2 < n
  let elem_ok (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) = not (pct s n i) || (hexv (byte s (i + 1)) >= 0 && hexv (byte s (i + 2)) >= 0)
  let elem_val (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : int = if pct s n i then hexv (byte s (i + 1)) * 16 + hexv (byte s (i + 2)) else byte s i
  let elem_w (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : pos = if pct s n i then 3 else 1
  (* Decoding a segment from `i` with `di` bytes decoded so far, the first two being `d0` and `d1`: 1 for `.`, 2 for
     `..`, 0 otherwise (also for a bad escape, or once three bytes are decoded). *)
  let rec dots (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (di: nat) (d0 d1: int) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n then (if di = 1 && d0 = 46 then 1 else if di = 2 && d0 = 46 && d1 = 46 then 2 else 0)
    else if di >= 3 || not (elem_ok s n i) then 0
    else dots s n (i + elem_w s n i) (di + 1) (if di = 0 then elem_val s n i else d0) (if di = 1 then elem_val s n i else d1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* One element of a segment at `i`: false for a bad escape, else its decoded byte and width (3 for `%XX`). */
static inline bool hosting_seg_elem(_array const uint8_t *p, size_t n, size_t i, _out uint32_t *value, _out size_t *width)
  _requires(i < n && n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuHostingDots.elem_ok (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i))))
  _ensures(return ==> (_Bool)_inline_pulse(UInt32.v $(*value) == FemuHostingDots.elem_val (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) &&
                                           SizeT.v $(*width) == FemuHostingDots.elem_w (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i))))
{
  *value = p[i];
  *width = 1U;
  if (p[i] != 37U || n - i <= 2U) return true;
  int hi = hosting_hex_value(p[i + 1U]);
  int lo = hosting_hex_value(p[i + 2U]);
  if (hi < 0 || lo < 0) return false;
  *value = (uint32_t)(hi * 16 + lo);
  *width = 3U;
  return true;
}

/* Whether the path segment [lo, n) decodes (percent escapes with two hex digits, a cut escape kept as is) to `.` (1) or `..`
 * (2); 0 otherwise. */
static inline uint32_t hosting_seg_dots(_array const uint8_t *p, size_t lo, size_t n)
  _requires(lo <= n && n <= p._length)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == FemuHostingDots.dots (reveal val_p) (SizeT.v $(n)) (SizeT.v $(lo)) 0 0 0))
{
  size_t i = lo;
  uint32_t di = 0U;
  uint32_t d0 = 0U;
  uint32_t d1 = 0U;
  uint32_t value = 0U;
  size_t width = 1U;
  while (i < n)
    _invariant(lo <= i && i <= n && n <= p._length && di <= 3)
    _invariant((_Bool)_inline_pulse(FemuHostingDots.dots (reveal val_p) (SizeT.v $(n)) (SizeT.v $(lo)) 0 0 0 ==
                                    FemuHostingDots.dots (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (UInt32.v $(di)) (UInt32.v $(d0)) (UInt32.v $(d1))))
    _decreases(n - i)
  {
    if (di >= 3U) return 0U;
    if (!hosting_seg_elem(p, n, i, &value, &width)) return 0U;
    d0 = di == 0U ? value : d0;
    d1 = di == 1U ? value : d1;
    di = di + 1U;
    i = i + width;
  }
  if (di == 1U && d0 == 46U) return 1U;
  if (di == 2U && d0 == 46U && d1 == 46U) return 2U;
  return 0U;
}

/* --- Header list items (If-None-Match, Accept-Language) --- */

#define FEMU_HOSTING_BLANK(c) ((c) == 32 || (c) == 9)
#define FEMU_HOSTING_SPACE(c) ((c) == 32 || ((c) >= 9 && (c) <= 13))

/* The first index in [lo, hi) holding `c`, or `hi`. */
static inline size_t hosting_find_byte(_array const uint8_t *s, size_t lo, size_t hi, uint8_t c)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> s[return] == c)
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> s[k] != c))
{
  size_t at = lo;
  while (at < hi && s[at] != c)
    _invariant(lo <= at && at <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (lo <= k && k < at) ==> s[k] != c))
  {
    at++;
  }
  return at;
}

/* The first index in [lo, hi) that is not a space or tab, or `hi`. */
static inline size_t hosting_skip_blank(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> !FEMU_HOSTING_BLANK(s[return]))
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> FEMU_HOSTING_BLANK(s[k])))
{
  size_t at = lo;
  while (at < hi && FEMU_HOSTING_BLANK(s[at]))
    _invariant(lo <= at && at <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (lo <= k && k < at) ==> FEMU_HOSTING_BLANK(s[k])))
  {
    at++;
  }
  return at;
}

/* The end of [lo, hi) once trailing spaces and tabs are dropped. */
static inline size_t hosting_trim_blank(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return > lo ==> !FEMU_HOSTING_BLANK(s[return - 1]))
  _ensures(_forall(size_t k, (return <= k && k < hi) ==> FEMU_HOSTING_BLANK(s[k])))
{
  size_t at = hi;
  while (at > lo && FEMU_HOSTING_BLANK(s[at - 1U]))
    _invariant(lo <= at && at <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (at <= k && k < hi) ==> FEMU_HOSTING_BLANK(s[k])))
  {
    at--;
  }
  return at;
}

/* The end of [lo, hi) once trailing white space (C isspace: space and 9 to 13) is dropped. */
static inline size_t hosting_trim_space(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return > lo ==> !FEMU_HOSTING_SPACE(s[return - 1]))
  _ensures(_forall(size_t k, (return <= k && k < hi) ==> FEMU_HOSTING_SPACE(s[k])))
{
  size_t at = hi;
  while (at > lo && FEMU_HOSTING_SPACE(s[at - 1U]))
    _invariant(lo <= at && at <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (at <= k && k < hi) ==> FEMU_HOSTING_SPACE(s[k])))
  {
    at--;
  }
  return at;
}

/* Where an entity tag starts when its item, past leading blanks, starts at `at`: after a weak marker W/. */
static inline size_t hosting_etag_unweak(_array const uint8_t *s, size_t at, size_t hi)
  _requires(at <= hi && hi <= s._length)
  _ensures(return == (hi - at >= 2 && s[at] == 87 && s[at + 1] == 47 ? at + 2 : at))
{
  if (hi - at >= 2U && s[at] == 87U && s[at + 1U] == 47U) return at + 2U;
  return at;
}

/* Whether the entity tag [lo, hi) is the wildcard or equals `tag` (which is not empty). */
static inline bool hosting_etag_is(_array const uint8_t *s, size_t lo, size_t hi, _array const uint8_t *tag, size_t tag_len)
  _requires(lo <= hi && hi <= s._length && tag._length == tag_len)
  _ensures(return == ((hi - lo == 1 && s[lo] == 42) ||
                      (hi > lo && hi - lo == tag_len && _forall(size_t k, k < tag_len ==> s[lo + k] == tag[k]))))
{
  if (hi - lo == 1U && s[lo] == 42U) return true;
  if (hi == lo || hi - lo != tag_len) return false;
  size_t k = 0U;
  while (k < tag_len)
    _invariant(k <= tag_len && hi - lo == tag_len && hi <= s._length && tag._length == tag_len)
    _invariant(_forall(size_t j, j < k ==> s[lo + j] == tag[j]))
  {
    if (s[lo + k] != tag[k]) return false;
    k++;
  }
  return true;
}

/* Whether an Accept-Language range of `len` bytes from `at` names a language: not empty and not the wildcard. */
static inline bool hosting_lang_named(_array const uint8_t *s, size_t at, size_t len)
  _requires(at <= s._length && len <= s._length - at)
  _ensures(return == (len > 0 && !(len == 1 && s[at] == 42)))
{
  return len > 0U && !(len == 1U && s[at] == 42U);
}

/* Whether the parameter [lo, hi) is a quality value (q=). */
static inline bool hosting_is_q_param(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == (hi - lo >= 2 && s[lo] == 113 && s[lo + 1] == 61))
{
  return hi - lo >= 2U && s[lo] == 113U && s[lo + 1U] == 61U;
}

/* A character of a route parameter name: an ASCII letter or digit (isalnum in the C locale) or `_`. */
static inline bool hosting_name_char(uint8_t c)
  _ensures(return == ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95))
{
  return (c >= 48U && c <= 57U) || (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || c == 95U;
}

#endif
