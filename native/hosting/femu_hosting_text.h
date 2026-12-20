#ifndef FEMU_HOSTING_TEXT_H
#define FEMU_HOSTING_TEXT_H
/* Percent escapes, redirect locations, the session cookie and the lines of a response head, proved with C-with-PAL
 * (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_hosting_decide.h"
#include "femu_hosting_request_scan.h"

_include_pulse(FemuHostingText,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : nat = FemuHostingDots.byte s i
  let hex (c: nat) = (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
  let hex_value (c: nat{hex c}) : nat = if c <= 57 then c - 48 else if c <= 70 then c - 55 else c - 87
  (* `;/?:@&=+$,#` *)
  let reserved (v: nat) =
    v = 59 || v = 47 || v = 63 || v = 58 || v = 64 || v = 38 || v = 61 || v = 43 || v = 36 || v = 44 || v = 35
  (* What the escape at `i` of the first n bytes of `s` stands for; 0 when it is not a whole one. *)
  let escaped (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    if i + 2 < n && hex (byte s (i + 1)) && hex (byte s (i + 2))
    then hex_value (byte s (i + 1)) * 16 + hex_value (byte s (i + 2)) else 0
  (* An escape that is not whole or stands for NUL. *)
  let bad (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) = i < n && byte s i = 37 && escaped s n i = 0
  let decoded (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) =
    byte s i = 37 && escaped s n i <> 0 && not (reserved (escaped s n i))
  (* Where the part of `s` that the k-th decoded byte stands for starts. *)
  let rec source (s: S.seq FStar.UInt8.t) (n: nat) (k: nat) : Tot (i: nat{i <= n}) (decreases k) =
    if k = 0 then 0 else
    let i = source s n (k - 1) in
    if i >= n then n else if decoded s n i then i + 3 else i + 1
  (* How many bytes the decoded byte at `i` takes up, 0 for a bad escape, and what it is. *)
  let width (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : nat = if bad s n i then 0 else if decoded s n i then 3 else 1
  let value (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : nat = if decoded s n i then escaped s n i else byte s i
  let value_at (s: S.seq FStar.UInt8.t) (n: nat) (k: nat) : nat =
    value s n (source s n k)
  let bad_at (s: S.seq FStar.UInt8.t) (n: nat) (k: nat) = bad s n (source s n k)
); /* (the `;` ends the block for scripts/check-proved-c.py) */
#define HT_SOURCE(s, n, k) ((_specint)_inline_pulse(FemuHostingText.source (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(k))))
#define HT_VALUE(s, n, k) ((_specint)_inline_pulse(FemuHostingText.value_at (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(k))))
#define HT_BAD(s, n, k) ((_Bool)_inline_pulse(FemuHostingText.bad_at (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(k))))

#define HT_WIDTH(s, n, i) ((_specint)_inline_pulse(FemuHostingText.width (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(i))))
#define HT_BYTE(s, n, i) ((_specint)_inline_pulse(FemuHostingText.value (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(i))))

/* The decoded byte that starts at `at`, and how many bytes it takes up: 3 for an escape, 1 for any other byte and for an
 * escape of a reserved one, 0 for an escape that is not whole or stands for NUL. */
static inline size_t hosting_decode_byte(_array const uint8_t *s, size_t len, size_t at, _out uint8_t *value)
  _requires(len == s._length && at < len)
  _ensures((_specint)return == HT_WIDTH(s, len, at) && return <= len - at)
  _ensures(return != 0 ==> (_specint)*value == HT_BYTE(s, len, at))
{
  uint8_t c = s[at];
  *value = c;
  if (c != 37U) return 1U;
  size_t rest = len - at;
  if (rest <= 2U) return 0U;
  uint8_t byte = 0U;
  uint8_t step = hosting_pct_decode(true, s[at + 1U], s[at + 2U], &byte);
  if (step == 2U) return 0U;
  if (step == 0U) return 1U;
  *value = byte;
  return 3U;
}

/* Decodes the percent escapes of a path into `out` and gives the length in `size`. An escape of a reserved byte stays as
 * it is written. False when an escape is not whole or stands for NUL; `size` bytes were decoded before it. */
static inline bool hosting_decode_path(_array const uint8_t *s, size_t len, _array uint8_t *out, size_t out_len,
                                       _out size_t *size)
  _requires(len == s._length && out_len == out._length && len <= out_len)
  _preserves_value(out._length)
  _ensures(*size <= len && return == (HT_SOURCE(s, len, *size) == len))
  _ensures(!return ==> HT_BAD(s, len, *size))
  _ensures(_forall(size_t k, k < *size ==> ((_specint)out[k] == HT_VALUE(s, len, k) && !HT_BAD(s, len, k))))
{
  (void)out_len;
  size_t i = 0U;
  size_t n = 0U;
  *size = 0U;
  while (i < len)
    _invariant(len == s._length && out_len == out._length && len <= out_len && i <= len && n <= i)
    _invariant((_specint)i == HT_SOURCE(s, len, n))
    _invariant(_forall(size_t k, k < n ==> ((_specint)out[k] == HT_VALUE(s, len, k) && !HT_BAD(s, len, k))))
    _decreases(len - i)
  {
    uint8_t c = 0U;
    size_t width = hosting_decode_byte(s, len, i, &c);
    if (width == 0U) {
      *size = n;
      return false;
    }
    out[n] = c;
    n = n + 1U;
    i = i + width;
  }
  *size = n;
  return true;
}

/* The end of the run of bytes from `at` on that a redirect location keeps as they are (hosting_redirect_keeps). */
static inline size_t hosting_kept_run(_array const uint8_t *s, size_t len, size_t at, bool configured, bool query,
                                      bool strict)
  _requires(len == s._length && at <= len)
  _ensures(at <= return && return <= len)
  _ensures(return < len ==> (configured && !(query && strict) && !FEMU_HD_ALNUM(s[return]) && !FEMU_HD_URI_MARK(s[return])))
  _ensures(_forall(size_t k, (at <= k && k < return) ==>
                   (!configured || (query && strict) || FEMU_HD_ALNUM(s[k]) || FEMU_HD_URI_MARK(s[k]))))
{
  size_t i = at;
  while (i < len)
    _invariant(len == s._length && at <= i && i <= len)
    _invariant(_forall(size_t k, (at <= k && k < i) ==>
                       (!configured || (query && strict) || FEMU_HD_ALNUM(s[k]) || FEMU_HD_URI_MARK(s[k]))))
    _decreases(len - i)
  {
    if (!hosting_redirect_keeps(s[i], configured, query, strict)) return i;
    i = i + 1U;
  }
  return i;
}

#define HT_MARKUP(c) ((c) == 38 || (c) == 60 || (c) == 62 || (c) == 34 || (c) == 39)
/* The end of the run of bytes from `at` on that an HTML page holds as they are. */
static inline size_t hosting_html_run(_array const uint8_t *s, size_t len, size_t at)
  _requires(len == s._length && at <= len)
  _ensures(at <= return && return <= len && (return < len ==> HT_MARKUP(s[return])))
  _ensures(_forall(size_t k, (at <= k && k < return) ==> !HT_MARKUP(s[k])))
{
  size_t i = at;
  while (i < len)
    _invariant(len == s._length && at <= i && i <= len)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> !HT_MARKUP(s[k])))
    _decreases(len - i)
  {
    if (hosting_html_escape(s[i]) != 0U) return i;
    i = i + 1U;
  }
  return i;
}

/* The place of the '=' behind the name `__session` (and blanks) in the cookie item [lo, end), or `end` when the item is
 * another cookie. */
static inline size_t hosting_session_value(_array const uint8_t *s, size_t lo, size_t end)
  _requires(lo <= end && end <= s._length)
  _ensures(lo <= return && return <= end)
  _ensures(return < end ==> (end - lo > 9 && FEMU_HD_SESSION_AT(s, lo) && return - lo >= 9 && s[return] == 61))
  _ensures(return < end ==> _forall(size_t k, (lo + 9 <= k && k < return) ==> FEMU_HD_BLANK(s[k])))
  _ensures((end - lo > 9 && FEMU_HD_SESSION_AT(s, lo) && return == end) ==>
           _forall(size_t j, (lo + 9 <= j && j < end && s[j] == 61) ==>
                   !_forall(size_t k, (lo + 9 <= k && k < j) ==> FEMU_HD_BLANK(s[k]))))
{
  if (!hosting_session_name(s, lo, end)) return end;
  size_t at = hosting_skip_blank(s, lo + 9U, end);
  if (at < end && s[at] == 61U) return at;
  return end;
}

/* The end of the line of a response head at `at`: its '\n', or `len` when there is none. `colon`: the first ':' of the
 * line, or the same end. */
static inline size_t hosting_head_line(_array const uint8_t *s, size_t len, size_t at, _out size_t *colon)
  _requires(len == s._length && at <= len)
  _ensures(at <= *colon && *colon <= return && return <= len && (return < len ==> s[return] == 10))
  _ensures(_forall(size_t k, (at <= k && k < return) ==> s[k] != 10))
  _ensures(*colon < return ==> s[*colon] == 58)
  _ensures(_forall(size_t k, (at <= k && k < *colon) ==> s[k] != 58))
{
  size_t end = hosting_find_byte(s, at, len, 10U);
  *colon = hosting_find_byte(s, at, end, 58U);
  return end;
}

#endif
