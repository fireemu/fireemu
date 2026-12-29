#ifndef FEMU_FN_RUNTIME_RULES_H
#define FEMU_FN_RUNTIME_RULES_H

/* C-with-PAL proves the scalar rules and byte scans in this header. The runtime owns the registry, sockets, processes and allocations. Their effects and the integration of each rule require separate checks. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_svc_decimal.h"

_include_pulse(FemuFnRtSpec,
  let rec grow (c need: int) : Tot int (decreases (if c > 0 && c < need then need - c else 0)) =
    if c <= 0 || c >= need then c else grow (2 * c) need

  let rec grow_ge (c need: int)
    : Lemma (requires c > 0) (ensures grow c need >= c) (decreases (if c > 0 && c < need then need - c else 0)) =
    if c >= need then () else grow_ge (2 * c) need

  let hexd (c: FStar.UInt8.t) : int =
    let v = FStar.UInt8.v c in
    if 48 <= v && v <= 57 then v - 48
    else if 97 <= v && v <= 102 then v - 87
    else if 65 <= v && v <= 70 then v - 55
    else 0

  let rec hexv (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat) : Tot int (decreases hi) =
    if hi <= lo || hi > Seq.length s then 0
    else hexv s lo (hi - 1) * 16 + hexd (Seq.index s (hi - 1))

  let hexv_step (s: Seq.seq FStar.UInt8.t) (lo: nat) (k: nat)
    : Lemma (requires lo <= k /\ k < Seq.length s)
            (ensures hexv s lo (k + 1) == hexv s lo k * 16 + hexd (Seq.index s k)) = ()

  let rec hexv_nonnegative (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat)
    : Lemma (ensures hexv s lo hi >= 0) (decreases hi) =
    if hi <= lo || hi > Seq.length s then () else hexv_nonnegative s lo (hi - 1)

  let rec hexv_grows (s: Seq.seq FStar.UInt8.t) (lo: nat) (k: nat) (hi: nat)
    : Lemma (requires lo <= k /\ k <= hi /\ hi <= Seq.length s)
            (ensures hexv s lo hi >= hexv s lo k) (decreases hi - k) =
    if k = hi then () else (hexv_nonnegative s lo (hi - 1); hexv_grows s lo k (hi - 1))
)

#define FEMU_FN_RT_GROW(c, need) ((_specint)_inline_pulse(FemuFnRtSpec.grow $((_specint)(c)) $((_specint)(need))))
#define FEMU_FN_RT_HEXV(s, lo, hi) \
  ((_specint)_inline_pulse(FemuFnRtSpec.hexv (reveal val_##s) $((_specint)(lo)) $((_specint)(hi))))
#define FEMU_FN_RT_HEX(c) (((c) >= 48 && (c) <= 57) || ((c) >= 97 && (c) <= 102) || ((c) >= 65 && (c) <= 70))
#define FEMU_FN_RT_OWS(c) ((c) == 32 || (c) == 9)
#define FEMU_FN_RT_LOWER(c) ((c) >= 65 && (c) <= 90 ? (c) + 32 : (c))

/* --- Bytes --- */

/* The smaller of `n` and `cap`. */
static inline uint64_t femu_fn_rt_clip(uint64_t n, uint64_t cap)
  _ensures(return == (n < cap ? n : cap))
{
  return n < cap ? n : cap;
}

/* The first position from `lo` before `hi` that holds `c`, or `hi`. */
static inline size_t femu_fn_rt_find_byte(_array const uint8_t *s, size_t lo, size_t hi, uint8_t c)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> s[return] == c)
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> s[j] != c))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> s[j] != c))
    _decreases(hi - i)
  {
    if (s[i] == c) return i;
    i++;
  }
  return i;
}

/* The first position from `lo` before `hi` that does not hold `c`, or `hi`. */
static inline size_t femu_fn_rt_skip_byte(_array const uint8_t *s, size_t lo, size_t hi, uint8_t c)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> s[return] != c)
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> s[j] == c))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> s[j] == c))
    _decreases(hi - i)
  {
    if (s[i] != c) return i;
    i++;
  }
  return i;
}

/* The first position from `lo` before `hi` that is not a space or a tab, or `hi`. */
static inline size_t femu_fn_rt_skip_ows(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> !FEMU_FN_RT_OWS(s[return]))
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> FEMU_FN_RT_OWS(s[j])))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_FN_RT_OWS(s[j])))
    _decreases(hi - i)
  {
    if (s[i] != 32U && s[i] != 9U) return i;
    i++;
  }
  return i;
}

/* The end of the bytes from `lo` to `hi` without the spaces and tabs that close them. */
static inline size_t femu_fn_rt_trim_ows(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return > lo ==> !FEMU_FN_RT_OWS(s[return - 1]))
  _ensures(_forall(size_t j, (return <= j && j < hi) ==> FEMU_FN_RT_OWS(s[j])))
{
  size_t e = hi;
  while (e > lo)
    _invariant(lo <= e && e <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (e <= j && j < hi) ==> FEMU_FN_RT_OWS(s[j])))
    _decreases(e)
  {
    if (s[e - 1U] != 32U && s[e - 1U] != 9U) return e;
    e--;
  }
  return e;
}

/* `a` and `b` hold the same bytes. */
static inline bool femu_fn_rt_bytes_eq(_array const uint8_t *a, size_t n, _array const uint8_t *b, size_t m)
  _requires(n <= a._length && m <= b._length)
  _ensures(return == (n == m && _forall(size_t j, j < n ==> a[j] == b[j])))
{
  if (n != m) return false;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n == m && n <= a._length && m <= b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
  {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/* `a` and `b` hold the same bytes when ASCII letters are folded to lower case (header names, tokens). */
static inline bool femu_fn_rt_ascii_ieq(_array const uint8_t *a, size_t n, _array const uint8_t *b, size_t m)
  _requires(n <= a._length && m <= b._length)
  _ensures(return == (n == m && _forall(size_t j, j < n ==> FEMU_FN_RT_LOWER(a[j]) == FEMU_FN_RT_LOWER(b[j]))))
{
  if (n != m) return false;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n == m && n <= a._length && m <= b._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FN_RT_LOWER(a[j]) == FEMU_FN_RT_LOWER(b[j])))
  {
    uint8_t x = a[i];
    uint8_t y = b[i];
    if (x >= 65U && x <= 90U) x = (uint8_t)(x + 32U);
    if (y >= 65U && y <= 90U) y = (uint8_t)(y + 32U);
    if (x != y) return false;
  }
  return true;
}

/* A field value a header map renders as text (`HeaderValue::to_str`): only visible ASCII, spaces and tabs. */
static inline bool femu_fn_rt_field_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> (s[j] == 9 || (s[j] >= 32 && s[j] < 127))))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> (s[j] == 9 || (s[j] >= 32 && s[j] < 127))))
  {
    if (s[i] != 9U && (s[i] < 32U || s[i] >= 127U)) return false;
  }
  return true;
}

/* An `Origin` a refusal may reflect: 1 to 1024 bytes, none a control byte below 0x20 or DEL. */
static inline bool femu_fn_rt_origin_ok(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && n <= 1024 && _forall(size_t j, j < n ==> (s[j] >= 32 && s[j] != 127))))
{
  if (n == 0U || n > 1024U) return false;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length && n <= 1024)
    _invariant(_forall(size_t j, j < i ==> (s[j] >= 32 && s[j] != 127)))
  {
    if (s[i] < 32U || s[i] == 127U) return false;
  }
  return true;
}

/* --- Upstream HTTP/1.1 response (RFC 9112) --- */

/* Where the head ends: the position after the first CR LF CR LF, or 0 while there is none. */
static inline size_t femu_fn_rt_head_end(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == 0 || (return >= 4 && return <= n && s[return - 4] == 13 && s[return - 3] == 10 &&
                           s[return - 2] == 13 && s[return - 1] == 10))
  _ensures(_forall(size_t j, ((_specint)j + 3 < (_specint)n && (return == 0 || (_specint)j + 4 < (_specint)return)) ==>
                             !(s[j] == 13 && s[j + 1] == 10 && s[j + 2] == 13 && s[j + 3] == 10)))
{
  if (n < 4U) return 0U;
  for (size_t i = 0U; i < n && n - i > 3U; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, (j < i) ==> !(s[j] == 13 && s[j + 1] == 10 && s[j + 2] == 13 && s[j + 3] == 10)))
  {
    if (s[i] == 13U && s[i + 1U] == 10U && s[i + 2U] == 13U && s[i + 3U] == 10U) return i + 4U;
  }
  return 0U;
}

/* A line of the head from `lo`: `*end` stops at the first CR LF before `hi`, or where fewer than two bytes remain.
 * False when a lone CR or LF comes first. */
static inline bool femu_fn_rt_line_scan(_array const uint8_t *s, size_t lo, size_t hi, _out size_t *end)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= *end && *end <= hi)
  _ensures(_forall(size_t j, (lo <= j && j < *end) ==> (s[j] != 13 && s[j] != 10)))
  _ensures(return && (_specint)*end + 1 < (_specint)hi ==> (s[*end] == 13 && s[*end + 1] == 10))
  _ensures(return && (_specint)*end + 1 >= (_specint)hi ==> (*end == lo || (_specint)*end + 1 == (_specint)hi))
  _ensures(!return ==> ((_specint)*end + 1 < (_specint)hi && (s[*end] == 13 || s[*end] == 10) &&
                        !(s[*end] == 13 && s[*end + 1] == 10)))
{
  size_t e = lo;
  *end = lo;
  while (e < hi && hi - e > 1U)
    _invariant(lo <= e && e <= hi && hi <= s._length && (e == lo || e < hi))
    _invariant(_forall(size_t j, (lo <= j && j < e) ==> (s[j] != 13 && s[j] != 10)))
    _decreases(hi - e)
  {
    if (s[e] == 13U && s[e + 1U] == 10U) {
      *end = e;
      return true;
    }
    if (s[e] == 13U || s[e] == 10U) {
      *end = e;
      return false;
    }
    e++;
  }
  *end = e;
  return true;
}

/* The end of a head line that a LF closes at `end`, without the CR before it. */
static inline size_t femu_fn_rt_field_line_end(_array const uint8_t *s, size_t pos, size_t end)
  _requires(pos <= end && end <= s._length)
  _ensures(return == ((end > pos && s[end - 1] == 13) ? end - 1 : end))
{
  if (end > pos && s[end - 1U] == 13U) return end - 1U;
  return end;
}

/* The status code of a status line `HTTP/1.0 ` or `HTTP/1.1 ` then three digits, ending at `line_end` or followed by
 * a space: the code when it is 200 to 599, else 0 (malformed, or an answer this proxy does not relay). */
static inline uint32_t femu_fn_rt_status_code(_array const uint8_t *s, size_t line_end)
  _requires(line_end <= s._length)
  _ensures(return == ((line_end >= 12 && s[0] == 72 && s[1] == 84 && s[2] == 84 && s[3] == 80 && s[4] == 47 &&
                       s[5] == 49 && s[6] == 46 && (s[7] == 48 || s[7] == 49) && s[8] == 32 &&
                       s[9] >= 48 && s[9] <= 57 && s[10] >= 48 && s[10] <= 57 && s[11] >= 48 && s[11] <= 57 &&
                       (line_end == 12 || s[12] == 32) &&
                       (s[9] - 48) * 100 + (s[10] - 48) * 10 + (s[11] - 48) >= 200 &&
                       (s[9] - 48) * 100 + (s[10] - 48) * 10 + (s[11] - 48) <= 599)
                      ? (uint32_t)((s[9] - 48) * 100 + (s[10] - 48) * 10 + (s[11] - 48)) : 0))
{
  if (line_end < 12U) return 0U;
  if (s[0] != 72U || s[1] != 84U || s[2] != 84U || s[3] != 80U || s[4] != 47U || s[5] != 49U || s[6] != 46U) {
    return 0U;
  }
  if ((s[7] != 48U && s[7] != 49U) || s[8] != 32U) return 0U;
  if (s[9] < 48U || s[9] > 57U || s[10] < 48U || s[10] > 57U || s[11] < 48U || s[11] > 57U) return 0U;
  if (line_end > 12U && s[12] != 32U) return 0U;
  uint32_t code = (uint32_t)(s[9] - 48U) * 100U + (uint32_t)(s[10] - 48U) * 10U + (uint32_t)(s[11] - 48U);
  if (code < 200U || code > 599U) return 0U;
  return code;
}

/* A line of a chunked body from `pos` (a chunk-size line, or a trailer field when `origin` is where the trailer
 * section began): `*end` stops at the first CR or LF, or at a byte past `limit` bytes from `origin`. 1 when a CR LF
 * ends the line there, 0 when more bytes are needed (and the line is still within `limit`), 2 when it is malformed. */
static inline uint32_t femu_fn_rt_crlf_scan(_array const uint8_t *s, size_t n, size_t pos, size_t origin, size_t limit,
                                            _out size_t *end)
  _requires(origin <= pos && pos <= n && n <= s._length)
  _ensures(pos <= *end && *end <= n)
  _ensures(_forall(size_t j, (pos <= j && j < *end) ==>
                             (s[j] != 13 && s[j] != 10 && (_specint)j - (_specint)origin <= (_specint)limit)))
  _ensures(return <= 2)
  _ensures((*end < n && s[*end] == 10) ==> return == 2)
  _ensures((*end < n && s[*end] == 13 && (_specint)*end + 1 < (_specint)n) ==> return == (s[*end + 1] == 10 ? 1 : 2))
  _ensures((*end == n || (*end < n && s[*end] == 13 && (_specint)*end + 1 == (_specint)n)) ==>
           return == ((_specint)n - (_specint)origin > (_specint)limit ? 2 : 0))
  _ensures((*end < n && s[*end] != 13 && s[*end] != 10) ==>
           ((_specint)*end - (_specint)origin > (_specint)limit && return == 2))
{
  size_t e = pos;
  *end = pos;
  while (e < n)
    _invariant(pos <= e && e <= n && n <= s._length && origin <= pos)
    _invariant(_forall(size_t j, (pos <= j && j < e) ==>
                                 (s[j] != 13 && s[j] != 10 && (_specint)j - (_specint)origin <= (_specint)limit)))
    _decreases(n - e)
  {
    if (s[e] == 13U) {
      *end = e;
      if (e + 1U >= n) return n - origin > limit ? 2U : 0U;
      return s[e + 1U] == 10U ? 1U : 2U;
    }
    if (s[e] == 10U) {
      *end = e;
      return 2U;
    }
    if (e - origin > limit) {
      *end = e;
      return 2U;
    }
    e++;
  }
  *end = e;
  return n - origin > limit ? 2U : 0U;
}

/* The value of a hex digit, or 16 for any other byte. */
static inline uint32_t femu_fn_rt_hex_digit(uint8_t c)
  _ensures(return == (c >= 48 && c <= 57 ? c - 48 : (c >= 97 && c <= 102 ? c - 87 : (c >= 65 && c <= 70 ? c - 55 : 16))))
{
  if (c >= 48U && c <= 57U) return (uint32_t)c - 48U;
  if (c >= 97U && c <= 102U) return (uint32_t)c - 87U;
  if (c >= 65U && c <= 70U) return (uint32_t)c - 55U;
  return 16U;
}

/* The first position from `lo` before `hi` that is not a hex digit, or `hi`. */
static inline size_t femu_fn_rt_hex_end(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> !FEMU_FN_RT_HEX(s[return]))
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> FEMU_FN_RT_HEX(s[j])))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_FN_RT_HEX(s[j])))
    _decreases(hi - i)
  {
    if (femu_fn_rt_hex_digit(s[i]) == 16U) return i;
    i++;
  }
  return i;
}

/* The chunk size spelled by the hex digits from `lo` to `hi`: false for no digit, more than 16 digits, or a size
 * above `limit`. `*value` is the size when true, else 0. */
static inline bool femu_fn_rt_hex_size(_array const uint8_t *s, size_t lo, size_t hi, uint64_t limit,
                                       _out uint64_t *value)
  _requires(lo <= hi && hi <= s._length && limit < 1152921504606846976)
  _requires(_forall(size_t j, (lo <= j && j < hi) ==> FEMU_FN_RT_HEX(s[j])))
  _ensures(return == (lo < hi && (_specint)hi - (_specint)lo <= 16 && FEMU_FN_RT_HEXV(s, lo, hi) <= (_specint)limit))
  _ensures((_specint)*value == (return ? FEMU_FN_RT_HEXV(s, lo, hi) : 0))
{
  *value = 0U;
  if (lo == hi || hi - lo > 16U) return false;
  uint64_t number = 0U;
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && *value == 0U && limit < 1152921504606846976)
    _invariant((_specint)number == FEMU_FN_RT_HEXV(s, lo, i) && number <= limit)
    _decreases(hi - i)
  {
    uint32_t d = femu_fn_rt_hex_digit(s[i]);
    _ghost_stmt(FemuFnRtSpec.hexv_step (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(i)));
    number = number * 16U + (uint64_t)d;
    if (number > limit) {
      _ghost_stmt(FemuFnRtSpec.hexv_grows (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(i) + 1) (SizeT.v $(hi)));
      return false;
    }
    i++;
  }
  *value = number;
  return true;
}

/* After a chunk size: blanks, then the end of the line or a `;` that opens chunk extensions. `*at` is the first
 * byte that is not a blank. */
static inline bool femu_fn_rt_chunk_ext_ok(_array const uint8_t *s, size_t lo, size_t hi, _out size_t *at)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= *at && *at <= hi)
  _ensures(*at < hi ==> !FEMU_FN_RT_OWS(s[*at]))
  _ensures(_forall(size_t j, (lo <= j && j < *at) ==> FEMU_FN_RT_OWS(s[j])))
  _ensures(return == (*at == hi || s[*at] == 59))
{
  size_t i = lo;
  *at = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_FN_RT_OWS(s[j])))
    _decreases(hi - i)
  {
    if (s[i] != 32U && s[i] != 9U) {
      *at = i;
      return s[i] == 59U;
    }
    i++;
  }
  *at = i;
  return true;
}

/* A CR LF at `at` before `n`. */
static inline bool femu_fn_rt_crlf_at(_array const uint8_t *s, size_t n, size_t at)
  _requires(n <= s._length)
  _ensures(return == ((_specint)at + 1 < (_specint)n && s[at] == 13 && s[at + 1] == 10))
{
  if (at >= n || n - at < 2U) return false;
  return s[at] == 13U && s[at + 1U] == 10U;
}

/* What follows a chunk-size line announcing `size` bytes when `avail` bytes remain and `total` data bytes came in
 * earlier chunks: 0 refused (the body would pass `limit`), 1 more bytes are needed, 2 the data and its CR LF are here. */
static inline uint32_t femu_fn_rt_chunk_room(uint64_t total, uint64_t size, uint64_t avail, uint64_t limit)
  _requires(total <= limit && limit < 1152921504606846976)
  _ensures(return == ((_specint)total + (_specint)size > (_specint)limit ? 0 :
                      ((_specint)avail < (_specint)size + 2 ? 1 : 2)))
{
  if (size > limit - total) return 0U;
  return avail < size + 2U ? 1U : 2U;
}

/* --- Framing of a relayed answer --- */

/* An answer with no body: to a HEAD request, or a 204 or 304. */
static inline bool femu_fn_rt_no_body(bool req_is_head, uint32_t status)
  _ensures(return == (req_is_head || status == 204 || status == 304))
{
  return req_is_head || status == 204U || status == 304U;
}

/* How an answer's body ends: 0 there is none, 1 after `Content-Length` bytes, 2 at the last chunk, 3 when the
 * upstream closes. */
static inline uint32_t femu_fn_rt_framing(bool no_body, bool has_content_length, bool chunked)
  _ensures(return == (no_body ? 0 : (has_content_length ? 1 : (chunked ? 2 : 3))))
{
  if (no_body) return 0U;
  if (has_content_length) return 1U;
  return chunked ? 2U : 3U;
}

/* Whether `resp_len` buffered bytes hold a head of `header_end` bytes and a body of `content_length`; `*total` is
 * then their sum, else it is 0. */
static inline bool femu_fn_rt_length_frame(uint64_t resp_len, uint64_t header_end, uint64_t content_length,
                                           _out uint64_t *total)
  _requires(header_end <= resp_len)
  _ensures(return == (resp_len - header_end >= content_length))
  _ensures((_specint)*total == (return ? (_specint)header_end + (_specint)content_length : 0))
{
  *total = 0U;
  if (resp_len - header_end < content_length) return false;
  *total = header_end + content_length;
  return true;
}

/* Upstream EOF completes only a close-delimited answer whose head was parsed. */
static inline bool femu_fn_rt_eof_completes(uint64_t resp_len, bool headers_parsed, bool framing_error,
                                            bool has_content_length, bool chunked)
  _ensures(return == (resp_len > 0 && headers_parsed && !framing_error && !has_content_length && !chunked))
{
  return resp_len > 0U && headers_parsed && !framing_error && !has_content_length && !chunked;
}

/* The client connection closes after the answer when it did not ask to keep it, or when the answer is
 * close-delimited. */
static inline bool femu_fn_rt_close_after(bool keep_alive, bool has_content_length, bool chunked, bool no_body)
  _ensures(return == (!keep_alive || (!has_content_length && !chunked && !no_body)))
{
  if (!keep_alive) return true;
  return !has_content_length && !chunked && !no_body;
}

/* A rewritten head can go out first: it was parsed (`header_end` > 0) and lies within the `end` bytes to relay. */
static inline bool femu_fn_rt_head_relayable(uint64_t header_end, uint64_t end)
  _ensures(return == (header_end != 0 && header_end <= end))
{
  return header_end != 0U && header_end <= end;
}

/* The bytes of an answer to relay: its framed length once known, else all that was buffered. */
static inline uint64_t femu_fn_rt_wire_len(uint64_t framed_total, uint64_t resp_len)
  _ensures(return == (framed_total > 0 ? framed_total : resp_len))
{
  return framed_total > 0U ? framed_total : resp_len;
}

/* One step of a streamed answer: 0 drop it (bad framing, past `limit`, or a framed body cut short by the upstream),
 * 1 complete, 2 complete at the upstream's end (close-delimited), 3 relay what arrived and wait. */
static inline uint32_t femu_fn_rt_stream_step(bool scan_ok, uint64_t seen, uint64_t limit, bool complete,
                                              bool upstream_ended, bool framed)
  _ensures(return == (!scan_ok || seen > limit ? 0 :
                      (complete ? 1 : (upstream_ended ? (framed ? 0 : 2) : 3))))
{
  if (!scan_ok || seen > limit) return 0U;
  if (complete) return 1U;
  if (!upstream_ended) return 3U;
  return framed ? 0U : 2U;
}

/* --- Buffers and descriptors --- */

/* Room for `used + add` bytes in a buffer of `cap` (0: none yet, start from `initial`): 0 it fits, 1 grow to `*ncap`
 * (doubling until it fits, at most `limit`), 2 refused because `used + add` passes `limit`. `*ncap` is `cap` unless
 * the answer is 1. */
static inline uint32_t femu_fn_rt_grow_cap(uint64_t used, uint64_t add, uint64_t cap, uint64_t initial, uint64_t limit,
                                           _out uint64_t *ncap)
  _requires(initial > 0)
  _ensures((_specint)used + (_specint)add > (_specint)limit ==> (return == 2 && *ncap == cap))
  _ensures((_specint)used + (_specint)add <= (_specint)limit && (_specint)used + (_specint)add <= (_specint)cap ==>
           (return == 0 && *ncap == cap))
  _ensures((_specint)used + (_specint)add <= (_specint)limit && (_specint)used + (_specint)add > (_specint)cap ==>
           (return == 1 && (_specint)*ncap >= (_specint)used + (_specint)add && *ncap <= limit &&
            (_specint)*ncap == (FEMU_FN_RT_GROW(cap == 0 ? initial : cap, used + add) < (_specint)limit
                                ? FEMU_FN_RT_GROW(cap == 0 ? initial : cap, used + add) : (_specint)limit)))
{
  *ncap = cap;
  if (add > limit || used > limit - add) return 2U;
  uint64_t need = used + add;
  if (need <= cap) return 0U;
  uint64_t c = cap == 0U ? initial : cap;
  _ghost_stmt(FemuFnRtSpec.grow_ge (UInt64.v $(c)) (UInt64.v $(need)));
  while (c < need)
    _invariant(c > 0 && need <= limit && *ncap == cap && (_specint)need == (_specint)used + (_specint)add)
    _invariant((FEMU_FN_RT_GROW(c, need) < (_specint)limit ? FEMU_FN_RT_GROW(c, need) : (_specint)limit) ==
               (FEMU_FN_RT_GROW(cap == 0 ? initial : cap, need) < (_specint)limit
                ? FEMU_FN_RT_GROW(cap == 0 ? initial : cap, need) : (_specint)limit))
    _decreases(need - c)
  {
    if (c > limit - c) {
      _ghost_stmt(FemuFnRtSpec.grow_ge (2 * UInt64.v $(c)) (UInt64.v $(need)));
      c = limit;
    } else {
      c = c + c;
    }
  }
  *ncap = c < limit ? c : limit;
  return 1U;
}

/* The outcome of `write` returning `w` (`eintr`, `eagain`: what `errno` held when `w < 0`): 0 bytes went out,
 * 1 interrupted (try again), 2 it would block (wait until writable), 3 failed. */
static inline uint32_t femu_fn_rt_write_step(int64_t w, bool eintr, bool eagain)
  _ensures(return == (w >= 0 ? 0 : (eintr ? 1 : (eagain ? 2 : 3))))
{
  if (w >= 0) return 0U;
  if (eintr) return 1U;
  return eagain ? 2U : 3U;
}

/* The outcome of `read` returning `r`: 0 bytes came in, 4 end of file, else as `femu_fn_rt_write_step`. */
static inline uint32_t femu_fn_rt_read_step(int64_t r, bool eintr, bool eagain)
  _ensures(return == (r > 0 ? 0 : (r == 0 ? 4 : (eintr ? 1 : (eagain ? 2 : 3)))))
{
  if (r > 0) return 0U;
  if (r == 0) return 4U;
  if (eintr) return 1U;
  return eagain ? 2U : 3U;
}

/* --- Counters, rings, formatted text --- */

/* One more, stopping at the largest value (`v += v != UINT64_MAX`). */
static inline uint64_t femu_fn_rt_sat_inc(uint64_t v)
  _ensures(return == (v == 18446744073709551615 ? v : v + 1))
{
  return v == UINT64_MAX ? v : v + 1U;
}

/* The slot `offset` places after `head` in a ring of `cap` slots. */
static inline uint32_t femu_fn_rt_ring_slot(uint32_t head, uint32_t offset, uint32_t cap)
  _requires(cap > 0)
  _ensures(return < cap)
  _ensures(cap > 0 ==> (_specint)return == ((_specint)head + (_specint)offset) % (_specint)cap)
{
  return (uint32_t)(((uint64_t)head + (uint64_t)offset) % (uint64_t)cap);
}

/* Walking the causal records newest first for `id`: 1 this record is it, 2 the record is older (ids grow, so it
 * is not there), 0 look at the next one. */
static inline uint32_t femu_fn_rt_causal_probe(uint64_t entry_id, uint64_t id)
  _ensures(return == (entry_id == id ? 1 : (entry_id < id ? 2 : 0)))
{
  if (entry_id == id) return 1U;
  return entry_id < id ? 2U : 0U;
}

/* `snprintf` returning `n` into `room` bytes wrote all of its text. */
static inline bool femu_fn_rt_printed(int64_t n, uint64_t room)
  _ensures(return == (n >= 0 && (_specint)n < (_specint)room))
{
  return n >= 0 && (uint64_t)n < room;
}

/* How many bytes of a text `snprintf` returned `n` for are in a buffer of `cap` bytes: none on an error, the text
 * when it fit, else all but the terminating NUL. */
static inline uint64_t femu_fn_rt_printed_len(int64_t n, uint64_t cap)
  _requires(cap > 0)
  _ensures((_specint)return == (n <= 0 ? 0 : ((_specint)n < (_specint)cap ? (_specint)n : (_specint)cap - 1)))
{
  if (n <= 0) return 0U;
  return (uint64_t)n < cap ? (uint64_t)n : cap - 1U;
}

/* Removing element `i` of `count` by moving the last one into its place: `*last` is the new count, and the answer
 * says whether an element moves (it does unless `i` was the last). */
static inline bool femu_fn_rt_swap_remove(uint32_t i, uint32_t count, _out uint32_t *last)
  _requires(i < count)
  _ensures(*last + 1 == count)
  _ensures(return == (i + 1 != count))
{
  *last = count - 1U;
  return i != count - 1U;
}

/* How a byte is written inside a JSON string: 0 as itself, the letter after a backslash for `"`, `\`, BS, FF, LF,
 * CR and TAB, or 117 (`u`, as `\u00XX`) for any other byte below 0x20. */
static inline uint32_t femu_fn_rt_json_escape(uint8_t c)
  _ensures(return == (c == 34 ? 34 : (c == 92 ? 92 : (c == 8 ? 98 : (c == 12 ? 102 : (c == 10 ? 110 :
                      (c == 13 ? 114 : (c == 9 ? 116 : (c < 32 ? 117 : 0)))))))))
{
  if (c == 34U || c == 92U) return c;
  if (c == 8U) return 98U;
  if (c == 12U) return 102U;
  if (c == 10U) return 110U;
  if (c == 13U) return 114U;
  if (c == 9U) return 116U;
  return c < 32U ? 117U : 0U;
}

/* The first byte from `lo` before `hi` that a diagnostic shows as `\xNN` (below 0x20, or DEL), or `hi`. */
static inline size_t femu_fn_rt_diag_end(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> (s[return] < 32 || s[return] == 127))
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> (s[j] >= 32 && s[j] != 127)))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> (s[j] >= 32 && s[j] != 127)))
    _decreases(hi - i)
  {
    if (s[i] < 32U || s[i] == 127U) return i;
    i++;
  }
  return i;
}

/* The end of the bytes from `lo` to `hi` without the bytes `c` that close them. */
static inline size_t femu_fn_rt_trim_byte(_array const uint8_t *s, size_t lo, size_t hi, uint8_t c)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return > lo ==> s[return - 1] != c)
  _ensures(_forall(size_t j, (return <= j && j < hi) ==> s[j] == c))
{
  size_t e = hi;
  while (e > lo)
    _invariant(lo <= e && e <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (e <= j && j < hi) ==> s[j] == c))
    _decreases(e)
  {
    if (s[e - 1U] != c) return e;
    e--;
  }
  return e;
}

/* The digits of a fraction an RFC 3339 text keeps after zeros were trimmed down to `t` digits (at least six when
 * there were six): six digits ending in `000` keep three, and three zeros keep none. */
static inline size_t femu_fn_rt_frac_cut(_array const uint8_t *f, size_t n, size_t t)
  _requires(t <= n && n <= f._length)
  _ensures(return == ((t == 6 && f[3] == 48 && f[4] == 48 && f[5] == 48)
                      ? ((f[0] == 48 && f[1] == 48 && f[2] == 48) ? 0 : 3)
                      : ((t == 3 && f[0] == 48 && f[1] == 48 && f[2] == 48) ? 0 : t)))
{
  (void)n;
  size_t r = t;
  if (t == 6U && f[3] == 48U && f[4] == 48U && f[5] == 48U) r = 3U;
  if (r == 3U && f[0] == 48U && f[1] == 48U && f[2] == 48U) return 0U;
  return r;
}

/* Digit `k` of a fraction of `n` digits, or `0` past its end. */
static inline uint8_t femu_fn_rt_frac_digit(_array const uint8_t *f, size_t n, size_t k)
  _requires(n <= f._length)
  _ensures(return == (k < n ? f[k] : 48))
{
  return k < n ? f[k] : 48U;
}

/* --- Worker supervision --- */

/* Answering the clients of every proxy slot when the runtime aborts them: 1 a `502` (the worker died) or 2 a `500`,
 * plus 4 when the connection is kept and 8 when the client is resumed (neither while closing down). */
static inline uint32_t femu_fn_rt_abort_plan(bool closing, bool keep_alive, bool worker_died)
  _ensures(return == (worker_died ? 1 : 2) + (!closing && keep_alive ? 4 : 0) + (!closing ? 8 : 0))
{
  uint32_t plan = worker_died ? 1U : 2U;
  if (!closing) {
    plan += 8U;
    if (keep_alive) plan += 4U;
  }
  return plan;
}

/* The process group to signal for a worker: its own group when it has one, else its process id. */
static inline int32_t femu_fn_rt_worker_group(int32_t pid, int32_t pgid)
  _ensures(return == (pgid > 1 ? pgid : pid))
{
  return pgid > 1 ? pgid : pid;
}

/* A process or group id that may be signalled: 0 and 1 (and negatives) never are. */
static inline bool femu_fn_rt_pid_live(int32_t id)
  _ensures(return == (id > 1))
{
  return id > 1;
}

/* A retired Python generation is drained once no lease holds it, unless it is none (0) or the current one, or no
 * worker has said hello. */
static inline bool femu_fn_rt_drain_due(uint64_t generation, uint64_t current, bool hello_received)
  _ensures(return == (generation != 0 && generation != current && hello_received))
{
  return generation != 0U && generation != current && hello_received;
}

/* A configured manifest against the discovered one for one function (`a_kind`; the discovered one present or not):
 * 1 refused as it changes the HTTP classification, 2 refused as a callable's App Check options differ, 3 both are
 * callables and agree (the consumed flag merges), 0 agreed. */
static inline uint32_t femu_fn_rt_manifest_class(bool appcheck, uint32_t a_kind, bool b_present, uint32_t b_kind,
                                                 bool options_differ)
  _ensures(return == ((((a_kind != 1 && b_present && b_kind == 1)) ||
                       (appcheck && (a_kind == 1) != (b_present && b_kind == 1)) ||
                       (appcheck && a_kind == 0 && (!b_present || b_kind != 0))) ? 1 :
                      ((a_kind == 1 && b_present && b_kind == 1) ? ((appcheck && options_differ) ? 2 : 3) : 0)))
{
  bool configured_callable = a_kind == 1U;
  bool discovered_callable = b_present && b_kind == 1U;
  if (!configured_callable && discovered_callable) return 1U;
  if (appcheck && configured_callable != discovered_callable) return 1U;
  if (appcheck && a_kind == 0U && (!b_present || b_kind != 0U)) return 1U;
  if (!configured_callable || !discovered_callable) return 0U;
  return appcheck && options_differ ? 2U : 3U;
}

/* The function `auth.blockingFunctions` names for an event, by how many functions carry the name: 1 none, 2 more
 * than one, 3 it does not handle that blocking event, 4 it is in another region than the one asked for, 0 chosen. */
static inline uint32_t femu_fn_rt_blocking_choice(uint32_t matches, bool handles_event, bool region_wanted,
                                                  bool region_same)
  _ensures(return == (matches == 0 ? 1 : (matches > 1 ? 2 : (!handles_event ? 3 :
                      (region_wanted && !region_same ? 4 : 0)))))
{
  if (matches == 0U) return 1U;
  if (matches > 1U) return 2U;
  if (!handles_event) return 3U;
  return region_wanted && !region_same ? 4U : 0U;
}

/* A configured Blocking Auth hook matches the discovered one: same name, region, event and forwarded tokens. */
static inline bool femu_fn_rt_blocking_same(bool name_same, bool region_same, uint32_t event, uint32_t other_event,
                                            bool id_token, bool other_id_token, bool access_token,
                                            bool other_access_token, bool refresh_token, bool other_refresh_token)
  _ensures(return == (name_same && region_same && event == other_event && id_token == other_id_token &&
                      access_token == other_access_token && refresh_token == other_refresh_token))
{
  if (!name_same || !region_same || event != other_event) return false;
  return id_token == other_id_token && access_token == other_access_token && refresh_token == other_refresh_token;
}

/* `--events-max-attempts` (when not 0) replaces the attempts of every retried function except scheduled ones. */
static inline bool femu_fn_rt_attempts_override(uint32_t max_attempts, bool retry_enabled, uint32_t kind)
  _ensures(return == (max_attempts > 0 && retry_enabled && kind != 7))
{
  return max_attempts > 0U && retry_enabled && kind != 7U;
}

static inline uint32_t femu_fn_timeout_override_ms(uint32_t base_ms, uint32_t override_ms)
  _ensures(return == (override_ms != 0 ? override_ms : base_ms))
{
  return override_ms != 0U ? override_ms : base_ms;
}

/* Validate the whole digit run even when its value exceeds machine precision. */
static inline uint32_t femu_fn_rt_timeout_digits(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return <= 3600000)
  _ensures((lo == hi || !_forall(size_t j, (lo <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j]))) ==> return == 0)
  _ensures((lo < hi && _forall(size_t j, (lo <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j]))) ==>
           return == (FEMU_SVC_DECIMAL(s, lo, hi) > 3600 ? 3600000 : FEMU_SVC_DECIMAL(s, lo, hi) * 1000))
{
  if (lo == hi) return 0U;
  uint64_t seconds = 0U;
  if (femu_svc_decimal_bounded(s, lo, hi, 3600U, &seconds)) return (uint32_t)seconds * 1000U;
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_SVC_DIGIT(s[j])))
    _decreases(hi - i)
  {
    if (s[i] < 48U || s[i] > 57U) return 0U;
    i++;
  }
  return 3600000U;
}

#define FEMU_FN_TIMEOUT_WS(c) ((c) == 32U || (c) == 9U || (c) == 13U || (c) == 10U)
#define FEMU_FN_TIMEOUT_SUFFIX(c) ((c) == 115U || (c) == 83U)
#define FEMU_FN_TIMEOUT_VALID(s, a, b) \
  ((a) < (b) && _forall(size_t j, ((a) <= j && j < (b)) ==> FEMU_SVC_DIGIT(s[j])))
#define FEMU_FN_TIMEOUT_RESULT(s, a, b, r) \
  ((!FEMU_FN_TIMEOUT_VALID(s, a, b) ==> (r) == 0) && (FEMU_FN_TIMEOUT_VALID(s, a, b) ==> \
   (r) == (FEMU_SVC_DECIMAL(s, a, b) > 3600 ? 3600000 : FEMU_SVC_DECIMAL(s, a, b) * 1000)))
/* Report the trimmed interval before removing the optional suffix. */
static inline uint32_t femu_fn_rt_emulator_timeout_ms(_array const uint8_t *s, size_t len, _out size_t *start, _out size_t *end)
  _requires(len <= s._length)
  _ensures(return <= 3600000)
  _ensures(*start <= *end && *end <= len)
  _ensures(_forall(size_t x, x < *start ==> FEMU_FN_TIMEOUT_WS(s[x])))
  _ensures(_forall(size_t y, (*end <= y && y < len) ==> FEMU_FN_TIMEOUT_WS(s[y])))
  _ensures(*start < *end ==> (!FEMU_FN_TIMEOUT_WS(s[*start]) && !FEMU_FN_TIMEOUT_WS(s[*end - 1])))
  _ensures((*start < *end && FEMU_FN_TIMEOUT_SUFFIX(s[*end - 1])) ==> FEMU_FN_TIMEOUT_RESULT(s, *start, *end - 1, return))
  _ensures(!(*start < *end && FEMU_FN_TIMEOUT_SUFFIX(s[*end - 1])) ==> FEMU_FN_TIMEOUT_RESULT(s, *start, *end, return))
{
  size_t lo = 0U;
  size_t hi = len;
  while (lo < hi && FEMU_FN_TIMEOUT_WS(s[lo]))
    _invariant(lo <= hi && hi == len && len <= s._length)
    _invariant(_forall(size_t x, x < lo ==> FEMU_FN_TIMEOUT_WS(s[x])))
    _decreases(hi - lo)
  {
    lo++;
  }
  while (lo < hi && FEMU_FN_TIMEOUT_WS(s[hi - 1U]))
    _invariant(lo <= hi && hi <= len && len <= s._length)
    _invariant(_forall(size_t x, x < lo ==> FEMU_FN_TIMEOUT_WS(s[x])))
    _invariant(lo < len ==> !FEMU_FN_TIMEOUT_WS(s[lo]))
    _invariant(_forall(size_t y, (hi <= y && y < len) ==> FEMU_FN_TIMEOUT_WS(s[y])))
    _decreases(hi - lo)
  {
    hi--;
  }
  *start = lo;
  *end = hi;
  if (lo < hi && FEMU_FN_TIMEOUT_SUFFIX(s[hi - 1U])) return femu_fn_rt_timeout_digits(s, lo, hi - 1U);
  return femu_fn_rt_timeout_digits(s, lo, hi);
}
#undef FEMU_FN_TIMEOUT_VALID
#undef FEMU_FN_TIMEOUT_RESULT
#undef FEMU_FN_TIMEOUT_SUFFIX
#undef FEMU_FN_TIMEOUT_WS

/* Canonical positive uint32 seconds converted to milliseconds. */
static inline uint32_t femu_fn_rt_discovery_ms(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= 600000)
  _ensures((len > 0 && s[0] != 48 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
            FEMU_SVC_DECIMAL(s, 0, len) <= 4294967295U) ==>
           return == (FEMU_SVC_DECIMAL(s, 0, len) > 600 ? 600000 : FEMU_SVC_DECIMAL(s, 0, len) * 1000))
  _ensures((len == 0 || s[0] == 48 || !(_forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
            FEMU_SVC_DECIMAL(s, 0, len) <= 4294967295U)) ==> return == 0)
{
  uint64_t secs = 0U;
  if (len == 0U || s[0] == 48U) return 0U;
  if (!femu_svc_decimal_bounded(s, 0U, len, 4294967295U, &secs)) return 0U;
  return secs > 600U ? 600000U : (uint32_t)secs * 1000U;
}

/* Preserve the daemon default and let an explicit supervisor timeout report first. */
static inline uint32_t femu_fn_rt_outer_startup_ms(uint32_t ms, bool supervised)
  _requires(ms <= 600000)
  _ensures(return == (ms == 0 ? 60000 : (supervised ? ms + 5000 : ms)))
  _ensures(return <= 605000)
{
  if (ms == 0U) return 60000U;
  return supervised ? ms + 5000U : ms;
}

/* Allow sequential isolated workers while bounding repeated progress reports. */
static inline uint64_t femu_fn_rt_startup_ms(uint64_t ms, uint64_t elapsed)
  _requires(ms <= 605000)
  _ensures(return == (elapsed >= 15 * ms ? 16 * ms : elapsed + ms))
{
  if (elapsed >= 15ULL * ms) return 16ULL * ms;
  return elapsed + ms;
}

/* The runner's report of callable App Check support when App Check is served (`served`): 0 nothing to refuse,
 * 1 refused as unreported, 2 refused as unreadable, 3 look for callables whose options were undetermined. A Python
 * runner reports nothing and goes on to 3. */
static inline uint32_t femu_fn_rt_appcheck_report(bool served, bool python, bool reported, bool read_ok)
  _ensures(return == (!served ? 0 : (python ? 3 : (!reported ? 1 : (!read_ok ? 2 : 3)))))
{
  if (!served) return 0U;
  if (python) return 3U;
  if (!reported) return 1U;
  return read_ok ? 3U : 2U;
}

/* How an attempt is named: 0 `task-<seq>-<attempt>`, 1 the invocation id of a first attempt, 2
 * `inv-<epoch>-<seq>-a<attempt>`. */
static inline uint32_t femu_fn_rt_attempt_form(bool task, uint32_t attempt)
  _ensures(return == (task ? 0 : (attempt == 1 ? 1 : 2)))
{
  if (task) return 0U;
  return attempt == 1U ? 1U : 2U;
}

/* The outcome the console shows for an attempt: 0 `http <status>` (a task that got an answer), 1 `ok`, 2
 * `timeout`, 3 `failed: <reason>`. */
static inline uint32_t femu_fn_rt_outcome_form(bool task, bool has_response, bool ok, bool timed_out)
  _ensures(return == ((task && has_response) ? 0 : (ok ? 1 : (timed_out ? 2 : 3))))
{
  if (task && has_response) return 0U;
  if (ok) return 1U;
  return timed_out ? 2U : 3U;
}

/* What follows a settled attempt, as a sum of steps: 1 note the causal transition, 2 record it in the history, 4 as
 * a dead letter too, 8 work out the task's retry schedule, 16 admit pending Auth events, 32 advance due schedules.
 * `terminal`: the record left the outbox; `retry_waiting`: it stayed and waits to retry. */
static inline uint32_t femu_fn_rt_settle_plan(bool settled, bool causal, bool has_event, bool ok, bool task,
                                              bool terminal, bool observe, bool retry_waiting, bool sweep,
                                              bool backlog, bool completing)
  _ensures(return == (settled ? ((causal ? 1 : 0) + (has_event ? 2 : 0) + (has_event && !ok && !task && terminal ? 4 : 0) +
                                 (observe && !terminal && retry_waiting ? 8 : 0) + (terminal ? 16 : 0) +
                                 (sweep && backlog && completing ? 32 : 0)) : 0))
{
  if (!settled) return 0U;
  uint32_t plan = 0U;
  if (causal) plan += 1U;
  if (has_event) {
    plan += 2U;
    if (!ok && !task && terminal) plan += 4U;
  }
  if (observe && !terminal && retry_waiting) plan += 8U;
  if (terminal) plan += 16U;
  if (sweep && backlog && completing) plan += 32U;
  return plan;
}

/* Milliseconds from `now` until `due`, 0 once it is due. */
static inline uint64_t femu_fn_rt_delay_until(uint64_t due, uint64_t now)
  _ensures(return == (due > now ? due - now : 0))
{
  return due > now ? due - now : 0U;
}

/* The signature a worker loads a function with: 0 `http` (HTTPS, callable, Blocking Auth, Tasks, and v2 schedules),
 * 1 `event` (first generation), 2 `cloudevent`. Kinds are femu_fn_trigger_kind_t. */
static inline uint32_t femu_fn_rt_signature(uint32_t kind, uint32_t generation)
  _ensures(return == ((kind == 0 || kind == 1 || kind == 5 || kind == 8 || (kind == 7 && generation != 1)) ? 0 :
                      (generation == 1 ? 1 : 2)))
{
  if (kind == 0U || kind == 1U || kind == 5U || kind == 8U) return 0U;
  if (kind == 7U && generation != 1U) return 0U;
  return generation == 1U ? 1U : 2U;
}

/* A source index a worker reported for a function: an integer naming one of `count` sources. */
static inline bool femu_fn_rt_owner_index(bool is_int, int64_t v, uint64_t count)
  _ensures(return == (is_int && v >= 0 && (_specint)v < (_specint)count))
{
  return is_int && v >= 0 && (uint64_t)v < count;
}

#define FEMU_FN_RT_PY_PREFIX(s) \
  (s[0] == 102 && s[1] == 105 && s[2] == 114 && s[3] == 101 && s[4] == 101 && s[5] == 109 && s[6] == 117 && \
   s[7] == 45 && s[8] == 112 && s[9] == 121 && s[10] == 116 && s[11] == 104 && s[12] == 111 && s[13] == 110 && \
   s[14] == 45)

/* A Python snapshot directory name the daemon reads dotenv from: 16 to 128 bytes, `fireemu-python-` first, and no
 * `/` or NUL, so it stays one entry inside the sandbox. */
static inline bool femu_fn_rt_snapshot_name_ok(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 16 && n <= 128 && FEMU_FN_RT_PY_PREFIX(s) &&
                      _forall(size_t j, j < n ==> (s[j] != 47 && s[j] != 0))))
{
  if (n < 16U || n > 128U) return false;
  if (!FEMU_FN_RT_PY_PREFIX(s)) return false;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length && n >= 16)
    _invariant(_forall(size_t j, j < i ==> (s[j] != 47 && s[j] != 0)))
  {
    if (s[i] == 47U || s[i] == 0U) return false;
  }
  return true;
}

/* A port a Python worker reported: an integer from 0 to 65535. */
static inline bool femu_fn_rt_port_value(bool is_int, int64_t v)
  _ensures(return == (is_int && v >= 0 && v <= 65535))
{
  return is_int && v >= 0 && v <= 65535;
}

/* A `python:activated` frame: 0 ignored (nothing pending, or not the next generation), 1 the activation failed,
 * 2 activate the pending manifest. */
static inline uint32_t femu_fn_rt_activation(bool pending, bool gen_is_int, int64_t generation, uint64_t current,
                                             bool ok)
  _ensures(return == ((!pending || !gen_is_int || generation <= 0 || (_specint)generation != (_specint)current + 1)
                      ? 0 : (ok ? 2 : 1)))
{
  if (!pending || !gen_is_int || generation <= 0) return 0U;
  if (current == UINT64_MAX || (uint64_t)generation != current + 1U) return 0U;
  return ok ? 2U : 1U;
}

static inline bool femu_fn_rt_resume(bool paused, uint64_t now, uint64_t start, bool edited)
  _ensures(return == (paused && (edited || now < start || (_specint)now >= (_specint)start + 30000)))
{
  return paused && (edited || now < start || now - start >= 30000U);
}

/* Restarting a dead worker: crashes are counted in a 30 s window that starts again when `now` left it (or the
 * clock went back). False (halt) after five in the window; otherwise this restart is counted. */
static inline bool femu_fn_rt_restart_plan(uint64_t now, uint64_t window_start, uint32_t restarts,
                                           _out uint64_t *new_start, _out uint32_t *new_restarts)
  _ensures(*new_start == ((now < window_start || now - window_start >= 30000) ? now : window_start))
  _ensures(return == (((now < window_start || now - window_start >= 30000) ? 0 : restarts) < 5))
  _ensures(*new_restarts == (((now < window_start || now - window_start >= 30000) ? 0 : restarts) +
                             (return ? 1 : 0)))
{
  uint32_t count = restarts;
  *new_start = window_start;
  if (now < window_start || now - window_start >= 30000U) {
    *new_start = now;
    count = 0U;
  }
  *new_restarts = count;
  if (count >= 5U) return false;
  *new_restarts = count + 1U;
  return true;
}

/* A byte of the worker's stderr: 0 a LF ends the line, 1 keep it (the line has room for it and its NUL), 2 drop
 * it (a CR, or the line is full). */
static inline size_t femu_fn_rt_tail_keep(size_t used, size_t incoming, size_t cap)
  _requires(used <= cap && incoming <= cap)
  _ensures(return <= used && return <= cap - incoming)
  _ensures(return == used || return == cap - incoming)
{
  return used < cap - incoming ? used : cap - incoming;
}

static inline uint32_t femu_fn_rt_stderr_byte(uint8_t c, uint64_t len, uint64_t cap)
  _ensures(return == (c == 10 ? 0 : ((c != 13 && (_specint)len + 1 < (_specint)cap) ? 1 : 2)))
{
  if (c == 10U) return 0U;
  if (c != 13U && len < cap && cap - len > 1U) return 1U;
  return 2U;
}

/* Waiting for a worker's hello goes on while nothing stopped it and time is left. */
static inline bool femu_fn_rt_hello_wait(bool stopping, bool hello, bool failed, bool before_deadline)
  _ensures(return == (!stopping && !hello && !failed && before_deadline))
{
  return !stopping && !hello && !failed && before_deadline;
}

/* Why no hello came: 0 a stop was requested, 1 the worker's own startup error, 2 the wait timed out. */
static inline uint32_t femu_fn_rt_hello_failure(bool stopping, bool has_startup_error)
  _ensures(return == (stopping ? 0 : (has_startup_error ? 1 : 2)))
{
  if (stopping) return 0U;
  return has_startup_error ? 1U : 2U;
}

/* One step of the merge of two sorted field lists for an update mask (`cmp` compares the keys when both lists have
 * one; `same`: their values are equal): 0 skip both (unchanged), 1 the before key changed (advance it), 2 the after
 * key changed (advance it), 3 the key is in both and changed (advance both). */
static inline uint32_t femu_fn_rt_mask_step(bool before_left, bool after_left, int32_t cmp, bool same)
  _requires(before_left || after_left)
  _ensures(return == (!before_left ? 2 : (!after_left ? 1 : (cmp < 0 ? 1 : (cmp > 0 ? 2 : (same ? 0 : 3))))))
{
  if (!before_left) return 2U;
  if (!after_left) return 1U;
  if (cmp < 0) return 1U;
  if (cmp > 0) return 2U;
  return same ? 0U : 3U;
}

/* `a + b` items of `unit` bytes fit in `limit` bytes. */
static inline bool femu_fn_rt_items_fit(uint64_t a, uint64_t b, uint64_t unit, uint64_t limit)
  _requires(unit > 0)
  _ensures(return == (((_specint)a + (_specint)b) * (_specint)unit <= (_specint)limit))
{
  if (a > limit || b > limit - a) return false;
  return a + b <= limit / unit;
}

/* A frame goes to the worker only while its stdin is open, and only with 1 to `max` bytes. */
static inline bool femu_fn_rt_frame_admits(bool stdin_open, uint64_t len, uint64_t max)
  _ensures(return == (stdin_open && len > 0 && len <= max))
{
  return stdin_open && len > 0U && len <= max;
}

/* A fault-injected copy was staged: the outbox accepted it and the batch grew. */
static inline bool femu_fn_rt_copy_staged(bool added, uint32_t before, uint32_t after)
  _ensures(return == (added && before != after))
{
  return added && before != after;
}

/* `s` begins with the `m` bytes of `p`. */
static inline bool femu_fn_rt_has_prefix(_array const uint8_t *s, size_t n, _array const uint8_t *p, size_t m)
  _requires(n <= s._length && m <= p._length)
  _ensures(return == (m <= n && _forall(size_t j, j < m ==> s[j] == p[j])))
{
  if (m > n) return false;
  for (size_t i = 0U; i < m; i++)
    _invariant(i <= m && m <= n && n <= s._length && m <= p._length)
    _invariant(_forall(size_t j, j < i ==> s[j] == p[j]))
  {
    if (s[i] != p[i]) return false;
  }
  return true;
}

/* A trigger key names its source generation for every function except HTTPS, callable and Tasks ones. */
static inline bool femu_fn_rt_key_has_generation(uint32_t kind)
  _ensures(return == (kind != 0 && kind != 1 && kind != 8))
{
  return kind != 0U && kind != 1U && kind != 8U;
}

/* A parsed JSON value's kind is `want` (femu_json_kind_t; `kind` 255 stands for a missing value). */
static inline bool femu_fn_rt_kind_is(uint32_t kind, uint32_t want)
  _ensures(return == (kind == want))
{
  return kind == want;
}

/* --- Scheduling and dispatch --- */

/* Halves the window (`from`, `to`] of a search: false once it holds at most one instant, else `*mid` is the instant
 * halfway, rounded down. */
static inline bool femu_fn_rt_bisect(int64_t from, int64_t to, _out int64_t *mid)
  _ensures(return == ((_specint)to - (_specint)from > 1))
  _ensures(return ==> (2 * (_specint)*mid <= (_specint)from + (_specint)to &&
                       (_specint)from + (_specint)to < 2 * (_specint)*mid + 2))
  _ensures(!return ==> *mid == from)
{
  *mid = from;
  if (from >= to || from + 1 == to) return false;
  if (from >= 0 || to < 0) {
    *mid = from + (to - from) / 2;
    return true;
  }
  int64_t sum = from + to;
  if (sum >= 0) {
    *mid = sum / 2;
  } else {
    *mid = -((-(sum + 1)) / 2) - 1;
  }
  return true;
}

/* A schedule whose next run may be due: a schedule function with a cursor that the clock passed. */
static inline bool femu_fn_rt_cursor_passed(uint32_t kind, bool has_cursor, int64_t now, int64_t cursor)
  _ensures(return == (kind == 7 && has_cursor && now > cursor))
{
  return kind == 7U && has_cursor && now > cursor;
}

/* An outbox record keeps its handler busy: any record, or only a running one (state 2). */
static inline bool femu_fn_rt_counts_busy(bool running_only, uint32_t state)
  _ensures(return == (!running_only || state == 2))
{
  return !running_only || state == 2U;
}

/* The overlap rule in force (femu_scheduler_overlap_t): the configured one, else skip-in-flight (5) for the strict
 * profile and allow (1) for the emulator one. */
static inline uint32_t femu_fn_rt_overlap_mode(uint32_t configured, bool strict)
  _ensures(return == (configured != 0 ? configured : (strict ? 5 : 1)))
{
  if (configured != 0U) return configured;
  return strict ? 5U : 1U;
}

/* A due run under an overlap rule while its handler may be busy: 0 it goes on, 1 skipped, 2 refused and counted. */
static inline uint32_t femu_fn_rt_overlap_refusal(uint32_t overlap, bool busy)
  _ensures(return == ((busy && overlap == 2) ? 1 : ((busy && overlap == 4) ? 2 : 0)))
{
  if (!busy) return 0U;
  if (overlap == 2U) return 1U;
  return overlap == 4U ? 2U : 0U;
}

/* Which capacity decides whether a record is dispatched: 0 none, it is refused (the workers are all busy, or no late
 * slot is free for it), 1 the schedule's own parallel capacity, 2 the ordinary queue's capacity, 3 the task queue. */
static inline uint32_t femu_fn_rt_dispatch_gate(uint32_t running, uint32_t max_running, bool task, uint32_t late,
                                                uint32_t late_cap, bool parallel_schedule, bool ordinary_running)
  _ensures(return == (running >= max_running ? 0 : (task ? 3 : (late >= late_cap ? 0 :
                      (parallel_schedule ? 1 : (ordinary_running ? 0 : 2))))))
{
  if (running >= max_running) return 0U;
  if (task) return 3U;
  if (late >= late_cap) return 0U;
  if (parallel_schedule) return 1U;
  return ordinary_running ? 0U : 2U;
}

/* A task takes a worker: a retry keeps the queue slot it has, a first attempt needs a free worker slot and a free
 * slot of its queue. */
static inline bool femu_fn_rt_task_slot(uint32_t attempt, uint32_t allocated_total, uint32_t max_running,
                                        uint32_t allocated, uint32_t max_concurrent)
  _ensures(return == (attempt != 0 || (allocated_total < max_running && allocated < max_concurrent)))
{
  if (attempt != 0U) return true;
  return allocated_total < max_running && allocated < max_concurrent;
}

/* How far queue `index` is after queue `next` when the `count` queues take turns. */
static inline uint32_t femu_fn_rt_turn_distance(uint32_t index, uint32_t next, uint32_t count)
  _requires(index < count && next < count)
  _ensures(return < count)
  _ensures((_specint)return == (index >= next ? (_specint)index - (_specint)next
                                             : (_specint)index + (_specint)count - (_specint)next))
{
  if (index >= next) return index - next;
  return count - (next - index);
}

/* A task that waits for its first attempt. */
static inline bool femu_fn_rt_task_waiting(bool task, uint32_t state, uint32_t attempt)
  _ensures(return == (task && state == 0 && attempt == 0))
{
  return task && state == 0U && attempt == 0U;
}

/* What an active record takes from the dispatcher: 1 the ordinary queue runs, 2 it has a pending record, 3 a slot of
 * a task queue, 0 nothing. */
static inline uint32_t femu_fn_rt_capacity_use(bool task, uint32_t state, uint32_t attempt, uint32_t queue,
                                               uint32_t queues)
  _ensures(return == (task ? ((attempt != 0 && queue < queues) ? 3 : 0) : (state == 2 ? 1 : (state == 0 ? 2 : 0))))
{
  if (task) return attempt != 0U && queue < queues ? 3U : 0U;
  if (state == 2U) return 1U;
  return state == 0U ? 2U : 0U;
}

/* A running attempt whose watchdog is past. */
static inline bool femu_fn_rt_attempt_expired(uint32_t state, uint64_t watchdog, uint64_t now)
  _ensures(return == (state == 2 && watchdog <= now))
{
  return state == 2U && watchdog <= now;
}

/* A running attempt held by a delayed fault that is now due. */
static inline bool femu_fn_rt_fault_due(uint32_t state, uint64_t due, uint64_t now)
  _ensures(return == (state == 2 && due != 0 && due <= now))
{
  return state == 2U && due != 0U && due <= now;
}

/* A proxy slot at a tick: 1 the caller of a stream went away, 2 its deadline passed, 0 it waits (or is free). */
static inline uint32_t femu_fn_rt_proxy_tick(bool active, bool stream, bool caller_gone, uint64_t now,
                                             uint64_t deadline)
  _ensures(return == (!active ? 0 : ((stream && caller_gone) ? 1 : (now >= deadline ? 2 : 0))))
{
  if (!active) return 0U;
  if (stream && caller_gone) return 1U;
  return now >= deadline ? 2U : 0U;
}

/* Which of the worker's three pipes an event is for: 1 stdout, 2 stderr, 3 stdin, 0 none of them. */
static inline uint32_t femu_fn_rt_pipe_tag(bool out, bool err, bool in)
  _ensures(return == (out ? 1 : (err ? 2 : (in ? 3 : 0))))
{
  if (out) return 1U;
  if (err) return 2U;
  return in ? 3U : 0U;
}

/* How long a blocking Auth call may wait: the function's own timeout, unless the strict profile's `limit` comes
 * first (a timeout of 0 is none). `*own_first`: the function's own timeout decides. */
static inline uint64_t femu_fn_rt_blocking_wait(uint32_t timeout, bool strict, uint64_t limit, _out bool *own_first)
  _ensures(*own_first == (!strict || (timeout > 0 && timeout <= limit)))
  _ensures(return == (*own_first ? timeout : limit))
{
  *own_first = !strict || (timeout > 0U && timeout <= limit);
  return *own_first ? timeout : limit;
}

/* --- Stored events --- */

/* One step of a merge of two sorted lists (`cmp` compares their heads when both have one): 1 the left head comes
 * first, 2 the right one, 3 they are the same key. */
static inline uint32_t femu_fn_rt_merge_side(bool left, bool right, int32_t cmp)
  _requires(left || right)
  _ensures(return == (!left ? 2 : (!right ? 1 : (cmp < 0 ? 1 : (cmp > 0 ? 2 : 3)))))
{
  if (!left) return 2U;
  if (!right) return 1U;
  if (cmp < 0) return 1U;
  return cmp > 0 ? 2U : 3U;
}

/* `s` is longer than `p` and ends with it. */
static inline bool femu_fn_rt_ends_after(_array const uint8_t *s, size_t n, _array const uint8_t *p, size_t m)
  _requires(n <= s._length && m <= p._length)
  _ensures(return == (m < n && _forall(size_t j, j < m ==> s[n - m + j] == p[j])))
{
  if (m >= n) return false;
  for (size_t i = 0U; i < m; i++)
    _invariant(i <= m && m < n && n <= s._length && m <= p._length)
    _invariant(_forall(size_t j, j < i ==> s[n - m + j] == p[j]))
  {
    if (s[n - m + i] != p[i]) return false;
  }
  return true;
}

/* A Realtime Database trigger the emulator serves: a second-generation one only in the default region. */
static inline bool femu_fn_rt_database_served(uint32_t kind, uint32_t generation, bool default_region)
  _ensures(return == (kind == 12 && (generation != 2 || default_region)))
{
  return kind == 12U && (generation != 2U || default_region);
}

/* `count` deliveries of `bytes` bytes each fit in `limit` bytes. */
static inline bool femu_fn_rt_deliveries_fit(uint64_t bytes, uint32_t count, uint64_t limit)
  _ensures(return == (count > 0 && (_specint)bytes * (_specint)count <= (_specint)limit))
{
  if (count == 0U) return false;
  return bytes <= limit / (uint64_t)count;
}

/* An Auth event the outbox has no room for: 1 dropped as it can never fit, 2 dropped as the backlog is full, 0
 * held. */
static inline uint32_t femu_fn_rt_hold_event(bool fits, uint32_t held, uint32_t cap)
  _ensures(return == (!fits ? 1 : (held == cap ? 2 : 0)))
{
  if (!fits) return 1U;
  return held == cap ? 2U : 0U;
}

/* The instant a Storage event carries: 0 the object's creation (finalized), 1 its deletion (archived, when known),
 * 2 the instant the change was admitted. */
static inline uint32_t femu_fn_rt_storage_instant(uint32_t kind, bool has_deleted)
  _ensures(return == (kind == 0 ? 0 : ((kind == 3 && has_deleted) ? 1 : 2)))
{
  if (kind == 0U) return 0U;
  return kind == 3U && has_deleted ? 1U : 2U;
}

/* An Eventarc event type the emulator can deliver: 1 to 256 letters, digits, `.`, `_` or `-`. */
static inline bool femu_fn_rt_event_type_ok(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && n <= 256 && _forall(size_t j, j < n ==>
                      ((s[j] >= 65 && s[j] <= 90) || (s[j] >= 97 && s[j] <= 122) || (s[j] >= 48 && s[j] <= 57) ||
                       s[j] == 46 || s[j] == 95 || s[j] == 45))))
{
  if (n == 0U || n > 256U) return false;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==>
                       ((s[j] >= 65 && s[j] <= 90) || (s[j] >= 97 && s[j] <= 122) || (s[j] >= 48 && s[j] <= 57) ||
                        s[j] == 46 || s[j] == 95 || s[j] == 45)))
  {
    uint8_t c = s[i];
    if (!((c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 46U || c == 95U ||
          c == 45U)) return false;
  }
  return true;
}

/* Adds `n` to a byte count: false when the sum has no 64-bit value (`*sum` is then the old total). */
static inline bool femu_fn_rt_add_bytes(uint64_t total, uint64_t n, _out uint64_t *sum)
  _ensures(return == ((_specint)total + (_specint)n <= 18446744073709551615))
  _ensures((_specint)*sum == (return ? (_specint)total + (_specint)n : (_specint)total))
{
  *sum = total;
  if (n > UINT64_MAX - total) return false;
  *sum = total + n;
  return true;
}

/* One more Eventarc record of `add` bytes stays within the outbox's share of records and bytes. */
static inline bool femu_fn_rt_quota_admits(uint64_t records, uint64_t max_records, uint64_t bytes,
                                           uint64_t max_bytes, uint64_t add)
  _ensures(return == (records < max_records && bytes < max_bytes &&
                      (_specint)bytes + (_specint)add <= (_specint)max_bytes))
{
  return records < max_records && bytes < max_bytes && add <= max_bytes - bytes;
}

/* How an Eventarc channel is named in full: 0 the Google channel, 1 as written (it starts with `projects/`), 2 under
 * the session's project. */
static inline uint32_t femu_fn_rt_channel_form(bool google, bool qualified)
  _ensures(return == (google ? 0 : (qualified ? 1 : 2)))
{
  if (google) return 0U;
  return qualified ? 1U : 2U;
}

/* An HTTP function, which the functions port routes by region and name: HTTPS (0) or callable (1). */
static inline bool femu_fn_rt_is_http(uint32_t kind)
  _ensures(return == (kind == 0 || kind == 1))
{
  return kind == 0U || kind == 1U;
}

/* --- Tasks --- */

/* A name kept after its task finished is free again: it was held for `hold` milliseconds (UINT64_MAX holds for
 * ever), and the clock did not go back before the finish. */
static inline bool femu_fn_rt_name_expired(uint64_t now, uint64_t finished, uint64_t hold)
  _ensures(return == (hold != 18446744073709551615 && (_specint)now >= (_specint)finished + (_specint)hold))
{
  if (hold == UINT64_MAX || now < finished) return false;
  return now - finished >= hold;
}

/* How long a finished task's name is held: the configured time, else for ever in the emulator profile, an hour in
 * the exact production one and no time in the strict one. */
static inline uint64_t femu_fn_rt_name_hold(bool configured, uint64_t configured_ms, bool strict, bool exact)
  _ensures(return == (configured ? configured_ms : (!strict ? 18446744073709551615 : (exact ? 3600000 : 0))))
{
  if (configured) return configured_ms;
  if (!strict) return UINT64_MAX;
  return exact ? 3600000U : 0U;
}

/* Retiring a name that is not held: 1 the strict profile (kept a while for lookups), 2 the emulator one (kept for
 * DELETE), 0 a name that is held. */
static inline uint32_t femu_fn_rt_retire_mode(uint64_t hold, bool strict)
  _ensures(return == (hold != 0 ? 0 : (strict ? 1 : 2)))
{
  if (hold != 0U) return 0U;
  return strict ? 1U : 2U;
}

/* The oldest name must go before one of `add` bytes is kept: every slot is taken, or the bytes do not fit. */
static inline bool femu_fn_rt_name_evicts(uint32_t count, uint32_t cap, uint64_t add, uint64_t used, uint64_t limit)
  _ensures(return == (count >= cap || (_specint)used + (_specint)add > (_specint)limit))
{
  if (count >= cap || used > limit) return true;
  return add > limit - used;
}

/* What a settled task adds to its queue's statistics: 0 nothing (it never ran), 1 a completion, 2 a failed one. */
static inline uint32_t femu_fn_rt_task_stat(uint32_t attempt, uint32_t state)
  _ensures(return == (attempt == 0 ? 0 : (state == 4 ? 1 : 2)))
{
  if (attempt == 0U) return 0U;
  return state == 4U ? 1U : 2U;
}

/* The google.rpc.Code of the HTTP status a task's handler answered with. */
static inline uint32_t femu_fn_rt_rpc_code(uint32_t status)
  _ensures(return == ((status >= 200 && status <= 299) ? 0 : (status == 400 ? 3 : (status == 401 ? 16 :
                      (status == 403 ? 7 : (status == 404 ? 5 : (status == 409 ? 6 : (status == 429 ? 8 :
                      (status == 500 ? 13 : (status == 501 ? 12 : (status == 503 ? 14 :
                      (status == 504 ? 4 : 2))))))))))))
{
  if (status >= 200U && status <= 299U) return 0U;
  if (status == 400U) return 3U;
  if (status == 401U) return 16U;
  if (status == 403U) return 7U;
  if (status == 404U) return 5U;
  if (status == 409U) return 6U;
  if (status == 429U) return 8U;
  if (status == 500U) return 13U;
  if (status == 501U) return 12U;
  if (status == 503U) return 14U;
  return status == 504U ? 4U : 2U;
}

/* The place of a status in the runtime's tables of reasons and error names: 200, 400, 404, 409, 429, 503 and 504 are
 * 1 to 7, any other 0 (an internal error). */
static inline uint32_t femu_fn_rt_status_index(uint32_t status)
  _ensures(return == (status == 200 ? 1 : (status == 400 ? 2 : (status == 404 ? 3 : (status == 409 ? 4 :
                      (status == 429 ? 5 : (status == 503 ? 6 : (status == 504 ? 7 : 0))))))))
  _ensures(return < 8)
{
  if (status == 200U) return 1U;
  if (status == 400U) return 2U;
  if (status == 404U) return 3U;
  if (status == 409U) return 4U;
  if (status == 429U) return 5U;
  if (status == 503U) return 6U;
  return status == 504U ? 7U : 0U;
}

/* How many digits of nanoseconds a duration is written with (0, 3, 6 or 9, the fewest that keep them all), and the
 * number those digits spell. */
static inline uint32_t femu_fn_rt_frac_form(uint32_t nanos, _out uint32_t *digits)
  _ensures(return == (nanos == 0 ? 0 : (nanos % 1000000 == 0 ? 3 : (nanos % 1000 == 0 ? 6 : 9))))
  _ensures(*digits == (return == 0 ? 0 : (return == 3 ? nanos / 1000000 : (return == 6 ? nanos / 1000 : nanos))))
{
  *digits = 0U;
  if (nanos == 0U) return 0U;
  if (nanos % 1000000U == 0U) {
    *digits = nanos / 1000000U;
    return 3U;
  }
  if (nanos % 1000U == 0U) {
    *digits = nanos / 1000U;
    return 6U;
  }
  *digits = nanos;
  return 9U;
}

/* Of two possible field violations, the range [*first, return) of those that happened. */
static inline uint32_t femu_fn_rt_violations(bool a, bool b, _out uint32_t *first)
  _ensures(*first == (a ? 0 : 1))
  _ensures(return == (b ? 2 : 1))
  _ensures((return - *first) == (a ? 1 : 0) + (b ? 1 : 0))
{
  *first = a ? 0U : 1U;
  return b ? 2U : 1U;
}

/* A task id held in a buffer of `cap` bytes with its NUL: not empty, short enough and without a NUL. */
static inline bool femu_fn_rt_id_fits(_array const uint8_t *s, size_t n, size_t cap)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && n < cap && _forall(size_t j, j < n ==> s[j] != 0)))
{
  if (n == 0U || n >= cap) return false;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != 0))
  {
    if (s[i] == 0U) return false;
  }
  return true;
}

/* Deleting a task that could not be cancelled: the emulator acknowledges it once, by giving its name back. */
static inline bool femu_fn_rt_releases_name(bool strict, bool released)
  _ensures(return == (!strict && !released))
{
  return !strict && !released;
}

/* The task's body as JSON: 0 go on, 1 refused as it is not JSON, 2 out of memory. The strict profile sends any
 * body. */
static inline uint32_t femu_fn_rt_body_verdict(bool strict, bool parsed, bool oom)
  _requires(!(parsed && oom))
  _ensures(return == (oom ? 2 : ((!strict && !parsed) ? 1 : 0)))
{
  if (oom) return 2U;
  return !strict && !parsed ? 1U : 0U;
}

/* Why a create request has no usable payload: 1 the strict profile's unset payload, 2 no task, 3 no HTTP request, 0
 * it has one. */
static inline uint32_t femu_fn_rt_task_shape(bool strict, bool task, bool http, bool app_engine)
  _ensures(return == ((strict && !http && !app_engine) ? 1 : (!task ? 2 : (!http ? 3 : 0))))
{
  if (strict && !http && !app_engine) return 1U;
  if (!task) return 2U;
  return http ? 0U : 3U;
}

/* The dispatch deadline of a strict task: the given one, or the default when it is zero, in [15s, 30m]. `*whole` is
 * it in seconds, rounded up. */
static inline bool femu_fn_rt_task_deadline(int64_t secs, uint32_t nanos, int64_t fallback, _out int64_t *chosen,
                                            _out uint64_t *whole)
  _ensures(*chosen == ((secs == 0 && nanos == 0) ? fallback : secs))
  _ensures(return == (*chosen >= 15 && (*chosen < 1800 || (*chosen == 1800 && nanos == 0))))
  _ensures((_specint)*whole == (return ? (_specint)*chosen + (nanos != 0 ? 1 : 0) : 0))
{
  int64_t value = secs;
  if (secs == 0 && nanos == 0U) value = fallback;
  *chosen = value;
  *whole = 0U;
  if (value < 15 || value > 1800 || (value == 1800 && nanos != 0U)) return false;
  *whole = (uint64_t)value + (nanos != 0U ? 1U : 0U);
  return true;
}

/* The remainder a truncating division by `m` left, moved into [0, m). */
static inline int64_t femu_fn_rt_floor_rem(int64_t rem, int64_t m)
  _requires(m > 0 && rem < m && (_specint)rem > -(_specint)m)
  _ensures(return == (rem < 0 ? (_specint)rem + (_specint)m : (_specint)rem))
  _ensures(0 <= return && return < m)
{
  return rem < 0 ? rem + m : rem;
}

/* The attempts a task gets: no bound while a retry budget of time runs, else the queue's number, at least one. */
static inline uint32_t femu_fn_rt_task_attempts(uint32_t max_attempts, uint64_t retry_budget, _out uint32_t *limit)
  _ensures(*limit == (max_attempts == 0 ? 1 : max_attempts))
  _ensures(return == (retry_budget > 0 ? 4294967295 : *limit))
{
  *limit = max_attempts == 0U ? 1U : max_attempts;
  return retry_budget > 0U ? UINT32_MAX : *limit;
}

/* The answer to creating a task under a name in state `held` (rt_task_name_state_t): 0 create it, 1 the names are
 * unavailable, 2 the emulator's conflict, 3 a live task has it, 4 a finished one had it too recently. */
static inline uint32_t femu_fn_rt_name_conflict(uint32_t held, bool strict)
  _ensures(return == (held == 0 ? 0 : (held == 3 ? 1 : (!strict ? 2 : (held == 1 ? 3 : 4)))))
{
  if (held == 0U) return 0U;
  if (held == 3U) return 1U;
  if (!strict) return 2U;
  return held == 1U ? 3U : 4U;
}

/* A path of the Tasks port by its segments: 1 a queue (a custom method may follow), 2 its tasks, 3 one task, 4 the
 * tasks of a queue with `:batchCreate`, 5 with `:batchDelete`, 0 none of them. `method` is 0 without a custom method,
 * 2 for `batchCreate`, 3 for `batchDelete` and 1 for any other. */
static inline uint32_t femu_fn_rt_tasks_path(uint64_t segments, uint32_t method)
  _ensures(return == (segments == 6 ? 1 :
                      (segments == 7 ? (method == 0 ? 2 : (method == 2 ? 4 : (method == 3 ? 5 : 0))) :
                       ((segments == 8 && method == 0) ? 3 : 0))))
{
  if (segments == 6U) return 1U;
  if (segments == 7U && method == 0U) return 2U;
  if (segments == 7U && method == 2U) return 4U;
  if (segments == 7U && method == 3U) return 5U;
  return segments == 8U && method == 0U ? 3U : 0U;
}

/* The media type of a Tasks answer: 0 HTML, 1 JSON as production writes it, 2 JSON as the emulator's DELETE does, 3
 * plain JSON, 4 text. */
static inline uint32_t femu_fn_rt_tasks_media(bool html, bool production, bool success, bool json_error, bool is_delete)
  _ensures(return == (html ? 0 : ((production && (success || json_error)) ? 1 : ((success && is_delete) ? 2 :
                      ((success || json_error) ? 3 : 4)))))
{
  if (html) return 0U;
  if (production && (success || json_error)) return 1U;
  if (success && is_delete) return 2U;
  return success || json_error ? 3U : 4U;
}

/* What the console's enqueue still does to the answer, as a sum: 1 write the strict error, 2 write the plain one, 4
 * compact the strict JSON. */
static inline uint32_t femu_fn_rt_enqueue_plan(bool ok, bool has_text, bool strict)
  _ensures(return == (ok ? 0 : ((has_text ? 0 : (strict ? 1 : 2)) + (strict ? 4 : 0))))
{
  if (ok) return 0U;
  uint32_t plan = strict ? 4U : 0U;
  if (!has_text) plan += strict ? 1U : 2U;
  return plan;
}

/* --- Console and startup --- */

/* The cursor of the oldest log line kept: `count` lines before `next`. */
static inline uint64_t femu_fn_rt_first_cursor(uint64_t next, uint64_t count)
  _requires(count <= next)
  _ensures((_specint)return + (_specint)count == (_specint)next)
{
  return next - count;
}

/* Where a console's log resumes: after the last line it saw, or at the oldest one kept when the runner is another
 * one or lines in between are gone (true: it is told so). */
static inline bool femu_fn_rt_log_resume(bool replaced, uint64_t seen, uint64_t first, _out uint64_t *from,
                                         _out bool *truncated)
  _ensures(return == (replaced || seen < first))
  _ensures(*from == (return ? first : seen))
  _ensures(*truncated == ((replaced ? 0 : seen) < first))
{
  uint64_t next = replaced ? 0U : seen;
  *truncated = next < first;
  *from = next;
  if (replaced || next < first) {
    *from = first;
    return true;
  }
  return false;
}

/* A console needs the whole history again: at its start, after a reset, or when records it did not see are gone. */
static inline bool femu_fn_rt_resync(bool initial, uint64_t seen_generation, uint64_t generation, uint64_t seen,
                                     uint64_t base)
  _ensures(return == (initial || seen_generation != generation || seen < base))
{
  return initial || seen_generation != generation || seen < base;
}

/* Whose work `awaitIdle` asks the broker about: 0 the named session's project, 1 nobody's (no sessions), 2 every
 * session's but the default one. */
static inline uint32_t femu_fn_rt_await_scope(bool named, bool sessions)
  _ensures(return == (named ? 0 : (sessions ? 2 : 1)))
{
  if (named) return 0U;
  return sessions ? 2U : 1U;
}

/* A connection that waits for `awaitIdle`. */
static inline bool femu_fn_rt_conn_waits(bool active, bool paused)
  _ensures(return == (active && paused))
{
  return active && paused;
}

/* The rounds of SplitMix64 on its state, as one expression for the contract. */
#define FEMU_FN_RT_MIX_A(x) (((x) ^ ((x) >> 30U)) * 13787848793156543929ULL)
#define FEMU_FN_RT_MIX_B(a) (((a) ^ ((a) >> 27U)) * 10723151780598845931ULL)
#define FEMU_FN_RT_MIX_C(b) ((b) ^ ((b) >> 31U))

/* The next draw of SplitMix64 as used by session_permutation in pubsub_message_id.rs. */
static inline uint64_t femu_fn_rt_message_mix(uint64_t *state)
  _ensures(*state == _old(*state) + 11400714819323198485ULL)
  _ensures(return == FEMU_FN_RT_MIX_C(FEMU_FN_RT_MIX_B(FEMU_FN_RT_MIX_A(*state))))
{
  *state = *state + 11400714819323198485ULL;
  uint64_t a = FEMU_FN_RT_MIX_A(*state);
  uint64_t b = FEMU_FN_RT_MIX_B(a);
  return FEMU_FN_RT_MIX_C(b);
}

/* The step between Pub/Sub message ids: odd (before the reduction), below `span` + 2 and never a multiple of 5. */
static inline uint64_t femu_fn_rt_message_step(uint64_t word, uint64_t span)
  _requires(span > 0 && span < 18446744073709551614)
  _ensures(span > 0 ==> (_specint)return == (((_specint)word + (word % 2 == 0 ? 1 : 0)) % (_specint)span) +
                    ((((_specint)word + (word % 2 == 0 ? 1 : 0)) % (_specint)span) % 5 == 0 ? 2 : 0))
  _ensures(return % 5 != 0)
{
  uint64_t odd = word % 2U == 0U ? word + 1U : word;
  uint64_t step = odd % span;
  return step % 5U == 0U ? step + 2U : step;
}

/* Where argument `i` of the runner's command comes from: 0 the inspector flag put after the program, else one more
 * than the place of the configured argument. */
static inline uint64_t femu_fn_rt_runner_arg(uint64_t i, bool inspect)
  _requires(i < 18446744073709551615)
  _ensures((_specint)return == ((inspect && i == 1) ? 0 : ((inspect && i > 1) ? (_specint)i : (_specint)i + 1)))
{
  if (inspect && i == 1U) return 0U;
  return inspect && i > 1U ? i : i + 1U;
}

/* Declared codebases, isolated implicit Node sources, and multi-codebase custom runners need the bundled supervisor. */
static inline bool femu_fn_rt_supervises(bool python, uint64_t codebases, bool isolated, bool custom_runner, bool bundled)
  _ensures(return == (!python && bundled && (custom_runner ? codebases > 1 : (codebases >= 1 || isolated))))
{
  return !python && bundled && (custom_runner ? codebases > 1U : (codebases >= 1U || isolated));
}

/* The number of codebases cannot be served: more than `limit`, or several without the supervisor. */
static inline bool femu_fn_rt_codebases_refused(uint64_t codebases, uint64_t limit, bool supervised)
  _ensures(return == (codebases > limit || (codebases > 1 && !supervised)))
{
  return codebases > limit || (codebases > 1U && !supervised);
}

/* What starts a source under the supervisor: 1 its Python runner, 2 the configured command, 0 the bundled one. */
static inline uint32_t femu_fn_rt_source_runner(bool python, bool custom)
  _ensures(return == (python ? 1 : (custom ? 2 : 0)))
{
  if (python) return 1U;
  return custom ? 2U : 0U;
}

/* A 128-bit signed instant (`hi` * 2^64 + `lo`) as a 64-bit one, at the nearest end when it has no such value. */
static inline int64_t femu_fn_rt_clamp_instant(int64_t hi, uint64_t lo)
  _ensures((_specint)return == ((hi > 0 || (hi == 0 && lo > 9223372036854775807)) ? 9223372036854775807 :
                      ((hi < -1 || (hi == -1 && lo < 9223372036854775808)) ? -9223372036854775807 - 1 :
                       (hi == 0 ? (_specint)lo : (_specint)lo - 18446744073709551616))))
{
  if (hi > 0 || (hi == 0 && lo > 9223372036854775807U)) return INT64_MAX;
  if (hi < -1 || (hi == -1 && lo < 9223372036854775808U)) return -INT64_MAX - 1;
  if (hi == 0) return (int64_t)lo;
  return -(int64_t)(UINT64_MAX - lo) - 1;
}

/* The end of a varint's bytes: the next seven bits of `v` as a byte, marked when more follow (`*rest`). */
static inline uint8_t femu_fn_rt_varint_byte(uint64_t v, _out uint64_t *rest)
  _ensures(*rest == v / 128)
  _ensures(return == v % 128 + (v >= 128 ? 128 : 0))
{
  *rest = v / 128U;
  return (uint8_t)(v % 128U + (v >= 128U ? 128U : 0U));
}

/* The lowercase hex digit of `d`. */
static inline uint8_t femu_fn_rt_hex_char(uint8_t d)
  _requires(d < 16)
  _ensures(return == (d < 10 ? 48 + d : 87 + d))
{
  return (uint8_t)(d < 10U ? 48U + d : 87U + d);
}

/* A streamed or 204 answer gets production's default content type in the strict profile when it names none. */
static inline bool femu_fn_rt_default_type(bool strict, uint32_t status, bool streaming)
  _ensures(return == (strict && (status == 204 || streaming)))
{
  return strict && (status == 204U || streaming);
}

/* The bytes of a text that is kept whole or not at all in a buffer of `cap` bytes. */
static inline uint64_t femu_fn_rt_whole_or_none(uint64_t n, uint64_t cap)
  _ensures(return == (n <= cap ? n : 0))
{
  return n <= cap ? n : 0U;
}

/* Held Auth events go on to the outbox while there are any and background triggers are on. */
static inline bool femu_fn_rt_hold_drains(bool waiting, bool enabled)
  _ensures(return == (waiting && enabled))
{
  return waiting && enabled;
}

/* A stored task keeps its OIDC token (the second of the two tokens) under another name than a request does. */
static inline bool femu_fn_rt_stored_oidc(bool stored, bool found, uint64_t token)
  _ensures(return == (stored && !found && token == 1))
{
  return stored && !found && token == 1U;
}

/* `used` bytes, `add` more and a NUL fit in `cap` bytes. */
static inline bool femu_fn_rt_has_room(uint64_t used, uint64_t add, uint64_t cap)
  _requires(used <= cap)
  _ensures(return == ((_specint)used + (_specint)add + 1 <= (_specint)cap))
{
  return add < cap - used;
}

/* The first byte from `lo` before `hi` that a JSON string escapes (`"`, `\\` or below 0x20), or `hi`. */
static inline size_t femu_fn_rt_json_run(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> (s[return] == 34 || s[return] == 92 || s[return] < 32))
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> (s[j] != 34 && s[j] != 92 && s[j] >= 32)))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> (s[j] != 34 && s[j] != 92 && s[j] >= 32)))
    _decreases(hi - i)
  {
    if (s[i] == 34U || s[i] == 92U || s[i] < 32U) return i;
    i++;
  }
  return i;
}

/* --- Blocking Auth calls --- */

/* A Blocking Auth call before the worker is asked: 0 call it, 1 allow the sign-in (no function handles the event),
 * 2 the configured selection is invalid, 4 wake the worker first. */
static inline uint32_t femu_fn_rt_blocking_ready(bool discovered, bool hello, uint32_t port, bool selected, bool found)
  _ensures(return == ((discovered && !selected) ? 2 : ((discovered && !found) ? 1 :
                      ((!hello || port == 0) ? 4 : (found ? 0 : 1)))))
{
  if (discovered && !selected) return 2U;
  if (discovered && !found) return 1U;
  if (!hello || port == 0U) return 4U;
  return found ? 0U : 1U;
}

/* The same question after the worker was woken: 3 it did not come up (or a stop was requested). */
static inline uint32_t femu_fn_rt_blocking_woken(bool stopping, bool discovered, bool hello, uint32_t port,
                                                 bool selected, bool found)
  _ensures(return == ((!stopping && discovered && hello && !selected) ? 2 :
                      ((!stopping && discovered && hello && !found) ? 1 :
                       ((stopping || !hello || port == 0 || !found) ? 3 : 0))))
{
  if (!stopping && discovered && hello) {
    if (!selected) return 2U;
    if (!found) return 1U;
  }
  return stopping || !hello || port == 0U || !found ? 3U : 0U;
}

/* A depth-only refusal cannot be fixed by raising the shared limit. */
static inline bool femu_fn_rt_concurrency_hint(uint64_t running, uint64_t limit, bool warned, bool console)
  _ensures(return == (running >= limit && !warned && console))
{
  return running >= limit && !warned && console;
}

/* Independent Auth calls share the same worker budget as HTTP calls. */
static inline uint32_t femu_fn_rt_run_refusal(uint64_t running, uint64_t limit)
  _ensures(return == (running >= limit ? 1 : 0))
{
  return running >= limit ? 1U : 0U;
}

/* Each synchronous pump retains a connection read buffer on the C stack. */
static inline uint32_t femu_fn_rt_blocking_refusal(uint64_t running, uint64_t limit, uint32_t depth)
  _ensures(return == (running >= limit || depth >= 32 ? 1 : 0))
{
  return running >= limit || depth >= 32U ? 1U : 0U;
}

/* What a blocking call that ran out of time does to the worker: 0 nothing (it was already replaced), 1 recycle the
 * function's own worker, 2 restart the shared one. */
static inline uint32_t femu_fn_rt_timeout_action(bool replaced, bool isolated)
  _ensures(return == (replaced ? 0 : (isolated ? 1 : 2)))
{
  if (replaced) return 0U;
  return isolated ? 1U : 2U;
}

/* The status of a blocking call without an answer: in the strict profile a timeout is the function's own (504) or
 * Identity Platform's (400); everything else is 503. */
static inline uint32_t femu_fn_rt_blocking_failure(bool elapsed, bool strict, bool own_first)
  _ensures(return == ((elapsed && strict) ? (own_first ? 504 : 400) : 503))
{
  if (!elapsed || !strict) return 503U;
  return own_first ? 504U : 400U;
}

/* The body of an unchunked answer that has ended, of `avail` bytes after its head: false when it was cut short. */
static inline bool femu_fn_rt_body_window(uint64_t avail, bool has_length, uint64_t length, _out uint64_t *len)
  _ensures(return == (!has_length || length <= avail))
  _ensures(*len == (return ? (has_length ? length : avail) : 0))
{
  *len = 0U;
  if (has_length && length > avail) return false;
  *len = has_length ? length : avail;
  return true;
}

/* A blocking function's JSON answer can be handed back: not empty, and with its NUL within the caller's buffer. */
static inline bool femu_fn_rt_overrides_fit(uint64_t len, bool wanted, uint64_t cap)
  _ensures(return == (len > 0 && (!wanted || (_specint)len + 1 <= (_specint)cap)))
{
  return len > 0U && (!wanted || len < cap);
}

/* --- Worker frames --- */

/* The `httpPort` of a hello: 0 refuse the frame, 1 a port, 2 a Python worker that serves events only. */
static inline uint32_t femu_fn_rt_hello_port(bool python, bool is_null, bool is_int, int64_t v)
  _requires(!(is_null && is_int))
  _ensures(return == ((python && is_null) ? 2 : ((is_int && v >= 0 && v <= 65535) ? 1 : 0)))
{
  if (python && is_null) return 2U;
  return is_int && v >= 0 && v <= 65535 ? 1U : 0U;
}

/* The place of `id` among the detached process groups, or `n`. */
static inline size_t femu_fn_rt_find_group(_array const int32_t *ids, size_t n, int32_t id)
  _requires(n <= ids._length)
  _ensures(return <= n)
  _ensures(return < n ==> ids[return] == id)
  _ensures(_forall(size_t j, j < return ==> ids[j] != id))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= ids._length)
    _invariant(_forall(size_t j, j < i ==> ids[j] != id))
    _decreases(n - i)
  {
    if (ids[i] == id) return i;
    i++;
  }
  return i;
}

/* A number a worker reports as a process id that may be signalled later: above 1 and within pid_t. */
static inline bool femu_fn_rt_pid_value(bool is_int, int64_t v)
  _ensures(return == (is_int && v > 1 && v <= 2147483647))
{
  return is_int && v > 1 && v <= 2147483647;
}

/* What a `worker:state` frame does to the function's process group: 1 remember the pid, 2 forget it (its own worker
 * ended), 0 keep it. */
static inline uint32_t femu_fn_rt_group_update(bool python, bool alive, bool is_int, int64_t pid, int32_t current)
  _ensures(return == (alive ? ((!python && is_int && pid > 1 && pid <= 2147483647) ? 1 : 0)
                            : ((is_int && pid == current) ? 2 : 0)))
{
  if (alive) return !python && is_int && pid > 1 && pid <= 2147483647 ? 1U : 0U;
  return is_int && pid == (int64_t)current ? 2U : 0U;
}

/* A Python function's port after a `worker:state` frame: none once it ended, the reported one, or the old one. */
static inline uint32_t femu_fn_rt_port_update(bool alive, bool is_int, int64_t v, uint32_t current)
  _ensures(return == (!alive ? 0 : ((is_int && v > 0 && v <= 65535) ? v : current)))
{
  if (!alive) return 0U;
  return is_int && v > 0 && v <= 65535 ? (uint32_t)v : current;
}

/* The HTTP status a task's result frame reports, or 0 when it has none of three digits. */
static inline uint32_t femu_fn_rt_task_code(bool is_int, int64_t v)
  _ensures(return == ((is_int && v >= 100 && v <= 999) ? v : 0))
{
  return is_int && v >= 100 && v <= 999 ? (uint32_t)v : 0U;
}

/* --- Admission of an HTTP function request --- */

/* Joining one more `Origin` value with `, `: false when it does not fit (or an earlier one did not). `*sep` is the
 * width of the separator. */
static inline bool femu_fn_rt_join_room(bool fits, size_t used, size_t n, size_t cap, _out size_t *sep)
  _requires(used <= cap)
  _ensures(*sep == (used > 0 ? 2 : 0))
  _ensures(return == (fits && (_specint)used + (_specint)*sep + (_specint)n <= (_specint)cap))
{
  size_t width = used > 0U ? 2U : 0U;
  *sep = width;
  return fits && n <= cap - used && width <= cap - used - n;
}

/* The project, region and function of `/{project}/{region}/{function}[/...]`: s[a,b), s[b+1,c) and s[c+1,d). False
 * when one of them is empty or missing. */
static inline bool femu_fn_rt_route_split(_array const uint8_t *s, size_t n, _out size_t *a, _out size_t *b,
                                          _out size_t *c, _out size_t *d)
  _requires(n <= s._length)
  _ensures(*a <= *b && *b <= *c && *c <= *d && *d <= n)
  _ensures(_forall(size_t j, j < *a ==> s[j] == 47) && (*a < n ==> s[*a] != 47))
  _ensures(_forall(size_t j, (*a <= j && j < *b) ==> s[j] != 47) && (*b < n ==> s[*b] == 47))
  _ensures(_forall(size_t j, (*b < j && j < *c) ==> s[j] != 47) && (*c < n ==> s[*c] == 47))
  _ensures(_forall(size_t j, (*c < j && j < *d) ==> s[j] != 47) && (*d < n ==> s[*d] == 47))
  _ensures(*b < n ==> *b < *c)
  _ensures(*c < n ==> *c < *d)
  _ensures(return == (*a < *b && *b < n && (_specint)*b + 1 < (_specint)*c && *c < n &&
                      (_specint)*c + 1 < (_specint)*d))
{
  size_t first = femu_fn_rt_skip_byte(s, 0U, n, 47U);
  size_t second = femu_fn_rt_find_byte(s, first, n, 47U);
  size_t third = second < n ? femu_fn_rt_find_byte(s, second + 1U, n, 47U) : n;
  size_t last = third < n ? femu_fn_rt_find_byte(s, third + 1U, n, 47U) : n;
  *a = first;
  *b = second;
  *c = third;
  *d = last;
  return first < second && second < n && third - second > 1U && third < n && last - third > 1U;
}

/* The two dots of a compact JWT, whose three parts are not empty. */
static inline bool femu_fn_rt_jwt_dots(_array const uint8_t *s, size_t n, _out size_t *first, _out size_t *second)
  _requires(n <= s._length)
  _ensures(*first <= *second && *second <= n)
  _ensures(_forall(size_t j, j < *first ==> s[j] != 46) && (*first < n ==> s[*first] == 46))
  _ensures(_forall(size_t j, (*first < j && j < *second) ==> s[j] != 46) && (*second < n ==> s[*second] == 46))
  _ensures(*first < n ==> *first < *second)
  _ensures(return == (*first > 0 && *first < n && (_specint)*first + 1 < (_specint)*second && *second < n &&
                      (_specint)*second + 1 < (_specint)n && _forall(size_t j, (*second < j && j < n) ==> s[j] != 46)))
{
  size_t one = femu_fn_rt_find_byte(s, 0U, n, 46U);
  size_t two = one < n ? femu_fn_rt_find_byte(s, one + 1U, n, 46U) : n;
  *first = one;
  *second = two;
  if (two == n) return false;
  size_t three = femu_fn_rt_find_byte(s, two + 1U, n, 46U);
  return one > 0U && two - one > 1U && n - two > 1U && three == n;
}

/* The part of s[lo..hi) before its first `;` (at `*cut`, or `hi`) without blanks around it: the result to `*end`. */
static inline size_t femu_fn_rt_media_span(_array const uint8_t *s, size_t lo, size_t hi, _out size_t *end,
                                           _out size_t *cut)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= *end && *end <= *cut && *cut <= hi)
  _ensures(_forall(size_t j, (lo <= j && j < *cut) ==> s[j] != 59) && (*cut < hi ==> s[*cut] == 59))
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> FEMU_FN_RT_OWS(s[j])))
  _ensures(_forall(size_t j, (*end <= j && j < *cut) ==> FEMU_FN_RT_OWS(s[j])))
  _ensures(return < *end ==> (!FEMU_FN_RT_OWS(s[return]) && !FEMU_FN_RT_OWS(s[*end - 1])))
{
  size_t stop = femu_fn_rt_find_byte(s, lo, hi, 59U);
  size_t start = femu_fn_rt_skip_ows(s, lo, stop);
  *cut = stop;
  *end = femu_fn_rt_trim_ows(s, start, stop);
  return start;
}

/* A caller of a function with a restricted invoker: 0 admitted, 403 no credential, 401 a credential of nobody. */
static inline uint32_t femu_fn_rt_invoker_refusal(bool owner, bool token, bool presented)
  _ensures(return == ((owner || token) ? 0 : (presented ? 401 : 403)))
{
  if (owner || token) return 0U;
  return presented ? 401U : 403U;
}

/* The HTML entity of a byte of the request in an error page: 0 none, then `&amp;`, `&lt;`, `&gt;`, and with `quotes`
 * also `&quot;` and `&#39;`. */
static inline uint32_t femu_fn_rt_html_entity(uint8_t c, bool quotes)
  _ensures(return == (c == 38 ? 1 : (c == 60 ? 2 : (c == 62 ? 3 :
                      ((quotes && c == 34) ? 4 : ((quotes && c == 39) ? 5 : 0))))))
{
  if (c == 38U) return 1U;
  if (c == 60U) return 2U;
  if (c == 62U) return 3U;
  if (quotes && c == 34U) return 4U;
  return quotes && c == 39U ? 5U : 0U;
}

/* Which question decides if a request is streamed: 1 the callable one (`Accept` is exactly an event stream), 2 the one
 * of an HTTP function (it accepts one), 0 it never is. */
static inline uint32_t femu_fn_rt_stream_ask(bool callable, bool preflight, uint32_t generation)
  _ensures(return == (generation != 2 ? 0 : (callable ? (preflight ? 0 : 1) : 2)))
{
  if (generation != 2U) return 0U;
  if (!callable) return 2U;
  return preflight ? 0U : 1U;
}

/* Only callable (1) and progressive SSE (2) negotiate a stream before the upstream responds. */
static inline bool femu_fn_rt_drop_on_fin(uint32_t policy, bool streaming)
  _ensures(return == (streaming || policy == 1 || policy == 2))
{
  return streaming || policy == 1U || policy == 2U;
}

static inline bool femu_fn_rt_relay(bool negotiated, bool chunked, bool no_body)
  _ensures(return == (negotiated || (chunked && !no_body)))
{
  return negotiated || (chunked && !no_body);
}

static inline bool femu_fn_rt_forward_https(bool production_exact)
  _ensures(return == production_exact)
{
  return production_exact;
}

/* The strict front end on a callable's `Authorization`: 1 several fields get its 401 page, 2 a single credential that
 * is no verified user gets the callable envelope, 0 the call goes on. */
static inline uint32_t femu_fn_rt_credential_verdict(bool strict, uint64_t fields, uint64_t len, bool verified)
  _ensures(return == (!strict ? 0 : (fields >= 2 ? 1 : ((fields == 1 && len > 0 && !verified) ? 2 : 0))))
{
  if (!strict) return 0U;
  if (fields >= 2U) return 1U;
  return fields == 1U && len > 0U && !verified ? 2U : 0U;
}

/* Replay is reported to the callable. Only missing enforced identity is refused. */
static inline uint32_t femu_fn_rt_app_check_refusal(bool admitted, bool enforce)
  _ensures(return == ((!admitted && enforce) ? 401 : 0))
{
  return !admitted && enforce ? 401U : 0U;
}

/* --- Control routes --- */

/* Why `clock:runDue` cannot run: 1 this runtime has no virtual application timers, 2 it cannot take the command now. */
static inline uint32_t femu_fn_rt_drain_refusal(bool python, bool virtual_timers, bool busy, bool hello, bool open)
  _ensures(return == ((python || !virtual_timers) ? 1 : ((busy || !hello || !open) ? 2 : 0)))
{
  if (python || !virtual_timers) return 1U;
  return busy || !hello || !open ? 2U : 0U;
}

/* A request field that must be a text of 1 to `max` bytes. */
static inline bool femu_fn_rt_text_within(bool is_text, uint64_t n, uint64_t max)
  _ensures(return == (is_text && n >= 1 && n <= max))
{
  return is_text && n >= 1U && n <= max;
}

/* A request field that must be a whole number of seconds of at most a week either way. */
static inline bool femu_fn_rt_week_seconds(bool is_int, int64_t v)
  _ensures(return == (is_int && v >= -604800 && v <= 604800))
{
  return is_int && v >= -604800 && v <= 604800;
}

/* Milliseconds as whole seconds, rounded down also before the epoch. */
static inline int64_t femu_fn_rt_floor_seconds(int64_t ms)
  _ensures((_specint)return * 1000 <= (_specint)ms && (_specint)ms < (_specint)return * 1000 + 1000)
{
  int64_t whole = ms / 1000;
  int64_t rest = ms % 1000;
  return rest < 0 ? whole - 1 : whole;
}

/* --- Starting the worker --- */

/* Where the worker's program comes from: 0 the configured runner, 1 the Python interpreter, 2 the Node found before,
 * 3 a search for Node. The supervisor of several sources is always Node's or Python's. */
static inline uint32_t femu_fn_rt_worker_program(bool custom, bool supervised, bool python, bool cached)
  _ensures(return == ((custom && !supervised) ? 0 : (python ? 1 : (cached ? 2 : 3))))
{
  if (custom && !supervised) return 0U;
  if (python) return 1U;
  return cached ? 2U : 3U;
}

/* The worker's arguments: 0 Python's, 1 the configured ones, 2 with the inspector flag, 3 the usual ones. */
static inline uint32_t femu_fn_rt_worker_command(bool python, bool custom, bool supervised, bool inspected)
  _ensures(return == (python ? 0 : (supervised ? 3 : (custom ? 1 : (inspected ? 2 : 3)))))
{
  if (python) return 0U;
  if (supervised) return 3U;
  if (custom) return 1U;
  return inspected ? 2U : 3U;
}

/* The worker's mode flag: 0 none, 1 `--isolate`, 2 `--sources`, 3 `--sources-isolated`. */
static inline uint32_t femu_fn_rt_worker_mode(bool supervised, bool isolated)
  _ensures(return == (supervised ? (isolated ? 3 : 2) : (isolated ? 1 : 0)))
{
  if (supervised) return isolated ? 3U : 2U;
  return isolated ? 1U : 0U;
}

/* A clock reading in milliseconds. */
static inline uint64_t femu_fn_rt_clock_ms(uint64_t sec, uint64_t nanos)
  _requires(sec <= 18446744073709550ULL && nanos < 1000000000)
  _ensures((_specint)return == (_specint)sec * 1000 + (_specint)(nanos / 1000000))
{
  return sec * 1000U + nanos / 1000000U;
}

/* --- Writes that trigger events --- */

/* What a write did to a value: 0 created, 1 updated, 2 deleted it. */
static inline uint32_t femu_fn_rt_change_kind(bool had, bool has)
  _ensures(return == (!had ? 0 : (has ? 1 : 2)))
{
  if (!had) return 0U;
  return has ? 1U : 2U;
}

/* A Firestore trigger for `wanted` (3: any write) takes a change of kind `change`. */
static inline bool femu_fn_rt_change_wanted(uint32_t wanted, uint32_t change)
  _requires(change <= 2)
  _ensures(return == (wanted == 3 || wanted == change))
{
  return wanted == 3U || wanted == change;
}

/* The author of a Firestore write in an event with its auth context: 1 the signed-in user, 2 the owner (a request past
 * the rules), 3 nobody. */
static inline uint32_t femu_fn_rt_write_author(bool present, uint64_t uid_len, bool bypass)
  _ensures(return == ((present && uid_len > 0) ? 1 : (bypass ? 2 : 3)))
{
  if (present && uid_len > 0U) return 1U;
  return bypass ? 2U : 3U;
}

/* The author of a Realtime Database write: 1 the user, 2 nobody signed in, 3 an administrator, 0 not said (a strict
 * event of the second generation). */
static inline uint32_t femu_fn_rt_database_author(bool user, bool strict, uint32_t generation, bool anonymous)
  _ensures(return == (user ? 1 : ((strict && generation != 1) ? 0 : (anonymous ? 2 : 3))))
{
  if (user) return 1U;
  if (strict && generation != 1U) return 0U;
  return anonymous ? 2U : 3U;
}

/* `p` (`m` bytes) stands at s[at..]. */
static inline bool femu_fn_rt_text_at(_array const uint8_t *s, size_t at, _array const uint8_t *p, size_t m)
  _requires(m <= p._length && at <= s._length && m <= s._length - at)
  _ensures(return == _forall(size_t j, j < m ==> s[at + j] == p[j]))
{
  for (size_t k = 0U; k < m; k++)
    _invariant(k <= m && m <= p._length && at <= s._length && m <= s._length - at)
    _invariant(_forall(size_t j, j < k ==> s[at + j] == p[j]))
  {
    if (s[at + k] != p[k]) return false;
  }
  return true;
}

/* The first place of `p` (`m` bytes) in `s`, or `n` when there is none. */
static inline size_t femu_fn_rt_find_text(_array const uint8_t *s, size_t n, _array const uint8_t *p, size_t m)
  _requires(n <= s._length && m <= p._length && m > 0)
  _ensures(return <= n)
  _ensures(return < n ==> ((_specint)return + (_specint)m <= (_specint)n &&
                           _forall(size_t j, j < m ==> s[return + j] == p[j])))
  _ensures(_forall(size_t i, (i < return && (_specint)i + (_specint)m <= (_specint)n) ==>
                   !_forall(size_t j, j < m ==> s[i + j] == p[j])))
{
  size_t at = 0U;
  while (at < n && n - at >= m)
    _invariant(at <= n && n <= s._length && m <= p._length && m > 0)
    _invariant(_forall(size_t i, (i < at && (_specint)i + (_specint)m <= (_specint)n) ==>
                       !_forall(size_t j, j < m ==> s[i + j] == p[j])))
    _decreases(n - at)
  {
    if (femu_fn_rt_text_at(s, at, p, m)) return at;
    at++;
  }
  return n;
}

/* --- Scheduled sweeps --- */

/* How a sweep catches up on every missed run: 1 in the order of their instants across the schedules (overlap
 * `allow`), 2 with a tracked backlog (overlap `skip in flight` and a configured limit), 0 schedule by schedule. */
static inline uint32_t femu_fn_rt_sweep_kind(uint32_t catch_up, uint32_t overlap, uint32_t configured)
  _ensures(return == ((catch_up == 0 && overlap == 1) ? 1 : ((catch_up == 0 && overlap == 5 && configured != 0) ? 2 : 0)))
{
  if (catch_up != 0U) return 0U;
  if (overlap == 1U) return 1U;
  return overlap == 5U && configured != 0U ? 2U : 0U;
}

/* A tracked backlog was already swept at this instant, and nothing completed since. */
static inline bool femu_fn_rt_sweep_repeats(bool tracked, bool forward, bool completing, bool sampled, int64_t now,
                                            int64_t last)
  _ensures(return == (tracked && forward && !completing && sampled && now == last))
{
  return tracked && forward && !completing && sampled && now == last;
}

/* What a sweep does with a schedule that is due: 0 drop the missed runs, 1 only the latest one, 2 put it in the common
 * order, 3 run its own missed runs. */
static inline uint32_t femu_fn_rt_sweep_step(uint32_t catch_up, uint32_t kind, bool in_flight)
  _ensures(return == ((catch_up == 2 || (in_flight && kind != 2)) ? 0 : (catch_up == 1 ? 1 : (kind == 1 ? 2 : 3))))
{
  if (catch_up == 2U || (in_flight && kind != 2U)) return 0U;
  if (catch_up == 1U) return 1U;
  return kind == 1U ? 2U : 3U;
}

/* --- Reports --- */

/* Entry `i` of the resource roots: 0 an active record, 1 a late event, 2 a held auth event, 3 an HTTP request, 4 a
 * blocking call; `*index` is its place there. */
static inline uint32_t femu_fn_rt_root_section(uint64_t i, uint64_t active, uint64_t late, uint64_t held, uint64_t http,
                                               _out uint64_t *index)
  _ensures(return == (i < active ? 0 : ((_specint)i < (_specint)active + late ? 1 :
                      ((_specint)i < (_specint)active + late + held ? 2 :
                       ((_specint)i < (_specint)active + late + held + http ? 3 : 4)))))
  _ensures((_specint)*index == (_specint)i - (return > 0 ? (_specint)active : 0) - (return > 1 ? (_specint)late : 0) -
                               (return > 2 ? (_specint)held : 0) - (return > 3 ? (_specint)http : 0))
{
  *index = i;
  if (i < active) return 0U;
  uint64_t rest = i - active;
  *index = rest;
  if (rest < late) return 1U;
  rest -= late;
  *index = rest;
  if (rest < held) return 2U;
  rest -= held;
  *index = rest;
  if (rest < http) return 3U;
  *index = rest - http;
  return 4U;
}

/* A push subscription that keeps `awaitIdle` waiting: 0 a push is in flight, 1 one is due, 2 the next one is later. */
static inline uint32_t femu_fn_rt_push_state(bool in_flight, int64_t due, int64_t now)
  _ensures(return == (in_flight ? 0 : (due <= now ? 1 : 2)))
{
  if (in_flight) return 0U;
  return due <= now ? 1U : 2U;
}

/* --- Topics and Tasks --- */

/* s[0..n) holds only characters of the standard Base64 alphabet. */
static inline bool femu_fn_rt_base64_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==>
                      ((s[j] >= 65 && s[j] <= 90) || (s[j] >= 97 && s[j] <= 122) || (s[j] >= 48 && s[j] <= 57) ||
                       s[j] == 43 || s[j] == 47)))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==>
                       ((s[j] >= 65 && s[j] <= 90) || (s[j] >= 97 && s[j] <= 122) || (s[j] >= 48 && s[j] <= 57) ||
                        s[j] == 43 || s[j] == 47)))
  {
    uint8_t c = s[i];
    if (!((c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 43U || c == 47U)) return false;
  }
  return true;
}

/* The topic that feeds a function: 1 the one it names, 2 its schedule's regional one (the topic alone), 3 its
 * schedule's emulator one, 0 none. `resources` is the plan of femu_ps_schedule_resources. */
static inline uint32_t femu_fn_rt_topic_source(uint32_t kind, uint32_t resources)
  _ensures(return == (kind == 6 ? 1 : ((kind != 7 || resources == 0) ? 0 : (resources == 1 ? 2 : 3))))
{
  if (kind == 6U) return 1U;
  if (kind != 7U || resources == 0U) return 0U;
  return resources == 1U ? 2U : 3U;
}

/* What a request on the Tasks port asks for: 1 read a task, 2 delete it, 3 a method the emulator's router does not
 * know, 4 a method that is not allowed, 0 a POST to a queue or its tasks. */
static inline uint32_t femu_fn_rt_tasks_action(bool item, bool strict, bool get, bool remove, bool post)
  _ensures(return == (!item ? (post ? 0 : 4) : ((strict && get) ? 1 : (remove ? 2 : (strict ? 4 : 3)))))
{
  if (!item) return post ? 0U : 4U;
  if (strict && get) return 1U;
  if (remove) return 2U;
  return strict ? 4U : 3U;
}

/* A POST to a queue: 0 enqueue, 1 no such queue to enqueue to, 2 no such function, 3 describe the queue, 4 the
 * functions listener is not up. */
static inline uint32_t femu_fn_rt_queue_action(bool enqueue, bool found, bool ready)
  _ensures(return == (!found ? (enqueue ? 1 : 2) : (!enqueue ? 3 : (ready ? 0 : 4))))
{
  if (!found) return enqueue ? 1U : 2U;
  if (!enqueue) return 3U;
  return ready ? 0U : 4U;
}

/* Reading a task that has no record, by the state of its name (rt_task_name_state_t): 1 it existed recently, 2 its
 * state is not known, 0 there is no such task. */
static inline uint32_t femu_fn_rt_name_lookup(uint32_t held)
  _ensures(return == (held == 2 ? 1 : ((held == 1 || held == 3) ? 2 : 0)))
{
  if (held == 2U) return 1U;
  return held == 1U || held == 3U ? 2U : 0U;
}

/* Number of bytes from a worker stderr line that fit into startup_err[cap] after `used` existing bytes
 * (reserving 1 byte for a newline separator when used > 0 and 1 byte for the trailing NUL). */
static inline size_t femu_fn_rt_startup_err_copy_len(size_t used, size_t cap, size_t line_len)
  _requires(cap > 0 && used < cap)
  _ensures(return <= line_len)
  _ensures((used == 0 && return == (line_len < cap - 1 ? line_len : cap - 1)) ||
           (used > 0 && used + 1 >= cap && return == 0) ||
           (used > 0 && used + 1 < cap && return == (line_len < cap - 2 - used ? line_len : cap - 2 - used)))
{
  size_t avail = cap - 1U - used;
  if (used > 0U) {
    if (avail <= 1U) return 0U;
    avail -= 1U;
  }
  return line_len < avail ? line_len : avail;
}

static inline bool femu_fn_rt_secret_hint(bool is_secret, bool matches, bool warned)
  _ensures(return == (!is_secret && matches && !warned))
{
  return !is_secret && matches && !warned;
}

#endif
