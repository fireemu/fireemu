#ifndef FEMU_STORAGE_XML_RULES_H
#define FEMU_STORAGE_XML_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* A missing system timestamp and an instant that cannot fit the nanosecond clock both use the unavailable value. */
static inline int64_t sx_wall_time(int64_t seconds, int64_t nanos)
  _ensures((nanos < 0 || nanos >= 1000000000) ==> return == 0)
  _ensures((nanos >= 0 && nanos < 1000000000) ==>
    (_specint)return == ((_specint)seconds * 1000000000 + (_specint)nanos < -9223372036854775808 ||
                        (_specint)seconds * 1000000000 + (_specint)nanos > 9223372036854775807 ?
                        0 : (_specint)seconds * 1000000000 + (_specint)nanos))
{
  if (nanos < 0 || nanos >= 1000000000LL) return 0;
  if (seconds < -9223372037LL || seconds > 9223372036LL) return 0;
  if (seconds == -9223372037LL) {
    if (nanos < 145224192LL) return 0;
    return INT64_MIN + (nanos - 145224192LL);
  }
  if (seconds == 9223372036LL && nanos > 854775807LL) return 0;
  return seconds * 1000000000LL + nanos;
}

/* The XML and query passes both need one extra cell, respectively for the arena buffer and the first field. */
_include_pulse(FemuStorageXmlSize,
  let width (xml: nat) (c: FStar.UInt8.t) : nat =
    let v = FStar.UInt8.v c in
    if xml = 0 then (if v = 38 then 1 else 0)
    else if v = 38 then 5 else if v = 60 || v = 62 then 4 else 1

  let rec size (xml: nat) (s: Seq.seq FStar.UInt8.t) (hi: nat) : Tot nat (decreases hi) =
    if hi = 0 || hi > Seq.length s then 1
    else size xml s (hi - 1) + width xml (Seq.index s (hi - 1))

  let step (xml: nat) (s: Seq.seq FStar.UInt8.t) (k: nat)
    : Lemma (requires k < Seq.length s)
            (ensures size xml s (k + 1) == size xml s k + width xml (Seq.index s k)) = ()
)

#define SX_CELLS(xml, s, n) ((_specint)_inline_pulse(FemuStorageXmlSize.size $((_specint)(xml)) (reveal val_##s) $((_specint)(n))))
static inline size_t sx_cells(_array const uint8_t *s, size_t len, uint32_t xml, size_t limit)
  _requires(len <= s._length && xml <= 1 && len < limit && (xml == 1 ==> (_specint)len * 5 < (_specint)limit))
  _ensures((_specint)return == SX_CELLS(xml, s, len))
  _ensures(return > 0 && return <= limit)
  _ensures(xml == 0 ==> return <= len + 1)
  _ensures(xml == 1 ==> return > len)
{
  (void)limit;
  size_t n = 1U;
  size_t i = 0U;
  while (i < len)
    _invariant(xml <= 1 && i <= len && len <= s._length && len < limit && (xml == 1 ==> (_specint)len * 5 < (_specint)limit))
    _invariant(n > 0 && (_specint)n <= (_specint)i * 5 + 1)
    _invariant(xml == 0 ==> n <= i + 1)
    _invariant(xml == 1 ==> n > i)
    _invariant((_specint)n == SX_CELLS(xml, s, i))
    _decreases(len - i)
  {
    _ghost_stmt(FemuStorageXmlSize.step (UInt32.v $(xml)) (reveal val_s) (SizeT.v $(i)));
    uint8_t c = s[i];
    if (xml == 0U) {
      if (c == '&') n++;
    } else {
      n += c == '&' ? 5U : c == '<' || c == '>' ? 4U : 1U;
    }
    i++;
  }
  return n;
}
#undef SX_CELLS

/* Both query grammars split raw text before decoding either side of a field. */
static inline size_t sx_field_end(_array const uint8_t *s, size_t start, size_t len, _out size_t *equal)
  _requires(start <= len && len <= s._length)
  _ensures(start <= *equal && *equal <= return && return <= len)
  _ensures(return < len ==> s[return] == 38)
  _ensures(*equal < return ==> s[*equal] == 61)
  _ensures(_forall(size_t k, (start <= k && k < return) ==> s[k] != 38))
  _ensures(_forall(size_t k, (start <= k && k < *equal) ==> s[k] != 61))
{
  size_t end = femu_svc_find(s, start, len, '&');
  *equal = femu_svc_find(s, start, end, '=');
  return end;
}

/* The lenient form decoder keeps this intermediate result for invalid escapes or invalid UTF-8. */
static inline void sx_form_spaces(_array const uint8_t *s, size_t len, _array uint8_t *out)
  _requires(len <= s._length && len <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t k, k < len ==> out[k] == (s[k] == 43 ? 32 : s[k])))
  _ensures(_forall(size_t k, (len <= k && k < out._length) ==> out[k] == _old(out[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && len <= out._length && out._length == _old(out._length))
    _invariant(_forall(size_t k, k < i ==> out[k] == (s[k] == 43 ? 32 : s[k])))
    _invariant(_forall(size_t k, (i <= k && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(len - i)
  {
    out[i] = s[i] == '+' ? (uint8_t)' ' : s[i];
    i++;
  }
}

#define SX_NIBBLE(c) (((c) >= 48 && (c) <= 57) ? (_specint)(c) - 48 : ((c) >= 65 && (c) <= 70) ? (_specint)(c) - 55 : \
                      ((c) >= 97 && (c) <= 102) ? (_specint)(c) - 87 : -1)
static inline int sx_nibble(uint8_t c)
  _ensures(return == (c >= 48 && c <= 57 ? (_specint)c - 48 : c >= 65 && c <= 70 ? (_specint)c - 55 :
                      c >= 97 && c <= 102 ? (_specint)c - 87 : -1))
{
  if (c >= '0' && c <= '9') return (int)(c - '0');
  if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
  if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
  return -1;
}

static inline int64_t sx_sat_add(int64_t a, int64_t b)
  _ensures((_specint)return == ((_specint)a + (_specint)b > 9223372036854775807 ? 9223372036854775807 :
                                (_specint)a + (_specint)b < -9223372036854775808 ? -9223372036854775808 : (_specint)a + (_specint)b))
{
  if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
  if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
  return a + b;
}

static inline bool sx_is_space(uint8_t c)
  _ensures(return == (c == 32 || (c >= 9 && c <= 13)))
{ return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0BU || c == 0x0CU; }

#define SX_ESCAPED(s, at, n) ((_specint)at + 3 <= (_specint)n && (s)[at] == 37 && SX_NIBBLE(s[at + 1]) >= 0 && SX_NIBBLE(s[at + 2]) >= 0)

/* Invalid escapes consume just the percent sign. A decoded plus is never changed into a space. */
static inline uint8_t sx_percent_step(_array const uint8_t *s, size_t len, size_t at, _out size_t *next)
  _requires(at < len && len <= s._length)
  _ensures(*next > at && *next <= len && (_specint)*next <= (_specint)at + 3)
  _ensures(*next == (SX_ESCAPED(s, at, len) ? at + 3 : at + 1))
  _ensures(SX_ESCAPED(s, at, len) ==> (_specint)return == 16 * SX_NIBBLE(s[at + 1]) + SX_NIBBLE(s[at + 2]))
  _ensures(!SX_ESCAPED(s, at, len) ==> return == s[at])
{
  if (s[at] == '%' && len - at >= 3U) {
    int high = sx_nibble(s[at + 1U]);
    int low = sx_nibble(s[at + 2U]);
    if (high >= 0 && low >= 0) {
      *next = at + 3U;
      return (uint8_t)(high * 16 + low);
    }
  }
  *next = at + 1U;
  return s[at];
}
#undef SX_ESCAPED

/* One complete escape consumes three bytes, every other step one. Input without escapes is copied verbatim. */
static inline size_t sx_decode(_array const uint8_t *s, size_t len, _array uint8_t *out)
  _requires(len <= s._length && len <= out._length)
  _ensures(return <= len && (_specint)len <= 3 * (_specint)return)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
  _ensures(_forall(size_t j, j < len ==> s[j] != 37) ==> (return == len && _forall(size_t j, j < len ==> out[j] == s[j])))
{
  size_t at = 0U, n = 0U;
  while (at < len)
    _invariant(n <= at && at <= len && len <= s._length && len <= out._length && out._length == _old(out._length))
    _invariant((_specint)at <= 3 * (_specint)n)
    _invariant(_forall(size_t j, (n <= j && j < out._length) ==> out[j] == _old(out[j])))
    _invariant(_forall(size_t j, j < len ==> s[j] != 37) ==> (n == at && _forall(size_t j, j < n ==> out[j] == s[j])))
    _decreases(len - at)
  {
    size_t next;
    uint8_t c = sx_percent_step(s, len, at, &next);
    out[n] = c;
    at = next;
    n++;
  }
  return n;
}

/* The canonical table needs one spare slot. The raw occurrence table already includes the final field. */
static inline size_t sx_slots(size_t count, bool spare, size_t available)
  _ensures((_specint)return == ((_specint)count + (spare ? 1 : 0) <= (_specint)available ?
                                 (_specint)count + (spare ? 1 : 0) : 0))
  _ensures(return <= available)
{
  if (count > available || (spare && count == available)) return 0U;
  return spare ? count + 1U : count;
}


/* Decode the even, nonempty hexadecimal signature representation. Zero is failure. */
#define SX_PAIR(s, i) (SX_NIBBLE(s[2 * (i)]) >= 0 && SX_NIBBLE(s[2 * (i) + 1]) >= 0)
static inline size_t sx_unhex(_array const uint8_t *s, size_t len, _array uint8_t *out, size_t cap)
  _requires(len <= s._length && cap <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return <= cap && (return > 0 ==> 2 * (_specint)return == (_specint)len))
  _ensures((return > 0) == (len > 0 && len % 2 == 0 && len / 2 <= cap && _forall(size_t j, j < len / 2 ==> SX_PAIR(s, j))))
  _ensures(_forall(size_t j, j < return ==> (_specint)out[j] == 16 * SX_NIBBLE(s[2 * j]) + SX_NIBBLE(s[2 * j + 1])))
  _ensures(_forall(size_t j, (cap <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  if (len == 0U || len % 2U != 0U || len / 2U > cap) return 0U;
  size_t n = len / 2U;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n > 0 && n <= cap && cap <= out._length && out._length == _old(out._length))
    _invariant(2 * (_specint)n == (_specint)len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> SX_PAIR(s, j)))
    _invariant(_forall(size_t j, j < i ==> (_specint)out[j] == 16 * SX_NIBBLE(s[2 * j]) + SX_NIBBLE(s[2 * j + 1])))
    _invariant(_forall(size_t j, (i <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(n - i)
  {
    int hi = sx_nibble(s[2U * i]);
    int lo = sx_nibble(s[2U * i + 1U]);
    if (hi < 0 || lo < 0) {
      _assert(!SX_PAIR(s, i));
      return 0U;
    }
    out[i] = (uint8_t)(hi * 16 + lo);
    i++;
  }
  return n;
}
#undef SX_PAIR
#undef SX_NIBBLE

#define SX_SPACE(c) ((c) == 32 || ((c) >= 9 && (c) <= 13))
static inline size_t sx_run_end(_array const uint8_t *s, size_t at, size_t len, bool spaces)
  _requires(at <= len && len <= s._length)
  _ensures(at <= return && return <= len)
  _ensures(return < len ==> SX_SPACE(s[return]) != spaces)
  _ensures(_forall(size_t k, (at <= k && k < return) ==> SX_SPACE(s[k]) == spaces))
{
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> SX_SPACE(s[k]) == spaces))
    _decreases(len - i)
  {
    if (sx_is_space(s[i]) != spaces) break;
    i++;
  }
  return i;
}
#undef SX_SPACE

/* The basic UTC form is sixteen bytes with literal T and Z at fixed offsets. */
#define SX_DATE_CHAR(s, i) ((i) == 8 ? (s)[i] == 84 : (i) == 15 ? (s)[i] == 90 : ((s)[i] >= 48 && (s)[i] <= 57))
static inline bool sx_date_shape(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 16 && _forall(size_t k, k < 16 ==> SX_DATE_CHAR(s, k))))
{
  if (len != 16U) return false;
  size_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && len == 16 && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> SX_DATE_CHAR(s, k)))
    _decreases(16 - i)
  {
    uint8_t c = s[i];
    if (i == 8U) {
      if (c != 'T') return false;
    } else if (i == 15U) {
      if (c != 'Z') return false;
    } else if (c < '0' || c > '9') return false;
    i++;
  }
  return true;
}
#undef SX_DATE_CHAR

/* Expand YYYYMMDDThhmmssZ to the byte positions expected by the RFC 3339 parser. */
#define SX_ISO_CHAR(s, i) ((i) < 4 ? (s)[i] : (i) == 4 || (i) == 7 ? 45 : (i) < 7 ? s[i - 1] : \
                           (i) < 13 ? s[i - 2] : (i) == 13 || (i) == 16 ? 58 : (i) < 16 ? s[i - 3] : s[i - 4])
static inline void sx_expand_date(_array const uint8_t *s, _array uint8_t *out)
  _requires(s._length >= 16 && out._length == 20)
  _ensures(out._length == 20)
  _ensures(_forall(size_t k, k < 20 ==> out[k] == SX_ISO_CHAR(s, k)))
{
  size_t i = 0U;
  while (i < 20U)
    _invariant(i <= 20 && s._length >= 16 && out._length == 20)
    _invariant(_forall(size_t k, k < i ==> out[k] == SX_ISO_CHAR(s, k)))
    _decreases(20 - i)
  {
    uint8_t c;
    if (i < 4U) c = s[i];
    else if (i == 4U || i == 7U) c = '-';
    else if (i < 7U) c = s[i - 1U];
    else if (i < 13U) c = s[i - 2U];
    else if (i == 13U || i == 16U) c = ':';
    else if (i < 16U) c = s[i - 3U];
    else c = s[i - 4U];
    out[i] = c;
    i++;
  }
}
#undef SX_ISO_CHAR

/* A request precisely at expiry is still valid. The skew allowance precedes the expiry test. */
enum { SX_VALID, SX_DURATION, SX_FUTURE, SX_EXPIRED };
static inline int sx_signed_time(int64_t date, uint64_t seconds, int64_t now)
  _ensures(return == (seconds == 0 || seconds > 604800 ? 1 :
            (_specint)date > (_specint)now + 900 ? 2 :
            (_specint)now > (_specint)date + (_specint)seconds ? 3 : 0))
{
  if (seconds == 0U || seconds > 604800U) return SX_DURATION;
  if (date > sx_sat_add(now, 900LL)) return SX_FUTURE;
  if (now > sx_sat_add(date, (int64_t)seconds)) return SX_EXPIRED;
  return SX_VALID;
}

/* The detailed error must not print a saturated timestamp. */
static inline bool sx_expiry(int64_t date, int64_t seconds, _out int64_t *expires)
  _ensures(return == ((_specint)date + (_specint)seconds >= -9223372036854775808 &&
                      (_specint)date + (_specint)seconds <= 9223372036854775807))
  _ensures((_specint)*expires == (return ? (_specint)date + (_specint)seconds : 0))
{
  *expires = 0;
  if (seconds > 0 && date > INT64_MAX - seconds) return false;
  if (seconds < 0 && date < INT64_MIN - seconds) return false;
  *expires = date + seconds;
  return true;
}

static inline bool sx_signature_missing(bool signature, bool algorithm, bool credential, bool date, bool expires, bool headers)
  _ensures(return == (!signature && algorithm && credential && date && expires && headers))
{
  return !signature && algorithm && credential && date && expires && headers;
}

/* Only contradictory repeated date or expiry values are refused. */
enum { SX_IGNORE, SX_RECORD, SX_CONFLICT };
static inline int sx_occurrence(bool matches, bool seen, bool same_value)
  _ensures(return == (!matches ? 0 : !seen ? 1 : same_value ? 0 : 2))
{
  if (!matches) return SX_IGNORE;
  if (!seen) return SX_RECORD;
  return same_value ? SX_IGNORE : SX_CONFLICT;
}

/* A zero result signals an impossible reservation. Every call appends at least one byte. */
static inline size_t sx_grow(size_t capacity, size_t used, size_t extra, size_t limit)
  _requires(used <= capacity && capacity <= limit && extra > 0 && limit >= 256)
  _ensures((return == 0) == ((_specint)used + (_specint)extra > (_specint)limit))
  _ensures(return != 0 ==> (capacity <= return && (_specint)used + (_specint)extra <= (_specint)return && return <= limit))
  _ensures((_specint)used + (_specint)extra <= (_specint)capacity ==> return == capacity)
  _ensures((return > capacity && return > 256) ==> (_specint)return < 2 * ((_specint)used + (_specint)extra))
{
  if (extra > limit - used) return 0U;
  size_t need = used + extra;
  size_t cap = capacity == 0U ? 256U : capacity;
  while (cap < need)
    _invariant(used <= capacity && capacity <= cap && cap <= limit && cap > 0)
    _invariant(need == used + extra && extra > 0 && need <= limit)
    _invariant(need <= capacity ==> cap == capacity)
    _invariant((cap > capacity && cap > 256) ==> (_specint)cap < 2 * (_specint)need)
    _decreases(limit - cap)
  {
    if (cap > limit / 2U) return need;
    cap *= 2U;
  }
  return cap;
}

enum { SX_ORDINARY, SX_HOST, SX_PAYLOAD };
static inline int sx_header_mode(bool strip_port, bool host, bool payload)
  _ensures(return == (strip_port && host ? 1 : payload ? 2 : 0))
{
  if (strip_port && host) return SX_HOST;
  return payload ? SX_PAYLOAD : SX_ORDINARY;
}

/* Calling the verifier requires a complete credential, a nonempty decoded signature and the supported algorithm. */
static inline bool sx_signature_fields(bool algorithm, bool date, bool credential, bool scope, size_t signature_bytes)
  _ensures(return == (algorithm && date && credential && scope && signature_bytes > 0))
{
  return algorithm && date && credential && scope && signature_bytes != 0U;
}

#endif
