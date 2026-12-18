#ifndef FEMU_AUTH_SHAPE_SCAN_H
#define FEMU_AUTH_SHAPE_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Shapes of Auth values (millisecond times, pending credentials, Base32 secrets, configuration mask paths), proved
 * with PAL. */

/* Milliseconds of a time given as whole seconds and nanoseconds below one second: `seconds * 1000 + nanos / 1000000`,
 * held at the int64 range instead of overflowing. */
static inline int64_t femu_auth_millis_at(int64_t seconds, uint32_t nanos)
  _requires(nanos < 1000000000)
  _ensures((_specint)return ==
           ((_specint)seconds * 1000 + (_specint)nanos / 1000000 > 9223372036854775807 ? 9223372036854775807 :
            ((_specint)seconds * 1000 + (_specint)nanos / 1000000 < -9223372036854775808 ? -9223372036854775808 :
             (_specint)seconds * 1000 + (_specint)nanos / 1000000)))
{
  int64_t extra = (int64_t)(nanos / 1000000U);
  if (seconds > 9223372036854775LL) return INT64_MAX;
  if (seconds < -9223372036854776LL) return INT64_MIN;
  if (seconds == -9223372036854776LL) {
    if (extra < 192LL) return INT64_MIN;
    return (seconds + 1LL) * 1000LL + (extra - 1000LL);
  }
  if (seconds == 9223372036854775LL && extra > 807LL) return INT64_MAX;
  return seconds * 1000LL + extra;
}

/* A pending credential `<base64url uid>.<key>`: at most `max` bytes, a non-empty uid before the first dot and a key
 * of exactly `key_chars` bytes after it. `*dot` is the first dot (or `len`). */
static inline bool femu_auth_pending_credential_dot(_array const uint8_t *p, size_t len, size_t max, size_t key_chars,
                                                    _out size_t *dot)
  _requires(len <= p._length)
  _ensures(*dot <= len && (*dot < len ==> p[*dot] == 46) && _forall(size_t j, j < *dot ==> p[j] != 46))
  _ensures(return == (len > 0 && len <= max && *dot > 0 && *dot < len && len - *dot - 1 == key_chars))
{
  *dot = femu_svc_find(p, 0U, len, 46U);
  return len > 0U && len <= max && *dot > 0U && *dot < len && len - *dot - 1U == key_chars;
}

/* `in` with ASCII lowercase letters made uppercase, into `out` (Base32 secrets are stored upper case). */
static inline void femu_auth_ascii_upper_copy(_array const uint8_t *in, size_t len, _array uint8_t *out, size_t out_len)
  _requires(len <= in._length && out._length == out_len && len <= out_len)
  _ensures(out._length == out_len)
  _ensures(_forall(size_t k, k < len ==> out[k] == ((in[k] >= 97 && in[k] <= 122) ? in[k] - 32 : in[k])))
{
#ifndef C2PULSE
  (void)out_len;
#endif
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= in._length && out._length == out_len && len <= out_len)
    _invariant(_forall(size_t k, k < i ==> out[k] == ((in[k] >= 97 && in[k] <= 122) ? in[k] - 32 : in[k])))
    _decreases(len - i)
  {
    uint8_t c = in[i];
    out[i] = c >= 97U && c <= 122U ? (uint8_t)(c - 32U) : c;
    i++;
  }
}

/* A configuration path split at its dots: `ends[k]` is where segment `k` stops (its dot, or `len` for the last), so
 * segment `k` runs from `ends[k - 1] + 1` (0 for the first). `false` when there are more than `cap` segments, with the
 * first `cap` ends written; `*count` is how many ends were written. Paths are at most 4 GiB. */
static inline bool femu_auth_dot_segments(_array const uint8_t *p, size_t len, _array uint32_t *ends, size_t cap,
                                          _out size_t *count)
  _requires(len <= p._length && len <= 4294967295 && ends._length == cap && cap > 0)
  _ensures(ends._length == cap && 0 < *count && *count <= cap)
  _ensures(_forall(size_t k, k < *count ==> (ends[k] <= len && (ends[k] < len ==> p[ends[k]] == 46))))
  _ensures(_forall(size_t k, (k + 1 < *count) ==> (ends[k] < ends[k + 1] && ends[k] < len)))
  _ensures(_forall(size_t j, j < ends[0] ==> p[j] != 46))
  _ensures(_forall(size_t k, (k + 1 < *count) ==> _forall(size_t j, (ends[k] < j && j < ends[k + 1]) ==> p[j] != 46)))
  _ensures(return == (ends[*count - 1] == len))
  _ensures(!return ==> *count == cap)
{
  *count = 0U;
  size_t start = 0U;
  size_t n = 0U;
  while (n < cap)
    _invariant(n <= cap && start <= len && len <= p._length && ends._length == cap && cap > 0)
    _invariant(n > 0 ==> (start == ends[n - 1] + 1 && ends[n - 1] < len))
    _invariant(n == 0 ==> start == 0)
    _invariant(_forall(size_t k, k < n ==> (ends[k] < len && p[ends[k]] == 46)))
    _invariant(_forall(size_t k, (k + 1 < n) ==> ends[k] < ends[k + 1]))
    _invariant(n > 0 ==> _forall(size_t j, j < ends[0] ==> p[j] != 46))
    _invariant(_forall(size_t k, (k + 1 < n) ==> _forall(size_t j, (ends[k] < j && j < ends[k + 1]) ==> p[j] != 46)))
    _decreases(cap - n)
  {
    size_t e = femu_svc_find(p, start, len, 46U);
    ends[n] = (uint32_t)e;
    n = n + 1U;
    if (e == len) {
      *count = n;
      return true;
    }
    start = e + 1U;
  }
  *count = n;
  return false;
}

#endif
