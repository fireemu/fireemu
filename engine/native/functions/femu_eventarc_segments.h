#ifndef FEMU_EVENTARC_SEGMENTS_H
#define FEMU_EVENTARC_SEGMENTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pal.h"

/* `lit[0..m)` stands at `s[at..at+m)` inside `s[0..n)`. */
static inline bool femu_ea_match_at(_array const uint8_t *s, size_t n, size_t at, _array const uint8_t *lit, size_t m)
  _requires(n <= s._length && m <= lit._length && at <= n)
  _ensures(return == (m <= n - at && _forall(size_t j, j < m ==> s[at + j] == lit[j])))
{
  if (m > n - at) return false;
  for (size_t i = 0U; i < m; i++)
    _invariant(i <= m && m <= n - at && at <= n && n <= s._length && m <= lit._length)
    _invariant(_forall(size_t j, j < i ==> s[at + j] == lit[j]))
  {
    if (s[at + i] != lit[i]) return false;
  }
  return true;
}

/* The first index in `s[from..n)` that holds `c`, or `n`. */
static inline size_t femu_ea_find_byte(_array const uint8_t *s, size_t from, size_t n, uint8_t c)
  _requires(from <= n && n <= s._length)
  _ensures(from <= return && return <= n)
  _ensures(return < n ==> s[return] == c)
  _ensures(_forall(size_t k, (from <= k && k < return) ==> s[k] != c))
{
#if !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)
  /* Same result as the loop below, which is what the proof covers. */
  const uint8_t *hit = from < n ? memchr(s + from, c, n - from) : NULL;
  return hit == NULL ? n : (size_t)(hit - s);
#else
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> s[k] != c))
    _decreases(n - i)
  {
    if (s[i] == c) return i;
    i++;
  }
  return n;
#endif
}

/* The first byte of `s[from..n)` other than `c`, or `n` (the route's leading slashes). */
static inline size_t femu_ea_skip_byte(_array const uint8_t *s, size_t from, size_t n, uint8_t c)
  _requires(from <= n && n <= s._length)
  _ensures(from <= return && return <= n)
  _ensures(return < n ==> s[return] != c)
  _ensures(_forall(size_t k, (from <= k && k < return) ==> s[k] == c))
{
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> s[k] == c))
    _decreases(n - i)
  {
    if (s[i] != c) return i;
    i++;
  }
  return n;
}

/* The first position `p >= from` where `lit[0..m)` stands inside `s[0..n)`, or `n` when there is none. */
static inline size_t femu_ea_find_text(_array const uint8_t *s, size_t n, size_t from, _array const uint8_t *lit,
                                       size_t m)
  _requires(n <= s._length && m <= lit._length && from <= n && m > 0)
  _ensures(from <= return && return <= n)
  _ensures(return < n ==> (m <= n - return && _forall(size_t j, j < m ==> s[return + j] == lit[j])))
  _ensures(_forall(size_t p, (from <= p && p < return) ==>
                                 !(m <= n - p && _forall(size_t j, j < m ==> s[p + j] == lit[j]))))
{
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length && m <= lit._length && m > 0)
    _invariant(_forall(size_t p, (from <= p && p < i) ==>
                                     !(m <= n - p && _forall(size_t j, j < m ==> s[p + j] == lit[j]))))
    _decreases(n - i)
  {
    if (femu_ea_match_at(s, n, i, lit, m)) return i;
    i++;
  }
  return n;
}

/* A named path component such as "projects/demo". The prefix includes the opening slash when required and the slash before the ID. Return the next slash or n, and zero if the prefix or ID is missing. */
static inline size_t femu_ea_resource_end(_array const uint8_t *s, size_t n, size_t from, _array const uint8_t *prefix, size_t m)
  _requires(from <= n && n <= s._length && m > 0 && m <= prefix._length)
  _ensures(return == 0 || (from + m < return && return <= n))
  _ensures((return > 0) == (m < n - from && s[from + m] != 47 && _forall(size_t j, j < m ==> s[from + j] == prefix[j])))
  _ensures((return > 0 && return < n) ==> s[return] == 47)
  _ensures(_forall(size_t k, (from + m <= k && k < return) ==> s[k] != 47))
{
  if (m >= n - from) return 0U;
  if (!femu_ea_match_at(s, n, from, prefix, m)) return 0U;
  size_t start = from + m;
  if (s[start] == '/') return 0U;
  return femu_ea_find_byte(s, start, n, '/');
}

/* The first exact name followed by a separator. In queries the boundaries are '&' and '='. In the location list both are NUL. */
_include_pulse(EaNames,
  let ends_at (s name: Seq.seq FStar.UInt8.t) (p m: nat) (before after: int) : prop =
    m <= p /\ p < Seq.length s /\ m <= Seq.length name
    /\ FStar.UInt8.v (Seq.index s p) == after
    /\ (p > m ==> FStar.UInt8.v (Seq.index s (p - m - 1)) == before)
    /\ (forall (j: SizeT.t). SizeT.v j < m ==> FStar.UInt8.v (Seq.index s (p - m + SizeT.v j)) == FStar.UInt8.v (Seq.index name (SizeT.v j)))
)

#define FEMU_EA_NAME_END(p) \
  ((_Bool)_inline_pulse(EaNames.ends_at (reveal val_s) (reveal val_name) (SizeT.v $(p)) (SizeT.v $(m)) (UInt8.v $(before)) (UInt8.v $(after))))

#define FEMU_EA_QUERY_END(p) \
  ((_Bool)_inline_pulse(EaNames.ends_at (reveal val_q) (reveal val_name) (SizeT.v $(p)) (SizeT.v $(m)) 38 61))

/* Verify both separators and every byte of the name immediately before the potential end marker. */
static inline bool femu_ea_name_ends_at(_array const uint8_t *s, size_t n, size_t end, _array const uint8_t *name, size_t m,
                                       uint8_t before, uint8_t after)
  _requires(n <= s._length && m <= name._length)
  _ensures(return ==> end < n && FEMU_EA_NAME_END(end))
  _ensures((!return && end < n) ==> !FEMU_EA_NAME_END(end))
{
  if (end >= n || m > end) return false;
  if (s[end] != after) return false;
  if (end > m && s[end - m - 1U] != before) return false;
  return femu_ea_match_at(s, n, end - m, name, m);
}

static inline size_t femu_ea_delimited(_array const uint8_t *s, size_t n, _array const uint8_t *name, size_t m,
                                       uint8_t before, uint8_t after)
  _requires(n <= s._length && m <= name._length)
  _ensures(return <= n)
  _ensures(return < n ==> FEMU_EA_NAME_END(return))
  _ensures(_forall(size_t p, p < return ==> !FEMU_EA_NAME_END(p)))
{
  if (m >= n) return n;
  size_t i = m;
  while (i < n)
    _invariant(m <= i && i <= n && n <= s._length && m <= name._length)
    _invariant(_forall(size_t p, p < i ==> !FEMU_EA_NAME_END(p)))
    _decreases(n - i)
  {
    size_t end = femu_ea_find_byte(s, i, n, after);
    _assert(_forall(size_t p, p < end ==> !FEMU_EA_NAME_END(p)));
    if (end == n) return n;
    if (femu_ea_name_ends_at(s, n, end, name, m, before, after)) {
      return end;
    } else {
      _assert(end < n);
      _assert(!FEMU_EA_NAME_END(end));
      _assert(_forall(size_t p, p <= end ==> !FEMU_EA_NAME_END(p)));
      i = end + 1U;
    }
  }
  return n;
}

/* The first value for a fixed query key, even if the value is empty. An absent key has offset and length zero. */
static inline size_t query_param(_array const uint8_t *q, size_t n, _array const uint8_t *name, size_t m, _out size_t *at)
  _requires(n <= q._length && m <= name._length)
  _ensures(*at <= n && return <= n - *at)
  _ensures(*at == 0 ==> return == 0)
  _ensures(_forall(size_t p, (p < n && p + 1 == *at) ==> FEMU_EA_QUERY_END(p)))
  _ensures(_forall(size_t p, (p < n && (*at == 0 || p + 1 < *at)) ==> !FEMU_EA_QUERY_END(p)))
  _ensures(_forall(size_t k, (*at <= k && k < *at + return) ==> q[k] != 38))
  _ensures((*at > 0 && *at + return < n) ==> q[*at + return] == 38)
{
  *at = 0U;
  size_t eq = femu_ea_delimited(q, n, name, m, '&', '=');
  if (eq == n) return 0U;
  size_t first = eq + 1U;
  size_t end = femu_ea_find_byte(q, first, n, '&');
  *at = first;
  return end - first;
}

/* The old operation-name buffer kept the first 511 bytes of the parent, stopping before the first "/channels/". */
static inline size_t parent_of(_array const uint8_t *s, size_t n, _array const uint8_t *marker, size_t m)
  _requires(n <= s._length && m <= marker._length && m > 0)
  _ensures(return <= n && return <= 511)
  _ensures((return < n && return < 511) ==> (m <= n - return && _forall(size_t j, j < m ==> s[return + j] == marker[j])))
  _ensures(_forall(size_t p, p < return ==> !(m <= n - p && _forall(size_t j, j < m ==> s[p + j] == marker[j]))))
{
  size_t end = femu_ea_find_text(s, n, 0U, marker, m);
  return end < 511U ? end : 511U;
}

/* Refusal metadata uses a single service and method pair. Unknown route numbers select the default service and an empty method. */
static inline uint32_t femu_ea_rpc_index(uint32_t kind)
  _ensures(return == (kind <= 6 ? kind : 0))
{
  return kind <= 6U ? kind : 0U;
}

#endif
