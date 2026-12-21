#ifndef FEMU_SVC_PROPERTY_H
#define FEMU_SVC_PROPERTY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A canonical spelling needs at most one escape per byte and two delimiters per segment. */
static inline uint64_t femu_svc_path_capacity(uint64_t length, uint64_t limit)
  _ensures((_specint)return == ((_specint)length * 4 + 4 > limit ? 0 : (_specint)length * 4 + 4))
  _ensures(return != 0 ==> length < return && return <= limit)
{
  if (limit < 4U || length > (limit - 4U) / 4U) return 0U;
  return length * 4U + 4U;
}

/* Canonicalization consumes any escaped byte. Validation has a different stopping rule on malformed escapes. */
_include_pulse(SvcCanonical,
  let rec stop (s: Seq.seq FStar.UInt8.t) (len i: nat)
    : Tot nat (decreases (if i < len then len - i else 0)) =
    if i >= len || i >= Seq.length s then i
    else let c = FStar.UInt8.v (Seq.index s i) in
         if c = 96 then i
         else if c = 92 && i + 1 < len then stop s len (i + 2)
         else stop s len (i + 1)
)
#define FEMU_SVC_CANONICAL_STOP(pos) ((_specint)_inline_pulse(SvcCanonical.stop (reveal val_s) (SizeT.v $(len)) (SizeT.v $(pos))))

static inline size_t femu_svc_quoted_end(_array const uint8_t *s, size_t start, size_t len)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> s[return] == 96)
  _ensures((_specint)return == FEMU_SVC_CANONICAL_STOP(start))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && len <= s._length)
    _invariant(FEMU_SVC_CANONICAL_STOP(i) == FEMU_SVC_CANONICAL_STOP(start))
    _decreases(len - i)
  {
    if (s[i] == 96U) return i;
    if (s[i] == 92U && len - i > 1U) i += 2U;
    else i++;
  }
  return i;
}

#define FEMU_SVC_LESS(x, nx, y, ny) \
  (((nx) < (ny) && _forall(size_t j, j < (nx) ==> (x)[j] == (y)[j])) || \
    _exists(size_t k, k < (nx) && k < (ny) && (x)[k] < (y)[k] && \
            _forall(size_t j, j < k ==> (x)[j] == (y)[j])))

/* The first unequal byte decides. Only equal prefixes compare by length. */
static inline int femu_svc_key_order(_array const uint8_t *a, size_t na, _array const uint8_t *b, size_t nb)
  _requires(na <= a._length && nb <= b._length)
  _ensures(-1 <= return && return <= 1)
  _ensures((return < 0) == FEMU_SVC_LESS(a, na, b, nb))
  _ensures((return > 0) == FEMU_SVC_LESS(b, nb, a, na))
  _ensures((return == 0) == (na == nb && _forall(size_t j, j < na ==> a[j] == b[j])))
{
  size_t i = 0U;
  size_t common = na < nb ? na : nb;
  while (i < common)
    _invariant(common == (na < nb ? na : nb) && i <= common && na <= a._length && nb <= b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(na - i)
  {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    i++;
  }
  if (na == nb) return 0;
  return na < nb ? -1 : 1;
}

static inline bool fs_key_before(_array const uint8_t *a, size_t na, _array const uint8_t *b, size_t nb)
  _requires(na <= a._length && nb <= b._length)
  _ensures(return == FEMU_SVC_LESS(a, na, b, nb))
{
  return femu_svc_key_order(a, na, b, nb) < 0;
}

#undef FEMU_SVC_LESS

/* Write one property byte, inserting the escape first if it fits. The last slot may hold only the escape. */
static inline size_t femu_svc_property_byte(_array uint8_t *out, size_t cap, size_t at, bool plain, uint8_t c)
  _requires(at <= cap && cap <= out._length)
  _ensures(at <= return && return <= cap && out._length == _old(out._length))
  _ensures(return == (at == cap ? at : !plain && (c == 92 || c == 96) && cap - at >= 2 ? at + 2 : at + 1))
  _ensures(at < cap ==> out[at] == (!plain && (c == 92 || c == 96) ? 92 : c))
  _ensures(return - at == 2 ==> out[at + 1] == c)
  _ensures(_forall(size_t j, (j < at || (return <= j && j < out._length)) ==> out[j] == _old(out[j])))
{
  if (at == cap) return at;
  if (!plain && (c == 92U || c == 96U)) {
    out[at] = 92U;
    if (cap - at == 1U) return cap;
    out[at + 1U] = c;
    return at + 2U;
  }
  out[at] = c;
  return at + 1U;
}

/* Keep the F* type name intact under C11's stdbool macro. */
#pragma push_macro("bool")
#undef bool
_include_pulse(SvcProperty,
  let rec tail (s: Seq.seq FStar.UInt8.t) (plain: bool) (len i: nat)
    : Tot nat (decreases (if i < len then len - i else 0)) =
    if i >= len || i >= Seq.length s then (if plain then 0 else 1)
    else let c = FStar.UInt8.v (Seq.index s i) in
         (if not plain && (c = 92 || c = 96) then 2 else 1) + tail s plain len (i + 1)
)
#pragma pop_macro("bool")

#define FEMU_SVC_PROP_TAIL(pos) ((_specint)_inline_pulse(SvcProperty.tail (reveal val_s) $(plain) (SizeT.v $(len)) $((_specint)(pos))))
#define FEMU_SVC_PROP_END(offset, pos) ((_specint)(offset) + FEMU_SVC_PROP_TAIL(pos) > cap ? \
                                          (_specint)cap : (_specint)(offset) + FEMU_SVC_PROP_TAIL(pos))

/* Stop exactly at capacity or after the complete spelling. A quoted segment has a backtick on each side. */
static inline size_t fs_prop_put_segment(_array uint8_t *out, size_t cap, size_t start,
                                         _array const uint8_t *s, size_t len, bool plain)
  _requires(start <= cap && cap <= out._length && len <= s._length)
  _ensures(start <= return && return <= cap)
  _ensures((_specint)return == FEMU_SVC_PROP_END((_specint)start + (plain ? 0 : 1), 0))
  _ensures((!plain && start < cap) ==> out[start] == 96)
  _ensures((!plain && return < cap) ==> return > start && out[return - 1] == 96)
  _ensures(_forall(size_t j, (j < start || (return <= j && j < out._length)) ==> out[j] == _old(out[j])))
{
  if (start == cap) return cap;
  size_t o = start;
  if (!plain) {
    out[o] = 96U;
    o++;
  }
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && start <= o && o <= cap && cap <= out._length)
    _invariant(out._length == _old(out._length))
    _invariant(FEMU_SVC_PROP_END(o, i) == FEMU_SVC_PROP_END((_specint)start + (plain ? 0 : 1), 0))
    _invariant(!plain ==> o > start && out[start] == 96)
    _invariant(_forall(size_t j, (j < start || (o <= j && j < out._length)) ==> out[j] == _old(out[j])))
    _decreases(len - i)
  {
    if (o == cap) return cap;
    o = femu_svc_property_byte(out, cap, o, plain, s[i]);
    i++;
  }
  if (!plain && o < cap) {
    out[o] = 96U;
    o++;
  }
  return o;
}

/* Append a raw diagnostic segment only as far as the remaining buffer allows. */
static inline size_t femu_svc_property_room(size_t used, size_t cap, size_t length)
  _requires(used <= cap)
  _ensures(return == (length <= cap - used ? length : cap - used))
  _ensures((_specint)used + return <= cap && return <= length)
{
  return length < cap - used ? length : cap - used;
}

/* Back up to the start of a UTF-8 code point when the displayed prefix ends inside a character. */
static inline size_t femu_svc_property_cut(_array const uint8_t *s, size_t n, size_t room)
  _requires(n <= s._length)
  _ensures(return <= n && return <= room)
  _ensures(n <= room ==> return == n)
  _ensures((n > room && return > 0) ==> s[return] < 128 || s[return] >= 192)
  _ensures(_forall(size_t j, (return < j && j <= room && j < n) ==> 128 <= s[j] && s[j] < 192))
{
  if (n <= room) return n;
  size_t i = room;
  while (i > 0U)
    _invariant(i <= room && room < n && n <= s._length)
    _invariant(_forall(size_t j, (i < j && j <= room) ==> 128 <= s[j] && s[j] < 192))
    _decreases(i)
  {
    if (s[i] < 128U || s[i] >= 192U) return i;
    i--;
  }
  return 0U;
}

#endif
