#ifndef FEMU_STORAGE_BOUNDARY_SCAN_H
#define FEMU_STORAGE_BOUNDARY_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The parameters of a multipart Content-Type header (femu_storage.c, extract_multipart_boundary): where one
 * parameter ends, and the boundary's value. */

_include_pulse(FemuStorageBoundaryScan,
  let rec param_end (s: Seq.seq FStar.UInt8.t) (i hi: nat) (q: nat) : Tot nat (decreases (if i < hi then hi - i else 0)) =
    if i >= hi || i >= Seq.length s then i
    else
      let c = FStar.UInt8.v (Seq.index s i) in
      if q = 0 && c = 59 then i else param_end s (i + 1) hi (if c = 34 then (if q = 0 then 1 else 0) else q)

  let rec param_end_range (s: Seq.seq FStar.UInt8.t) (i hi: nat) (q: nat)
    : Lemma (requires i <= hi /\ hi <= Seq.length s)
            (ensures i <= param_end s i hi q /\ param_end s i hi q <= hi
                     /\ (param_end s i hi q < hi ==> FStar.UInt8.v (Seq.index s (param_end s i hi q)) = 59))
            (decreases (hi - i)) =
    if i >= hi then ()
    else
      let c = FStar.UInt8.v (Seq.index s i) in
      if q = 0 && c = 59 then () else param_end_range s (i + 1) hi (if c = 34 then (if q = 0 then 1 else 0) else q)
)

#define FEMU_STORAGE_PARAM_END(s, i, hi, q) \
  (_specint)_inline_pulse(FemuStorageBoundaryScan.param_end (reveal val_##s) $((_specint)(i)) $((_specint)(hi)) $((_specint)(q)))

/* Where the parameter starting at `lo` ends: the first `;` outside double quotes, or `hi`. */
static inline size_t femu_storage_param_end(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures((_specint)return == FEMU_STORAGE_PARAM_END(s, lo, hi, 0))
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> s[return] == 59)
{
  _ghost_stmt(FemuStorageBoundaryScan.param_end_range (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(hi)) 0);
  size_t i = lo;
  uint8_t quoted = 0U;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && quoted <= 1)
    _invariant(FEMU_STORAGE_PARAM_END(s, i, hi, quoted) == FEMU_STORAGE_PARAM_END(s, lo, hi, 0))
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (quoted == 0U && c == 59U) return i;
    if (c == 34U) quoted = quoted == 0U ? 1U : 0U;
    i++;
  }
  return i;
}

/* The bytes from `a` to `b` make a boundary: 1 to 70 of them, each printable ASCII (0x20..0x7E). */
static inline bool femu_storage_boundary_text_ok(_array const uint8_t *s, size_t a, size_t b)
  _requires(a <= b && b <= s._length)
  _ensures(return == (b - a >= 1 && b - a <= 70 && _forall(size_t k, (a <= k && k < b) ==> (s[k] >= 32 && s[k] <= 126))))
{
  if (b - a < 1U || b - a > 70U) return false;
  size_t k = a;
  while (k < b)
    _invariant(a <= k && k <= b && b <= s._length)
    _invariant(_forall(size_t j, (a <= j && j < k) ==> (s[j] >= 32 && s[j] <= 126)))
    _decreases(b - k)
  {
    uint8_t c = s[k];
    if (c < 32U || c > 126U) return false;
    k++;
  }
  return true;
}

/* The boundary from the value between `lo` and `hi`: without one pair of surrounding double quotes, and then
 * femu_storage_boundary_text_ok. False when it is not such a boundary. */
static inline bool femu_storage_boundary_value(_array const uint8_t *s, size_t lo, size_t hi, _out size_t *vlo,
                                               _out size_t *vhi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(*vlo == ((hi - lo >= 2 && s[lo] == 34 && s[hi - 1] == 34) ? lo + 1 : lo))
  _ensures(*vhi == ((hi - lo >= 2 && s[lo] == 34 && s[hi - 1] == 34) ? hi - 1 : hi))
  _ensures(*vlo <= *vhi && *vhi <= hi)
  _ensures(return == (*vhi - *vlo >= 1 && *vhi - *vlo <= 70 &&
                      _forall(size_t k, (*vlo <= k && k < *vhi) ==> (s[k] >= 32 && s[k] <= 126))))
{
  if (hi - lo >= 2U && s[lo] == 34U && s[hi - 1U] == 34U) {
    size_t a = lo + 1U;
    size_t b = hi - 1U;
    *vlo = a;
    *vhi = b;
    return femu_storage_boundary_text_ok(s, a, b);
  }
  *vlo = lo;
  *vhi = hi;
  return femu_storage_boundary_text_ok(s, lo, hi);
}

#endif
