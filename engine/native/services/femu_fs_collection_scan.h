#ifndef FEMU_FS_COLLECTION_SCAN_H
#define FEMU_FS_COLLECTION_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The collection a document path lies in (femu_fs_managed_export.c): paths alternate collection and document ids. */

_include_pulse(FemuFsCollectionScan,
  let rec slashes (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0
    else slashes s (i - 1) + (if FStar.UInt8.v (Seq.index s (i - 1)) = 47 then 1 else 0)

  let even (s: Seq.seq FStar.UInt8.t) (i: nat) : nat = if slashes s i % 2 = 0 then 1 else 0

  let step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s)
            (ensures even s (i + 1) == (if FStar.UInt8.v (Seq.index s i) = 47 then 1 - even s i else even s i)) = ()
)

/* 1 when an even number of slashes lies before `i`: the segment there is a collection id. */
#define FEMU_FS_PATH_EVEN(s, i) ((_specint)_inline_pulse(FemuFsCollectionScan.even (reveal val_##s) $((_specint)(i))))

/* The last collection id that a slash ends, from `*lo` to `*hi`; false when the path has no slash. */
static inline bool femu_fs_last_collection(_array const uint8_t *s, size_t len, _out size_t *lo, _out size_t *hi)
  _requires(len <= s._length)
  _ensures(!return ==> (*lo == 0 && *hi == 0 && _forall(size_t k, k < len ==> s[k] != 47)))
  _ensures(return ==> (*lo <= *hi && *hi < len && s[*hi] == 47 && FEMU_FS_PATH_EVEN(s, *hi) == 1))
  _ensures(return ==> ((*lo == 0 || s[*lo - 1] == 47) && _forall(size_t k, (*lo <= k && k < *hi) ==> s[k] != 47)))
  _ensures(return ==> _forall(size_t k, (*hi < k && k < len && s[k] == 47) ==> FEMU_FS_PATH_EVEN(s, k) == 0))
{
  size_t a = 0U;
  size_t b = 0U;
  size_t start = 0U;
  bool found = false;
  bool even = true;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && start <= i)
    _invariant(FEMU_FS_PATH_EVEN(s, i) == (even ? 1 : 0))
    _invariant((start == 0 || s[start - 1] == 47) && _forall(size_t k, (start <= k && k < i) ==> s[k] != 47))
    _invariant(!found ==> (a == 0 && b == 0 && start == 0 && even))
    _invariant(found ==> (a <= b && b < i && s[b] == 47 && FEMU_FS_PATH_EVEN(s, b) == 1))
    _invariant(found ==> ((a == 0 || s[a - 1] == 47) && _forall(size_t k, (a <= k && k < b) ==> s[k] != 47)))
    _invariant(found ==> _forall(size_t k, (b < k && k < i && s[k] == 47) ==> FEMU_FS_PATH_EVEN(s, k) == 0))
    _decreases(len - i)
  {
    _ghost_stmt(FemuFsCollectionScan.step (reveal val_s) (SizeT.v $(i)));
    uint8_t c = s[i];
    bool slash = c == 47U;
    bool take = slash && even;
    a = take ? start : a;
    b = take ? i : b;
    found = found || take;
    start = slash ? i + 1U : start;
    even = slash ? !even : even;
    i++;
  }
  *lo = a;
  *hi = b;
  return found;
}

#endif
