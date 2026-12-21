#ifndef FEMU_FS_LISTING_NAMES_H
#define FEMU_FS_LISTING_NAMES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Each allowed name starts at byte zero or immediately after a NUL and ends at the next NUL. A key spanning two entries is never a match. */
_include_pulse(FemuFsListingNames,
  let spelling_at (key names: FStar.Seq.seq FStar.UInt8.t) (n bytes k: nat) : prop =
    k + n < bytes
    /\ n <= FStar.Seq.length key
    /\ bytes <= FStar.Seq.length names
    /\ (k == 0 \/ FStar.UInt8.v (FStar.Seq.index names (k - 1)) == 0)
    /\ FStar.UInt8.v (FStar.Seq.index names (k + n)) == 0
    /\ (forall (at: nat). at < n ==>
      ~(FStar.UInt8.v (FStar.Seq.index key at) == 0)
      /\ FStar.UInt8.v (FStar.Seq.index key at) == FStar.UInt8.v (FStar.Seq.index names (k + at)))

  let has_spelling (key names: FStar.Seq.seq FStar.UInt8.t) (n bytes: nat) : prop =
    0 < n /\ n < bytes /\ (exists (k: nat). spelling_at key names n bytes k)

  let no_spelling_before (key names: FStar.Seq.seq FStar.UInt8.t) (n bytes i: nat) : prop =
    forall (k: nat). k < i ==> ~(spelling_at key names n bytes k)

  let intro_spelling (key names: FStar.Seq.seq FStar.UInt8.t) (n bytes k: nat)
    : Lemma
      (requires 0 < n /\ n < bytes /\ spelling_at key names n bytes k)
      (ensures has_spelling key names n bytes)
    = ()

  let no_spelling_all (key names: FStar.Seq.seq FStar.UInt8.t) (n bytes: nat)
    : Lemma
      (requires 0 < n /\ n < bytes /\ no_spelling_before key names n bytes (bytes - n))
      (ensures ~(has_spelling key names n bytes))
    = ()

  let step_none (key names: FStar.Seq.seq FStar.UInt8.t) (n bytes i: nat)
    : Lemma
      (requires no_spelling_before key names n bytes i /\ ~(spelling_at key names n bytes i))
      (ensures no_spelling_before key names n bytes (i + 1))
    = ()

  let mismatch_at (key names: FStar.Seq.seq FStar.UInt8.t) (n bytes i j: nat)
    : Lemma
      (requires j < n /\ n <= FStar.Seq.length key /\ bytes <= FStar.Seq.length names /\ i + n < bytes
                /\ (FStar.UInt8.v (FStar.Seq.index key j) == 0
                    \/ ~(FStar.UInt8.v (FStar.Seq.index key j) == FStar.UInt8.v (FStar.Seq.index names (i + j)))))
      (ensures ~(spelling_at key names n bytes i))
    = ()
)

static inline bool fs_list_known_parameter(_array const uint8_t *key, size_t n, _array const uint8_t *names, size_t bytes)
  _requires(n <= key._length && bytes <= names._length)
  _ensures((_Bool)_inline_pulse(b2t $(return) <==> FemuFsListingNames.has_spelling (reveal val_key) (reveal val_names) (SizeT.v $(n)) (SizeT.v $(bytes))))
{
  if (n == 0U || n >= bytes) return false;
  size_t i = 0U;
  while (i < bytes - n)
    _invariant(n > 0 && n < bytes && n <= key._length && bytes <= names._length && i <= bytes - n)
    _invariant((_Bool)_inline_pulse(FemuFsListingNames.no_spelling_before (reveal val_key) (reveal val_names) (SizeT.v $(n)) (SizeT.v $(bytes)) (SizeT.v $(i))))
    _decreases(bytes - n - i)
  {
    if ((i == 0U || names[i - 1U] == 0U) && names[i + n] == 0U) {
      size_t j = 0U;
      bool bad = false;
      while (j < n && !bad)
        _invariant(j <= n && i < bytes - n && n > 0 && n < bytes && n <= key._length && bytes <= names._length)
        _invariant((_Bool)_inline_pulse(FemuFsListingNames.no_spelling_before (reveal val_key) (reveal val_names) (SizeT.v $(n)) (SizeT.v $(bytes)) (SizeT.v $(i))))
        _invariant((i == 0 || names[i - 1] == 0) && names[i + n] == 0)
        _invariant(_forall(_specint at, (0 <= at && at < (_specint)j) ==> key[at] != 0 && key[at] == names[(_specint)i + at]))
        _invariant(bad ==> (j < n && (key[j] == 0 || key[j] != names[(_specint)i + (_specint)j])))
        _decreases((n - j) + (bad ? 0 : 1))
      {
        if (key[j] == 0U || key[j] != names[i + j]) {
          bad = true;
        } else {
          j++;
        }
      }
      if (!bad) {
        _ghost_stmt(FemuFsListingNames.intro_spelling (reveal val_key) (reveal val_names) (SizeT.v $(n)) (SizeT.v $(bytes)) (SizeT.v $(i)));
        return true;
      }
      _ghost_stmt(FemuFsListingNames.mismatch_at (reveal val_key) (reveal val_names) (SizeT.v $(n)) (SizeT.v $(bytes)) (SizeT.v $(i)) (SizeT.v $(j)));
      _ghost_stmt(FemuFsListingNames.step_none (reveal val_key) (reveal val_names) (SizeT.v $(n)) (SizeT.v $(bytes)) (SizeT.v $(i)));
      i++;
    } else {
      _ghost_stmt(FemuFsListingNames.step_none (reveal val_key) (reveal val_names) (SizeT.v $(n)) (SizeT.v $(bytes)) (SizeT.v $(i)));
      i++;
    }
  }
  _ghost_stmt(FemuFsListingNames.no_spelling_all (reveal val_key) (reveal val_names) (SizeT.v $(n)) (SizeT.v $(bytes)));
  return false;
}

#endif
