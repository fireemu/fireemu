#ifndef FEMU_FS_UTF16_H
#define FEMU_FS_UTF16_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* UTF-16 code units of UTF-8 text, as Firestore counts lengths in its messages (the WebChannel frame lengths of
 * femu_fs_webchannel.c, the pipeline source diagnostics' indexes). */

_include_pulse(FemuFsUtf16,
  let units_of (b: FStar.UInt8.t) : nat =
    let v = FStar.UInt8.v b in (if v < 128 || v >= 192 then 1 else 0) + (if v >= 240 then 1 else 0)

  let rec units (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0 else units s (i - 1) + units_of (Seq.index s (i - 1))

  let rec units_bound (s: Seq.seq FStar.UInt8.t) (i: nat) : Lemma (ensures units s i <= 2 * i) (decreases i) =
    if i = 0 || i > Seq.length s then () else units_bound s (i - 1)

  let units_step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s) (ensures units s (i + 1) == units s i + units_of (Seq.index s i)) = ()
)

/* The UTF-16 code units of UTF-8 `text`: one per lead byte, two for a four-byte sequence (lead byte F0..FF). */
static inline uint64_t femu_fs_utf16_units(_array const uint8_t *text, size_t len)
  _requires(len <= text._length && (_specint)len <= 4611686018427387903)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuFsUtf16.units (reveal val_text) $((_specint)len)))
{
  uint64_t units = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= text._length && (_specint)len <= 4611686018427387903)
    _invariant((_specint)units <= 2 * (_specint)i)
    _invariant((_specint)units == (_specint)_inline_pulse(FemuFsUtf16.units (reveal val_text) $((_specint)i)))
    _decreases(len - i)
  {
    _ghost_stmt(FemuFsUtf16.units_step (reveal val_text) (SizeT.v $(i)));
    uint8_t b = text[i];
    if (b < 128U || b >= 192U) units++;
    if (b >= 240U) units++;
    i++;
  }
  return units;
}

#endif
