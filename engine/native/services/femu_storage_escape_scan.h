#ifndef FEMU_STORAGE_ESCAPE_SCAN_H
#define FEMU_STORAGE_ESCAPE_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Whether every `%` of a percent-encoded text starts an escape with two hexadecimal digits (femu_storage_xml.c
 * `sx_escapes_ok`, before decoding a signed URL's query and path). An escape's digits are not read as a `%`. */

_include_pulse(FemuStorageEscapes,
  let hex (c: FStar.UInt8.t) : nat =
    let v = FStar.UInt8.v c in if (v >= 48 && v <= 57) || (v >= 65 && v <= 70) || (v >= 97 && v <= 102) then 1 else 0

  let rec ok (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n || n > Seq.length s then 1
    else if FStar.UInt8.v (Seq.index s i) <> 37 then ok s n (i + 1)
    else if i + 2 < n && hex (Seq.index s (i + 1)) = 1 && hex (Seq.index s (i + 2)) = 1 then ok s n (i + 3)
    else 0
)

#define FEMU_STORAGE_ESCAPES_OK(s, n, i) \
  ((_specint)_inline_pulse(FemuStorageEscapes.ok (reveal val_##s) $((_specint)(n)) $((_specint)(i))))
#define FEMU_STORAGE_HEX(c) ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102))

static inline bool femu_storage_escapes_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_STORAGE_ESCAPES_OK(s, len, 0) == 1))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(FEMU_STORAGE_ESCAPES_OK(s, len, 0) == FEMU_STORAGE_ESCAPES_OK(s, len, i))
    _decreases(len - i)
  {
    if (s[i] != 37U) {
      i++;
    } else {
      if (len - i <= 2U) return false;
      uint8_t a = s[i + 1U], b = s[i + 2U];
      if (!FEMU_STORAGE_HEX(a) || !FEMU_STORAGE_HEX(b)) return false;
      i += 3U;
    }
  }
  return true;
}

#endif
