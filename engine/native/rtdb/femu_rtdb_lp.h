#ifndef FEMU_RTDB_LP_H
#define FEMU_RTDB_LP_H

#include "femu_rtdb_request_scan.h"
#include "femu_slice.h"

/* Four base64 characters per three bytes, rounding up the 16 MiB message limit. */
static inline bool femu_rtdb_lp_fits(uint32_t waiting, uint32_t incoming, uint32_t count)
  _ensures(return == (count < 65536 && waiting <= 22369624 && incoming <= 22369624 - waiting))
{
  return count < 65536U && waiting <= 22369624U && incoming <= 22369624U - waiting;
}

/* The value of a base64 character, URL-safe or standard (`+` or `-` is 62, `/` or `_` 63); -1 for any other byte. */
static inline int femu_rtdb_lp_base64(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) ? c - 65 : ((c >= 97 && c <= 122) ? c - 71 : ((c >= 48 && c <= 57) ? c + 4 :
           ((c == 43 || c == 45) ? 62 : ((c == 47 || c == 95) ? 63 : -1))))))
{
  if (c >= 65U && c <= 90U) return (int)c - 65;
  if (c >= 97U && c <= 122U) return (int)c - 71;
  if (c >= 48U && c <= 57U) return (int)c + 4;
  if (c == 43U || c == 45U) return 62;
  if (c == 47U || c == 95U) return 63;
  return -1;
}

/* Where a long-polling packet ends without its padding (`.` or `=`), and whether the padding is allowed: at most two
 * characters, only on a packet of whole quartets, and never leaving a single character of a quartet. */
static inline bool femu_rtdb_lp_padding(_array const uint8_t *bytes, size_t len, _out size_t *end)
  _requires(bytes._length == len)
  _ensures(*end <= len)
  _ensures(_forall(size_t k, (*end <= k && k < len) ==> (bytes[k] == 46 || bytes[k] == 61)))
  _ensures(*end > 0 ==> (bytes[*end - 1] != 46 && bytes[*end - 1] != 61))
  _ensures(return == (len - *end <= 2 && (*end == len || len % 4 == 0) && *end % 4 != 1))
{
  size_t n = len;
  while (n > 0U && (bytes[n - 1U] == 46U || bytes[n - 1U] == 61U))
    _invariant(n <= len && bytes._length == len)
    _invariant(_forall(size_t k, (n <= k && k < len) ==> (bytes[k] == 46 || bytes[k] == 61)))
    _decreases(n)
  {
    n = n - 1U;
  }
  *end = n;
  return len - n <= 2U && (n == len || len % 4U == 0U) && n % 4U != 1U;
}

_include_pulse(RtdbLpDecimal,
  module S = FStar.Seq
  let plus_len (s: S.seq FStar.UInt8.t) (len: nat) : nat = if len > 0 && RtdbRequestScan.ch s 0 = 43 then 1 else 0
  (* An optional `+`, at least one digit, all digits, at most 2^64 - 1. *)
  let ok (s: S.seq FStar.UInt8.t) (len: nat) =
    plus_len s len < len && RtdbRequestScan.all_digits s (plus_len s len) len = 1 &&
    RtdbRequestScan.decimal s (plus_len s len) len <= 18446744073709551615
  let value (s: S.seq FStar.UInt8.t) (len: nat) : int = RtdbRequestScan.decimal s (plus_len s len) len
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* An unsigned decimal of a long-polling parameter (`+` allowed, no `-`); `*value` is written only when it is one. */
static inline bool femu_rtdb_lp_unsigned(_array const uint8_t *text, size_t len, uint64_t *value)
  _requires(text._length == len)
  _ensures(return == (_Bool)_inline_pulse(RtdbLpDecimal.ok (reveal val_text) (SizeT.v $(len))))
  _ensures((_Bool)_inline_pulse(not (RtdbLpDecimal.ok (reveal val_text) (SizeT.v $(len))) || UInt64.v $(*value) = RtdbLpDecimal.value (reveal val_text) (SizeT.v $(len))))
  _ensures(!return ==> *value == _old(*value))
{
  size_t start = 0U;
  if (len > 0U && text[0] == 43U) start = 1U;
  if (start == len) return false;
  uint64_t n = 0U;
  bool digits = true;
  bool over = false;
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && text._length == len && *value == _old(*value))
    _invariant(start == (_specint)_inline_pulse(RtdbLpDecimal.plus_len (reveal val_text) (SizeT.v $(len))))
    _invariant(digits == (_Bool)_inline_pulse(RtdbRequestScan.all_digits (reveal val_text) (SizeT.v $(start)) (SizeT.v $(i)) = 1))
    _invariant((digits && !over) ==> (_Bool)_inline_pulse(UInt64.v $(n) = RtdbRequestScan.decimal (reveal val_text) (SizeT.v $(start)) (SizeT.v $(i))))
    _invariant((digits && over) ==> (_Bool)_inline_pulse(RtdbRequestScan.decimal (reveal val_text) (SizeT.v $(start)) (SizeT.v $(i)) > 18446744073709551615))
    _decreases(len - i)
  {
    uint8_t b = text[i];
    if (b < 48U || b > 57U) {
      digits = false;
    } else if (digits && !over) {
      uint64_t digit = (uint64_t)b - 48U;
      if (n > (UINT64_MAX - digit) / 10U) {
        over = true;
      } else {
        n = n * 10U + digit;
      }
    }
    i = i + 1U;
  }
  if (!digits || over) return false;
  *value = n;
  return true;
}
#endif
