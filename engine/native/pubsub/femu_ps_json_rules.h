#ifndef FEMU_PS_JSON_RULES_H
#define FEMU_PS_JSON_RULES_H

/* Decisions of the Pub/Sub REST JSON writer, its standard base64 and its duration and timestamp texts
 * (femu_ps_rest_json.c), proved with C-with-PAL (scripts/verify-pal.sh). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The value of a standard base64 symbol (`A-Z a-z 0-9 + /`), -1 for any other byte. */
#define FEMU_PS_B64_STD(c) ((c >= 65 && c <= 90) ? c - 65 : ((c >= 97 && c <= 122) ? c - 71 : \
  ((c >= 48 && c <= 57) ? c + 4 : (c == 43 ? 62 : (c == 47 ? 63 : -1)))))

static inline int32_t femu_ps_b64_std_value(uint8_t c)
  _ensures(return == FEMU_PS_B64_STD(c))
{
  if (c >= 65U && c <= 90U) return (int32_t)c - 65;
  if (c >= 97U && c <= 122U) return (int32_t)c - 71;
  if (c >= 48U && c <= 57U) return (int32_t)c + 4;
  if (c == 43U) return 62;
  return c == 47U ? 63 : -1;
}

/* The `=` that pad standard base64 of `len` bytes to whole quads. */
static inline uint64_t femu_ps_b64_pad_count(uint64_t len)
  _ensures(return == (len % 3 == 0 ? 0 : 3 - len % 3))
{
  uint64_t left = len % 3U;
  return left == 0U ? 0U : 3U - left;
}

/* base64 0.22.1 `decode_helper`: an input of 4k+1 bytes whose last byte is neither `=` nor a symbol is reported at
 * that byte before anything else. */
static inline bool femu_ps_b64_last_invalid(uint64_t len, uint8_t last)
  _ensures(return == (len % 4 == 1 && last != 61 && FEMU_PS_B64_STD(last) < 0))
{
  return len % 4U == 1U && last != 61U && femu_ps_b64_std_value(last) < 0;
}

/* The bytes decoded as whole quads before the last one to four (`decode_suffix`): the input less its remainder
 * modulo 4, less one more quad when there is no remainder. */
static inline uint64_t femu_ps_b64_quads(uint64_t len)
  _ensures(len % 4 != 0 ==> return == len - len % 4)
  _ensures(len % 4 == 0 && len >= 4 ==> return == len - 4)
  _ensures(len % 4 == 0 && len < 4 ==> return == 0)
{
  uint64_t rem = len % 4U;
  if (rem != 0U) return len - rem;
  return len >= 4U ? len - 4U : 0U;
}

/* One byte of the suffix, `k` from its start, with `padding` `=` seen so far: 0 a `=` to count, 1 a `=` among the
 * first two (refused at this byte), 2 a symbol after padding (refused at the first `=`), 3 a symbol to decode. */
static inline uint32_t femu_ps_b64_suffix_action(bool is_pad, uint64_t k, uint64_t padding)
  _ensures(return == (is_pad ? (k < 2 ? 1 : 0) : (padding > 0 ? 2 : 3)))
{
  if (is_pad) return k < 2U ? 1U : 0U;
  return padding > 0U ? 2U : 3U;
}

/* The suffix as a whole: 0 accepted, 1 too few symbols for the input's length, 2 symbols and padding not a quad. */
static inline uint32_t femu_ps_b64_suffix_check(uint64_t len, uint64_t morsels, uint64_t padding)
  _requires(morsels <= 4 && padding <= 4)
  _ensures(return == ((len > 0 && morsels < 2) ? 1 : ((padding + morsels) % 4 != 0 ? 2 : 0)))
{
  if (len > 0U && morsels < 2U) return 1U;
  return (padding + morsels) % 4U != 0U ? 2U : 0U;
}

/* The bits a last quad of `append` output bytes leaves unused are zero (base64's `InvalidLastSymbol` otherwise):
 * `num` holds the symbols from bit 31 down. */
static inline bool femu_ps_b64_tail_clean(uint32_t num, uint64_t append)
  _ensures(return == (append >= 4 ? true : (append == 3 ? num % 256 == 0 : (append == 2 ? num % 65536 == 0 :
                      (append == 1 ? num % 16777216 == 0 : num == 0)))))
{
  if (append >= 4U) return true;
  if (append == 3U) return num % 256U == 0U;
  if (append == 2U) return num % 65536U == 0U;
  if (append == 1U) return num % 16777216U == 0U;
  return num == 0U;
}

/* --- Durations and timestamps --- */

/* `nanos.div_euclid(10^9)` carried into the seconds: the fraction in 0..10^9 and the seconds that go with it, false
 * (seconds saturated) when they leave 64 bits. */
static inline bool femu_ps_duration_carry(int64_t seconds, int32_t nanos, _out int64_t *whole, _out int32_t *fraction)
  _ensures(0 <= *fraction && *fraction < 1000000000)
  _ensures((_specint)*fraction == (_specint)nanos % 1000000000)
  _ensures(return == ((_specint)seconds + (_specint)nanos / 1000000000 >= -9223372036854775808 &&
                      (_specint)seconds + (_specint)nanos / 1000000000 <= 9223372036854775807))
  _ensures(return ==> (_specint)*whole == (_specint)seconds + (_specint)nanos / 1000000000)
  _ensures(!return && nanos < 0 ==> *whole == -9223372036854775807 - 1)
  _ensures(!return && nanos >= 0 ==> *whole == 9223372036854775807)
{
  int32_t q = nanos / 1000000000;
  int32_t r = nanos % 1000000000;
  if (r < 0) {
    r = r + 1000000000;
    q = q - 1;
  }
  *fraction = r;
  if (q < 0 && seconds < -9223372036854775807LL - 1LL - (int64_t)q) {
    *whole = -9223372036854775807LL - 1LL;
    return false;
  }
  if (q > 0 && seconds > 9223372036854775807LL - (int64_t)q) {
    *whole = 9223372036854775807LL;
    return false;
  }
  *whole = seconds + (int64_t)q;
  return true;
}

/* The digits of a fraction of a second as JSON writes it: none for 0, else 3, 6 or 9, the fewest that are exact. */
static inline uint32_t femu_ps_json_fraction_width(int32_t fraction)
  _requires(0 <= fraction && fraction < 1000000000)
  _ensures(return == (fraction == 0 ? 0 : (fraction % 1000000 == 0 ? 3 : (fraction % 1000 == 0 ? 6 : 9))))
{
  if (fraction == 0) return 0U;
  if (fraction % 1000000 == 0) return 3U;
  return fraction % 1000 == 0 ? 6U : 9U;
}

/* An instant in nanoseconds as whole seconds and a fraction in 0..10^9 (floor division). */
static inline void femu_ps_split_nanos(int64_t nanos, _out int64_t *seconds, _out int64_t *fraction)
  _ensures(0 <= *fraction && *fraction < 1000000000)
  _ensures((_specint)*seconds * 1000000000 + (_specint)*fraction == (_specint)nanos)
{
  int64_t s = nanos / 1000000000LL;
  int64_t f = nanos % 1000000000LL;
  if (f < 0) {
    f = f + 1000000000LL;
    s = s - 1;
  }
  *seconds = s;
  *fraction = f;
}

/* Seconds as whole days and the seconds into the day, in 0..86400 (floor division). */
static inline void femu_ps_split_day(int64_t seconds, _out int64_t *days, _out int64_t *day_seconds)
  _ensures(0 <= *day_seconds && *day_seconds < 86400)
  _ensures((_specint)*days * 86400 + (_specint)*day_seconds == (_specint)seconds)
{
  int64_t d = seconds / 86400LL;
  int64_t r = seconds % 86400LL;
  if (r < 0) {
    r = r + 86400LL;
    d = d - 1;
  }
  *days = d;
  *day_seconds = r;
}

/* --- Writing --- */

/* How the JSON writer emits byte `c` of a string: 0 as itself, 1 `\"`, 2 `\\`, 3 `\b`, 4 `\f`, 5 `\n`, 6 `\r`,
 * 7 `\t`, 8 `\u00XX` (another control byte). */
static inline uint32_t femu_ps_json_escape_kind(uint8_t c)
  _ensures(return == (c == 34 ? 1 : (c == 92 ? 2 : (c == 8 ? 3 : (c == 12 ? 4 : (c == 10 ? 5 : (c == 13 ? 6 :
                      (c == 9 ? 7 : (c < 32 ? 8 : 0)))))))))
{
  if (c == 34U) return 1U;
  if (c == 92U) return 2U;
  if (c == 8U) return 3U;
  if (c == 12U) return 4U;
  if (c == 10U) return 5U;
  if (c == 13U) return 6U;
  if (c == 9U) return 7U;
  return c < 32U ? 8U : 0U;
}

/* A lowercase hexadecimal digit of `nibble` (0..15). */
static inline uint8_t femu_ps_hex_lower(uint32_t nibble)
  _requires(nibble < 16)
  _ensures(return == (nibble < 10 ? 48 + nibble : 87 + nibble))
{
  return nibble < 10U ? (uint8_t)(48U + nibble) : (uint8_t)(87U + nibble);
}

/* The writer refuses values nested deeper than 64. */
static inline bool femu_ps_json_depth_ok(uint64_t depth)
  _ensures(return == (depth <= 64))
{
  return depth <= 64U;
}

/* An object's members go through a heap list when there are more than the 32 the stack holds. */
static inline bool femu_ps_members_on_heap(uint64_t count)
  _ensures(return == (count > 32))
{
  return count > 32U;
}

#endif
