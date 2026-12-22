#ifndef FEMU_PS_DIFF_RULES_H
#define FEMU_PS_DIFF_RULES_H

/* Decisions of the Pub/Sub differential-oracle drivers (femu_ps_diff.c, femu_ps_delivery_diff.c, femu_ps_pb_diff.c,
 * femu_ps_registry_diff.c; `femu_cli diff-pubsub`, used by tools/diff-oracle), proved with C-with-PAL
 * (scripts/verify-pal.sh): reading the hex fields of a request line and naming its words. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pal.h"
#include "femu_ps_rest_rules.h"

/* The value of hex digit `c` (upper case too when `upper`), 16 when it is not one. No parentheses around `c` before
 * a binary minus: PAL reads `(c) - 48` as a cast of `-48` to a type named `c`. */
#define FEMU_PS_DIFF_HEXD(c, upper) ((c >= 48 && c <= 57) ? c - 48 : \
  ((c >= 97 && c <= 102) ? c - 87 : ((upper && c >= 65 && c <= 70) ? c - 55 : 16)))

static inline uint32_t femu_ps_diff_hex(uint8_t c, bool upper)
  _ensures(return == FEMU_PS_DIFF_HEXD(c, upper))
{
  if (c >= 48U && c <= 57U) return (uint32_t)c - 48U;
  if (c >= 97U && c <= 102U) return (uint32_t)c - 87U;
  if (upper && c >= 65U && c <= 70U) return (uint32_t)c - 55U;
  return 16U;
}

/* `text[0..n)` as hex pairs into `out[0..n/2)`: false when `n` is odd or a byte is not a hex digit (`out` then holds
 * what was read so far). */
static inline bool femu_ps_diff_unhex(_array const uint8_t *text, size_t n, bool upper, _array uint8_t *out)
  _requires(n <= text._length && n / 2 <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return == (n % 2 == 0 && _forall(size_t j, j < n ==> FEMU_PS_DIFF_HEXD(text[j], upper) < 16)))
  _ensures(return ==> _forall(size_t j, j < n / 2 ==>
           out[j] == FEMU_PS_DIFF_HEXD(text[2 * j], upper) * 16 + FEMU_PS_DIFF_HEXD(text[2 * j + 1], upper)))
{
  if (n % 2U != 0U) return false;
  for (size_t i = 0U; i < n / 2U; i++)
    _invariant(i <= n / 2 && n % 2 == 0 && n <= text._length && n / 2 <= out._length)
    _invariant(out._length == _old(out._length))
    _invariant(_forall(size_t j, j < 2 * i ==> FEMU_PS_DIFF_HEXD(text[j], upper) < 16))
    _invariant(_forall(size_t j, j < i ==>
               out[j] == FEMU_PS_DIFF_HEXD(text[2 * j], upper) * 16 + FEMU_PS_DIFF_HEXD(text[2 * j + 1], upper)))
  {
    uint32_t hi = femu_ps_diff_hex(text[2U * i], upper);
    uint32_t lo = femu_ps_diff_hex(text[2U * i + 1U], upper);
    if (hi >= 16U || lo >= 16U) return false;
    out[i] = (uint8_t)(hi * 16U + lo);
  }
  return true;
}

/* The fields a request line splits into at its tabs: at most `max`, so one more is refused. */
static inline bool femu_ps_diff_field_room(uint64_t count, uint64_t max)
  _ensures(return == (count < max))
{
  return count < max;
}

/* A request names operation `word` with `fields` fields when the word matched and the count is the one it takes. */
static inline bool femu_ps_diff_route(bool word, uint64_t fields, uint64_t want)
  _ensures(return == (word && fields == want))
{
  return word && fields == want;
}

/* Whole seconds of a request as nanoseconds, saturated at the ends of int64_t. */
static inline int64_t femu_ps_diff_seconds_nanos(int64_t seconds)
  _ensures(seconds > 9223372036 ==> return == 9223372036854775807)
  _ensures(seconds < -9223372036 ==> return == -9223372036854775807 - 1)
  _ensures(-9223372036 <= seconds && seconds <= 9223372036 ==> (_specint)return == (_specint)seconds * 1000000000)
{
  if (seconds > 9223372036LL) return 9223372036854775807LL;
  if (seconds < -9223372036LL) return -9223372036854775807LL - 1LL;
  return seconds * 1000000000LL;
}

/* `raw % n`: a draw below `n` from the generator's next word. */
static inline uint32_t femu_ps_diff_below(uint64_t raw, uint32_t n)
  _requires(n > 0)
  _ensures(return == raw % n)
  _ensures(return < n)
{
  return (uint32_t)(raw % n);
}

/* What the protobuf generator puts in a field (`is_message` its kind is a message, `card` its cardinality, 3 a map
 * and 2 repeated): 0 nothing (a message once the depth is spent), 1 map entries, 2 repeated items, 3 one sub-message,
 * 4 one scalar. */
static inline uint32_t femu_ps_diff_gen_plan(bool is_message, uint32_t depth, uint32_t card)
  _ensures(return == ((is_message && depth == 0) ? 0 : (card == 3 ? 1 : (card == 2 ? 2 : (is_message ? 3 : 4)))))
{
  if (is_message && depth == 0U) return 0U;
  if (card == 3U) return 1U;
  if (card == 2U) return 2U;
  return is_message ? 3U : 4U;
}

/* The CLASS answer digit of a scalar: bit 0 letter, bit 1 letter or number, bit 2 label value char, bit 3 Debug
 * escapes it. */
static inline uint32_t femu_ps_diff_class_bits(bool letter, bool letter_or_number, bool label_value, bool escaped)
  _ensures(return == (letter ? 1 : 0) + (letter_or_number ? 2 : 0) + (label_value ? 4 : 0) + (escaped ? 8 : 0))
  _ensures(return < 16)
{
  return (letter ? 1U : 0U) + (letter_or_number ? 2U : 0U) + (label_value ? 4U : 0U) + (escaped ? 8U : 0U);
}

/* A subscription's pending dead-letter transfers are reported only when it has a dead-letter policy. */
static inline uint64_t femu_ps_diff_pending(bool has_policy, uint64_t count)
  _ensures(return == (has_policy ? count : 0))
{
  return has_policy ? count : 0U;
}

/* How an expiration policy is written: 0 `-` (none), 1 `n` (no ttl), 2 its ttl. */
static inline uint32_t femu_ps_diff_expiration_form(bool has_policy, bool has_ttl)
  _ensures(return == (!has_policy ? 0 : (!has_ttl ? 1 : 2)))
{
  if (!has_policy) return 0U;
  return has_ttl ? 2U : 1U;
}

/* The `i`-th item of a list is written after a separator unless it is the first. */
static inline bool femu_ps_diff_separated(uint64_t i)
  _ensures(return == (i > 0))
{
  return i > 0U;
}

/* The first `b` in `s[0..n)`, or `n` when there is none. */
static inline size_t femu_ps_diff_find(_array const uint8_t *s, size_t n, uint8_t b)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> s[return] == b)
  _ensures(_forall(size_t j, j < return ==> s[j] != b))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != b))
  {
    if (s[i] == b) return i;
  }
  return n;
}

/* The arguments of femu_ps_text_equals (proved) that compare NUL-terminated `s` with the literal `lit`. Not for PAL:
 * strlen is a library call. */
#define FEMU_PS_DIFF_WORD(s, lit) (const uint8_t *)(s), strlen(s), (const uint8_t *)(lit), sizeof(lit) - 1U

#endif
