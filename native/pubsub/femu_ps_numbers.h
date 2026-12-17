#ifndef FEMU_PS_NUMBERS_H
#define FEMU_PS_NUMBERS_H

/* Small number decisions shared by the Pub/Sub request readers and error messages, proved with C-with-PAL
 * (scripts/verify-pal.sh). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The magnitude of a signed 64-bit value, as an unsigned one (INT64_MIN included). */
static inline uint64_t femu_ps_i64_magnitude(int64_t v)
  _ensures((_specint)return == (v < 0 ? -(_specint)v : (_specint)v))
{
  if (v < 0) return (uint64_t)(-(v + 1)) + 1U;
  return (uint64_t)v;
}

/* A subscription's ack deadline from the seconds a request gave: refused when negative, the default (`fallback`) for
 * zero, else the seconds kept to 32 bits as the wire reader stores them. */
static inline bool femu_ps_ack_deadline_value(int64_t seconds, uint32_t fallback, _out uint32_t *out)
  _ensures(return == (seconds >= 0))
  _ensures(seconds == 0 ==> *out == fallback)
  _ensures(seconds > 0 ==> (_specint)*out == (_specint)seconds % 4294967296)
{
  *out = fallback;
  if (seconds < 0) return false;
  if (seconds > 0) *out = (uint32_t)seconds;
  return true;
}

/* A new snapshot's lifetime in nanoseconds: seven days, less the age of the oldest unacknowledged message when it
 * was published before now, and 0 once that age reaches seven days. The age is exact even when `now - oldest`
 * leaves the type. */
static inline int64_t femu_ps_snapshot_lifetime(bool has_oldest, int64_t now, int64_t oldest)
  _ensures(!(has_oldest && now > oldest) ==> return == 604800000000000)
  _ensures((has_oldest && now > oldest && (_specint)now - (_specint)oldest >= 604800000000000) ==> return == 0)
  _ensures((has_oldest && now > oldest && (_specint)now - (_specint)oldest < 604800000000000) ==>
           (_specint)return == 604800000000000 - ((_specint)now - (_specint)oldest))
{
  const int64_t maximum = 604800000000000LL;
  if (!has_oldest || now <= oldest) return maximum;
  if (oldest < 0 && now > 9223372036854775807LL + oldest) return 0;
  int64_t age = now - oldest;
  return age >= maximum ? 0 : maximum - age;
}

_include_pulse(PsNumbers,
  let rec grow (c: pos) (need: nat) : Tot pos (decreases (if c >= need then 0 else need - c)) =
    if c >= need then c else grow (2 * c) need
);

/* A vector's capacity once it must hold `need` items and holds `cap`: 8 or twice `cap`, doubled until it fits. */
static inline uint64_t femu_ps_vec_grown(uint64_t cap, uint64_t need)
  _requires(cap < need && need <= 9223372036854775807)
  _ensures(need <= return)
  _ensures(return <= 8 || return < 2 * need)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) == PsNumbers.grow (if UInt64.v $(cap) < 8 then 8 else 2 * UInt64.v $(cap)) (UInt64.v $(need))))
{
  uint64_t grown = cap < 8U ? 8U : cap + cap;
  while (grown < need)
    _invariant(0 < grown && (grown <= 8 || grown < 2 * need) && need <= 9223372036854775807)
    _invariant((_Bool)_inline_pulse(PsNumbers.grow (UInt64.v $(grown)) (UInt64.v $(need)) ==
                                    PsNumbers.grow (if UInt64.v $(cap) < 8 then 8 else 2 * UInt64.v $(cap)) (UInt64.v $(need))))
    _decreases(need - grown)
  {
    grown = grown + grown;
  }
  return grown;
}

/* The most items a pointer vector may be asked to hold: its capacity then stays below 2^61, so the capacity's
 * size in bytes (8 a pointer) cannot pass 2^64. */
#define FEMU_PS_VEC_MAX_ITEMS 1152921504606846975

/* How a vector of `count` items in `cap` slots takes `extra` more: 0 it already fits, 1 it grows to `*new_cap`
 * (femu_ps_vec_grown's capacity), 2 refused because it would hold more than FEMU_PS_VEC_MAX_ITEMS. The sums are
 * exact: `count + extra` never wraps. */
static inline uint32_t femu_ps_vec_target(uint64_t count, uint64_t extra, uint64_t cap, _out uint64_t *new_cap)
  _ensures(return == ((_specint)count + (_specint)extra <= (_specint)cap ? 0 :
                      ((_specint)count + (_specint)extra > FEMU_PS_VEC_MAX_ITEMS ? 2 : 1)))
  _ensures(return == 1 ==> ((_specint)count + (_specint)extra <= (_specint)*new_cap && *new_cap < 2305843009213693952))
  _ensures(return == 1 ==> (_Bool)_inline_pulse(UInt64.v (reveal $(*new_cap)) ==
    PsNumbers.grow (if UInt64.v $(cap) < 8 then 8 else 2 * UInt64.v $(cap)) (UInt64.v $(count) + UInt64.v $(extra))))
  _ensures(return != 1 ==> *new_cap == cap)
{
  *new_cap = cap;
  if (extra <= cap && count <= cap - extra) return 0U;
  if (extra > FEMU_PS_VEC_MAX_ITEMS || count > FEMU_PS_VEC_MAX_ITEMS - extra) return 2U;
  *new_cap = femu_ps_vec_grown(cap, count + extra);
  return 1U;
}

/* `used` rounded up to a multiple of `align` (1, 2, 4, 8 or 16). */
#define FEMU_PS_ALIGNED(used, a) (used % a == 0 ? used : used + (a - used % a))

static inline uint64_t femu_ps_align_up(uint64_t used, uint64_t align)
  _requires((align == 1 || align == 2 || align == 4 || align == 8 || align == 16) && used <= 18446744073709551599)
  _ensures(align == 1 ==> return == used)
  _ensures(align == 2 ==> return == FEMU_PS_ALIGNED(used, 2))
  _ensures(align == 4 ==> return == FEMU_PS_ALIGNED(used, 4))
  _ensures(align == 8 ==> return == FEMU_PS_ALIGNED(used, 8))
  _ensures(align == 16 ==> return == FEMU_PS_ALIGNED(used, 16))
{
  uint64_t over = 0U;
  if (align == 2U) over = used % 2U;
  if (align == 4U) over = used % 4U;
  if (align == 8U) over = used % 8U;
  if (align == 16U) over = used % 16U;
  return over == 0U ? used : used + (align - over);
}

/* A table's next capacity: `first` when empty, else twice `cap` (modulo 2^64, as the table code computed it), but
 * never above `limit`. */
static inline uint64_t femu_ps_next_cap(uint64_t cap, uint64_t first, uint64_t limit)
  _ensures(return == (cap == 0 ? first : ((2 * cap) % 18446744073709551616 > limit ? limit : (2 * cap) % 18446744073709551616)))
{
  if (cap == 0U) return first;
  uint64_t doubled = cap + cap;
  return doubled > limit ? limit : doubled;
}

#endif
