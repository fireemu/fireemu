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

/* FEMU_PS_ALIGNED with the alignment as a variable, one case per alignment so the solver need not divide by it. */
#define FEMU_PS_ALIGNED_TO(used, a) (a == 2 ? FEMU_PS_ALIGNED(used, 2) : (a == 4 ? FEMU_PS_ALIGNED(used, 4) : \
  (a == 8 ? FEMU_PS_ALIGNED(used, 8) : (a == 16 ? FEMU_PS_ALIGNED(used, 16) : used))))

/* One step of a binary search over `[lo, hi)` (lo < hi) after comparing the probe `femu_ps_bisect_mid(lo, hi)` with
 * the key (`order`: below 0 the probe sorts first, above 0 after): true when found, else the half left to search, which
 * is shorter, so the search stops. */
static inline size_t femu_ps_bisect_mid(size_t lo, size_t hi)
  _requires(lo < hi)
  _ensures(return == (_specint)lo + ((_specint)hi - (_specint)lo) / 2 && lo <= return && return < hi)
{
  return lo + (hi - lo) / 2U;
}

static inline bool femu_ps_bisect_step(size_t lo, size_t hi, int32_t order, _out size_t *next_lo, _out size_t *next_hi)
  _requires(lo < hi)
  _ensures(return == (order == 0))
  _ensures(order == 0 ==> *next_lo == lo && *next_hi == hi)
  _ensures(order < 0 ==> *next_lo == (_specint)lo + ((_specint)hi - (_specint)lo) / 2 + 1 && *next_hi == hi)
  _ensures(order > 0 ==> *next_lo == lo && *next_hi == (_specint)lo + ((_specint)hi - (_specint)lo) / 2)
  _ensures(lo <= *next_lo && *next_lo <= *next_hi && *next_hi <= hi && (order != 0 ==> *next_hi - *next_lo < hi - lo))
{
  size_t mid = femu_ps_bisect_mid(lo, hi);
  *next_lo = lo;
  *next_hi = hi;
  if (order == 0) return true;
  if (order < 0) *next_lo = mid + 1U;
  else *next_hi = mid;
  return false;
}

/* When a push subscription that failed at `now` may be tried again after waiting `wait` nanoseconds: `now + wait`, or
 * INT64_MAX when that passes it. */
static inline int64_t femu_ps_resume_at(int64_t now, int64_t wait)
  _requires(wait >= 0)
  _ensures(return == ((_specint)now + (_specint)wait > 9223372036854775807 ? 9223372036854775807 : (_specint)now + (_specint)wait))
{
  return now > INT64_MAX - wait ? INT64_MAX : now + wait;
}

/* Whether an IPv4 address (host byte order) is in 127.0.0.0/8. */
static inline bool femu_ps_ipv4_is_loopback(uint32_t host)
  _ensures(return == ((_specint)host / 16777216 == 127))
{
  return (host >> 24U) == 127U;
}

/* The earlier of the deadline found so far (`found`: there is one, `earliest`) and `at`. */
static inline int64_t femu_ps_earlier_deadline(bool found, int64_t earliest, int64_t at)
  _ensures(return == ((!found || at < earliest) ? at : earliest))
{
  return (!found || at < earliest) ? at : earliest;
}

/* A redelivery interval in nanoseconds, negative ones taken as zero. */
static inline int64_t femu_ps_nonnegative_nanos(int64_t nanos)
  _ensures(return == (nanos < 0 ? 0 : nanos))
{
  return nanos < 0 ? 0 : nanos;
}

/* `count` items of `width` bytes fit in `room` exactly when `count` is at most `room / width`. */
_include_pulse(PsBlobSpan,
  let div_bound (room width count: nat) : Lemma (requires width > 0) (ensures ((count > room / width) == (count * width > room))) =
    FStar.Math.Lemmas.lemma_div_mod room width;
    if count > room / width then FStar.Math.Lemmas.lemma_mult_le_right width (room / width + 1) count
    else FStar.Math.Lemmas.lemma_mult_le_right width count (room / width)
)

/* Where `count` items of `width` bytes aligned to `align` go after `used` bytes of an entry body: false when the end
 * passes 2^64 - 17 (then nothing is reserved), else `*at` the aligned start and `*end` the bytes used after them. */
static inline bool femu_ps_blob_span(uint64_t used, uint64_t count, uint64_t width, uint64_t align, _out uint64_t *at,
                                     _out uint64_t *end)
  _requires(align == 1 || align == 2 || align == 4 || align == 8 || align == 16)
  _ensures(return == (used <= 18446744073709551599 &&
                      FEMU_PS_ALIGNED_TO((_specint)used, align) + (_specint)count * (_specint)width <=
                          18446744073709551599))
  _ensures(return ==> *at == FEMU_PS_ALIGNED_TO((_specint)used, align) &&
                      *end == *at + (_specint)count * (_specint)width)
{
  *at = 0U;
  *end = 0U;
  if (used > 18446744073709551599ULL) return false;
  uint64_t start = femu_ps_align_up(used, align);
  if (start > 18446744073709551599ULL) return false;
  uint64_t room = 18446744073709551599ULL - start;
  if (width != 0U) {
    _ghost_stmt(PsBlobSpan.div_bound (UInt64.v $(room)) (UInt64.v $(width)) (UInt64.v $(count)));
    if (count > room / width) return false;
  }
  *at = start;
  *end = start + count * width;
  return true;
}

/* One doubling step of femu_ps_message_id_mix keeps `(product + addend * multiplier) mod mm`. */
_include_pulse(PsMessageId,
  let step (p a m mm: nat) : Lemma (requires mm > 0)
    (ensures (((if m % 2 = 1 then (p + a) % mm else p) + ((2 * a) % mm) * (m / 2)) % mm == (p + a * m) % mm)) =
    let q = if m % 2 = 1 then (p + a) % mm else p in
    FStar.Math.Lemmas.lemma_mod_mul_distr_l (2 * a) (m / 2) mm;
    FStar.Math.Lemmas.lemma_mod_plus_distr_r q (((2 * a) % mm) * (m / 2)) mm;
    FStar.Math.Lemmas.lemma_mod_plus_distr_r q ((2 * a) * (m / 2)) mm;
    if m % 2 = 1 then FStar.Math.Lemmas.lemma_mod_plus_distr_l (p + a) ((2 * a) * (m / 2)) mm;
    FStar.Math.Lemmas.lemma_div_mod m 2;
    FStar.Math.Lemmas.paren_mul_right 2 a (m / 2);
    FStar.Math.Lemmas.swap_mul a 2;
    FStar.Math.Lemmas.paren_mul_right a 2 (m / 2);
    FStar.Math.Lemmas.distributivity_add_right a (2 * (m / 2)) (m % 2)
)

/* The middle of a message ID (pubsub.rs `next_message_id`): `(counter mod 10^13) * 6180339887499 mod 10^13`,
 * computed by doubling so that no product leaves 64 bits. */
static inline uint64_t femu_ps_message_id_mix(uint64_t counter)
  _ensures((_specint)return == ((_specint)counter % 10000000000000) * 6180339887499 % 10000000000000)
{
  uint64_t multiplier = 6180339887499ULL;
  uint64_t addend = counter % 10000000000000ULL;
  uint64_t product = 0U;
  while (multiplier != 0U)
    _invariant(addend < 10000000000000 && product < 10000000000000)
    _invariant(((_specint)product + (_specint)addend * (_specint)multiplier) % 10000000000000 ==
               ((_specint)counter % 10000000000000) * 6180339887499 % 10000000000000)
    _decreases((_specint)multiplier)
  {
    _ghost_stmt(PsMessageId.step (UInt64.v $(product)) (UInt64.v $(addend)) (UInt64.v $(multiplier)) 10000000000000);
    if (multiplier % 2U == 1U) product = (product + addend) % 10000000000000ULL;
    addend = (addend * 2U) % 10000000000000ULL;
    multiplier = multiplier / 2U;
  }
  return product;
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

/* A 128-bit instant `hi * 2^64 + lo` as int64_t, saturating at both ends. */
#define FEMU_PS_I128(hi, lo) ((_specint)hi * 18446744073709551616 + (_specint)lo)
static inline int64_t femu_ps_i128_clamp(int64_t hi, uint64_t lo)
  _ensures((_specint)return == (FEMU_PS_I128(hi, lo) > 9223372036854775807 ? 9223372036854775807 :
                                (FEMU_PS_I128(hi, lo) < -9223372036854775808 ? -9223372036854775808 : FEMU_PS_I128(hi, lo))))
{
  if (hi > 0 || (hi == 0 && lo > 9223372036854775807ULL)) return 9223372036854775807LL;
  if (hi < -1 || (hi == -1 && lo < 9223372036854775808ULL)) return -9223372036854775807LL - 1;
  if (hi == 0) return (int64_t)lo;
  /* hi == -1 and lo >= 2^63: lo - 2^64, without converting an out-of-range unsigned value. */
  return (int64_t)(lo - 9223372036854775808ULL) - 9223372036854775807LL - 1;
}

/* Two connection references (slot index and generation) name the same connection. */
static inline bool femu_ps_same_conn(uint32_t a_index, uint64_t a_gen, uint32_t b_index, uint64_t b_gen)
  _ensures(return == (a_index == b_index && a_gen == b_gen))
{
  return a_index == b_index && a_gen == b_gen;
}

#endif
