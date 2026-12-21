#ifndef FEMU_RTDB_LP_PLAN_H
#define FEMU_RTDB_LP_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A literal reply leaves the packet queued. A failed enqueue closes the connection without consuming the packet. */
static inline int lp_delivery(bool queued, bool literal)
  _ensures(return == (!queued ? -1 : (literal ? 0 : 1)))
{
  if (!queued) return -1;
  return literal ? 0 : 1;
}

/* -1 closes the session, 0 starts a packet and 1 appends after a comma. A reply in progress and the first frame bypass the pending-packet budget. */
static inline int lp_send_plan(bool answering, uint64_t messages, uint64_t used, uint64_t frame)
  _ensures(return == (messages == 0 ? 0 : (!answering && (messages >= 1024 || (_specint)used + frame > 67108864) ? -1 : 1)))
{
  if (messages == 0U) return 0;
  if (!answering && (messages >= 1024U || frame > 67108864U || used > 67108864U - frame)) return -1;
  return 1;
}

/* A matching segment ends the lookup. Otherwise consume one bit starting with the least significant. */
static inline int lp_branch(uint64_t target, uint64_t current, uint64_t bits, _out uint64_t *rest)
  _ensures(target == current ==> (return == -1 && *rest == bits))
  _ensures(target != current ==> (0 <= return && return <= 1 && (_specint)bits == 2 * (_specint)*rest + return))
{
  if (target == current) {
    *rest = bits;
    return -1;
  }
  *rest = bits / 2U;
  return (int)(bits % 2U);
}

/* Prefer a left descendant when replacing a removed segment. A leaf replaces itself. */
static inline int lp_replacement(bool left, bool right)
  _ensures(return == (left ? 0 : (right ? 1 : -1)))
{
  if (left) return 0;
  return right ? 1 : -1;
}

static inline bool lp_same_connection(uint32_t index, uint64_t generation, uint32_t wanted, uint64_t serial)
  _ensures(return == (index == wanted && generation == serial))
{
  return index == wanted && generation == serial;
}

/* Move to the first five-second boundary after now. The uint64_t clock wraps at 2^64. */
static inline uint64_t lp_next_reap(uint64_t now, uint64_t due)
  _ensures(now < due ==> return == due)
  _ensures(now >= due ==> (_specint)return == ((_specint)now + 5000 - (((_specint)now - due) % 5000)) % 18446744073709551616)
{
  if (now < due) return due;
  uint64_t delay = 5000U - (now - due) % 5000U;
  if (delay > UINT64_MAX - now) return delay - (UINT64_MAX - now) - 1U;
  return now + delay;
}

static inline bool lp_idle(uint64_t now, uint64_t last, bool held)
  _ensures(return == (!held && (_specint)now >= (_specint)last + 100000))
{
  return !held && now >= last && now - last >= 100000U;
}

/* A pair of consecutive sextets spells one byte except at the first position of a quartet. */
static inline uint8_t lp_octet(size_t at, uint8_t previous, uint8_t digit)
  _requires(previous < 64 && digit < 64 && at % 4 != 0)
  _ensures(at % 4 == 1 ==> (_specint)return == (_specint)previous * 4 + digit / 16)
  _ensures(at % 4 == 2 ==> (_specint)return == ((_specint)previous % 16) * 16 + digit / 4)
  _ensures(at % 4 == 3 ==> (_specint)return == ((_specint)previous % 4) * 64 + digit)
{
  if (at % 4U == 1U) return (uint8_t)(previous * 4U + digit / 16U);
  if (at % 4U == 2U) return (uint8_t)(previous % 16U * 16U + digit / 4U);
  return (uint8_t)(previous % 4U * 64U + digit);
}

/* A byte is emitted at most once for each input character after the first. An in-place write cannot reach the unread suffix. */
static inline size_t lp_write_byte(_array uint8_t *bytes, size_t used, size_t at, uint8_t byte)
  _requires(used < at && at < bytes._length)
  _ensures(return == used + 1 && return <= at && bytes._length == _old(bytes._length))
  _ensures(bytes[used] == byte && _forall(size_t k, (k < bytes._length && k != used) ==> bytes[k] == _old(bytes[k])))
{
  (void)at;
  bytes[used] = byte;
  return used + 1U;
}

/* Ignore a repeated segment, otherwise distinguish a new prefix from an out-of-order segment. Normalize the wire total only for a new segment. */
static inline int lp_segment_plan(uint64_t number, uint64_t end, uint64_t total, _out uint64_t *normalized)
  _ensures(return == (number < end ? -1 : (number == end ? 0 : 1)))
  _ensures(*normalized == (number < end ? 0 : (total == 0 ? 1 : total)))
{
  if (number < end) {
    *normalized = 0U;
    return -1;
  }
  *normalized = total == 0U ? 1U : total;
  return number == end ? 0 : 1;
}

/* -1 refuses a sequence number that would wrap. Otherwise report whether all segments have arrived. */
static inline int lp_batch(uint64_t expected, uint64_t end, uint64_t total)
  _ensures((_specint)expected + total > 18446744073709551615 ==> return == -1)
  _ensures((_specint)expected + total <= 18446744073709551615 ==> return == (end < expected || (_specint)expected + total <= end ? 1 : 0))
{
  if (total > UINT64_MAX - expected) return -1;
  return end >= expected && total > end - expected ? 0 : 1;
}

/* Both the message header and every segment length must fit before allocating the contiguous packet. */
static inline bool lp_reserve_segment(uint64_t header, uint64_t used, uint64_t len, uint64_t limit)
  _ensures(return == ((_specint)header + used + len <= limit))
{
  if (used > limit || header > limit - used) return false;
  return len <= limit - used - header;
}

/* Reject the last eight random bytes so every character has exactly four preimages. */
static inline uint8_t lp_sample(uint8_t random)
  _ensures((_specint)return == (random >= 248 ? 0 : (random % 62 < 26 ? 65 + random % 62 : (random % 62 < 52 ? 71 + random % 62 : random % 62 - 4))))
{
  if (random >= 248U) return 0U;
  uint8_t digit = (uint8_t)(random % 62U);
  if (digit < 26U) return (uint8_t)(65U + digit);
  if (digit < 52U) return (uint8_t)(71U + digit);
  return (uint8_t)(digit - 4U);
}

#define FEMU_LP_ALNUM(b) ((b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (b >= 48 && b <= 57))

static inline bool lp_password_ok(_array const uint8_t *text, size_t len)
  _requires(text._length >= len)
  _ensures(return == _forall(size_t j, j < len ==> FEMU_LP_ALNUM(text[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= text._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_LP_ALNUM(text[j])))
    _decreases(len - i)
  {
    if (!FEMU_LP_ALNUM(text[i])) return false;
    i++;
  }
  return true;
}

/* Unsigned parameters may begin with '+'. A leading '-' consumes the sign and excludes a second sign. */
static inline int lp_frame_sign(_array const uint8_t *id, size_t len)
  _requires(id._length >= len)
  _ensures(return == (len == 0 || id[0] != 45 ? 0 : (len > 1 && id[1] == 43 ? -1 : 1)))
{
  if (len == 0U || id[0] != '-') return 0;
  return len > 1U && id[1] == '+' ? -1 : 1;
}

static inline bool lp_frame_number(bool negative, uint64_t magnitude, _out int64_t *number)
  _ensures(return == (magnitude <= (negative ? 2147483648 : 2147483647)))
  _ensures(return ==> (_specint)*number == (negative ? -(_specint)magnitude : (_specint)magnitude))
  _ensures(!return ==> *number == 0)
{
  *number = 0;
  if (magnitude > (negative ? 2147483648ULL : 2147483647ULL)) return false;
  *number = negative ? -(int64_t)magnitude : (int64_t)magnitude;
  return true;
}

/* An empty callback means callback zero. The callback grammar excludes the leading plus accepted by the decimal parser. */
static inline bool lp_callback(bool empty, bool plus, bool parsed, uint64_t value)
  _ensures(return == (empty || (!plus && parsed && value <= 2147483647)))
{
  if (empty) return true;
  return !plus && parsed && value <= INT32_MAX;
}

/* A ready packet wins over the close marker. Only an open, empty session can hold a new poll. */
static inline int lp_poll_plan(size_t messages, bool closed)
  _ensures(return == (messages != 0 ? 1 : (closed ? -1 : 0)))
{
  if (messages != 0U) return 1;
  return closed ? -1 : 0;
}

/* A disconnect is acknowledged even for a missing session. Otherwise poll a live session or ask for a reconnect. */
static inline int lp_route(bool disconnect, bool found)
  _ensures(return == (disconnect ? 0 : (found ? 1 : -1)))
{
  if (disconnect) return 0;
  return found ? 1 : -1;
}

#endif
