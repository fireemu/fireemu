#ifndef FEMU_WC_REPLY_CHECKS_H
#define FEMU_WC_REPLY_CHECKS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A late batch or acknowledgement cannot move a cursor backwards. */
static inline uint64_t femu_wc_commit_aid(uint64_t previous, uint64_t received)
  _ensures(return == (received > previous ? received : previous))
  _ensures(return >= previous && return >= received)
{
  return received > previous ? received : previous;
}

/* A forward request can acknowledge an ended stream, but no more maps may reach it. */
static inline bool femu_wc_can_deliver(bool terminated, bool ended)
  _ensures(return == (!terminated && !ended))
{
  return !terminated && !ended;
}

/* AID zero is reserved for the handshake. Refuse a send that would reuse it. */
static inline uint64_t femu_wc_next_aid(bool terminated, bool ended, uint64_t previous)
  _ensures((_specint)return == (terminated || ended || previous == 18446744073709551615 ? 0 : (_specint)previous + 1))
{
  if (!femu_wc_can_deliver(terminated, ended) || previous == UINT64_MAX) return 0U;
  return previous + 1U;
}

/* The complete outbound array includes brackets and the comma after its ID. Zero indicates overflow. */
static inline size_t femu_wc_outbound_size(size_t digits, size_t payload, size_t limit)
  _ensures((_specint)return == ((_specint)digits + payload + 3 <= (_specint)limit ? (_specint)digits + payload + 3 : 0))
{
  if (limit < 3U || digits > limit - 3U || payload > limit - 3U - digits) return 0U;
  return digits + payload + 3U;
}

/* Each message byte can expand to a six-byte escape. Include the envelope and a terminator. */
static inline size_t femu_wc_error_capacity(size_t len, size_t limit)
  _ensures((_specint)return == ((_specint)len * 6 + 96 <= (_specint)limit ? (_specint)len * 6 + 96 : 0))
{
  if (limit < 96U || len > (limit - 96U) / 6U) return 0U;
  return len * 6U + 96U;
}

/* Position after a write, or capacity on failure. A successful write leaves room for a NUL. */
static inline size_t femu_wc_text_end(size_t capacity, size_t pos, size_t len)
  _ensures((_specint)return == ((_specint)pos + len < (_specint)capacity ? (_specint)pos + len : (_specint)capacity))
{
  if (pos >= capacity || len >= capacity - pos) return capacity;
  return pos + len;
}

/* The exclusive end of a nonempty batch in the outbound array, or zero when no such batch exists. */
static inline size_t femu_wc_batch_end(size_t available, size_t first, size_t count)
  _ensures((_specint)return == (count > 0 && (_specint)first + count <= (_specint)available ? (_specint)first + count : 0))
  _ensures(return == 0 || (first < return && return <= available))
{
  if (count == 0U || first > available || count > available - first) return 0U;
  return first + count;
}

/* Include a comma between adjacent arrays. Return zero when the resulting batch exceeds the limit. */
static inline size_t femu_wc_batch_size(size_t body, size_t bytes, bool separate, size_t limit)
  _ensures((_specint)return == ((_specint)body + bytes + (separate ? 1 : 0) <= (_specint)limit ?
                                  (_specint)body + bytes + (separate ? 1 : 0) : 0))
{
  if (body > limit || bytes > limit - body) return 0U;
  size_t total = body + bytes;
  if (!separate) return total;
  return total < limit ? total + 1U : 0U;
}

#define FEMU_WC_END_WAIT 0U
#define FEMU_WC_END_CLOSE 1U
#define FEMU_WC_END_NOOP 2U
static inline uint32_t femu_wc_terminal_action(uint64_t acknowledged, uint64_t terminal, bool held)
  _ensures(return == (acknowledged < terminal ? 0 : held ? 2 : 1))
{
  if (acknowledged < terminal) return FEMU_WC_END_WAIT;
  return held ? FEMU_WC_END_NOOP : FEMU_WC_END_CLOSE;
}

/* A connection closure can release only the held channel it owns. */
static inline bool femu_wc_detach(bool used, bool held, bool owner)
  _ensures(return == (used && held && owner))
{
  return used && held && owner;
}

/* A terminal error is delivered as the only element of a JSON array. */
static inline void femu_wc_wrap_error(_array const uint8_t *message, size_t len, _array uint8_t *out)
  _requires(len <= message._length && (_specint)len + 2 == (_specint)out._length)
  _ensures((_specint)len + 2 == (_specint)out._length && out[0] == 91 && out[len + 1] == 93)
  _ensures(_forall(size_t j, j < len ==> out[j + 1] == message[j]))
{
  out[0] = 91U;
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && len <= message._length && (_specint)len + 2 == (_specint)out._length)
    _invariant(out[0] == 91 && _forall(size_t j, j < i ==> out[j + 1] == message[j]))
    _decreases(len - i)
  {
    out[i + 1U] = message[i];
  }
  out[len + 1U] = 93U;
}

#endif
