#ifndef FEMU_RTDB_WS_WIRE_H
#define FEMU_RTDB_WS_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

_include_pulse(RtdbWsCharacters,
  module S = FStar.Seq
  let rec count (s: S.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 then 0
    else count s (n - 1) + (if n <= S.length s &&
      (FStar.UInt8.v (S.index s (n - 1)) < 128 || FStar.UInt8.v (S.index s (n - 1)) >= 192) then 1 else 0)
);

/* The framing limit counts non-continuation bytes rather than the encoded byte length. */
static inline size_t ws_wire_characters(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return <= len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbWsCharacters.count (reveal val_text) (SizeT.v $(len))))
{
  size_t i = 0U, chars = 0U;
  while (i < len)
    _invariant(chars <= i && i <= len && text._length == len)
    _invariant((_Bool)_inline_pulse(SizeT.v $(chars) = RtdbWsCharacters.count (reveal val_text) (SizeT.v $(i))))
    _decreases(len - i)
  {
    uint8_t b = text[i];
    if (b < 128U || b >= 192U) ++chars;
    ++i;
  }
  return chars;
}

/* Compute the ceiling without adding to the input length. */
static inline size_t ws_wire_frames(size_t count)
  _ensures(return <= count)
  _ensures(return == (count == 0 ? 0 : 1 + (count - 1) / 16384))
{
  if (!count) return 0U;
  return 1U + (count - 1U) / 16384U;
}

/* A continuation stays with its leading byte even when that character filled the frame. */
static inline bool ws_wire_split(uint8_t byte, size_t used, _out size_t *next)
  _requires(used <= 16384)
  _ensures(return == ((byte < 128 || byte >= 192) && used == 16384))
  _ensures(*next <= 16384 && *next == (byte >= 128 && byte < 192 ? used : (used == 16384 ? 1 : used + 1)))
{
  if (byte >= 128U && byte < 192U) {
    *next = used;
    return false;
  }
  if (used == 16384U) {
    *next = 1U;
    return true;
  }
  *next = used + 1U;
  return false;
}

/* Do not consume a fragment on an append failure. Only the last fragment completes a message. */
static inline int ws_wire_fragment(uint32_t *remaining, bool appended)
  _requires(*remaining > 0)
  _ensures(*remaining == (appended ? _old(*remaining) - 1 : _old(*remaining)))
  _ensures(return == (!appended ? -1 : (*remaining == 0 ? 1 : 0)))
{
  if (!appended) return -1;
  --*remaining;
  return *remaining ? 0 : 1;
}

/* Allocation failure closes the connection. Syntax errors and strict-profile replacements use the control frame. */
static inline int ws_wire_json(uint32_t error, bool replaced, bool strict)
  _ensures(return == (error == 2 ? -1 : (error != 0 || (replaced && strict) ? 0 : 1)))
{
  if (error == 2U) return -1;
  if (error != 0U || (replaced && strict)) return 0;
  return 1;
}

/* Cancel messages carry the query instead of data. Only data and merge messages include a window tag. */
static inline int ws_wire_push(uint8_t action, bool window, _out bool *tag)
  _ensures(return == (action == 99 ? 0 : (action == 109 ? 2 : 1)))
  _ensures(*tag == (action != 99 && window))
{
  *tag = action != 'c' && window;
  if (action == 'c') return 0;
  return action == 'm' ? 2 : 1;
}

#endif
