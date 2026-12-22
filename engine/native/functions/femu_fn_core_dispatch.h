#ifndef FEMU_FN_CORE_DISPATCH_H
#define FEMU_FN_CORE_DISPATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A record leaves only its own active state. Terminal states have no live counter. */
static inline void fn_outbox_dec_counter(uint32_t state, uint32_t *pending, uint32_t *leased, uint32_t *running, uint32_t *retry)
  _ensures(*pending == (state == 0 && _old(*pending) > 0 ? _old(*pending) - 1 : _old(*pending)))
  _ensures(*leased == (state == 1 && _old(*leased) > 0 ? _old(*leased) - 1 : _old(*leased)))
  _ensures(*running == (state == 2 && _old(*running) > 0 ? _old(*running) - 1 : _old(*running)))
  _ensures(*retry == (state == 3 && _old(*retry) > 0 ? _old(*retry) - 1 : _old(*retry)))
{
  if (state == 0U && *pending > 0U) *pending -= 1U;
  if (state == 1U && *leased > 0U) *leased -= 1U;
  if (state == 2U && *running > 0U) *running -= 1U;
  if (state == 3U && *retry > 0U) *retry -= 1U;
}

/* Count the new live state exactly once, preserving C's unsigned arithmetic even for an inconsistent outbox. */
static inline void fn_outbox_inc_counter(uint32_t state, uint32_t *pending, uint32_t *leased, uint32_t *running, uint32_t *retry)
  _ensures(*pending == (state == 0 ? (_old(*pending) == 4294967295U ? 0 : _old(*pending) + 1) : _old(*pending)))
  _ensures(*leased == (state == 1 ? (_old(*leased) == 4294967295U ? 0 : _old(*leased) + 1) : _old(*leased)))
  _ensures(*running == (state == 2 ? (_old(*running) == 4294967295U ? 0 : _old(*running) + 1) : _old(*running)))
  _ensures(*retry == (state == 3 ? (_old(*retry) == 4294967295U ? 0 : _old(*retry) + 1) : _old(*retry)))
{
  if (state == 0U) *pending += 1U;
  if (state == 1U) *leased += 1U;
  if (state == 2U) *running += 1U;
  if (state == 3U) *retry += 1U;
}

/* Reserve the next retained record. A full ring overwrites its oldest slot, even at capacity one. */
static inline uint32_t femu_fn_history_push(uint32_t *head, uint32_t *count, uint32_t capacity)
  _requires(*head < capacity && *count <= capacity)
  _ensures(return < capacity && *head < capacity && *count <= capacity)
  _ensures(*count == (_old(*count) < capacity ? _old(*count) + 1 : capacity))
  _ensures(*head == (_old(*count) < capacity ? _old(*head) : (_old(*head) + 1 == capacity ? 0 : _old(*head) + 1)))
  _ensures((_specint)return == ((_specint)_old(*head) + _old(*count) < capacity ?
                                 (_specint)_old(*head) + _old(*count) : (_specint)_old(*head) + _old(*count) - capacity))
{
  uint32_t start = *head;
  uint32_t used = *count;
  if (used == capacity) {
    *head = start + 1U == capacity ? 0U : start + 1U;
    return start;
  }
  *count = used + 1U;
  uint32_t to_end = capacity - start;
  return used < to_end ? start + used : used - to_end;
}

/* Charge event and parameter bytes together before allocating either copy. A missing parameter payload contributes zero. */
static inline bool femu_fn_stage_payload(uint64_t event, bool present, uint64_t params, uint64_t limit, _out uint64_t *bytes)
  _ensures(return == ((_specint)event + (present ? (_specint)params : 0) <= limit))
  _ensures(!return ==> *bytes == 0)
  _ensures(return ==> (*bytes <= limit && (_specint)*bytes == (_specint)event + (present ? (_specint)params : 0)))
{
  *bytes = 0U;
  uint64_t extra = present ? params : 0U;
  if (event > limit || extra > limit - event) return false;
  *bytes = event + extra;
  return true;
}

/* The display contains a separator after the level and another after an optional invocation. Its retained copy is charged in addition to the original fields. */
#define FEMU_FN_DISPLAY_BYTES(level, message, named, invocation) \
  ((_specint)level + 1 + message + (named ? (_specint)invocation + 1 : 0))
#define FEMU_FN_LOG_CHARGE(level, message, named, invocation, function, fields) \
  (FEMU_FN_DISPLAY_BYTES(level, message, named, invocation) + level + message + invocation + function + fields)

static inline size_t femu_fn_worker_log_layout(size_t level, size_t message, bool named, size_t invocation,
                                                size_t function, size_t fields, size_t limit, _out size_t *display)
  _ensures((return == 0) == (FEMU_FN_LOG_CHARGE(level, message, named, invocation, function, fields) > limit))
  _ensures(return == 0 ==> *display == 0)
  _ensures(return != 0 ==> ((_specint)return == FEMU_FN_LOG_CHARGE(level, message, named, invocation, function, fields) &&
                              (_specint)*display == FEMU_FN_DISPLAY_BYTES(level, message, named, invocation) &&
                              *display <= return && return <= limit))
{
  *display = 0U;
  if (fields > limit || function > limit - fields) return 0U;
  size_t remaining = limit - fields - function;
  if (invocation > remaining) return 0U;
  remaining -= invocation;
  if (level > remaining) return 0U;
  remaining -= level;
  if (message > remaining) return 0U;
  remaining -= message;
  if (level >= remaining) return 0U;
  size_t shown = level + 1U;
  if (message > remaining - shown) return 0U;
  shown += message;
  if (named) {
    if (invocation >= remaining - shown) return 0U;
    shown += invocation + 1U;
  }
  *display = shown;
  return limit - (remaining - shown);
}

/* Strip the trailing CR on a complete stderr line and reserve enough bytes for the worst case of one replacement per byte. */
static inline size_t femu_fn_worker_repair_room(size_t length, bool truncated, bool cr, size_t keep, _out size_t *used)
  _ensures(*used == (!truncated && length > 0 && cr ? length - 1 : length))
  _ensures((_specint)return == ((_specint)*used * 3 <= keep ? (_specint)*used * 3 : (_specint)keep))
{
  size_t n = !truncated && length != 0U && cr ? length - 1U : length;
  *used = n;
  return n > keep / 3U ? keep : n * 3U;
}

#endif
