#ifndef FEMU_STREAM_INITIAL_H
#define FEMU_STREAM_INITIAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* End of the next queued segment of a single initial HTTP body. */
static inline size_t femu_stream_initial_next(size_t offset, size_t len, size_t limit)
  _requires(offset <= len && limit > 0U)
  _ensures(offset <= return && return <= len &&
           return - offset <= limit && (return == len || return - offset == limit))
{
  size_t remaining = len - offset;
  return remaining <= limit ? len : offset + limit;
}

static inline bool femu_stream_initial_trailer(bool chunked, size_t next, size_t len)
  _ensures(return == (chunked && next == len))
{
  return chunked && next == len;
}

static inline bool femu_stream_initial_fits(size_t used, size_t capacity, size_t budget)
  _ensures(return == (used <= budget && capacity <= budget - used))
{
  return used <= budget && capacity <= budget - used;
}

/* A DATA frame needs both peer credits, a nine-byte header, and at least one payload byte. */
static inline bool femu_h2_can_pull(int64_t stream_credit, int64_t connection_credit, size_t queued, size_t high_water)
  _ensures(return == (stream_credit > 0 && connection_credit > 0 && queued < high_water && high_water - queued > 9))
{
  return stream_credit > 0 && connection_credit > 0 && queued < high_water && high_water - queued > 9U;
}

/* A refused first Write waits only while its token remains the last request and the grace is live. */
static inline bool femu_write_wait_for_end(bool first_token, bool last_request, bool ended, uint64_t now, uint64_t deadline)
  _ensures(return == (first_token && last_request && !ended && now < deadline))
{
  return first_token && last_request && !ended && now < deadline;
}

static inline bool femu_write_attach_terminal(bool production, bool responded, bool ok, bool empty_write, bool transaction_too_big)
  _ensures(return == (production && responded && (ok || empty_write || transaction_too_big)))
{
  return production && responded && (ok || empty_write || transaction_too_big);
}

static inline bool femu_write_poll_buffered_end(bool empty_operation, bool last_request, bool buffered_input)
  _ensures(return == (empty_operation && last_request && buffered_input))
{
  return empty_operation && last_request && buffered_input;
}

#endif
