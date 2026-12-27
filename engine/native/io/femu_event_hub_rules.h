#ifndef FEMU_EVENT_HUB_RULES_H
#define FEMU_EVENT_HUB_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline uint64_t femu_ev_token_pack(uint32_t gen, uint32_t slot)
  _ensures((_specint)return / 4294967296 == (_specint)gen)
  _ensures((_specint)return % 4294967296 == (_specint)slot)
{
  /* Equivalent to ((uint64_t)gen << 32) | slot. The arithmetic form proves both projections. */
  return (uint64_t)gen * 4294967296ULL + (uint64_t)slot;
}

static inline uint32_t femu_ev_token_gen(uint64_t token)
  _ensures((_specint)return == (_specint)token / 4294967296)
{
  return (uint32_t)(token / 4294967296ULL);
}

static inline uint32_t femu_ev_token_slot(uint64_t token)
  _ensures((_specint)return == (_specint)token % 4294967296)
{
  return (uint32_t)(token % 4294967296ULL);
}

static inline bool femu_ev_reg_matches(uint32_t cur_gen, uint32_t tok_gen, uint32_t slot, uint32_t cap)
  _ensures(return == (slot < cap && cur_gen != 0U && cur_gen == tok_gen))
{
  return slot < cap && cur_gen != 0U && cur_gen == tok_gen;
}

static inline uint32_t femu_ev_next_gen(uint32_t gen)
  _ensures(return != 0U)
  _ensures((_specint)return == (gen == 4294967295U ? 1 : (_specint)gen + 1))
{
  return gen == UINT32_MAX ? 1U : gen + 1U;
}

static inline size_t femu_ev_poll_index(size_t start, size_t offset, size_t count)
  _requires(start < count && offset < count)
  _ensures(return < count)
  _ensures((_specint)return == ((_specint)start + offset < (_specint)count ? (_specint)start + offset : (_specint)start + offset - count))
{
  return offset < count - start ? start + offset : offset - (count - start);
}

/* The old cursor can point past the end after a deletion. */
static inline size_t femu_ev_poll_resume(size_t cursor, size_t count)
  _ensures(return == (cursor < count ? cursor : 0U))
  _ensures(count != 0U ==> return < count)
{
  return cursor < count ? cursor : 0U;
}

#endif
