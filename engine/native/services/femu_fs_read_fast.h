#ifndef FEMU_FS_READ_FAST_H
#define FEMU_FS_READ_FAST_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Scalar FieldFilter operators occupy the first six wire numbers. */
static inline bool femu_fs_scalar_key(uint32_t op)
  _ensures(return == (op >= 1 && op <= 6))
{
  return op >= 1U && op <= 6U;
}

/* femu_arena_init clamps the default budget to the platform address space. */
static inline bool femu_fs_default_budget(uint64_t limit, uint64_t configured, uint64_t platform)
  _ensures(return == (limit == (configured < platform ? configured : platform)))
{
  return limit == (configured < platform ? configured : platform);
}

/* A rule inspecting resource.data needs the complete decoded map. */
static inline bool femu_fs_read_raw(bool admin, bool rules, bool standard_budget)
  _ensures(return == (standard_budget && (admin || !rules)))
{
  return standard_budget && (admin || !rules);
}

/* A changed catalog slot always falls back to the write's own arena. */
static inline bool femu_fs_cache_slot(uint64_t index, uint64_t capacity, bool active)
  _ensures(return == (active && index < capacity))
{
  return active && index < capacity;
}

static inline bool femu_fs_stream_rows(uint64_t count, bool transaction, bool explain, bool projected, uint64_t skipped)
  _ensures(return == (count > 64 && !transaction && !explain && !projected && skipped == 0))
{
  return count > 64U && !transaction && !explain && !projected && skipped == 0U;
}

static inline uint64_t femu_fs_pull_end(uint64_t index, uint64_t count)
  _requires(index <= count)
  _ensures(index <= return && return <= count && return - index <= 64)
  _ensures(return == count || return - index == 64)
{
  if (count - index <= 64U) return count;
  return index + 64U;
}

#ifndef C2PULSE
#include "femu_arena.h"

/* Only the synchronous write call owns this arena. Catalog definitions live across
 * its per-document scratch resets. No parsed pointer survives the call. */
#define FEMU_FS_CHARGE_SLOTS 32U
typedef struct {
  femu_arena_t arena;
  const void *definition[FEMU_FS_CHARGE_SLOTS];
  const void *parsed[FEMU_FS_CHARGE_SLOTS];
} femu_fs_charge_cache_t;
extern _Thread_local femu_fs_charge_cache_t *femu_fs_charge_cache;
#endif
#endif
