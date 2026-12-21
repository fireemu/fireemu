#ifndef FEMU_FSI_MERGE_SELECT_H
#define FEMU_FSI_MERGE_SELECT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Merging is useful only for at least two independent requirements. */
static inline bool femu_fsi_merge_possible(size_t equalities, bool contains, bool ordered_equality)
  _ensures(return == (!ordered_equality && (_specint)equalities + (contains ? 1 : 0) >= 2))
{
  if (ordered_equality) return false;
  return equalities >= 2U || (contains && equalities == 1U);
}

/* An automatic array member additionally requires ascending document names. */
static inline bool femu_fsi_member_allowed(bool array, uint32_t name_mode, bool exempt, bool enabled)
  _ensures(return == ((!array || name_mode == 1) && !exempt && enabled))
{
  return (!array || name_mode == 1U) && !exempt && enabled;
}

static inline bool femu_fsi_recorded_possible(bool array, size_t equalities, bool ordered_equality, bool name_only)
  _ensures(return == (array && equalities > 0 && !ordered_equality && name_only))
{
  if (!array || ordered_equality || !name_only) return false;
  return equalities != 0U;
}

/* The field immediately after the nonempty equality prefix must be the requested array field. */
static inline bool femu_fsi_carrier_probe(size_t prefix, size_t fields, bool same, uint32_t mode)
  _ensures(return == (prefix > 0 && prefix < fields && same && mode == 3))
{
  return prefix != 0U && prefix < fields && same && mode == 3U;
}

#define FEMU_FSI_UNQUALIFIED 0U
#define FEMU_FSI_CHOSEN 1U
#define FEMU_FSI_AMBIGUOUS 2U

/* A second qualified carrier makes the observation ambiguous. A disqualified one only narrows its scope. */
static inline uint32_t femu_fsi_pick_carrier(bool group, bool ascending, bool serves, bool chosen)
  _ensures(return == (group || !ascending || !serves ? 0 : chosen ? 2 : 1))
{
  if (group || !ascending || !serves) return FEMU_FSI_UNQUALIFIED;
  return chosen ? FEMU_FSI_AMBIGUOUS : FEMU_FSI_CHOSEN;
}

/* Distinguish absence from disqualification, and a generally usable merge from one for an unserved query only. */
static inline uint32_t femu_fsi_merge_result(bool selected, bool unqualified)
  _ensures(return == (selected ? (unqualified ? 3 : 2) : (unqualified ? 1 : 0)))
{
  if (!selected) return unqualified ? 1U : 0U;
  return unqualified ? 3U : 2U;
}

#define FEMU_FSI_PLAN_SHARED 1U
#define FEMU_FSI_PLAN_REVERSE 2U

/* A shared array observation requires two equality fields. The reverse-order observation also admits an absent array. */
static inline uint32_t femu_fsi_plan_shape(uint32_t shape, size_t equalities, bool array)
  _ensures(return == (shape == 6 || shape == 10 ? (equalities == 2 && array ? 1 : 0) : shape == 8 || shape == 9 ? 2 : 0))
{
  if (shape == 6U || shape == 10U) return equalities == 2U && array ? FEMU_FSI_PLAN_SHARED : 0U;
  return shape == 8U || shape == 9U ? FEMU_FSI_PLAN_REVERSE : 0U;
}

#define FEMU_FSI_REVERSE_FALLBACK 1U
#define FEMU_FSI_USE_CARRIER 2U

/* Reverse automatic members only when there was no carrier. Never substitute an unqualified carrier. */
static inline uint32_t femu_fsi_replay_carrier(uint32_t outcome)
  _ensures(return == (outcome == 0 ? 1 : outcome == 2 ? 2 : 0))
{
  if (outcome == 0U) return FEMU_FSI_REVERSE_FALLBACK;
  if (outcome == 2U) return FEMU_FSI_USE_CARRIER;
  return 0U;
}

#endif
