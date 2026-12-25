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

/* A composite that holds the array field is a member of any merge only when a field other than `__name__` is ordered
 * (2026-12-24, c_merge_two_composites_order_desc). With `__name__` alone, production refuses some of those merges, and
 * the recorded carriers decide. */
static inline bool femu_fsi_merge_carries(bool contains, bool name_only)
  _ensures(return == (contains && !name_only))
{
  return contains && !name_only;
}

/* Whether the array filter needs a member of its own kind. An equality on the same field does not cover it, nor it the
 * equality; with `__name__` alone in the order the two still count as one, as the recorded plans replace that merge. */
static inline bool femu_fsi_merge_separate(bool contains, bool shared, bool name_only)
  _ensures(return == (contains && !(shared && name_only)))
{
  if (!contains) return false;
  return !shared || !name_only;
}

/* A candidate's prefix of `prefix` fields holds `distinct` equality fields and, with `array`, the array field. A carrier
 * that repeats an equality is no candidate. `weight` counts what the candidate covers. */
static inline bool femu_fsi_merge_candidate(size_t prefix, size_t distinct, bool array, _out size_t *weight)
  _requires(prefix > 0)
  _ensures(return == (!array || (_specint)distinct + 1 == (_specint)prefix))
  _ensures((_specint)*weight == (return ? (_specint)distinct + (array ? 1 : 0) : 0))
{
  *weight = 0U;
  if (array && distinct != prefix - 1U) return false;
  *weight = array ? prefix : distinct;
  return true;
}

/* A candidate joins when it covers an equality, or the array filter, that no earlier member covers. */
static inline bool femu_fsi_merge_adds(bool fields_covered, bool array, bool array_covered)
  _ensures(return == (!fields_covered || (array && !array_covered)))
{
  return !fields_covered || (array && !array_covered);
}

/* The members serve the query when they cover every equality, and the array filter when it needs its own member. */
static inline bool femu_fsi_merge_complete(size_t equalities, size_t covered, bool array, bool array_covered)
  _ensures(return == (equalities == covered && (!array || array_covered)))
{
  if (array && !array_covered) return false;
  return equalities == covered;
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

/* A carrier's prefix holds the requested array field, at any position, and at least one equality. `prefix` counts both,
 * `equalities` the equalities alone. The search for carriers takes the recorded form first (`last_wanted`: the array
 * field ends the prefix), so an index of another form never makes a recorded carrier ambiguous. */
static inline bool femu_fsi_carrier_probe(size_t prefix, bool contains, bool array_last, bool last_wanted, _out size_t *equalities)
  _ensures(return == (contains && prefix >= 2 && (array_last == last_wanted)))
  _ensures((_specint)*equalities == (return ? (_specint)prefix - 1 : 0))
{
  *equalities = 0U;
  if (!contains || prefix < 2U || array_last != last_wanted) return false;
  *equalities = prefix - 1U;
  return true;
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
