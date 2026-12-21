#ifndef FEMU_FSI_PLAN_BUFFERS_H
#define FEMU_FSI_PLAN_BUFFERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A term array needs a trailing spare slot. The limit itself signals that the spare will not fit. */
static inline size_t femu_fsi_terms(size_t used, size_t additional, size_t limit)
  _ensures((_specint)return == ((_specint)used + additional >= (_specint)limit ? (_specint)limit : (_specint)used + additional))
  _ensures(return <= limit)
{
  if (used >= limit || additional >= limit - used) return limit;
  return used + additional;
}

/* Read a right-rotated prefix in a single copy. The array field moves first and the remaining suffix stays in place. */
static inline size_t femu_fsi_rotated(size_t at, size_t front, size_t count)
  _ensures((return < count) == (front < count && at < count))
  _ensures(return == (front >= count || at >= count ? count : at == 0 ? front : at <= front ? at - 1 : at))
  _ensures(return < count ==> (return == front) == (at == 0))
{
  if (front >= count || at >= count) return count;
  if (at == 0U) return front;
  return at <= front ? at - 1U : at;
}

/* Only a vector-only index may use an automatic mode. Otherwise a matching catalog entry wins over the missing policy. */
static inline uint32_t femu_fsi_vector_choice(size_t fields, bool enabled, bool catalog, bool assume_missing, _out bool *use_catalog)
  _ensures(*use_catalog == (!(fields == 1 && enabled) && catalog))
  _ensures(return == ((fields == 1 && enabled) || catalog ? 0 : assume_missing ? 2 : 3))
{
  bool automatic = fields == 1U && enabled;
  *use_catalog = !automatic && catalog;
  if (automatic || catalog) return 0U;
  return assume_missing ? 2U : 3U;
}

/* Each DNF disjunct contributes at most one scan and one missing definition, with one spare slot per buffer. */
static inline size_t femu_fsi_plan_slots(size_t disjuncts, size_t scans, size_t definitions, size_t links)
  _ensures((_specint)return == (disjuncts < scans && disjuncts < definitions && disjuncts < links ? (_specint)disjuncts + 1 : 0))
  _ensures(return <= scans && return <= definitions && return <= links)
{
  if (disjuncts >= scans || disjuncts >= definitions || disjuncts >= links) return 0U;
  return disjuncts + 1U;
}

#define FEMU_FSI_MISSING_FULL 1U
#define FEMU_FSI_FIRST_ASSUMED 2U
#define FEMU_FSI_FIRST_MISSING 3U

/* Deduplicate missing definitions while tracking the first instance of each decision independently. */
static inline uint32_t femu_fsi_missing_step(uint32_t decision, bool seen, bool assumed, bool missing, size_t count, size_t limit, _out size_t *next)
  _ensures((_specint)*next == (!seen && (decision == 2 || decision == 3) && count < limit ? (_specint)count + 1 : (_specint)count))
  _ensures(return == (!seen && (decision == 2 || decision == 3) && count >= limit ? 1 :
                      decision == 2 && !assumed ? 2 : decision == 3 && !missing ? 3 : 0))
  _ensures(*next != count ==> count < *next && *next <= limit)
{
  *next = count;
  if (!seen && (decision == 2U || decision == 3U)) {
    if (count >= limit) return FEMU_FSI_MISSING_FULL;
    *next = count + 1U;
  }
  if (decision == 2U && !assumed) return FEMU_FSI_FIRST_ASSUMED;
  return decision == 3U && !missing ? FEMU_FSI_FIRST_MISSING : 0U;
}

#endif
