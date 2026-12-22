#ifndef FEMU_SVC_FIELDS_H
#define FEMU_SVC_FIELDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A quoted segment without escapes may still borrow the request. Only escaped segments consume scratch. */
static inline uint32_t femu_svc_segment_mode(bool quoted, size_t raw_len, bool escaped, bool scratch, size_t cap)
  _ensures(return == (!quoted || raw_len == 0 || !escaped ? 1 : scratch && raw_len <= cap ? 2 : 0))
{
  if (!quoted || raw_len == 0U || !escaped) return 1U;
  return scratch && raw_len <= cap ? 2U : 0U;
}

static inline bool femu_svc_advance_scratch(size_t used, size_t cap, bool copied, size_t length, _out size_t *next)
  _ensures(return == (used <= cap && (!copied || (_specint)used + length <= cap)))
  _ensures((_specint)*next == (return && copied ? (_specint)used + length : (_specint)used))
  _ensures(return ==> *next <= cap)
{
  *next = used;
  if (used > cap) return false;
  if (!copied) return true;
  if (length > cap - used) return false;
  *next = used + length;
  return true;
}

/* Before Firestore's epoch nothing expires. Above the last representable instant the clock is clamped. */
static inline uint32_t femu_svc_ttl_clock(int64_t field, int32_t lower_order, int32_t upper_order)
  _ensures(return == (field > 253402300799 || lower_order < 0 ? 0 : upper_order > 0 ? 2 : 1))
{
  if (field > 253402300799LL || lower_order < 0) return 0U;
  return upper_order > 0 ? 2U : 1U;
}

/* 0 does nothing, 1 deletes, 2 replaces, 3 inserts, 4 descends into a map, 5 starts a fresh child. */
static inline uint32_t femu_svc_path_edit(size_t parts, bool found, bool deleting, bool child_map)
  _requires(parts > 0)
  _ensures(return == (parts == 1 ? (deleting ? (found ? 1 : 0) : found ? 2 : 3) :
                      found && child_map ? 4 : deleting ? 0 : 5))
  _ensures((return == 1 || return == 2 || return == 4) ==> found)
{
  if (parts == 1U) {
    if (deleting) return found ? 1U : 0U;
    return found ? 2U : 3U;
  }
  if (found && child_map) return 4U;
  return deleting ? 0U : 5U;
}

/* A successful deletion still needs a new backing allocation even when the result is empty. */
static inline size_t femu_svc_edit_slots(size_t count, uint32_t edit, size_t maximum)
  _requires(edit >= 1 && edit <= 3)
  _ensures((_specint)return == (edit == 1 ? (count <= 1 ? 1 : (_specint)count - 1) :
           edit == 2 ? (_specint)count : count < maximum ? (_specint)count + 1 : 0))
  _ensures(edit == 3 && return != 0 ==> count < return && return <= maximum)
{
  if (edit == 1U) return count <= 1U ? 1U : count - 1U;
  if (edit == 2U) return count;
  return count < maximum ? count + 1U : 0U;
}

/* The unchanged prefix precedes the removed slot. Every following entry shifts left by exactly one. */
static inline size_t femu_svc_delete_source(size_t destination, size_t removed, size_t count)
  _requires(removed < count && destination < count - 1)
  _ensures(return == (destination < removed ? destination : destination + 1))
  _ensures(return < count && return != removed)
{
  (void)count;
  return destination < removed ? destination : destination + 1U;
}

/* Whole-document projection is the default, including an empty mask. */
static inline bool femu_svc_whole_document(bool has_mask, size_t count)
  _ensures(return == (!has_mask || count == 0))
{
  return !has_mask || count == 0U;
}

/* Field zero starts a JSON object without a comma. The count is a sentinel for an exhausted iterator. */
static inline uint32_t femu_svc_field_separator(size_t index, size_t count)
  _ensures(return == (index >= count ? 0 : index == 0 ? 1 : 2))
{
  if (index >= count) return 0U;
  return index == 0U ? 1U : 2U;
}

#endif
