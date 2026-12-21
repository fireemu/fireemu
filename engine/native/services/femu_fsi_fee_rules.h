#ifndef FEMU_FSI_FEE_RULES_H
#define FEMU_FSI_FEE_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Standalone and composite indexes have separate size limits for each collection scope. */
static inline uint32_t femu_fsi_scope(bool composite, bool group)
  _ensures(return == (composite ? (group ? 3 : 2) : (group ? 1 : 0)))
{
  return (composite ? 2U : 0U) + (group ? 1U : 0U);
}

/* A positive result is the next writable segment position, zero ends the descent. */
static inline size_t femu_fsi_descend(uint32_t kind, size_t depth, size_t limit)
  _ensures((_specint)return == (kind == 11 && depth < limit ? (_specint)depth + 1 : 0))
  _ensures(return <= limit)
{
  if (kind != 11U || depth >= limit) return 0U;
  return depth + 1U;
}

#define FEMU_FSI_OMIT_ENTRY 0U
#define FEMU_FSI_ADD_VALUE 1U
#define FEMU_FSI_CHARGE_ARRAY 2U

/* Missing components and nonarray membership values produce no charge. Automatic membership indexes charge both name directions per distinct element. */
static inline uint32_t femu_fsi_charge_action(bool present, uint32_t mode, uint32_t kind, bool composite, _out uint64_t *count)
  _ensures(return == (!present ? 0 : mode != 3 ? 1 : kind == 9 ? 2 : 0))
  _ensures(*count == (return == 0 ? 0 : return == 2 && !composite ? 2 : 1))
{
  if (!present || (mode == 3U && kind != 9U)) {
    *count = 0U;
    return FEMU_FSI_OMIT_ENTRY;
  }
  *count = !composite && mode == 3U ? 2U : 1U;
  return mode == 3U ? FEMU_FSI_CHARGE_ARRAY : FEMU_FSI_ADD_VALUE;
}

/* A quoted segment needs two backticks plus one byte for each embedded backtick or backslash. */
static inline uint64_t femu_fsi_canonical_step(uint64_t total, uint64_t length, bool simple, uint64_t escapes)
  _ensures(simple ==> (_specint)return == (_specint)_inline_pulse(UInt64.v (Pulse.Lib.C.UInt64.add_wrap $(total) $(length))))
  _ensures(!simple ==> (_specint)return == (_specint)_inline_pulse(UInt64.v (Pulse.Lib.C.UInt64.add_wrap $(total) (Pulse.Lib.C.UInt64.add_wrap $(length) (Pulse.Lib.C.UInt64.add_wrap 2UL $(escapes))))))
{
  if (simple) return total + length;
  return total + (length + (2ULL + escapes));
}

/* The collection ends just before the document ID separator. Both suffixes start at its first byte. */
static inline bool femu_fsi_parent_offsets(size_t start, size_t id, size_t length, _out size_t *collection, _out size_t *tail)
  _ensures(return == (start < id && id <= length))
  _ensures(return ==> (_specint)*collection + start + 1 == (_specint)id && (_specint)*tail + start == (_specint)length)
  _ensures(return ==> *collection < *tail)
  _ensures(!return ==> *collection == 0 && *tail == 0)
{
  if (start >= id || id > length) {
    *collection = 0U;
    *tail = 0U;
    return false;
  }
  *collection = id - 1U - start;
  *tail = length - start;
  return true;
}

/* The relative name has to fit the printf precision as well as the arena allocation. */
static inline size_t femu_fsi_refusal_capacity(size_t length, size_t precision, size_t limit)
  _ensures((_specint)return == (length <= precision && (_specint)length + 48 <= (_specint)limit ? (_specint)length + 48 : 0))
  _ensures(return <= limit)
{
  if (length > precision || length > limit || limit - length < 48U) return 0U;
  return length + 48U;
}

/* Missing refusal text means exhaustion. A successful charge needs no text. */
static inline bool femu_fsi_answer_result(bool failed, uint32_t verdict, bool text, _out bool *oom)
  _ensures(*oom == (failed || (verdict != 0 && !text)))
  _ensures(return == (!failed && text))
{
  *oom = failed || (!text && verdict != 0U);
  return !failed && text;
}

#endif
