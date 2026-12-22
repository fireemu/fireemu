#ifndef FEMU_PIPELINE_RESULT_DECISIONS_H
#define FEMU_PIPELINE_RESULT_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A byte read allows 64 bytes of derived data or 8 bytes of output. Saturate before either arithmetic operation can wrap. */
static inline uint64_t femu_result_budget(uint64_t bytes, uint64_t base, bool memory)
  _ensures(memory && (_specint)base + 64 * (_specint)bytes <= 18446744073709551615ULL ==>
           (_specint)return == (_specint)base + 64 * (_specint)bytes)
  _ensures(memory && (_specint)base + 64 * (_specint)bytes > 18446744073709551615ULL ==> return == 18446744073709551615ULL)
  _ensures(!memory && (_specint)base + 8 * (_specint)bytes <= 18446744073709551615ULL ==>
           (_specint)return == (_specint)base + 8 * (_specint)bytes)
  _ensures(!memory && (_specint)base + 8 * (_specint)bytes > 18446744073709551615ULL ==> return == 18446744073709551615ULL)
{
  uint64_t room = UINT64_MAX - base;
  if (memory) {
    if (bytes > room / 64U) return UINT64_MAX;
    return base + bytes * 64U;
  }
  if (bytes > room / 8U) return UINT64_MAX;
  return base + bytes * 8U;
}

static inline bool femu_result_options(bool grpc, bool present, bool object, size_t count)
  _ensures(return == (!grpc && present && object && count > 0))
{
  return !grpc && present && object && count;
}

/* The pipeline object contains only stages. Missing and null stages are both allowed here. */
static inline bool femu_result_structure(bool options, bool empty, bool object, size_t fields, bool stages, bool list_or_null)
  _ensures(return == ((options || empty) && object && fields == (stages ? 1 : 0) && (!stages || list_or_null)))
{
  if ((!options && !empty) || !object) return false;
  return stages ? fields == 1U && list_or_null : fields == 0U;
}

/* Leave wrong arities to the signature pass. The source and valid variadic removals never skip validation. */
static inline bool femu_result_skip(size_t index, bool signature, bool args, size_t count, size_t required, bool remove)
  _ensures(return == (index > 0 && signature && args && count != required && !(remove && count > 0)))
{
  return index && signature && args && count != required && (!remove || !count);
}

static inline bool femu_result_outer(bool options, bool problem, bool valid, bool object, size_t members, bool invalid_database)
  _ensures(return == (options || problem || !valid || !object || members != 1 || invalid_database))
{
  return options || problem || !valid || !object || members != 1U || invalid_database;
}

static inline bool femu_result_database(bool present, bool string, bool parsed, bool project, bool database)
  _ensures(return == (!present || (string && parsed && project && database)))
{
  return !present || (string && parsed && project && database);
}

/* Nonlocal refusals and the strict profile's three unobserved-literal diagnostics. */
static inline uint32_t femu_result_local(bool strict, bool unsupported, bool expression, bool wide, bool malformed)
  _ensures(return == (strict && malformed ? 4 : strict && wide ? 3 : strict && expression ? 2 : unsupported ? 1 : 0))
{
  if (strict && malformed) return 4U;
  if (strict && wide) return 3U;
  if (strict && expression) return 2U;
  return unsupported ? 1U : 0U;
}

/* A gRPC consistency selector lives outside the parsed pipeline. */
static inline uint32_t femu_result_selector(bool grpc, bool existing, bool fresh, bool time)
  _ensures(return == (grpc ? 1 : existing || fresh ? 2 : time ? 3 : 0))
{
  if (grpc) return 1U;
  if (existing || fresh) return 2U;
  return time ? 3U : 0U;
}

static inline bool femu_result_timed_error(bool invalid, bool timed, bool detail)
  _ensures(return == (invalid && timed && detail))
{
  return invalid && timed && detail;
}

/* Only a new allocation failure under the temporary ceiling becomes the size-limit refusal. */
static inline uint32_t femu_result_failure(bool oom, bool failed, bool prior, bool detail, bool unsupported, bool invalid)
  _ensures(return == (oom && failed && !prior ? 1 : detail && unsupported ? 2 : detail && invalid ? 3 : 0))
{
  if (oom && failed && !prior) return 1U;
  if (!detail) return 0U;
  if (unsupported) return 2U;
  return invalid ? 3U : 0U;
}

static inline uint32_t femu_result_wrong_type(bool wrong, bool strict, bool recorded)
  _ensures(return == (!wrong ? 0 : strict && !recorded ? 1 : 2))
{
  if (!wrong) return 0U;
  return strict && !recorded ? 1U : 2U;
}

/* Pass through a document, use existing fields, or run the projection now. */
static inline uint32_t femu_result_fields(bool extended, bool removals, bool selected, bool projected)
  _ensures(return == (extended || removals ? 1 : !selected ? 0 : projected ? 1 : 2))
{
  if (extended || removals) return 1U;
  if (!selected) return 0U;
  return projected ? 1U : 2U;
}

/* Full document, name without times, times without name, or a fields-only projection. */
static inline uint32_t femu_result_document(bool name, bool pointer, bool omit)
  _ensures(return == (name && !omit ? 1 : name && omit ? 2 : pointer && !omit ? 3 : 0))
{
  if (name) return omit ? 2U : 1U;
  return pointer && !omit ? 3U : 0U;
}

#endif
