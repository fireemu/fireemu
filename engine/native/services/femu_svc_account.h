#ifndef FEMU_SVC_ACCOUNT_H
#define FEMU_SVC_ACCOUNT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Count active wait records, including those for commits that contend on the same key. */
/* Keep the F* type name intact under C11's stdbool macro. */
#pragma push_macro("bool")
#undef bool
_include_pulse(SvcWaiters,
  let rec count (s: Seq.seq bool) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0
    else count s (i - 1) + (if Seq.index s (i - 1) then 1 else 0)
)
#pragma pop_macro("bool")
#define FEMU_SVC_WAITERS(pos) ((_specint)_inline_pulse(SvcWaiters.count (reveal val_active) (SizeT.v $(pos))))

static inline size_t femu_svc_wait_count(_array const bool *active, size_t length)
  _requires(length <= active._length)
  _ensures(return <= length && (_specint)return == FEMU_SVC_WAITERS(length))
{
  size_t i = 0U;
  size_t total = 0U;
  while (i < length)
    _invariant(i <= length && length <= active._length && total <= i)
    _invariant((_specint)total == FEMU_SVC_WAITERS(i))
    _decreases(length - i)
  {
    if (active[i]) total++;
    i++;
  }
  return total;
}

/* The stored-size counters follow the unsigned addition of the original writer, unlike the live byte budget. */
static inline uint64_t femu_svc_add_charge(uint64_t total, uint64_t amount)
  _ensures((_specint)return == ((_specint)total + amount <= 18446744073709551615 ?
          (_specint)total + amount : (_specint)total + amount - 18446744073709551615 - 1))
{
  if (amount > UINT64_MAX - total) return amount - (UINT64_MAX - total) - 1U;
  return total + amount;
}

/* Strings include their trailing byte, bytes do not. Each vector component is one binary64. */
static inline uint64_t femu_svc_scalar_size(uint32_t kind, uint64_t length)
  _ensures((_specint)return == (kind <= 1 ? 1 : kind <= 4 ? 8 : kind == 5 ?
           (length == 18446744073709551615 ? 0 : (_specint)length + 1) : kind == 6 ? (_specint)length :
           kind == 8 ? 16 : kind == 10 ? ((_specint)length % 2305843009213693952) * 8 : 0))
{
  if (kind <= 1U) return 1U;
  if (kind <= 4U) return 8U;
  if (kind == 5U) return length == UINT64_MAX ? 0U : length + 1U;
  if (kind == 6U) return length;
  if (kind == 8U) return 16U;
  if (kind == 10U) return (length % 2305843009213693952ULL) * 8U;
  return 0U;
}

/* 0 stops a walk, 1 charges a scalar, 2 a reference name, 3 an array and 4 a map. */
static inline uint32_t femu_svc_charge_mode(uint32_t kind, uint32_t depth)
  _ensures(return == (depth > 22 ? 0 : kind == 7 ? 2 : kind == 9 ? 3 : kind == 11 ? 4 : 1))
{
  if (depth > 22U) return 0U;
  if (kind == 7U) return 2U;
  if (kind == 9U) return 3U;
  return kind == 11U ? 4U : 1U;
}

/* The same name and value contribute to retired storage but only map fields need a separator. */
static inline uint64_t femu_svc_entry_charge(uint64_t total, uint64_t key, uint64_t value, bool separator)
  _ensures((_specint)return == ((_specint)total + key + value + (separator ? 1 : 0)) % (18446744073709551615 + 1))
{
  uint64_t charged = femu_svc_add_charge(total, key);
  if (separator) charged = femu_svc_add_charge(charged, 1U);
  return femu_svc_add_charge(charged, value);
}

static inline uint32_t femu_svc_vector_fault(bool valid, size_t count)
  _ensures(return == (valid ? 0 : count == 0 ? 1 : count > 2048 ? 2 : 3))
{
  if (valid) return 0U;
  if (count == 0U) return 1U;
  return count > 2048U ? 2U : 3U;
}

/* At the top level only document maps are admitted. The map itself does not consume a nesting level. */
static inline bool femu_svc_document_fields(bool present, uint32_t kind)
  _ensures(return == (present && kind == 11))
{
  return present && kind == 11U;
}

/* Encoding a stored map uses field one, whereas a public Document uses field two. Reject an impossible range. */
static inline uint32_t femu_svc_doc_tag(bool stored, size_t index, size_t count)
  _ensures(return == (index >= count ? 0 : stored ? 1 : 2))
{
  if (index >= count) return 0U;
  return stored ? 1U : 2U;
}

/* After checking the values, strict whole writes check the document charge before the implied paths. */
static inline uint32_t femu_svc_limit_phase(bool strict, bool whole, bool problem)
  _ensures(return == (problem ? 0 : strict && whole ? 2 : strict || whole ? 1 : 0))
{
  if (problem) return 0U;
  if (strict && whole) return 2U;
  return strict || whole ? 1U : 0U;
}

/* Map-key errors outrank the array-specific bound. */
static inline uint32_t femu_svc_nested_key(size_t length, bool strict, bool in_array)
  _ensures(return == (length == 0 || length > 1500 ? 1 : strict && in_array && length > 1494 ? 2 : 0))
{
  if (!length || length > 1500U) return 1U;
  return strict && in_array && length > 1494U ? 2U : 0U;
}

/* A missing or too-deep value stops an implied-path walk before reporting the path of that value. */
static inline uint32_t femu_svc_implied_mode(uint32_t depth, size_t bytes, uint32_t kind, bool strict)
  _ensures(return == (depth > 22 ? 0 : bytes > 1500 ? 1 : strict && kind == 9 ? 2 : kind == 11 ? 3 : 0))
{
  if (depth > 22U) return 0U;
  if (bytes > 1500U) return 1U;
  if (strict && kind == 9U) return 2U;
  return kind == 11U ? 3U : 0U;
}

/* A value's payload is checked before the full document charge, including for requests that are not whole writes. */
static inline uint32_t femu_svc_payload_fault(uint32_t kind, size_t bytes, bool nested, bool inside_array)
  _ensures(return == ((kind == 5 || kind == 6) && bytes > 1048487 ? (nested ? 2 : 1) :
                      inside_array && kind == 9 ? 3 : 0))
{
  if ((kind == 5U || kind == 6U) && bytes > 1048487U) return nested ? 2U : 1U;
  return inside_array && kind == 9U ? 3U : 0U;
}

#endif
