#ifndef FEMU_STORAGE_CONTROL_PLAN_H
#define FEMU_STORAGE_CONTROL_PLAN_H
#include "femu_svc_decimal.h"

/* A generation defaults to one and a size to zero. Empty, signed, malformed and overflowing fields keep the default. */
static inline uint64_t femu_storage_saved_number(_array const uint8_t *s, size_t len, uint64_t fallback)
  _requires(len <= s._length)
  _ensures((len > 0 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
            FEMU_SVC_DECIMAL(s, 0, len) <= 18446744073709551615) ==> (_specint)return == FEMU_SVC_DECIMAL(s, 0, len))
  _ensures(!(len > 0 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
             FEMU_SVC_DECIMAL(s, 0, len) <= 18446744073709551615) ==> return == fallback)
{
  uint64_t number;
  if (!femu_svc_decimal_bounded(s, 0U, len, 18446744073709551615ULL, &number)) return fallback;
  return number;
}

/* An absent precondition is valid. A supplied one must be a nonempty unsigned ASCII decimal without a leading plus. */
static inline bool femu_storage_condition_number(bool present, _array const uint8_t *s, size_t len,
                                                 _out bool *given, _out uint64_t *number)
  _requires(len <= s._length)
  _ensures(return == (!present || (len > 0 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
                                   FEMU_SVC_DECIMAL(s, 0, len) <= 18446744073709551615)))
  _ensures(*given == (present && return))
  _ensures((_specint)*number == (*given ? FEMU_SVC_DECIMAL(s, 0, len) : 0))
{
  if (!present) {
    *given = false;
    *number = 0ULL;
    return true;
  }
  bool parsed = femu_svc_decimal_bounded(s, 0U, len, 18446744073709551615ULL, number);
  *given = parsed;
  return parsed;
}

/* A targeted ruleset hides the default source. Deletion and replacement are distinct from an unknown route. */
static inline uint32_t femu_storage_rule_action(bool get, bool remove, bool put, bool targeted, bool loaded)
  _ensures(return == (get ? (targeted ? 1 : loaded ? 3 : 2) : remove ? 4 : put ? 5 : 0))
{
  if (get) {
    if (targeted) return 1U;
    return loaded ? 3U : 2U;
  }
  if (remove) return 4U;
  return put ? 5U : 0U;
}

/* Refuse oversized rules before copying or parsing. A malformed document and a failed copy share the 400 reply. */
static inline uint32_t femu_storage_rule_body(size_t length, size_t limit, bool copied, bool parsed)
  _ensures(return == (length > limit ? 413 : length == 0 || !copied || !parsed ? 400 : 0))
{
  if (length > limit) return 413U;
  if (length == 0U || !copied || !parsed) return 400U;
  return 0U;
}

/* A missing array (1) has a different diagnostic from the wrong number of elements (2). */
static inline uint32_t femu_storage_rule_files(bool array, size_t count)
  _ensures(return == (!array ? 1 : count == 1 ? 0 : 2))
  _ensures(return == 0 ==> count == 1)
{
  if (!array) return 1U;
  return count == 1U ? 0U : 2U;
}

/* Only the named-file endpoint requires a name. Both reject an empty text (2) as a syntax error. */
static inline uint32_t femu_storage_rule_text(bool name, bool content, size_t length)
  _ensures(return == (!name || !content ? 1 : length == 0 ? 2 : 0))
{
  if (!name || !content) return 1U;
  return length == 0U ? 2U : 0U;
}

/* The rules endpoint uses the generic internal-error phrase for any unrecognized status. */
static inline uint32_t femu_storage_rule_status(uint32_t status)
  _ensures(return == (status == 200 || status == 400 || status == 404 ? status : 500))
{
  if (status == 200U || status == 400U || status == 404U) return status;
  return 500U;
}

/* Versioning is tri-state in both views. The listing stub always reports revision one and omits IAM details. */
static inline uint32_t femu_storage_bucket_config(bool detailed, int versioning, int access, uint64_t revision,
                                                 _out bool *uniform, _out uint64_t *shown)
  _ensures(return == (versioning < 0 ? 0 : versioning > 0 ? 2 : 1))
  _ensures(*uniform == (detailed && access > 0))
  _ensures(*shown == (detailed ? revision : 1))
{
  *uniform = detailed && access > 0;
  *shown = detailed ? revision : 1ULL;
  if (versioning < 0) return 0U;
  return versioning > 0 ? 2U : 1U;
}

/* Walk the two arrays together only in a detailed, nonempty response. */
static inline uint32_t femu_storage_bucket_labels(bool detailed, size_t count, size_t capacity, bool keys, bool values)
  _ensures(return == (!detailed || count == 0 ? 0 : count > capacity || !keys || !values ? 2 : 1))
  _ensures(return == 1 ==> count <= capacity && keys && values)
{
  if (!detailed || count == 0U) return 0U;
  return count > capacity || !keys || !values ? 2U : 1U;
}

/* Production takes the low word of a positive nanosecond clock and clamps earlier times to zero. */
static inline uint64_t femu_storage_bucket_generation(int64_t high, uint64_t low)
  _ensures(return == (high > 0 || (high == 0 && low > 0) ? low : 0))
{
  return high < 0 ? 0ULL : low;
}

#endif
