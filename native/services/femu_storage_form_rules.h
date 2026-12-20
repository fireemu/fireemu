#ifndef FEMU_STORAGE_FORM_RULES_H
#define FEMU_STORAGE_FORM_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A malformed byte can expand to the three bytes of U+FFFD. Zero means that the allocation cannot fit. */
static inline size_t form_lossy_capacity(size_t length, size_t limit)
  _ensures((_specint)return == (3 * (_specint)length + 1 <= (_specint)limit ? 3 * (_specint)length + 1 : 0))
{
  if (limit == 0U || length > (limit - 1U) / 3U) return 0U;
  return length * 3U + 1U;
}

/* Headers end at LF. Strip exactly one immediately preceding CR, staying within the line. */
static inline size_t form_line_end(_array const uint8_t *text, size_t start, size_t end)
  _requires(start <= end && end <= text._length)
  _ensures(return == (end > start && text[end - 1] == 13 ? end - 1 : end))
  _ensures(start <= return && return <= end)
{
  if (end > start && text[end - 1U] == '\r') return end - 1U;
  return end;
}

/* The delimiter line permits a lone CR, a lone LF, both, or neither at end of input. */
static inline size_t form_part_start(_array const uint8_t *body, size_t after, size_t len)
  _requires(after <= len && len <= body._length)
  _ensures(after <= return && return <= len)
  _ensures(after == len ==> return == after)
  _ensures((after < len && body[after] == 13) ==> return == (len - after >= 2 && body[after + 1] == 10 ? after + 2 : after + 1))
  _ensures((after < len && body[after] != 13) ==> return == (body[after] == 10 ? after + 1 : after))
{
  if (after == len) return after;
  uint8_t c = body[after];
  if (c == '\n') return after + 1U;
  if (c != '\r') return after;
  if (len - after >= 2U && body[after + 1U] == '\n') return after + 2U;
  return after + 1U;
}

/* A missing boundary differs from an explicitly empty one. */
enum { FORM_BOUNDARY_OK, FORM_BOUNDARY_ABSENT, FORM_BOUNDARY_LONG };
static inline int form_boundary_kind(bool found, size_t length, size_t limit)
  _ensures(return == (!found ? 1 : length > limit ? 2 : 0))
{
  if (!found) return FORM_BOUNDARY_ABSENT;
  return length > limit ? FORM_BOUNDARY_LONG : FORM_BOUNDARY_OK;
}

/* Prefix, bytes and one spare byte for diagnostics and temporary decoded text. */
static inline size_t form_text_capacity(size_t prefix, size_t length, size_t limit)
  _ensures((_specint)return == ((_specint)prefix + (_specint)length + 1 <= (_specint)limit ?
                                 (_specint)prefix + (_specint)length + 1 : 0))
{
  if (prefix >= limit || length >= limit - prefix) return 0U;
  return prefix + length + 1U;
}

/* A reference may contain one leading dollar sign. An empty name stays empty. */
static inline size_t form_field_start(_array const uint8_t *name, size_t length)
  _requires(length <= name._length)
  _ensures(return == (length > 0 && name[0] == 36 ? 1 : 0))
  _ensures(return <= length)
{
  return length > 0U && name[0] == '$' ? 1U : 0U;
}

/* The signed and unsigned JSON integer variants are distinct. An invalid bound leaves its output unchanged. */
static inline bool form_as_u64(int kind, int64_t signed_value, uint64_t unsigned_value, uint64_t *out)
  _ensures(return == (kind == 7 || (kind == 2 && signed_value >= 0)))
  _ensures((return && kind == 7) ==> *out == unsigned_value)
  _ensures((return && kind == 2) ==> (_specint)*out == (_specint)signed_value)
  _ensures(!return ==> *out == _old(*out))
{
  if (kind == 7) {
    *out = unsigned_value;
    return true;
  }
  if (kind != 2 || signed_value < 0) return false;
  *out = (uint64_t)signed_value;
  return true;
}

/* Whole seconds with a negative remainder round down. Equality with the floored expiration still passes. */
static inline bool form_policy_expired(int64_t now, int64_t seconds, bool negative_remainder)
  _ensures(return == ((_specint)now > (_specint)seconds - (negative_remainder ? 1 : 0)))
{
  return now > seconds || (now == seconds && negative_remainder);
}

enum { FORM_UNKNOWN, FORM_FIELDS, FORM_TRIPLE };
static inline int form_condition_kind(int kind, size_t elements)
  _ensures(return == (kind == 6 ? 1 : kind == 5 && elements == 3 ? 2 : 0))
{
  if (kind == 6) return FORM_FIELDS;
  return kind == 5 && elements == 3U ? FORM_TRIPLE : FORM_UNKNOWN;
}

enum { FORM_OP_UNKNOWN, FORM_OP_EQUALS, FORM_OP_PREFIX, FORM_OP_LENGTH };
static inline int form_operator(bool strings, bool equal, bool prefix, bool length)
  _ensures(return == (strings && equal ? 1 : strings && prefix ? 2 : length ? 3 : 0))
{
  if (strings && equal) return FORM_OP_EQUALS;
  if (strings && prefix) return FORM_OP_PREFIX;
  return length ? FORM_OP_LENGTH : FORM_OP_UNKNOWN;
}

/* POST policy checks the maximum first even for an inverted range. */
enum { FORM_LENGTH_OK, FORM_LENGTH_OVER, FORM_LENGTH_UNDER };
static inline int form_length_result(uint64_t length, uint64_t minimum, uint64_t maximum)
  _ensures(return == (length > maximum ? 1 : length < minimum ? 2 : 0))
{
  if (length > maximum) return FORM_LENGTH_OVER;
  return length < minimum ? FORM_LENGTH_UNDER : FORM_LENGTH_OK;
}
#endif
