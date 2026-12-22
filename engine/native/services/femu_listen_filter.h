#ifndef FEMU_LISTEN_FILTER_H
#define FEMU_LISTEN_FILTER_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_FILTER_READY 0U
#define FEMU_FILTER_NO_PATH 1U
#define FEMU_FILTER_BAD_OPERATOR 2U
#define FEMU_FILTER_NO_VALUE 3U
#define FEMU_FILTER_NO_OPERAND 4U

/* Check the complete wire number before narrowing it to the FieldFilter enum. */
static inline uint32_t femu_listen_filter_operator(bool has_path, uint64_t op, bool has_value)
  _ensures(!has_path ==> return == 1)
  _ensures((has_path && (op == 0 || op > 10)) ==> return == 2)
  _ensures((has_path && op > 0 && op <= 10) ==> (has_value ? return == 0 : return == 3))
{
  if (!has_path) return FEMU_FILTER_NO_PATH;
  if (op == 0ULL || op > 10ULL) return FEMU_FILTER_BAD_OPERATOR;
  if (!has_value) return FEMU_FILTER_NO_VALUE;
  return FEMU_FILTER_READY;
}

/* UnaryFilter uses a oneof. A present field with an invalid path is a distinct refusal. */
static inline uint32_t femu_listen_unary_operator(bool operand, bool valid_path, uint64_t op)
  _ensures(!operand ==> return == 4)
  _ensures((operand && !valid_path) ==> return == 1)
  _ensures((operand && valid_path && (op < 2 || op > 5)) ==> return == 2)
  _ensures((operand && valid_path && op >= 2 && op <= 5) ==> return == 0)
{
  if (!operand) return FEMU_FILTER_NO_OPERAND;
  if (!valid_path) return FEMU_FILTER_NO_PATH;
  if (op < 2ULL || op > 5ULL) return FEMU_FILTER_BAD_OPERATOR;
  return FEMU_FILTER_READY;
}

/* Strict ProtoJSON drops nulls and processes a non-null snake_case alias after the JSON name.
 * The emulator sees only the original JSON member, including explicit null. */
static inline uint32_t femu_rest_unary_member(bool strict, bool present, bool is_null, bool alias_value)
  _ensures((return == 2) == (strict && alias_value))
  _ensures((return == 1) == (present && (!strict || (!is_null && !alias_value))))
  _ensures(return <= 2)
{
  if (strict && alias_value) return 2U;
  if (!present || (strict && is_null)) return 0U;
  return 1U;
}

/* Enum names in the schema are uppercase ASCII. */
static inline uint8_t femu_rest_enum_upper(uint8_t ch)
  _ensures((ch >= 97 && ch <= 122) ==> return + 32 == ch)
  _ensures((ch < 97 || ch > 122) ==> return == ch)
{
  if (ch >= 97U && ch <= 122U) return (uint8_t)(ch - 32U);
  return ch;
}

#endif
