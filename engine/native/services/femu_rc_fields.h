#ifndef FEMU_RC_FIELDS_H
#define FEMU_RC_FIELDS_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

#include "femu_rc_json.h"

/* Only optional message fields collapse null into omission. Map entries retain their own type. */
enum { RC_MISSING = 8 };
static inline uint32_t femu_rc_optional_kind(_nullable rc_json_t *v)
  _ensures(_inline_pulse(pure (UInt32.v $(return) == (if is_null $(v) || UInt32.v (reveal val_v).fld_kind = 0 then 8 else UInt32.v (reveal val_v).fld_kind))))
{
  if (v == NULL) return RC_MISSING;
  if (v->kind == FEMU_JSON_NULL) return RC_MISSING;
  return v->kind;
}

enum { RC_SHAPE_OK, RC_BAD_VERSION, RC_BAD_CONDITIONS, RC_BAD_PARAMETERS, RC_BAD_GROUPS };
static inline uint32_t femu_rc_template_problem(uint32_t version, uint32_t conditions, uint32_t params, uint32_t groups)
  _ensures(return == (version != 8 && version != 6 ? 1 : conditions != 8 && conditions != 5 ? 2 :
                      params != 8 && params != 6 ? 3 : groups != 8 && groups != 6 ? 4 : 0))
{
  if (version != 8U && version != 6U) return 1U;
  if (conditions != 8U && conditions != 5U) return 2U;
  if (params != 8U && params != 6U) return 3U;
  if (groups != 8U && groups != 6U) return 4U;
  return 0U;
}

enum { RC_CONDITION_OK, RC_BAD_CONDITION, RC_BAD_NAME, RC_BAD_EXPRESSION, RC_BAD_COLOR };
static inline uint32_t femu_rc_condition_problem(bool object, bool bad_name, bool bad_expression, bool bad_color)
  _ensures(return == (!object ? 1 : bad_name ? 2 : bad_expression ? 3 : bad_color ? 4 : 0))
{
  if (!object) return 1U;
  if (bad_name) return 2U;
  if (bad_expression) return 3U;
  return bad_color ? 4U : 0U;
}

enum { RC_PARAM_OK, RC_BAD_PARAM, RC_BAD_REFS, RC_BAD_DESCRIPTION, RC_BAD_TYPE };
static inline uint32_t femu_rc_parameter_problem(bool object, uint32_t refs, bool bad_description, bool bad_type)
  _ensures(return == (!object ? 1 : refs != 8 && refs != 6 ? 2 : bad_description ? 3 : bad_type ? 4 : 0))
{
  if (!object) return 1U;
  if (refs != 8U && refs != 6U) return 2U;
  if (bad_description) return 3U;
  return bad_type ? 4U : 0U;
}

/* A top-level scalar default has a distinct wire error naming the indexed field. */
enum { RC_ITEM_OK, RC_BAD_ITEM, RC_BAD_USE, RC_BAD_SCALAR, RC_BAD_VALUE };
static inline uint32_t femu_rc_item_problem(uint32_t item, uint32_t use, uint32_t value, bool grouped, bool ref)
  _ensures(return == (item != 8 && item != 6 ? 1 : use != 8 && use != 1 ? 2 : value == 8 || value == 4 ? 0 :
                     !grouped && !ref && (value == 1 || value == 2 || value == 3 || value == 7) ? 3 : 4))
{
  if (item != 8U && item != 6U) return 1U;
  if (use != 8U && use != 1U) return 2U;
  if (value == 8U || value == 4U) return 0U;
  if (!grouped && !ref && (value == 1U || value == 2U || value == 3U || value == 7U)) return 3U;
  return 4U;
}

enum { RC_TYPE_INVALID, RC_TYPE_STRING, RC_TYPE_BOOL, RC_TYPE_NUMBER, RC_TYPE_JSON };
static inline uint32_t femu_rc_parameter_type(bool present, bool string, bool unspecified, bool boolean, bool number, bool json)
  _ensures(return == (!present || string || unspecified ? 1 : boolean ? 2 : number ? 3 : json ? 4 : 0))
{
  if (!present || string || unspecified) return 1U;
  if (boolean) return 2U;
  if (number) return 3U;
  return json ? 4U : 0U;
}

/* Map sizes count toward one combined quota. Reserve a sentinel only after both quotas pass. */
enum { RC_COUNTS_OK, RC_OVER_PARAMETERS, RC_OVER_CONDITIONS };
static inline uint32_t femu_rc_quotas(size_t parameters, size_t conditions, _out size_t *slots)
  _ensures(return == (parameters > 3000 ? 1 : conditions > 2000 ? 2 : 0))
  _ensures(*slots == (return == 0 ? parameters + 1 : 0))
  _ensures(*slots <= 3001)
{
  *slots = 0U;
  if (parameters > 3000U) return 1U;
  if (conditions > 2000U) return 2U;
  *slots = parameters + 1U;
  return 0U;
}

enum { RC_NAME_OK, RC_NAME_EMPTY, RC_NAME_TOO_LONG, RC_NAME_BLANK, RC_EXPRESSION_BLANK };
static inline uint32_t femu_rc_condition_text(size_t bytes, size_t chars, bool blank, bool empty_expression)
  _ensures(return == (bytes == 0 ? 1 : chars > 256 ? 2 : blank ? 3 : empty_expression ? 4 : 0))
{
  if (bytes == 0U) return 1U;
  if (chars > 256U) return 2U;
  if (blank) return 3U;
  return empty_expression ? 4U : 0U;
}

/* Ignore null alternatives when deciding whether a value message is empty. */
static inline size_t femu_rc_value_fields(size_t count, bool null_value, bool null_use)
  _ensures(return <= count)
  _ensures(return == (count <= (null_value ? 1 : 0) + (null_use ? 1 : 0) ? 0 :
                      count - (null_value ? 1 : 0) - (null_use ? 1 : 0)))
{
  size_t fields = count;
  if (null_value && fields != 0U) fields--;
  if (null_use && fields != 0U) fields--;
  return fields;
}

/* A missing default is checked as an empty literal, but an absent conditional value is ignored. */
enum { RC_VALUE_SKIP, RC_VALUE_CHECK, RC_CONFLICT_REF, RC_CONFLICT_DEFAULT };
static inline uint32_t femu_rc_literal_action(bool use, bool value, bool ref, size_t fields)
  _ensures(return == (use && value ? (ref ? 2 : 3) : value || (!ref && fields == 0) ? 1 : 0))
{
  if (use && value) return ref ? 2U : 3U;
  return value || (!ref && fields == 0U) ? 1U : 0U;
}

#endif
