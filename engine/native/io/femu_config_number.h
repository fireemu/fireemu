#ifndef FEMU_CONFIG_NUMBER_H
#define FEMU_CONFIG_NUMBER_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_CONFIG_NUMBER_OK 0U
#define FEMU_CONFIG_NUMBER_TYPE 1U
#define FEMU_CONFIG_NUMBER_HINT 2U
#define FEMU_CONFIG_NUMBER_LOW 3U
#define FEMU_CONFIG_NUMBER_HIGH 4U

/* Schema integers retain their lexical kind. Only an integral float gets a spelling hint. */
static inline uint32_t femu_config_number_issue(bool integer, bool whole_float, bool negative,
                                                uint64_t value, uint64_t minimum, uint64_t maximum)
  _requires(minimum <= maximum)
  _ensures((return == 0U) == (integer && !negative && minimum <= value && value <= maximum))
  _ensures((return == 1U) == (!integer && !whole_float))
  _ensures((return == 2U) == (!integer && whole_float))
  _ensures((return == 3U) == (integer && (negative || value < minimum)))
  _ensures((return == 4U) == (integer && !negative && value > maximum))
{
  if (!integer) return whole_float ? FEMU_CONFIG_NUMBER_HINT : FEMU_CONFIG_NUMBER_TYPE;
  if (negative || value < minimum) return FEMU_CONFIG_NUMBER_LOW;
  if (value > maximum) return FEMU_CONFIG_NUMBER_HIGH;
  return FEMU_CONFIG_NUMBER_OK;
}

#ifndef C2PULSE
#include <math.h>
#include "femu_json.h"

/* The configuration parser rejects non-finite numbers. Do not convert a double to an integer, even for a hint. */
static inline uint32_t femu_config_unsigned_number(const femu_json_val_t *v, uint64_t minimum, uint64_t maximum,
                                                  uint64_t *out) {
  bool signed_integer = v->kind == FEMU_JSON_INT64;
  bool unsigned_integer = v->kind == FEMU_JSON_UINT64;
  bool negative = signed_integer && v->u.int64_val < 0;
  bool whole_float = v->kind == FEMU_JSON_DOUBLE && trunc(v->u.double_val) == v->u.double_val;
  uint64_t value = unsigned_integer ? v->u.uint64_val : signed_integer && !negative ? (uint64_t)v->u.int64_val : 0U;
  uint32_t issue = femu_config_number_issue(signed_integer || unsigned_integer, whole_float, negative,
                                            value, minimum, maximum);
  if (issue == FEMU_CONFIG_NUMBER_OK) *out = value;
  return issue;
}
#endif
#endif
