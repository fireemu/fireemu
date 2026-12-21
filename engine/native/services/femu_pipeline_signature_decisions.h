#ifndef FEMU_PIPELINE_SIGNATURE_DECISIONS_H
#define FEMU_PIPELINE_SIGNATURE_DECISIONS_H

#include "femu_order_key.h"

typedef enum {
  ANY_VALUE, NUMBER, INTEGER, TEXT, TEXT_BYTES, REGEX, ARRAY, MAP, FEMU_PIPELINE_BOOL, REF, TIME,
  VECTOR, REVERSIBLE, SIZED, SPLIT_TEXT
} Parameter;

/* Searching a half-open interval can always advance one past the pivot or stop at the pivot. */
static inline size_t femu_signature_midpoint(size_t lo, size_t hi)
  _requires(lo < hi)
  _ensures(lo <= return && return < hi && return == lo + (hi - lo) / 2)
  _ensures(return - lo < hi - lo && hi - (return + 1) < hi - lo)
{
  return lo + (hi - lo) / 2U;
}

static inline bool accepts(Parameter p, femu_val_kind_t kind)
  _ensures(return == (p == ANY_VALUE || (p == NUMBER && (kind == FEMU_VAL_INT64 || kind == FEMU_VAL_DOUBLE)) ||
                      (p == INTEGER && kind == FEMU_VAL_INT64) || ((p == TEXT || p == REGEX) && kind == FEMU_VAL_STRING) ||
                      ((p == TEXT_BYTES || p == SPLIT_TEXT || p == REVERSIBLE || p == SIZED) && (kind == FEMU_VAL_STRING || kind == FEMU_VAL_BYTES)) ||
                      ((p == ARRAY || p == REVERSIBLE || p == SIZED) && kind == FEMU_VAL_ARRAY) ||
                      ((p == MAP || p == SIZED) && kind == FEMU_VAL_MAP) || ((p == VECTOR || p == SIZED) && kind == FEMU_VAL_VECTOR) ||
                      (p == FEMU_PIPELINE_BOOL && kind == FEMU_VAL_BOOL) || (p == REF && kind == FEMU_VAL_REFERENCE) || (p == TIME && kind == FEMU_VAL_TIMESTAMP)))
{
  switch (p) {
    case ANY_VALUE: return true;
    case NUMBER: return kind == FEMU_VAL_INT64 || kind == FEMU_VAL_DOUBLE;
    case INTEGER: return kind == FEMU_VAL_INT64;
    case TEXT: case REGEX: return kind == FEMU_VAL_STRING;
    case TEXT_BYTES: case SPLIT_TEXT: return kind == FEMU_VAL_STRING || kind == FEMU_VAL_BYTES;
    case ARRAY: return kind == FEMU_VAL_ARRAY;
    case MAP: return kind == FEMU_VAL_MAP;
    case FEMU_PIPELINE_BOOL: return kind == FEMU_VAL_BOOL;
    case REF: return kind == FEMU_VAL_REFERENCE;
    case TIME: return kind == FEMU_VAL_TIMESTAMP;
    case VECTOR: return kind == FEMU_VAL_VECTOR;
    case REVERSIBLE: return kind == FEMU_VAL_STRING || kind == FEMU_VAL_BYTES || kind == FEMU_VAL_ARRAY;
    case SIZED: return kind == FEMU_VAL_STRING || kind == FEMU_VAL_BYTES || kind == FEMU_VAL_ARRAY || kind == FEMU_VAL_MAP || kind == FEMU_VAL_VECTOR;
  }
  return false;
}

#endif
