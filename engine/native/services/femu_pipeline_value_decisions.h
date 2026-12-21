#ifndef FEMU_PIPELINE_VALUE_DECISIONS_H
#define FEMU_PIPELINE_VALUE_DECISIONS_H

#include "femu_order_key.h"

/* Scalar values keep the tag and the payload together. A string borrows the original bytes. */
static inline femu_value_t integer(int64_t n)
  _ensures(return.kind == FEMU_VAL_INT64)
  _ensures(return.u.int64_val == n)
{
  return (femu_value_t){.kind = FEMU_VAL_INT64, .u.int64_val = n};
}

static inline femu_value_t real(double n)
  _ensures(return.kind == FEMU_VAL_DOUBLE)
  _ensures(return.u.double_val == n)
{
  return (femu_value_t){.kind = FEMU_VAL_DOUBLE, .u.double_val = n};
}

static inline femu_value_t boolean(bool b)
  _ensures(return.kind == FEMU_VAL_BOOL)
  _ensures(return.u.bool_val == b)
{
  return (femu_value_t){.kind = FEMU_VAL_BOOL, .u.bool_val = b};
}

static inline bool numeric(femu_value_t v)
  _ensures(return == (v.kind == FEMU_VAL_INT64 || v.kind == FEMU_VAL_DOUBLE))
{
  return v.kind == FEMU_VAL_INT64 || v.kind == FEMU_VAL_DOUBLE;
}

static inline femu_value_t string_value(femu_slice_t s)
  _ensures(return.kind == FEMU_VAL_STRING)
  _ensures(return.u.slice_val.len == s.len)
  _ensures(return.u.slice_val.ptr == s.ptr)
{
  return (femu_value_t){.kind = FEMU_VAL_STRING, .u.slice_val = s};
}

#endif
