#ifndef FEMU_STORAGE_RULE_VALUES_H
#define FEMU_STORAGE_RULE_VALUES_H
#include "femu_cel.h"

_Static_assert(FEMU_CEL_VAL_NULL == 0 && FEMU_CEL_VAL_STRING == 4 && FEMU_CEL_VAL_TIMESTAMP == 7,
               "Storage CEL field tags");

/* A required string keeps the exact slice, including an empty string. */
static inline void se_cel_str(femu_cel_val_t *v, femu_slice_t s)
  _ensures(v->kind == 4)
  _ensures(v->u.slice_v.len == s.len)
  _ensures(v->u.slice_v.ptr == s.ptr)
{
  v->kind = FEMU_CEL_VAL_STRING;
  v->u.slice_v = s;
}

/* Absent optional fields are null in the rules resource. */
static inline void se_cel_opt_str(femu_cel_val_t *v, femu_slice_t s)
  _ensures(v->kind == (s.len > 0 ? 4 : 0))
  _ensures(s.len > 0 ==> v->u.slice_v.len == s.len)
  _ensures(s.len > 0 ==> v->u.slice_v.ptr == s.ptr)
{
  if (s.len > 0U) {
    se_cel_str(v, s);
  } else {
    v->kind = FEMU_CEL_VAL_NULL;
  }
}

/* Preserve both words of the parsed timestamp, including instants before the epoch. */
static inline void se_cel_time(femu_cel_val_t *v, femu_i128_t instant)
  _ensures(v->kind == 7)
  _ensures(v->u.time_ns.hi == instant.hi && v->u.time_ns.lo == instant.lo)
{
  v->kind = FEMU_CEL_VAL_TIMESTAMP;
  v->u.time_ns = instant;
}

static inline femu_slice_t se_storage_class(femu_slice_t stored, femu_slice_t fallback)
  _ensures(return.len == (stored.len > 0 ? stored.len : fallback.len))
  _ensures(stored.len > 0 ==> return.ptr == stored.ptr)
  _ensures(stored.len == 0 ==> return.ptr == fallback.ptr)
{
  return stored.len != 0U ? stored : fallback;
}

#endif
