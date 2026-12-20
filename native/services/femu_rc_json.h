#ifndef FEMU_RC_JSON_H
#define FEMU_RC_JSON_H

#include "femu_json.h"

_Static_assert(FEMU_JSON_OBJECT == 6 && FEMU_JSON_ARRAY == 5 && FEMU_JSON_STRING == 4, "JSON tags used by the Remote Config projections.");

typedef const femu_json_val_t rc_json_t;

/* The parser supplies the active union member for each tag. A missing value and all scalars have zero children. */
static inline size_t rc_count(_nullable rc_json_t *v)
  _requires(_inline_pulse(pure ((not (is_null $(v)) /\ UInt32.v (reveal val_v).fld_kind == 6) ==> Union_femu_json_val_anon_1_object_val? (reveal val_v).fld_u)))
  _requires(_inline_pulse(pure ((not (is_null $(v)) /\ UInt32.v (reveal val_v).fld_kind == 5) ==> Union_femu_json_val_anon_1_array_val? (reveal val_v).fld_u)))
  _ensures(_inline_pulse(pure (SizeT.v $(return) == (if is_null $(v) then 0 else match (reveal val_v).fld_u with
      | Union_femu_json_val_anon_1_object_val m -> (if UInt32.v (reveal val_v).fld_kind = 6 then SizeT.v m.fld_count else 0)
      | Union_femu_json_val_anon_1_array_val a -> (if UInt32.v (reveal val_v).fld_kind = 5 then SizeT.v a.fld_count else 0)
      | _ -> 0))))
{
  if (v == NULL) return 0U;
  if (v->kind == FEMU_JSON_OBJECT) return v->u.object_val.count;
  if (v->kind == FEMU_JSON_ARRAY) return v->u.array_val.count;
  return 0U;
}

/* Return the borrowed bytes unchanged or an empty, NUL-terminated literal for missing and non-string values. */
static inline femu_slice_t rc_text(_nullable rc_json_t *v)
  _requires(_inline_pulse(pure ((not (is_null $(v)) /\ UInt32.v (reveal val_v).fld_kind == 4) ==> Union_femu_json_val_anon_1_str_val? (reveal val_v).fld_u)))
  _ensures(_inline_pulse(pure (if not (is_null $(v)) && UInt32.v (reveal val_v).fld_kind = 4 then
      (match (reveal val_v).fld_u with | Union_femu_json_val_anon_1_str_val s -> $(return) == s | _ -> False)
      else SizeT.v $(return).fld_len == 0 /\ $(return).fld_ptr == Pulse.Lib.C.Palow.Ptr.literal_addr (0y :: []))))
{
  if (v != NULL) {
    if (v->kind == FEMU_JSON_STRING) return v->u.str_val;
  }
  return (femu_slice_t){(const uint8_t *)"", 0U};
}

#endif
