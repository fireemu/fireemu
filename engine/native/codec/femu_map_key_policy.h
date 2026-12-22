#ifndef FEMU_MAP_KEY_POLICY_H
#define FEMU_MAP_KEY_POLICY_H

#include "femu_slice.h"

static inline uint32_t femu_fs_map_key_case(bool document_name, bool integer_type_tag, bool control, uint64_t key_bytes, bool reserved)
  _ensures(return <= 4)
  _ensures(document_name ==> return == 1)
  _ensures(!document_name && integer_type_tag ==> return == 2)
  _ensures(!document_name && !integer_type_tag && control ==> return == 3)
  _ensures(!document_name && !integer_type_tag && !control && key_bytes <= 1500 && reserved ==> return == 4)
  _ensures(!document_name && !integer_type_tag && !control && (key_bytes > 1500 || !reserved) ==> return == 0)
{
  if (document_name) return 1U;
  if (integer_type_tag) return 2U;
  if (control) return 3U;
  if (key_bytes <= 1500U && reserved) return 4U;
  return 0U;
}

#ifndef C2PULSE
static inline uint32_t femu_fs_map_key_classify(femu_slice_t key, bool integer_value) {
  return femu_fs_map_key_case(femu_slice_eq(key, femu_slice_from_cstr("__name__")),
                              integer_value && femu_slice_eq(key, femu_slice_from_cstr("__type__")),
                              femu_utf8_has_control_char(key), key.len, femu_is_dunder_reserved(key.ptr, key.len));
}
#endif

#endif
