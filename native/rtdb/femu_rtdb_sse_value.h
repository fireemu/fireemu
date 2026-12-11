#ifndef FEMU_RTDB_SSE_VALUE_H
#define FEMU_RTDB_SSE_VALUE_H

#include "femu_rtdb_json.h"

/* Compare the two wire views of a PATCH target as values. Object keys in those views are unique and sorted by bytes.
 * In particular an integer and its exactly equal double compare equal at any depth. */
static inline bool femu_rtdb_sse_value_equal(const femu_rtdb_json_t *a, const femu_rtdb_json_t *b) {
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case FEMU_RTDB_JSON_NULL: return true;
    case FEMU_RTDB_JSON_BOOL: return a->boolean == b->boolean;
    case FEMU_RTDB_JSON_NUMBER: return femu_rtdb_number_eq(a->number, b->number);
    case FEMU_RTDB_JSON_STRING:
      return femu_slice_eq(femu_slice_from_bytes(a->text, a->text_len), femu_slice_from_bytes(b->text, b->text_len));
    case FEMU_RTDB_JSON_ARRAY:
      if (a->count != b->count) return false;
      for (size_t i = 0U; i < a->count; i++) {
        if (!femu_rtdb_sse_value_equal(a->items[i], b->items[i])) return false;
      }
      return true;
    case FEMU_RTDB_JSON_OBJECT:
      if (a->count != b->count) return false;
      for (size_t i = 0U; i < a->count; i++) {
        const femu_rtdb_member_t *left = &a->members[i], *right = &b->members[i];
        if (!femu_slice_eq(femu_slice_from_bytes(left->key, left->key_len), femu_slice_from_bytes(right->key, right->key_len)) ||
            !femu_rtdb_sse_value_equal(left->value, right->value)) return false;
      }
      return true;
  }
  return false;
}

#endif
