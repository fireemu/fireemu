#ifndef FEMU_RTDB_SSE_VALUE_H
#define FEMU_RTDB_SSE_VALUE_H

#include "femu_rtdb_json.h"
#include "femu_rtdb_payload_plan.h"

_Static_assert(FEMU_RTDB_JSON_NULL == 0 && FEMU_RTDB_JSON_BOOL == 1 && FEMU_RTDB_JSON_NUMBER == 2 && FEMU_RTDB_JSON_STRING == 3 &&
               FEMU_RTDB_JSON_ARRAY == 4 && FEMU_RTDB_JSON_OBJECT == 5, "sse_compare_plan kinds");

/* Compare wire views with unique, byte-sorted object keys. Compare only numeric values for unfiltered
 * PATCH targets, and numeric forms as well for filtered subscription views. */
static inline bool femu_rtdb_sse_equal(const femu_rtdb_json_t *a, const femu_rtdb_json_t *b, bool same_form) {
  bool both_boolean = a->kind == FEMU_RTDB_JSON_BOOL && b->kind == a->kind;
  bool containers = (a->kind == FEMU_RTDB_JSON_ARRAY || a->kind == FEMU_RTDB_JSON_OBJECT) && b->kind == a->kind;
  switch (sse_compare_plan(a->kind, b->kind, same_form, both_boolean && a->boolean == b->boolean, containers && a->count == b->count)) {
    case FEMU_SSE_DIFFERENT: return false;
    case FEMU_SSE_EQUAL: return true;
    case FEMU_SSE_NUMBER: return femu_rtdb_number_eq(a->number, b->number);
    case FEMU_SSE_FORM: return femu_rtdb_number_same_form(a->number, b->number);
    case FEMU_SSE_TEXT:
      return femu_slice_eq(femu_slice_from_bytes(a->text, a->text_len), femu_slice_from_bytes(b->text, b->text_len));
    case FEMU_SSE_ITEMS:
      for (size_t i = 0U; i < a->count; i++) {
        if (!femu_rtdb_sse_equal(a->items[i], b->items[i], same_form)) return false;
      }
      return true;
    case FEMU_SSE_MEMBERS:
      for (size_t i = 0U; i < a->count; i++) {
        const femu_rtdb_member_t *left = &a->members[i], *right = &b->members[i];
        if (!femu_slice_eq(femu_slice_from_bytes(left->key, left->key_len), femu_slice_from_bytes(right->key, right->key_len)) ||
            !femu_rtdb_sse_equal(left->value, right->value, same_form)) return false;
      }
      return true;
  }
  return false;
}

static inline bool femu_rtdb_sse_value_equal(const femu_rtdb_json_t *a, const femu_rtdb_json_t *b) {
  return femu_rtdb_sse_equal(a, b, false);
}

#endif
