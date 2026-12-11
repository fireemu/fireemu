/* A normalized query retains its scalar values and optional key bytes independently of the request. */
#include <assert.h>
#include <string.h>

#include "../../native/rtdb/femu_rtdb_sse_query.h"

uint8_t nondet_uint8_t(void);
bool nondet_bool(void);

static void check_query_copy(bool start, bool end, bool shared) {
  uint8_t request[] = {nondet_uint8_t(), nondet_uint8_t(), nondet_uint8_t()};
  uint8_t expected[sizeof(request)];
  memcpy(expected, request, sizeof(expected));
  const size_t n = sizeof(request);
  const size_t m = 2U;
  femu_rtdb_json_t value = {.kind = FEMU_RTDB_JSON_STRING, .text = request, .text_len = n};
  femu_rtdb_json_t numeric = {.kind = FEMU_RTDB_JSON_NUMBER, .number.i = nondet_uint8_t()};
  bool inclusive = nondet_bool();
  femu_rtdb_query_t query = {
    .order = FEMU_RTDB_ORDER_CHILD,
    .limit_kind = FEMU_RTDB_LIMIT_LAST,
    .limit = 3U,
    .start = {.present = start, .value = &value, .key_kind = FEMU_RTDB_BOUND_KEY_NAME,
              .key = request, .key_len = m, .inclusive = inclusive},
    .end = {.present = end, .value = shared ? &value : &numeric,
            .key_kind = FEMU_RTDB_BOUND_KEY_MAX, .inclusive = true},
  };
  femu_rtdb_sse_query_t *copy = femu_rtdb_sse_query_copy(&query);
  if (copy == NULL) {
#ifdef FEMU_SSE_FILTER_CBMC_OOM_REACH
    assert(0);
#endif
    return;
  }
  uint8_t old_number = (uint8_t)numeric.number.i;
  memset(request, 0xFA, sizeof(request));
  numeric.number.i = 0;
  value.text = NULL;
  assert(copy->query.order == FEMU_RTDB_ORDER_CHILD && copy->query.limit_kind == FEMU_RTDB_LIMIT_LAST &&
         copy->query.limit == 3U);
  assert(copy->query.start.present == start && copy->query.end.present == end);
  if (start) {
    assert(copy->query.start.value != &value && copy->query.start.value->kind == FEMU_RTDB_JSON_STRING);
    assert(copy->query.start.value->text_len == n && copy->query.start.key_len == m);
    assert(copy->query.start.key_kind == FEMU_RTDB_BOUND_KEY_NAME && copy->query.start.inclusive == inclusive);
    assert(copy->query.start.value->text != request && copy->query.start.key != request);
    for (size_t i = 0U; i < n; i++) assert(copy->query.start.value->text[i] == expected[i]);
    for (size_t i = 0U; i < m; i++) assert(copy->query.start.key[i] == expected[i]);
  } else {
    assert(copy->query.start.value == NULL && copy->query.start.key == NULL);
  }
  if (end) {
    assert(copy->query.end.key_kind == FEMU_RTDB_BOUND_KEY_MAX && copy->query.end.inclusive);
    if (shared) {
      assert(copy->query.end.value != &value && copy->query.end.value->kind == FEMU_RTDB_JSON_STRING);
      assert(copy->query.end.value->text_len == n && copy->query.end.value->text != request);
      for (size_t i = 0U; i < n; i++) assert(copy->query.end.value->text[i] == expected[i]);
    } else {
      assert(copy->query.end.value != &numeric && copy->query.end.value->kind == FEMU_RTDB_JSON_NUMBER);
      assert(copy->query.end.value->number.i == old_number);
    }
  } else {
    assert(copy->query.end.value == NULL && copy->query.end.key == NULL);
  }
  free(copy);
}

void proof_rtdb_sse_filter_query_copy(void) { check_query_copy(true, true, true); }
void proof_rtdb_sse_filter_query_copy_numerical_end(void) { check_query_copy(true, true, false); }
void proof_rtdb_sse_filter_query_copy_single_bound(void) { check_query_copy(true, false, false); }
