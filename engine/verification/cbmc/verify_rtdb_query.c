/* Realtime Database queries (native/rtdb/femu_rtdb_query.c): what the PAL contracts leave open.
 *
 * - The order of index values is antisymmetric and transitive, and sorts the kinds absent < boolean < number <
 *   string < children, over booleans, integers and strings of up to two ASCII bytes.
 * - The four bounds split the children: for one value and one optional key name, every child is on exactly one side
 *   of `startAt`/`endBefore`, and on exactly one side of `startAfter`/`endAt`; `equalTo` without a key name admits
 *   exactly the children whose index value equals the bound. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../native/base/femu_utf8.c"
#include "../../native/rtdb/femu_rtdb_key.c"
#include "../../native/rtdb/femu_rtdb_number.c"
#include "../../native/rtdb/femu_rtdb_path.c"
#include "../../native/rtdb/femu_rtdb_query.c"

uint8_t nondet_u8(void);
int64_t nondet_i64(void);
_Bool nondet_bool(void);

#define RQ_TEXT_BYTES 2U

typedef struct {
  femu_rtdb_index_t index;
  uint8_t text[RQ_TEXT_BYTES];
} rq_value_t;

/* Any index value of the bounded domain. */
static void nondet_value(rq_value_t *out) {
  uint8_t kind = nondet_u8();
  __CPROVER_assume(kind <= FEMU_RTDB_INDEX_CHILDREN);
  memset(&out->index, 0, sizeof(out->index));
  out->index.kind = (femu_rtdb_index_kind_t)kind;
  out->index.boolean = nondet_bool();
  out->index.number = femu_rtdb_number_int(nondet_i64());
  for (size_t i = 0U; i < RQ_TEXT_BYTES; i++) {
    out->text[i] = nondet_u8();
    __CPROVER_assume(out->text[i] < 128U);
  }
  out->index.text = out->text;
  out->index.text_len = nondet_u8();
  __CPROVER_assume(out->index.text_len <= RQ_TEXT_BYTES);
}

/* Harness 1: the order of index values. */
void proof_rtdb_query_index_order(void) {
  rq_value_t a, b, c;
  nondet_value(&a);
  nondet_value(&b);
  nondet_value(&c);
  int ab = femu_rtdb_index_cmp(&a.index, &b.index);
  int ba = femu_rtdb_index_cmp(&b.index, &a.index);
  int bc = femu_rtdb_index_cmp(&b.index, &c.index);
  int ac = femu_rtdb_index_cmp(&a.index, &c.index);
  assert(ab >= -1 && ab <= 1 && ab == -ba);
  assert(femu_rtdb_index_cmp(&a.index, &a.index) == 0);
  if (ab <= 0 && bc <= 0) assert(ac <= 0);
  if (ab == 0 && bc == 0) assert(ac == 0);
  if (a.index.kind < b.index.kind) assert(ab == -1);
  if (a.index.kind == b.index.kind && a.index.kind == FEMU_RTDB_INDEX_NUMBER) {
    assert(ab == (a.index.number.i < b.index.number.i ? -1 : (a.index.number.i > b.index.number.i ? 1 : 0)));
  }
  if (a.index.kind == b.index.kind && a.index.kind == FEMU_RTDB_INDEX_BOOL) {
    assert((ab == 0) == (a.index.boolean == b.index.boolean));
    if (!a.index.boolean && b.index.boolean) assert(ab == -1);
  }
}

/* A one-byte key of `a`..`c`. */
static uint8_t nondet_key(void) {
  uint8_t key = nondet_u8();
  __CPROVER_assume(key >= 'a' && key <= 'c');
  return key;
}

/* Harness 2: the bounds split the children. */
void proof_rtdb_query_bounds_split(void) {
  femu_rtdb_json_t bound;
  femu_rtdb_query_t at, before, after, until, equal;
  rq_value_t child;
  uint8_t child_key = nondet_key(), bound_key = nondet_key();
  bool named = nondet_bool();
  uint8_t kind = nondet_u8();
  nondet_value(&child);
  __CPROVER_assume(child.index.kind != FEMU_RTDB_INDEX_STRING);
  __CPROVER_assume(kind == FEMU_RTDB_JSON_NULL || kind == FEMU_RTDB_JSON_BOOL || kind == FEMU_RTDB_JSON_NUMBER);
  memset(&bound, 0, sizeof(bound));
  bound.kind = (femu_rtdb_json_kind_t)kind;
  bound.boolean = nondet_bool();
  bound.number = femu_rtdb_number_int(nondet_i64());

  femu_rtdb_query_init(&at, FEMU_RTDB_ORDER_VALUE, NULL);
  before = after = until = equal = at;
  femu_rtdb_query_start_at(&at, &bound, named ? &bound_key : NULL, 1U);
  femu_rtdb_query_end_before(&before, &bound, named ? &bound_key : NULL, 1U);
  femu_rtdb_query_start_after(&after, &bound, named ? &bound_key : NULL, 1U);
  femu_rtdb_query_end_at(&until, &bound, named ? &bound_key : NULL, 1U);
  femu_rtdb_query_equal_to(&equal, &bound, NULL, 0U);
  assert(femu_rtdb_query_validate(&at) == FEMU_RTDB_OK && femu_rtdb_query_validate(&equal) == FEMU_RTDB_OK);

  bool in_at = femu_rtdb_query_in_range(&at, &child_key, 1U, &child.index);
  bool in_before = femu_rtdb_query_in_range(&before, &child_key, 1U, &child.index);
  bool in_after = femu_rtdb_query_in_range(&after, &child_key, 1U, &child.index);
  bool in_until = femu_rtdb_query_in_range(&until, &child_key, 1U, &child.index);
  assert(in_at != in_before);
  assert(in_after != in_until);
  /* What starts after the bound starts at it too, and what ends before it ends at it too. */
  if (in_after) assert(in_at);
  if (in_before) assert(in_until);

  /* `equalTo` without a key name: the children of the value, whatever their keys. */
  femu_rtdb_index_t of_bound;
  index_of_bound(&bound, &of_bound);
  bool same = femu_rtdb_index_cmp(&child.index, &of_bound) == 0;
  assert(femu_rtdb_query_in_range(&equal, &child_key, 1U, &child.index) == same);
  /* With a key name, the children of the value split at the name; the others are split by the value alone. */
  if (named && same) {
    assert(in_at == (child_key >= bound_key));
    assert(in_after == (child_key > bound_key));
  }
  if (!named && same) assert(in_at && !in_after && in_until && !in_before);
}
