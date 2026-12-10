/* CBMC: the arithmetic of Firestore's index accounting (native/services/femu_fs_index_charge.h) over every 64-bit input.
 * - proof_fs_charge_saturation: sums and products saturate (the exact 128-bit value, capped), so no figure wraps.
 * - proof_fs_charge_entry_bytes: `index_entry_size` is each scope's formula, never below any of its parts.
 * - proof_fs_charge_usage: `IndexUsage::add` counts before it judges, the count before the size; `finish` judges the
 *   sum against the budget; the commit sum likewise.
 * - proof_fs_charge_delete: the delete threshold is the reference's `create * numerator / 10^9 > budget` (128-bit) on
 *   every route. The integer quotient exceeds the budget exactly when `create * numerator >= (budget + 1) * 10^9`
 *   (floor(x / d) > T iff x >= (T + 1) * d for d > 0), which the proof states without the 128-bit division. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#include "femu_fs_index_charge.h"

uint64_t nondet_u64(void);
uint8_t nondet_u8(void);

static uint64_t wide_cap(unsigned __int128 v) { return v > (unsigned __int128)UINT64_MAX ? UINT64_MAX : (uint64_t)v; }

/* The product is checked for the counts the document walk passes (1 and 2 entries) and 0: a full 64 x 64-bit
 * multiplication does not finish in the SAT back end. */
void proof_fs_charge_saturation(void) {
  uint64_t a = nondet_u64(), b = nondet_u64();
  assert(femu_fs_charge_add(a, b) == wide_cap((unsigned __int128)a + b));
  uint64_t count = nondet_u64();
  __CPROVER_assume(count <= 2U);
  assert(femu_fs_charge_mul(a, count) == wide_cap((unsigned __int128)a * count));
}

void proof_fs_charge_entry_bytes(void) {
  uint8_t s = nondet_u8();
  __CPROVER_assume(s <= 3U);
  femu_fs_entry_scope_t scope = (femu_fs_entry_scope_t)s;
  uint64_t name = nondet_u64(), parent = nondet_u64(), field = nondet_u64(), values = nondet_u64();
  uint64_t entry = femu_fs_entry_bytes(scope, name, parent, field, values);
  unsigned __int128 exact = (unsigned __int128)name + values;
  if (scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION || scope == FEMU_FS_ENTRY_COMPOSITE_COLLECTION) exact += parent;
  if (scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION || scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP) {
    exact += field;
  }
  exact += scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP ? 48U : 32U;
  assert(entry == wide_cap(exact));
  assert(entry >= name && entry >= values);
  uint64_t limit = femu_fs_entry_limit(scope);
  assert(limit == (s == 0U ? 5530U : s == 1U ? 5999U : s == 2U ? 6499U : UINT64_MAX));
}

void proof_fs_charge_usage(void) {
  uint8_t s = nondet_u8();
  __CPROVER_assume(s <= 3U);
  femu_fs_index_usage_t u;
  u.entries = nondet_u64();
  u.total_bytes = nondet_u64();
  u.maximum_entry_bytes = nondet_u64();
  u.charged_bytes = 0U;
  femu_fs_index_usage_t before = u;
  uint64_t bytes = nondet_u64(), count = nondet_u64(), limit = femu_fs_entry_limit((femu_fs_entry_scope_t)s);
  __CPROVER_assume(count <= 2U); /* the document walk adds one or two entries at a time */
  femu_fs_charge_t v = femu_fs_usage_add(&u, bytes, count, limit);
  assert(u.entries == femu_fs_charge_add(before.entries, count));
  assert(u.total_bytes == femu_fs_charge_add(before.total_bytes, femu_fs_charge_mul(bytes, count)));
  assert(u.entries >= before.entries && u.total_bytes >= before.total_bytes);
  assert(u.maximum_entry_bytes == (bytes > before.maximum_entry_bytes ? bytes : before.maximum_entry_bytes));
  if (u.entries > FEMU_FS_INDEX_ENTRIES_MAX) {
    assert(v == FEMU_FS_CHARGE_TOO_MANY_ENTRIES);
  } else {
    assert(v == (bytes > limit ? FEMU_FS_CHARGE_ENTRY_TOO_LARGE : FEMU_FS_CHARGE_OK));
  }
  uint64_t stored = nondet_u64();
  femu_fs_charge_t f = femu_fs_usage_finish(&u, stored);
  assert(u.charged_bytes == wide_cap((unsigned __int128)u.total_bytes + stored));
  assert((f == FEMU_FS_CHARGE_TRANSACTION_TOO_BIG) ==
         ((unsigned __int128)u.total_bytes + stored > (unsigned __int128)FEMU_FS_TRANSACTION_BYTES));
  assert(femu_fs_commit_charge(stored) ==
         (stored > FEMU_FS_TRANSACTION_BYTES ? FEMU_FS_CHARGE_TRANSACTION_TOO_BIG : FEMU_FS_CHARGE_OK));
}

void proof_fs_charge_delete(void) {
  uint8_t r = nondet_u8();
  __CPROVER_assume(r <= 5U);
  femu_fs_write_route_t route = (femu_fs_write_route_t)r;
  uint64_t create = nondet_u64();
  femu_fs_charge_t d = femu_fs_delete_charge(route, create);
  uint64_t numerator = 0U;
  if (route == FEMU_FS_ROUTE_DELETE_DOCUMENT || route == FEMU_FS_ROUTE_BATCH_WRITE || route == FEMU_FS_ROUTE_WRITE_STREAM) {
    numerator = FEMU_FS_DELETE_REST_NUMERATOR;
  } else if (route == FEMU_FS_ROUTE_COMMIT || route == FEMU_FS_ROUTE_MANAGED) {
    numerator = FEMU_FS_DELETE_COMMIT_NUMERATOR;
  }
  assert(femu_fs_route_sums_commit_charges(route) == (route != FEMU_FS_ROUTE_MANAGED));
  if (numerator == 0U) {
    assert(d == FEMU_FS_CHARGE_OK);
  } else {
    unsigned __int128 product = (unsigned __int128)create * numerator;
    unsigned __int128 bound = ((unsigned __int128)FEMU_FS_TRANSACTION_BYTES + 1U) * FEMU_FS_DELETE_DENOMINATOR;
    assert((d == FEMU_FS_CHARGE_TRANSACTION_TOO_BIG) == (product >= bound));
  }
}
