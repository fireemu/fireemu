#ifndef FEMU_FS_INDEX_CHARGE_H
#define FEMU_FS_INDEX_CHARGE_H

/* The arithmetic of production's index accounting for Firestore Standard (reference
 * `crates/fireemu-core-firestore/src/index_usage.rs` and `size.rs` `index_entry_size`), kept apart from the document
 * walk (femu_fs_index.c) so that CBMC can check it whole (verification/cbmc/verify_fs_index_charge.c): every sum
 * saturates, so no figure wraps, and the delete threshold equals the reference's 128-bit product.
 *
 * Only the strict profile prices a document: the pinned official emulator makes none of these refusals (reference
 * `document_index_usage_in`, `LimitScope::OfficialEmulator` only counts). */

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* FS-LIMIT-INDEX-ENTRIES-PER-DOCUMENT. */
#define FEMU_FS_INDEX_ENTRIES_MAX 40000ULL
/* The create transaction budget (`TRANSACTION_BYTES`, owner decision D1, 2026-09-25: the midpoint of the interval the
 * recorded create pair `writes/limits/index-entry-sum/adjacent` leaves). */
#define FEMU_FS_TRANSACTION_BYTES 29652400ULL
/* The largest entry production accepts per entry kind (`SINGLE_FIELD_ENTRY_BYTES`, `COLLECTION_GROUP_ENTRY_BYTES`,
 * `COMPOSITE_ENTRY_BYTES`; the composite collection-group entry has no recorded refusal). */
#define FEMU_FS_SINGLE_FIELD_ENTRY_BYTES 5530ULL
#define FEMU_FS_COLLECTION_GROUP_ENTRY_BYTES 5999ULL
#define FEMU_FS_COMPOSITE_ENTRY_BYTES 6499ULL
/* The largest charged document name production writes, even for an empty document (`DOCUMENT_NAME_ENTRY_BYTES`). */
#define FEMU_FS_DOCUMENT_NAME_ENTRY_BYTES 4644ULL
/* An indexed value is charged at most this much; a reference keeps its whole name (`indexed_value_size`). */
#define FEMU_FS_INDEXED_VALUE_TRUNCATION_BYTES 1500ULL

/* `IndexEntryScope`. */
typedef enum {
  FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION = 0,
  FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP = 1,
  FEMU_FS_ENTRY_COMPOSITE_COLLECTION = 2,
  FEMU_FS_ENTRY_COMPOSITE_COLLECTION_GROUP = 3,
} femu_fs_entry_scope_t;

/* `WriteRoute`: the RPC a write arrived through. Production prices a delete per route; a path that is not a client
 * write is never charged for one. */
typedef enum {
  FEMU_FS_ROUTE_INTERNAL = 0,
  FEMU_FS_ROUTE_COMMIT = 1,
  FEMU_FS_ROUTE_BATCH_WRITE = 2,
  FEMU_FS_ROUTE_DELETE_DOCUMENT = 3,
  FEMU_FS_ROUTE_WRITE_STREAM = 4,
  FEMU_FS_ROUTE_MANAGED = 5,
} femu_fs_write_route_t;

/* What a charge decided. */
typedef enum {
  FEMU_FS_CHARGE_OK = 0,
  FEMU_FS_CHARGE_TOO_MANY_ENTRIES = 1, /* "too many index entries for entity /<relative name>" */
  FEMU_FS_CHARGE_ENTRY_TOO_LARGE = 2,  /* "Index entry is too large." */
  FEMU_FS_CHARGE_TRANSACTION_TOO_BIG = 3,
} femu_fs_charge_t;

/* `IndexUsage`. */
typedef struct {
  uint64_t entries;             /* distinct entries across indexes */
  uint64_t total_bytes;         /* sum of the entry sizes */
  uint64_t maximum_entry_bytes; /* largest entry */
  uint64_t charged_bytes;       /* the create charge: the entries plus the stored bytes (set by `finish`) */
} femu_fs_index_usage_t;

static inline uint64_t femu_fs_charge_add(uint64_t a, uint64_t b)
  _ensures(a <= 18446744073709551615ULL - b ==> return == a + b)
  _ensures(a > 18446744073709551615ULL - b ==> return == 18446744073709551615ULL)
{
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static inline uint64_t femu_fs_charge_mul(uint64_t a, uint64_t b)
  _ensures((b == 0 || a <= 18446744073709551615ULL / b) ==> return == a * b)
  _ensures(b != 0 && a > 18446744073709551615ULL / b ==> return == 18446744073709551615ULL)
{
  return b != 0U && a > UINT64_MAX / b ? UINT64_MAX : a * b;
}

/* `entry_limit`. */
static inline uint64_t femu_fs_entry_limit(femu_fs_entry_scope_t scope)
  _ensures(scope == 0 ==> return == 5530)
  _ensures(scope == 1 ==> return == 5999)
  _ensures(scope == 2 ==> return == 6499)
  _ensures(scope != 0 && scope != 1 && scope != 2 ==> return == 18446744073709551615ULL)
{
  switch (scope) {
    case FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION:
      return FEMU_FS_SINGLE_FIELD_ENTRY_BYTES;
    case FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP:
      return FEMU_FS_COLLECTION_GROUP_ENTRY_BYTES;
    case FEMU_FS_ENTRY_COMPOSITE_COLLECTION:
      return FEMU_FS_COMPOSITE_ENTRY_BYTES;
    case FEMU_FS_ENTRY_COMPOSITE_COLLECTION_GROUP:
      break;
  }
  return UINT64_MAX;
}

/* `indexed_value_size` of a value whose `field_value_size` is `size`. */
static inline uint64_t femu_fs_indexed_value_bytes(uint64_t size, bool reference)
  _ensures((reference || size <= 1500) ==> return == size)
  _ensures(!reference && size > 1500 ==> return == 1500)
{
  return reference || size < FEMU_FS_INDEXED_VALUE_TRUNCATION_BYTES ? size : FEMU_FS_INDEXED_VALUE_TRUNCATION_BYTES;
}

/* `index_entry_size`: the document name, the parent document's name (collection scope; 0 at the root), the field
 * name (`string_size` of its canonical path; single-field entries only) and the indexed values, plus the scope's
 * constant:
 *
 *   single_field_collection       = name + parent + field + value + 32
 *   single_field_collection_group = name + field + value + 48
 *   composite_collection          = name + parent + values + 32
 *   composite_collection_group    = name + values + 32 */
static inline uint64_t femu_fs_entry_bytes(femu_fs_entry_scope_t scope,
                                           uint64_t name,
                                           uint64_t parent,
                                           uint64_t field,
                                           uint64_t values) {
  bool collection = scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION || scope == FEMU_FS_ENTRY_COMPOSITE_COLLECTION;
  bool single = scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION || scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP;
  uint64_t total = femu_fs_charge_add(name, values);
  if (collection) total = femu_fs_charge_add(total, parent);
  if (single) total = femu_fs_charge_add(total, field);
  return femu_fs_charge_add(total, scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP ? 48U : 32U);
}

/* `IndexUsage::add`: counts `count` entries of `bytes` each, then refuses a document past the entry count or with an
 * entry over `limit` (the count is judged first). */
static inline femu_fs_charge_t femu_fs_usage_add(femu_fs_index_usage_t *u, uint64_t bytes, uint64_t count,
                                                 uint64_t limit) {
  u->entries = femu_fs_charge_add(u->entries, count);
  u->total_bytes = femu_fs_charge_add(u->total_bytes, femu_fs_charge_mul(bytes, count));
  if (bytes > u->maximum_entry_bytes) u->maximum_entry_bytes = bytes;
  if (u->entries > FEMU_FS_INDEX_ENTRIES_MAX) return FEMU_FS_CHARGE_TOO_MANY_ENTRIES;
  if (bytes > limit) return FEMU_FS_CHARGE_ENTRY_TOO_LARGE;
  return FEMU_FS_CHARGE_OK;
}

/* `IndexUsage::finish` with the document's stored bytes: the byte sum is judged once the whole document is counted
 * (an entry count over its limit is reported even when the sum is over too). Sets the create charge. */
static inline femu_fs_charge_t femu_fs_usage_finish(femu_fs_index_usage_t *u, uint64_t stored_bytes) {
  u->charged_bytes = femu_fs_charge_add(u->total_bytes, stored_bytes);
  return u->charged_bytes > FEMU_FS_TRANSACTION_BYTES ? FEMU_FS_CHARGE_TRANSACTION_TOO_BIG : FEMU_FS_CHARGE_OK;
}

/* `check_commit_charge`: a commit's documents are priced together. */
static inline femu_fs_charge_t femu_fs_commit_charge(uint64_t total)
  _ensures(total <= 29652400 ==> return == 0)
  _ensures(total > 29652400 ==> return == 3)
{
  return total > FEMU_FS_TRANSACTION_BYTES ? FEMU_FS_CHARGE_TRANSACTION_TOO_BIG : FEMU_FS_CHARGE_OK;
}

/* `WriteRoute::sums_commit_charges`: every route but a managed operation's chunk. */
static inline bool femu_fs_route_sums_commit_charges(femu_fs_write_route_t route)
  _ensures(return == (route != 5))
{
  return route != FEMU_FS_ROUTE_MANAGED;
}

/* `delete_charge` as the smallest create charge a delete on `route` refuses, or 0 when the route is never charged.
 * The reference refuses when `create * numerator / denominator` (integer division, 128-bit) exceeds the budget, with
 * the denominator 10^9 and the numerator 1,151,221,899 (REST DELETE, BatchWrite, the Write stream) or 1,151,316,928
 * (Commit and a managed operation), fitted to the recorded deletes under a 1,000-byte name. That holds exactly when
 * `create >= ceil((budget + 1) * 10^9 / numerator)`, which needs no 128-bit product. */
#define FEMU_FS_DELETE_DENOMINATOR 1000000000ULL
#define FEMU_FS_DELETE_REST_NUMERATOR 1151221899ULL
#define FEMU_FS_DELETE_COMMIT_NUMERATOR 1151316928ULL
#define FEMU_FS_DELETE_THRESHOLD(num) \
  (((FEMU_FS_TRANSACTION_BYTES + 1ULL) * FEMU_FS_DELETE_DENOMINATOR + (num) - 1ULL) / (num))

static inline uint64_t femu_fs_delete_threshold(femu_fs_write_route_t route)
  _ensures((route == 1 || route == 5) ==> return == 25755203)
  _ensures((route == 2 || route == 3 || route == 4) ==> return == 25757329)
  _ensures(route != 1 && route != 2 && route != 3 && route != 4 && route != 5 ==> return == 0)
{
  switch (route) {
    case FEMU_FS_ROUTE_DELETE_DOCUMENT:
    case FEMU_FS_ROUTE_BATCH_WRITE:
    case FEMU_FS_ROUTE_WRITE_STREAM:
      return FEMU_FS_DELETE_THRESHOLD(FEMU_FS_DELETE_REST_NUMERATOR);
    case FEMU_FS_ROUTE_COMMIT:
    case FEMU_FS_ROUTE_MANAGED:
      return FEMU_FS_DELETE_THRESHOLD(FEMU_FS_DELETE_COMMIT_NUMERATOR);
    case FEMU_FS_ROUTE_INTERNAL:
      break;
  }
  return 0U;
}

/* `delete_transaction_check` once the stored document's create charge is known. */
static inline femu_fs_charge_t femu_fs_delete_charge(femu_fs_write_route_t route, uint64_t create_charge)
  _ensures((return == 3) == (((route == 1 || route == 5) && create_charge >= 25755203) || ((route == 2 || route == 3 || route == 4) && create_charge >= 25757329)))
  _ensures(return == 0 || return == 3)
{
  uint64_t threshold = femu_fs_delete_threshold(route);
  return threshold != 0U && create_charge >= threshold ? FEMU_FS_CHARGE_TRANSACTION_TOO_BIG : FEMU_FS_CHARGE_OK;
}

#endif
