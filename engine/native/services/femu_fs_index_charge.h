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

/* A sum or product past 2^64 - 1 is that value. */
#define FEMU_FS_SAT(x) (x > 18446744073709551615 ? 18446744073709551615 : x)

_include_pulse(FemuFsCharge,
  let mul_cap (a b: nat) (m: pos)
    : Lemma (ensures (b <> 0 /\ a > m / b) == (b <> 0 /\ a * b > m)) =
    if b = 0 then () else begin
      FStar.Math.Lemmas.lemma_div_mod m b;
      if a > m / b then FStar.Math.Lemmas.lemma_mult_le_right b (m / b + 1) a
      else FStar.Math.Lemmas.lemma_mult_le_right b a (m / b)
    end
)

static inline uint64_t femu_fs_charge_add(uint64_t a, uint64_t b)
  _ensures((_specint)return == FEMU_FS_SAT((_specint)a + (_specint)b))
{
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static inline uint64_t femu_fs_charge_mul(uint64_t a, uint64_t b)
  _ensures((_specint)return == FEMU_FS_SAT((_specint)a * (_specint)b))
{
  _ghost_stmt(FemuFsCharge.mul_cap (UInt64.v $(a)) (UInt64.v $(b)) 18446744073709551615);
  return b != 0U && a > UINT64_MAX / b ? UINT64_MAX : a * b;
}

/* `entry_limit`. */
static inline uint64_t femu_fs_entry_limit(femu_fs_entry_scope_t scope)
  _ensures(return == (scope == 0 ? 5530 : scope == 1 ? 5999 : scope == 2 ? 6499 : 18446744073709551615))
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
  _ensures(return == (reference || size < 1500 ? size : 1500))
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
                                           uint64_t values)
  _ensures((_specint)return == FEMU_FS_SAT((_specint)name + (_specint)values + (scope == 0 || scope == 2 ? (_specint)parent : 0) +
                                           (scope == 0 || scope == 1 ? (_specint)field : 0) + (scope == 1 ? 48 : 32)))
{
  bool collection = scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION || scope == FEMU_FS_ENTRY_COMPOSITE_COLLECTION;
  bool single = scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION || scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP;
  uint64_t constant = scope == FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP ? 48U : 32U;
  uint64_t with_parent = femu_fs_charge_add(femu_fs_charge_add(name, values), collection ? parent : 0U);
  uint64_t with_field = femu_fs_charge_add(with_parent, single ? field : 0U);
  return femu_fs_charge_add(with_field, constant);
}

/* `IndexUsage::add`: counts `count` entries of `bytes` each, then refuses a document past the entry count or with an
 * entry over `limit` (the count is judged first). */
static inline femu_fs_charge_t femu_fs_usage_add(femu_fs_index_usage_t *u, uint64_t bytes, uint64_t count,
                                                 uint64_t limit)
  _ensures((_specint)u->entries == FEMU_FS_SAT((_specint)_old(u->entries) + (_specint)count))
  _ensures((_specint)u->total_bytes == FEMU_FS_SAT((_specint)_old(u->total_bytes) + FEMU_FS_SAT((_specint)bytes * (_specint)count)))
  _ensures(u->maximum_entry_bytes == (bytes > _old(u->maximum_entry_bytes) ? bytes : _old(u->maximum_entry_bytes)))
  _ensures(u->charged_bytes == _old(u->charged_bytes))
  _ensures(return == (u->entries > 40000 ? 1 : bytes > limit ? 2 : 0))
{
  u->entries = femu_fs_charge_add(u->entries, count);
  u->total_bytes = femu_fs_charge_add(u->total_bytes, femu_fs_charge_mul(bytes, count));
  if (bytes > u->maximum_entry_bytes) u->maximum_entry_bytes = bytes;
  if (u->entries > FEMU_FS_INDEX_ENTRIES_MAX) return FEMU_FS_CHARGE_TOO_MANY_ENTRIES;
  if (bytes > limit) return FEMU_FS_CHARGE_ENTRY_TOO_LARGE;
  return FEMU_FS_CHARGE_OK;
}

/* `IndexUsage::finish` with the document's stored bytes: the byte sum is judged once the whole document is counted
 * (an entry count over its limit is reported even when the sum is over too). Sets the create charge. */
static inline femu_fs_charge_t femu_fs_usage_finish(femu_fs_index_usage_t *u, uint64_t stored_bytes)
  _ensures((_specint)u->charged_bytes == FEMU_FS_SAT((_specint)_old(u->total_bytes) + (_specint)stored_bytes))
  _ensures(u->entries == _old(u->entries) && u->total_bytes == _old(u->total_bytes))
  _ensures(u->maximum_entry_bytes == _old(u->maximum_entry_bytes))
  _ensures(return == (u->charged_bytes > 29652400 ? 3 : 0))
{
  u->charged_bytes = femu_fs_charge_add(u->total_bytes, stored_bytes);
  return u->charged_bytes > FEMU_FS_TRANSACTION_BYTES ? FEMU_FS_CHARGE_TRANSACTION_TOO_BIG : FEMU_FS_CHARGE_OK;
}

/* `check_commit_charge`: a commit's documents are priced together. */
static inline femu_fs_charge_t femu_fs_commit_charge(uint64_t total)
  _ensures(return == (total > 29652400 ? 3 : 0))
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

/* 25757329 and 25755203 (checked by _Static_assert below). */
static inline uint64_t femu_fs_delete_threshold(femu_fs_write_route_t route)
  _ensures(return == (route == 2 || route == 3 || route == 4 ? 25757329 : route == 1 || route == 5 ? 25755203 : 0))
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
  _ensures(return == ((route == 2 || route == 3 || route == 4) && create_charge >= 25757329 ? 3 :
                      (route == 1 || route == 5) && create_charge >= 25755203 ? 3 : 0))
{
  uint64_t threshold = femu_fs_delete_threshold(route);
  return threshold != 0U && create_charge >= threshold ? FEMU_FS_CHARGE_TRANSACTION_TOO_BIG : FEMU_FS_CHARGE_OK;
}

#ifndef C2PULSE
_Static_assert(FEMU_FS_DELETE_THRESHOLD(FEMU_FS_DELETE_REST_NUMERATOR) == 25757329ULL, "REST delete threshold");
_Static_assert(FEMU_FS_DELETE_THRESHOLD(FEMU_FS_DELETE_COMMIT_NUMERATOR) == 25755203ULL, "commit delete threshold");
_Static_assert(FEMU_FS_INDEX_ENTRIES_MAX == 40000ULL && FEMU_FS_TRANSACTION_BYTES == 29652400ULL, "limits in the contracts");
#endif

#endif
