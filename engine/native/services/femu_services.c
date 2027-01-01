#include "femu_wc_document_resume_policy.h"
#include "femu_fs_timeline_policy.h"
#include "femu_wc_target_order.h"
#include "femu_stream_epoch.h"
#include "femu_tx_pal.h"
#include "femu_fs_tx_index.h"
#include "femu_fs_rest_transaction.h"
#include "femu_pipeline_pal.h"
#include "femu_storage_pal.h"

#include "femu_svc_clock.h"

femu_timestamp_t femu_services_i128_to_ts(femu_i128_t now)
  _ensures(return.nanos < 1000000000)
  _ensures(((_specint)now.hi * 18446744073709551616 + now.lo -
            ((_specint)return.seconds * 1000000000 + return.nanos)) % 18446744073709551616000000000 == 0)
{
  return femu_svc_instant_parts(now);
}

#ifndef C2PULSE

#include "femu_services.h"
#include "femu_capacity.h"
#include "femu_fs_webchannel_write.h"
#include "FemuCrypto.h"
#include "femu_google_json.h"
#include "femu_dec2flt.h"
#include "femu_pb_raw_value.h"
#include "femu_fault_plan.h"
#include "femu_format.h"
#include "femu_wc_target_capacity.h"
#include "femu_listen_ids.h"
#include "femu_listen_query.h"
#include "femu_listen_filter.h"
#include "femu_listen_backlog.h"
#include "femu_fs_sum_pal.h"
#include "femu_vector_distance.h"
#include "femu_fs_aggregation_order.h"
#include "femu_map_key_policy.h"
#include "femu_services_internal.h"
#include "femu_svc_history.h"
#include "femu_svc_snapshot.h"
#include "femu_text_catalog.h"
#include "femu_svc_bytes.h"
#include "femu_svc_json.h"
#include "femu_svc_scalar.h"
#include "femu_svc_selection.h"
#include "femu_svc_reference.h"
#include "femu_svc_spelling.h"
#include "femu_svc_value.h"
#include "femu_svc_fields.h"
#include "femu_svc_wire.h"
#include "femu_svc_pb.h"
#include "femu_svc_names.h"
#include "femu_svc_account.h"
#include "femu_svc_property.h"
#include "femu_svc_write.h"
#include "femu_svc_rules.h"
#include "femu_svc_denial.h"
#include "femu_svc_grouped.h"
#include "femu_svc_request.h"
#include "femu_svc_stage.h"
#include "femu_storage_config_encoding.h"
#include "femu_auth_internal.h"
#include "femu_world_clone_rules.h"
#include "femu_svc_identity.h"
#include "femu_svc_payload.h"
#include "femu_svc_frame.h"
#include "femu_tail_json_value.h"
#include "femu_tail_paths_ttl.h"
#include "femu_tail_pb_codec.h"
#include "femu_tail_validation.h"
#include "femu_rules_report.h"
#include "femu_fs_create_bytes.h"
#include "femu_fs_reference_diagnostic.h"
#include "femu_fs_rest_precondition.h"
#include "femu_fs_rest_write_shape.h"
#include "femu_fs_rest_mask.h"
#include "femu_fs_json_container.h"
#include "femu_fs_raw_row.h"
#include "femu_fs_raw_value.h"
#include "femu_fs_ids.h"
#include "femu_fs_field_path.h"
#include "femu_fs_value_limits.h"
#include "femu_fs_transform_policy.h"
#include "femu_fs_number.h"
#include "femu_fs_partition_token.h"
#include "femu_fs_rest_json_syntax.h"
#include "femu_fs_json_syntax.h"
#include "femu_fs_query_cardinality.h"
#include "femu_fs_query_limits.h"
#include "femu_fs_partition_policy.h"
#include "femu_partition_grpc.h"
#include "femu_fs_create_collection_path.h"
#include "femu_fs_document_name.h"
#include "femu_order_key_decide.h"
#include "femu_fs_batch_write.h"
#include "femu_rtdb_rest.h"
#include "femu_firestore_admin.h"
#include "femu_fs_index.h"
#include "femu_fs_ttl.h"
#include "femu_appcheck.h"
#include "femu_grpc_appcheck_context.h"
#include "femu_bearer.h"
#include "femu_session_scope.h"

#include <errno.h>
#include <fcntl.h>
#ifndef _WIN32
#include <sys/stat.h>
#endif
#include <inttypes.h>
#include <math.h>
#include <stdatomic.h>
#include "femu_fs_managed_values.h"
#include "femu_fs_listen_policy.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "femu_pb_groups.h"
#include "FemuStorageAuthSpec.h"
#include "FemuTxAggSpec.h"
#include "femu_crypto.h"

/* Whether `p[0..len)` spells the lower-case `word` in any case. */
#define fs_ascii_word(p, len, word) femu_fs_ascii_ieq(p, len, (const uint8_t *)(word), sizeof(word) - 1U)

/* Auto-generated document id: 20 characters of `[A-Za-z0-9]`, drawn without modulo bias. */
#define FEMU_FS_AUTO_ID_LEN 20U
static bool fs_generate_auto_id(char out[FEMU_FS_AUTO_ID_LEN]) {
  size_t filled = 0U;
  for (unsigned round = 0U; round < 64U && filled < FEMU_FS_AUTO_ID_LEN; round++) {
    uint8_t rnd[40];
    if (!femu_crypto_random_bytes(rnd, sizeof(rnd))) return false;
    _Static_assert(FEMU_FS_AUTO_ID_LEN == 20U, "Firestore auto ID width changed");
    filled = femu_svc_fill_id(rnd, sizeof(rnd), (uint8_t *)out, filled);
  }
  return filled == FEMU_FS_AUTO_ID_LEN;
}

typedef struct {
  femu_arena_t *arena;
  uint8_t *buf;
  size_t len;
  size_t cap;
  bool oom;
  bool own_heap;
  const femu_listen_sink_t *listen_sink;
} svc_buf_t;

static void sbuf_init(svc_buf_t *b, femu_arena_t *arena, size_t init_cap) {
  memset(b, 0, sizeof(*b));
  b->arena = arena;
  if (init_cap > 0U) {
    b->buf = arena ? femu_arena_alloc_aligned(arena, init_cap, 1U) : malloc(init_cap);
    if (b->buf == NULL) b->oom = true;
    else b->cap = init_cap;
  }
}

static void sbuf_free(svc_buf_t *b) {
  if (!b->arena || b->own_heap) free(b->buf);
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static bool sbuf_put(svc_buf_t *b, const void *src, size_t n) {
  uint32_t action = femu_svc_append_action(b->oom, b->len, b->cap, n, SIZE_MAX);
  if (action == 0U) {
    b->oom = true;
    return false;
  }
  if (action == 1U) return true;
  if (action == 3U) {
    size_t ncap = (size_t)femu_svc_grow(b->cap, b->len + n, SIZE_MAX);
    uint8_t *nb = b->arena && !b->own_heap ? femu_arena_realloc(b->arena, b->buf, b->cap, ncap, 1U)
                                            : realloc(b->buf, ncap);
    if (nb == NULL) {
      b->oom = true;
      return false;
    }
    b->buf = nb;
    b->cap = ncap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  return true;
}

static bool sbuf_puts(svc_buf_t *b, const char *s) {
  return sbuf_put(b, s, strlen(s));
}

static bool sbuf_put_byte(svc_buf_t *b, uint8_t c) {
  return sbuf_put(b, &c, 1U);
}

static bool sbuf_put_json_str(svc_buf_t *b, femu_slice_t s) {
  femu_slice_t encoded;
  if (femu_json_write_string(s, b->arena, &encoded) != FEMU_JSON_OK) {
    b->oom = true;
    return false;
  }
  return sbuf_put(b, encoded.ptr, encoded.len);
}

static bool sbuf_finish_arena(svc_buf_t *b, femu_slice_t *out) {
  size_t bytes = (size_t)femu_svc_finish_size(b->oom, b->len, SIZE_MAX);
  if (!b->arena || !bytes) {
    sbuf_free(b);
    return false;
  }
  uint8_t *dst = b->buf;
  if (b->own_heap) {
    dst = femu_arena_alloc_aligned(b->arena, bytes, 1U);
    if (dst && b->len) memcpy(dst, b->buf, b->len);
  } else if (bytes > b->cap) {
    dst = femu_arena_realloc(b->arena, b->buf, b->cap, bytes, 1U);
  }
  if (dst == NULL) {
    sbuf_free(b);
    return false;
  }
  dst[b->len] = '\0';
  *out = femu_slice_from_bytes(dst, b->len);
  sbuf_free(b);
  return true;
}

bool femu_services_mint_uuid_v4(femu_arena_t *arena, femu_slice_t *out_tok) {
  uint8_t b[16];
  if (!femu_crypto_random_bytes(b, sizeof(b))) return false;
  b[6] = femu_svc_uuid_octet(b[6], 6U);
  b[8] = femu_svc_uuid_octet(b[8], 8U);
  uint8_t uuid[36];
  femu_svc_uuid_text(b, uuid);
  *out_tok = femu_svc_arena_dup(arena, femu_slice_from_bytes(uuid, sizeof(uuid)));
  return out_tok->ptr != NULL;
}

/* --- Services Lifecycle & Unified O(1) CoW Snapshot Hooks --- */

struct femu_tx_query_rec {
  femu_slice_t missing_collection;
  femu_structured_query_t sq;
  femu_slice_t req_fields[5];
  size_t req_field_count;
  uint8_t digest[32];
};

/* Production's answer to a write that collides with the locks an active read-write transaction
 * holds on what it read (reference `store.rs` TOO_MUCH_CONTENTION). */
#define FS_TX_TOO_MUCH_CONTENTION "Too much contention on these documents. Please try again."
/* Production's refusal of the younger transaction in a lock cycle (reference `store.rs`
 * CROSS_TRANSACTION_CONTENTION). */
#define FS_TX_CROSS_TRANSACTION_CONTENTION                                                            \
  "Aborted due to cross-transaction contention. This occurs when multiple transactions attempt to " \
  "access the same data, requiring Firestore to abort at least one in order to enforce serializability."

_Static_assert(FEMU_TX_SLOT_ACTIVE_RW == 1 && FEMU_TX_SLOT_ACTIVE_RO == 2, "Transaction states changed");
_Static_assert(FEMU_TX_HISTORY_SLOTS == 16U, "History allocation and view limits changed");

static void tx_wait_record_clear(femu_tx_entry_t *tx) {
  for (size_t i = 0U; i < tx->wait_write_count; i++) {
    free(tx->wait_writes[i].name);
    free(tx->wait_writes[i].after);
  }
  free(tx->wait_writes);
  tx->wait_writes = NULL;
  tx->wait_write_count = 0U;
  tx->wait_owner = 0ULL;
}

/* Frees what a transaction holds: its snapshot, its read set and query ranges (its locks), and the
 * wait record of a commit of it. Every way a transaction ends goes through here. */
static void tx_slot_release_resources(femu_services_t *svc, femu_tx_entry_t *tx) {
  if (tx->state == FEMU_TX_SLOT_ACTIVE_RW) {
    size_t pos = tx->active_rw_pos;
    svc->active_rw_count = femu_tx_remove(svc->active_rw, svc->active_rw_count, pos);
    if (pos < svc->active_rw_count) svc->txs[svc->active_rw[pos]].active_rw_pos = pos;
  }
  tx_wait_record_clear(tx);
  if (tx->snapshot_pinned) {
    femu_btree_destroy(&tx->pinned_tree);
    tx->snapshot_pinned = false;
  }
  free(tx->read_keys);
  free(tx->read_key_lens);
  tx->read_keys = NULL;
  tx->read_key_lens = NULL;
  tx->read_key_count = 0U;
  tx->read_key_cap = 0U;
  free(tx->queries);
  tx->queries = NULL;
  tx->query_count = 0U;
  tx->query_cap = 0U;
  tx->pipeline_writes = NULL;
  tx->pipeline_count = 0;
  if (tx->has_tx_arena) {
    femu_arena_destroy(&tx->tx_arena);
    tx->has_tx_arena = false;
  }
}

static void tx_slot_clear(femu_services_t *svc, femu_tx_entry_t *tx) {
  tx_slot_release_resources(svc, tx);
  memset(tx, 0, sizeof(*tx));
}

/* `femu_auth_oidc.c`: the used OIDC credentials. */
struct femu_oidc_used;
void femu_oidc_used_forget_daemon(struct femu_oidc_used *u);
void femu_oidc_used_destroy(struct femu_oidc_used *u);

/* Match by immutable allocation ID so delayed cancellation cannot clear a reused slot. */
void femu_services_cancel_rest_tx(femu_services_t *svc, uint64_t id) {
  if (!svc || !id) return;
  for (size_t i = 0; i < svc->tx_capacity; ++i) {
    femu_tx_entry_t *tx = &svc->txs[i];
    if (femu_fs_rest_cancel_owned(id, tx->tx_id, femu_svc_tx_live(tx->state))) {
      tx_slot_clear(svc, tx);
      return;
    }
  }
}

void femu_services_tx_wait_cancel(femu_services_t *svc, uint64_t owner) {
  if (svc == NULL || owner == 0ULL) return;
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    if (femu_svc_wait_owned(svc->txs[i].wait_owner, owner)) tx_wait_record_clear(&svc->txs[i]);
  }
}

size_t femu_services_tx_wait_count(const femu_services_t *svc) {
  if (!svc) return 0U;
  size_t count = 0U;
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    if (svc->txs[i].wait_owner != 0ULL) count++;
  }
  return count;
}

static uint64_t tx_compute_db_hash64(femu_slice_t proj, femu_slice_t db);

struct femu_fs_timeline {
  femu_fs_timeline_t *next;
  femu_slice_t project;
  femu_slice_t database;
  bool has_commit;
  bool restored_clock;
  /* Observed reads affect the next incarnation only. */
  femu_i128_t high_ns, floor_ns;
  uint64_t generation;
  uint64_t wc_version;
  femu_i128_t commit_ns;
  femu_i128_t pending_now;
  size_t history_head, history_count, history_cap, pending_keep;
  uint64_t total_retired_bytes;
  uint64_t pending_bytes;
  femu_tx_history_entry_t *history;
  uint8_t names[];
};

static femu_fs_timeline_t *fs_timeline_lookup(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  for (femu_fs_timeline_t *item = svc->fs_timelines; item != NULL; item = item->next) {
    if (femu_svc_name_matches(item->project.ptr, item->project.len, project.ptr, project.len) &&
        femu_svc_name_matches(item->database.ptr, item->database.len, database.ptr, database.len)) return item;
  }
  return NULL;
}

/* A named replacement retires only the affected timelines. A restored timeline starts a new generation even when its version is unchanged. */
static uint64_t fs_database_generation(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  const femu_fs_timeline_t *item = fs_timeline_lookup(svc, project, database);
  return item ? item->generation : svc->db_incarnation;
}

static femu_fs_timeline_t *fs_timeline_alloc(femu_slice_t project, femu_slice_t database) {
  size_t bytes = (size_t)femu_svc_timeline_bytes(sizeof(femu_fs_timeline_t), project.len, database.len, SIZE_MAX);
  if (!bytes) return NULL;
  femu_fs_timeline_t *item = (femu_fs_timeline_t *)calloc(1U, bytes);
  if (item == NULL) return NULL;
  if (project.len > 0U) memcpy(item->names, project.ptr, project.len);
  if (database.len > 0U) memcpy(item->names + project.len, database.ptr, database.len);
  item->high_ns = item->floor_ns = femu_i128_from_sec_nanos(-62135596800LL, 0U);
  item->project = femu_slice_from_bytes(item->names, project.len);
  item->database = femu_slice_from_bytes(item->names + project.len, database.len);
  return item;
}

static femu_fs_timeline_t *fs_timeline_get(femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  femu_fs_timeline_t *item = fs_timeline_lookup(svc, project, database);
  if (item != NULL) return item;
  item = fs_timeline_alloc(project, database);
  if (item != NULL) {
    item->generation = svc->db_incarnation;
    item->next = svc->fs_timelines;
    svc->fs_timelines = item;
  }
  return item;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
static _Thread_local unsigned fs_fail_site;
void femu_test_fail_pipeline_allocation(unsigned site) { fs_fail_site = site; }
static bool fs_fail_allocation(unsigned site) {
  return femu_svc_take_failure(&fs_fail_site, site);
}
#else
#define fs_fail_allocation(site) false
#endif

/* Borrow the root without copying or owning named snapshots. */
#define HISTORY_VIEW(e) ((femu_cow_btree_t){.root = (e)->root, .entry_count = (e)->entry_count, .commit_version = (e)->commit_version})
#define HISTORY_AT(db, i) (&(db)->history[femu_svc_history_slot((db)->history_head, (i), (db)->history_cap)])

static void history_drop_from(femu_fs_timeline_t *db, size_t keep) {
  size_t drop = femu_svc_history_drop(db->history_count, keep);
  while (drop != 0U) {
    femu_tx_history_entry_t *entry = HISTORY_AT(db, 0U);
    db->total_retired_bytes -= entry->retired_bytes;
    femu_btree_destroy(&HISTORY_VIEW(entry));
    entry->valid = false;
    db->history_count--;
    db->history_head = db->history_count ? femu_svc_history_slot(db->history_head, 1U, db->history_cap) : 0U;
    drop--;
  }
}

static void fs_timeline_destroy_history(femu_fs_timeline_t *item) {
  if (item->history == NULL) return;
  history_drop_from(item, 0U);
  free(item->history);
  item->history = NULL;
  item->history_count = 0U;
  item->history_cap = 0U;
}

void femu_fs_timeline_list_destroy(femu_fs_timeline_t *list) {
  while (list != NULL) {
    femu_fs_timeline_t *next = list->next;
    fs_timeline_destroy_history(list);
    free(list);
    list = next;
  }
}

static void history_invalidate_evicted_txs(femu_services_t *svc, const femu_fs_timeline_t *db,
                                           femu_i128_t min_retained_ns) {
  if (!svc || !db) return;
  uint64_t db_hash = tx_compute_db_hash64(db->project, db->database);
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    femu_tx_entry_t *tx = &svc->txs[i];
    int order = tx->snapshot_pinned ? femu_i128_cmp(tx->pinned_read_ns, min_retained_ns) : 0;
    if (femu_svc_tx_evict(tx->state, tx->snapshot_pinned, tx->db_hash64, db_hash, order)) {
      tx_slot_release_resources(svc, tx);
      tx->state = FEMU_TX_SLOT_TERMINATED;
    }
  }
}

static femu_tx_history_entry_t *history_back(femu_fs_timeline_t *db, size_t age) {
  size_t index = femu_svc_history_index(db->history_count, age);
  return index == db->history_count ? NULL : HISTORY_AT(db, index);
}

/* fs_timeline_reserve supplies the free slot before the write is published. Without one the append is refused. */
static void fs_timeline_add_history(femu_fs_timeline_t *item, const femu_cow_btree_t *tree, femu_i128_t time) {
  if (item->history_count >= item->history_cap) return;
  femu_tx_history_entry_t *entry = HISTORY_AT(item, item->history_count);
  item->history_count++;
  femu_cow_btree_t fork;
  femu_btree_fork_view(tree, &fork);
  entry->root = fork.root;
  entry->entry_count = fork.entry_count;
  entry->commit_version = fork.commit_version;
  entry->retired_bytes = 0;
  entry->commit_ns = time;
  entry->valid = true;
}

typedef struct {
  uint64_t total;
  uint64_t limit;
} fs_live_budget_ctx_t;

static bool fs_live_budget_cb(femu_slice_t key, femu_slice_t val, void *user) {
  fs_live_budget_ctx_t *ctx = (fs_live_budget_ctx_t *)user;
  return femu_svc_charge_live(ctx->total, key.len, val.len, ctx->limit, &ctx->total);
}

static uint64_t history_live_bytes(const femu_cow_btree_t *tree, femu_slice_t project, femu_slice_t database,
                                   uint64_t limit) {
  char prefix[512];
  int len = snprintf(prefix, sizeof(prefix), "projects/%.*s/databases/%.*s/documents/",
                     (int)project.len, (const char *)project.ptr,
                     (int)database.len, (const char *)database.ptr);
  _Static_assert(sizeof(prefix) == 512U, "History namespace prefix size changed");
  size_t written = femu_svc_namespace_prefix(len);
  if (written == 0U) return 0U;
  char upper[sizeof(prefix)];
  memcpy(upper, prefix, written);
  upper[written - 1U] = '0';
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)prefix, written)};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)upper, written)};
  fs_live_budget_ctx_t ctx = {0, limit};
  femu_btree_range_scan(tree, from, to, false, 0, 0, fs_live_budget_cb, &ctx);
  return ctx.total;
}

static bool history_fits_live_budget(const femu_services_t *svc, const femu_cow_btree_t *candidate_tree,
                                     femu_slice_t project, femu_slice_t database) {
  if (!svc || !svc->history_bytes) return true;
  if (femu_svc_live_fits(svc->history_bytes, femu_btree_weight_sum(candidate_tree, NULL))) return true;
  return femu_svc_live_fits(svc->history_bytes, history_live_bytes(candidate_tree, project, database, svc->history_bytes));
}

/* Seeds a missing history with `tree`. An append also needs one free slot. A failure keeps the history as it was. */
static bool fs_timeline_reserve(femu_fs_timeline_t *item, const femu_cow_btree_t *tree, bool append) {
  bool seeded = item->history != NULL;
  if (seeded && (!append || item->history_count < item->history_cap)) return true;
  size_t cap = (size_t)femu_svc_history_capacity(item->history_cap, SIZE_MAX / sizeof(*item->history));
  femu_tx_history_entry_t *grown = cap && !fs_fail_allocation(21) ? calloc(cap, sizeof(*grown)) : NULL;
  if (!grown) return false;
  for (size_t i = 0U; i < item->history_count; i++) grown[i] = *HISTORY_AT(item, i);
  free(item->history);
  item->history = grown;
  item->history_head = 0U;
  item->history_cap = cap;
  if (!seeded) {
    fs_timeline_add_history(item, tree, item->has_commit ? item->commit_ns : femu_i128_from_sec_nanos(-62135596800LL, 0U));
  }
  return true;
}

/* `now` is the request time that fs_check_read_time subtracts the hour from. Commit times can run ahead of it on a
 * frozen or rewound clock and must not move the window. */
static void fs_timeline_expire(femu_fs_timeline_t *item, femu_i128_t now) {
  femu_i128_t oldest;
  if (!femu_i128_checked_sub(now, femu_i128_from_sec_nanos(3600, 0U), &oldest)) return;
  /* Stop if a clock:set rewind placed a smaller commit_ns after the head so a newer version is never evicted. */
  while (item->history_count > 1U &&
         femu_i128_cmp(HISTORY_AT(item, 0U)->commit_ns, HISTORY_AT(item, 1U)->commit_ns) <= 0 &&
         femu_svc_history_expired(item->history_count,
         femu_i128_cmp(HISTORY_AT(item, 1U)->commit_ns, oldest))) {
    history_drop_from(item, item->history_count - 1U);
  }
}

static femu_fs_timeline_t *fs_timeline_open_new(femu_services_t *svc, femu_slice_t project, femu_slice_t database,
                                                bool append) {
  femu_fs_timeline_t *item = fs_timeline_alloc(project, database);
  if (item == NULL) return NULL;
  if (!fs_timeline_reserve(item, svc->firestore_store, append)) {
    free(item);
    return NULL;
  }
  item->generation = svc->db_incarnation;
  item->next = svc->fs_timelines;
  svc->fs_timelines = item;
  return item;
}

static femu_fs_timeline_t *fs_timeline_open(femu_services_t *svc, femu_slice_t project, femu_slice_t database,
                                            femu_i128_t now, bool append) {
  (void)now;
  femu_fs_timeline_t *item = fs_timeline_lookup(svc, project, database);
  if (item == NULL) return fs_timeline_open_new(svc, project, database, append);
  return fs_timeline_reserve(item, svc->firestore_store, append) ? item : NULL;
}

static void fs_timeline_start_pending(femu_fs_timeline_t *item) {
  item->pending_keep = item->history_count;
  item->pending_bytes = FEMU_SVC_HISTORY_COMMIT_BYTES;
}

static femu_fs_timeline_t *fs_timeline_prepare_commit(femu_services_t *svc, femu_slice_t project,
                                                     femu_slice_t database, femu_i128_t now) {
  femu_fs_timeline_t *item = fs_timeline_open(svc, project, database, now, true);
  if (item != NULL) {
    fs_timeline_start_pending(item);
    item->pending_now = now;
  }
  return item;
}

/* Charge each replaced document to the last snapshot that needs it. Unrelated commits
 * retain the same document version and must not advance its per-path limit. */
static void history_replace(femu_services_t *svc, femu_fs_timeline_t *db, femu_slice_t key) {
  femu_tx_history_entry_t *last = history_back(db, 0);
  if (!last || !last->valid) return;
  femu_slice_t value = {0};
  bool present = femu_btree_get(&HISTORY_VIEW(last), key, &value);
  db->pending_bytes = femu_svc_entry_charge(db->pending_bytes, FEMU_SVC_HISTORY_NODE_BYTES, 0U, false);
  if (present) db->pending_bytes = femu_svc_entry_charge(db->pending_bytes, key.len, value.len, false);
  if (!femu_svc_history_scan(db->history_count, svc->history_versions)) return;
  size_t versions = 1, floor = 0;
  for (size_t age = 1; age < db->history_count; age++) {
    femu_tx_history_entry_t *older = history_back(db, age);
    if (!older || !older->valid) break;
#ifdef FEMU_TEST_ALLOC_COUNTERS
    svc->history_scan_steps++;
#endif
    femu_slice_t previous = {0};
    bool exists = femu_btree_get(&HISTORY_VIEW(older), key, &previous);
    uint32_t action = femu_svc_version_action(present, exists, exists && present && femu_slice_eq(previous, value),
                                              versions, svc->history_versions);
    if (action == 0U) continue;
    if (action == 1U) {
      db->pending_keep = femu_svc_version_floor(db->pending_keep, floor, true, versions, svc->history_versions);
      return;
    }
    versions++;
    floor = age;
    present = exists;
    value = previous;
  }
  db->pending_keep = femu_svc_version_floor(db->pending_keep, floor, present, versions, svc->history_versions);
}

/* Successful writes consume one commit timestamp even when no document version changes. */
static femu_svc_err_t fs_advance_commit_clock(femu_services_t *svc, femu_slice_t project, femu_slice_t db,
                                               femu_i128_t now, femu_i128_t commit_ns) {
  femu_fs_timeline_t *timeline = fs_timeline_open(svc, project, db, now, false);
  if (!timeline) return FEMU_SVC_ERR_OOM;
  timeline->high_ns = fs_timeline_now(true, timeline->high_ns, commit_ns);
  timeline->commit_ns = commit_ns;
  timeline->has_commit = true;
  fs_timeline_expire(timeline, now);
  return FEMU_SVC_OK;
}

static void record_firestore_commit(femu_services_t *svc, femu_fs_timeline_t *item, femu_i128_t commit_ns) {
  item->high_ns = fs_timeline_now(true, item->high_ns, commit_ns);
  item->commit_ns = commit_ns;
  item->has_commit = true;
  svc->mutation_seq++;
  item->wc_version = svc->mutation_seq;
  femu_tx_history_entry_t *last = history_back(item, 0);
  if (last) {
    last->retired_bytes = item->pending_bytes;
    item->total_retired_bytes += item->pending_bytes;
  }
  if (item->pending_keep < item->history_count) {
    history_drop_from(item, item->pending_keep);
    history_invalidate_evicted_txs(svc, item, item->history_count ? HISTORY_AT(item, 0)->commit_ns : commit_ns);
  }
  fs_timeline_expire(item, item->pending_now);
  fs_timeline_add_history(item, svc->firestore_store, commit_ns);
  uint64_t remaining = FEMU_SVC_HISTORY_DEFAULT_BYTES;
  if (svc->history_bytes) {
    uint64_t live = femu_btree_weight_sum(svc->firestore_store, NULL);
    if (item->total_retired_bytes <= femu_svc_remaining_bytes(svc->history_bytes, live)) return;
    live = history_live_bytes(svc->firestore_store, item->project, item->database, svc->history_bytes);
    remaining = femu_svc_remaining_bytes(svc->history_bytes, live);
  }
  while (item->history_count > 1U && item->total_retired_bytes > remaining) {
    history_drop_from(item, item->history_count - 1U);
  }
}

static femu_fs_timeline_t *fs_timeline_clone(const femu_fs_timeline_t *source, bool retain_history) {
  femu_fs_timeline_t *copy = fs_timeline_alloc(source->project, source->database);
  if (copy == NULL) return NULL;
  copy->has_commit = source->has_commit;
  copy->restored_clock = source->restored_clock;
  copy->wc_version = source->wc_version;
  copy->commit_ns = source->commit_ns;
  copy->high_ns = source->high_ns;
  copy->floor_ns = source->floor_ns;
  size_t cap = femu_svc_clone_slots(retain_history, source->history != NULL, source->history_count);
  if (cap != 0U) {
    /* Restore can append one commit directly to the clone. */
    if (cap == source->history_count) cap = femu_svc_history_capacity(cap, SIZE_MAX / sizeof(*copy->history));
    if (!cap || !(copy->history = calloc(cap, sizeof(*copy->history)))) {
      free(copy);
      return NULL;
    }
    copy->history_cap = cap;
    for (size_t i = 0U; i < source->history_count; i++) {
      const femu_tx_history_entry_t *entry = HISTORY_AT(source, i);
      fs_timeline_add_history(copy, &HISTORY_VIEW(entry), entry->commit_ns);
      copy->history[i].retired_bytes = entry->retired_bytes;
      copy->total_retired_bytes += entry->retired_bytes;
    }
  }
  return copy;
}

static bool fs_timeline_copy_list(const femu_services_t *svc, const femu_slice_t *project,
                                  const femu_fs_timeline_t *list, femu_fs_timeline_t **out) {
  *out = NULL;
  for (; list != NULL; list = list->next) {
    uint32_t mode = femu_svc_history_copy(svc == NULL || fs_timeline_in_scope(project != NULL,
          project && femu_slice_eq(list->project, *project), !project && femu_session_is_named(svc, list->project)), project == NULL, list->has_commit);
    if (mode == 0U) continue;
    femu_fs_timeline_t *item = fs_timeline_clone(list, mode == 2U);
    if (item == NULL) {
      femu_fs_timeline_list_destroy(*out);
      *out = NULL;
      return false;
    }
    item->next = *out;
    *out = item;
  }
  return true;
}

bool femu_fs_timeline_clone_list(const femu_fs_timeline_t *list, femu_fs_timeline_t **out) {
  return fs_timeline_copy_list(NULL, NULL, list, out);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
static atomic_bool g_fail_timeline_capture;

void femu_services_test_fail_timeline_capture(void) {
  atomic_store(&g_fail_timeline_capture, true);
}
#endif

const femu_fs_timeline_t *femu_fs_timeline_resources(const femu_fs_timeline_t *item, femu_slice_t *project,
                                                      femu_slice_t *database, const femu_cow_btree_t **views, size_t *count) {
  *project = item->project;
  *database = item->database;
  *count = 0;
  if (item->history) {
    size_t start = femu_svc_view_start(item->history_count);
    for (size_t i = start; i < item->history_count; i++) {
      /* The resource visitor consumes this suffix before requesting the next database. */
      static _Thread_local femu_cow_btree_t suffix[16];
      const femu_tx_history_entry_t *entry = HISTORY_AT(item, i);
      suffix[i - start] = HISTORY_VIEW(entry);
      views[(*count)++] = &suffix[i - start];
    }
  }
  return item->next;
}

bool femu_fs_timeline_capture(const femu_services_t *svc, const femu_slice_t *project, femu_fs_timeline_t **out) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (atomic_exchange(&g_fail_timeline_capture, false)) {
    *out = NULL;
    return false;
  }
#endif
  return fs_timeline_copy_list(svc, project, svc->fs_timelines, out);
}

void femu_fs_timeline_rewind(femu_services_t *svc, femu_i128_t now) {
  femu_timestamp_t ts = femu_services_i128_to_ts(now);
  femu_i128_t floor = femu_i128_from_sec_nanos(ts.seconds, femu_svc_align_micros(ts.nanos));
  /* Reset and the next commit each advance their respective watermark by one microsecond. */
  femu_i128_t previous;
  if (!femu_i128_checked_sub(floor, femu_i128_from_i64(1000LL), &previous)) return;
  for (femu_fs_timeline_t *item = svc->fs_timelines; item; item = item->next) {
    item->floor_ns = fs_timeline_rewound(item->floor_ns, floor, floor);
    item->high_ns = fs_timeline_rewound(item->high_ns, floor, previous);
    if (item->has_commit) item->commit_ns = fs_timeline_rewound(item->commit_ns, floor, previous);
  }
}

void femu_fs_timeline_replace(femu_services_t *svc, const femu_slice_t *project, femu_fs_timeline_t *list, bool advance) {
  femu_fs_timeline_t **at = &svc->fs_timelines;
  while (*at != NULL) {
    femu_fs_timeline_t *item = *at;
    if (fs_timeline_in_scope(project != NULL,
          project && femu_slice_eq(item->project, *project), !project && femu_session_is_named(svc, item->project))) {
      *at = item->next;
      if (advance) {
        femu_fs_timeline_t *target = list;
        while (target && !(femu_slice_eq(item->project, target->project) &&
                           femu_slice_eq(item->database, target->database))) target = target->next;
        if (!target) {
          /* Reuse the key when the snapshot predates this database. Publication cannot allocate. */
          fs_timeline_destroy_history(item);
          item->restored_clock = false;
          item->has_commit = false;
          item->wc_version = 0U;
          item->next = list;
          target = list = item;
        }
        /* A named snapshot may predate a rewind of the shared clock. */
        if (project && target->has_commit) target->commit_ns = fs_timeline_rewound(target->commit_ns, item->high_ns, item->high_ns);
        target->floor_ns = fs_restore_tick(item->high_ns);
        target->high_ns = fs_timeline_now(target->has_commit, target->commit_ns, target->floor_ns);
        if (target == item) continue;
      }
      item->next = NULL;
      femu_fs_timeline_list_destroy(item);
    } else {
      at = &item->next;
    }
  }
  while (list != NULL) {
    femu_fs_timeline_t *next = list->next;
    if (fs_timeline_in_scope(project != NULL,
          project && femu_slice_eq(list->project, *project), !project && femu_session_is_named(svc, list->project))) {
      list->generation = svc->db_incarnation;
      list->next = svc->fs_timelines;
      svc->fs_timelines = list;
    } else {
      list->next = NULL;
      femu_fs_timeline_list_destroy(list);
    }
    list = next;
  }
}

void femu_fs_timeline_reset_database(femu_services_t *svc, femu_slice_t project, femu_slice_t database, bool keep_commit) {
  if (keep_commit) {
    /* Emulator clear invalidates only the selected database's tokens and locks. */
    femu_svc_replace_generation(svc->db_incarnation, svc->mutation_seq, &svc->db_incarnation, &svc->mutation_seq);
    uint64_t db_hash = tx_compute_db_hash64(project, database);
    for (size_t i = 0U; i < svc->tx_capacity; i++) {
      femu_tx_entry_t *tx = &svc->txs[i];
      if ((tx->state == FEMU_TX_SLOT_ACTIVE_RW || tx->state == FEMU_TX_SLOT_ACTIVE_RO) &&
          tx->db_hash64 == db_hash) tx_slot_clear(svc, tx);
    }
  }
  femu_fs_timeline_t **at = &svc->fs_timelines;
  while (*at != NULL) {
    femu_fs_timeline_t *item = *at;
    if (femu_slice_eq(item->project, project) && femu_slice_eq(item->database, database)) {
      if (keep_commit) {
        item->generation = svc->db_incarnation;
        (void)femu_i128_checked_add(item->high_ns, femu_i128_from_i64(1000LL), &item->floor_ns);
        item->high_ns = item->floor_ns;
        if (!item->has_commit) {
          fs_timeline_destroy_history(item);
          return;
        }
      }
      uint32_t mode = femu_svc_reset_mode(keep_commit, item->has_commit, item->history != NULL);
      if (mode != 0U) {
        if (mode == 2U) {
          history_drop_from(item, 0U);
          fs_timeline_add_history(item, svc->firestore_store, femu_i128_from_sec_nanos(-62135596800LL, 0U));
        }
      } else {
        *at = item->next;
        item->next = NULL;
        femu_fs_timeline_list_destroy(item);
      }
      return;
    }
    at = &item->next;
  }
}

static void tx_clear_all(femu_services_t *svc) {
  if (svc == NULL) return;
  for (size_t i = 0U; i < svc->tx_capacity; i++) tx_slot_clear(svc, &svc->txs[i]);
  memset(svc->rolled_back_ids, 0, sizeof(svc->rolled_back_ids));
  svc->rolled_back_head = 0U;
}

bool femu_services_init_with_csprng(femu_services_t *svc,
                                    femu_cow_btree_t *firestore_store,
                                    femu_csprng_fn_t rng_fn) {
  if (svc == NULL || rng_fn == NULL) return false;
  memset(svc, 0, sizeof(*svc));
  svc->max_active_tx = FEMU_MAX_ACTIVE_TX;
  if (!rng_fn(svc->jwt_secret_buf, sizeof(svc->jwt_secret_buf))) {
    memset(svc, 0, sizeof(*svc));
    return false;
  }
  svc->firestore_store = firestore_store;
  femu_btree_init(&svc->auth_store);
  femu_btree_init(&svc->fs_noted_databases);
  femu_btree_init(&svc->storage_store);
  svc->next_uid_seq = 1ULL;
  svc->next_oob_seq = 1ULL;
  svc->next_token_version = 1ULL;
  svc->next_storage_gen = 1ULL;
  svc->next_upload_seq = 1ULL;
  svc->db_incarnation = 1ULL;
  svc->stream_epoch = 1ULL;
  svc->mutation_seq = 0ULL;
  svc->next_tx_id = 1ULL;
  svc->next_write_stream_seq = 1ULL;
  svc->jwt_secret = femu_slice_from_bytes(svc->jwt_secret_buf, sizeof(svc->jwt_secret_buf));
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_cstr("fireemu WebChannel resume v1"), svc->wc_resume_key);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_cstr("fireemu password digests"), svc->password_secret_buf);
  svc->password_secret = femu_slice_from_bytes(svc->password_secret_buf, sizeof(svc->password_secret_buf));
  femu_profile_init(&svc->profile);
  return true;
}

bool femu_services_init(femu_services_t *svc, femu_cow_btree_t *firestore_store) {
  return femu_services_init_with_csprng(svc, firestore_store, femu_crypto_random_bytes);
}

/* --- Each named database's own Security Rules (reference adapter-grpc `rules.rs` `rules_for_database`) --- */



/* The table entry of `database`, or NULL. */
static femu_fs_database_ruleset_t *fs_db_ruleset_find(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  for (size_t i = 0U; i < svc->fs_db_ruleset_count; i++) {
    const femu_fs_database_ruleset_t *e = &svc->fs_db_rulesets[i];
    if (femu_svc_name_matches(project.ptr, project.len, (const uint8_t *)e->project, e->project_len) &&
        femu_svc_name_matches(database.ptr, database.len, (const uint8_t *)e->database, e->database_len)) {
      return (femu_fs_database_ruleset_t *)(uintptr_t)e;
    }
  }
  return NULL;
}

static void fs_db_ruleset_clear(femu_fs_database_ruleset_t *e) {
  femu_cel_destroy(e->rules); /* NULL is a no-op */
  free(e->source);
  memset(e, 0, sizeof(*e));
}

const femu_cel_ruleset_t *femu_services_firestore_ruleset(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  const femu_fs_database_ruleset_t *e = fs_db_ruleset_find(svc, project, database);
  if (project.len && e) return e->rules;
  if (project.len) e = fs_db_ruleset_find(svc, femu_slice_from_cstr(""), database);
  uint32_t policy = femu_svc_rules_policy(e != NULL, e && e->declared, femu_fs_default_database(database.ptr, database.len),
                                           svc->profile.refuse_without_ruleset);
  if (policy == 1U) return e->rules;
  return policy == 2U ? svc->active_rules : NULL;
}

/* A fork may reuse the parent's program. Keep mutable service source buffers independent.
 * Bucket targets only need the source view owned by the program. */
static femu_cel_err_t fs_compile_ruleset(const femu_services_t *svc,
                                         const femu_cel_ruleset_t *parent,
                                         femu_slice_t rules_source,
                                         femu_cel_ruleset_t **out_rules,
                                         char **out_source,
                                         uint32_t *out_line,
                                         uint32_t *out_col,
                                         femu_cel_report_t *report) {
  *out_rules = NULL;
  if (out_source) *out_source = NULL;
  if (rules_source.len == 0U) return FEMU_CEL_OK;
  bool strict = svc->profile.lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION;
  if (femu_cel_program_matches(parent, rules_source, strict)) {
    *out_rules = femu_cel_ruleset_clone_shared(parent);
    if (!*out_rules) return FEMU_CEL_ERR_OOM;
  } else {
    femu_cel_err_t err = report ? femu_cel_compile_report(rules_source, strict, out_rules, report)
                                : femu_cel_compile_lone(rules_source, strict, out_rules, out_line, out_col);
    if (err != FEMU_CEL_OK) return err;
  }
  if (!out_source) return FEMU_CEL_OK;
  size_t bytes = (size_t)femu_svc_finish_size(false, rules_source.len, SIZE_MAX);
  char *copy = bytes ? (char *)malloc(bytes) : NULL;
  if (copy == NULL) {
    femu_cel_destroy(*out_rules);
    *out_rules = NULL;
    return FEMU_CEL_ERR_OOM;
  }
  memcpy(copy, rules_source.ptr, rules_source.len);
  copy[rules_source.len] = '\0';
  *out_source = copy;
  return FEMU_CEL_OK;
}

/* A valid named database id (at most 63 bytes, `femu_fs_database_id`) fits an entry's name. */
_Static_assert(FEMU_FS_DATABASE_ID_MAX > 63U, "a database id fits femu_fs_database_ruleset_t.database");

/* Puts the compiled ruleset in the entry of `database`, a valid named database id (made when missing); false, with
 * nothing changed, when the table is full. */
static bool fs_db_ruleset_store(femu_services_t *svc, femu_slice_t project,
                                femu_slice_t database,
                                bool declare,
                                femu_cel_ruleset_t *rules,
                                char *source,
                                size_t source_len) {
  femu_fs_database_ruleset_t *e = fs_db_ruleset_find(svc, project, database);
  uint32_t slot = femu_svc_rules_slot(e != NULL, svc->fs_db_ruleset_count, FEMU_FS_MAX_DATABASE_RULESETS);
  if (slot == 0U) return false;
  if (slot == 2U) {
    if (svc->fs_db_ruleset_count == svc->fs_db_ruleset_cap) {
      size_t next = femu_capacity_next(svc->fs_db_ruleset_cap, FEMU_FS_MAX_DATABASE_RULESETS);
      femu_fs_database_ruleset_t *grown = realloc(svc->fs_db_rulesets, next * sizeof(*grown));
      if (!grown) return false;
      svc->fs_db_rulesets = grown;
      svc->fs_db_ruleset_cap = next;
    }
    e = &svc->fs_db_rulesets[svc->fs_db_ruleset_count++];
    memset(e, 0, sizeof(*e));
    if (project.len) memcpy(e->project, project.ptr, project.len);
    e->project_len = (uint8_t)project.len;
    memcpy(e->database, database.ptr, database.len);
    e->database_len = (uint8_t)database.len;
  }
  femu_cel_destroy(e->rules);
  free(e->source);
  e->generation = femu_svc_install_rules(e->generation, e->declared, declare, &e->declared);
  e->rules = rules;
  e->source = source;
  e->source_len = source_len;
  return true;
}

static femu_cel_err_t fs_set_default_rules(femu_services_t *svc, femu_slice_t rules_source,
                                           uint32_t *out_line, uint32_t *out_col,
                                           femu_cel_report_t *report);

static femu_cel_err_t fs_load_database_rules(femu_services_t *svc, femu_slice_t project,
                                             femu_slice_t database,
                                             femu_slice_t rules_source,
                                             bool declare,
                                             uint32_t *out_line,
                                             uint32_t *out_col,
                                             femu_cel_report_t *report) {
  if (svc == NULL) return FEMU_CEL_ERR_SYNTAX;
  if (project.len > sizeof(svc->fs_db_rulesets[0].project)) return FEMU_CEL_ERR_SYNTAX;
  bool def = femu_fs_default_database(database.ptr, database.len);
  if (!project.len && def) return fs_set_default_rules(svc, rules_source, out_line, out_col, report);
  if (!def && !femu_svc_named_rules_admit(femu_fs_database_id(database.ptr, database.len), declare, rules_source.len))
    return FEMU_CEL_ERR_SYNTAX;
  femu_cel_ruleset_t *rules = NULL;
  char *source = NULL;
  femu_cel_err_t err = fs_compile_ruleset(svc, NULL, rules_source, &rules, &source, out_line, out_col, report);
  if (err != FEMU_CEL_OK) return err;
  if (!fs_db_ruleset_store(svc, project, database, declare, rules, source, rules_source.len)) {
    femu_cel_destroy(rules);
    free(source);
    return FEMU_CEL_ERR_OOM;
  }
  return FEMU_CEL_OK;
}

femu_cel_err_t femu_services_declare_database_rules(femu_services_t *svc,
                                                    femu_slice_t database,
                                                    femu_slice_t rules_source,
                                                    uint32_t *out_line,
                                                    uint32_t *out_col) {
  return fs_load_database_rules(svc, femu_slice_from_cstr(""), database, rules_source, true, out_line, out_col, NULL);
}

femu_cel_err_t femu_services_set_database_rules(femu_services_t *svc,
                                                femu_slice_t database,
                                                femu_slice_t rules_source,
                                                uint32_t *out_line,
                                                uint32_t *out_col) {
  return fs_load_database_rules(svc, femu_slice_from_cstr(""), database, rules_source, false, out_line, out_col, NULL);
}

void femu_services_forget_database_rules(femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  femu_fs_database_ruleset_t *e = fs_db_ruleset_find(svc, project, database);
  size_t at = e ? (size_t)(e - svc->fs_db_rulesets) : svc->fs_db_ruleset_count;
  size_t last;
  uint32_t action = femu_svc_forget_rules(svc->fs_db_ruleset_count, at, e && e->declared, &last);
  if (!action) return;
  fs_db_ruleset_clear(e);
  if (action == 2U) svc->fs_db_rulesets[at] = svc->fs_db_rulesets[last];
  memset(&svc->fs_db_rulesets[last], 0, sizeof(svc->fs_db_rulesets[last]));
  svc->fs_db_ruleset_count = last;
}

void fs_db_rulesets_destroy(femu_services_t *svc, const femu_slice_t *owner) {
  size_t kept = 0U;
  for (size_t i = 0U; i < svc->fs_db_ruleset_count; i++) {
    femu_fs_database_ruleset_t *entry = &svc->fs_db_rulesets[i];
    if (owner && !femu_svc_name_matches(owner->ptr, owner->len, (const uint8_t *)entry->project, entry->project_len)) {
      svc->fs_db_rulesets[kept++] = *entry;
    } else {
      fs_db_ruleset_clear(entry);
    }
  }
  if (owner) {
    if (kept != svc->fs_db_ruleset_count) {
      svc->rules_generation++;
      svc->rules_interval = 0U;
    }
    svc->fs_db_ruleset_count = kept;
    return;
  }
  free(svc->fs_db_rulesets);
  svc->fs_db_rulesets = NULL;
  svc->fs_db_ruleset_cap = 0U;
  svc->fs_db_ruleset_count = 0U;
}

void rules_snapshot_free(rules_snapshot_t *rules) {
  if (!rules) return;
  femu_cel_destroy(rules->firestore);
  femu_cel_destroy(rules->storage);
  free(rules->fs_source);
  free(rules->storage_source);
  for (size_t i = 0U; i < rules->owned; i++) fs_db_ruleset_clear(&rules->entries[i]);
  free(rules->entries);
  free(rules);
}

/* Capture one scope or stage its replacement. Only the default scope owns global rules. */
rules_snapshot_t *rules_snapshot_prepare(const femu_services_t *svc, const rules_snapshot_t *saved, const femu_slice_t *owner) {
  rules_snapshot_t *next = calloc(1U, sizeof(*next));
  if (!next) return NULL;
  if (!owner) {
    next->targets = saved ? saved->targets : svc->storage_targets;
    next->fs_len = saved ? saved->fs_len : svc->active_rules_source_len;
    next->storage_len = saved ? saved->storage_len : svc->storage_rules_source_len;
    const char *fs = saved ? saved->fs_source : svc->active_rules_source;
    const char *storage = saved ? saved->storage_source : svc->storage_rules_source;
    if (fs_compile_ruleset(svc, NULL, femu_slice_from_bytes((const uint8_t *)fs, next->fs_len),
                           &next->firestore, &next->fs_source, NULL, NULL, NULL) != FEMU_CEL_OK ||
        fs_compile_ruleset(svc, NULL, femu_slice_from_bytes((const uint8_t *)storage, next->storage_len),
                           &next->storage, &next->storage_source, NULL, NULL, NULL) != FEMU_CEL_OK) goto fail;
  }
  for (unsigned pass = 0U; pass < (saved ? 2U : 1U); pass++) {
    bool from_snapshot = saved && pass == 0U;
    size_t count = from_snapshot ? saved->count : svc->fs_db_ruleset_count;
    const femu_fs_database_ruleset_t *entries = from_snapshot ? saved->entries : svc->fs_db_rulesets;
    for (size_t i = 0U; i < count; i++) {
      const femu_fs_database_ruleset_t *src = &entries[i];
      femu_slice_t project = femu_slice_from_bytes((const uint8_t *)src->project, src->project_len);
      bool selected = owner ? femu_slice_eq(project, *owner) : !femu_session_is_named(svc, project);
      if (selected != (pass == 0U)) continue;
      if (!femu_svc_rules_slot(false, next->count, FEMU_FS_MAX_DATABASE_RULESETS)) goto fail;
      if (next->count == next->capacity) {
        size_t cap = femu_capacity_next(next->capacity, FEMU_FS_MAX_DATABASE_RULESETS);
        femu_fs_database_ruleset_t *grown = realloc(next->entries, cap * sizeof(*grown));
        if (!grown) goto fail;
        next->entries = grown;
        next->capacity = cap;
      }
      femu_fs_database_ruleset_t *dst = &next->entries[next->count];
      *dst = *src;
      if (owner && pass == 1U) {
        next->count++;
        continue;
      }
      if (fs_compile_ruleset(svc, NULL, femu_slice_from_bytes((const uint8_t *)src->source, src->source_len),
                             &dst->rules, &dst->source, NULL, NULL, NULL) != FEMU_CEL_OK) goto fail;
      next->count++;
      next->owned++;
    }
  }
  return next;
fail:
  rules_snapshot_free(next);
  return NULL;
}

static void detach_listeners(femu_services_t *svc);

/* --- A copy for a test world --- */

static void storage_targets_free(femu_storage_targets_t *targets) {
  if (targets == NULL) return;
  for (size_t i = 0U; i < FEMU_STORAGE_RULE_TARGETS; i++) femu_cel_destroy(targets->rules[i]);
  free(targets);
}

/* The CLI owns the parent handles. The world owns its handles and their program references. */
static bool fork_storage_targets(femu_services_t *child, const femu_storage_targets_t *from) {
  if (from == NULL) return true;
  femu_storage_targets_t *to = calloc(1U, sizeof(*to));
  if (to == NULL) return false;
  child->storage_targets_owned = to;
  to->count = from->count;
  memcpy(to->bindings, from->bindings, sizeof(to->bindings));
  for (size_t i = 0U; i < FEMU_STORAGE_RULE_TARGETS; i++) {
    if (from->rules[i] == NULL) continue;
    const femu_cel_coverage_t *coverage = femu_cel_coverage(from->rules[i], FEMU_CEL_SERVICE_STORAGE);
    femu_slice_t source = coverage != NULL ? coverage->storage_source : femu_slice_from_bytes(NULL, 0U);
    if (!source.ptr || !source.len ||
        fs_compile_ruleset(child, from->rules[i], source, &to->rules[i], NULL, NULL, NULL, NULL) != FEMU_CEL_OK)
      return false;
  }
  child->storage_targets = to;
  return true;
}

/* Every world starts with empty counters and traces, even when its program is shared. */
static bool fork_rules(femu_services_t *child, const femu_services_t *parent) {
  const femu_slice_t firestore = femu_slice_from_bytes((const uint8_t *)parent->active_rules_source, parent->active_rules_source_len);
  const femu_slice_t storage = femu_slice_from_bytes((const uint8_t *)parent->storage_rules_source, parent->storage_rules_source_len);
  if (fs_compile_ruleset(child, parent->active_rules, firestore, &child->active_rules, &child->active_rules_source,
                          NULL, NULL, NULL) != FEMU_CEL_OK) return false;
  child->active_rules_source_len = firestore.len;
  if (fs_compile_ruleset(child, parent->storage_rules, storage, &child->storage_rules, &child->storage_rules_source,
                          NULL, NULL, NULL) != FEMU_CEL_OK) return false;
  child->storage_rules_source_len = storage.len;
  /* A loaded ruleset without a kept source could only be left out, which would serve the world without it. */
  if (femu_world_part(parent->active_rules != NULL, child->active_rules != NULL) == FEMU_WORLD_PART_MISSING ||
      femu_world_part(parent->storage_rules != NULL, child->storage_rules != NULL) == FEMU_WORLD_PART_MISSING) return false;
  for (size_t i = 0U; i < parent->fs_db_ruleset_count; i++) {
    const femu_fs_database_ruleset_t *from = &parent->fs_db_rulesets[i];
    femu_cel_ruleset_t *rules = NULL;
    char *source = NULL;
    if (fs_compile_ruleset(child, from->rules, femu_slice_from_bytes((const uint8_t *)from->source, from->source_len),
                           &rules, &source, NULL, NULL, NULL) != FEMU_CEL_OK) return false;
    if (femu_world_part(from->rules != NULL, rules != NULL) == FEMU_WORLD_PART_MISSING ||
        !fs_db_ruleset_store(child, femu_slice_from_bytes((const uint8_t *)from->project, from->project_len),
                             femu_slice_from_bytes((const uint8_t *)from->database, from->database_len), from->declared,
                             rules, source, from->source_len)) {
      femu_cel_destroy(rules);
      free(source);
      return false;
    }
    child->fs_db_rulesets[child->fs_db_ruleset_count - 1U].generation = from->generation;
  }
  child->rules_disabled = parent->rules_disabled;
  child->rules_generation = parent->rules_generation;
  child->rules_interval = parent->rules_interval;
  return fork_storage_targets(child, parent->storage_targets);
}

/* The counters and the settings that are plain values. Each one is named: a field missing here starts as in a new
 * server, and none can carry a pointer into the parent by accident. */
static void fork_scalars(femu_services_t *child, const femu_services_t *parent) {
  child->next_uid_seq = parent->next_uid_seq;
  child->next_oob_seq = parent->next_oob_seq;
  child->next_token_version = parent->next_token_version;
  child->next_storage_gen = parent->next_storage_gen;
  child->next_upload_seq = parent->next_upload_seq;
  child->db_incarnation = parent->db_incarnation;
  child->stream_epoch = parent->stream_epoch;
  child->mutation_seq = parent->mutation_seq;
  child->next_tx_id = parent->next_tx_id;
  child->next_write_stream_seq = parent->next_write_stream_seq;
  child->oidc_daemon_generation = parent->oidc_daemon_generation;
  child->history_versions = parent->history_versions;
  child->history_bytes = parent->history_bytes;
  child->has_fs_created_ns = parent->has_fs_created_ns;
  child->fs_created_ns = parent->fs_created_ns;
  child->has_grpc_fs_created_ns = parent->has_grpc_fs_created_ns;
  child->grpc_fs_created_ns = parent->grpc_fs_created_ns;
  child->fs_created_configured = parent->fs_created_configured;
  child->auth_seed_clock_ns = parent->auth_seed_clock_ns;
  child->max_active_tx = parent->max_active_tx;
  child->storage_disabled = parent->storage_disabled;
  child->fs_sample_seed = parent->fs_sample_seed;
  child->fs_sample_seed_set = parent->fs_sample_seed_set;
  child->fs_sample_requests = parent->fs_sample_requests;
  child->fs_expression_requests = parent->fs_expression_requests;
  child->auth_log_action_codes_active = parent->auth_log_action_codes_active;
  child->rules_denial_log_active = parent->rules_denial_log_active;
  /* The parent has printed its one-time notices, or still will. */
  child->fs_cross_project_noted = true;
  child->fs_notes_suppressed = parent->fs_notes_suppressed;
  child->storage_noted_count = parent->storage_noted_count;
  memcpy(child->storage_noted, parent->storage_noted, sizeof(child->storage_noted));
}

femu_fs_text_catalog_t *femu_fs_text_catalog_retain(femu_fs_text_catalog_t *cat) {
  if (cat != NULL) femu_ref_retain(&cat->refs);
  return cat;
}

void femu_fs_text_catalog_release(femu_fs_text_catalog_t *cat) {
  if (cat == NULL) return;
  if (!femu_ref_release(&cat->refs)) return;
  femu_arena_destroy(&cat->arena);
  free(cat);
}

bool femu_services_fork(femu_services_t *child, const femu_services_t *parent, femu_slice_t project_id) {
  fork_scalars(child, parent);
  child->project_id = project_id;
  child->profile = parent->profile; /* Its slices are startup definitions that outlive every world. */
  child->profile.auth_sessions = NULL;
  child->storage_settings = parent->storage_settings;
  child->fs_text_catalog = femu_fs_text_catalog_retain(parent->fs_text_catalog);
  child->fs_text_indexes = child->fs_text_catalog != NULL ? &child->fs_text_catalog->catalog : parent->fs_text_indexes;
  memcpy(child->password_secret_buf, parent->password_secret_buf, sizeof(child->password_secret_buf));

  if (!fork_rules(child, parent)) return false;
  for (size_t i = 0U; i < parent->fs_declared_db_count; i++) {
    if (!femu_services_declare_database(child, femu_slice_from_bytes((const uint8_t *)parent->fs_declared_db[i],
                                                                    parent->fs_declared_db_len[i]))) return false;
  }
  femu_fs_timeline_t *timelines = NULL;
  if (!femu_fs_timeline_clone_list(parent->fs_timelines, &timelines)) return false;
  femu_fs_timeline_replace(child, NULL, timelines, false);
  child->fs_admin = parent->fs_admin != NULL ? femu_fs_admin_clone(parent->fs_admin) : NULL;
  if (femu_world_part(parent->fs_admin != NULL, child->fs_admin != NULL) == FEMU_WORLD_PART_MISSING) return false;

  femu_btree_destroy(child->firestore_store);
  femu_btree_destroy(&child->auth_store);
  femu_btree_destroy(&child->storage_store);
  femu_btree_destroy(&child->fs_noted_databases);
  femu_btree_fork_view(parent->firestore_store, child->firestore_store);
  femu_btree_fork_view(&parent->auth_store, &child->auth_store);
  femu_btree_fork_view(&parent->storage_store, &child->storage_store);
  femu_btree_fork_view(&parent->fs_noted_databases, &child->fs_noted_databases);
  return true;
}

size_t femu_services_clear_missing(femu_services_t *svc, const char *project) {
  size_t count = 0U;
  femu_missing_report_t **link = &svc->missing_reports;
  while (*link != NULL) {
    femu_missing_report_t *r = *link;
    uint32_t action = femu_svc_clear_report(project == NULL, project != NULL && strcmp(project, r->project) == 0, r->dropped);
    if (action != 0U) {
      *link = r->next;
      if (action == 2U) count++;
      free(r->fragment);
      free(r);
    } else link = &r->next;
  }
  return count;
}

void femu_services_destroy(femu_services_t *svc) {
  if (svc == NULL) return;
  (void)femu_services_clear_missing(svc, NULL);
  femu_fs_text_catalog_release(svc->fs_text_catalog);
  svc->fs_text_catalog = NULL;
  svc->fs_text_indexes = NULL;
  femu_diag_log_destroy(&svc->denials);
  detach_listeners(svc);
  femu_storage_clear_uploads(svc);
  tx_clear_all(svc);
  free(svc->active_rw);
  svc->active_rw = NULL;
  free(svc->txs);
  svc->txs = NULL;
  svc->tx_capacity = 0U;
  femu_fs_timeline_list_destroy(svc->fs_timelines);
  svc->fs_timelines = NULL;
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    femu_fs_timeline_list_destroy(svc->snap_fs_timelines[i]);
    svc->snap_fs_timelines[i] = NULL;
    rules_snapshot_free(svc->snap_rules[i]);
    svc->snap_rules[i] = NULL;
    femu_fs_admin_destroy(svc->snap_fs_admin[i]);
    svc->snap_fs_admin[i] = NULL;
    femu_fs_text_catalog_release(svc->snap_fs_text[i]);
    svc->snap_fs_text[i] = NULL;
  }
  femu_btree_destroy(&svc->auth_store);
  femu_btree_destroy(&svc->fs_noted_databases);
  femu_btree_destroy(&svc->storage_store);
  if (svc->active_rules != NULL) {
    femu_cel_destroy(svc->active_rules);
    svc->active_rules = NULL;
  }
  free(svc->active_rules_source);
  svc->active_rules_source = NULL;
  svc->active_rules_source_len = 0U;
  free(svc->fs_declared_db);
  svc->fs_declared_db = NULL;
  svc->fs_declared_db_capacity = svc->fs_declared_db_count = 0U;
  fs_db_rulesets_destroy(svc, NULL);
  (void)femu_services_set_storage_rules(svc, femu_slice_from_cstr(""), NULL, NULL);
  femu_fs_admin_destroy(svc->fs_admin);
  svc->fs_admin = NULL;
  femu_oidc_used_destroy(svc->oidc_used);
  svc->oidc_used = NULL;
  femu_saml_requests_free(svc->saml_requests);
  svc->saml_requests = NULL;
  storage_targets_free(svc->storage_targets_owned);
  svc->storage_targets_owned = NULL;
  free(svc->auth_quota_buckets);
  svc->auth_quota_buckets = NULL;
  svc->auth_quota_bucket_count = 0U;
  svc->auth_quota_bucket_cap = 0U;
  svc->auth_quota_res = NULL;
  /* The session signing key is a secret: clear it with the non-elidable wipe rather than leaving it in freed state. */
  femu_rsa2048_wipe(&svc->auth_session_key);
  svc->auth_session_key_ready = false;
  memset(svc->auth_session_kid, 0, sizeof(svc->auth_session_kid));
  sc_wipe(svc->wc_resume_key, sizeof(svc->wc_resume_key));
  sc_wipe(svc->jwt_secret_buf, sizeof(svc->jwt_secret_buf));
  sc_wipe(svc->password_secret_buf, sizeof(svc->password_secret_buf));
}

static int find_svc_snap_slot(const femu_services_t *svc, femu_slice_t name) {
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (svc->snap_valid[i] && femu_svc_name_matches(name.ptr, name.len, (const uint8_t *)svc->snap_name[i], svc->snap_name_len[i])) {
      return (int)i;
    }
  }
  return -1;
}

femu_store_err_t femu_services_checkpoint(femu_services_t *svc, femu_slice_t name) {
  femu_store_err_t error = femu_btree_check_checkpoint(&svc->auth_store, name);
  if (error != FEMU_STORE_OK) return error;
  error = femu_btree_check_checkpoint(&svc->storage_store, name);
  if (error != FEMU_STORE_OK) return error;
  int slot = find_svc_snap_slot(svc, name);
  if (slot < 0) {
    size_t free_slot = femu_svc_free_slot(svc->snap_valid, FEMU_BTREE_MAX_SNAPSHOTS);
    if (free_slot == FEMU_BTREE_MAX_SNAPSHOTS) return FEMU_STORE_ERR_SNAPSHOT_LIMIT;
    slot = (int)free_slot;
  }

  femu_fs_timeline_t *captured = NULL;
  femu_cow_btree_t storage;
  bool has_timeline = femu_fs_timeline_capture(svc, NULL, &captured);
  bool has_storage = has_timeline && femu_session_scope_stage_default(svc, FEMU_SESSION_TREE_STORAGE, &svc->storage_store, &storage);
  rules_snapshot_t *rules = has_storage ? rules_snapshot_prepare(svc, NULL, NULL) : NULL;
  femu_fs_admin_t *admin = rules ? femu_fs_admin_capture_where(svc->fs_admin, femu_session_default_owns, svc) : NULL;
  femu_fs_text_catalog_t *text = NULL;
  bool has_text = admin && femu_text_catalog_capture(svc, femu_session_default_owns, svc, &text);
  bool has_tokens = has_text && femu_appcheck_capture_dynamic_tokens(svc->appcheck, (size_t)slot);
  uint32_t release;
  if (!femu_svc_capture_ready(has_timeline, has_storage, has_tokens, &release)) {
    femu_fs_text_catalog_release(text);
    femu_fs_admin_destroy(admin);
    rules_snapshot_free(rules);
    if (release == 2U) femu_btree_destroy(&storage);
    if (release) femu_fs_timeline_list_destroy(captured);
    return FEMU_STORE_ERR_OOM;
  }

  /* The root updates allocate nothing after the slot checks and fallible service captures. */
  (void)femu_btree_checkpoint(&svc->auth_store, name);
  (void)femu_btree_checkpoint_view(&svc->storage_store, name, &storage);
  femu_btree_destroy(&storage);
  svc->snap_valid[slot] = true;
  svc->snap_name_len[slot] = (uint8_t)name.len;
  memcpy(svc->snap_name[slot], name.ptr, name.len);
  svc->snap_uid_seq[slot] = svc->next_uid_seq;
  svc->snap_oob_seq[slot] = svc->next_oob_seq;
  svc->snap_storage_gen[slot] = svc->next_storage_gen;
  femu_fs_timeline_list_destroy(svc->snap_fs_timelines[slot]);
  svc->snap_fs_timelines[slot] = captured;
  rules_snapshot_free(svc->snap_rules[slot]);
  svc->snap_rules[slot] = rules;
  femu_fs_admin_destroy(svc->snap_fs_admin[slot]);
  svc->snap_fs_admin[slot] = admin;
  femu_fs_text_catalog_release(svc->snap_fs_text[slot]);
  svc->snap_fs_text[slot] = text;
  return FEMU_STORE_OK;
}

typedef struct {
  femu_cow_btree_t *tree;
  femu_fs_timeline_t *timelines;
  femu_services_t *svc;
  bool ok;
} fs_restore_ctx_t;

static bool fs_restore_stamp(femu_slice_t key, femu_slice_t raw, void *user) {
  fs_restore_ctx_t *ctx = user;
  femu_doc_path_view_t path;
  if (femu_firestore_parse_document_path(key, &path) != FEMU_PATH_OK ||
      !femu_svc_document_format(raw.ptr, raw.len)) return true;
  for (femu_fs_timeline_t *db = ctx->timelines; db; db = db->next) {
    if (!femu_slice_eq(db->project, path.project_id) || !femu_slice_eq(db->database, path.database_id)) continue;
    femu_timestamp_t ts = femu_services_i128_to_ts(db->commit_ns);
    uint8_t *copy = fs_fail_allocation(18) ? NULL : malloc(raw.len);
    if (!copy) {
      ctx->ok = false;
      return false;
    }
    history_replace(ctx->svc, db, key);
    memcpy(copy, raw.ptr, raw.len);
    femu_svc_write_stamp(copy, 16U, (const uint8_t *)&ts.seconds, (const uint8_t *)&ts.nanos);
    ctx->ok = femu_btree_upsert(ctx->tree, key, femu_slice_from_bytes(copy, raw.len), NULL) == FEMU_STORE_OK;
    free(copy);
    return ctx->ok;
  }
  return true;
}

femu_store_err_t femu_services_restore(femu_services_t *svc, femu_slice_t name, const femu_restore_clock_t *clock) {
  int slot = find_svc_snap_slot(svc, name);
  if (slot < 0) return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  /* Pre-check both B+Trees have `name` before mutating either */
  bool auth_ok = false, st_ok = false;
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    const femu_btree_snapshot_t *auth = &svc->auth_store.snapshots[i];
    const femu_btree_snapshot_t *storage = &svc->storage_store.snapshots[i];
    if (auth->valid && femu_svc_name_matches(name.ptr, name.len, (const uint8_t *)auth->name, auth->name_len)) auth_ok = true;
    if (storage->valid && femu_svc_name_matches(name.ptr, name.len, (const uint8_t *)storage->name, storage->name_len)) st_ok = true;
  }
  if (!auth_ok || !st_ok) return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  /* As for a reset: a restore neither rewinds the tenant sequence nor forgets a deletion. The store that replaces
   * the project's is built first, history included, so a restore that cannot write it changes nothing. */
  bool femu_auth_tenant_stage_replacement(femu_services_t *svc, const femu_slice_t *checkpoint, femu_cow_btree_t *out_next); /* femu_auth_tenant.c */
  femu_cow_btree_t auth_next, storage_next;
  bool has_auth = femu_auth_tenant_stage_replacement(svc, &name, &auth_next);
  /* Named sessions keep their Storage rows. Their Auth stores are already separate. */
  bool has_storage = has_auth && femu_session_scope_stage_tree(&svc->storage_store, &name, &storage_next);
  bool has_named = has_storage && femu_session_scope_carry_named(svc, FEMU_SESSION_TREE_STORAGE, &svc->storage_store, &storage_next);
  femu_fs_timeline_t *restored = NULL;
  rules_snapshot_t *rules = has_named && !fs_fail_allocation(19) ? rules_snapshot_prepare(svc, svc->snap_rules[slot], NULL) : NULL;
  femu_fs_admin_t *admin = NULL;
  femu_fs_text_catalog_t *text = NULL;
  /* Named sessions keep their Admin rows. App Check allocates before swapping and is the last fallible step. */
  bool has_history = rules && fs_timeline_copy_list(svc, NULL, svc->snap_fs_timelines[slot], &restored) &&
                     femu_fs_admin_prepare_restore_where(svc, svc->snap_fs_admin[slot], femu_session_default_owns, svc, &admin) &&
                     femu_text_catalog_prepare_restore(svc, svc->snap_fs_text[slot], femu_session_default_owns, svc, &text);
  femu_cow_btree_t *staged = clock ? clock->staged : NULL;
  /* A database that was only read has no history yet. Publication below cannot allocate. */
  for (femu_fs_timeline_t *db = staged ? restored : NULL; has_history && db; db = db->next) {
    has_history = fs_timeline_reserve(db, staged, true);
  }
  if (has_history && staged) {
    for (femu_fs_timeline_t *db = restored; db; db = db->next) {
      const femu_fs_timeline_t *live = fs_timeline_lookup(svc, db->project, db->database);
      db->commit_ns = fs_restore_tick(live ? fs_timeline_now(true, live->high_ns, db->high_ns) : db->high_ns);
      fs_timeline_start_pending(db);
    }
    /* 走査元のルートを保持し、公開前のツリーだけを更新する。 */
    femu_cow_btree_t source;
    femu_btree_fork_view(staged, &source);
    femu_range_bound_t all = {0};
    fs_restore_ctx_t ctx = {staged, restored, svc, true};
    femu_btree_range_scan(&source, all, all, false, 0, 0, fs_restore_stamp, &ctx);
    femu_btree_destroy(&source);
    has_history = ctx.ok;
  }
  bool ready = has_history && femu_appcheck_restore_dynamic_tokens(svc->appcheck, (size_t)slot);
  uint32_t release;
  femu_store_err_t status = femu_svc_restore_status(has_auth, has_storage, has_named, ready, &release);
  if (status != FEMU_STORE_OK) {
    femu_fs_text_catalog_release(text);
    femu_fs_admin_destroy(admin);
    femu_fs_timeline_list_destroy(restored);
    rules_snapshot_free(rules);
    if (release) femu_btree_destroy(&auth_next);
    if (release == 2U) femu_btree_destroy(&storage_next);
    return status;
  }
  fs_db_rulesets_destroy(svc, NULL);
  femu_cel_destroy(svc->active_rules);
  femu_cel_destroy(svc->storage_rules);
  free(svc->active_rules_source);
  free(svc->storage_rules_source);
  svc->active_rules = rules->firestore;
  svc->active_rules_source = rules->fs_source;
  svc->active_rules_source_len = rules->fs_len;
  svc->storage_rules = rules->storage;
  svc->storage_rules_source = rules->storage_source;
  svc->storage_rules_source_len = rules->storage_len;
  svc->storage_targets = rules->targets;
  svc->fs_db_rulesets = rules->entries;
  svc->fs_db_ruleset_count = rules->count;
  svc->fs_db_ruleset_cap = rules->capacity;
  svc->rules_generation++;
  svc->rules_interval = 0U;
  free(rules);
  (void)femu_btree_restore(&svc->auth_store, name);
  femu_btree_adopt_fork(&svc->auth_store, &auth_next);
  /* The session key is process state and stays (store.rs `restore_into` 6403-6405); the project's store has no
   * lifecycle epoch to move on (store.rs 7009-7021, 6413 maps `None` to `None`). */
  (void)femu_btree_restore(&svc->storage_store, name);
  femu_btree_adopt_fork(&svc->storage_store, &storage_next);
  femu_session_scope_clear_uploads(svc, NULL);
  svc->next_uid_seq = svc->snap_uid_seq[slot];
  svc->next_oob_seq = femu_svc_restore_sequence(svc->next_oob_seq, svc->snap_oob_seq[slot]);
  svc->next_storage_gen = svc->snap_storage_gen[slot];
  if (staged) {
    /* 保存時の版を残し、復元を通常の履歴制限に従う新しいコミットとして記録する。 */
    femu_cow_btree_t *live = svc->firestore_store;
    svc->firestore_store = staged;
    for (femu_fs_timeline_t *db = restored; db; db = db->next) {
      record_firestore_commit(svc, db, db->commit_ns);
    }
    svc->firestore_store = live;
  }
  femu_fs_timeline_replace(svc, NULL, restored, true);
  if (clock && femu_i128_cmp(clock->restored, clock->current) < 0) {
    for (femu_fs_timeline_t *db = svc->fs_timelines; db; db = db->next) {
      if (!femu_session_is_named(svc, db->project)) db->restored_clock = true;
    }
  }
  femu_fs_admin_commit_restore_where(svc, femu_session_default_owns, svc, admin);
  femu_text_catalog_publish(svc, text);
  femu_services_bump_incarnation(svc);
  femu_appcheck_rotate_epochs(svc->appcheck); /* Tokens issued before a restore stop verifying */
  femu_oidc_used_forget_daemon(svc->oidc_used); /* As for a reset (`restore_into` binds the live generation) */
  svc->oidc_daemon_generation++;
  return FEMU_STORE_OK;
}

femu_store_err_t femu_services_delete_checkpoint(femu_services_t *svc, femu_slice_t name) {
  int slot = find_svc_snap_slot(svc, name);
  if (slot >= 0) {
    svc->snap_valid[slot] = false;
    svc->snap_name_len[slot] = 0U;
    femu_fs_timeline_list_destroy(svc->snap_fs_timelines[slot]);
    svc->snap_fs_timelines[slot] = NULL;
    rules_snapshot_free(svc->snap_rules[slot]);
    svc->snap_rules[slot] = NULL;
    femu_fs_admin_destroy(svc->snap_fs_admin[slot]);
    svc->snap_fs_admin[slot] = NULL;
    femu_fs_text_catalog_release(svc->snap_fs_text[slot]);
    svc->snap_fs_text[slot] = NULL;
    femu_appcheck_drop_dynamic_tokens_capture(svc->appcheck, (size_t)slot);
  }
  (void)femu_btree_delete_checkpoint(&svc->auth_store, name);
  return femu_btree_delete_checkpoint(&svc->storage_store, name);
}

static bool appcheck_default_reset_includes(const void *ctx, femu_slice_t project) {
  return !femu_session_is_named(ctx, project);
}

bool femu_services_reset_all(femu_services_t *svc) {
  /* Tenant IDs and deletions outlive a reset: no ID is handed out twice, so no earlier token names a later tenant.
   * The store that replaces the project's is built first, history included: a reset that cannot write it changes
   * nothing and says so. */
  bool femu_auth_tenant_stage_replacement(femu_services_t *svc, const femu_slice_t *checkpoint, femu_cow_btree_t *out_next); /* femu_auth_tenant.c */
  femu_cow_btree_t auth_next, storage_next;
  if (!femu_auth_tenant_stage_replacement(svc, NULL, &auth_next)) return false;
  if (!femu_auth_copy_project_config(svc, &svc->auth_store, &auth_next) ||
      !femu_auth_restore_authorized_domains_seed(svc, &auth_next)) {
    femu_btree_destroy(&auth_next);
    return false;
  }
  if (femu_svc_seed_after_reset(svc->profile.auth_tenant_seed_count, svc->profile.auth_provider_oidc_present,
                                  svc->profile.auth_provider_saml_present)) {
    femu_arena_t seed_arena;
    if (!femu_arena_init(&seed_arena, 4096U)) {
      femu_btree_destroy(&auth_next);
      return false;
    }
    bool seeded = femu_auth_seed_tenants(svc, svc->project_id, &auth_next, svc->auth_seed_clock_ns, &seed_arena) &&
                  femu_auth_seed_providers(svc, &auth_next, &seed_arena);
    femu_arena_destroy(&seed_arena);
    if (!seeded) {
      femu_btree_destroy(&auth_next);
      return false;
    }
  }
  /* The named sessions of the control API keep what they own (`Scope::AllExcept`), staged with the rest. */
  femu_btree_init(&storage_next);
  /* Their Auth stores are their rows' (`femu_sessions_auth_store`) and are not in the daemon's tree. */
  bool has_named = femu_session_scope_carry_named(svc, FEMU_SESSION_TREE_STORAGE, &svc->storage_store, &storage_next);
  femu_appcheck_pending_epoch_t *appcheck = NULL;
  femu_fs_text_catalog_t *text = NULL;
  bool has_epoch = has_named && femu_text_catalog_prepare_reset(svc, femu_session_default_owns, svc, &text) &&
                   femu_appcheck_prepare_scoped_reset(svc->appcheck, appcheck_default_reset_includes, svc, &appcheck);
  uint32_t release;
  if (femu_svc_restore_status(true, true, has_named, has_epoch, &release) != FEMU_STORE_OK) {
    femu_fs_text_catalog_release(text);
    if (release) femu_btree_destroy(&auth_next);
    if (release == 2U) femu_btree_destroy(&storage_next);
    return false;
  }
  /* The reference's session reset forgets the Admin catalog's databases, indexes and operations (`catalog.rs` `reset`). */
  femu_fs_admin_reset(svc->fs_admin, femu_session_default_owns, svc);
  femu_text_catalog_publish(svc, text);
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    svc->snap_valid[i] = false;
    svc->snap_name_len[i] = 0U;
    femu_fs_timeline_list_destroy(svc->snap_fs_timelines[i]);
    svc->snap_fs_timelines[i] = NULL;
    rules_snapshot_free(svc->snap_rules[i]);
    svc->snap_rules[i] = NULL;
    femu_fs_admin_destroy(svc->snap_fs_admin[i]);
    svc->snap_fs_admin[i] = NULL;
    femu_fs_text_catalog_release(svc->snap_fs_text[i]);
    svc->snap_fs_text[i] = NULL;
    femu_appcheck_drop_dynamic_tokens_capture(svc->appcheck, i); /* The dynamic tokens themselves survive a reset */
    uint32_t targets = femu_svc_reset_targets(svc->auth_store.snapshots[i].valid, svc->storage_store.snapshots[i].valid);
    if (targets & 1U) {
      femu_slice_t sn = femu_slice_from_bytes(
          (const uint8_t *)svc->auth_store.snapshots[i].name, svc->auth_store.snapshots[i].name_len);
      (void)femu_btree_delete_checkpoint(&svc->auth_store, sn);
    }
    if (targets & 2U) {
      femu_slice_t sn = femu_slice_from_bytes(
          (const uint8_t *)svc->storage_store.snapshots[i].name, svc->storage_store.snapshots[i].name_len);
      (void)femu_btree_delete_checkpoint(&svc->storage_store, sn);
    }
  }
  (void)femu_btree_reset_state(&svc->auth_store);
  femu_btree_adopt_fork(&svc->auth_store, &auth_next);
  /* The session key stays, and the project's store has no lifecycle epoch to move on (store.rs `clear` 2246-2248). */
  (void)femu_btree_reset_state(&svc->storage_store);
  femu_btree_adopt_fork(&svc->storage_store, &storage_next);
  femu_session_scope_clear_uploads(svc, NULL);
  svc->next_uid_seq = 1ULL;
  svc->next_storage_gen = 1ULL;
  femu_fs_timeline_replace(svc, NULL, NULL, true);
  femu_services_bump_incarnation(svc);
  femu_appcheck_commit_scoped_reset(svc->appcheck, appcheck_default_reset_includes, svc, appcheck);
  /* The project's reset generation moves on: its used OIDC credentials are forgotten (`used_credential_key`). */
  femu_oidc_used_forget_daemon(svc->oidc_used);
  svc->oidc_daemon_generation++;
  return true;
}

void femu_services_auth_quota_drop_project(femu_services_t *svc, femu_slice_t project) {
  if (svc == NULL || svc->auth_quota_buckets == NULL || project.ptr == NULL || project.len == 0U) return;
  size_t keep = 0U;
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    const femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    bool matches = femu_svc_name_matches(project.ptr, project.len, (const uint8_t *)b->project, strlen(b->project));
    uint32_t move = femu_svc_quota_move(matches, keep, i);
    if (move == 0U) continue;
    if (move == 2U) svc->auth_quota_buckets[keep] = svc->auth_quota_buckets[i];
    keep++;
  }
  svc->auth_quota_bucket_count = keep;
}

void femu_services_bump_incarnation(femu_services_t *svc) {
  if (svc == NULL) return;
  svc->stream_epoch++;
  femu_svc_replace_generation(svc->db_incarnation, svc->mutation_seq, &svc->db_incarnation, &svc->mutation_seq);
  for (femu_fs_timeline_t *item = svc->fs_timelines; item; item = item->next) {
    item->generation = svc->db_incarnation;
  }
  tx_clear_all(svc);
}

/* Microsecond-aligned monotonic commit timestamp (`store.rs:5387-5396`), strictly advancing
 * past `commit_ns` only; reads never raise the commit floor. */
static femu_i128_t next_firestore_commit_ns(const femu_services_t *svc, femu_slice_t project,
                                                femu_slice_t database, femu_i128_t now) {
  femu_timestamp_t ts = femu_services_i128_to_ts(now);
  uint32_t aligned_nanos = femu_svc_align_micros(ts.nanos);
  femu_i128_t aligned = femu_i128_from_sec_nanos(ts.seconds, aligned_nanos);
  femu_fs_timeline_t *item = fs_timeline_lookup(svc, project, database);
  if (item == NULL) return aligned;
  if (item->restored_clock && femu_i128_cmp(now, item->floor_ns) >= 0) item->restored_clock = false;
  aligned = fs_timeline_now(true, item->floor_ns, aligned);
  if (femu_svc_bump_clock(item->has_commit, item->has_commit ? femu_i128_cmp(aligned, item->commit_ns) : 0)) {
    femu_i128_t bumped;
    if (femu_i128_checked_add(item->commit_ns, femu_i128_from_i64(1000LL), &bumped)) {
      return bumped;
    }
  }
  return aligned;
}

static femu_cel_err_t fs_set_default_rules(femu_services_t *svc, femu_slice_t rules_source,
                                           uint32_t *out_line, uint32_t *out_col,
                                           femu_cel_report_t *report) {
  if (svc == NULL) return FEMU_CEL_ERR_SYNTAX;
  femu_cel_ruleset_t *compiled = NULL;
  char *scopy = NULL;
  femu_cel_err_t err = fs_compile_ruleset(svc, NULL, rules_source, &compiled, &scopy, out_line, out_col, report);
  if (err != FEMU_CEL_OK) return err;

  if (svc->active_rules != NULL) {
    femu_cel_destroy(svc->active_rules);
  }
  free(svc->active_rules_source);
  femu_services_forget_database_rules(svc, svc->project_id, femu_slice_from_cstr("(default)"));
  svc->rules_generation++;
  svc->rules_interval = 0;
  svc->active_rules = compiled;
  svc->active_rules_source = scopy;
  svc->active_rules_source_len = rules_source.len;
  return FEMU_CEL_OK;
}

femu_cel_err_t femu_services_set_rules(femu_services_t *svc,
                                       femu_slice_t rules_source,
                                       uint32_t *out_line,
                                       uint32_t *out_col) {
  return fs_set_default_rules(svc, rules_source, out_line, out_col, NULL);
}

femu_cel_err_t femu_services_set_storage_rules(femu_services_t *svc,
                                               femu_slice_t rules_source,
                                               uint32_t *out_line,
                                               uint32_t *out_col) {
  if (svc == NULL) return FEMU_CEL_ERR_SYNTAX;
  femu_cel_ruleset_t *compiled = NULL;
  char *scopy = NULL;
  femu_cel_err_t err = fs_compile_ruleset(svc, NULL, rules_source, &compiled, &scopy, out_line, out_col, NULL);
  if (err != FEMU_CEL_OK) return err;
  femu_cel_destroy(svc->storage_rules);
  free(svc->storage_rules_source);
  svc->storage_targets = NULL;
  svc->storage_rules = compiled;
  svc->storage_rules_source = scopy;
  svc->storage_rules_source_len = scopy != NULL ? rules_source.len : 0U;
  return FEMU_CEL_OK;
}

#include "femu_fs_json_codec.inc"
#include "femu_fs_document_codec.inc"
#include "femu_fs_document_store.inc"
#include "femu_fs_query.inc"
#include "femu_fs_tx_batch.inc"
#include "femu_fs_rest.inc"
#include "femu_fs_grpc.inc"

#endif /* !C2PULSE */
