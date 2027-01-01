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

/* --- Firestore JSON <-> `femu_value_t` Codec --- */

/* 0001-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z (reference `value.rs`) */
#define FEMU_FS_MIN_TIMESTAMP_SECS (-62135596800LL)
#define FEMU_FS_MAX_TIMESTAMP_SECS 253402300799LL
_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_INT64 == 2 && FEMU_JSON_DOUBLE == 3 && FEMU_JSON_STRING == 4 &&
               FEMU_JSON_ARRAY == 5 && FEMU_JSON_OBJECT == 6 && FEMU_MAX_NESTING_DEPTH == 20U,
               "JSON conversion discriminants changed");
_Static_assert(FEMU_CODEC_ERR_INVALID_VECTOR == 14 && FEMU_CODEC_ERR_MISSING_VALUE_TYPE == 8 && FEMU_CODEC_ERR_NESTING_DEPTH == 11,
               "Stored-value diagnostic codes changed");
_Static_assert(FEMU_JSON_UINT64 == 7 && FEMU_JSON_BOOL == 1 && FEMU_VAL_NULL == 0 && FEMU_VAL_BOOL == 1 &&
               FEMU_VAL_INT64 == 2 && FEMU_VAL_DOUBLE == 3 && FEMU_VAL_TIMESTAMP == 4 && FEMU_VAL_STRING == 5 && FEMU_VAL_ARRAY == 9 && FEMU_VAL_MAP == 11,
               "Legacy JSON kind mapping changed");
static const char kFsTimestampRange[] = "invalid value: timestamp: SecondsOutOfRange";
static void fs_put_rust_debug_str(svc_buf_t *b, femu_slice_t s);


static bool fs_rust_parse_int(femu_slice_t text, bool wide, int64_t *out);
static bool fs_tc_integer(const femu_json_val_t *v, int64_t min, int64_t max, int64_t *out);
static bool fs_tc_double_text(femu_slice_t text, double *out);
static const char *fs_fmt(femu_arena_t *arena, const char *fmt, ...) __attribute__((format(FEMU_PRINTF_FMT, 2, 3)));

/* A JSON conversion error precedes Firestore's map-key rules. Keep the protobuf path
 * on the stack and allocate only when rendering a diagnostic. */
typedef struct fs_json_value_path {
  const struct fs_json_value_path *parent;
  const char *prefix;
  size_t index;
  bool entry;
  femu_slice_t property;
  unsigned depth;
} fs_json_value_path_t;

static bool fs_json_value_path_write(femu_google_buf_t *buf, const fs_json_value_path_t *path) {
  return (!path->parent || fs_json_value_path_write(buf, path->parent)) &&
         femu_google_field(buf, femu_slice_from_cstr(path->prefix)) && (path->index == SIZE_MAX || femu_google_index(buf, path->index, path->entry));
}


static void fs_google_problem(svc_buf_t *buf, femu_google_form_t form, const char *path, const char *kind,
                              femu_google_quote_t mode, femu_slice_t value) {
  femu_slice_t text = femu_google_description(buf->arena, form, femu_slice_from_cstr(path), femu_slice_from_cstr(kind), mode, value);
  if (!text.ptr) buf->oom = true;
  else (void)sbuf_put(buf, text.ptr, text.len);
}

/* The bytes of a ProtoJSON `bytes` member: either alphabet, line breaks skipped, padding left out or complete. */
static femu_crypto_err_t fs_json_bytes_decode(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out) {
  if (!femu_fs_create_bytes_text(text.ptr, text.len)) return FEMU_CRYPTO_ERR_INVALID_BASE64;
  uint8_t *bytes = femu_arena_alloc(arena, (size_t)femu_svc_bytes_capacity(text.len));
  if (!bytes) return FEMU_CRYPTO_ERR_OOM;
  size_t written = femu_svc_unpack_bytes(text.ptr, text.len, bytes);
  *out = femu_slice_from_bytes(bytes, written);
  return FEMU_CRYPTO_OK;
}

static void fs_bytes_problem(svc_buf_t *buf, const char *path, femu_slice_t encoded) {
  fs_google_problem(buf, FEMU_GOOGLE_INVALID, path, "TYPE_BYTES", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("Base64 decoding failed for "));
  (void)sbuf_put_json_str(buf, encoded);
}

static const char *fs_json_value_refusal(femu_arena_t *arena, const fs_json_value_path_t *path, const char *child,
                                    const char *kind, femu_google_quote_t mode, femu_slice_t value, bool *oom) {
  femu_google_buf_t b = {NULL, SIZE_MAX - 1, 0};
  if (!fs_json_value_path_write(&b, path) || (child && !femu_google_field(&b, femu_slice_from_cstr(child)))) goto fail;
  b.data = femu_arena_alloc(arena, (size_t)femu_svc_finish_size(false, b.len, SIZE_MAX));
  b.capacity = b.len;
  b.len = 0;
  if (!b.data || !fs_json_value_path_write(&b, path) || (child && !femu_google_field(&b, femu_slice_from_cstr(child)))) goto fail;
  femu_slice_t at = femu_slice_from_bytes((const uint8_t *)b.data, b.len);
  femu_slice_t msg = femu_google_description(arena, kind ? FEMU_GOOGLE_INVALID : FEMU_GOOGLE_UNKNOWN, at,
                                             femu_slice_from_cstr(kind), mode, value);
  if (msg.ptr) return (const char *)msg.ptr;
fail:
  if (oom) *oom = true;
  return NULL;
}

static const char *fs_value_zone_problem(femu_arena_t *arena, const fs_json_value_path_t *path, bool *oom) {
  return fs_json_value_refusal(arena, path, "timestamp_value", "type.googleapis.com/google.protobuf.Timestamp", FEMU_GOOGLE_LITERAL,
                          femu_slice_from_cstr("Field 'timestampValue', Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset."), oom);
}

static const char *fs_finish_value_problem(svc_buf_t *buf, bool *out_oom) {
  femu_slice_t message;
  if (sbuf_finish_arena(buf, &message)) return (const char *)message.ptr;
  if (out_oom) *out_oom = true;
  return NULL;
}

static const char *fs_json_unknown_value_problem(femu_arena_t *arena, const fs_json_value_path_t *path,
                                                 femu_slice_t key, bool *out_oom) {
  if (path) return fs_json_value_refusal(arena, path, NULL, NULL, FEMU_GOOGLE_JSON, key, out_oom);
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  (void)sbuf_puts(&buf, "unknown value key ");
  fs_put_rust_debug_str(&buf, key);
  return fs_finish_value_problem(&buf, out_oom);
}

/* The instant a `timestampValue` names. Only the spelling `YYYY-MM-DDTHH:MM:60Z` carries a leap second into the next
 * minute, as production does; year 0000 and a range left by the carry keep the parser's refusal. */
static femu_clock_err_t fs_json_value_instant(femu_slice_t text, femu_i128_t *out, size_t *offset) {
  femu_clock_err_t error = femu_parse_rfc3339(text, out, offset);
  if (error == FEMU_CLOCK_OK || !femu_svc_leap_retry(text.ptr, text.len)) return error;
  uint8_t whole[20];
  femu_svc_before_leap(text.ptr, whole);
  femu_i128_t last;
  if (femu_parse_rfc3339(femu_slice_from_bytes(whole, sizeof(whole)), &last, NULL) != FEMU_CLOCK_OK) return error;
  int64_t next;
  if (!femu_svc_leap_carry(femu_services_i128_to_ts(last).seconds, &next)) return error;
  *out = femu_i128_from_sec_nanos(next, 0U);
  return FEMU_CLOCK_OK;
}

static const char *fs_json_timestamp_value_problem(femu_arena_t *arena, const fs_json_value_path_t *path,
                                                   const femu_json_val_t *value, bool *out_oom) {
  if (value->kind != FEMU_JSON_STRING) return "timestamp must be an RFC 3339 string";
  femu_slice_t input = value->u.str_val;
  femu_i128_t time;
  size_t offset = 0U;
  bool parsed = femu_parse_rfc3339(input, &time, &offset) == FEMU_CLOCK_OK;
  bool valid = parsed && femu_fs_timestamp_seconds_ok(femu_services_i128_to_ts(time).seconds);
  bool missing = !parsed && path && femu_fs_batch_zone_missing(input.ptr, input.len);
  uint32_t fault = femu_svc_timestamp_fault(parsed, valid, path != NULL, missing);
  if (fault == 0U) return NULL;
  if (fault == 1U) return kFsTimestampRange;
  if (fault == 2U) return fs_value_zone_problem(arena, path, out_oom);
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  (void)sbuf_puts(&buf, "invalid timestamp ");
  fs_put_rust_debug_str(&buf, input);
  char suffix[96];
  (void)snprintf(suffix, sizeof(suffix), ": invalid RFC 3339 timestamp at byte %zu: expected %s",
                 offset, femu_rfc3339_expected(input, offset));
  (void)sbuf_puts(&buf, suffix);
  return fs_finish_value_problem(&buf, out_oom);
}

static const char *fs_json_geopoint_problem(const femu_json_val_t *value, femu_value_t *out) {
  if (value->kind != FEMU_JSON_OBJECT) return "geoPointValue must be an object";
  static const struct {
    const char *key;
    const char *type_problem;
    const char *range_problem;
    double bound;
  } coordinates[] = {
    {"latitude", "geoPointValue.latitude must be a number", "geoPointValue.latitude out of range", 90.0},
    {"longitude", "geoPointValue.longitude must be a number", "geoPointValue.longitude out of range", 180.0},
  };
  double numbers[2] = {0.0, 0.0};
  for (size_t i = 0U; i < sizeof(coordinates) / sizeof(coordinates[0]); i++) {
    const femu_json_val_t *item = femu_json_object_get(value, femu_slice_from_cstr(coordinates[i].key));
    if (!item) continue;
    uint32_t kind = femu_svc_json_number(item->kind, false);
    double number = kind == 1U ? (double)item->u.int64_val : kind == 2U ? item->u.double_val : 0.0;
    double bound = coordinates[i].bound;
    uint32_t problem = femu_svc_coordinate(kind, isfinite(number), number < -bound, number > bound);
    if (problem == 1U) return coordinates[i].type_problem;
    if (problem == 2U) return coordinates[i].range_problem;
    numbers[i] = number;
  }
  if (out) {
    out->kind = FEMU_VAL_GEOPOINT;
    out->u.geopoint_val.latitude = numbers[0];
    out->u.geopoint_val.longitude = numbers[1];
  }
  return NULL;
}

typedef struct {
  femu_slice_t text;
  uint32_t kind;
  bool timestamp_range;
} fs_stored_value_diagnostic_t;

static const char *fs_stored_reference_problem(fs_stored_value_diagnostic_t error, femu_arena_t *arena, bool *out_oom) {
  femu_slice_t reference = error.text;
  uint32_t message = femu_svc_reference_message(reference.len, error.kind);
  if (message == 0U) return NULL;
  bool has_pair = message == 2U;
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  (void)sbuf_puts(&buf, has_pair ? "Document parent name " : "Document name ");
  fs_put_rust_debug_str(&buf, reference);
  if (has_pair) {
    char suffix[64];
    (void)snprintf(suffix, sizeof(suffix), " lacks \"/\" at index %zu.", reference.len);
    (void)sbuf_puts(&buf, suffix);
  } else {
    (void)sbuf_puts(&buf,
        " is not a document path: projects/{project}/databases/{database}/documents/{collection}/{document}...");
  }
  return fs_finish_value_problem(&buf, out_oom);
}

/* The JSON name of a Value member that is spelled either way (ProtoJSON), or an empty slice for no member. */
static femu_slice_t fs_value_key(femu_slice_t key);

static bool fs_value_key_is(femu_slice_t key, const char *name) {
  const femu_slice_t found = fs_value_key(key);
  return femu_slice_eq(found, femu_slice_from_cstr(name));
}

/* Counts the members that are set. A null leaves a member out, but only one that Value has: a wrong name stays wrong. */
static size_t fs_effective_value_keys(const femu_json_val_t *value, const femu_json_member_t **only_out) {
  if (!value || value->kind != FEMU_JSON_OBJECT) return 0U;
  size_t count = 0U;
  const femu_json_member_t *only = NULL;
  for (size_t i = 0U; i < value->u.object_val.count; ++i) {
    const femu_json_member_t *m = &value->u.object_val.members[i];
    const bool json_null = m->value->kind == FEMU_JSON_NULL;
    const femu_slice_t name = fs_value_key(m->key);
    bool present = femu_fs_value_member_present(json_null, !name.len || femu_slice_eq(name, femu_slice_from_cstr("nullValue")));
    size_t next_count = count;
    uint32_t step = femu_tail_effective_key_step(present, count, SIZE_MAX, &next_count);
    if (step == 0U) continue;
    only = m;
    count = next_count;
  }
  if (only_out) *only_out = count == 1U ? only : NULL;
  return count;
}

/* The payload of a value that has only this member, in either spelling. */
static const femu_json_val_t *fs_value_payload(const femu_json_val_t *value, const char *name) {
  const femu_json_member_t *only = NULL;
  if (fs_effective_value_keys(value, &only) != 1U) return NULL;
  return fs_value_key_is(only->key, name) ? only->value : NULL;
}

/* A vector is one scalar despite the map and array used to encode it. */
static const femu_json_val_t *fs_vector_array_payload(const femu_json_val_t *fields) {
  bool is_obj = fields != NULL && fields->kind == FEMU_JSON_OBJECT;
  size_t fcnt = is_obj ? fields->u.object_val.count : 0U;
  const femu_json_val_t *name = is_obj && fcnt == 2U
      ? fs_value_payload(femu_json_object_get(fields, femu_slice_from_cstr("__type__")), "stringValue")
      : NULL;
  bool has_str = name != NULL && name->kind == FEMU_JSON_STRING;
  bool is_vec = has_str && femu_svc_vector_marker(name->u.str_val.ptr, name->u.str_val.len);
  if (!femu_tail_vector_sentinel_shape(is_obj, fcnt, has_str, is_vec)) return NULL;
  return fs_value_payload(femu_json_object_get(fields, femu_slice_from_cstr("value")), "arrayValue");
}

static const char *fs_json_bytes_refusal(femu_slice_t encoded, const fs_json_value_path_t *path, femu_arena_t *arena, bool *out_oom) {
  svc_buf_t detail;
  sbuf_init(&detail, arena, 128U);
  (void)sbuf_puts(&detail, "Base64 decoding failed for ");
  (void)sbuf_put_json_str(&detail, encoded);
  const char *text = fs_finish_value_problem(&detail, out_oom);
  if (!text) return NULL;
  return fs_json_value_refusal(arena, path, "bytes_value", "TYPE_BYTES", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(text), out_oom);
}

static const char *fs_json_value_problem_ex(const femu_json_val_t *v, const fs_json_value_path_t *path,
                                            femu_arena_t *arena, bool *out_oom, fs_stored_value_diagnostic_t *deferred) {
  const femu_json_member_t *member = NULL;
  uint32_t header = femu_svc_value_header(v->kind, fs_effective_value_keys(v, &member));
  if (header == 1U) return "a value must be an object with exactly one *Value key";
  if (header == 2U) return "a value must have exactly one *Value key";
  const femu_json_val_t *payload = member->value;
  const femu_slice_t tag = fs_value_key(member->key);
  const uint32_t tag_kind = tag.ptr ? femu_tail_value_tag_kind(tag.ptr, tag.len) : 0U;
  if (tag_kind == 3U) {
    uint32_t input = femu_svc_integer_input(payload->kind);
    bool parsed_ok = fs_tc_integer(payload, INT64_MIN, INT64_MAX, NULL);
    uint32_t prob = femu_tail_json_int_problem(input, parsed_ok, path != NULL);
    if (prob == 0U) return NULL;
    if (prob == 1U) return "integerValue must be an int64";
    if (prob == 2U) return "integerValue must be a string or number";
    if (prob == 3U) return fs_json_value_refusal(arena, path, "integer_value", "TYPE_INT64", FEMU_GOOGLE_JSON, payload->u.str_val, out_oom);
    svc_buf_t buf;
    sbuf_init(&buf, arena, 128U);
    (void)sbuf_puts(&buf, "integerValue ");
    (void)sbuf_put_json_str(&buf, payload->u.str_val);
    (void)sbuf_puts(&buf, " is not an int64");
    return fs_finish_value_problem(&buf, out_oom);
  }
  if (tag_kind == 7U) {
    bool valid = payload->kind == FEMU_JSON_STRING && femu_fs_create_bytes_text(payload->u.str_val.ptr, payload->u.str_val.len);
    uint32_t fault = femu_svc_bytes_fault(payload->kind, valid, path != NULL);
    if (fault == 0U) return NULL;
    if (fault == 1U) return "bytesValue must be a base64 string";
    if (fault == 2U) return "invalid base64";
    return fs_json_bytes_refusal(payload->u.str_val, path, arena, out_oom);
  }
  if (tag_kind == 2U)
    return payload->kind == FEMU_JSON_BOOL ? NULL : "booleanValue must be a boolean";
  if (tag_kind == 8U) {
    uint32_t ref_act = femu_tail_json_ref_defer_action(
        payload->kind, deferred != NULL,
        deferred ? femu_svc_deferred_kind(deferred->timestamp_range, deferred->kind) : 0U);
    if (ref_act == 1U) return "referenceValue must be a string";
    if (ref_act == 2U) {
      deferred->kind = fs_stored_reference_error(payload->u.str_val.ptr, payload->u.str_val.len);
      if (deferred->kind != 0U) deferred->text = payload->u.str_val;
    }
    return NULL;
  }
  if (tag_kind == 6U)
    return payload->kind == FEMU_JSON_STRING ? NULL : "stringValue must be a string";
  if (tag_kind == 5U) {
    femu_i128_t leap;
    bool vi_ok = payload->kind == FEMU_JSON_STRING && fs_json_value_instant(payload->u.str_val, &leap, NULL) == FEMU_CLOCK_OK;
    bool rfc_ok = vi_ok && femu_parse_rfc3339(payload->u.str_val, &leap, NULL) == FEMU_CLOCK_OK;
    if (femu_tail_json_ts_leap_action(payload->kind, vi_ok, rfc_ok) == 1U) return NULL;
    const char *problem = fs_json_timestamp_value_problem(arena, path, payload, out_oom);
    /* Syntax fails during JSON conversion. Range checks follow conversion of every write. */
    uint32_t action = femu_svc_defer_timestamp(deferred != NULL, problem == kFsTimestampRange, deferred ? deferred->kind : 0U);
    if (action == 2U) deferred->timestamp_range = true;
    return action == 0U ? problem : NULL;
  }
  if (tag_kind == 9U) return fs_json_geopoint_problem(payload, NULL);
  if (tag_kind == 1U)
    return fs_json_null_payload(payload->kind, payload->kind == FEMU_JSON_INT64 ? payload->u.int64_val : 0,
                                payload->kind == FEMU_JSON_STRING && femu_slice_eq(payload->u.str_val, femu_slice_from_cstr("NULL_VALUE"))) ? NULL : "nullValue must be null, a string, or an integer";
  if (tag_kind == 4U) {
    uint32_t dact = femu_tail_json_double_problem_action(payload->kind);
    if (dact == 1U || payload->kind == FEMU_JSON_UINT64) return NULL;
    if (dact == 0U) return "doubleValue must be a number";
    double parsed;
    if (fs_tc_double_text(payload->u.str_val, &parsed)) return NULL;
    svc_buf_t buf;
    sbuf_init(&buf, arena, 128U);
    (void)sbuf_puts(&buf, "doubleValue ");
    fs_put_rust_debug_str(&buf, payload->u.str_val);
    (void)sbuf_puts(&buf, " is not a number");
    return fs_finish_value_problem(&buf, out_oom);
  }
  bool map = tag_kind == 11U;
  const femu_json_val_t *items = (tag_kind == 10U || tag_kind == 11U) && payload->kind == FEMU_JSON_OBJECT
      ? femu_json_object_get(payload, femu_slice_from_cstr(map ? "fields" : "values"))
      : NULL;
  bool keys_ok = (tag_kind == 10U || tag_kind == 11U) && payload->kind == FEMU_JSON_OBJECT &&
                 femu_fs_json_container_keys(payload->u.object_val.count, items != NULL);
  uint32_t cdisp = femu_tail_json_container_dispatch(tag_kind, payload->kind, keys_ok);
  if (cdisp == 0U) return fs_json_unknown_value_problem(arena, path, member->key, out_oom);
  if (cdisp == 1U) return map ? "mapValue must be an object" : "arrayValue must be an object";
  if (cdisp == 2U) return "Payload isn't valid for request.";
  const femu_json_val_t *vector = map ? fs_vector_array_payload(items) : NULL;
  fs_json_value_path_t vector_field;
  const femu_json_val_t *vec_items = vector && vector->kind == FEMU_JSON_OBJECT
      ? femu_json_object_get(vector, femu_slice_from_cstr("values"))
      : NULL;
  bool vec_keys_ok = vector && vector->kind == FEMU_JSON_OBJECT &&
                     femu_fs_json_container_keys(vector->u.object_val.count, vec_items != NULL);
  uint32_t vunwrap = femu_tail_json_vector_unwrap(vector != NULL, vector ? vector->kind : 0U, vec_keys_ok);
  if (vunwrap == 1U) return "arrayValue must be an object";
  if (vunwrap == 2U) return "Payload isn't valid for request.";
  if (vunwrap == 3U) {
    items = vec_items;
    if (path) {
      vector_field = (fs_json_value_path_t){path, "map_value.fields", 1U, true, path->property, path->depth};
      path = &vector_field;
    }
    map = false;
  }
  if (path && femu_svc_json_too_deep(vector != NULL, path->property.ptr != NULL, path->depth)) {
    const char *message = fs_fmt(arena, "FS-LIMIT-NESTED-MAP-ARRAY-DEPTH has maximum %u, got %u; property=%.*s",
                                 FEMU_MAX_NESTING_DEPTH, path->depth + 1U, (int)path->property.len,
                                 (const char *)path->property.ptr);
    if (!message && out_oom) *out_oom = true;
    return message;
  }
  uint32_t shape = femu_svc_json_items(map, items != NULL, items ? items->kind : 0U);
  if (shape == 0U) return NULL;
  if (shape == 2U) return map ? "fields must be an object" : "arrayValue.values must be an array";
  size_t count = map ? items->u.object_val.count : items->u.array_val.count;
  for (size_t i = 0U; i < count; i++) {
    fs_json_value_path_t nested;
    if (path) {
      uint32_t next_depth = path->depth;
      (void)femu_tail_json_child_depth(path->depth, vector != NULL, FEMU_MAX_NESTING_DEPTH, &next_depth);
      nested = (fs_json_value_path_t){path, map ? "map_value.fields" : "array_value.values", i, map,
                                      path->property, next_depth};
    }
    const femu_json_val_t *item = map ? items->u.object_val.members[i].value : &items->u.array_val.items[i];
    const char *message = fs_json_value_problem_ex(item, path ? &nested : NULL, arena, out_oom, deferred);
    if (message || (out_oom && *out_oom)) return message;
  }
  return NULL;
}

static const char *fs_document_value_problem(const femu_json_val_t *fields, const fs_json_value_path_t *write,
                                              femu_arena_t *arena, bool *out_oom, fs_stored_value_diagnostic_t *deferred) {
  if (femu_svc_json_items(true, fields != NULL, fields ? fields->kind : 0U) != 1U) return NULL;
  for (size_t i = 0U; i < fields->u.object_val.count; i++) {
    fs_json_value_path_t field = {write, write ? "update.fields" : "document.fields", i, true,
                                  fields->u.object_val.members[i].key, 0U};
    const char *problem = fs_json_value_problem_ex(fields->u.object_val.members[i].value, &field, arena, out_oom, deferred);
    if (problem || (out_oom && *out_oom)) return problem;
  }
  return NULL;
}

/* The refusal of this request that names its field in a `BadRequest` detail, and the field. Cleared with the other
 * diagnostics of the request; the reply recognizes the refusal by its address. */
static _Thread_local struct { const char *message; femu_slice_t field; } s_fs_field_violation;

/* Production refuses two spellings of `bytesValue` the shared decoder reads: one with a line break, and one that mixes
 * the standard alphabet with the URL-safe one. Asked of what is written and of cursors, not of filters; recorded. */
static const char *fs_typed_bytes_problem(const femu_json_val_t *value, const fs_json_value_path_t *path, femu_arena_t *arena,
                                          bool *out_oom) {
  const femu_json_member_t *member = NULL;
  size_t ekeys = fs_effective_value_keys(value, &member);
  const femu_slice_t tag = ekeys == 1U ? fs_value_key(member->key) : femu_slice_from_bytes(NULL, 0U);
  uint32_t tag_kind = tag.ptr ? femu_tail_value_tag_kind(tag.ptr, tag.len) : 0U;
  const femu_json_val_t *payload = ekeys == 1U ? member->value : NULL;
  uint32_t disp = femu_tail_typed_bytes_dispatch(ekeys, tag_kind, payload ? payload->kind : 0U);
  if (disp == 0U) return NULL;
  if (disp == 1U) {
    if (!femu_svc_typed_bytes_problem(payload->u.str_val.ptr, payload->u.str_val.len)) return NULL;
    /* Unlike the decoder's, this text repeats the value as it came, cut to 1,024 bytes. */
    femu_google_buf_t field = {NULL, SIZE_MAX - 1, 0};
    bool named = fs_json_value_path_write(&field, path) && femu_google_field(&field, femu_slice_from_cstr("bytes_value"));
    size_t alloc_sz = femu_tail_typed_bytes_alloc_size(named, field.len, SIZE_MAX);
    field.data = alloc_sz ? femu_arena_alloc(arena, alloc_sz) : NULL;
    field.capacity = field.len;
    field.len = 0U;
    if (field.data && fs_json_value_path_write(&field, path) && femu_google_field(&field, femu_slice_from_cstr("bytes_value"))) {
      bool cut;
      int n = (int)femu_fs_echo_len(payload->u.str_val.ptr, payload->u.str_val.len, &cut);
      const char *message = fs_fmt(arena, "Invalid value at '%.*s' (TYPE_BYTES), Base64 decoding failed for \"%.*s%s\"", (int)field.len,
                                   (const char *)field.data, n, (const char *)payload->u.str_val.ptr, cut ? "..." : "");
      if (message) {
        s_fs_field_violation.message = message;
        s_fs_field_violation.field = femu_slice_from_bytes((const uint8_t *)field.data, field.len);
        return message;
      }
    }
    *out_oom = true;
    return NULL;
  }
  const bool map = disp == 2U;
  const femu_json_val_t *items = femu_json_object_get(payload, femu_slice_from_cstr(map ? "fields" : "values"));
  if (!femu_tail_typed_bytes_items_ok(map, items != NULL, items ? items->kind : 0U)) return NULL;
  const size_t count = map ? items->u.object_val.count : items->u.array_val.count;
  for (size_t i = 0U; i < count; ++i) {
    const fs_json_value_path_t nested = {.parent = path, .prefix = map ? "map_value.fields" : "array_value.values", .index = i, .entry = map};
    const char *problem = fs_typed_bytes_problem(map ? items->u.object_val.members[i].value : &items->u.array_val.items[i], &nested, arena, out_oom);
    if (problem || *out_oom) return problem;
  }
  return NULL;
}

/* The same for a document's fields: of a create or a patch when `write` is NULL. */
static const char *fs_document_typed_bytes_problem(const femu_json_val_t *document, const fs_json_value_path_t *write,
                                                   femu_arena_t *arena, bool *out_oom) {
  const femu_json_val_t *fields = femu_json_object_get(document, femu_slice_from_cstr("fields"));
  if (femu_svc_json_items(true, fields != NULL, fields ? fields->kind : 0U) != 1U) return NULL;
  for (size_t i = 0U; i < fields->u.object_val.count; ++i) {
    const fs_json_value_path_t field = {.parent = write, .prefix = write ? "update.fields" : "document.fields", .index = i, .entry = true};
    const char *problem = fs_typed_bytes_problem(fields->u.object_val.members[i].value, &field, arena, out_oom);
    if (problem || *out_oom) return problem;
  }
  return NULL;
}

static const char *fs_cursor_typed_bytes_problem(const femu_json_val_t *query, femu_arena_t *arena, bool *out_oom) {
  static const struct { const char *key, *path; } cursors[] = {{"startAt", "structured_query.start_at.values"}, {"endAt", "structured_query.end_at.values"}};
  for (size_t c = 0U; c < sizeof(cursors) / sizeof(*cursors); ++c) {
    const femu_json_val_t *values = femu_json_object_get(femu_json_object_get(query, femu_slice_from_cstr(cursors[c].key)), femu_slice_from_cstr("values"));
    if (femu_svc_json_items(false, values != NULL, values ? values->kind : 0U) != 1U) continue;
    for (size_t i = 0U; i < values->u.array_val.count; ++i) {
      const fs_json_value_path_t at = {.prefix = cursors[c].path, .index = i};
      const char *problem = fs_typed_bytes_problem(&values->u.array_val.items[i], &at, arena, out_oom);
      if (problem || *out_oom) return problem;
    }
  }
  return NULL;
}

static const char *fs_writes_value_problem(const femu_json_val_t *writes, femu_arena_t *arena, bool *out_oom) {
  fs_stored_value_diagnostic_t deferred = {0};
  for (size_t i = 0U; i < writes->u.array_val.count; i++) {
    const femu_json_val_t *update = femu_json_object_get(&writes->u.array_val.items[i], femu_slice_from_cstr("update"));
    if (!update) continue;
    const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
    fs_json_value_path_t write = {.prefix = "writes", .index = i};
    const char *problem = fs_document_value_problem(fields, &write, arena, out_oom, &deferred);
    if (problem || *out_oom) return problem;
  }
  uint32_t detail = femu_svc_deferred_kind(deferred.timestamp_range, deferred.kind);
  if (detail == 1U) return kFsTimestampRange;
  return detail == 2U ? fs_stored_reference_problem(deferred, arena, out_oom) : NULL;
}

/* The dispatcher clears this request-arena diagnostic before each request, including each bidi message. */
static _Thread_local const char *s_fs_map_detail;

static void fs_map_key_refusal(femu_arena_t *arena, uint32_t reason, femu_slice_t key) {
  bool found = false;
  size_t idx = reason == 3U ? femu_svc_map_control(key.ptr, key.len, &found) : 0U;
  bool fail_alloc = reason == 4U && fs_fail_allocation(3);
  switch (femu_tail_map_key_refusal_action(reason, found, fail_alloc)) {
    case 1U: s_fs_map_detail = "invalid field path: field name __name__ is reserved"; break;
    case 2U: s_fs_map_detail = "Field __type__ must be a string; founds LONG."; break;
    case 3U: s_fs_map_detail = fs_fmt(arena, "invalid field path: control character at byte %zu", idx); break;
    case 4U: s_fs_map_detail = fs_fmt(arena, "field name '%.*s' is reserved.", (int)key.len, (const char *)key.ptr); break;
    case 5U: s_fs_map_detail = NULL; break;
    default: break;
  }
}

static femu_codec_err_t fs_decode_pb_value(femu_slice_t wire, femu_arena_t *arena, femu_value_t *out) {
  femu_map_key_error_t problem;
  femu_codec_err_t err = femu_pb_decode_firestore_value_ex(wire, arena, out, &problem);
  if (problem.reason) fs_map_key_refusal(arena, problem.reason, problem.key);
  uint32_t act = femu_tail_pb_decode_detail_action(problem.reason, s_fs_map_detail != NULL, femu_svc_codec_detail(err));
  if (act == 1U) return FEMU_CODEC_ERR_OOM;
  if (act == 2U) s_fs_map_detail = "invalid value: vector element is not a number";
  if (act == 3U) s_fs_map_detail = "invalid value: value without value_type";
  if (act == 4U)
    s_fs_map_detail = "invalid value: FS-LIMIT-NESTED-MAP-ARRAY-DEPTH has maximum 20, got 21";
  return err;
}

/* A value as Firestore stores it: timestamps lose what is below a microsecond, at any depth. The whole
 * tree is copied. False when the arena is exhausted. */
static bool fs_stored_value(const femu_value_t *value, femu_arena_t *arena, femu_value_t *out) {
  uint32_t mode = femu_svc_storage_walk(value->kind);
  *out = *value;
  if (mode == 1U) {
    uint32_t aligned = value->u.timestamp_val.nanos;
    if (value->u.timestamp_val.nanos < 1000000000U) {
      (void)femu_tail_timestamp_micros_split(value->u.timestamp_val.nanos, &aligned);
    } else {
      aligned = femu_svc_align_micros(value->u.timestamp_val.nanos);
    }
    out->u.timestamp_val.nanos = aligned;
  }
  size_t count = mode == 2U ? value->u.array_val.count : mode == 3U ? value->u.map_val.count : 0U;
  uint32_t plan = femu_tail_stored_container_alloc(mode, count, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
  if (plan == 3U) return false;
  if (plan == 1U) {
    femu_value_t *items = femu_arena_calloc(arena, count, sizeof(*items));
    if (!items) return false;
    for (size_t i = 0; i < count; ++i)
      if (!fs_stored_value(&value->u.array_val.items[i], arena, &items[i])) return false;
    out->u.array_val.items = items;
  } else if (mode == 2U) {
    out->u.array_val.items = NULL;
  }
  if (plan == 2U) {
    femu_map_entry_t *entries = femu_arena_calloc(arena, count, sizeof(*entries));
    femu_value_t *values = femu_arena_calloc(arena, count, sizeof(*values));
    if (!entries || !values) return false;
    for (size_t i = 0; i < count; ++i) {
      if (!fs_stored_value(value->u.map_val.entries[i].value, arena, &values[i])) return false;
      entries[i] = value->u.map_val.entries[i];
      entries[i].value = &values[i];
    }
    out->u.map_val.entries = entries;
  } else if (mode == 3U) {
    out->u.map_val.entries = NULL;
  }
  return true;
}

/* Whether fs_stored_value would change anything: most documents hold no such timestamp, and are not copied. */
static bool fs_below_micros(const femu_value_t *value) {
  uint32_t mode = femu_svc_storage_walk(value->kind);
  if (mode == 1U) {
    if (value->u.timestamp_val.nanos < 1000000000U) {
      uint32_t aligned = 0U;
      return femu_tail_timestamp_micros_split(value->u.timestamp_val.nanos, &aligned) != 0U;
    }
    return femu_fs_nanos_below_micros(value->u.timestamp_val.nanos);
  }
  if (mode == 2U)
    for (size_t i = 0; i < value->u.array_val.count; ++i)
      if (fs_below_micros(&value->u.array_val.items[i])) return true;
  if (mode == 3U)
    for (size_t i = 0; i < value->u.map_val.count; ++i)
      if (fs_below_micros(value->u.map_val.entries[i].value)) return true;
  return false;
}

static bool fs_cut_to_micros(femu_value_t *value, femu_arena_t *arena) {
  femu_value_t whole = *value;
  bool below = fs_below_micros(&whole);
  bool rewritten = below && fs_stored_value(&whole, arena, value);
  return femu_tail_cut_micros_action(below, rewritten) != 0U;
}

static bool json_to_value_depth(const femu_json_val_t *jv,
                                femu_arena_t *arena,
                                uint32_t depth,
                                femu_value_t *out_val,
                                bool *io_oom, bool tagged) {
  if (!femu_svc_typed_value(jv != NULL, jv ? jv->kind : 0U, depth)) {
    return false;
  }
  const femu_json_member_t *member;
  if (fs_effective_value_keys(jv, &member) != 1U) {
    return false;
  }
  memset(out_val, 0, sizeof(*out_val));
  femu_slice_t tag = fs_value_key(member->key);
  uint32_t tag_kind = tag.ptr ? femu_tail_value_tag_kind(tag.ptr, tag.len) : 0U;
  const femu_json_val_t *pay = member->value;

  if (tag_kind == 1U) {
    out_val->kind = FEMU_VAL_NULL;
    return fs_json_null_payload(pay->kind, pay->kind == FEMU_JSON_INT64 ? pay->u.int64_val : 0,
                                pay->kind == FEMU_JSON_STRING && femu_slice_eq(pay->u.str_val, femu_slice_from_cstr("NULL_VALUE")));
  }
  if (tag_kind == 2U) {
    if (pay->kind != FEMU_JSON_BOOL) return false;
    out_val->kind = FEMU_VAL_BOOL;
    out_val->u.bool_val = pay->u.bool_val;
    return true;
  }
  if (tag_kind == 3U) {
    int64_t iv = 0LL;
    if (!fs_tc_integer(pay, INT64_MIN, INT64_MAX, &iv)) return false;
    out_val->kind = FEMU_VAL_INT64;
    out_val->u.int64_val = iv;
    return true;
  }
  if (tag_kind == 4U) {
    double dv = 0.0;
    uint32_t dmode = femu_tail_json_decode_double_mode(femu_svc_json_number(pay->kind, true));
    if (pay->kind == FEMU_JSON_UINT64) dv = (double)pay->u.uint64_val;
    else if (dmode == 2U) dv = pay->u.double_val;
    else if (dmode == 1U) dv = (double)pay->u.int64_val;
    else if (dmode == 3U) {
      if (!fs_tc_double_text(pay->u.str_val, &dv)) return false;
    } else {
      return false;
    }
    out_val->kind = FEMU_VAL_DOUBLE;
    out_val->u.double_val = dv;
    return true;
  }
  if (tag_kind == 5U) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_i128_t inst;
    if (fs_json_value_instant(pay->u.str_val, &inst, NULL) != FEMU_CLOCK_OK) return false;
    out_val->kind = FEMU_VAL_TIMESTAMP;
    out_val->u.timestamp_val = femu_services_i128_to_ts(inst);
    return true;
  }
  if (tag_kind == 6U) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    out_val->kind = FEMU_VAL_STRING;
    out_val->u.slice_val = femu_svc_arena_dup(arena, pay->u.str_val);
    if (out_val->u.slice_val.ptr == NULL) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    return true;
  }
  if (tag_kind == 7U) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_slice_t raw;
    femu_crypto_err_t cerr = fs_json_bytes_decode(pay->u.str_val, arena, &raw);
    if (cerr != FEMU_CRYPTO_OK) {
      if (cerr == FEMU_CRYPTO_ERR_OOM && io_oom != NULL) *io_oom = true;
      return false;
    }
    out_val->kind = FEMU_VAL_BYTES;
    out_val->u.slice_val = raw;
    return true;
  }
  if (tag_kind == 8U) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    /* A filter may name anything; a write is refused where the document is checked (`fs_value_refusal`). */
    out_val->kind = FEMU_VAL_REFERENCE;
    out_val->u.slice_val = femu_svc_arena_dup(arena, pay->u.str_val);
    if (out_val->u.slice_val.ptr == NULL) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    return true;
  }
  if (tag_kind == 9U) {
    return fs_json_geopoint_problem(pay, out_val) == NULL;
  }
  if (tag_kind == 10U) {
    const femu_json_val_t *jvals = pay->kind == FEMU_JSON_OBJECT
        ? femu_json_object_get(pay, femu_slice_from_cstr("values"))
        : NULL;
    bool keys_ok = pay->kind == FEMU_JSON_OBJECT && femu_fs_json_container_keys(pay->u.object_val.count, jvals != NULL);
    if (femu_tail_json_decode_array_check(depth, FEMU_MAX_NESTING_DEPTH, pay->kind, keys_ok) != 0U) return false;
    uint32_t shape = femu_svc_json_items(false, jvals != NULL, jvals ? jvals->kind : 0U);
    if (shape == 0U) {
      out_val->kind = FEMU_VAL_ARRAY;
      return true;
    }
    if (shape != 1U) return false;
    size_t cnt = jvals->u.array_val.count;
    femu_value_t *items = NULL;
    uint32_t plan = femu_svc_collection_plan(cnt, false, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
    if (plan == 2U) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    if (plan == 1U) {
      items = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (items == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        if (!json_to_value_depth(&jvals->u.array_val.items[i], arena, depth + 1U, &items[i], io_oom, tagged)) {
          return false;
        }
      }
    }
    out_val->kind = FEMU_VAL_ARRAY;
    out_val->u.array_val.items = items;
    out_val->u.array_val.count = cnt;
    return true;
  }
  if (tag_kind == 11U) {
    if (pay->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jfields = femu_json_object_get(pay, femu_slice_from_cstr("fields"));
    if (!femu_fs_json_container_keys(pay->u.object_val.count, jfields != NULL)) return false;
    uint32_t shape = femu_svc_map_payload(depth, jfields != NULL, jfields ? jfields->kind : 0U,
        jfields && jfields->kind == FEMU_JSON_OBJECT ? jfields->u.object_val.count : 0U);
    if (shape == 0U) return false;
    if (shape == 1U) {
      out_val->kind = FEMU_VAL_MAP;
      return true;
    }
    /* Check Vector sentinel `{"__type__":{"stringValue":"__vector__"},"value":{"arrayValue":...}}`
     * BEFORE `depth >= FEMU_MAX_NESTING_DEPTH` (`decode.rs:270-300`: Vector is a scalar value). */
    if (shape == 3U) {
      const femu_json_val_t *jt = femu_json_object_get(jfields, femu_slice_from_cstr("__type__"));
      const femu_json_val_t *jv_arr = femu_json_object_get(jfields, femu_slice_from_cstr("value"));
      femu_value_t tv, av;
      if (jt != NULL && jv_arr != NULL &&
          json_to_value_depth(jt, arena, 0U, &tv, io_oom, tagged) && tv.kind == FEMU_VAL_STRING &&
          femu_svc_vector_marker(tv.u.slice_val.ptr, tv.u.slice_val.len) &&
          json_to_value_depth(jv_arr, arena, 0U, &av, io_oom, tagged) && av.kind == FEMU_VAL_ARRAY) {
        size_t dcnt = av.u.array_val.count;
        /* The size and NaN are judged where the vector is used, as for protobuf: one write or one query fails. */
        uint32_t vplan = femu_tail_json_decode_vector_alloc(dcnt, SIZE_MAX / sizeof(double));
        if (vplan == 2U) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        double *dims = vplan == 1U ? (double *)femu_arena_alloc(arena, dcnt * sizeof(double)) : NULL;
        if (vplan == 1U && dims == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < dcnt; i++) {
          const femu_value_t *el = &av.u.array_val.items[i];
          uint32_t ek = femu_tail_json_decode_vector_elem(el->kind);
          if (ek == 1U) {
            dims[i] = el->u.double_val;
          } else if (ek == 2U) {
            dims[i] = (double)el->u.int64_val;
          } else {
            return false;
          }
        }
        out_val->kind = FEMU_VAL_VECTOR;
        out_val->u.vector_val.dims = dims;
        out_val->u.vector_val.count = dcnt;
        return true;
      }
      if (io_oom != NULL && *io_oom) return false;
    }
    if (depth >= FEMU_MAX_NESTING_DEPTH) return false;

    size_t cnt = jfields->u.object_val.count;
    femu_map_entry_t *ents = NULL;
    uint32_t plan = femu_svc_collection_plan(cnt, true, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
    if (plan == 2U) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    if (plan == 1U) {
      ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (ents == NULL || vs == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        femu_slice_t k = jfields->u.object_val.members[i].key;
        const femu_json_val_t *child = jfields->u.object_val.members[i].value;
        const femu_json_member_t *only;
        bool integer = fs_effective_value_keys(child, &only) == 1U &&
                       fs_value_key_is(only->key, "integerValue");
        uint32_t reason = femu_fs_map_key_classify(k, integer);
        /* Only a stored map reserves the name. A pipeline literal may carry any string there. */
        reason = femu_svc_literal_key(reason, tagged, k.ptr, k.len);
        if (reason) {
          fs_map_key_refusal(arena, reason, k);
          if (!s_fs_map_detail && io_oom) *io_oom = true;
          return false;
        }
        if (!json_to_value_depth(jfields->u.object_val.members[i].value, arena, depth + 1U, &vs[i], io_oom, tagged)) {
          return false;
        }
        ents[i].key = femu_svc_arena_dup(arena, k);
        if (ents[i].key.ptr == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        ents[i].value = &vs[i];
      }
    }
    out_val->kind = FEMU_VAL_MAP;
    out_val->u.map_val.entries = ents;
    out_val->u.map_val.count = cnt;
    return true;
  }
  return false;
}

static bool fs_pipeline_literal(const femu_json_val_t *jv, femu_arena_t *arena, femu_value_t *out, bool *io_oom) {
  const char *saved = s_fs_map_detail;
  bool ok = json_to_value_depth(jv, arena, 0U, out, io_oom, true);
  s_fs_map_detail = saved;
  bool cut_ok = !ok || fs_cut_to_micros(out, arena);
  return femu_tail_pipeline_literal_result(ok, cut_ok, *io_oom, io_oom);
}

bool femu_fs_json_to_value(const femu_json_val_t *jv, femu_arena_t *arena, femu_value_t *out_val) {
  return json_to_value_depth(jv, arena, 0U, out_val, NULL, false);
}

static bool fs_output_tree(svc_buf_t *b, const femu_value_t *v, bool wire);

static bool write_value_json(svc_buf_t *b, const femu_value_t *fv) {
  switch (femu_tail_write_json_kind_dispatch(fv->kind)) {
    case 1U: /* FEMU_VAL_NULL */
      return sbuf_puts(b, "{\"nullValue\":null}");
    case 2U: /* FEMU_VAL_BOOL */
      return sbuf_puts(b, fv->u.bool_val ? "{\"booleanValue\":true}" : "{\"booleanValue\":false}");
    case 3U: { /* FEMU_VAL_INT64 */
      char tmp[64];
      int n = snprintf(tmp, sizeof(tmp), "{\"integerValue\":\"%" PRId64 "\"}", fv->u.int64_val);
      return sbuf_put(b, tmp, (size_t)n);
    }
    case 4U: { /* FEMU_VAL_DOUBLE */
      uint32_t form = femu_svc_double_form(isnan(fv->u.double_val), isinf(fv->u.double_val), signbit(fv->u.double_val));
      if (form == 1U) return sbuf_puts(b, "{\"doubleValue\":\"NaN\"}");
      if (form != 0U) {
        return sbuf_puts(b, form == 2U ? "{\"doubleValue\":\"-Infinity\"}"
                                                   : "{\"doubleValue\":\"Infinity\"}");
      }
      /* `rest/json.rs` value_to_json: `json!({"doubleValue": d})`, serde_json's shortest text. */
      char num[FEMU_JSON_F64_MAX_BYTES];
      size_t n = femu_json_format_f64(fv->u.double_val, num);
      return n > 0U && sbuf_puts(b, "{\"doubleValue\":") && sbuf_put(b, num, n) && sbuf_put_byte(b, '}');
    }
    case 5U: { /* FEMU_VAL_TIMESTAMP */
      char rfc[FEMU_RFC3339_MAX_BYTES];
      femu_i128_t inst = femu_i128_from_sec_nanos(fv->u.timestamp_val.seconds, fv->u.timestamp_val.nanos);
      if (femu_format_rfc3339(inst, true, rfc, NULL) != FEMU_CLOCK_OK) return false;
      return sbuf_puts(b, "{\"timestampValue\":\"") && sbuf_puts(b, rfc) && sbuf_puts(b, "\"}");
    }
    case 6U: /* FEMU_VAL_STRING */
      return sbuf_puts(b, "{\"stringValue\":") &&
             sbuf_put_json_str(b, fv->u.slice_val) &&
             sbuf_put_byte(b, '}');
    case 7U: { /* FEMU_VAL_BYTES */
      femu_slice_t b64;
      if (femu_base64_std_encode(fv->u.slice_val, b->arena, &b64) != FEMU_CRYPTO_OK) return false;
      return sbuf_puts(b, "{\"bytesValue\":\"") &&
             sbuf_put(b, b64.ptr, b64.len) &&
             sbuf_puts(b, "\"}");
    }
    case 8U: /* FEMU_VAL_REFERENCE */
      return sbuf_puts(b, "{\"referenceValue\":") &&
             sbuf_put_json_str(b, fv->u.slice_val) &&
             sbuf_put_byte(b, '}');
    case 9U: { /* FEMU_VAL_GEOPOINT */
      /* `rest/json.rs` value_to_json: a coordinate whose bits are zero is left out, as proto3 JSON
       * leaves out a default value (`-0.0` is kept). */
      const double coords[2] = {fv->u.geopoint_val.latitude, fv->u.geopoint_val.longitude};
      static const char *const kNames[2] = {"\"latitude\":", "\"longitude\":"};
      if (!sbuf_puts(b, "{\"geoPointValue\":{")) return false;
      bool first = true;
      for (size_t c = 0U; c < 2U; c++) {
        uint32_t form = femu_svc_coordinate_form(coords[c] == 0.0, signbit(coords[c]), first);
        if (!form) continue;
        char num[FEMU_JSON_F64_MAX_BYTES];
        size_t n = femu_json_format_f64(coords[c], num);
        if (n == 0U || (form == 2U && !sbuf_put_byte(b, ',')) || !sbuf_puts(b, kNames[c]) || !sbuf_put(b, num, n)) {
          return false;
        }
        first = false;
      }
      return sbuf_puts(b, "}}");
    }
    case 10U: /* FEMU_VAL_ARRAY */
    case 12U: /* FEMU_VAL_MAP */
      return fs_output_tree(b, fv, false);
    case 11U: { /* FEMU_VAL_VECTOR */
      if (!sbuf_puts(b, "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[")) {
        return false;
      }
      for (size_t i = 0U;; i++) {
        uint32_t sep = femu_tail_write_json_vector_sep(i, fv->u.vector_val.count);
        if (sep == 0U) break;
        if (sep == 2U && !sbuf_put_byte(b, ',')) return false;
        const femu_value_t element = {.kind = FEMU_VAL_DOUBLE, .u.double_val = fv->u.vector_val.dims[i]};
        if (!write_value_json(b, &element)) return false;
      }
      return sbuf_puts(b, "]}}}}}") ;
    }
    default:
      return false;
  }
}

bool femu_fs_value_to_json(const femu_value_t *fv, femu_arena_t *arena, femu_slice_t *out_json) {
  if (fv == NULL || arena == NULL || out_json == NULL) return false;
  svc_buf_t b;
  sbuf_init(&b, arena, 128U);
  if (!write_value_json(&b, fv)) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_json);
}

/* Convert plain/legacy JSON value (from M3 `PUT` raw JSON) into `femu_value_t` */
static bool plain_json_to_fs_value_ex(const femu_json_val_t *jv,
                                      femu_arena_t *arena,
                                      femu_value_t *out,
                                      bool *io_oom) {
  memset(out, 0, sizeof(*out));
  uint32_t kind = femu_svc_plain_kind(jv->kind);
  if (kind > FEMU_VAL_MAP) return false;
  if (kind != FEMU_VAL_ARRAY && kind != FEMU_VAL_MAP) out->kind = (femu_val_kind_t)kind;
  switch (femu_tail_plain_json_dispatch(jv->kind)) {
    case 1U: /* FEMU_JSON_NULL */
      return true;
    case 2U: /* FEMU_JSON_BOOL */
      out->u.bool_val = jv->u.bool_val;
      return true;
    case 3U: /* FEMU_JSON_INT64 */
      out->u.int64_val = jv->u.int64_val;
      return true;
    case 8U: /* FEMU_JSON_UINT64 */
      out->u.double_val = (double)jv->u.uint64_val;
      return true;
    case 4U: /* FEMU_JSON_DOUBLE */
      out->u.double_val = jv->u.double_val;
      return true;
    case 5U: /* FEMU_JSON_STRING */
      out->u.slice_val = femu_svc_arena_dup(arena, jv->u.str_val);
      if (out->u.slice_val.ptr == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      return true;
    case 6U: { /* FEMU_JSON_ARRAY */
      size_t cnt = jv->u.array_val.count;
      femu_value_t *arr = NULL;
      uint32_t plan = femu_svc_collection_plan(cnt, false, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
      if (plan == 2U) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      if (plan == 1U) {
        arr = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
        if (arr == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
          if (!plain_json_to_fs_value_ex(&jv->u.array_val.items[i], arena, &arr[i], io_oom)) return false;
        }
      }
      out->kind = (femu_val_kind_t)kind;
      out->u.array_val.items = arr;
      out->u.array_val.count = cnt;
      return true;
    }
    case 7U: { /* FEMU_JSON_OBJECT */
      size_t cnt = jv->u.object_val.count;
      femu_map_entry_t *ents = NULL;
      uint32_t plan = femu_svc_collection_plan(cnt, true, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
      if (plan == 2U) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      if (plan == 1U) {
        ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
        femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
        if (ents == NULL || vs == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
          if (!plain_json_to_fs_value_ex(jv->u.object_val.members[i].value, arena, &vs[i], io_oom)) return false;
          ents[i].key = femu_svc_arena_dup(arena, jv->u.object_val.members[i].key);
          if (ents[i].key.ptr == NULL) {
            if (io_oom != NULL) *io_oom = true;
            return false;
          }
          ents[i].value = &vs[i];
        }
      }
      out->kind = (femu_val_kind_t)kind;
      out->u.map_val.entries = ents;
      out->u.map_val.count = cnt;
      return true;
    }
    default:
      return false;
  }
}

/* --- FieldPath & DocumentMask Helpers --- */

/* A valid segment costs at least one byte plus its separator. Pipeline aliases can be deeper than stored documents. */
enum { FS_PIPELINE_PATH_PARTS = (FEMU_MAX_FIELD_PATH_BYTES + 1U) / 2U };

/* Longest string (UTF-8 bytes) or bytes value, and the largest document (reference `limits.rs`). */
#define FEMU_FS_MAX_VALUE_BYTES 1048487U
#define FEMU_FS_MAX_DOCUMENT_BYTES 1048576U
#define FEMU_FS_MAX_DOCUMENT_BYTES_ENTERPRISE (16U * 1024U * 1024U)
/* Longest field path, in the bytes of its segments joined by dots (reference `field_path.rs`). */
#define FEMU_FS_MAX_PATH_BYTES 1500U

/* Room for the decoded segments of a field path. A path that decodes to at most 1500 bytes (`femu_fs_fp_fits`) has
 * no quoted segment holding more than twice its decoded bytes, so each of its escaped segments fits in what is left. */
#define FS_PATH_SCRATCH 3072U

/* The segment at `*position` with its escapes decoded into `*out`, and `*position` moved to the next one; `*raw` (when
 * not NULL) is its content as written. A segment with escapes is decoded into `scratch`; false when its raw bytes do
 * not fit in `cap`, so a caller never takes the raw spelling for the decoded name. */
static bool fs_next_field_segment(femu_slice_t fp, size_t *position, uint8_t *scratch, size_t cap, femu_slice_t *out,
                                  femu_slice_t *raw) {
  size_t lo, hi, next;
  uint32_t mode = femu_svc_field_plan(fp.ptr, fp.len, *position, scratch != NULL, cap, &lo, &hi, &next);
  *position = next;
  size_t raw_len = 0U;
  uint32_t act = femu_tail_field_seg_action(mode, lo, hi, &raw_len);
  if (raw != NULL) *raw = femu_slice_from_bytes(fp.ptr + lo, raw_len);
  *out = femu_slice_from_bytes(fp.ptr + lo, raw_len);
  if (act != 2U) return act == 1U;
  *out = femu_slice_from_bytes(scratch, femu_fs_fp_unescape(fp.ptr, lo, hi, scratch));
  return true;
}

/* Splits `fp` into at most `capacity` segments, decoding the escaped ones into `scratch` (`cap` bytes, or NULL).
 * Zero when a segment cannot be decoded. */
static size_t fs_split_segments(femu_slice_t fp, femu_slice_t *segments, size_t capacity, uint8_t *scratch, size_t cap) {
  size_t count = 0U, i = 0U, used = 0U;
  while (femu_tail_split_loop_guard(i, fp.len, count, capacity) == 1U) {
    uint8_t *room = scratch != NULL ? scratch + used : NULL;
    size_t avail = femu_tail_split_scratch_room(used, cap, scratch != NULL);
    femu_slice_t segment;
    if (!fs_next_field_segment(fp, &i, room, avail, &segment, NULL)) return 0U;
    if (!femu_svc_advance_scratch(used, cap, room != NULL && segment.ptr == room, segment.len, &used)) return 0U;
    segments[count] = segment;
    ++count;
  }
  return count;
}

/* The decoded segments of `fp`; zero when it decodes to more than the 1500 bytes of the field path limit. Paths that
 * reach a split without the field path checks (findNearest's distanceResultField, a direct update) meet the limit here. */
static size_t split_field_path(femu_slice_t fp, femu_slice_t out_segs[32], uint8_t scratch[FS_PATH_SCRATCH]) {
  if (!femu_fs_fp_fits(fp.ptr, fp.len, FEMU_FS_MAX_PATH_BYTES)) return 0U;
  return fs_split_segments(fp, out_segs, 32U, scratch, FS_PATH_SCRATCH);
}

static const femu_value_t *lookup_field_path(const femu_value_t *fields_map, femu_slice_t fp) {
  if (!fp.len) return NULL;
  const femu_value_t *cur = fields_map;
  size_t position = 0;
  uint8_t scratch[FS_PATH_SCRATCH];
  while (position < fp.len) {
    femu_slice_t segment;
    if (!fs_next_field_segment(fp, &position, scratch, sizeof(scratch), &segment, NULL)) return NULL;
    if (femu_tail_lookup_node_action(cur != NULL, cur ? cur->kind : 0U, FEMU_VAL_MAP) == 0U) return NULL;
    const femu_value_t *found = NULL;
    for (size_t i = 0U; i < cur->u.map_val.count; i++) {
      femu_slice_t key = cur->u.map_val.entries[i].key;
      if (femu_svc_name_matches(key.ptr, key.len, segment.ptr, segment.len)) {
        found = cur->u.map_val.entries[i].value;
        break;
      }
    }
    if (found == NULL) return NULL;
    cur = found;
  }
  return cur;
}

bool femu_fs_ttl_expired(const femu_value_t *fields, femu_slice_t path, uint32_t offset, femu_i128_t now) {
  const femu_value_t *v = lookup_field_path(fields, path);
  if (femu_tail_ttl_field_ready(v != NULL, v ? v->kind : 0U, FEMU_VAL_TIMESTAMP) == 0U) return false;
  uint32_t mode = femu_svc_ttl_clock(v->u.timestamp_val.seconds,
      femu_i128_cmp(now, femu_i128_from_sec_nanos(FEMU_FS_MIN_TIMESTAMP_SECS, 0)),
      femu_i128_cmp(now, femu_i128_from_sec_nanos(FEMU_FS_MAX_TIMESTAMP_SECS, 999999999)));
  if (mode == 0U) return false;
  femu_timestamp_t clock;
  if (mode == 2U)
    clock = (femu_timestamp_t){.seconds = FEMU_FS_MAX_TIMESTAMP_SECS, .nanos = 999999999};
  else clock = femu_services_i128_to_ts(now);
  return femu_fs_ttl_before(v->u.timestamp_val.seconds, v->u.timestamp_val.nanos, offset, clock.seconds, clock.nanos);
}

/* Each committed database has a timeline. The default session owns every project outside named sessions. */
bool femu_fs_admin_ttl_sweep(femu_services_t *svc, femu_slice_t project, femu_i128_t now, size_t *deleted) {
  *deleted = 0;
  if (femu_tail_ttl_sweep_step(svc->fs_admin != NULL, svc->firestore_store != NULL, *deleted, FEMU_FS_MAX_SWEEP_DELETES) != 2U) return true;
  bool named = femu_session_is_named(svc, project);
  for (const femu_fs_timeline_t *db = svc->fs_timelines;
       db && femu_tail_ttl_sweep_step(true, true, *deleted, FEMU_FS_MAX_SWEEP_DELETES) == 2U;
       db = db->next) {
    if (!fs_timeline_in_scope(named, named && femu_slice_eq(project, db->project),
                              !named && femu_session_is_named(svc, db->project))) continue;
    if (!femu_fs_admin_sweep_database(svc, db->project, db->database, now, deleted)) return false;
  }
  return true;
}

static int cmp_map_entry_key(const void *a, const void *b) {
  const femu_map_entry_t *ea = (const femu_map_entry_t *)a;
  const femu_map_entry_t *eb = (const femu_map_entry_t *)b;
  return (int)femu_tail_cmp_key_sign(femu_svc_key_order(ea->key.ptr, ea->key.len, eb->key.ptr, eb->key.len));
}

static int cmp_map_entry_key_stable(const void *a, const void *b) {
  const femu_map_entry_t *ea = (const femu_map_entry_t *)a;
  const femu_map_entry_t *eb = (const femu_map_entry_t *)b;
  int ord = (int)femu_tail_cmp_key_sign(femu_svc_key_order(ea->key.ptr, ea->key.len, eb->key.ptr, eb->key.len));
  if (ord != 0) return ord;
  return ea->value == eb->value ? 0 : (ea->value < eb->value ? -1 : 1);
}

static bool map_set_child(femu_value_t *map, const femu_slice_t *segs, size_t seg_cnt,
                          const femu_value_t *new_val, femu_arena_t *arena, femu_value_t sub_map);

static bool map_set_path(femu_value_t *map,
                         const femu_slice_t *segs,
                         size_t seg_cnt,
                         const femu_value_t *new_val, /* NULL = delete leaf */
                         femu_arena_t *arena) {
  if (!femu_tail_map_set_guard(seg_cnt, map != NULL, map ? map->kind : 0U, FEMU_VAL_MAP)) return false;
  femu_slice_t head = segs[0];

  ssize_t found_idx = -1;
  for (size_t i = 0U; i < map->u.map_val.count; i++) {
    if (femu_slice_eq(map->u.map_val.entries[i].key, head)) {
      found_idx = (ssize_t)i;
      break;
    }
  }

  bool child_map = seg_cnt > 1U && found_idx >= 0 && map->u.map_val.entries[found_idx].value->kind == FEMU_VAL_MAP;
  uint32_t edit = femu_svc_path_edit(seg_cnt, found_idx >= 0, new_val == NULL, child_map);
  if (edit == 0U) return true;
  if (edit <= 3U) {
    size_t cnt = map->u.map_val.count;
    size_t slots = femu_svc_edit_slots(cnt, edit, SIZE_MAX / sizeof(femu_map_entry_t));
    if (slots == 0U) {
      arena->allocation_failed = true;
      return false;
    }
    if (edit == 1U) {
      if (fs_fail_allocation(12)) {
        arena->allocation_failed = true;
        return false;
      }
      femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, slots * sizeof(femu_map_entry_t));
      if (ents == NULL) return false;
      for (size_t i = 0U; i < cnt - 1U; i++) {
        size_t source = femu_svc_delete_source(i, (size_t)found_idx, cnt);
        ents[i] = map->u.map_val.entries[source];
      }
      map->u.map_val.entries = ents;
      map->u.map_val.count = cnt - 1U;
      return true;
    }

    femu_value_t *vcopy = (femu_value_t *)femu_arena_alloc(arena, sizeof(femu_value_t));
    if (vcopy == NULL) return false;
    *vcopy = *new_val;

    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, slots * sizeof(femu_map_entry_t));
    if (ents == NULL) return false;
    if (cnt > 0U) memcpy(ents, map->u.map_val.entries, cnt * sizeof(femu_map_entry_t));
    if (edit == 2U) {
      ents[found_idx].value = vcopy;
    } else {
      ents[cnt].key = femu_svc_arena_dup(arena, head);
      if (ents[cnt].key.ptr == NULL) return false;
      ents[cnt].value = vcopy;
      qsort(ents, slots, sizeof(femu_map_entry_t), cmp_map_entry_key);
    }
    map->u.map_val.entries = ents;
    map->u.map_val.count = slots;
    return true;
  }

  /* Nested path `segs[0].segs[1..]` */
  femu_value_t sub_map;
  memset(&sub_map, 0, sizeof(sub_map));
  sub_map.kind = FEMU_VAL_MAP;
  if (edit == 4U) sub_map = *map->u.map_val.entries[found_idx].value;
  return map_set_child(map, segs, seg_cnt, new_val, arena, sub_map);
}

static bool map_set_child(femu_value_t *map, const femu_slice_t *segs, size_t seg_cnt,
                          const femu_value_t *new_val, femu_arena_t *arena, femu_value_t sub_map) {
  /* A successful edit replaces the entry array even when deleting its last element.
   * A missing descendant leaves it unchanged, so no ancestor needs a copy. */
  const femu_map_entry_t *original = sub_map.u.map_val.entries;
  bool sub_ok = map_set_path(&sub_map, segs + 1U, seg_cnt - 1U, new_val, arena);
  uint32_t out = femu_tail_map_child_outcome(sub_ok, sub_map.u.map_val.entries == original);
  if (out == 0U) return false;
  if (out == 1U) return true;
  return map_set_path(map, segs, 1U, &sub_map, arena);
}

static bool apply_projection_mask(const femu_value_t *src_map,
                                  const femu_fs_mask_t *mask,
                                  femu_arena_t *arena,
                                  femu_value_t *out_map) {
  if (femu_svc_whole_document(mask != NULL, mask ? mask->count : 0U)) {
    *out_map = *src_map;
    return true;
  }
  memset(out_map, 0, sizeof(*out_map));
  out_map->kind = FEMU_VAL_MAP;
  for (size_t i = 0U; i < mask->count; i++) {
    const femu_value_t *v = lookup_field_path(src_map, mask->field_paths[i]);
    femu_slice_t segs[32];
    uint8_t segs_scratch[FS_PATH_SCRATCH];
    size_t scnt = v != NULL ? split_field_path(mask->field_paths[i], segs, segs_scratch) : 0U;
    if (femu_tail_projection_write_action(v != NULL, scnt) == 2U && !map_set_path(out_map, segs, scnt, v, arena)) return false;
  }
  return true;
}

bool femu_fs_doc_to_json(const femu_fs_doc_t *doc,
                         const femu_fs_mask_t *mask,
                         femu_arena_t *arena,
                         femu_slice_t *out_json) {
  femu_value_t projected;
  if (!apply_projection_mask(&doc->fields_map, mask, arena, &projected)) return false;

  char ct_buf[FEMU_RFC3339_MAX_BYTES];
  char ut_buf[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(
          femu_i128_from_sec_nanos(doc->create_time.seconds, doc->create_time.nanos),
          true,
          ct_buf,
          NULL) != FEMU_CLOCK_OK ||
      femu_format_rfc3339(
          femu_i128_from_sec_nanos(doc->update_time.seconds, doc->update_time.nanos),
          true,
          ut_buf,
          NULL) != FEMU_CLOCK_OK) {
    return false;
  }

  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  if (!sbuf_puts(&b, "{\"name\":") || !sbuf_put_json_str(&b, doc->name)) {
    sbuf_free(&b);
    return false;
  }
  if (projected.u.map_val.count > 0U) {
    if (!sbuf_puts(&b, ",\"fields\":{")) { sbuf_free(&b); return false; }
    for (size_t i = 0U;; i++) {
      uint32_t separator = femu_svc_field_separator(i, projected.u.map_val.count);
      if (!separator) break;
      if (separator == 2U && !sbuf_put_byte(&b, ',')) { sbuf_free(&b); return false; }
      if (!sbuf_put_json_str(&b, projected.u.map_val.entries[i].key) ||
          !sbuf_put_byte(&b, ':') ||
          !write_value_json(&b, projected.u.map_val.entries[i].value)) {
        sbuf_free(&b);
        return false;
      }
    }
    if (!sbuf_put_byte(&b, '}')) { sbuf_free(&b); return false; }
  }
  if (!sbuf_puts(&b, ",\"createTime\":\"") || !sbuf_puts(&b, ct_buf) ||
      !sbuf_puts(&b, "\",\"updateTime\":\"") || !sbuf_puts(&b, ut_buf) ||
      !sbuf_puts(&b, "\"}")) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_json);
}

/* --- Protobuf `Value` & `Document` Encoder / Decoder --- */

static bool sbuf_put_varint(svc_buf_t *b, uint64_t v) {
  uint8_t tmp[10] = {0};
  size_t n = put_varint(tmp, v);
  size_t expect = femu_tail_varint_wire_len(v);
  return n == expect && sbuf_put(b, tmp, n);
}

static bool sbuf_put_tag_len(svc_buf_t *b, uint32_t field_no, size_t len) {
  uint64_t tag = femu_svc_wire_tag(field_no, 2U);
  size_t hdr_bytes = femu_tail_tag_len_header_bytes(tag, (uint64_t)len);
  return hdr_bytes >= 2U && sbuf_put_varint(b, tag) &&
         sbuf_put_varint(b, (uint64_t)len);
}

static bool encode_pb_value_mode(svc_buf_t *b, const femu_value_t *fv, uint32_t depth, bool canonical);

/* A frame holds offsets only. Growing the output cannot invalidate a parent.
 * Protobuf visits siblings backwards so each length is known when its tag is written.
 * Reverse each leaf and header once, then reverse the completed value once. */
typedef struct fs_output_frame {
  struct fs_output_frame *parent, *child;
  const femu_value_t *value;
  size_t next, start, child_start;
} fs_output_frame_t;

static bool fs_reverse_header(svc_buf_t *b, uint32_t tag, size_t size) {
  size_t offset = b->len;
  if (!sbuf_put_tag_len(b, tag, size)) return false;
  fs_reverse_tail(b->buf, offset, b->len);
  return true;
}

static bool fs_output_tree(svc_buf_t *b, const femu_value_t *v, bool wire) {
  size_t start = b->len;
  fs_output_frame_t root = {0}, *frame = &root;
  for (;;) {
    uint32_t nkind = femu_tail_tree_node_dispatch(v->kind, wire);
    bool map = nkind >= 4U;
    if (nkind <= 1U) {
      size_t offset = b->len;
      if (nkind == 1U) {
        if (!encode_pb_value_mode(b, v, 0, true)) return false;
        fs_reverse_tail(b->buf, offset, b->len);
      } else if (!write_value_json(b, v)) return false;
    } else {
      size_t count = map ? v->u.map_val.count : v->u.array_val.count;
      frame->value = v;
      frame->start = b->len;
      frame->next = 0;
      if (!wire) {
        if (!sbuf_puts(b, map ? "{\"mapValue\":{" : "{\"arrayValue\":{")) return false;
        if (count && !sbuf_puts(b, map ? "\"fields\":{" : "\"values\":[")) return false;
      }
      goto advance;
    }
    for (;;) {
      if (frame == &root) {
        if (wire) fs_reverse_tail(b->buf, start, b->len);
        return true;
      }
      frame = frame->parent;
      v = frame->value;
      map = v->kind == FEMU_VAL_MAP;
      if (wire) {
        size_t offset = frame->child_start;
        if (!fs_reverse_header(b, femu_svc_container_tag(map, true), femu_tail_tree_span_len(offset, b->len))) return false;
        if (map) {
          size_t kidx = femu_tail_tree_map_key_index(v->u.map_val.count, frame->next);
          femu_slice_t key = v->u.map_val.entries[kidx].key;
          size_t key_start = b->len;
          if (!sbuf_put(b, key.ptr, key.len)) return false;
          fs_reverse_tail(b->buf, key_start, b->len);
          if (!fs_reverse_header(b, 1U, key.len) || !fs_reverse_header(b, 1U, femu_tail_tree_span_len(offset, b->len))) return false;
        }
      }
advance:
      {
        size_t count = map ? v->u.map_val.count : v->u.array_val.count;
        size_t i = femu_svc_child_index(count, frame->next, wire);
        if (i < count) {
          uint32_t pref = femu_tail_tree_child_prefix(wire, map, i);
          if ((pref == 2U || pref == 4U) && !sbuf_put_byte(b, ',')) return false;
          if ((pref == 3U || pref == 4U) && (!sbuf_put_json_str(b, v->u.map_val.entries[i].key) || !sbuf_put_byte(b, ':'))) return false;
          v = map ? v->u.map_val.entries[i].value : &v->u.array_val.items[i];
          ++frame->next;
          frame->child_start = b->len;
          if (!frame->child) {
            frame->child = fs_fail_allocation(wire ? 1 : 2) ? NULL : femu_arena_calloc(b->arena, 1, sizeof(*frame));
            if (!frame->child) return false;
            frame->child->parent = frame;
          }
          frame = frame->child;
          break;
        }
        uint32_t close_act = femu_tail_tree_close_action(wire, map, count);
        if (close_act == 0U) {
          if (!fs_reverse_header(b, femu_svc_container_tag(map, false), femu_tail_tree_span_len(frame->start, b->len))) return false;
        } else {
          if (close_act >= 2U && !sbuf_put_byte(b, close_act == 3U ? '}' : ']')) return false;
          if (!sbuf_puts(b, "}}")) return false;
        }
      }
    }
  }
}

static bool encode_pb_map_entry_mode(svc_buf_t *b, femu_slice_t key, const femu_value_t *val, uint32_t field_no, uint32_t depth, bool canonical) {
  svc_buf_t vb;
  sbuf_init(&vb, b->arena, 64U);
  if (!(canonical ? fs_output_tree(&vb, val, true) : encode_pb_value_mode(&vb, val, depth, false))) {
    sbuf_free(&vb);
    return false;
  }
  uint8_t kl[10] = {0}, vl[10] = {0};
  size_t kl_n = put_varint(kl, (uint64_t)key.len);
  size_t vl_n = put_varint(vl, (uint64_t)vb.len);
  uint64_t entry_size = femu_svc_entry_size(key.len, vb.len, kl_n, vl_n, SIZE_MAX);
  if (!entry_size) { sbuf_free(&vb); return false; }
  size_t entry_len = (size_t)entry_size;
  bool ok = sbuf_put_tag_len(b, field_no, entry_len) &&
            sbuf_put_byte(b, 0x0AU) && sbuf_put(b, kl, kl_n) && sbuf_put(b, key.ptr, key.len) &&
            sbuf_put_byte(b, 0x12U) && sbuf_put(b, vl, vl_n) && sbuf_put(b, vb.buf, vb.len);
  sbuf_free(&vb);
  return ok;
}

static bool encode_pb_timestamp_msg(svc_buf_t *b, uint32_t field_no, femu_timestamp_t ts) {
  uint8_t seconds[10] = {0}, nanos[10] = {0}, sub[22] = {0};
  uint32_t mask = femu_svc_timestamp_mask(ts.seconds, ts.nanos);
  size_t raw_sec = (mask & 1U) ? put_varint(seconds, (uint64_t)ts.seconds) : 0U;
  size_t raw_ns = (mask & 2U) ? put_varint(nanos, ts.nanos) : 0U;
  size_t sec = 0U, ns = 0U;
  (void)femu_tail_pb_ts_active_lens(mask, raw_sec, raw_ns, &sec, &ns);
  size_t sp = femu_svc_time_payload(sub, seconds, sec, nanos, ns);
  return sbuf_put_tag_len(b, field_no, sp) && sbuf_put(b, sub, sp);
}

static bool encode_pb_geopoint_mode(svc_buf_t *b, double latitude, double longitude, bool canonical) {
  _Static_assert(sizeof(double) == 8U, "Protobuf double width changed");
  uint8_t gp[18] = {0};
  uint32_t mask = femu_svc_geopoint_mask(canonical, latitude == 0.0, longitude == 0.0);
  size_t p = femu_svc_point_payload(gp, mask, (const uint8_t *)&latitude, (const uint8_t *)&longitude);
  return sbuf_put_tag_len(b, 8U, p) && sbuf_put(b, gp, p);
}

/* Re-encode the merged wire tree before Firestore applies its domain restrictions.
 * The reader bounds recursion, including map entries and unknown groups. */
static bool encode_raw_pb_value(svc_buf_t *b, const pb_raw_value_t *v) {
  uint32_t field = v ? v->active_fno : 0U;
  uint32_t mode = femu_svc_raw_value_mode(field);
  switch (mode) {
    case FEMU_SVC_RAW_EMPTY:
      return true;
    case FEMU_SVC_RAW_BOOL:
      return sbuf_put_byte(b, 8U) && sbuf_put_byte(b, v->u.u64_val != 0U);
    case FEMU_SVC_RAW_INT:
      return sbuf_put_byte(b, 16U) && sbuf_put_varint(b, v->u.u64_val);
    case FEMU_SVC_RAW_NULL:
      return sbuf_put_byte(b, 88U) && sbuf_put_varint(b, (uint64_t)femu_fs_pb_int32(v->u.u64_val));
    case FEMU_SVC_RAW_DOUBLE:
      return sbuf_put_byte(b, 25U) && sbuf_put(b, &v->u.u64_val, 8U);
    case FEMU_SVC_RAW_SLICE:
      return sbuf_put_tag_len(b, field, v->u.slice_val.len) &&
             sbuf_put(b, v->u.slice_val.ptr, v->u.slice_val.len);
    case FEMU_SVC_RAW_POINT:
      return encode_pb_geopoint_mode(b, v->u.gp.lat, v->u.gp.lng, true);
    case FEMU_SVC_RAW_TIME:
      return encode_pb_timestamp_msg(b, field, (femu_timestamp_t){v->u.ts.seconds, (uint32_t)v->u.ts.nanos});
    case FEMU_SVC_RAW_MAP: case FEMU_SVC_RAW_ARRAY: case FEMU_SVC_RAW_MESSAGE:
      break;
    default:
      return false;
  }

  svc_buf_t body;
  sbuf_init(&body, b->arena, 0U);
  bool ok = true;
  uint32_t ckind = femu_tail_pb_raw_container_kind(mode, FEMU_SVC_RAW_MESSAGE, FEMU_SVC_RAW_ARRAY, FEMU_SVC_RAW_MAP);
  if (ckind == 1U) {
    /* Concatenation implements protobuf merge for validated submessages. */
    for (const pb_message_part_t *part = v->u.message.head; ok && part; part = part->next) {
      ok = sbuf_put(&body, part->payload.ptr, part->payload.len);
    }
  } else if (ckind == 2U) {
    for (const pb_raw_array_node_t *n = v->u.arr.head; ok && n; n = n->next) {
      svc_buf_t item;
      sbuf_init(&item, b->arena, 0U);
      ok = encode_raw_pb_value(&item, n->elem) &&
           sbuf_put_tag_len(&body, 1U, item.len) && sbuf_put(&body, item.buf, item.len);
      sbuf_free(&item);
    }
  } else {
    for (const pb_raw_map_node_t *n = v->u.map.head; ok && n; n = n->next) {
      svc_buf_t entry, item;
      sbuf_init(&entry, b->arena, 0U);
      sbuf_init(&item, b->arena, 0U);
      ok = encode_raw_pb_value(&item, n->val) &&
           sbuf_put_tag_len(&entry, 1U, n->key.len) && sbuf_put(&entry, n->key.ptr, n->key.len) &&
           sbuf_put_tag_len(&entry, 2U, item.len) && sbuf_put(&entry, item.buf, item.len) &&
           sbuf_put_tag_len(&body, 1U, entry.len) && sbuf_put(&body, entry.buf, entry.len);
      sbuf_free(&item);
      sbuf_free(&entry);
    }
  }
  ok = ok && sbuf_put_tag_len(b, field, body.len) && sbuf_put(b, body.buf, body.len);
  sbuf_free(&body);
  return ok;
}

bool femu_fs_roundtrip_pb_value(femu_slice_t wire, femu_arena_t *arena, femu_slice_t *out) {
  pb_raw_value_t root;
  bool dec_ok = femu_pb_decode_raw_value(wire, arena, true, &root) == FEMU_CODEC_OK;
  svc_buf_t b;
  if (dec_ok) sbuf_init(&b, arena, 0U);
  bool enc_ok = dec_ok && encode_raw_pb_value(&b, &root);
  uint32_t step = femu_tail_pb_roundtrip_step(dec_ok, enc_ok);
  if (step == 0U) return false;
  if (step == 1U) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out);
}

static bool encode_pb_value_mode(svc_buf_t *b, const femu_value_t *fv, uint32_t depth, bool canonical) {
  /* Pipeline containers use fs_output_tree. Only the fixed vector sentinel nests here. */
  _Static_assert(FEMU_VAL_TIMESTAMP == 4 && FEMU_VAL_BYTES == 6 && FEMU_VAL_REFERENCE == 7 &&
                 FEMU_VAL_GEOPOINT == 8 && FEMU_VAL_VECTOR == 10, "Protobuf value discriminants changed");
  uint32_t field = femu_svc_value_field(fv->kind, depth);
  if (!field) return false;
  switch (femu_tail_pb_value_encode_kind(fv->kind)) {
    case 1U: /* FEMU_VAL_NULL */
      /* `11: null_value = 0` (`0x58, 0x00`) */
      return sbuf_put_byte(b, (uint8_t)femu_svc_wire_tag(field, 0U)) && sbuf_put_byte(b, 0x00U);
    case 2U: /* FEMU_VAL_BOOL */
      return sbuf_put_byte(b, (uint8_t)femu_svc_wire_tag(field, 0U)) && sbuf_put_byte(b, fv->u.bool_val ? 1U : 0U);
    case 3U: /* FEMU_VAL_INT64 */
      return sbuf_put_byte(b, (uint8_t)femu_svc_wire_tag(field, 0U)) && sbuf_put_varint(b, (uint64_t)fv->u.int64_val);
    case 4U: /* FEMU_VAL_DOUBLE */
      return sbuf_put_byte(b, (uint8_t)femu_svc_wire_tag(field, 1U)) && sbuf_put(b, &fv->u.double_val, 8U);
    case 5U: /* FEMU_VAL_TIMESTAMP */
      return encode_pb_timestamp_msg(b, field, fv->u.timestamp_val);
    case 6U: /* FEMU_VAL_STRING / BYTES / REFERENCE */
      return sbuf_put_tag_len(b, field, fv->u.slice_val.len) &&
             sbuf_put(b, fv->u.slice_val.ptr, fv->u.slice_val.len);
    case 7U: /* FEMU_VAL_GEOPOINT */
      return encode_pb_geopoint_mode(b, fv->u.geopoint_val.latitude, fv->u.geopoint_val.longitude, canonical);
    case 8U: { /* FEMU_VAL_ARRAY */
      svc_buf_t ab;
      sbuf_init(&ab, b->arena, 64U);
      for (size_t i = 0U; i < fv->u.array_val.count; i++) {
        svc_buf_t eb;
        sbuf_init(&eb, b->arena, 32U);
        if (!encode_pb_value_mode(&eb, &fv->u.array_val.items[i], depth + 1U, canonical) ||
            !sbuf_put_tag_len(&ab, 1U, eb.len) || !sbuf_put(&ab, eb.buf, eb.len)) {
          sbuf_free(&eb);
          sbuf_free(&ab);
          return false;
        }
        sbuf_free(&eb);
      }
      bool ok = sbuf_put_tag_len(b, field, ab.len) && sbuf_put(b, ab.buf, ab.len);
      sbuf_free(&ab);
      return ok;
    }
    case 9U: { /* FEMU_VAL_VECTOR */
      /* Encode Vector sentinel as MapValue `{ "__type__": "__vector__", "value": [dims...] }` */
      size_t vbytes = femu_tail_pb_vector_items_bytes(fv->u.vector_val.count, sizeof(femu_value_t), SIZE_MAX);
      if (fv->u.vector_val.count > 0U && vbytes == 0U) return false;
      femu_value_t *items = vbytes ? (femu_value_t *)femu_arena_alloc(b->arena, vbytes) : NULL;
      if (fv->u.vector_val.count > 0U && items == NULL) return false;
      for (size_t i = 0U; i < fv->u.vector_val.count; i++) {
        memset(&items[i], 0, sizeof(items[i]));
        items[i].kind = FEMU_VAL_DOUBLE;
        items[i].u.double_val = fv->u.vector_val.dims[i];
      }
      femu_value_t tv = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("__vector__")};
      femu_value_t av = {.kind = FEMU_VAL_ARRAY, .u.array_val = {items, fv->u.vector_val.count}};
      femu_map_entry_t ents[2] = {
          {femu_slice_from_cstr("__type__"), &tv},
          {femu_slice_from_cstr("value"), &av}};
      femu_value_t mv = {.kind = FEMU_VAL_MAP, .u.map_val = {ents, 2U}};
      return encode_pb_value_mode(b, &mv, depth, canonical);
    }
    case 10U: { /* FEMU_VAL_MAP */
      svc_buf_t mb;
      sbuf_init(&mb, b->arena, 64U);
      for (size_t i = 0U; i < fv->u.map_val.count; i++) {
        if (!encode_pb_map_entry_mode(
                &mb, fv->u.map_val.entries[i].key, fv->u.map_val.entries[i].value, 1U, depth + 1U, canonical)) {
          sbuf_free(&mb);
          return false;
        }
      }
      bool ok = sbuf_put_tag_len(b, field, mb.len) && sbuf_put(b, mb.buf, mb.len);
      sbuf_free(&mb);
      return ok;
    }
    default:
      return false;
  }
}

/* Copies stored `1: entry` fields as the `2: entry` fields of a Document. */
static bool sbuf_put_stored_entries(svc_buf_t *b, femu_slice_t entries) {
  size_t from = b->len;
  if (!sbuf_put(b, entries.ptr, entries.len)) return false;
  size_t body;
  for (size_t at = from; at < b->len;) {
    size_t last = femu_fs_raw_span(b->buf, at + 1U, b->len, &body);
    if (last == 0U) return false;
    b->buf[at] = 0x12U;
    at = last;
  }
  return true;
}

bool femu_fs_doc_to_pb(const femu_fs_doc_t *doc,
                       const femu_fs_mask_t *mask,
                       femu_arena_t *arena,
                       femu_slice_t *out_pb) {
  femu_value_t projected;
  if (!apply_projection_mask(&doc->fields_map, mask, arena, &projected)) return false;

  /* A query row whose stored entries are already in encoded form carries them whole, as bytes. */
  bool stored = projected.kind == FEMU_VAL_BYTES;
  femu_slice_t entries = stored ? projected.u.slice_val : (femu_slice_t){0};
  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  if (!sbuf_put_tag_len(&b, 1U, doc->name.len) || !sbuf_put(&b, doc->name.ptr, doc->name.len) ||
      (stored && !sbuf_put_stored_entries(&b, entries))) {
    sbuf_free(&b);
    return false;
  }
  for (size_t i = 0U; !stored; i++) {
    uint32_t tag = femu_svc_doc_tag(false, i, projected.u.map_val.count);
    if (!tag) break;
    if (!encode_pb_map_entry_mode(
            &b, projected.u.map_val.entries[i].key, projected.u.map_val.entries[i].value, tag, 0U, false)) {
      sbuf_free(&b);
      return false;
    }
  }
  uint32_t ts_bits = femu_tail_pb_doc_ts_emit(
      femu_svc_timestamp_mask(doc->create_time.seconds, doc->create_time.nanos),
      femu_svc_timestamp_mask(doc->update_time.seconds, doc->update_time.nanos));
  if ((ts_bits & 1U) != 0U && !encode_pb_timestamp_msg(&b, 3U, doc->create_time)) {
    sbuf_free(&b);
    return false;
  }
  if ((ts_bits & 2U) != 0U && !encode_pb_timestamp_msg(&b, 4U, doc->update_time)) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_pb);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
static _Thread_local bool s_fs_query_reference;
#endif

typedef struct { femu_slice_t key, value; } fs_raw_hit_t;

/* Publish hits only after validating the entire row, including the suffix beyond the last wanted key. */
static bool fs_select_entries(femu_slice_t owned_pb, uint32_t entry_field_no, bool parse_doc_name,
                              const femu_slice_t *wanted, size_t wanted_count, fs_raw_hit_t hits[8], size_t *count) {
  if (!wanted || wanted_count > 8U || parse_doc_name || entry_field_no != 1U) return false;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (s_fs_query_reference) return false;
#endif
  size_t entry_cnt = 0U;
  femu_slice_t previous = {0};
  for (size_t at = 0U; at < owned_pb.len;) {
    size_t k, end, v;
    size_t next = femu_fs_raw_entry(owned_pb.ptr, at, owned_pb.len, &k, &end, &v);
    if (!next) return false;
    femu_slice_t key = femu_slice_from_bytes(owned_pb.ptr + k, end - k);
    if (!femu_utf8_validate(key.ptr, key.len) ||
        (at && femu_tail_cmp_key_sign(femu_svc_key_order(previous.ptr, previous.len, key.ptr, key.len)) >= 0)) {
      return false;
    }
    previous = key;
    for (size_t i = 0U; i < wanted_count; i++) {
      if (!femu_slice_eq(wanted[i], key)) continue;
      size_t slot = femu_fs_raw_hit(entry_cnt, wanted_count);
      if (!slot) return false;
      hits[entry_cnt].key = key;
      hits[entry_cnt].value = femu_slice_from_bytes(owned_pb.ptr + v, next - v);
      entry_cnt = slot;
      break;
    }
    at = next;
  }
  *count = entry_cnt;
  return true;
}

static bool fs_decode_entry_value(femu_slice_t vslice, bool parse_doc_name, femu_arena_t *arena,
                                  femu_value_t *out, bool *out_oom) {
  femu_value_t decoded_v = {0};
  femu_codec_err_t cerr = FEMU_CODEC_OK;
  /* FPB2 emits a single canonical string tag. Keep the checked length and fall back on any other encoding. */
  uint32_t first = 0U, last = 0U;
  if (!parse_doc_name && vslice.len >= 3U && vslice.ptr[0] == 0x8aU && vslice.ptr[1] == 1U &&
      FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)vslice.ptr, (uint32_t)vslice.len, 2U,
                                  (uint32_t)vslice.len, &first, &last) == 0U && last == vslice.len) {
    decoded_v.kind = FEMU_VAL_STRING;
    decoded_v.u.slice_val = femu_slice_from_bytes(vslice.ptr + first, last - first);
  } else {
    cerr = fs_decode_pb_value(vslice, arena, &decoded_v);
  }
  uint32_t dstat = femu_tail_pb_entry_decode_status((uint32_t)cerr, (uint32_t)FEMU_CODEC_OK, (uint32_t)FEMU_CODEC_ERR_OOM);
  if (dstat != 0U) {
    if (dstat == 2U && out_oom != NULL) *out_oom = true;
    return false;
  }

  *out = decoded_v;
  return true;
}

/* Decode repeated `entry_field_no: MapEntry { 1: string key, 2: Value value }` directly at
 * top-level `depth = 0` so `Document.fields` does not consume a synthetic outer `MapValue` level! */
static bool decode_pb_doc_entries(femu_slice_t pb_buf,
                                  uint32_t entry_field_no,
                                  bool parse_doc_name,
                                  femu_arena_t *arena,
                                  femu_slice_t *out_name,
                                  femu_value_t *out_fields_map,
                                  bool *out_oom,
                                  const femu_slice_t *wanted,
                                  size_t wanted_count, bool borrow) {
  if (out_oom != NULL) *out_oom = false;
  if (out_name != NULL) *out_name = femu_slice_from_bytes(NULL, 0U);
  memset(out_fields_map, 0, sizeof(*out_fields_map));
  out_fields_map->kind = FEMU_VAL_MAP;
  uint32_t lim = 0U;
  if (!femu_tail_pb_doc_limit_u32(pb_buf.len, &lim)) return false;

  /* Borrow only when the caller consumes every slice within the immutable read snapshot. */
  if (wanted && !wanted_count) return true;
  femu_slice_t owned_pb = borrow ? pb_buf : femu_svc_arena_dup(arena, pb_buf);
  if (pb_buf.len > 0U && owned_pb.ptr == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  uint32_t pos = 0U;
  size_t entry_cnt = 0U;
  fs_raw_hit_t hits[8];
  bool fast = fs_select_entries(owned_pb, entry_field_no, parse_doc_name, wanted, wanted_count, hits, &entry_cnt);
  while (!fast && pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wtype = 0U;
    if (femu_pb_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &fno, &wtype, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t member = femu_svc_doc_member(fno, wtype, entry_field_no, parse_doc_name);
    if (member == 1U) {
      uint32_t pf = 0U, pl = 0U;
      size_t nm_len = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !femu_tail_pb_delim_span(pf, pl, lim, &nm_len)) {
        return false;
      }
      femu_slice_t nm = femu_slice_from_bytes(owned_pb.ptr + pf, nm_len);
      if (nm.len > 0U && !femu_utf8_validate(nm.ptr, nm.len)) return false;
      if (out_name != NULL) *out_name = nm;
      pos = pl;
    } else if (member == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      entry_cnt++;
      pos = pl;
    } else {
      uint32_t snext = 0U;
      if (femu_pb_skip((uint8_t *)(uintptr_t)owned_pb.ptr, lim, wtype, pos, lim, &snext) != 0U) {
        return false;
      }
      pos = snext;
    }
  }

  /* FPB2 map keys are unique. The insertion check below also bounds malformed stored rows. */
  if (wanted && wanted_count < entry_cnt) entry_cnt = wanted_count;
  uint32_t plan = femu_svc_collection_plan(entry_cnt, true, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
  if (plan == 0U) return true;
  if (plan == 2U) {
    if (out_oom) *out_oom = true;
    return false;
  }

  femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, entry_cnt * sizeof(femu_map_entry_t));
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, entry_cnt * sizeof(femu_value_t));
  if (ents == NULL || vs == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  size_t actual_cnt = 0U;
  bool strictly_sorted = true;
  pos = 0U;
  while (fast ? actual_cnt < entry_cnt : pos < lim) {
    femu_slice_t kslice = femu_slice_from_bytes((const uint8_t *)"", 0U);
    femu_slice_t vslice = kslice;
    if (fast) {
      kslice = hits[actual_cnt].key;
      vslice = hits[actual_cnt].value;
    } else {
      uint32_t fno = 0U, next = 0U;
      uint8_t wtype = 0U;
      (void)femu_pb_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &fno, &wtype, &next);
      pos = next;
      if (femu_svc_doc_member(fno, wtype, entry_field_no, parse_doc_name) != 2U) {
        uint32_t snext = 0U;
        (void)femu_pb_skip((uint8_t *)(uintptr_t)owned_pb.ptr, lim, wtype, pos, lim, &snext);
        pos = snext;
        continue;
      }
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl);
      pos = pl;
      bool has_val = false;
      uint32_t ep = pf;
      while (ep < pl) {
        uint32_t ef = 0U, en = 0U;
        uint8_t ew = 0U;
        if (femu_pb_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &ef, &ew, &en) != 0U) {
          return false;
        }
        ep = en;
        uint32_t member = femu_svc_map_member(ef, ew);
        if (member == 1U) {
          uint32_t kpf = 0U, kpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &kpf, &kpl) != 0U) {
            return false;
          }
          kslice = femu_slice_from_bytes(owned_pb.ptr + kpf, (size_t)(kpl - kpf));
          ep = kpl;
        } else if (member == 2U) {
          uint32_t vpf = 0U, vpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &vpf, &vpl) != 0U) {
            return false;
          }
          vslice = femu_slice_from_bytes(owned_pb.ptr + vpf, (size_t)(vpl - vpf));
          has_val = true;
          ep = vpl;
        } else {
          uint32_t esn = 0U;
          if (femu_pb_skip((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ew, ep, pl, &esn) != 0U) {
            return false;
          }
          ep = esn;
        }
      }

      if (!has_val || (parse_doc_name && femu_firestore_validate_field_name(kslice, false) != FEMU_PATH_OK)) {
        return false;
      }
      if (wanted) {
        size_t i = 0U;
        while (i < wanted_count && !femu_slice_eq(wanted[i], kslice)) i++;
        if (i == wanted_count) continue;
      }
    }
    /* Preserve decode errors (including OOM) before rejecting an excess duplicate. */
    femu_value_t decoded;
    if (!fs_decode_entry_value(vslice, parse_doc_name, arena, &decoded, out_oom) || actual_cnt >= entry_cnt) return false;
    /* Collect entries in O(1); track key-only strict ascending order so pre-sorted stored docs skip qsort/dedup. */
    if (!fast && strictly_sorted && actual_cnt > 0U &&
        femu_tail_cmp_key_sign(femu_svc_key_order(ents[actual_cnt - 1U].key.ptr, ents[actual_cnt - 1U].key.len,
                                                  kslice.ptr, kslice.len)) >= 0) {
      strictly_sorted = false;
    }
    vs[actual_cnt] = decoded;
    ents[actual_cnt].key = kslice;
    ents[actual_cnt].value = &vs[actual_cnt];
    actual_cnt++;
  }

  if (actual_cnt > 1U && !strictly_sorted) {
    qsort(ents, actual_cnt, sizeof(femu_map_entry_t), cmp_map_entry_key_stable);
    size_t write = 0U;
    for (size_t i = 0U; i < actual_cnt; i++) {
      if (i + 1U < actual_cnt &&
          femu_svc_name_matches(ents[i].key.ptr, ents[i].key.len, ents[i + 1U].key.ptr, ents[i + 1U].key.len)) {
        continue;
      }
      ents[write++] = ents[i];
    }
    actual_cnt = write;
  }
  out_fields_map->u.map_val.entries = ents;
  out_fields_map->u.map_val.count = actual_cnt;
  return true;
}

bool femu_fs_pb_to_doc_fields(femu_slice_t doc_pb,
                              femu_arena_t *arena,
                              femu_slice_t *out_name,
                              femu_value_t *out_fields_map) {
  return decode_pb_doc_entries(doc_pb, 2U, true, arena, out_name, out_fields_map, NULL, NULL, 0U, false);
}

/* --- Stored Document Load / Save + Security Rules Bridge --- */

static bool decode_stored_doc_bytes_ex(femu_slice_t doc_name,
                                       femu_slice_t raw,
                                       femu_arena_t *arena,
                                       femu_fs_doc_t *out_doc,
                                       bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  memset(out_doc, 0, sizeof(*out_doc));
  uint32_t format = femu_svc_document_format(raw.ptr, raw.len);
  if (format != 0U) {
    out_doc->name = femu_svc_arena_dup(arena, doc_name);
    if (doc_name.len > 0U && out_doc->name.ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    femu_svc_read_stamp(raw.ptr, 4U, (uint8_t *)&out_doc->create_time.seconds, (uint8_t *)&out_doc->create_time.nanos);
    femu_svc_read_stamp(raw.ptr, 16U, (uint8_t *)&out_doc->update_time.seconds, (uint8_t *)&out_doc->update_time.nanos);
    femu_slice_t pb_tail = femu_slice_from_bytes(raw.ptr + 28U, raw.len - 28U);
    if (format == 2U) {
      return decode_pb_doc_entries(pb_tail, 1U, false, arena, NULL, &out_doc->fields_map, out_oom, NULL, 0U, false);
    }
    femu_slice_t pb_body = femu_svc_arena_dup(arena, pb_tail);
    if (pb_tail.len > 0U && pb_body.ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    femu_codec_err_t cerr = fs_decode_pb_value(pb_body, arena, &out_doc->fields_map);
    if (cerr != FEMU_CODEC_OK || out_doc->fields_map.kind != FEMU_VAL_MAP) {
      if (cerr == FEMU_CODEC_ERR_OOM && out_oom != NULL) *out_oom = true;
      return false;
    }
    return true;
  }

  femu_json_val_t jdoc;
  femu_json_err_t jerr = femu_json_parse(raw, arena, &jdoc);
  if (jerr != FEMU_JSON_OK || jdoc.kind != FEMU_JSON_OBJECT) {
    if (jerr == FEMU_JSON_ERR_OOM && out_oom != NULL) *out_oom = true;
    return false;
  }
  out_doc->name = femu_svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && out_doc->name.ptr == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  const femu_json_val_t *jn = femu_json_object_get(&jdoc, femu_slice_from_cstr("name"));
  const femu_json_val_t *jf = femu_json_object_get(&jdoc, femu_slice_from_cstr("fields"));
  const femu_json_val_t *jct = femu_json_object_get(&jdoc, femu_slice_from_cstr("createTime"));
  const femu_json_val_t *jut = femu_json_object_get(&jdoc, femu_slice_from_cstr("updateTime"));

  uint32_t shape = femu_svc_document_shape(jn ? jn->kind : 0U, jut ? jut->kind : 0U, jf ? jf->kind : 0U,
                                             jf && jf->kind == FEMU_JSON_OBJECT ? jf->u.object_val.count : 0U);
  if (shape != 0U) {
    femu_i128_t c_inst = femu_i128_zero(), u_inst = femu_i128_zero();
    if (jct != NULL && jct->kind == FEMU_JSON_STRING) {
      (void)femu_parse_rfc3339(jct->u.str_val, &c_inst, NULL);
    }
    (void)femu_parse_rfc3339(jut->u.str_val, &u_inst, NULL);
    out_doc->create_time = femu_services_i128_to_ts(c_inst);
    out_doc->update_time = femu_services_i128_to_ts(u_inst);
    out_doc->fields_map.kind = FEMU_VAL_MAP;
    if (shape == 2U) {
      size_t cnt = jf->u.object_val.count;
      if (femu_svc_collection_plan(cnt, true, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t)) == 2U) {
        if (out_oom) *out_oom = true;
        return false;
      }
      femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (ents == NULL || vs == NULL) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        if (!json_to_value_depth(jf->u.object_val.members[i].value, arena, 0U, &vs[i], out_oom, false)) {
          return false;
        }
        ents[i].key = femu_svc_arena_dup(arena, jf->u.object_val.members[i].key);
        if (ents[i].key.ptr == NULL) {
          if (out_oom != NULL) *out_oom = true;
          return false;
        }
        ents[i].value = &vs[i];
      }
      out_doc->fields_map.u.map_val.entries = ents;
      out_doc->fields_map.u.map_val.count = cnt;
    }
    return true;
  }

  /* Legacy M3 raw JSON object compatibility (`PUT` with `{"score":1000000}`) */
  return plain_json_to_fs_value_ex(&jdoc, arena, &out_doc->fields_map, out_oom);
}

static bool load_stored_doc(const femu_cow_btree_t *store,
                            femu_slice_t doc_name,
                            femu_arena_t *arena,
                            bool *out_exists,
                            femu_fs_doc_t *out_doc) {
  *out_exists = false;
  femu_slice_t raw;
  bool found = femu_btree_get(store, doc_name, &raw);
  bool decoded = found && decode_stored_doc_bytes_ex(doc_name, raw, arena, out_doc, NULL);
  return femu_svc_load_outcome(found, decoded, out_exists);
}

/* Stored-value rules of the reference (`store.rs` validate_value): no array directly inside an
 * array, timestamps within the representable years, strings and bytes within the value limit. */
static bool validate_value_write_in(bool enterprise, const femu_value_t *v, uint32_t depth, bool inside_array) {
  uint32_t mode = femu_svc_write_mode(v != NULL, v ? v->kind : 0U, depth, inside_array);
  if (mode == 0U) return false;
  if (mode == 2U) {
    _Static_assert(FEMU_MAX_VECTOR_DIMENSIONS == 2048U, "Vector dimension limit changed");
    uint32_t issue = femu_tail_write_vector_issue_kind(
        femu_svc_vector_fault(femu_firestore_validate_vector_write(v) == FEMU_CODEC_OK, v->u.vector_val.count));
    if (!issue) return true;
    s_fs_map_detail = issue == 1U ? "Cannot have a zero length vector."
                    : issue == 2U ? "Vectors must be at most 2048 dimensions."
                                  : "Vector cannot contain NaN values.";
    return false;
  }
  if (mode == 3U) return femu_fs_timestamp_seconds_ok(v->u.timestamp_val.seconds);
  if (mode == 4U) return femu_fs_value_bytes_ok(v->u.slice_val.len, enterprise);
  if (mode == 5U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (!validate_value_write_in(enterprise, &v->u.array_val.items[i], depth + 1U, true)) return false;
    }
    return true;
  }
  if (mode == 6U) {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (femu_firestore_validate_field_name(v->u.map_val.entries[i].key, false) != FEMU_PATH_OK) {
        return false;
      }
      if (!validate_value_write_in(enterprise, v->u.map_val.entries[i].value, depth + 1U, false)) return false;
    }
    return true;
  }
  return true;
}

/* Size charged for a document name: each segment after the namespace costs its bytes plus one,
 * plus 16. The namespace is consumed in order (`projects/`, `/databases/`, `/documents/`), since
 * a project or database id may itself be `documents`; a name without that shape is charged
 * whole (reference `size.rs` reference_size). */
uint64_t femu_fs_document_name_size(femu_slice_t name) {
  size_t database;
  size_t start = femu_svc_document_start(name.ptr, name.len, &database);
  (void)femu_tail_doc_name_charge_bounds(start, name.len);
  return femu_fs_name_charge(name.ptr, name.len, start);
}

static uint64_t fs_value_size(const femu_value_t *v, uint32_t depth) {
  if (!v) return 0U;
  uint32_t mode = femu_svc_charge_mode(v->kind, depth);
  if (!mode) return 0U;
  if (mode == 1U) {
    uint64_t slice_len = (v->kind == FEMU_VAL_STRING || v->kind == FEMU_VAL_BYTES) ? v->u.slice_val.len : 0U;
    uint64_t vec_cnt = v->kind == FEMU_VAL_VECTOR ? v->u.vector_val.count : 0U;
    uint64_t length = femu_tail_scalar_charge_length(v->kind, slice_len, vec_cnt);
    return femu_svc_scalar_size(v->kind, length);
  }
  if (mode == 2U) return femu_fs_document_name_size(v->u.slice_val);
  uint64_t size = 0U;
  if (mode == 3U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      size = femu_svc_add_charge(size, fs_value_size(&v->u.array_val.items[i], depth + 1U));
    }
  } else {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      const femu_map_entry_t *entry = &v->u.map_val.entries[i];
      size = femu_svc_entry_charge(size, entry->key.len, fs_value_size(entry->value, depth + 1U), true);
    }
  }
  return size;
}

uint64_t femu_fs_field_value_size(const femu_value_t *value) { return fs_value_size(value, 0U); }


static bool validate_fields_map_write(const femu_value_t *fields_map, bool enterprise) {
  if (!femu_svc_document_fields(fields_map != NULL, fields_map ? fields_map->kind : 0U)) return false;
  for (size_t i = 0U; i < fields_map->u.map_val.count; i++) {
    if (femu_firestore_validate_field_name(fields_map->u.map_val.entries[i].key, false) != FEMU_PATH_OK) {
      return false;
    }
    if (!validate_value_write_in(enterprise, fields_map->u.map_val.entries[i].value, 0U, false)) {
      return false;
    }
  }
  return true;
}

static bool save_stored_doc(femu_cow_btree_t *store,
                            const femu_fs_doc_t *doc,
                            femu_arena_t *arena, bool enterprise) {
  if (!validate_fields_map_write(&doc->fields_map, enterprise)) {
    return false;
  }
  svc_buf_t b;
  sbuf_init(&b, arena, 128U);
  uint8_t header[28] = {0};
  femu_tail_pb_stored_magic(header);
  femu_svc_write_stamp(header, 4U, (const uint8_t *)&doc->create_time.seconds, (const uint8_t *)&doc->create_time.nanos);
  femu_svc_write_stamp(header, 16U, (const uint8_t *)&doc->update_time.seconds, (const uint8_t *)&doc->update_time.nanos);
  if (!sbuf_put(&b, header, sizeof(header))) {
    sbuf_free(&b);
    return false;
  }
  for (size_t i = 0U;; i++) {
    uint32_t tag = femu_svc_doc_tag(true, i, doc->fields_map.u.map_val.count);
    if (!tag) break;
    if (!encode_pb_map_entry_mode(&b,
                             doc->fields_map.u.map_val.entries[i].key,
                             doc->fields_map.u.map_val.entries[i].value,
                             tag,
                             0U, false)) {
      sbuf_free(&b);
      return false;
    }
  }
  femu_slice_t bin;
  if (!sbuf_finish_arena(&b, &bin)) return false;
  return femu_btree_upsert(store, doc->name, bin, NULL) == FEMU_STORE_OK;
}

/* Shared multi-operation `RULES-DOC-ACCESS-MULTI-TOTAL` (`20`) deduplicated path tracker (`rules.rs:133`) */
typedef struct {
  femu_slice_t seen_paths[FEMU_CEL_DOC_READS_MULTI + 1U];
  size_t seen_count;
  bool exceeded;
} svc_read_budget_t;

typedef struct {
  femu_services_t *svc;
  femu_slice_t project_id;
  const femu_cow_btree_t *before_tree; /* Optional snapshot tree for transactional `get` */
  const femu_cow_btree_t *after_tree;  /* Optional staged post-commit tree for `getAfter` */
  svc_read_budget_t *multi_budget;     /* Optional shared 20-document budget across `:commit` / `:batchGet` / query */
} svc_rules_lookup_ctx_t;

_Static_assert(FEMU_CEL_DOC_READS_MULTI == 20U && FEMU_CEL_MAX_PATH_SEGS == 256U, "CEL path and read budgets changed");
_Static_assert(FEMU_CEL_METHOD_GET == 0 && FEMU_CEL_METHOD_LIST == 1 && FEMU_CEL_METHOD_CREATE == 2 &&
               FEMU_CEL_METHOD_UPDATE == 3 && FEMU_CEL_METHOD_DELETE == 4, "CEL method order changed");

static bool svc_doc_lookup_cb(void *user_ctx,
                              femu_slice_t canonical_path,
                              bool after_write,
                              femu_arena_t *arena,
                              bool *out_exists,
                              femu_cel_val_t *out_doc_map) {
  svc_rules_lookup_ctx_t *ctx = (svc_rules_lookup_ctx_t *)user_ctx;
  /* `canonical_path` = `"/databases/{db}/documents/{rel...}"` -> prepend `"projects/{proj}"` */
  if (canonical_path.len < 2U || canonical_path.ptr[0] != '/') {
    *out_exists = false;
    return true;
  }
  size_t full_len = (size_t)femu_svc_timeline_bytes(9U, ctx->project_id.len, canonical_path.len, SIZE_MAX);
  if (!full_len) return false;
  uint8_t *full = (uint8_t *)femu_arena_alloc(arena, full_len);
  if (full == NULL) return false;
  femu_svc_lookup_name(full, ctx->project_id.ptr, ctx->project_id.len, canonical_path.ptr, canonical_path.len);

  femu_slice_t doc_name = femu_slice_from_bytes(full, full_len);
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK) {
    *out_exists = false;
    return true;
  }

  /* Record distinct document accesses in shared multi-operation budget (`RULES-DOC-ACCESS-MULTI-TOTAL = 20`) */
  if (ctx->multi_budget != NULL) {
    bool already_seen = false;
    for (size_t i = 0U; i < ctx->multi_budget->seen_count; i++) {
      femu_slice_t previous = ctx->multi_budget->seen_paths[i];
      if (femu_svc_name_matches(doc_name.ptr, doc_name.len, previous.ptr, previous.len)) {
        already_seen = true;
        break;
      }
    }
    size_t next;
    uint32_t step = femu_svc_read_step(already_seen, ctx->multi_budget->seen_count, &next);
    if (step == 2U) {
      ctx->multi_budget->exceeded = true;
      return false; /* Triggers HARD_ERR and then PERMISSION_DENIED. */
    }
    if (step == 1U) {
      ctx->multi_budget->seen_paths[ctx->multi_budget->seen_count] = doc_name;
      ctx->multi_budget->seen_count = next;
    }
  }

  uint32_t source = femu_svc_lookup_tree(after_write, ctx->after_tree != NULL, ctx->before_tree != NULL);
  const femu_cow_btree_t *tree = source == 2U ? ctx->after_tree : source == 1U ? ctx->before_tree : ctx->svc->firestore_store;
  femu_fs_doc_t fdoc;
  bool exists = false;
  if (!load_stored_doc(tree, doc_name, arena, &exists, &fdoc)) return false;
  if (!exists) {
    *out_exists = false;
    return true;
  }
  *out_exists = true;
  return femu_cel_make_firestore_resource(
      vw.database_id, vw.relative_path, &fdoc.fields_map, arena, out_doc_map);
}

/* --- `request.query` of a Firestore `list` (`rules.rs:2078` `query_value`) --- */

#include "femu_fs_segment.h"

/* Canonical dotted form of a field path (`field_path.rs:326` `canonical`): a simple segment
 * (`[A-Za-z_][A-Za-z0-9_]*`) is written plain, any other in backticks with a backslash before
 * each backtick and backslash. */
static bool canonical_field_path(femu_slice_t fp, femu_arena_t *arena, femu_slice_t *out) {
  size_t cap = (size_t)femu_svc_path_capacity(fp.len, SIZE_MAX);
  if (!cap) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, cap);
  uint8_t *seg = (uint8_t *)femu_arena_alloc(arena, fp.len + 1U);
  if (buf == NULL || seg == NULL) return false;
  size_t o = 0U;
  size_t i = 0U;
  while (i < fp.len) {
    bool first = i == 0U;
    femu_slice_t part;
    size_t lo, hi;
    size_t next = femu_svc_canonical_step(fp.ptr, fp.len, i, &lo, &hi);
    if (lo != i) part = femu_slice_from_bytes(seg, femu_fs_fp_unescape(fp.ptr, lo, hi, seg));
    else part = femu_slice_from_bytes(fp.ptr + lo, hi - lo);
    i = next;
    if (!first) buf[o++] = '.';
    bool plain = part.len && femu_fs_fp_ident_end(part.ptr, part.len, 0U) == part.len;
    o = fs_prop_put_segment(buf, cap, o, part.ptr, part.len, plain);
  }
  *out = femu_slice_from_bytes(buf, o);
  return true;
}

/* Build the nine-key `request.query` map of a `list`. `orderBy` holds the explicit clauses
 * only (the implied order of an inequality field and of `__name__` is not part of it), as a
 * map from the canonical field path to "ASC" / "DESC"; a repeated field keeps its last
 * direction. Entries are in key order, as the reference's `BTreeMap` iterates. */
static bool build_request_query_value(femu_slice_t database_id,
                                      const femu_structured_query_t *query,
                                      femu_arena_t *arena,
                                      femu_cel_val_t *out) {
  enum { RQ_KEYS = 9 };
  femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, RQ_KEYS * sizeof(femu_cel_kv_t));
  femu_cel_val_t *vals = (femu_cel_val_t *)femu_arena_alloc(arena, RQ_KEYS * sizeof(femu_cel_val_t));
  size_t ocap = femu_svc_order_slots(query->order_count, SIZE_MAX / sizeof(femu_cel_kv_t), SIZE_MAX / sizeof(femu_cel_val_t));
  if (!ocap) return false;
  femu_cel_kv_t *o_ents = (femu_cel_kv_t *)femu_arena_alloc(arena, ocap * sizeof(femu_cel_kv_t));
  femu_cel_val_t *o_vals = (femu_cel_val_t *)femu_arena_alloc(arena, ocap * sizeof(femu_cel_val_t));
  if (ents == NULL || vals == NULL || o_ents == NULL || o_vals == NULL) return false;
  memset(vals, 0, RQ_KEYS * sizeof(femu_cel_val_t));
  memset(o_vals, 0, ocap * sizeof(femu_cel_val_t));

  size_t ocnt = 0U;
  for (size_t i = 0U; i < query->order_count; i++) {
    femu_slice_t key;
    if (!canonical_field_path(query->order_by[i].field_path, arena, &key)) return false;
    size_t pos = 0U;
    uint32_t action;
    do {
      int comparison = pos < ocnt ? femu_svc_key_order(o_ents[pos].key.ptr, o_ents[pos].key.len, key.ptr, key.len) : 0;
      action = femu_svc_order_action(pos, ocnt, comparison);
      if (action == 0U) pos++;
    } while (action == 0U);
    femu_cel_val_t *dir;
    if (action == 1U) {
      dir = &o_vals[(size_t)(o_ents[pos].val - o_vals)];
    } else {
      for (size_t k = ocnt; k > pos; k--) o_ents[k] = o_ents[k - 1U];
      dir = &o_vals[ocnt++];
      o_ents[pos].key = key;
      o_ents[pos].val = dir;
    }
    dir->kind = FEMU_CEL_VAL_STRING;
    dir->u.slice_v = femu_slice_from_cstr(query->order_by[i].descending ? "DESC" : "ASC");
  }

  size_t n = 0U;
  vals[n].kind = FEMU_CEL_VAL_BOOL;
  vals[n].u.bool_v = query->all_descendants;
  ents[n].key = femu_slice_from_cstr("allDescendants");
  n++;
  vals[n].kind = FEMU_CEL_VAL_BOOL;
  vals[n].u.bool_v = false;
  ents[n].key = femu_slice_from_cstr("distinct");
  n++;
  vals[n].kind = FEMU_CEL_VAL_MAP;
  ents[n].key = femu_slice_from_cstr("groupBy");
  n++;
  vals[n].kind = FEMU_CEL_VAL_STRING;
  vals[n].u.slice_v = query->collection_id;
  ents[n].key = femu_slice_from_cstr("kind");
  n++;
  if (query->has_limit) {
    vals[n].kind = FEMU_CEL_VAL_INT;
    vals[n].u.int_v = (int64_t)query->limit;
  } else {
    vals[n].kind = FEMU_CEL_VAL_NULL;
  }
  ents[n].key = femu_slice_from_cstr("limit");
  n++;
  vals[n].kind = FEMU_CEL_VAL_INT;
  vals[n].u.int_v = (int64_t)query->offset;
  ents[n].key = femu_slice_from_cstr("offset");
  n++;
  vals[n].kind = FEMU_CEL_VAL_MAP;
  // tmt:ignore[comparison-boundary] an empty map's entry pointer is never read
  vals[n].u.map_v.entries = ocnt > 0U ? o_ents : NULL;
  vals[n].u.map_v.count = ocnt;
  ents[n].key = femu_slice_from_cstr("orderBy");
  n++;
  /* `parent`: null at the root, else the parent document's path. */
  vals[n].kind = FEMU_CEL_VAL_NULL;
  // tmt:ignore[integer-threshold] a parent document path is at least three bytes (a/b)
  if (query->parent_doc.len > 0U) {
    size_t parts = femu_svc_document_segments(query->parent_doc.ptr, 1U, query->parent_doc.len);
    size_t pcap = femu_svc_parent_slots(parts, query->parent_doc.ptr[0] == '/', SIZE_MAX / sizeof(femu_slice_t));
    if (!pcap) return false;
    femu_slice_t *psegs = (femu_slice_t *)femu_arena_alloc(arena, pcap * sizeof(femu_slice_t));
    if (psegs == NULL) return false;
    size_t pc = 0U;
    psegs[pc++] = femu_slice_from_cstr("databases");
    psegs[pc++] = database_id;
    psegs[pc++] = femu_slice_from_cstr("documents");
    size_t p = 0U;
    while (p < query->parent_doc.len) {
      size_t st = p;
      p = femu_svc_find(query->parent_doc.ptr, p, query->parent_doc.len, '/');
      if (p > st) psegs[pc++] = femu_slice_from_bytes(query->parent_doc.ptr + st, p - st);
      p = femu_svc_component_next(query->parent_doc.ptr, p, query->parent_doc.len);
    }
    vals[n].kind = FEMU_CEL_VAL_PATH;
    vals[n].u.path_v.segs = psegs;
    vals[n].u.path_v.count = pc;
  }
  ents[n].key = femu_slice_from_cstr("parent");
  n++;
  vals[n].kind = FEMU_CEL_VAL_BOOL;
  vals[n].u.bool_v = false;
  ents[n].key = femu_slice_from_cstr("selectOnlyKeys");
  n++;
  // tmt:ignore[comparison-boundary,comparison-margin] one more step only writes past the nine entries, which nothing reads
  for (size_t i = 0U; i < n; i++) ents[i].val = &vals[i];

  memset(out, 0, sizeof(*out));
  out->kind = FEMU_CEL_VAL_MAP;
  out->u.map_v.entries = ents;
  out->u.map_v.count = n;
  return true;
}

/* Records production's text for the error `err` the request is about to be answered with, under the strict
 * profile (the emulator profile keeps its generic texts), and returns `err`. `detail` is NUL-terminated, static
 * or in the request's arena. */
/* Production's text for a transaction that is over (reference `store.rs` `TRANSACTION_NO_LONGER_VALID`). */
static const char kFsTxGone[] = "The referenced transaction has expired or is no longer valid.";
static const char kFsCountNegative[] = "The `up_to` value in a COUNT aggregation must be greater than or equal to zero.";

static femu_svc_err_t fs_record_error(femu_services_t *svc, femu_svc_err_t err, const char *detail) {
  svc->fs_err_detail = detail;
  svc->fs_err_detail_code = err;
  return err;
}

static femu_svc_err_t fs_fail(femu_services_t *svc, femu_svc_err_t err, const char *detail) {
  uint32_t mode = femu_tail_error_detail_mode((uint32_t)svc->profile.kind, (uint32_t)FEMU_PROFILE_STRICT, detail != NULL);
  return mode != 0U ? fs_record_error(svc, err, detail) : err;
}

/* `snprintf` into the arena; NULL when out of memory (the reply then uses the generic text). */
/* A decode refusal's text (reference `decode.rs` `DecodeError::Refused`, `query_messages.rs`): the query parsers have
 * no service at hand, so they leave it here and `fs_err_text` answers it, under the strict profile, for an
 * INVALID_ARGUMENT that has no detail of its own. Each request starts without one (the services run on one thread). */
static _Thread_local const char *s_fs_decode_detail;
/* Borrowed only until the REST error is rendered. The next dispatch clears it before any route can fail. */
static _Thread_local femu_slice_t s_fs_refused_name;
static const char kFsNegativeOffset[] = "offset is negative";
static const char kFsNegativeLimit[] = "limit is negative";

/* A message in the arena, with a NUL of a quoted name made visible (the replies take it as a C string); NULL when out of
 * memory (the reply then uses the generic text). */
static const char *fs_fmt(femu_arena_t *arena, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  femu_slice_t out = femu_format(arena, true, fmt, ap);
  va_end(ap);
  return (const char *)out.ptr;
}


/* Production's text for a document name the parser refused, or NULL where none is known (reference adapter-grpc
 * `decode.rs` `observed_document_path_error` over core-firestore `path.rs` `DocumentPath::parse` and core-types
 * `ids.rs` `validate_path_segment`). The first fault decides, in the reference's order: an odd number of segments;
 * then each segment in turn (empty, over 1500 bytes, a control character, `.` or `..`, `__.*__`), with a segment-specific fallback on REST; then more than 100 collections; then a name charged more than 6144 bytes. A name longer than
 * 8192 bytes is not quoted back. */
static const char *fs_doc_name_refusal(femu_arena_t *arena, femu_slice_t name, bool rest) {
  _Static_assert(FEMU_PATH_OK == 0 && FEMU_PATH_ERR_DOT_RESERVED == 6 && FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED == 7,
                 "Document segment diagnostics changed");
  _Static_assert(FEMU_MAX_SUBCOLLECTION_DEPTH == 100U && FEMU_MAX_DOCUMENT_NAME_BYTES == 6144U,
                 "Document name limits changed");
  if (name.ptr == NULL) return NULL;
  size_t after_db;
  size_t start = femu_svc_document_start(name.ptr, name.len, &after_db);
  size_t slash = rest && after_db ? femu_svc_find(name.ptr, after_db, name.len, '/') : name.len;
  if (!femu_svc_doc_parent(rest, start, slash)) {
    uint32_t message = femu_svc_parent_message(name.ptr, name.len, slash, rest, femu_fs_document_name_quotable(name.len));
    if (message == 0U) return NULL;
    const char *suffix = message == 2U ? " is not a document name" : "";
    return fs_fmt(arena, "invalid parent: %.*s%s", (int)name.len, (const char *)name.ptr, suffix);
  }
  /* Reuse the diagnosis already rendered by the shared path decoder after checking the parent. */
  bool earlier = rest && s_fs_decode_detail != NULL;
  bool quotable = femu_fs_document_name_quotable(name.len);
  size_t segments = earlier || start == name.len ? 0U : femu_svc_document_segments(name.ptr, start, name.len);
  uint32_t message = femu_svc_document_message(rest, earlier, start == name.len, segments, quotable);
  if (message == 1U) return s_fs_decode_detail;
  if (message == 2U) return "invalid parent: path is empty";
  if (message == 5U) return NULL;
  int name_len = (int)name.len;
  if (message == 3U) return fs_fmt(arena, "Document name \"%.*s\" lacks \"/\" at index %zu.", name_len, (const char *)name.ptr, name.len);
  if (message == 4U) return fs_fmt(arena, "invalid parent: document path has %zu segments; expected an even number", segments);
  size_t seg_start = start;
  size_t index = 0U;
  for (;;) {
    size_t i = femu_svc_find(name.ptr, seg_start, name.len, '/');
    femu_slice_t seg = femu_slice_from_bytes(name.ptr + seg_start, i - seg_start);
    bool collection = femu_fs_document_segment_is_collection(index);
    if (femu_tail_doc_name_coll_too_long(collection, seg.len, FEMU_MAX_ID_UTF8_BYTES))
      return "The key path element kind is longer than 1500 bytes.";
    femu_path_err_t validation = femu_firestore_validate_id(seg);
    uint64_t key;
    if (!collection && validation == FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED && femu_ok_numeric_id(seg.ptr, seg.len, &key))
      validation = FEMU_PATH_OK;
    uint32_t fault = femu_svc_segment_fault(collection, quotable, rest, validation);
    if (fault == 1U) {
      return fs_fmt(arena, "Document name \"%.*s\" contains a collection id \"%.*s\" at index %zu.", name_len,
                    (const char *)name.ptr, (int)seg.len, (const char *)seg.ptr, seg_start);
    }
    if (fault == 2U) {
      return fs_fmt(arena, "Collection id \"%.*s\" is invalid because it is reserved.", (int)seg.len,
                    (const char *)seg.ptr);
    }
    if (fault == 4U) return NULL;
    if (fault == 3U) {
      char diagnostic[128];
      const char *problem = femu_fs_identifier_problem(seg, diagnostic);
      return fs_fmt(arena, "invalid parent: segment %zu: %s", index, problem);
    }
    size_t next_start = seg_start, next_index = index;
    if (!femu_tail_doc_name_seg_advance(i, name.len, index, SIZE_MAX, &next_start, &next_index)) break;
    seg_start = next_start;
    index = next_index;
  }
  uint32_t limit = femu_svc_name_limit(segments, name.len - start);
  if (limit == 1U) return "Key path is too long. Cannot exceed 100 elements.";
  if (limit == 2U) return "The document name is longer than 6144 bytes.";
  return NULL;
}

/* --- Production's wording for a stored value over a limit (strict profile) --- */

/* A property path while a document is walked: the names from the top-level property down, and their bytes joined by
 * dots (reference `store.rs` `PropertyPath`). */
typedef struct fs_prop_path {
  const struct fs_prop_path *parent;
  femu_slice_t name;
  size_t bytes;
  femu_slice_t top; /* The original property name survives descent through maps and arrays. */
} fs_prop_path_t;

/* The dotted canonical form of `path`, as far as `cap` bytes hold it. */
static size_t fs_prop_format(const fs_prop_path_t *path, char *out, size_t cap, bool quoted) {
  const fs_prop_path_t *chain[FEMU_MAX_NESTING_DEPTH + 4U];
  size_t depth = 0U;
  for (const fs_prop_path_t *at = path; at != NULL; at = at->parent) {
    size_t next_depth = depth;
    if (!femu_tail_prop_chain_push(depth, sizeof(chain) / sizeof(chain[0]), &next_depth)) break;
    chain[depth] = at;
    depth = next_depth;
  }
  size_t n = 0U;
  for (size_t i = depth; i > 0U; i--) {
    uint32_t sep = femu_tail_prop_sep_action(i, depth, n, cap);
    if (sep == 2U) return n;
    if (sep == 1U) out[n++] = '.';
    femu_slice_t name = chain[i - 1U]->name;
    if (quoted) {
      bool plain = name.len && femu_fs_fp_ident_end(name.ptr, name.len, 0U) == name.len;
      n = fs_prop_put_segment((uint8_t *)out, cap, n, name.ptr, name.len, plain);
      if (n == cap) return n;
    } else {
      size_t take = femu_svc_property_room(n, cap, name.len);
      if (take) memcpy(out + n, name.ptr, take);
      size_t next_n = n;
      bool truncated = femu_tail_prop_copy_advance(n, cap, take, name.len, &next_n);
      n = next_n;
      if (truncated) return n;
    }
  }
  return n;
}

static const char *fs_invalid_nested_entity(femu_arena_t *arena, const fs_prop_path_t *path) {
  femu_slice_t top = path->top;
  return fs_fmt(arena, "Property %.*s contains an invalid nested entity.", (int)top.len, (const char *)top.ptr);
}

/* Production's text for the first fault of a value (reference `store.rs` `validate_value`, with
 * `field_value_too_long` and `invalid_nested_entity`), or NULL: a string or bytes payload over the value limit, an
 * empty or over-long map key, and a key over 1,494 bytes of a map an array holds. A map is read in key order. */
static const char *fs_value_refusal(femu_arena_t *arena, bool enterprise, const femu_value_t *v, bool production, bool inside_array, const fs_prop_path_t *path,
                                    uint32_t depth, bool *over_limit) {
  size_t bytes = 0U;
  size_t slice_len = (v != NULL && (v->kind == FEMU_VAL_STRING || v->kind == FEMU_VAL_BYTES)) ? v->u.slice_val.len : 0U;
  if (!femu_tail_value_refusal_precheck(v != NULL, depth, FEMU_MAX_NESTING_DEPTH, v ? v->kind : 0U, slice_len, &bytes)) return NULL;
  _Static_assert(FEMU_FS_MAX_VALUE_BYTES == 1048487U && FEMU_MAX_FIELD_NAME_BYTES == 1500U && FEMU_FS_MAX_PATH_BYTES == 1500U,
                 "Stored value or path limits changed");
  uint32_t fault = femu_svc_payload_fault(v->kind, femu_fs_value_bytes_ok(bytes, enterprise) ? 0U : bytes, path->parent != NULL, inside_array);
  if (fault == 1U || fault == 2U) *over_limit = true;
  if (fault == 3U) return "Nested arrays are not allowed";
  if (fault == 2U) return fs_invalid_nested_entity(arena, path);
  if (fault == 1U) {
    char name[2U * FEMU_MAX_FIELD_NAME_BYTES + 2U] = {0};
    size_t n = fs_prop_format(path, name, sizeof(name), true);
    return fs_fmt(arena, "The value of property \"%.*s\" is longer than %u bytes.", (int)n, name, enterprise ? FEMU_FS_MAX_DOCUMENT_BYTES_ENTERPRISE - 89U : FEMU_FS_MAX_VALUE_BYTES);
  }
  if (femu_tail_value_refusal_ts_range(v->kind, v->kind == FEMU_VAL_TIMESTAMP ? v->u.timestamp_val.seconds : 0,
                                       FEMU_FS_MIN_TIMESTAMP_SECS, FEMU_FS_MAX_TIMESTAMP_SECS))
    return kFsTimestampRange;
  uint32_t kstep = femu_tail_value_refusal_kind_step(v->kind);
  if (kstep == 1U) {
    fs_stored_value_diagnostic_t reference = {v->u.slice_val, fs_stored_reference_error(v->u.slice_val.ptr, v->u.slice_val.len), false};
    if (reference.kind == 0U) return NULL;
    const char *text = fs_stored_reference_problem(reference, arena, NULL);
    return text ? text : "Invalid argument";
  }
  if (kstep == 2U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      const char *text = fs_value_refusal(arena, enterprise, &v->u.array_val.items[i], production, true, path, depth + 1U, over_limit);
      if (text != NULL) return text;
    }
    return NULL;
  }
  if (kstep != 3U) return NULL;
  const char *first = NULL;
  bool first_limit = false;
  femu_slice_t first_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < v->u.map_val.count; i++) {
    femu_slice_t key = v->u.map_val.entries[i].key;
    if (first != NULL && !fs_key_before(key.ptr, key.len, first_key.ptr, first_key.len)) continue;
    const char *text = NULL;
    uint32_t problem = femu_svc_nested_key(key.len, production, inside_array);
    bool entry_limit = (problem == 1U && key.len != 0U) || problem == 2U;
    if (problem == 1U) {
      text = fs_invalid_nested_entity(arena, path);
    } else if (problem == 2U) {
      text = "Property array contains an invalid nested entity.";
    } else {
      fs_prop_path_t child = {path, key, femu_tail_prop_child_bytes(path->bytes, key.len, SIZE_MAX), path->top};
      text = fs_value_refusal(arena, enterprise, v->u.map_val.entries[i].value, production, false, &child, depth + 1U, &entry_limit);
    }
    if (text != NULL) {
      first = text;
      first_key = key;
      first_limit = entry_limit;
    }
  }
  *over_limit = first_limit;
  return first;
}

/* Production's text for the first path of more than 1,500 bytes a value implies by nesting (reference `store.rs`
 * `check_stored_field_paths`, `field_path.rs` `implied_path_too_long_message`: "Property " and the path, 400 bytes
 * in all), or NULL. */
static const char *fs_implied_path_refusal(femu_arena_t *arena, const femu_value_t *v, const fs_prop_path_t *path, uint32_t depth, bool production) {
  if (!v) return NULL;
  uint32_t mode = femu_svc_implied_mode(depth, path->bytes, v->kind, production);
  if (!mode) return NULL;
  if (mode == 1U) {
    enum { PATH_ROOM = 400 - 9 };
    char text[PATH_ROOM + 4] = {0};
    size_t n = fs_prop_format(path, text, sizeof(text), production);
    n = femu_svc_property_cut((const uint8_t *)text, n, PATH_ROOM);
    return fs_fmt(arena, "Property %.*s", (int)n, text);
  }
  if (mode == 2U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      const char *text = fs_implied_path_refusal(arena, &v->u.array_val.items[i], path, depth + 1U, production);
      if (text != NULL) return text;
    }
    return NULL;
  }
  const char *first = NULL;
  femu_slice_t first_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < v->u.map_val.count; i++) {
    femu_slice_t key = v->u.map_val.entries[i].key;
    if (first != NULL && !fs_key_before(key.ptr, key.len, first_key.ptr, first_key.len)) continue;
    fs_prop_path_t child = {path, key, femu_tail_prop_child_bytes(path->bytes, key.len, SIZE_MAX), path->top};
    const char *text = fs_implied_path_refusal(arena, v->u.map_val.entries[i].value, &child, depth + 1U, production);
    if (text != NULL) {
      first = text;
      first_key = key;
    }
  }
  return first;
}

/* Whether the strict profile refuses to store `fields` as the document `doc_name`, leaving production's text
 * (reference `store.rs` `validate_document`): the first faulty top-level property in name order
 * (`fs_value_refusal`), then, with `whole_document`, the document's size (adapter-grpc `local.rs`
 * `rest_limit_diagnostic`), then a path the document implies (`fs_implied_path_refusal`). The key and path bounds
 * of a map an array holds are the production scope's alone: the emulator profile is not asked. A fault without
 * known wording is left to the checks of both profiles. */
static bool fs_fields_refused(femu_services_t *svc, femu_arena_t *arena, femu_slice_t doc_name, const femu_value_t *fields,
                              bool whole_document) {
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (femu_tail_fields_refused_phase(fields != NULL, fields ? fields->kind : 0U, FEMU_VAL_MAP, production) == 0U) return false;
  bool value_limit = false;
  const char *text = NULL;
  femu_slice_t text_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < fields->u.map_val.count; i++) {
    femu_slice_t key = fields->u.map_val.entries[i].key;
    if (text != NULL && !fs_key_before(key.ptr, key.len, text_key.ptr, text_key.len)) continue;
    fs_prop_path_t root = {NULL, key, key.len, key};
    bool over_limit = false;
    const char *found = fs_value_refusal(arena, svc->profile.firestore_enterprise, fields->u.map_val.entries[i].value, production, false, &root, 0U, &over_limit);
    if (found != NULL) {
      value_limit = over_limit;
      text = found;
      text_key = key;
    }
  }
  if (production && value_limit) FEMU_TRIAGE_COUNT_IF(svc, request_limits, true);
  uint32_t phase = femu_svc_limit_phase(production, whole_document, text != NULL);
  if (phase == 2U && validate_fields_map_write(fields, svc->profile.firestore_enterprise)) {
    uint64_t doc_limit = svc->profile.firestore_enterprise
        ? (uint64_t)FEMU_FS_MAX_DOCUMENT_BYTES_ENTERPRISE
        : (uint64_t)FEMU_FS_MAX_DOCUMENT_BYTES;
    uint64_t size = 0U;
    if (femu_tail_doc_size_exceeded(femu_fs_document_name_size(doc_name), fs_value_size(fields, 0U),
                                    doc_limit, UINT64_MAX, &size)) {
      FEMU_TRIAGE_COUNT_IF(svc, request_limits, true);
      uint8_t current[32], maximum[32];
      fs_format_grouped(size, current);
      fs_format_grouped(doc_limit, maximum);
      text = fs_fmt(arena,
                    "Document '%.*s' cannot be written because its size (%s bytes) exceeds the maximum allowed size of %s bytes.",
                    (int)doc_name.len, (const char *)doc_name.ptr, (const char *)current, (const char *)maximum);
    }
  }
  if (phase != 0U && text == NULL) {
    for (size_t i = 0U; i < fields->u.map_val.count; i++) {
      femu_slice_t key = fields->u.map_val.entries[i].key;
      if (text != NULL && !fs_key_before(key.ptr, key.len, text_key.ptr, text_key.len)) continue;
      fs_prop_path_t root = {NULL, key, key.len, key};
      const char *found = fs_implied_path_refusal(arena, fields->u.map_val.entries[i].value, &root, 0U, production);
      if (found != NULL) {
        if (text == NULL && production) FEMU_TRIAGE_COUNT_IF(svc, request_limits, true);
        text = found;
        text_key = key;
      }
    }
  }
  if (text == NULL) return false;
  (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, text);
  return true;
}

/* The index accounting that follows the document's own checks (reference `store.rs` `commit`:
 * `document_index_usage_with_known_size` after `validate_document`): under the strict profile, the create charge of
 * `doc_name` holding `fields` against the indexes its database plans with at `now` (`*out_charge`), or production's
 * refusal. The emulator profile charges nothing (`*out_charge` 0). */
static femu_svc_err_t fs_index_charge(femu_services_t *svc, femu_slice_t doc_name, const femu_value_t *fields,
                                      femu_i128_t now, femu_arena_t *arena, uint64_t *out_charge) {
  *out_charge = 0U;
  femu_doc_path_view_t vw;
  uint32_t perr = svc->profile.kind == FEMU_PROFILE_STRICT
      ? (uint32_t)femu_firestore_parse_document_path(doc_name, &vw)
      : 1U;
  if (!femu_tail_charge_gate((uint32_t)svc->profile.kind, (uint32_t)FEMU_PROFILE_STRICT, perr, (uint32_t)FEMU_PATH_OK)) {
    return FEMU_SVC_OK;
  }
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, vw.project_id, vw.database_id, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  femu_fs_index_usage_t usage;
  bool oom = false;
  const char *text = femu_fs_document_index_usage(&set, doc_name, fields, arena, &usage, &oom);
  femu_svc_err_t status = femu_svc_index_status(oom, text != NULL);
  uint32_t out = femu_tail_charge_outcome((uint32_t)status, (uint32_t)FEMU_SVC_OK, (uint32_t)FEMU_SVC_ERR_INVALID_ARGUMENT);
  if (out == 1U) return fs_fail(svc, status, text);
  if (out == 2U) return status;
  *out_charge = usage.charged_bytes;
  return FEMU_SVC_OK;
}

/* `delete_transaction_check` (strict only): deleting the stored `doc_name` holding `fields` over `route`. */
static femu_svc_err_t fs_delete_charge(femu_services_t *svc, femu_slice_t doc_name, const femu_value_t *fields,
                                       femu_fs_write_route_t route, femu_i128_t now, femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  uint32_t perr = svc->profile.kind == FEMU_PROFILE_STRICT
      ? (uint32_t)femu_firestore_parse_document_path(doc_name, &vw)
      : 1U;
  if (!femu_tail_charge_gate((uint32_t)svc->profile.kind, (uint32_t)FEMU_PROFILE_STRICT, perr, (uint32_t)FEMU_PATH_OK)) {
    return FEMU_SVC_OK;
  }
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, vw.project_id, vw.database_id, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  bool oom = false;
  const char *text = femu_fs_delete_transaction_refusal(&set, doc_name, fields, route, arena, &oom);
  femu_svc_err_t status = femu_svc_index_status(oom, text != NULL);
  uint32_t out = femu_tail_charge_outcome((uint32_t)status, (uint32_t)FEMU_SVC_OK, (uint32_t)FEMU_SVC_ERR_INVALID_ARGUMENT);
  return out == 1U ? fs_fail(svc, status, text) : status;
}

/* `femu_firestore_parse_document_path` for a name a request gave: a refusal leaves production's text for it (when
 * one is known) where `fs_err_text` finds it under the strict profile. */
static femu_path_err_t fs_parse_doc_name(femu_arena_t *arena, femu_slice_t name, femu_doc_path_view_t *out_view) {
  femu_path_err_t err = femu_firestore_parse_document_path(name, out_view);
  if (err != FEMU_PATH_OK) {
    s_fs_refused_name = name;
    s_fs_decode_detail = fs_doc_name_refusal(arena, name, false);
  }
  return err;
}

/* Whether an end user's request is refused because no Firestore ruleset is loaded (reference `rules.rs`
 * `without_ruleset`): production refuses every client request to a database without a `cloud.firestore` release
 * with its usual denial (the strict profile); the official emulator allows it (the emulator profile). */
static bool fs_unruled_refuses(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  return femu_svc_rules_route(false, femu_services_firestore_ruleset(svc, project, database) != NULL,
                              svc->profile.refuse_without_ruleset) == 1U;
}

/* Explain, once per run and only on stderr, how to serve the edition a refused pipeline needs. The answer itself is
 * production's, which cannot name a local setting. */
static void fs_edition_note(femu_services_t *svc) {
  if (!svc->fs_edition_note_pending) return;
  svc->fs_edition_note_pending = false;
  fputs("hint: Firestore refused a pipeline because Pipeline Operations need the Enterprise edition and this suite serves "
        "Standard; set firestore.edition = \"enterprise\" in fireemu.toml (or \"firestore\": {\"edition\": \"enterprise\"} "
        "in fireemu.json) and restart\n", stderr);
  fflush(stderr);
}

static const char *const k_rules_methods[] = {"get", "list", "create", "update", "delete", "read"};

static void fs_rules_fput_quoted(FILE *out, const char *prefix, femu_slice_t s, size_t length) {
  fputc('"', out);
  fputs(prefix, out);
  for (size_t i = 0U; i < length; i++) {
    uint8_t part[6];
    size_t n = femu_svc_denial_octet(part, s.ptr[i]);
    (void)fwrite(part, 1U, n, out);
  }
  fputc('"', out);
}

void femu_rules_note_denial(femu_services_t *svc, const char *service, femu_cel_method_t method, femu_slice_t path,
                            femu_slice_t location, const femu_cel_auth_t *auth, const char *reason) {
  bool signed_in = auth != NULL && auth->present;
  femu_diag_log_denial(&svc->denials, service, k_rules_methods[fs_cel_method_name(method)], path, location, signed_in,
                       femu_slice_from_bytes(signed_in ? auth->uid.ptr : NULL, signed_in ? auth->uid.len : 0U), reason);
}

static void fs_rules_log_denial(femu_services_t *svc,
                                const char *service,
                                femu_cel_method_t method,
                                femu_slice_t path,
                                femu_slice_t location,
                                const femu_cel_auth_t *auth,
                                const char *reason) {
  if (svc == NULL) return;
  if (reason == NULL) reason = "denied by Security Rules";
  femu_rules_note_denial(svc, service, method, path, location, auth, reason);
  if (!svc->rules_denial_log_active) return;
  const char *loc_prefix = strcmp(service, "storage") == 0 ? "bucket " : "database ";
  fprintf(stderr, "note: %s: Security Rules denied %s on ", service, k_rules_methods[fs_cel_method_name(method)]);
  fs_rules_fput_quoted(stderr, "", path, femu_svc_log_prefix(true, path.len));
  fputs(" in ", stderr);
  fs_rules_fput_quoted(stderr, loc_prefix, location, femu_svc_log_prefix(true, location.len));
  bool visible = auth && auth->present;
  size_t uid = femu_svc_log_prefix(visible, visible ? auth->uid.len : 0U);
  if (uid) {
    fprintf(stderr, " (request.auth.uid ");
    fs_rules_fput_quoted(stderr, "", auth->uid, uid);
    fprintf(stderr, ")");
  } else {
    fprintf(stderr, " (no request.auth)");
  }
  fprintf(stderr, ": %s\n", reason);
  fflush(stderr);
}

static inline femu_i128_t femu_fs_rules_request_time(const femu_services_t *svc, femu_i128_t now_ns,
                                                       const femu_fs_timeline_t *timeline) {
  if (svc->profile.kind != FEMU_PROFILE_EMULATOR) return now_ns;
  if (timeline && !timeline->restored_clock) {
    now_ns = fs_timeline_now(true, timeline->floor_ns, now_ns);
    now_ns = fs_timeline_now(timeline->has_commit, timeline->commit_ns, now_ns);
  }
  femu_timestamp_t ts = femu_services_i128_to_ts(now_ns);
  return femu_i128_from_sec_nanos(ts.seconds, femu_fs_request_nanos((uint32_t)ts.nanos));
}

static femu_svc_err_t check_firestore_rules_query(femu_services_t *svc,
                                                  const femu_doc_path_view_t *vw,
                                                  femu_cel_method_t method,
                                                  const femu_cel_auth_t *auth,
                                                  bool bypass_rules,
                                                  femu_i128_t now,
                                                  const femu_value_t *existing_fields,
                                                  bool include_req_res,
                                                  const femu_value_t *req_fields,
                                                  bool has_q_limit,
                                                  int64_t q_limit,
                                                  bool has_q_offset,
                                                  int64_t q_offset,
                                                  const femu_cow_btree_t *before_tree,
                                                  const femu_cow_btree_t *after_tree,
                                                  uint32_t max_doc_reads,
                                                  svc_read_budget_t *multi_budget,
                                                  bool fail_on_absent_resource_used,
                                                  const femu_cel_val_t *request_query,
                                                  femu_cel_coverage_t *replay,
                                                  femu_arena_t *arena) {
  /* Bypassed requests do not consult the database's ruleset. */
  const femu_cel_ruleset_t *rules = bypass_rules ? NULL : femu_services_firestore_ruleset(svc, vw->project_id, vw->database_id);
  uint32_t route = femu_svc_rules_route(bypass_rules, rules != NULL, !bypass_rules && svc->profile.refuse_without_ruleset);
  if (route == 1U && replay == NULL) {
    svc->unruled_denials.firestore++;
    femu_rules_note_denial(svc, "firestore", method, vw->relative_path, vw->database_id, auth, FEMU_DIAG_NO_RULES);
  }
  if (route != 2U) return route == 1U ? FEMU_SVC_ERR_PERMISSION_DENIED : FEMU_SVC_OK;

  femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
  size_t scnt = 0U;
  segs[scnt++] = femu_slice_from_cstr("databases");
  segs[scnt++] = vw->database_id;
  segs[scnt++] = femu_slice_from_cstr("documents");
  size_t p = 0U;
  while (p < vw->relative_path.len) {
    size_t next;
    if (!femu_svc_path_slot(scnt, &next)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    size_t st = p;
    p = femu_svc_find(vw->relative_path.ptr, p, vw->relative_path.len, '/');
    segs[scnt] = femu_slice_from_bytes(vw->relative_path.ptr + st, p - st);
    scnt = next;
    p = femu_svc_component_next(vw->relative_path.ptr, p, vw->relative_path.len);
  }

  uint32_t resources = femu_svc_rules_resources(existing_fields != NULL, include_req_res, req_fields != NULL);
  femu_cel_val_t ex_res, rq_res;
  if (resources & 1U) {
    if (!femu_cel_make_firestore_resource(
            vw->database_id, vw->relative_path, existing_fields, arena, &ex_res)) {
      return FEMU_SVC_ERR_OOM;
    }
  }
  if (resources & 2U) {
    if (!femu_cel_make_firestore_resource(
            vw->database_id, vw->relative_path, req_fields, arena, &rq_res)) {
      return FEMU_SVC_ERR_OOM;
    }
  }

  svc_rules_lookup_ctx_t lctx = {svc, vw->project_id, before_tree, after_tree, multi_budget};
  femu_cel_eval_req_t ereq;
  memset(&ereq, 0, sizeof(ereq));
  ereq.service = FEMU_CEL_SERVICE_FIRESTORE;
  ereq.method = method;
  ereq.path_segs = segs;
  ereq.path_seg_count = scnt;
  /* A write's REQUEST_TIME and the rule evaluating that value share the aligned commit instant. */
  ereq.request_time = femu_fs_rules_request_time(svc, now, after_tree ? NULL : fs_timeline_lookup(svc, vw->project_id, vw->database_id));
  if (auth != NULL) ereq.auth = *auth;
  ereq.has_existing_resource = (resources & 1U) != 0U;
  ereq.existing_resource = ereq.has_existing_resource ? &ex_res : NULL;
  ereq.include_request_resource = include_req_res;
  ereq.has_request_resource = (resources & 2U) != 0U;
  ereq.request_resource = ereq.has_request_resource ? &rq_res : NULL;
  ereq.has_query_limit = has_q_limit;
  ereq.query_limit = q_limit;
  ereq.has_query_offset = has_q_offset;
  ereq.query_offset = q_offset;
  ereq.request_query = request_query; /* A `list` of a query; NULL keeps `limit` / `offset` */
  ereq.max_doc_reads = max_doc_reads;
  ereq.doc_lookup = svc_doc_lookup_cb;
  ereq.non_document_access_fails = svc->profile.kind == FEMU_PROFILE_STRICT;
  ereq.doc_lookup_ctx = &lctx;

  femu_cel_eval_res_t eres;
  if (replay) ereq.coverage = replay;
  bool evaluated = replay ? femu_cel_evaluate(rules, &ereq, arena, &eres) == FEMU_CEL_OK :
                            femu_rules_evaluate(svc, rules, vw->project_id, &ereq, arena, &eres) == FEMU_CEL_OK;
  bool over_budget = evaluated && !replay && multi_budget && multi_budget->exceeded;
  bool used_absent = evaluated && !replay && eres.absent_resource_used;
  uint32_t reason;
  femu_svc_err_t verdict = femu_svc_rules_verdict(evaluated, replay != NULL, over_budget,
                                                   fail_on_absent_resource_used, existing_fields != NULL, used_absent,
                                                   evaluated && eres.decision == FEMU_CEL_DECISION_ALLOW, &reason);
  if (reason) {
    static const char *const explanations[] = {NULL, "read budget exceeded", "resource is null", "no allow rule matched"};
    fs_rules_log_denial(svc, "firestore", method, vw->relative_path, vw->database_id, auth, explanations[reason]);
  }
  return verdict;
}

static const char *fs_precond_message(femu_svc_err_t err, femu_slice_t doc_name, femu_arena_t *arena);
static const char *fs_doc_not_found_msg(femu_arena_t *arena, femu_slice_t doc_name);

static femu_svc_err_t fs_rest_write_precond_refusal(femu_services_t *svc, femu_svc_err_t error, femu_slice_t doc_name,
                                                   bool document_route, femu_timestamp_t stored, femu_timestamp_t required,
                                                   femu_arena_t *arena) {
  const char *message;
  uint32_t kind = femu_fs_rest_precondition_kind(error == FEMU_SVC_ERR_ALREADY_EXISTS, error == FEMU_SVC_ERR_NOT_FOUND,
                                                 error == FEMU_SVC_ERR_FAILED_PRECONDITION, document_route);
  switch (femu_tail_precond_refusal_route(kind)) {
    case 1U:
      message = fs_precond_message(error, doc_name, arena);
      break;
    case 2U:
      message = fs_doc_not_found_msg(arena, doc_name);
      break;
    case 3U:
      message = fs_fmt(arena, "the stored version (%" PRId64 ") does not match the required base version (%" PRId64 ")",
                       femu_fs_listen_signed(femu_fs_entity_micros((uint64_t)stored.seconds, stored.nanos)),
                       femu_fs_listen_signed(femu_fs_entity_micros((uint64_t)required.seconds, required.nanos)));
      break;
    default:
      return error;
  }
  return message ? fs_record_error(svc, error, message) : error;
}

/* --- Programmatic Firestore CRUD --- */

femu_svc_err_t femu_rules_replay_get(femu_services_t *svc, femu_slice_t name, const femu_cel_auth_t *auth,
                                     femu_i128_t now, femu_cel_coverage_t *coverage, femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  if (fs_parse_doc_name(arena, name, &vw) != FEMU_PATH_OK) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  bool exists = false;
  femu_fs_doc_t doc;
  if (!load_stored_doc(svc->firestore_store, name, arena, &exists, &doc)) return FEMU_SVC_ERR_OOM;
  return check_firestore_rules_query(svc, &vw, FEMU_CEL_METHOD_GET, auth, false, now,
                                     exists ? &doc.fields_map : NULL, false, NULL, false, 0, false, 0,
                                     NULL, NULL, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, coverage, arena);
}

femu_svc_err_t femu_fs_get_doc(femu_services_t *svc,
                               femu_slice_t doc_name,
                               const femu_cel_auth_t *auth,
                               bool bypass_rules,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               femu_fs_doc_t *out_doc) {
  femu_doc_path_view_t vw;
  if (fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool exists = false;
  femu_fs_doc_t doc;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &doc)) {
    return FEMU_SVC_ERR_OOM;
  }
  femu_svc_err_t rerr = check_firestore_rules_query(svc, &vw, FEMU_CEL_METHOD_GET, auth, bypass_rules, now,
                                                   exists ? &doc.fields_map : NULL, false, NULL, false, 0LL, false, 0LL,
                                                   NULL, NULL, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, NULL, arena);
  rerr = femu_svc_presence_status(rerr, exists, false);
  if (rerr != FEMU_SVC_OK) return rerr;
  *out_doc = doc;
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_lock_check_single(femu_services_t *svc,
                                           const femu_doc_path_view_t *vw,
                                           femu_slice_t doc_name,
                                           const femu_cow_btree_t *staged,
                                           femu_i128_t now,
                                           femu_arena_t *arena);

femu_svc_err_t femu_fs_create_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc) {
  femu_doc_path_view_t vw;
  if (!femu_svc_document_fields(fields_map != NULL, fields_map ? fields_map->kind : 0U) ||
      fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK ||
      fs_fields_refused(svc, arena, doc_name, fields_map, true) ||
      !validate_fields_map_write(fields_map, svc->profile.firestore_enterprise) ||
      !femu_fs_document_fits(femu_fs_document_name_size(doc_name), fs_value_size(fields_map, 0U), svc->profile.firestore_enterprise)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  uint64_t charge = 0U;
  femu_svc_err_t cerr = fs_index_charge(svc, doc_name, fields_map, now, arena, &charge);
  if (cerr != FEMU_SVC_OK) return cerr;
  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }
  femu_i128_t commit_ns = next_firestore_commit_ns(svc, vw.project_id, vw.database_id, now);
  femu_timestamp_t ts = femu_services_i128_to_ts(commit_ns);
  femu_fs_doc_t ndoc = {0};
  ndoc.name = femu_svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && ndoc.name.ptr == NULL) {
    return FEMU_SVC_ERR_OOM;
  }
  ndoc.fields_map = *fields_map;
  if (!fs_cut_to_micros(&ndoc.fields_map, arena)) return FEMU_SVC_ERR_OOM;
  ndoc.create_time = ts;
  ndoc.update_time = ts;

  /* Stage post-write CoW view so `getAfter()` / `existsAfter()` sees `ndoc` */
  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (!exists && !save_stored_doc(&staged_tree, &ndoc, arena, svc->profile.firestore_enterprise)) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }
  femu_svc_err_t rerr = check_firestore_rules_query(svc, &vw, FEMU_CEL_METHOD_CREATE, auth, bypass_rules, now,
                                                   exists ? &cur.fields_map : NULL, true, &ndoc.fields_map, false, 0LL, false, 0LL,
                                                   NULL, &staged_tree, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, NULL, arena);
  if (rerr == FEMU_SVC_OK) {
    /* Locks are judged after the rules and before the write's own preconditions (`store.rs`). */
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  rerr = femu_svc_presence_status(rerr, exists, true);
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }
  bool accepted = svc->on_fs_stage_mutated == NULL ||
                  svc->on_fs_stage_mutated(svc->trigger_ctx, doc_name, NULL, &ndoc, auth, bypass_rules, commit_ns);
  bool fits = accepted && history_fits_live_budget(svc, &staged_tree, vw.project_id, vw.database_id);
  femu_fs_timeline_t *timeline = fits ? fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id, now) : NULL;
  femu_svc_err_t status = femu_svc_publication_status(accepted, fits, timeline != NULL);
  if (status != FEMU_SVC_OK) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return status;
  }
  history_replace(svc, timeline, doc_name);
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns);
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  if (out_doc != NULL) *out_doc = ndoc;
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_update_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_fs_mask_t *update_mask,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc,
                                  bool rest_precondition) {
  femu_doc_path_view_t vw;
  if (!femu_svc_document_fields(fields_map != NULL, fields_map ? fields_map->kind : 0U) ||
      fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK ||
      fs_fields_refused(svc, arena, doc_name, fields_map, false) ||
      !validate_fields_map_write(fields_map, svc->profile.firestore_enterprise)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }

  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }

  /* Compute merged post-write `fields_map` before Rules evaluation (`request.resource.data` is post-merge!).
   * Note: an explicit empty `update_mask` (`update_mask != NULL && update_mask->count == 0`) touches zero
   * fields and therefore preserves `cur.fields_map` (or `{}` when `!exists`)! */
  femu_value_t merged;
  uint32_t base = femu_svc_merge_base(update_mask != NULL, exists);
  if (base != 0U) {
    if (base == 1U) {
      merged = cur.fields_map;
    } else {
      memset(&merged, 0, sizeof(merged));
      merged.kind = FEMU_VAL_MAP;
    }
    for (size_t i = 0U; i < update_mask->count; i++) {
      femu_slice_t segs[32];
      uint8_t segs_scratch[FS_PATH_SCRATCH];
      size_t scnt = split_field_path(update_mask->field_paths[i], segs, segs_scratch);
      if (scnt == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      for (size_t s = 0U; s < scnt; s++) {
        if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) {
          return FEMU_SVC_ERR_INVALID_ARGUMENT;
        }
      }
      const femu_value_t *nv = lookup_field_path(fields_map, update_mask->field_paths[i]);
      if (!map_set_path(&merged, segs, scnt, nv, arena)) return FEMU_SVC_ERR_OOM;
    }
  } else {
    merged = *fields_map;
  }
  if (!fs_cut_to_micros(&merged, arena)) return FEMU_SVC_ERR_OOM;
  if (fs_fields_refused(svc, arena, doc_name, &merged, true) || !validate_fields_map_write(&merged, svc->profile.firestore_enterprise) ||
      !femu_fs_document_fits(femu_fs_document_name_size(doc_name), fs_value_size(&merged, 0U), svc->profile.firestore_enterprise)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  uint64_t charge = 0U;
  femu_svc_err_t cerr = fs_index_charge(svc, doc_name, &merged, now, arena, &charge);
  if (cerr != FEMU_SVC_OK) return cerr;

  femu_i128_t commit_ns = next_firestore_commit_ns(svc, vw.project_id, vw.database_id, now);
  femu_timestamp_t ts = femu_services_i128_to_ts(commit_ns);
  femu_fs_doc_t ndoc = {0};
  ndoc.name = femu_svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && ndoc.name.ptr == NULL) {
    return FEMU_SVC_ERR_OOM;
  }
  ndoc.fields_map = merged;
  ndoc.create_time = exists ? cur.create_time : ts;
  ndoc.update_time = ts;

  /* Precondition governs method (`rules.rs:1402`) */
  femu_fs_precond_t condition = precond ? *precond : (femu_fs_precond_t){0};
  femu_cel_method_t method = (femu_cel_method_t)femu_svc_update_method(condition, exists);

  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (!save_stored_doc(&staged_tree, &ndoc, arena, svc->profile.firestore_enterprise)) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }

  femu_svc_err_t rerr = check_firestore_rules_query(svc, &vw, method, auth, bypass_rules, now,
                                                   exists ? &cur.fields_map : NULL, true, &merged, false, 0LL, false, 0LL,
                                                   NULL, &staged_tree, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, NULL, arena);
  if (rerr == FEMU_SVC_OK) {
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }

  femu_svc_err_t perr = femu_svc_precondition(condition, exists, cur.update_time);
  if (perr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rest_precondition ? fs_rest_write_precond_refusal(svc, perr, doc_name, true,
        exists ? cur.update_time : (femu_timestamp_t){0}, condition.update_time, arena) : perr;
  }
  /* A write that leaves the stored fields identical is not a change: the document keeps its update time,
   * only the commit clock advances (`store.rs` commit staging, `stored_fields_eq`). */
  if (exists && femu_fs_stored_equal(&cur.fields_map, &merged)) {
    femu_btree_destroy(&staged_tree);
    if (out_doc != NULL) *out_doc = cur;
    return fs_advance_commit_clock(svc, vw.project_id, vw.database_id, now, commit_ns);
  }
  bool accepted = svc->on_fs_stage_mutated == NULL ||
                  svc->on_fs_stage_mutated(svc->trigger_ctx, doc_name, exists ? &cur : NULL, &ndoc, auth, bypass_rules, commit_ns);
  bool fits = accepted && history_fits_live_budget(svc, &staged_tree, vw.project_id, vw.database_id);
  femu_fs_timeline_t *timeline = fits ? fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id, now) : NULL;
  femu_svc_err_t status = femu_svc_publication_status(accepted, fits, timeline != NULL);
  if (status != FEMU_SVC_OK) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return status;
  }
  history_replace(svc, timeline, doc_name);
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns);
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  if (out_doc != NULL) *out_doc = ndoc;
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_update_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_fs_mask_t *update_mask,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc) {
  return fs_update_doc(svc, doc_name, fields_map, update_mask, precond, auth, bypass_rules, now, arena, out_doc, false);
}

static femu_svc_err_t fs_delete_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  bool rest_precondition) {
  femu_doc_path_view_t vw;
  if (fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }

  femu_i128_t commit_ns = next_firestore_commit_ns(svc, vw.project_id, vw.database_id, now);
  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (exists && femu_btree_remove(&staged_tree, doc_name, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }

  femu_svc_err_t rerr = check_firestore_rules_query(svc, &vw, FEMU_CEL_METHOD_DELETE, auth, bypass_rules, now,
                                                   exists ? &cur.fields_map : NULL, true, NULL, false, 0LL, false, 0LL,
                                                   NULL, &staged_tree, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, NULL, arena);
  if (rerr == FEMU_SVC_OK) {
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }

  femu_svc_err_t perr = femu_svc_precondition(precond ? *precond : (femu_fs_precond_t){0}, exists, cur.update_time);
  uint32_t phase = femu_svc_delete_phase(perr, rest_precondition, exists);
  if (phase == 1U) {
    (void)fs_rest_write_precond_refusal(svc, perr, doc_name, true, exists ? cur.update_time : (femu_timestamp_t){0},
                                          precond ? precond->update_time : (femu_timestamp_t){0}, arena);
  }
  if (phase == 3U) {
    /* A delete is priced per route (reference `store.rs`, `delete_transaction_check`): this is DeleteDocument. */
    perr = fs_delete_charge(svc, doc_name, &cur.fields_map, FEMU_FS_ROUTE_DELETE_DOCUMENT, now, arena);
  }
  if (perr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return perr;
  }
  if (phase == 2U) {
    femu_btree_destroy(&staged_tree);
    return fs_advance_commit_clock(svc, vw.project_id, vw.database_id, now, commit_ns);
  }
  bool accepted = svc->on_fs_stage_mutated == NULL ||
                  svc->on_fs_stage_mutated(svc->trigger_ctx, doc_name, &cur, NULL, auth, bypass_rules, commit_ns);
  femu_fs_timeline_t *timeline = accepted ? fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id, now) : NULL;
  femu_svc_err_t status = femu_svc_publication_status(accepted, true, timeline != NULL);
  if (status != FEMU_SVC_OK) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return status;
  }
  history_replace(svc, timeline, doc_name);
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns);
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_delete_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena) {
  return fs_delete_doc(svc, doc_name, precond, auth, bypass_rules, now, arena, false);
}


#include "femu_fs_query.inc"
#include "femu_fs_tx_batch.inc"
#include "femu_fs_rest.inc"
#include "femu_fs_grpc.inc"

#endif /* !C2PULSE */
