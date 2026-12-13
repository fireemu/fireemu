#include "femu_wc_document_resume_policy.h"
#include "femu_wc_target_order.h"
#include "femu_stream_epoch.h"
#include "femu_tx_pal.h"
#include "femu_fs_rest_transaction.h"
#include "femu_pipeline_pal.h"
#include "femu_storage_pal.h"

#ifndef C2PULSE

#include "femu_services.h"
#include "femu_wc_target_capacity.h"
#include "femu_listen_ids.h"
#include "femu_listen_query.h"
#include "femu_listen_filter.h"
#include "femu_listen_backlog.h"
#include "femu_fs_sum_pal.h"
#include "femu_fs_aggregation_order.h"
#include "femu_map_key_policy.h"
#include "femu_services_internal.h"
#include "femu_fs_create_bytes.h"
#include "femu_fs_reference_diagnostic.h"
#include "femu_fs_rest_precondition.h"
#include "femu_fs_rest_write_shape.h"
#include "femu_fs_rest_mask.h"
#include "femu_fs_json_container.h"
#include "femu_fs_rest_json_syntax.h"
#include "femu_fs_query_cardinality.h"
#include "femu_fs_query_limits.h"
#include "femu_fs_partition_policy.h"
#include "femu_partition_grpc.h"
#include "femu_fs_create_collection_path.h"
#include "femu_fs_document_name.h"
#include "femu_fs_batch_write.h"
#include "femu_rtdb_rest.h"
#include "femu_firestore_admin.h"
#include "femu_fs_index.h"
#include "femu_appcheck.h"
#include "femu_grpc_appcheck_context.h"
#include "femu_bearer.h"
#include "femu_session_scope.h"

#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "FemuPbWire.h"
#include "FemuStorageAuthSpec.h"
#include "FemuTxAggSpec.h"
#include "femu_crypto.h"

static bool svc_csprng_bytes(uint8_t *out, size_t len) {
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
  arc4random_buf(out, len);
  return true;
#else
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) return false;
  size_t got = 0U;
  while (got < len) {
    ssize_t r = read(fd, out + got, len - got);
    if (r <= 0) {
      close(fd);
      return false;
    }
    got += (size_t)r;
  }
  close(fd);
  return true;
#endif
}

static bool fs_ascii_ieq(const uint8_t *p, size_t len, const char *lower) {
  if (strlen(lower) != len) return false;
  for (size_t i = 0U; i < len; i++) {
    uint8_t ch = p[i];
    // tmt:ignore[comparison-boundary,integer-threshold] the names compared (inf, infinity, nan) hold no '`', '{' or 'z', so a fold one code off matches nothing new
    if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + 32U);
    if (ch != (uint8_t)lower[i]) return false;
  }
  return true;
}

/* A double written as text, by the grammar of Rust's `f64::from_str` (the reference parses a JSON
 * string `doubleValue` with it): an optional sign, then `inf` / `infinity` / `nan` in any case, or
 * decimal digits with an optional fraction and exponent. No whitespace, no hex. Any length, as
 * `str::parse::<f64>` takes (`rest/json.rs` doubleValue). */
static bool fs_parse_double_text(femu_slice_t text, double *out) {
  if (text.len == 0U) return false;
  size_t i = 0U;
  bool neg = false;
  if (text.ptr[0] == '+' || text.ptr[0] == '-') {
    neg = (text.ptr[0] == '-');
    i = 1U;
  }
  const uint8_t *rest = text.ptr + i;
  size_t rest_len = text.len - i;
  if (fs_ascii_ieq(rest, rest_len, "inf") || fs_ascii_ieq(rest, rest_len, "infinity")) {
    *out = neg ? -INFINITY : INFINITY;
    return true;
  }
  if (fs_ascii_ieq(rest, rest_len, "nan")) {
    *out = NAN;
    return true;
  }
  size_t int_digits = 0U;
  size_t frac_digits = 0U;
  // tmt:ignore[comparison-boundary,comparison-margin,integer-threshold] '/' or ':' taken as a digit is refused by the strtod end check; i <= len only reads past the text
  while (i < text.len && text.ptr[i] >= '0' && text.ptr[i] <= '9') {
    i++;
    int_digits++;
  }
  // tmt:ignore[comparison-boundary,comparison-margin] i <= len differs only by reading one byte past the text
  if (i < text.len && text.ptr[i] == '.') {
    i++;
    // tmt:ignore[comparison-boundary,comparison-margin,integer-threshold] '/' or ':' taken as a digit is refused by the strtod end check; i <= len only reads past the text
    while (i < text.len && text.ptr[i] >= '0' && text.ptr[i] <= '9') {
      i++;
      frac_digits++;
    }
  }
  if (int_digits + frac_digits == 0U) return false;
  // tmt:ignore[comparison-boundary,comparison-margin] an 'e' as the last byte is refused either way (no exponent digits, or i != len); <= reads past
  if (i < text.len && (text.ptr[i] == 'e' || text.ptr[i] == 'E')) {
    i++;
    // tmt:ignore[comparison-boundary,comparison-margin] a sign as the last byte is refused either way (no exponent digits); <= only reads past the text
    if (i < text.len && (text.ptr[i] == '+' || text.ptr[i] == '-')) i++;
    size_t exp_digits = 0U;
    // tmt:ignore[comparison-boundary,comparison-margin,integer-threshold] '/' or ':' taken as a digit is refused by the strtod end check; i <= len only reads past the text
    while (i < text.len && text.ptr[i] >= '0' && text.ptr[i] <= '9') {
      i++;
      exp_digits++;
    }
    if (exp_digits == 0U) return false;
  }
  if (i != text.len) return false;
  char *buf = (char *)malloc(text.len + 1U);
  if (buf == NULL) return false;
  memcpy(buf, text.ptr, text.len);
  buf[text.len] = '\0';
  char *end = NULL;
  double dv = strtod(buf, &end);
  bool whole = end == buf + text.len;
  free(buf);
  if (!whole) return false;
  *out = dv;
  return true;
}

/* Auto-generated document id: 20 characters of `[A-Za-z0-9]`, drawn without modulo bias. */
#define FEMU_FS_AUTO_ID_LEN 20U
static bool fs_generate_auto_id(char out[FEMU_FS_AUTO_ID_LEN]) {
  static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  size_t filled = 0U;
  for (unsigned round = 0U; round < 64U && filled < FEMU_FS_AUTO_ID_LEN; round++) {
    uint8_t rnd[40];
    if (!svc_csprng_bytes(rnd, sizeof(rnd))) return false;
    // tmt:ignore[comparison-boundary,integer-threshold] 39 or 41 bytes a round only change how many draws are made; 41 reads past rnd
    for (size_t i = 0U; i < sizeof(rnd) && filled < FEMU_FS_AUTO_ID_LEN; i++) {
      // tmt:ignore[comparison-boundary,integer-threshold] 247 or 249 shift the draw's bias by under 1/62, which no fixed number of CSPRNG ids can show
      if (rnd[i] < 248U) out[filled++] = kAlphabet[rnd[i] % 62U]; /* 248 = 4 * 62 */
    }
  }
  return filled == FEMU_FS_AUTO_ID_LEN;
}

static int64_t saturating_add_i64(int64_t a, int64_t b) {
  return FemuTxAggSpec_tx_i64_saturating_add(a, b);
}

typedef struct {
  femu_arena_t *arena;
  uint8_t *buf;
  size_t len;
  size_t cap;
  bool oom;
  const femu_listen_sink_t *listen_sink;
} svc_buf_t;

static void sbuf_init(svc_buf_t *b, femu_arena_t *arena, size_t init_cap) {
  memset(b, 0, sizeof(*b));
  b->arena = arena;
  if (init_cap > 0U) {
    b->buf = (uint8_t *)malloc(init_cap);
    if (b->buf == NULL) b->oom = true;
    else b->cap = init_cap;
  }
}

static void sbuf_free(svc_buf_t *b) {
  free(b->buf);
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static bool sbuf_put(svc_buf_t *b, const void *src, size_t n) {
  if (b->oom) return false;
  if (n == 0U) return true;
  if (n > SIZE_MAX - b->len) {
    b->oom = true;
    return false;
  }
  size_t need = b->len + n;
  if (need > b->cap) {
    size_t ncap = b->cap == 0U ? 256U : b->cap;
    while (ncap < need) {
      if (ncap > SIZE_MAX / 2U) {
        ncap = need;
        break;
      }
      ncap *= 2U;
    }
    uint8_t *nb = (uint8_t *)realloc(b->buf, ncap);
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
  femu_json_val_t jv;
  memset(&jv, 0, sizeof(jv));
  jv.kind = FEMU_JSON_STRING;
  jv.u.str_val = s;
  femu_slice_t encoded;
  if (femu_json_write(&jv, b->arena, &encoded) != FEMU_JSON_OK) {
    b->oom = true;
    return false;
  }
  return sbuf_put(b, encoded.ptr, encoded.len);
}

static bool sbuf_finish_arena(svc_buf_t *b, femu_slice_t *out) {
  if (b->oom) {
    sbuf_free(b);
    return false;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc(b->arena, b->len + 1U);
  if (dst == NULL) {
    sbuf_free(b);
    return false;
  }
  if (b->len > 0U) memcpy(dst, b->buf, b->len);
  dst[b->len] = '\0';
  *out = femu_slice_from_bytes(dst, b->len);
  sbuf_free(b);
  return true;
}

static femu_slice_t svc_arena_dup(femu_arena_t *arena, femu_slice_t s) {
  uint8_t *p = (uint8_t *)femu_arena_alloc(arena, s.len == 0U ? 1U : s.len);
  if (p == NULL) return femu_slice_from_bytes(NULL, 0U);
  if (s.len > 0U) memcpy(p, s.ptr, s.len);
  return femu_slice_from_bytes(p, s.len);
}

bool femu_services_mint_uuid_v4(femu_arena_t *arena, femu_slice_t *out_tok) {
  uint8_t b[16];
  if (!svc_csprng_bytes(b, sizeof(b))) return false;
  b[6] = (uint8_t)((b[6] & 0x0FU) | 0x40U); /* RFC 4122 version 4 */
  b[8] = (uint8_t)((b[8] & 0x3FU) | 0x80U); /* RFC 4122 variant */
  char uuid[40];
  int n = snprintf(uuid,
                   sizeof(uuid),
                   "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                   b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                   b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
  if (n != 36) return false;
  *out_tok = svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)uuid, 36U));
  return out_tok->ptr != NULL;
}

static femu_timestamp_t i128_to_ts(femu_i128_t now) {
  __int128 raw = femu_i128_to_native(now);
  __int128 q = raw / 1000000000;
  __int128 r = raw % 1000000000;
  if (r < 0) {
    r += 1000000000;
    q -= 1;
  }
  femu_timestamp_t ts;
  ts.seconds = (int64_t)q;
  ts.nanos = (uint32_t)r;
  return ts;
}

femu_timestamp_t femu_services_i128_to_ts(femu_i128_t now) {
  return i128_to_ts(now);
}

/* --- Services Lifecycle & Unified O(1) CoW Snapshot Hooks --- */

struct femu_tx_query_rec {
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
static void tx_slot_release_resources(femu_tx_entry_t *tx) {
  tx_wait_record_clear(tx);
  if (tx->snapshot_pinned) {
    femu_btree_destroy(&tx->pinned_tree);
    tx->snapshot_pinned = false;
  }
  for (size_t i = 0U; i < tx->read_key_count; i++) {
    free(tx->read_keys[i]);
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
  if (tx->has_tx_arena) {
    femu_arena_destroy(&tx->tx_arena);
    tx->has_tx_arena = false;
  }
}

static void tx_slot_clear(femu_tx_entry_t *tx) {
  tx_slot_release_resources(tx);
  memset(tx, 0, sizeof(*tx));
}

/* `femu_auth_oidc.c`: the used OIDC credentials. */
struct femu_oidc_used;
void femu_oidc_used_forget_daemon(struct femu_oidc_used *u);
void femu_oidc_used_destroy(struct femu_oidc_used *u);

void femu_services_tx_wait_cancel(femu_services_t *svc, uint64_t owner) {
  if (svc == NULL || owner == 0ULL) return;
  for (size_t i = 0U; i < FEMU_MAX_ACTIVE_TX; i++) {
    if (svc->txs[i].wait_owner == owner) tx_wait_record_clear(&svc->txs[i]);
  }
}

size_t femu_services_tx_wait_count(const femu_services_t *svc) {
  size_t n = 0U;
  for (size_t i = 0U; svc != NULL && i < FEMU_MAX_ACTIVE_TX; i++) {
    if (svc->txs[i].wait_owner != 0ULL) n++;
  }
  return n;
}

struct femu_fs_timeline {
  femu_fs_timeline_t *next;
  femu_slice_t project;
  femu_slice_t database;
  bool has_commit;
  bool has_read;
  uint64_t generation;
  uint64_t wc_version;
  femu_i128_t commit_ns;
  femu_i128_t read_ns;
  size_t history_head;
  femu_tx_history_entry_t *history;
  uint8_t names[];
};

static femu_fs_timeline_t *fs_timeline_lookup(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  for (femu_fs_timeline_t *item = svc->fs_timelines; item != NULL; item = item->next) {
    if (femu_slice_eq(item->project, project) && femu_slice_eq(item->database, database)) return item;
  }
  return NULL;
}

/* A named replacement retires only the affected timelines. A restored timeline starts a new generation even when its version is unchanged. */
static uint64_t fs_database_generation(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  const femu_fs_timeline_t *item = fs_timeline_lookup(svc, project, database);
  return item ? item->generation : svc->db_incarnation;
}

static femu_fs_timeline_t *fs_timeline_alloc(femu_slice_t project, femu_slice_t database) {
  if (project.len > SIZE_MAX - sizeof(femu_fs_timeline_t) ||
      database.len > SIZE_MAX - sizeof(femu_fs_timeline_t) - project.len) return NULL;
  femu_fs_timeline_t *item = (femu_fs_timeline_t *)calloc(1U, sizeof(*item) + project.len + database.len);
  if (item == NULL) return NULL;
  if (project.len > 0U) memcpy(item->names, project.ptr, project.len);
  if (database.len > 0U) memcpy(item->names + project.len, database.ptr, database.len);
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

static void fs_timeline_destroy_history(femu_fs_timeline_t *item) {
  if (item->history == NULL) return;
  for (size_t i = 0U; i < FEMU_TX_HISTORY_SLOTS; i++) {
    if (item->history[i].valid) femu_btree_destroy(&item->history[i].tree);
  }
  free(item->history);
  item->history = NULL;
  item->history_head = 0U;
}

void femu_fs_timeline_list_destroy(femu_fs_timeline_t *list) {
  while (list != NULL) {
    femu_fs_timeline_t *next = list->next;
    fs_timeline_destroy_history(list);
    free(list);
    list = next;
  }
}

static void fs_timeline_add_history(femu_fs_timeline_t *item, const femu_cow_btree_t *tree, femu_i128_t time) {
  femu_tx_history_entry_t *entry = &item->history[item->history_head];
  if (entry->valid) femu_btree_destroy(&entry->tree);
  femu_btree_fork_view(tree, &entry->tree);
  entry->commit_ns = time;
  entry->valid = true;
  item->history_head = (item->history_head + 1U) % FEMU_TX_HISTORY_SLOTS;
}

static femu_fs_timeline_t *fs_timeline_prepare_commit(femu_services_t *svc,
                                                     femu_slice_t project,
                                                     femu_slice_t database) {
  femu_fs_timeline_t *item = fs_timeline_lookup(svc, project, database);
  bool fresh = item == NULL;
  if (fresh) item = fs_timeline_alloc(project, database);
  if (item == NULL) return NULL;
  if (item->history == NULL) {
    item->history = (femu_tx_history_entry_t *)calloc(FEMU_TX_HISTORY_SLOTS, sizeof(*item->history));
    if (item->history == NULL) {
      if (fresh) free(item);
      return NULL;
    }
    femu_i128_t baseline = item->has_commit ? item->commit_ns : femu_i128_from_sec_nanos(-62135596800LL, 0U);
    fs_timeline_add_history(item, svc->firestore_store, baseline);
  }
  if (fresh) {
    item->generation = svc->db_incarnation;
    item->next = svc->fs_timelines;
    svc->fs_timelines = item;
  }
  return item;
}

static void record_firestore_commit(femu_services_t *svc, femu_fs_timeline_t *item, femu_i128_t commit_ns,
                                    bool changed) {
  item->commit_ns = commit_ns;
  item->has_commit = true;
  svc->mutation_seq++;
  /* A missing-document delete advances the commit clock without notifying listeners. */
  if (changed) item->wc_version = svc->mutation_seq;
  fs_timeline_add_history(item, svc->firestore_store, commit_ns);
}

static femu_fs_timeline_t *fs_timeline_clone(const femu_fs_timeline_t *source, bool retain_history) {
  femu_fs_timeline_t *copy = fs_timeline_alloc(source->project, source->database);
  if (copy == NULL) return NULL;
  copy->has_commit = source->has_commit;
  copy->wc_version = source->wc_version;
  copy->has_read = retain_history && source->has_read;
  copy->commit_ns = source->commit_ns;
  copy->read_ns = source->read_ns;
  if (retain_history && source->history != NULL) {
    copy->history = (femu_tx_history_entry_t *)calloc(FEMU_TX_HISTORY_SLOTS, sizeof(*copy->history));
    if (copy->history == NULL) {
      free(copy);
      return NULL;
    }
    copy->history_head = source->history_head;
    for (size_t i = 0U; i < FEMU_TX_HISTORY_SLOTS; i++) {
      if (!source->history[i].valid) continue;
      femu_btree_fork_view(&source->history[i].tree, &copy->history[i].tree);
      copy->history[i].commit_ns = source->history[i].commit_ns;
      copy->history[i].valid = true;
    }
  }
  return copy;
}

static bool fs_timeline_in_scope(const femu_services_t *svc, const femu_fs_timeline_t *item,
                                 const femu_slice_t *project) {
  return project != NULL ? femu_slice_eq(item->project, *project) : !femu_session_is_named(svc, item->project);
}

static bool fs_timeline_copy_list(const femu_services_t *svc, const femu_slice_t *project,
                                  const femu_fs_timeline_t *list, femu_fs_timeline_t **out) {
  *out = NULL;
  for (; list != NULL; list = list->next) {
    if (svc != NULL && !fs_timeline_in_scope(svc, list, project)) continue;
    /* A named snapshot retains the visible root and commit time. Earlier versions are compacted on restore. */
    bool retain_history = project == NULL;
    if (!retain_history && !list->has_commit) continue;
    femu_fs_timeline_t *item = fs_timeline_clone(list, retain_history);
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

bool femu_fs_timeline_capture(const femu_services_t *svc, const femu_slice_t *project, femu_fs_timeline_t **out) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (atomic_exchange(&g_fail_timeline_capture, false)) {
    *out = NULL;
    return false;
  }
#endif
  return fs_timeline_copy_list(svc, project, svc->fs_timelines, out);
}

void femu_fs_timeline_replace(femu_services_t *svc, const femu_slice_t *project, femu_fs_timeline_t *list) {
  femu_fs_timeline_t **at = &svc->fs_timelines;
  while (*at != NULL) {
    femu_fs_timeline_t *item = *at;
    if (fs_timeline_in_scope(svc, item, project)) {
      *at = item->next;
      item->next = NULL;
      femu_fs_timeline_list_destroy(item);
    } else {
      at = &item->next;
    }
  }
  while (list != NULL) {
    femu_fs_timeline_t *next = list->next;
    if (fs_timeline_in_scope(svc, list, project)) {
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
  femu_fs_timeline_t **at = &svc->fs_timelines;
  while (*at != NULL) {
    femu_fs_timeline_t *item = *at;
    if (femu_slice_eq(item->project, project) && femu_slice_eq(item->database, database)) {
      if (keep_commit && item->has_commit) {
        if (item->history != NULL) {
          for (size_t i = 0U; i < FEMU_TX_HISTORY_SLOTS; i++) {
            if (item->history[i].valid) femu_btree_destroy(&item->history[i].tree);
            item->history[i].valid = false;
          }
          item->history_head = 0U;
          fs_timeline_add_history(item, svc->firestore_store, item->commit_ns);
        }
        item->has_read = false;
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
  for (size_t i = 0U; i < FEMU_MAX_ACTIVE_TX; i++) tx_slot_clear(&svc->txs[i]);
  memset(svc->rolled_back_ids, 0, sizeof(svc->rolled_back_ids));
  svc->rolled_back_head = 0U;
}

bool femu_services_init_with_csprng(femu_services_t *svc,
                                    femu_cow_btree_t *firestore_store,
                                    femu_csprng_fn_t rng_fn) {
  if (svc == NULL || rng_fn == NULL) return false;
  memset(svc, 0, sizeof(*svc));
  if (!rng_fn(svc->jwt_secret_buf, sizeof(svc->jwt_secret_buf))) {
    memset(svc, 0, sizeof(*svc));
    return false;
  }
  svc->firestore_store = firestore_store;
  femu_btree_init(&svc->auth_store);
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
  femu_profile_init(&svc->profile);
  return true;
}

bool femu_services_init(femu_services_t *svc, femu_cow_btree_t *firestore_store) {
  return femu_services_init_with_csprng(svc, firestore_store, svc_csprng_bytes);
}

/* --- Each named database's own Security Rules (reference adapter-grpc `rules.rs` `rules_for_database`) --- */

static bool fs_database_id_is_valid(femu_slice_t db);

static bool fs_is_default_database(femu_slice_t database) {
  return femu_slice_eq(database, femu_slice_from_cstr("(default)"));
}

/* The table entry of `database`, or NULL. */
static femu_fs_database_ruleset_t *fs_db_ruleset_find(const femu_services_t *svc, femu_slice_t database) {
  for (size_t i = 0U; i < svc->fs_db_ruleset_count; i++) {
    const femu_fs_database_ruleset_t *e = &svc->fs_db_rulesets[i];
    if (femu_slice_eq(femu_slice_from_bytes((const uint8_t *)e->database, e->database_len), database)) {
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

const femu_cel_ruleset_t *femu_services_firestore_ruleset(const femu_services_t *svc, femu_slice_t database) {
  const femu_fs_database_ruleset_t *e = fs_db_ruleset_find(svc, database);
  if (e != NULL && e->declared) return e->rules;
  if (fs_is_default_database(database)) return svc->active_rules;
  if (e != NULL) return e->rules;
  /* A database with no ruleset of its own: production refuses it (strict); the official emulator decides it with the
   * default rules (emulator). */
  return svc->profile.refuse_without_ruleset ? NULL : svc->active_rules;
}

/* Compiles `rules_source` (empty: no ruleset) under the profile's meaning of lone surrogates, with a copy of it. */
static femu_cel_err_t fs_compile_ruleset(const femu_services_t *svc,
                                         femu_slice_t rules_source,
                                         femu_cel_ruleset_t **out_rules,
                                         char **out_source,
                                         uint32_t *out_line,
                                         uint32_t *out_col,
                                         femu_cel_diagnostic_t *out_diagnostic) {
  *out_rules = NULL;
  *out_source = NULL;
  if (rules_source.len == 0U) return FEMU_CEL_OK;
  femu_cel_err_t err = femu_cel_compile_lone_with_diagnostic(
      rules_source, svc->profile.lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION, out_rules, out_line, out_col,
      out_diagnostic);
  if (err != FEMU_CEL_OK) return err;
  char *copy = (char *)malloc(rules_source.len + 1U);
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

/* A valid named database id (at most 63 bytes, `fs_database_id_is_valid`) fits an entry's name. */
_Static_assert(FEMU_FS_DATABASE_ID_MAX > 63U, "a database id fits femu_fs_database_ruleset_t.database");

/* Puts the compiled ruleset in the entry of `database`, a valid named database id (made when missing); false, with
 * nothing changed, when the table is full. */
static bool fs_db_ruleset_store(femu_services_t *svc,
                                femu_slice_t database,
                                bool declare,
                                femu_cel_ruleset_t *rules,
                                char *source,
                                size_t source_len) {
  femu_fs_database_ruleset_t *e = fs_db_ruleset_find(svc, database);
  if (e == NULL) {
    if (svc->fs_db_ruleset_count >= FEMU_FS_MAX_DATABASE_RULESETS) return false;
    e = &svc->fs_db_rulesets[svc->fs_db_ruleset_count++];
    memset(e, 0, sizeof(*e));
    memcpy(e->database, database.ptr, database.len);
    e->database_len = (uint8_t)database.len;
  }
  femu_cel_destroy(e->rules);
  free(e->source);
  e->declared = e->declared || declare;
  e->rules = rules;
  e->source = source;
  e->source_len = source_len;
  return true;
}

static femu_cel_err_t fs_set_default_rules(femu_services_t *svc, femu_slice_t rules_source,
                                           uint32_t *out_line, uint32_t *out_col,
                                           femu_cel_diagnostic_t *out_diagnostic);

static femu_cel_err_t fs_load_database_rules(femu_services_t *svc,
                                             femu_slice_t database,
                                             femu_slice_t rules_source,
                                             bool declare,
                                             uint32_t *out_line,
                                             uint32_t *out_col,
                                             femu_cel_diagnostic_t *out_diagnostic) {
  if (svc == NULL) return FEMU_CEL_ERR_SYNTAX;
  if (fs_is_default_database(database)) return fs_set_default_rules(svc, rules_source, out_line, out_col, out_diagnostic);
  if (!fs_database_id_is_valid(database)) return FEMU_CEL_ERR_SYNTAX;
  /* Only a declaration names a database without rules; a load at run time must compile. */
  if (rules_source.len == 0U && !declare) return FEMU_CEL_ERR_SYNTAX;
  femu_cel_ruleset_t *rules = NULL;
  char *source = NULL;
  femu_cel_err_t err = fs_compile_ruleset(svc, rules_source, &rules, &source, out_line, out_col, out_diagnostic);
  if (err != FEMU_CEL_OK) return err;
  if (!fs_db_ruleset_store(svc, database, declare, rules, source, rules_source.len)) {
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
  return fs_load_database_rules(svc, database, rules_source, true, out_line, out_col, NULL);
}

femu_cel_err_t femu_services_set_database_rules(femu_services_t *svc,
                                                femu_slice_t database,
                                                femu_slice_t rules_source,
                                                uint32_t *out_line,
                                                uint32_t *out_col) {
  return fs_load_database_rules(svc, database, rules_source, false, out_line, out_col, NULL);
}

void femu_services_forget_database_rules(femu_services_t *svc, femu_slice_t database) {
  femu_fs_database_ruleset_t *e = fs_db_ruleset_find(svc, database);
  if (e == NULL || e->declared) return;
  fs_db_ruleset_clear(e);
  size_t at = (size_t)(e - svc->fs_db_rulesets);
  size_t last = svc->fs_db_ruleset_count - 1U;
  if (at != last) svc->fs_db_rulesets[at] = svc->fs_db_rulesets[last];
  memset(&svc->fs_db_rulesets[last], 0, sizeof(svc->fs_db_rulesets[last]));
  svc->fs_db_ruleset_count = last;
}

static void fs_db_rulesets_destroy(femu_services_t *svc) {
  for (size_t i = 0U; i < svc->fs_db_ruleset_count; i++) fs_db_ruleset_clear(&svc->fs_db_rulesets[i]);
  svc->fs_db_ruleset_count = 0U;
}

static void detach_listeners(femu_services_t *svc);

void femu_services_destroy(femu_services_t *svc) {
  if (svc == NULL) return;
  detach_listeners(svc);
  femu_storage_clear_uploads(svc);
  tx_clear_all(svc);
  femu_fs_timeline_list_destroy(svc->fs_timelines);
  svc->fs_timelines = NULL;
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    femu_fs_timeline_list_destroy(svc->snap_fs_timelines[i]);
    svc->snap_fs_timelines[i] = NULL;
  }
  femu_btree_destroy(&svc->auth_store);
  femu_btree_destroy(&svc->storage_store);
  if (svc->active_rules != NULL) {
    femu_cel_destroy(svc->active_rules);
    svc->active_rules = NULL;
  }
  free(svc->active_rules_source);
  svc->active_rules_source = NULL;
  svc->active_rules_source_len = 0U;
  fs_db_rulesets_destroy(svc);
  (void)femu_services_set_storage_rules(svc, femu_slice_from_cstr(""), NULL, NULL);
  femu_fs_admin_destroy(svc->fs_admin);
  svc->fs_admin = NULL;
  femu_oidc_used_destroy(svc->oidc_used);
  svc->oidc_used = NULL;
  /* The session signing key is a secret: clear it with the non-elidable wipe rather than leaving it in freed state. */
  femu_rsa2048_wipe(&svc->auth_session_key);
  svc->auth_session_key_ready = false;
  memset(svc->auth_session_kid, 0, sizeof(svc->auth_session_kid));
}

static int find_svc_snap_slot(const femu_services_t *svc, femu_slice_t name) {
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (svc->snap_valid[i] && svc->snap_name_len[i] == name.len &&
        memcmp(svc->snap_name[i], name.ptr, name.len) == 0) {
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
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      if (!svc->snap_valid[i]) {
        slot = (int)i;
        break;
      }
    }
  }
  if (slot < 0) return FEMU_STORE_ERR_SNAPSHOT_LIMIT;

  femu_fs_timeline_t *captured = NULL;
  if (!femu_fs_timeline_capture(svc, NULL, &captured)) return FEMU_STORE_ERR_OOM;
  femu_cow_btree_t storage;
  if (!femu_session_scope_stage_default_storage(svc, &storage)) {
    femu_fs_timeline_list_destroy(captured);
    return FEMU_STORE_ERR_OOM;
  }
  if (!femu_appcheck_capture_dynamic_tokens(svc->appcheck, (size_t)slot)) {
    femu_btree_destroy(&storage);
    femu_fs_timeline_list_destroy(captured);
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
  return FEMU_STORE_OK;
}

femu_store_err_t femu_services_restore(femu_services_t *svc, femu_slice_t name) {
  int slot = find_svc_snap_slot(svc, name);
  if (slot < 0) return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  /* Pre-check both B+Trees have `name` before mutating either */
  bool auth_ok = false, st_ok = false;
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (svc->auth_store.snapshots[i].valid && svc->auth_store.snapshots[i].name_len == name.len &&
        memcmp(svc->auth_store.snapshots[i].name, name.ptr, name.len) == 0) {
      auth_ok = true;
    }
    if (svc->storage_store.snapshots[i].valid &&
        svc->storage_store.snapshots[i].name_len == name.len &&
        memcmp(svc->storage_store.snapshots[i].name, name.ptr, name.len) == 0) {
      st_ok = true;
    }
  }
  if (!auth_ok || !st_ok) return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  /* As for a reset: a restore neither rewinds the tenant sequence nor forgets a deletion. The store that replaces
   * the project's is built first, history included, so a restore that cannot write it changes nothing. */
  bool femu_auth_tenant_stage_replacement(femu_services_t *svc, const femu_slice_t *checkpoint, femu_cow_btree_t *out_next); /* femu_auth_tenant.c */
  femu_cow_btree_t auth_next, storage_next;
  if (!femu_auth_tenant_stage_replacement(svc, &name, &auth_next)) return FEMU_STORE_ERR_OOM;
  /* The named sessions of the control API keep what they own now (`Scope::AllExcept`), staged with the rest. */
  if (!femu_session_scope_stage_tree(&svc->storage_store, &name, &storage_next)) {
    femu_btree_destroy(&auth_next);
    return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  }
  /* Their Auth stores are their rows' (`femu_sessions_auth_store`) and are not in the daemon's tree. */
  if (!femu_session_scope_carry_named(svc, FEMU_SESSION_TREE_STORAGE, &svc->storage_store, &storage_next)) {
    femu_btree_destroy(&auth_next);
    femu_btree_destroy(&storage_next);
    return FEMU_STORE_ERR_OOM;
  }
  femu_fs_timeline_t *restored = NULL;
  if (!femu_fs_timeline_clone_list(svc->snap_fs_timelines[slot], &restored)) {
    femu_btree_destroy(&auth_next);
    femu_btree_destroy(&storage_next);
    return FEMU_STORE_ERR_OOM;
  }
  (void)femu_btree_restore(&svc->auth_store, name);
  femu_btree_adopt_fork(&svc->auth_store, &auth_next);
  /* The session key is process state and stays (store.rs `restore_into` 6403-6405); the project's store has no
   * lifecycle epoch to move on (store.rs 7009-7021, 6413 maps `None` to `None`). */
  (void)femu_btree_restore(&svc->storage_store, name);
  femu_btree_adopt_fork(&svc->storage_store, &storage_next);
  femu_storage_clear_uploads(svc);
  svc->next_uid_seq = svc->snap_uid_seq[slot];
  if (svc->next_oob_seq < svc->snap_oob_seq[slot]) {
    svc->next_oob_seq = svc->snap_oob_seq[slot];
  }
  svc->next_storage_gen = svc->snap_storage_gen[slot];
  femu_fs_timeline_replace(svc, NULL, restored);
  femu_services_bump_incarnation(svc);
  /* Replaces the dynamic debug tokens; the rotation after it drops the replaced state's observations. */
  (void)femu_appcheck_restore_dynamic_tokens(svc->appcheck, (size_t)slot);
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
  /* The named sessions of the control API keep what they own (`Scope::AllExcept`), staged with the rest. */
  femu_btree_init(&storage_next);
  /* Their Auth stores are their rows' (`femu_sessions_auth_store`) and are not in the daemon's tree. */
  if (!femu_session_scope_carry_named(svc, FEMU_SESSION_TREE_STORAGE, &svc->storage_store, &storage_next)) {
    femu_btree_destroy(&auth_next);
    femu_btree_destroy(&storage_next);
    return false;
  }
  femu_appcheck_pending_epoch_t *appcheck;
  if (!femu_appcheck_prepare_scoped_reset(svc->appcheck, appcheck_default_reset_includes, svc, &appcheck)) {
    femu_btree_destroy(&auth_next);
    femu_btree_destroy(&storage_next);
    return false;
  }
  /* The reference's session reset forgets the Admin catalog's databases, indexes and operations (`catalog.rs` `reset`). */
  femu_fs_admin_reset(svc->fs_admin);
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    svc->snap_valid[i] = false;
    svc->snap_name_len[i] = 0U;
    femu_fs_timeline_list_destroy(svc->snap_fs_timelines[i]);
    svc->snap_fs_timelines[i] = NULL;
    femu_appcheck_drop_dynamic_tokens_capture(svc->appcheck, i); /* The dynamic tokens themselves survive a reset */
    if (svc->auth_store.snapshots[i].valid) {
      femu_slice_t sn = femu_slice_from_bytes(
          (const uint8_t *)svc->auth_store.snapshots[i].name, svc->auth_store.snapshots[i].name_len);
      (void)femu_btree_delete_checkpoint(&svc->auth_store, sn);
    }
    if (svc->storage_store.snapshots[i].valid) {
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
  femu_storage_clear_uploads(svc);
  svc->next_uid_seq = 1ULL;
  svc->next_storage_gen = 1ULL;
  femu_fs_timeline_replace(svc, NULL, NULL);
  femu_services_bump_incarnation(svc);
  femu_appcheck_commit_scoped_reset(svc->appcheck, appcheck_default_reset_includes, svc, appcheck);
  /* The project's reset generation moves on: its used OIDC credentials are forgotten (`used_credential_key`). */
  femu_oidc_used_forget_daemon(svc->oidc_used);
  svc->oidc_daemon_generation++;
  return true;
}

static void bump_database_incarnation(femu_services_t *svc) {
  svc->db_incarnation++;
  svc->mutation_seq++;
}

void femu_services_bump_incarnation(femu_services_t *svc) {
  if (svc == NULL) return;
  svc->stream_epoch++;
  bump_database_incarnation(svc);
  for (femu_fs_timeline_t *item = svc->fs_timelines; item; item = item->next) {
    item->generation = svc->db_incarnation;
  }
  tx_clear_all(svc);
}

/* Microsecond-aligned monotonic commit timestamp (`store.rs:5387-5396`), strictly advancing
 * past both `last_commit_ns` AND any previously returned `last_read_ns` so a frozen clock
 * can never assign a new commit to an already-emitted `readTime`! */
static femu_i128_t next_firestore_commit_ns(const femu_services_t *svc, femu_slice_t project,
                                                femu_slice_t database, femu_i128_t now) {
  femu_timestamp_t ts = i128_to_ts(now);
  uint32_t aligned_nanos = ts.nanos - (ts.nanos % 1000U);
  femu_i128_t aligned = femu_i128_from_sec_nanos(ts.seconds, aligned_nanos);
  const femu_fs_timeline_t *item = fs_timeline_lookup(svc, project, database);
  if (item == NULL) return aligned;
  bool has_floor = false;
  femu_i128_t floor_ns = femu_i128_zero();
  if (item->has_commit) {
    floor_ns = item->commit_ns;
    has_floor = true;
  }
  if (item->has_read && (!has_floor || femu_i128_cmp(item->read_ns, floor_ns) > 0)) {
    femu_timestamp_t rts = i128_to_ts(item->read_ns);
    uint32_t r_aligned_nanos = rts.nanos - (rts.nanos % 1000U);
    floor_ns = femu_i128_from_sec_nanos(rts.seconds, r_aligned_nanos);
    has_floor = true;
  }
  if (has_floor && femu_i128_cmp(aligned, floor_ns) <= 0) {
    femu_i128_t bumped;
    if (femu_i128_checked_add(floor_ns, femu_i128_from_i64(1000LL), &bumped)) {
      return bumped;
    }
  }
  return aligned;
}

static femu_cel_err_t fs_set_default_rules(femu_services_t *svc, femu_slice_t rules_source,
                                           uint32_t *out_line, uint32_t *out_col,
                                           femu_cel_diagnostic_t *out_diagnostic) {
  if (svc == NULL) return FEMU_CEL_ERR_SYNTAX;
  if (rules_source.len == 0U) {
    if (svc->active_rules != NULL) {
      femu_cel_destroy(svc->active_rules);
      svc->active_rules = NULL;
    }
    free(svc->active_rules_source);
    svc->active_rules_source = NULL;
    svc->active_rules_source_len = 0U;
    return FEMU_CEL_OK;
  }

  femu_cel_ruleset_t *compiled = NULL;
  femu_cel_err_t err = femu_cel_compile_lone_with_diagnostic(
      rules_source, svc->profile.lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION, &compiled, out_line, out_col,
      out_diagnostic);
  if (err != FEMU_CEL_OK) return err;

  char *scopy = (char *)malloc(rules_source.len + 1U);
  if (scopy == NULL) {
    femu_cel_destroy(compiled);
    return FEMU_CEL_ERR_OOM;
  }
  memcpy(scopy, rules_source.ptr, rules_source.len);
  scopy[rules_source.len] = '\0';

  if (svc->active_rules != NULL) {
    femu_cel_destroy(svc->active_rules);
  }
  free(svc->active_rules_source);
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
  if (rules_source.len > 0U) {
    femu_cel_err_t err = femu_cel_compile_lone(
        rules_source, svc->profile.lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION, &compiled, out_line, out_col);
    if (err != FEMU_CEL_OK) return err;
    scopy = (char *)malloc(rules_source.len + 1U);
    if (scopy == NULL) {
      femu_cel_destroy(compiled);
      return FEMU_CEL_ERR_OOM;
    }
    memcpy(scopy, rules_source.ptr, rules_source.len);
    scopy[rules_source.len] = '\0';
  }
  if (svc->storage_rules != NULL) femu_cel_destroy(svc->storage_rules);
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
static const char kFsTimestampRange[] = "invalid value: timestamp: SecondsOutOfRange";
static void fs_put_rust_debug_str(svc_buf_t *b, femu_slice_t s);


static bool parse_i64_decimal_slice(femu_slice_t s, int64_t *out) {
  if (s.len == 0U || s.len > 24U) return false;
  size_t i = 0U;
  bool neg = false;
  if (s.ptr[0] == '-') {
    neg = true;
    i = 1U;
  }
  if (i >= s.len) return false;
  uint64_t acc = 0ULL;
  uint64_t lim = neg ? 9223372036854775808ULL : 9223372036854775807ULL;
  for (; i < s.len; i++) {
    if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
    uint64_t d = (uint64_t)(s.ptr[i] - '0');
    if (acc > (lim - d) / 10ULL) return false;
    acc = acc * 10ULL + d;
  }
  *out = neg ? (acc == 9223372036854775808ULL ? (-9223372036854775807LL - 1LL) : -(int64_t)acc)
             : (int64_t)acc;
  return true;
}

static bool fs_rust_parse_int(femu_slice_t text, int64_t min, int64_t max, int64_t *out);
static const char *fs_fmt(femu_arena_t *arena, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static size_t fs_after_first(femu_slice_t hay, size_t from, const char *needle);

/* A JSON conversion error precedes Firestore's map-key rules. Keep the protobuf path
 * on the stack and allocate only when rendering a diagnostic. */
typedef struct fs_json_value_path {
  const struct fs_json_value_path *parent;
  const char *prefix;
  size_t index;
  const char *suffix;
  femu_slice_t property;
  unsigned depth;
} fs_json_value_path_t;

static void fs_json_value_path_write(svc_buf_t *buf, const fs_json_value_path_t *path) {
  if (path->parent) fs_json_value_path_write(buf, path->parent);
  char index[32];
  (void)snprintf(index, sizeof(index), "[%zu]", path->index);
  (void)sbuf_puts(buf, path->prefix);
  (void)sbuf_puts(buf, index);
  (void)sbuf_puts(buf, path->suffix);
}

static const char *fs_finish_value_problem(svc_buf_t *buf, bool *out_oom) {
  femu_slice_t message;
  if (sbuf_finish_arena(buf, &message)) return (const char *)message.ptr;
  if (out_oom) *out_oom = true;
  return NULL;
}

static const char *fs_json_problem_at(femu_arena_t *arena, const fs_json_value_path_t *path, const char *field_suffix,
                                      femu_slice_t text, bool *out_oom) {
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  if (path) {
    (void)sbuf_puts(&buf, "Invalid value at '");
    fs_json_value_path_write(&buf, path);
    (void)sbuf_puts(&buf, field_suffix);
  } else {
    (void)sbuf_puts(&buf, "integerValue ");
  }
  (void)sbuf_put_json_str(&buf, text);
  if (!path) (void)sbuf_puts(&buf, " is not an int64");
  return fs_finish_value_problem(&buf, out_oom);
}

static const char *fs_json_unknown_value_problem(femu_arena_t *arena, const fs_json_value_path_t *path,
                                                 femu_slice_t key, bool *out_oom) {
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  if (path) {
    (void)sbuf_puts(&buf, "Invalid JSON payload received. Unknown name ");
    (void)sbuf_put_json_str(&buf, key);
    (void)sbuf_puts(&buf, " at '");
    fs_json_value_path_write(&buf, path);
    (void)sbuf_puts(&buf, "': Cannot find field.");
  } else {
    (void)sbuf_puts(&buf, "unknown value key ");
    fs_put_rust_debug_str(&buf, key);
  }
  return fs_finish_value_problem(&buf, out_oom);
}

static const char *fs_json_timestamp_value_problem(femu_arena_t *arena, const fs_json_value_path_t *path,
                                                   const femu_json_val_t *value, bool *out_oom) {
  if (value->kind != FEMU_JSON_STRING) return "timestamp must be an RFC 3339 string";
  femu_slice_t input = value->u.str_val;
  femu_i128_t time;
  size_t offset = 0U;
  if (femu_parse_rfc3339(input, &time, &offset) == FEMU_CLOCK_OK) {
    int64_t seconds = i128_to_ts(time).seconds;
    return seconds < FEMU_FS_MIN_TIMESTAMP_SECS || seconds > FEMU_FS_MAX_TIMESTAMP_SECS ? kFsTimestampRange : NULL;
  }
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  if (path && femu_fs_batch_zone_missing(input.ptr, input.len)) {
    (void)sbuf_puts(&buf, "Invalid value at '");
    fs_json_value_path_write(&buf, path);
    (void)sbuf_puts(&buf, ".timestamp_value' (type.googleapis.com/google.protobuf.Timestamp), Field 'timestampValue', "
                         "Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset.");
  } else {
    (void)sbuf_puts(&buf, "invalid timestamp ");
    fs_put_rust_debug_str(&buf, input);
    char suffix[96];
    (void)snprintf(suffix, sizeof(suffix), ": invalid RFC 3339 timestamp at byte %zu: expected %s",
                   offset, femu_rfc3339_expected(input, offset));
    (void)sbuf_puts(&buf, suffix);
  }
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
    double number;
    if (item->kind == FEMU_JSON_INT64) number = (double)item->u.int64_val;
    else if (item->kind == FEMU_JSON_DOUBLE) number = item->u.double_val;
    else return coordinates[i].type_problem;
    double bound = coordinates[i].bound;
    if (!isfinite(number) || number < -bound || number > bound) return coordinates[i].range_problem;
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

/* A field value holding a reference is checked after JSON conversion. Remember it while
 * walking so a malformed value elsewhere in the request keeps its earlier diagnostic. */
static uint32_t fs_stored_reference_error(femu_slice_t reference) {
  femu_doc_path_view_t view;
  femu_path_err_t error = femu_firestore_parse_document_path(reference, &view);
  bool improper = error == FEMU_PATH_ERR_ODD_SEGMENTS || error == FEMU_PATH_ERR_EMPTY_ID;
  bool separator = false;
  if (improper) {
    /* The path parser validates the project and database before diagnosing the descendant. */
    size_t database = fs_after_first(reference, sizeof("projects/") - 1U, "/databases/");
    size_t relative = fs_after_first(reference, database, "/documents/");
    // tmt:ignore[comparison-boundary:relative <= reference.len,comparison-margin:relative < ((unsigned long long)(reference.len) + 1ULL)] An empty suffix has no separator.
    separator = relative < reference.len && memchr(reference.ptr + relative, '/', reference.len - relative) != NULL;
  }
  return femu_fs_reference_error_kind(error == FEMU_PATH_ERR_MISSING_PREFIX, improper, separator);
}

static const char *fs_stored_reference_problem(fs_stored_value_diagnostic_t error, femu_arena_t *arena, bool *out_oom) {
  femu_slice_t reference = error.text;
  if (reference.len > 8192U) return NULL;
  bool has_pair = error.kind == 2U;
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

static bool fs_json_null_payload(const femu_json_val_t *payload) {
  if (payload->kind == FEMU_JSON_INT64) return payload->u.int64_val == 0;
  if (payload->kind == FEMU_JSON_STRING)
    return femu_slice_eq(payload->u.str_val, femu_slice_from_cstr("NULL_VALUE"));
  return payload->kind == FEMU_JSON_NULL;
}

/* A vector is one scalar despite the map and array used to encode it. */
static const femu_json_val_t *fs_vector_array_payload(const femu_json_val_t *fields) {
  if (!fields || fields->kind != FEMU_JSON_OBJECT || fields->u.object_val.count != 2U) return NULL;
  const femu_json_val_t *kind = femu_json_object_get(fields, femu_slice_from_cstr("__type__"));
  const femu_json_val_t *value = femu_json_object_get(fields, femu_slice_from_cstr("value"));
  const femu_json_val_t *name = femu_json_object_get(kind, femu_slice_from_cstr("stringValue"));
  if (!name || name->kind != FEMU_JSON_STRING || kind->u.object_val.count != 1U ||
      !femu_slice_eq(name->u.str_val, femu_slice_from_cstr("__vector__")) ||
      !value || value->kind != FEMU_JSON_OBJECT || value->u.object_val.count != 1U) return NULL;
  return femu_json_object_get(value, femu_slice_from_cstr("arrayValue"));
}

static const char *fs_json_value_problem_ex(const femu_json_val_t *v, const fs_json_value_path_t *path,
                                            femu_arena_t *arena, bool *out_oom, fs_stored_value_diagnostic_t *deferred) {
  if (v->kind != FEMU_JSON_OBJECT) return "a value must be an object with exactly one *Value key";
  if (v->u.object_val.count != 1U) return "a value must have exactly one *Value key";
  const femu_json_member_t *member = &v->u.object_val.members[0];
  const femu_json_val_t *payload = member->value;
  if (femu_slice_eq(member->key, femu_slice_from_cstr("integerValue"))) {
    if (payload->kind == FEMU_JSON_INT64) return NULL;
    if (payload->kind != FEMU_JSON_STRING)
      return payload->kind == FEMU_JSON_DOUBLE ? "integerValue must be an int64" : "integerValue must be a string or number";
    int64_t parsed;
    if (fs_rust_parse_int(payload->u.str_val, INT64_MIN, INT64_MAX, &parsed)) return NULL;
    return fs_json_problem_at(arena, path, ".integer_value' (TYPE_INT64), ", payload->u.str_val, out_oom);
  }
  if (femu_slice_eq(member->key, femu_slice_from_cstr("bytesValue")) ||
      femu_slice_eq(member->key, femu_slice_from_cstr("bytes_value"))) {
    if (payload->kind != FEMU_JSON_STRING) return "bytesValue must be a base64 string";
    if (femu_fs_create_bytes_valid(payload->u.str_val)) return NULL;
    if (!path) return "invalid base64";
    return fs_json_problem_at(arena, path, ".bytes_value' (TYPE_BYTES), Base64 decoding failed for ",
                              payload->u.str_val, out_oom);
  }
  if (femu_slice_eq(member->key, femu_slice_from_cstr("booleanValue")))
    return payload->kind == FEMU_JSON_BOOL ? NULL : "booleanValue must be a boolean";
  if (femu_slice_eq(member->key, femu_slice_from_cstr("referenceValue"))) {
    if (payload->kind != FEMU_JSON_STRING) return "referenceValue must be a string";
    if (deferred && !deferred->timestamp_range && deferred->kind == 0U) {
      deferred->kind = fs_stored_reference_error(payload->u.str_val);
      if (deferred->kind != 0U) deferred->text = payload->u.str_val;
    }
    return NULL;
  }
  if (femu_slice_eq(member->key, femu_slice_from_cstr("stringValue")))
    return payload->kind == FEMU_JSON_STRING ? NULL : "stringValue must be a string";
  if (femu_slice_eq(member->key, femu_slice_from_cstr("timestampValue"))) {
    const char *problem = fs_json_timestamp_value_problem(arena, path, payload, out_oom);
    /* Syntax fails during JSON conversion. Range checks follow conversion of every write. */
    if (deferred && problem == kFsTimestampRange) {
      if (deferred->kind == 0U) deferred->timestamp_range = true;
      return NULL;
    }
    return problem;
  }
  if (femu_slice_eq(member->key, femu_slice_from_cstr("geoPointValue"))) return fs_json_geopoint_problem(payload, NULL);
  if (femu_slice_eq(member->key, femu_slice_from_cstr("nullValue")))
    return fs_json_null_payload(payload) ? NULL : "nullValue must be null, a string, or an integer";
  if (femu_slice_eq(member->key, femu_slice_from_cstr("doubleValue"))) {
    if (payload->kind == FEMU_JSON_INT64 || payload->kind == FEMU_JSON_DOUBLE) return NULL;
    if (payload->kind != FEMU_JSON_STRING) return "doubleValue must be a number";
    double parsed;
    if (fs_parse_double_text(payload->u.str_val, &parsed)) return NULL;
    svc_buf_t buf;
    sbuf_init(&buf, arena, 128U);
    (void)sbuf_puts(&buf, "doubleValue ");
    fs_put_rust_debug_str(&buf, payload->u.str_val);
    (void)sbuf_puts(&buf, " is not a number");
    return fs_finish_value_problem(&buf, out_oom);
  }
  bool map = femu_slice_eq(member->key, femu_slice_from_cstr("mapValue"));
  if (!map && !femu_slice_eq(member->key, femu_slice_from_cstr("arrayValue")))
    return fs_json_unknown_value_problem(arena, path, member->key, out_oom);
  if (payload->kind != FEMU_JSON_OBJECT) return map ? "mapValue must be an object" : "arrayValue must be an object";
  const femu_json_val_t *items = femu_json_object_get(payload, femu_slice_from_cstr(map ? "fields" : "values"));
  if (!femu_fs_json_container_keys(payload->u.object_val.count, items != NULL)) return "Payload isn't valid for request.";
  const femu_json_val_t *vector = map ? fs_vector_array_payload(items) : NULL;
  fs_json_value_path_t vector_field;
  if (vector) {
    if (vector->kind != FEMU_JSON_OBJECT) return "arrayValue must be an object";
    items = femu_json_object_get(vector, femu_slice_from_cstr("values"));
    if (!femu_fs_json_container_keys(vector->u.object_val.count, items != NULL)) return "Payload isn't valid for request.";
    if (path) {
      vector_field = (fs_json_value_path_t){path, ".map_value.fields", 1U, ".value", path->property, path->depth};
      path = &vector_field;
    }
    map = false;
  }
  if (!vector && path && path->property.ptr && path->depth >= FEMU_MAX_NESTING_DEPTH) {
    const char *message = fs_fmt(arena, "FS-LIMIT-NESTED-MAP-ARRAY-DEPTH has maximum %u, got %u; property=%.*s",
                                 FEMU_MAX_NESTING_DEPTH, path->depth + 1U, (int)path->property.len,
                                 (const char *)path->property.ptr);
    if (!message && out_oom) *out_oom = true;
    return message;
  }
  if (!items || items->kind == FEMU_JSON_NULL) return NULL;
  if (items->kind != (map ? FEMU_JSON_OBJECT : FEMU_JSON_ARRAY)) return map ? "fields must be an object" : "arrayValue.values must be an array";
  size_t count = map ? items->u.object_val.count : items->u.array_val.count;
  for (size_t i = 0U; i < count; i++) {
    fs_json_value_path_t nested;
    if (path) {
      nested = (fs_json_value_path_t){path, map ? ".map_value.fields" : ".array_value.values", i, map ? ".value" : "",
                                      path->property, path->depth + (vector ? 0U : 1U)};
    }
    const femu_json_val_t *item = map ? items->u.object_val.members[i].value : &items->u.array_val.items[i];
    const char *message = fs_json_value_problem_ex(item, path ? &nested : NULL, arena, out_oom, deferred);
    if (message || (out_oom && *out_oom)) return message;
  }
  return NULL;
}

static const char *fs_json_value_problem(const femu_json_val_t *v, const fs_json_value_path_t *path, femu_arena_t *arena) {
  return fs_json_value_problem_ex(v, path, arena, NULL, NULL);
}

static const char *fs_document_value_problem(const femu_json_val_t *fields, const fs_json_value_path_t *write,
                                              femu_arena_t *arena, bool *out_oom, fs_stored_value_diagnostic_t *deferred) {
  if (!fields || fields->kind != FEMU_JSON_OBJECT) return NULL;
  for (size_t i = 0U; i < fields->u.object_val.count; i++) {
    fs_json_value_path_t field = {write, write ? ".update.fields" : "document.fields", i, ".value",
                                  fields->u.object_val.members[i].key, 0U};
    const char *problem = fs_json_value_problem_ex(fields->u.object_val.members[i].value, &field, arena, out_oom, deferred);
    if (problem || (out_oom && *out_oom)) return problem;
  }
  return NULL;
}

static const char *fs_writes_value_problem(const femu_json_val_t *writes, femu_arena_t *arena, bool *out_oom) {
  fs_stored_value_diagnostic_t deferred = {0};
  for (size_t i = 0U; i < writes->u.array_val.count; i++) {
    const femu_json_val_t *update = femu_json_object_get(&writes->u.array_val.items[i], femu_slice_from_cstr("update"));
    if (!update) continue;
    const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
    fs_json_value_path_t write = {.prefix = "writes", .index = i, .suffix = ""};
    const char *problem = fs_document_value_problem(fields, &write, arena, out_oom, &deferred);
    if (problem || *out_oom) return problem;
  }
  if (deferred.timestamp_range) return kFsTimestampRange;
  return deferred.kind ? fs_stored_reference_problem(deferred, arena, out_oom) : NULL;
}

/* The dispatcher clears this request-arena diagnostic before each request, including each bidi message. */
static _Thread_local const char *s_fs_map_detail;

static void fs_map_key_refusal(femu_arena_t *arena, uint32_t reason, femu_slice_t key) {
  switch (reason) {
    case 1U: s_fs_map_detail = "invalid field path: field name __name__ is reserved"; break;
    case 2U: s_fs_map_detail = "Field __type__ must be a string; founds LONG."; break;
    case 3U:
      for (size_t i = 0U; i < key.len;) {
        size_t width = femu_utf8_step(key.ptr, key.len, i);
        if (width == 0U) break;
        if (femu_utf8_has_control_char(femu_slice_from_bytes(key.ptr + i, width))) {
          s_fs_map_detail = fs_fmt(arena, "invalid field path: control character at byte %zu", i);
          break;
        }
        i += width;
      }
      break;
    case 4U: s_fs_map_detail = fs_fmt(arena, "field name '%.*s' is reserved.", (int)key.len, (const char *)key.ptr); break;
  }
}

static femu_codec_err_t fs_decode_pb_value(femu_slice_t wire, femu_arena_t *arena, femu_value_t *out) {
  femu_map_key_error_t problem;
  femu_codec_err_t err = femu_pb_decode_firestore_value_ex(wire, arena, out, &problem);
  if (problem.reason) fs_map_key_refusal(arena, problem.reason, problem.key);
  return err;
}

static bool json_to_value_depth(const femu_json_val_t *jv,
                                femu_arena_t *arena,
                                uint32_t depth,
                                femu_value_t *out_val,
                                bool *io_oom) {
  if (jv == NULL || jv->kind != FEMU_JSON_OBJECT || depth > FEMU_MAX_NESTING_DEPTH) {
    return false;
  }
  if (jv->u.object_val.count != 1U) {
    return false;
  }
  memset(out_val, 0, sizeof(*out_val));
  femu_slice_t tag = jv->u.object_val.members[0].key;
  const femu_json_val_t *pay = jv->u.object_val.members[0].value;

  if (femu_slice_eq(tag, femu_slice_from_cstr("nullValue"))) {
    out_val->kind = FEMU_VAL_NULL;
    return fs_json_null_payload(pay);
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("booleanValue"))) {
    if (pay->kind != FEMU_JSON_BOOL) return false;
    out_val->kind = FEMU_VAL_BOOL;
    out_val->u.bool_val = pay->u.bool_val;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("integerValue"))) {
    int64_t iv = 0LL;
    if (pay->kind == FEMU_JSON_INT64) iv = pay->u.int64_val;
    else if (pay->kind == FEMU_JSON_STRING) {
      if (!fs_rust_parse_int(pay->u.str_val, INT64_MIN, INT64_MAX, &iv)) return false;
    } else {
      return false;
    }
    out_val->kind = FEMU_VAL_INT64;
    out_val->u.int64_val = iv;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("doubleValue"))) {
    double dv = 0.0;
    if (pay->kind == FEMU_JSON_DOUBLE) dv = pay->u.double_val;
    else if (pay->kind == FEMU_JSON_INT64) dv = (double)pay->u.int64_val;
    else if (pay->kind == FEMU_JSON_STRING) {
      if (!fs_parse_double_text(pay->u.str_val, &dv)) return false;
    } else {
      return false;
    }
    out_val->kind = FEMU_VAL_DOUBLE;
    out_val->u.double_val = dv;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("timestampValue"))) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_i128_t inst;
    if (femu_parse_rfc3339(pay->u.str_val, &inst, NULL) != FEMU_CLOCK_OK) return false;
    out_val->kind = FEMU_VAL_TIMESTAMP;
    out_val->u.timestamp_val = i128_to_ts(inst);
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("stringValue"))) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    out_val->kind = FEMU_VAL_STRING;
    out_val->u.slice_val = svc_arena_dup(arena, pay->u.str_val);
    if (out_val->u.slice_val.ptr == NULL) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("bytesValue"))) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_slice_t raw;
    femu_crypto_err_t cerr = femu_base64_std_decode(pay->u.str_val, arena, &raw);
    if (cerr != FEMU_CRYPTO_OK) {
      if (cerr == FEMU_CRYPTO_ERR_OOM && io_oom != NULL) *io_oom = true;
      return false;
    }
    out_val->kind = FEMU_VAL_BYTES;
    out_val->u.slice_val = raw;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("referenceValue"))) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_doc_path_view_t vw;
    if (femu_firestore_parse_document_path(pay->u.str_val, &vw) != FEMU_PATH_OK) return false;
    out_val->kind = FEMU_VAL_REFERENCE;
    out_val->u.slice_val = svc_arena_dup(arena, pay->u.str_val);
    if (out_val->u.slice_val.ptr == NULL) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("geoPointValue"))) {
    return fs_json_geopoint_problem(pay, out_val) == NULL;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("arrayValue"))) {
    if (depth >= FEMU_MAX_NESTING_DEPTH || pay->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jvals = femu_json_object_get(pay, femu_slice_from_cstr("values"));
    if (!femu_fs_json_container_keys(pay->u.object_val.count, jvals != NULL)) return false;
    if (jvals == NULL || jvals->kind == FEMU_JSON_NULL) {
      out_val->kind = FEMU_VAL_ARRAY;
      return true;
    }
    if (jvals->kind != FEMU_JSON_ARRAY) return false;
    size_t cnt = jvals->u.array_val.count;
    femu_value_t *items = NULL;
    if (cnt > 0U) {
      items = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (items == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        if (!json_to_value_depth(&jvals->u.array_val.items[i], arena, depth + 1U, &items[i], io_oom)) {
          return false;
        }
      }
    }
    out_val->kind = FEMU_VAL_ARRAY;
    out_val->u.array_val.items = items;
    out_val->u.array_val.count = cnt;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("mapValue"))) {
    if (pay->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jfields = femu_json_object_get(pay, femu_slice_from_cstr("fields"));
    if (!femu_fs_json_container_keys(pay->u.object_val.count, jfields != NULL)) return false;
    if (jfields == NULL || jfields->kind == FEMU_JSON_NULL) {
      if (depth >= FEMU_MAX_NESTING_DEPTH) return false;
      out_val->kind = FEMU_VAL_MAP;
      return true;
    }
    if (jfields->kind != FEMU_JSON_OBJECT) return false;
    /* Check Vector sentinel `{"__type__":{"stringValue":"__vector__"},"value":{"arrayValue":...}}`
     * BEFORE `depth >= FEMU_MAX_NESTING_DEPTH` (`decode.rs:270-300`: Vector is a scalar value). */
    if (jfields->u.object_val.count == 2U) {
      const femu_json_val_t *jt = femu_json_object_get(jfields, femu_slice_from_cstr("__type__"));
      const femu_json_val_t *jv_arr = femu_json_object_get(jfields, femu_slice_from_cstr("value"));
      femu_value_t tv, av;
      if (jt != NULL && jv_arr != NULL &&
          json_to_value_depth(jt, arena, 0U, &tv, io_oom) && tv.kind == FEMU_VAL_STRING &&
          femu_slice_eq(tv.u.slice_val, femu_slice_from_cstr("__vector__")) &&
          json_to_value_depth(jv_arr, arena, 0U, &av, io_oom) && av.kind == FEMU_VAL_ARRAY) {
        size_t dcnt = av.u.array_val.count;
        if (dcnt == 0U || dcnt > FEMU_MAX_VECTOR_DIMENSIONS) return false;
        double *dims = (double *)femu_arena_alloc(arena, dcnt * sizeof(double));
        if (dims == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < dcnt; i++) {
          const femu_value_t *el = &av.u.array_val.items[i];
          if (el->kind == FEMU_VAL_DOUBLE) {
            if (isnan(el->u.double_val)) return false;
            dims[i] = el->u.double_val;
          } else if (el->kind == FEMU_VAL_INT64) {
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
    if (cnt > 0U) {
      ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (ents == NULL || vs == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        femu_slice_t k = jfields->u.object_val.members[i].key;
        const femu_json_val_t *child = jfields->u.object_val.members[i].value;
        bool integer = child->kind == FEMU_JSON_OBJECT && child->u.object_val.count == 1U &&
                       femu_json_object_get(child, femu_slice_from_cstr("integerValue")) != NULL;
        uint32_t reason = femu_fs_map_key_classify(k, integer);
        if (reason) {
          fs_map_key_refusal(arena, reason, k);
          return false;
        }
        if (!json_to_value_depth(jfields->u.object_val.members[i].value, arena, depth + 1U, &vs[i], io_oom)) {
          return false;
        }
        ents[i].key = svc_arena_dup(arena, k);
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

static bool fs_json_to_value_ex(const femu_json_val_t *jv,
                                femu_arena_t *arena,
                                femu_value_t *out_val,
                                bool *io_oom) {
  return json_to_value_depth(jv, arena, 0U, out_val, io_oom);
}

bool femu_fs_json_to_value(const femu_json_val_t *jv, femu_arena_t *arena, femu_value_t *out_val) {
  return json_to_value_depth(jv, arena, 0U, out_val, NULL);
}

static bool write_value_json(svc_buf_t *b, const femu_value_t *fv) {
  switch (fv->kind) {
    case FEMU_VAL_NULL:
      return sbuf_puts(b, "{\"nullValue\":null}");
    case FEMU_VAL_BOOL:
      return sbuf_puts(b, fv->u.bool_val ? "{\"booleanValue\":true}" : "{\"booleanValue\":false}");
    case FEMU_VAL_INT64: {
      char tmp[64];
      int n = snprintf(tmp, sizeof(tmp), "{\"integerValue\":\"%" PRId64 "\"}", fv->u.int64_val);
      return sbuf_put(b, tmp, (size_t)n);
    }
    case FEMU_VAL_DOUBLE: {
      if (isnan(fv->u.double_val)) return sbuf_puts(b, "{\"doubleValue\":\"NaN\"}");
      if (isinf(fv->u.double_val)) {
        return sbuf_puts(b, fv->u.double_val < 0.0 ? "{\"doubleValue\":\"-Infinity\"}"
                                                   : "{\"doubleValue\":\"Infinity\"}");
      }
      /* `rest/json.rs` value_to_json: `json!({"doubleValue": d})`, serde_json's shortest text. */
      char num[FEMU_JSON_F64_MAX_BYTES];
      size_t n = femu_json_format_f64(fv->u.double_val, num);
      return n > 0U && sbuf_puts(b, "{\"doubleValue\":") && sbuf_put(b, num, n) && sbuf_put_byte(b, '}');
    }
    case FEMU_VAL_TIMESTAMP: {
      char rfc[FEMU_RFC3339_MAX_BYTES];
      femu_i128_t inst = femu_i128_from_sec_nanos(fv->u.timestamp_val.seconds, fv->u.timestamp_val.nanos);
      if (femu_format_rfc3339(inst, true, rfc, NULL) != FEMU_CLOCK_OK) return false;
      return sbuf_puts(b, "{\"timestampValue\":\"") && sbuf_puts(b, rfc) && sbuf_puts(b, "\"}");
    }
    case FEMU_VAL_STRING:
      return sbuf_puts(b, "{\"stringValue\":") &&
             sbuf_put_json_str(b, fv->u.slice_val) &&
             sbuf_put_byte(b, '}');
    case FEMU_VAL_BYTES: {
      femu_slice_t b64;
      if (femu_base64_std_encode(fv->u.slice_val, b->arena, &b64) != FEMU_CRYPTO_OK) return false;
      return sbuf_puts(b, "{\"bytesValue\":\"") &&
             sbuf_put(b, b64.ptr, b64.len) &&
             sbuf_puts(b, "\"}");
    }
    case FEMU_VAL_REFERENCE:
      return sbuf_puts(b, "{\"referenceValue\":") &&
             sbuf_put_json_str(b, fv->u.slice_val) &&
             sbuf_put_byte(b, '}');
    case FEMU_VAL_GEOPOINT: {
      /* `rest/json.rs` value_to_json: a coordinate whose bits are zero is left out, as proto3 JSON
       * leaves out a default value (`-0.0` is kept). */
      const double coords[2] = {fv->u.geopoint_val.latitude, fv->u.geopoint_val.longitude};
      static const char *const kNames[2] = {"\"latitude\":", "\"longitude\":"};
      if (!sbuf_puts(b, "{\"geoPointValue\":{")) return false;
      bool first = true;
      for (size_t c = 0U; c < 2U; c++) {
        if (coords[c] == 0.0 && !signbit(coords[c])) continue;
        char num[FEMU_JSON_F64_MAX_BYTES];
        size_t n = femu_json_format_f64(coords[c], num);
        if (n == 0U || (!first && !sbuf_put_byte(b, ',')) || !sbuf_puts(b, kNames[c]) || !sbuf_put(b, num, n)) {
          return false;
        }
        first = false;
      }
      return sbuf_puts(b, "}}");
    }
    case FEMU_VAL_ARRAY: {
      if (!sbuf_puts(b, "{\"arrayValue\":{")) return false;
      if (fv->u.array_val.count > 0U) {
        if (!sbuf_puts(b, "\"values\":[")) return false;
        for (size_t i = 0U; i < fv->u.array_val.count; i++) {
          if (i > 0U && !sbuf_put_byte(b, ',')) return false;
          if (!write_value_json(b, &fv->u.array_val.items[i])) return false;
        }
        if (!sbuf_put_byte(b, ']')) return false;
      }
      return sbuf_puts(b, "}}");
    }
    case FEMU_VAL_VECTOR: {
      if (!sbuf_puts(b, "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[")) {
        return false;
      }
      for (size_t i = 0U; i < fv->u.vector_val.count; i++) {
        if (i > 0U && !sbuf_put_byte(b, ',')) return false;
        char num[FEMU_JSON_F64_MAX_BYTES];
        size_t n = femu_json_format_f64(fv->u.vector_val.dims[i], num);
        if (n == 0U || !sbuf_puts(b, "{\"doubleValue\":") || !sbuf_put(b, num, n) || !sbuf_put_byte(b, '}')) {
          return false;
        }
      }
      return sbuf_puts(b, "]}}}}}") ;
    }
    case FEMU_VAL_MAP: {
      if (!sbuf_puts(b, "{\"mapValue\":{")) return false;
      if (fv->u.map_val.count > 0U) {
        if (!sbuf_puts(b, "\"fields\":{")) return false;
        for (size_t i = 0U; i < fv->u.map_val.count; i++) {
          if (i > 0U && !sbuf_put_byte(b, ',')) return false;
          if (!sbuf_put_json_str(b, fv->u.map_val.entries[i].key) ||
              !sbuf_put_byte(b, ':') ||
              !write_value_json(b, fv->u.map_val.entries[i].value)) {
            return false;
          }
        }
        if (!sbuf_put_byte(b, '}')) return false;
      }
      return sbuf_puts(b, "}}");
    }
  }
  return false;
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
  switch (jv->kind) {
    case FEMU_JSON_NULL:
      out->kind = FEMU_VAL_NULL;
      return true;
    case FEMU_JSON_BOOL:
      out->kind = FEMU_VAL_BOOL;
      out->u.bool_val = jv->u.bool_val;
      return true;
    case FEMU_JSON_INT64:
      out->kind = FEMU_VAL_INT64;
      out->u.int64_val = jv->u.int64_val;
      return true;
    case FEMU_JSON_UINT64:
      out->kind = FEMU_VAL_DOUBLE;
      out->u.double_val = (double)jv->u.uint64_val;
      return true;
    case FEMU_JSON_DOUBLE:
      out->kind = FEMU_VAL_DOUBLE;
      out->u.double_val = jv->u.double_val;
      return true;
    case FEMU_JSON_STRING:
      out->kind = FEMU_VAL_STRING;
      out->u.slice_val = svc_arena_dup(arena, jv->u.str_val);
      if (out->u.slice_val.ptr == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      return true;
    case FEMU_JSON_ARRAY: {
      size_t cnt = jv->u.array_val.count;
      femu_value_t *arr = NULL;
      if (cnt > 0U) {
        arr = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
        if (arr == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
          if (!plain_json_to_fs_value_ex(&jv->u.array_val.items[i], arena, &arr[i], io_oom)) return false;
        }
      }
      out->kind = FEMU_VAL_ARRAY;
      out->u.array_val.items = arr;
      out->u.array_val.count = cnt;
      return true;
    }
    case FEMU_JSON_OBJECT: {
      size_t cnt = jv->u.object_val.count;
      femu_map_entry_t *ents = NULL;
      if (cnt > 0U) {
        ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
        femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
        if (ents == NULL || vs == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
          if (!plain_json_to_fs_value_ex(jv->u.object_val.members[i].value, arena, &vs[i], io_oom)) return false;
          ents[i].key = svc_arena_dup(arena, jv->u.object_val.members[i].key);
          if (ents[i].key.ptr == NULL) {
            if (io_oom != NULL) *io_oom = true;
            return false;
          }
          ents[i].value = &vs[i];
        }
      }
      out->kind = FEMU_VAL_MAP;
      out->u.map_val.entries = ents;
      out->u.map_val.count = cnt;
      return true;
    }
  }
  return false;
}

static bool plain_json_to_fs_value(const femu_json_val_t *jv,
                                   femu_arena_t *arena,
                                   femu_value_t *out) {
  return plain_json_to_fs_value_ex(jv, arena, out, NULL);
}

/* --- FieldPath & DocumentMask Helpers --- */

static size_t split_field_path(femu_slice_t fp, femu_slice_t out_segs[32]) {
  size_t cnt = 0U;
  size_t i = 0U;
  while (i < fp.len && cnt < 32U) {
    if (fp.ptr[i] == '`') {
      i++;
      size_t st = i;
      while (i < fp.len && fp.ptr[i] != '`') i++;
      out_segs[cnt++] = femu_slice_from_bytes(fp.ptr + st, i - st);
      if (i < fp.len && fp.ptr[i] == '`') i++;
      if (i < fp.len && fp.ptr[i] == '.') i++;
    } else {
      size_t st = i;
      while (i < fp.len && fp.ptr[i] != '.') i++;
      out_segs[cnt++] = femu_slice_from_bytes(fp.ptr + st, i - st);
      if (i < fp.len && fp.ptr[i] == '.') i++;
    }
  }
  return cnt;
}

static const femu_value_t *lookup_field_path(const femu_value_t *fields_map, femu_slice_t fp) {
  femu_slice_t segs[32];
  size_t scnt = split_field_path(fp, segs);
  if (scnt == 0U) return NULL;
  const femu_value_t *cur = fields_map;
  for (size_t s = 0U; s < scnt; s++) {
    if (cur == NULL || cur->kind != FEMU_VAL_MAP) return NULL;
    const femu_value_t *found = NULL;
    for (size_t i = 0U; i < cur->u.map_val.count; i++) {
      if (femu_slice_eq(cur->u.map_val.entries[i].key, segs[s])) {
        found = cur->u.map_val.entries[i].value;
        break;
      }
    }
    if (found == NULL) return NULL;
    cur = found;
  }
  return cur;
}

static int cmp_map_entry_key(const void *a, const void *b) {
  const femu_map_entry_t *ea = (const femu_map_entry_t *)a;
  const femu_map_entry_t *eb = (const femu_map_entry_t *)b;
  return femu_slice_cmp(ea->key, eb->key);
}

static bool map_set_child(femu_value_t *map, const femu_slice_t *segs, size_t seg_cnt,
                          const femu_value_t *new_val, femu_arena_t *arena, femu_value_t sub_map);

static bool map_set_path(femu_value_t *map,
                         const femu_slice_t *segs,
                         size_t seg_cnt,
                         const femu_value_t *new_val, /* NULL = delete leaf */
                         femu_arena_t *arena) {
  if (seg_cnt == 0U || map->kind != FEMU_VAL_MAP) return false;
  femu_slice_t head = segs[0];

  ssize_t found_idx = -1;
  for (size_t i = 0U; i < map->u.map_val.count; i++) {
    if (femu_slice_eq(map->u.map_val.entries[i].key, head)) {
      found_idx = (ssize_t)i;
      break;
    }
  }

  if (seg_cnt == 1U) {
    if (new_val == NULL) {
      /* Delete key if present */
      if (found_idx < 0) return true;
      size_t cnt = map->u.map_val.count;
      femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, (cnt <= 1U ? 1U : cnt - 1U) * sizeof(femu_map_entry_t));
      if (ents == NULL) return false;
      size_t k = 0U;
      for (size_t i = 0U; i < cnt; i++) {
        if ((ssize_t)i != found_idx) ents[k++] = map->u.map_val.entries[i];
      }
      map->u.map_val.entries = ents;
      map->u.map_val.count = k;
      return true;
    }

    femu_value_t *vcopy = (femu_value_t *)femu_arena_alloc(arena, sizeof(femu_value_t));
    if (vcopy == NULL) return false;
    *vcopy = *new_val;

    size_t cnt = map->u.map_val.count;
    size_t ncnt = found_idx >= 0 ? cnt : (cnt + 1U);
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, ncnt * sizeof(femu_map_entry_t));
    if (ents == NULL) return false;
    if (cnt > 0U) memcpy(ents, map->u.map_val.entries, cnt * sizeof(femu_map_entry_t));
    if (found_idx >= 0) {
      ents[found_idx].value = vcopy;
    } else {
      ents[cnt].key = svc_arena_dup(arena, head);
      if (ents[cnt].key.ptr == NULL) return false;
      ents[cnt].value = vcopy;
      qsort(ents, ncnt, sizeof(femu_map_entry_t), cmp_map_entry_key);
    }
    map->u.map_val.entries = ents;
    map->u.map_val.count = ncnt;
    return true;
  }

  /* Nested path `segs[0].segs[1..]` */
  femu_value_t sub_map;
  memset(&sub_map, 0, sizeof(sub_map));
  sub_map.kind = FEMU_VAL_MAP;
  if (found_idx >= 0 && map->u.map_val.entries[found_idx].value->kind == FEMU_VAL_MAP) {
    sub_map = *map->u.map_val.entries[found_idx].value;
  } else if (new_val == NULL) {
    return true;
  }
  return map_set_child(map, segs, seg_cnt, new_val, arena, sub_map);
}

static bool map_set_child(femu_value_t *map, const femu_slice_t *segs, size_t seg_cnt,
                          const femu_value_t *new_val, femu_arena_t *arena, femu_value_t sub_map) {
  /* A successful edit replaces the entry array even when deleting its last element.
   * A missing descendant leaves it unchanged, so no ancestor needs a copy. */
  const femu_map_entry_t *original = sub_map.u.map_val.entries;
  if (!map_set_path(&sub_map, segs + 1U, seg_cnt - 1U, new_val, arena)) return false;
  if (sub_map.u.map_val.entries == original) return true;
  return map_set_path(map, segs, 1U, &sub_map, arena);
}

static bool apply_projection_mask(const femu_value_t *src_map,
                                  const femu_fs_mask_t *mask,
                                  femu_arena_t *arena,
                                  femu_value_t *out_map) {
  if (mask == NULL || mask->count == 0U) {
    *out_map = *src_map;
    return true;
  }
  memset(out_map, 0, sizeof(*out_map));
  out_map->kind = FEMU_VAL_MAP;
  for (size_t i = 0U; i < mask->count; i++) {
    const femu_value_t *v = lookup_field_path(src_map, mask->field_paths[i]);
    if (v != NULL) {
      femu_slice_t segs[32];
      size_t scnt = split_field_path(mask->field_paths[i], segs);
      if (scnt > 0U && !map_set_path(out_map, segs, scnt, v, arena)) return false;
    }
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
    for (size_t i = 0U; i < projected.u.map_val.count; i++) {
      if (i > 0U && !sbuf_put_byte(&b, ',')) { sbuf_free(&b); return false; }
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

static size_t put_varint(uint8_t out[10], uint64_t v) {
  size_t n = 0U;
  while (v >= 0x80ULL) {
    out[n++] = (uint8_t)(0x80U | (v & 0x7FU));
    v >>= 7U;
  }
  out[n++] = (uint8_t)v;
  return n;
}

static bool sbuf_put_varint(svc_buf_t *b, uint64_t v) {
  uint8_t tmp[10];
  size_t n = put_varint(tmp, v);
  return sbuf_put(b, tmp, n);
}

static bool sbuf_put_tag_len(svc_buf_t *b, uint32_t field_no, size_t len) {
  return sbuf_put_varint(b, ((uint64_t)field_no << 3U) | 2ULL) &&
         sbuf_put_varint(b, (uint64_t)len);
}

static bool encode_pb_value_mode(svc_buf_t *b, const femu_value_t *fv, uint32_t depth, bool canonical);

static bool encode_pb_map_entry_mode(svc_buf_t *b, femu_slice_t key, const femu_value_t *val, uint32_t field_no, uint32_t depth, bool canonical) {
  svc_buf_t vb;
  sbuf_init(&vb, b->arena, 64U);
  if (!encode_pb_value_mode(&vb, val, depth, canonical)) {
    sbuf_free(&vb);
    return false;
  }
  uint8_t kl[10], vl[10];
  size_t kl_n = put_varint(kl, (uint64_t)key.len);
  size_t vl_n = put_varint(vl, (uint64_t)vb.len);
  uint64_t entry_size = femu_pipeline_sat_add((uint64_t)key.len, (uint64_t)vb.len);
  entry_size = femu_pipeline_sat_add(entry_size, (uint64_t)(2U + kl_n + vl_n));
  if (entry_size == UINT64_MAX || entry_size > SIZE_MAX) { sbuf_free(&vb); return false; }
  size_t entry_len = (size_t)entry_size;
  bool ok = sbuf_put_tag_len(b, field_no, entry_len) &&
            sbuf_put_byte(b, 0x0AU) && sbuf_put(b, kl, kl_n) && sbuf_put(b, key.ptr, key.len) &&
            sbuf_put_byte(b, 0x12U) && sbuf_put(b, vl, vl_n) && sbuf_put(b, vb.buf, vb.len);
  sbuf_free(&vb);
  return ok;
}

static bool encode_pb_timestamp_msg(svc_buf_t *b, uint32_t field_no, femu_timestamp_t ts) {
  uint8_t sub[24];
  size_t sp = 0U;
  if (ts.seconds != 0LL) {
    sub[sp++] = 0x08U;
    sp += put_varint(sub + sp, (uint64_t)ts.seconds);
  }
  if (ts.nanos != 0U) {
    sub[sp++] = 0x10U;
    sp += put_varint(sub + sp, (uint64_t)ts.nanos);
  }
  return sbuf_put_tag_len(b, field_no, sp) && sbuf_put(b, sub, sp);
}

static bool encode_pb_geopoint_mode(svc_buf_t *b, double latitude, double longitude, bool canonical) {
  uint8_t gp[20];
  size_t p = 0U;
  if (!canonical || latitude != 0.0) {
    gp[p++] = 0x09U;
    memcpy(gp + p, &latitude, 8U);
    p += 8U;
  }
  if (!canonical || longitude != 0.0) {
    gp[p++] = 0x11U;
    memcpy(gp + p, &longitude, 8U);
    p += 8U;
  }
  return sbuf_put_tag_len(b, 8U, p) && sbuf_put(b, gp, p);
}

static bool encode_pb_value_mode(svc_buf_t *b, const femu_value_t *fv, uint32_t depth, bool canonical) {
  if (depth > FEMU_MAX_NESTING_DEPTH + 2U) return false;
  switch (fv->kind) {
    case FEMU_VAL_NULL:
      /* `11: null_value = 0` (`0x58, 0x00`) */
      return sbuf_put_byte(b, 0x58U) && sbuf_put_byte(b, 0x00U);
    case FEMU_VAL_BOOL:
      return sbuf_put_byte(b, 0x08U) && sbuf_put_byte(b, fv->u.bool_val ? 1U : 0U);
    case FEMU_VAL_INT64:
      return sbuf_put_byte(b, 0x10U) && sbuf_put_varint(b, (uint64_t)fv->u.int64_val);
    case FEMU_VAL_DOUBLE:
      return sbuf_put_byte(b, 0x19U) && sbuf_put(b, &fv->u.double_val, 8U);
    case FEMU_VAL_TIMESTAMP:
      return encode_pb_timestamp_msg(b, 10U, fv->u.timestamp_val);
    case FEMU_VAL_STRING:
      return sbuf_put_tag_len(b, 17U, fv->u.slice_val.len) &&
             sbuf_put(b, fv->u.slice_val.ptr, fv->u.slice_val.len);
    case FEMU_VAL_BYTES:
      return sbuf_put_tag_len(b, 18U, fv->u.slice_val.len) &&
             sbuf_put(b, fv->u.slice_val.ptr, fv->u.slice_val.len);
    case FEMU_VAL_REFERENCE:
      return sbuf_put_tag_len(b, 5U, fv->u.slice_val.len) &&
             sbuf_put(b, fv->u.slice_val.ptr, fv->u.slice_val.len);
    case FEMU_VAL_GEOPOINT:
      return encode_pb_geopoint_mode(b, fv->u.geopoint_val.latitude, fv->u.geopoint_val.longitude, canonical);
    case FEMU_VAL_ARRAY: {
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
      bool ok = sbuf_put_tag_len(b, 9U, ab.len) && sbuf_put(b, ab.buf, ab.len);
      sbuf_free(&ab);
      return ok;
    }
    case FEMU_VAL_VECTOR: {
      /* Encode Vector sentinel as MapValue `{ "__type__": "__vector__", "value": [dims...] }` */
      femu_value_t *items = (femu_value_t *)femu_arena_alloc(b->arena, fv->u.vector_val.count * sizeof(femu_value_t));
      if (items == NULL) return false;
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
    case FEMU_VAL_MAP: {
      svc_buf_t mb;
      sbuf_init(&mb, b->arena, 64U);
      for (size_t i = 0U; i < fv->u.map_val.count; i++) {
        if (!encode_pb_map_entry_mode(
                &mb, fv->u.map_val.entries[i].key, fv->u.map_val.entries[i].value, 1U, depth + 1U, canonical)) {
          sbuf_free(&mb);
          return false;
        }
      }
      bool ok = sbuf_put_tag_len(b, 6U, mb.len) && sbuf_put(b, mb.buf, mb.len);
      sbuf_free(&mb);
      return ok;
    }
  }
  return false;
}

static bool encode_pb_value(svc_buf_t *b, const femu_value_t *fv, uint32_t depth) {
  return encode_pb_value_mode(b, fv, depth, false);
}

static bool encode_pb_map_entry(svc_buf_t *b, femu_slice_t key, const femu_value_t *val, uint32_t field_no, uint32_t depth) {
  return encode_pb_map_entry_mode(b, key, val, field_no, depth, false);
}

bool femu_fs_doc_to_pb(const femu_fs_doc_t *doc,
                       const femu_fs_mask_t *mask,
                       femu_arena_t *arena,
                       femu_slice_t *out_pb) {
  femu_value_t projected;
  if (!apply_projection_mask(&doc->fields_map, mask, arena, &projected)) return false;

  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  if (!sbuf_put_tag_len(&b, 1U, doc->name.len) || !sbuf_put(&b, doc->name.ptr, doc->name.len)) {
    sbuf_free(&b);
    return false;
  }
  for (size_t i = 0U; i < projected.u.map_val.count; i++) {
    if (!encode_pb_map_entry(
            &b, projected.u.map_val.entries[i].key, projected.u.map_val.entries[i].value, 2U, 0U)) {
      sbuf_free(&b);
      return false;
    }
  }
  if ((doc->create_time.seconds != 0LL || doc->create_time.nanos != 0U) &&
      !encode_pb_timestamp_msg(&b, 3U, doc->create_time)) {
    sbuf_free(&b);
    return false;
  }
  if ((doc->update_time.seconds != 0LL || doc->update_time.nanos != 0U) &&
      !encode_pb_timestamp_msg(&b, 4U, doc->update_time)) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_pb);
}

/* Decode repeated `entry_field_no: MapEntry { 1: string key, 2: Value value }` directly at
 * top-level `depth = 0` so `Document.fields` does not consume a synthetic outer `MapValue` level! */
static bool decode_pb_doc_entries(femu_slice_t pb_buf,
                                  uint32_t entry_field_no,
                                  bool parse_doc_name,
                                  femu_arena_t *arena,
                                  femu_slice_t *out_name,
                                  femu_value_t *out_fields_map,
                                  bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  if (out_name != NULL) *out_name = femu_slice_from_bytes(NULL, 0U);
  memset(out_fields_map, 0, sizeof(*out_fields_map));
  out_fields_map->kind = FEMU_VAL_MAP;
  if (pb_buf.len > (size_t)UINT32_MAX) return false;

  /* Copy `pb_buf` into `arena` once so all zero-copy slices inside `out_fields_map` live in `arena` */
  femu_slice_t owned_pb = svc_arena_dup(arena, pb_buf);
  if (pb_buf.len > 0U && owned_pb.ptr == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  uint32_t pos = 0U;
  uint32_t lim = (uint32_t)owned_pb.len;
  size_t entry_cnt = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wtype = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &fno, &wtype, &next) != 0U) {
      return false;
    }
    pos = next;
    if (parse_doc_name && fno == 1U && wtype == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      femu_slice_t nm = femu_slice_from_bytes(owned_pb.ptr + pf, (size_t)(pl - pf));
      if (nm.len > 0U && !femu_utf8_validate(nm.ptr, nm.len)) return false;
      if (out_name != NULL) *out_name = nm;
      pos = pl;
    } else if (fno == entry_field_no && wtype == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      entry_cnt++;
      pos = pl;
    } else {
      uint32_t snext = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned_pb.ptr, lim, wtype, pos, lim, &snext) != 0U) {
        return false;
      }
      pos = snext;
    }
  }

  if (entry_cnt == 0U) return true;

  femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, entry_cnt * sizeof(femu_map_entry_t));
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, entry_cnt * sizeof(femu_value_t));
  if (ents == NULL || vs == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  size_t actual_cnt = 0U;
  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wtype = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &fno, &wtype, &next);
    pos = next;
    if (fno == entry_field_no && wtype == 2U) {
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl);
      pos = pl;

      femu_slice_t kslice = femu_slice_from_bytes((const uint8_t *)"", 0U);
      femu_slice_t vslice = femu_slice_from_bytes((const uint8_t *)"", 0U);
      bool has_val = false;
      uint32_t ep = pf;
      while (ep < pl) {
        uint32_t ef = 0U, en = 0U;
        uint8_t ew = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &ef, &ew, &en) != 0U) {
          return false;
        }
        ep = en;
        if (ef == 1U && ew == 2U) {
          uint32_t kpf = 0U, kpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &kpf, &kpl) != 0U) {
            return false;
          }
          kslice = femu_slice_from_bytes(owned_pb.ptr + kpf, (size_t)(kpl - kpf));
          ep = kpl;
        } else if (ef == 2U && ew == 2U) {
          uint32_t vpf = 0U, vpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &vpf, &vpl) != 0U) {
            return false;
          }
          vslice = femu_slice_from_bytes(owned_pb.ptr + vpf, (size_t)(vpl - vpf));
          has_val = true;
          ep = vpl;
        } else {
          uint32_t esn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ew, ep, pl, &esn) != 0U) {
            return false;
          }
          ep = esn;
        }
      }

      if (!has_val || femu_firestore_validate_field_name(kslice, false) != FEMU_PATH_OK) {
        return false;
      }
      femu_value_t decoded_v;
      femu_codec_err_t cerr = fs_decode_pb_value(vslice, arena, &decoded_v);
      if (cerr != FEMU_CODEC_OK) {
        if (cerr == FEMU_CODEC_ERR_OOM && out_oom != NULL) *out_oom = true;
        return false;
      }

      /* Protobuf map last-wins deduplication */
      ssize_t dup_idx = -1;
      for (size_t d = 0U; d < actual_cnt; d++) {
        if (femu_slice_eq(ents[d].key, kslice)) {
          dup_idx = (ssize_t)d;
          break;
        }
      }
      if (dup_idx >= 0) {
        vs[(size_t)dup_idx] = decoded_v;
      } else {
        vs[actual_cnt] = decoded_v;
        ents[actual_cnt].key = kslice;
        ents[actual_cnt].value = &vs[actual_cnt];
        actual_cnt++;
      }
    } else {
      uint32_t snext = 0U;
      (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned_pb.ptr, lim, wtype, pos, lim, &snext);
      pos = snext;
    }
  }

  if (actual_cnt > 1U) {
    qsort(ents, actual_cnt, sizeof(femu_map_entry_t), cmp_map_entry_key);
  }
  out_fields_map->u.map_val.entries = ents;
  out_fields_map->u.map_val.count = actual_cnt;
  return true;
}

bool femu_fs_pb_to_doc_fields(femu_slice_t doc_pb,
                              femu_arena_t *arena,
                              femu_slice_t *out_name,
                              femu_value_t *out_fields_map) {
  return decode_pb_doc_entries(doc_pb, 2U, true, arena, out_name, out_fields_map, NULL);
}

/* --- Stored Document Load / Save + Security Rules Bridge --- */

static bool decode_stored_doc_bytes_ex(femu_slice_t doc_name,
                                       femu_slice_t raw,
                                       femu_arena_t *arena,
                                       femu_fs_doc_t *out_doc,
                                       bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  memset(out_doc, 0, sizeof(*out_doc));
  if (raw.len >= 28U && (memcmp(raw.ptr, "FPB2", 4U) == 0 || memcmp(raw.ptr, "FPB1", 4U) == 0)) {
    bool is_v2 = (memcmp(raw.ptr, "FPB2", 4U) == 0);
    out_doc->name = svc_arena_dup(arena, doc_name);
    if (doc_name.len > 0U && out_doc->name.ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    memcpy(&out_doc->create_time.seconds, raw.ptr + 4U, 8U);
    memcpy(&out_doc->create_time.nanos, raw.ptr + 12U, 4U);
    memcpy(&out_doc->update_time.seconds, raw.ptr + 16U, 8U);
    memcpy(&out_doc->update_time.nanos, raw.ptr + 24U, 4U);
    femu_slice_t pb_tail = femu_slice_from_bytes(raw.ptr + 28U, raw.len - 28U);
    if (is_v2) {
      return decode_pb_doc_entries(pb_tail, 1U, false, arena, NULL, &out_doc->fields_map, out_oom);
    }
    femu_slice_t pb_body = svc_arena_dup(arena, pb_tail);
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
  out_doc->name = svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && out_doc->name.ptr == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  const femu_json_val_t *jn = femu_json_object_get(&jdoc, femu_slice_from_cstr("name"));
  const femu_json_val_t *jf = femu_json_object_get(&jdoc, femu_slice_from_cstr("fields"));
  const femu_json_val_t *jct = femu_json_object_get(&jdoc, femu_slice_from_cstr("createTime"));
  const femu_json_val_t *jut = femu_json_object_get(&jdoc, femu_slice_from_cstr("updateTime"));

  if (jn != NULL && jn->kind == FEMU_JSON_STRING && jut != NULL && jut->kind == FEMU_JSON_STRING) {
    femu_i128_t c_inst = femu_i128_zero(), u_inst = femu_i128_zero();
    if (jct != NULL && jct->kind == FEMU_JSON_STRING) {
      (void)femu_parse_rfc3339(jct->u.str_val, &c_inst, NULL);
    }
    (void)femu_parse_rfc3339(jut->u.str_val, &u_inst, NULL);
    out_doc->create_time = i128_to_ts(c_inst);
    out_doc->update_time = i128_to_ts(u_inst);
    out_doc->fields_map.kind = FEMU_VAL_MAP;
    if (jf != NULL && jf->kind == FEMU_JSON_OBJECT && jf->u.object_val.count > 0U) {
      size_t cnt = jf->u.object_val.count;
      femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (ents == NULL || vs == NULL) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        if (!fs_json_to_value_ex(jf->u.object_val.members[i].value, arena, &vs[i], out_oom)) {
          return false;
        }
        ents[i].key = svc_arena_dup(arena, jf->u.object_val.members[i].key);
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
  if (!femu_btree_get(store, doc_name, &raw)) {
    return true;
  }
  if (!decode_stored_doc_bytes_ex(doc_name, raw, arena, out_doc, NULL)) {
    return false;
  }
  *out_exists = true;
  return true;
}

/* Longest string (UTF-8 bytes) or bytes value, and the largest document (reference `limits.rs`). */
#define FEMU_FS_MAX_VALUE_BYTES 1048487U
#define FEMU_FS_MAX_DOCUMENT_BYTES 1048576U
/* Longest field path, in the bytes of its segments joined by dots (reference `field_path.rs`). */
#define FEMU_FS_MAX_PATH_BYTES 1500U

/* Stored-value rules of the reference (`store.rs` validate_value): no array directly inside an
 * array, timestamps within the representable years, strings and bytes within the value limit. */
static bool validate_value_write_in(const femu_value_t *v, uint32_t depth, bool inside_array) {
  if (v == NULL || depth > FEMU_MAX_NESTING_DEPTH) return false;
  if (v->kind == FEMU_VAL_VECTOR) {
    return femu_firestore_validate_vector_write(v) == FEMU_CODEC_OK;
  }
  if (v->kind == FEMU_VAL_TIMESTAMP) {
    return v->u.timestamp_val.seconds >= FEMU_FS_MIN_TIMESTAMP_SECS &&
           v->u.timestamp_val.seconds <= FEMU_FS_MAX_TIMESTAMP_SECS;
  }
  if (v->kind == FEMU_VAL_STRING || v->kind == FEMU_VAL_BYTES) {
    return v->u.slice_val.len <= FEMU_FS_MAX_VALUE_BYTES;
  }
  if (v->kind == FEMU_VAL_ARRAY) {
    if (inside_array) return false; /* "Nested arrays are not allowed" */
    if (depth >= FEMU_MAX_NESTING_DEPTH) return false;
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (!validate_value_write_in(&v->u.array_val.items[i], depth + 1U, true)) return false;
    }
    return true;
  }
  if (v->kind == FEMU_VAL_MAP) {
    if (depth >= FEMU_MAX_NESTING_DEPTH) return false;
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (femu_firestore_validate_field_name(v->u.map_val.entries[i].key, false) != FEMU_PATH_OK) {
        return false;
      }
      if (!validate_value_write_in(v->u.map_val.entries[i].value, depth + 1U, false)) return false;
    }
    return true;
  }
  return true;
}

static bool validate_value_write(const femu_value_t *v, uint32_t depth) {
  return validate_value_write_in(v, depth, false);
}

/* Offset just past the first `needle` at or after `from`, or `hay.len + 1` when there is none. */
static size_t fs_after_first(femu_slice_t hay, size_t from, const char *needle) {
  size_t nl = strlen(needle);
  for (size_t i = from; i + nl <= hay.len; i++) {
    if (memcmp(hay.ptr + i, needle, nl) == 0) return i + nl;
  }
  return hay.len + 1U;
}

/* Size charged for a document name: each segment after the namespace costs its bytes plus one,
 * plus 16. The namespace is consumed in order (`projects/`, `/databases/`, `/documents/`), since
 * a project or database id may itself be `documents`; a name without that shape is charged
 * whole (reference `size.rs` reference_size). */
static uint64_t fs_name_size(femu_slice_t name) {
  static const char kProjects[] = "projects/";
  size_t start = 0U;
  // tmt:ignore[comparison-boundary,integer-threshold] names reaching here are valid document names, far longer than 'projects/'
  if (name.len >= sizeof(kProjects) - 1U && memcmp(name.ptr, kProjects, sizeof(kProjects) - 1U) == 0) {
    size_t after_db = fs_after_first(name, sizeof(kProjects) - 1U, "/databases/");
    // tmt:ignore[comparison-boundary,comparison-margin] a valid document name has more segments after '/databases/'
    size_t after_docs = after_db <= name.len ? fs_after_first(name, after_db, "/documents/") : after_db;
    // tmt:ignore[comparison-boundary,comparison-margin] a valid document name has a segment after '/documents/'
    if (after_docs <= name.len) start = after_docs;
  }
  uint64_t size = 16U;
  size_t seg_len = 0U;
  // tmt:ignore[comparison-margin] i <= len + 1 only reads one byte past the name
  for (size_t i = start; i <= name.len; i++) {
    // tmt:ignore[comparison-negation] charging each other byte instead of each slash gives the same total, one per byte plus one
    if (i == name.len || name.ptr[i] == '/') {
      size += (uint64_t)seg_len + 1U;
      seg_len = 0U;
    } else {
      seg_len++;
    }
  }
  return size;
}

static uint64_t fs_value_size(const femu_value_t *v, uint32_t depth) {
  // tmt:ignore[comparison-boundary,integer-threshold] values nest at most 20 deep (the decoders refuse more), so depth never reaches 22
  if (v == NULL || depth > FEMU_MAX_NESTING_DEPTH + 2U) return 0U;
  switch (v->kind) {
    case FEMU_VAL_NULL:
    case FEMU_VAL_BOOL:
      return 1U;
    case FEMU_VAL_INT64:
    case FEMU_VAL_DOUBLE:
    case FEMU_VAL_TIMESTAMP:
      return 8U;
    case FEMU_VAL_GEOPOINT:
      return 16U;
    case FEMU_VAL_STRING:
      return (uint64_t)v->u.slice_val.len + 1U;
    case FEMU_VAL_BYTES:
      return (uint64_t)v->u.slice_val.len;
    case FEMU_VAL_REFERENCE:
      return fs_name_size(v->u.slice_val);
    case FEMU_VAL_VECTOR:
      return 8U * (uint64_t)v->u.vector_val.count;
    case FEMU_VAL_ARRAY: {
      uint64_t size = 0U;
      // tmt:ignore[comparison-boundary,comparison-margin] i <= count only reads one item past the array
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        size += fs_value_size(&v->u.array_val.items[i], depth + 1U);
      }
      return size;
    }
    case FEMU_VAL_MAP: {
      uint64_t size = 0U;
      for (size_t i = 0U; i < v->u.map_val.count; i++) {
        size += (uint64_t)v->u.map_val.entries[i].key.len + 1U +
                fs_value_size(v->u.map_val.entries[i].value, depth + 1U);
      }
      return size;
    }
  }
  return 0U;
}

uint64_t femu_fs_document_name_size(femu_slice_t name) { return fs_name_size(name); }

uint64_t femu_fs_field_value_size(const femu_value_t *value) { return fs_value_size(value, 0U); }

/* Document size = name size + 32 + the fields map's size. */
static bool fs_document_within_size_limit(femu_slice_t doc_name, const femu_value_t *fields_map) {
  return fs_name_size(doc_name) + 32U + fs_value_size(fields_map, 0U) <= (uint64_t)FEMU_FS_MAX_DOCUMENT_BYTES;
}

static bool validate_fields_map_write(const femu_value_t *fields_map) {
  if (fields_map == NULL || fields_map->kind != FEMU_VAL_MAP) return false;
  for (size_t i = 0U; i < fields_map->u.map_val.count; i++) {
    if (femu_firestore_validate_field_name(fields_map->u.map_val.entries[i].key, false) != FEMU_PATH_OK) {
      return false;
    }
    if (!validate_value_write(fields_map->u.map_val.entries[i].value, 0U)) {
      return false;
    }
  }
  return true;
}

static bool save_stored_doc(femu_cow_btree_t *store,
                            const femu_fs_doc_t *doc,
                            femu_arena_t *arena) {
  if (!validate_fields_map_write(&doc->fields_map)) {
    return false;
  }
  svc_buf_t b;
  sbuf_init(&b, arena, 128U);
  if (!sbuf_put(&b, "FPB2", 4U) ||
      !sbuf_put(&b, &doc->create_time.seconds, 8U) ||
      !sbuf_put(&b, &doc->create_time.nanos, 4U) ||
      !sbuf_put(&b, &doc->update_time.seconds, 8U) ||
      !sbuf_put(&b, &doc->update_time.nanos, 4U)) {
    sbuf_free(&b);
    return false;
  }
  for (size_t i = 0U; i < doc->fields_map.u.map_val.count; i++) {
    if (!encode_pb_map_entry(&b,
                             doc->fields_map.u.map_val.entries[i].key,
                             doc->fields_map.u.map_val.entries[i].value,
                             1U,
                             0U)) {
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
  size_t full_len = 9U + ctx->project_id.len + canonical_path.len;
  uint8_t *full = (uint8_t *)femu_arena_alloc(arena, full_len);
  if (full == NULL) return false;
  memcpy(full, "projects/", 9U);
  memcpy(full + 9U, ctx->project_id.ptr, ctx->project_id.len);
  memcpy(full + 9U + ctx->project_id.len, canonical_path.ptr, canonical_path.len);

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
      if (femu_slice_eq(ctx->multi_budget->seen_paths[i], doc_name)) {
        already_seen = true;
        break;
      }
    }
    if (!already_seen) {
      if (ctx->multi_budget->seen_count >= FEMU_CEL_DOC_READS_MULTI) {
        ctx->multi_budget->exceeded = true;
        return false; /* Triggers `HARD_ERR` -> `PERMISSION_DENIED` */
      }
      ctx->multi_budget->seen_paths[ctx->multi_budget->seen_count++] = doc_name;
    }
  }

  const femu_cow_btree_t *base_tree =
      ctx->before_tree != NULL ? ctx->before_tree : ctx->svc->firestore_store;
  const femu_cow_btree_t *tree =
      (after_write && ctx->after_tree != NULL) ? ctx->after_tree : base_tree;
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
  /* Worst case: every byte escaped, plus two backticks per segment. */
  size_t cap = 4U * fp.len + 4U;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, cap);
  uint8_t *seg = (uint8_t *)femu_arena_alloc(arena, fp.len + 1U);
  if (buf == NULL || seg == NULL) return false;
  size_t o = 0U;
  size_t i = 0U;
  bool first = true;
  while (i < fp.len) {
    size_t sl = 0U;
    if (fp.ptr[i] == '`') {
      i++;
      // tmt:ignore[comparison-boundary,comparison-margin] the path is validated: every quoted segment is closed before the end
      while (i < fp.len && fp.ptr[i] != '`') {
        // tmt:ignore[comparison-boundary,comparison-margin] the path is validated: an escape is always followed by its character and a closing backtick
        if (fp.ptr[i] == '\\' && i + 1U < fp.len) i++;
        seg[sl++] = fp.ptr[i++];
      }
      // tmt:ignore[comparison-boundary,comparison-margin] the path is validated: the closing backtick is always there
      if (i < fp.len) i++; /* closing backtick */
    } else {
      while (i < fp.len && fp.ptr[i] != '.') seg[sl++] = fp.ptr[i++];
    }
    // tmt:ignore[comparison-boundary,comparison-margin] the path is validated: it never ends with a dot, and <= only reads past it
    if (i < fp.len && fp.ptr[i] == '.') i++;
    if (!first) buf[o++] = '.';
    first = false;
    if (femu_fs_segment_simple(seg, sl)) {
      memcpy(buf + o, seg, sl);
      o += sl;
    } else {
      o += femu_fs_quote_segment(buf + o, seg, sl);
    }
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
  // tmt:ignore[comparison-boundary,integer-threshold] the arena gives a usable pointer for a zero-size request; one clause asks for one slot either way
  size_t ocap = query->order_count > 0U ? query->order_count : 1U;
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
    int c = 1;
    while (pos < ocnt && (c = femu_slice_cmp(o_ents[pos].key, key)) < 0) pos++;
    femu_cel_val_t *dir;
    // tmt:ignore[comparison-boundary,comparison-margin] pos reaches ocnt only after a comparison below zero, so c is not 0 there
    if (pos < ocnt && c == 0) {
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
    size_t pcap = 4U;
    // tmt:ignore[comparison-boundary,comparison-margin] pcap only bounds the segments: a byte more is read past the path, the last byte is never a '/'
    for (size_t i = 0U; i < query->parent_doc.len; i++) {
      // tmt:ignore[comparison-negation] counting the other bytes still leaves room for every segment, each of which has a byte
      if (query->parent_doc.ptr[i] == '/') pcap++;
    }
    femu_slice_t *psegs = (femu_slice_t *)femu_arena_alloc(arena, pcap * sizeof(femu_slice_t));
    if (psegs == NULL) return false;
    size_t pc = 0U;
    psegs[pc++] = femu_slice_from_cstr("databases");
    psegs[pc++] = database_id;
    psegs[pc++] = femu_slice_from_cstr("documents");
    size_t p = 0U;
    while (p < query->parent_doc.len) {
      size_t st = p;
      while (p < query->parent_doc.len && query->parent_doc.ptr[p] != '/') p++;
      // tmt:ignore[comparison-boundary] a validated path has no empty segment
      if (p > st) psegs[pc++] = femu_slice_from_bytes(query->parent_doc.ptr + st, p - st);
      // tmt:ignore[comparison-boundary,comparison-margin] p stops on a '/', never the last byte, and p == len ends the loop either way
      if (p < query->parent_doc.len) p++;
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
  return svc->profile.kind == FEMU_PROFILE_STRICT ? fs_record_error(svc, err, detail) : err;
}

/* `snprintf` into the arena; NULL when out of memory (the reply then uses the generic text). */
/* A decode refusal's text (reference `decode.rs` `DecodeError::Refused`, `query_messages.rs`): the query parsers have
 * no service at hand, so they leave it here and `fs_err_text` answers it, under the strict profile, for an
 * INVALID_ARGUMENT that has no detail of its own. Each request starts without one (the services run on one thread). */
static const char *s_fs_decode_detail;
/* Borrowed only until the REST error is rendered. The next dispatch clears it before any route can fail. */
static _Thread_local femu_slice_t s_fs_refused_name;
static const char kFsNegativeOffset[] = "offset is negative";
static const char kFsNegativeLimit[] = "limit is negative";

static bool fs_decode_refuse(const char *text) {
  s_fs_decode_detail = text;
  return false;
}

static const char *fs_fmt(femu_arena_t *arena, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  if (n < 0) return NULL;
  char *out = (char *)femu_arena_alloc(arena, (size_t)n + 1U);
  if (out == NULL) return NULL;
  va_start(ap, fmt);
  (void)vsnprintf(out, (size_t)n + 1U, fmt, ap);
  va_end(ap);
  return out;
}

static const char *fs_identifier_problem(femu_slice_t collection, char diagnostic[128]);

/* Production's text for a document name the parser refused, or NULL where none is known (reference adapter-grpc
 * `decode.rs` `observed_document_path_error` over core-firestore `path.rs` `DocumentPath::parse` and core-types
 * `ids.rs` `validate_path_segment`). The first fault decides, in the reference's order: an odd number of segments;
 * then each segment in turn (empty, over 1500 bytes, a control character, `.` or `..`, `__.*__`), with a segment-specific fallback on REST; then more than 100 collections; then a name charged more than 6144 bytes. A name longer than
 * 8192 bytes is not quoted back. */
static const char *fs_doc_name_refusal(femu_arena_t *arena, femu_slice_t name, bool rest) {
  static const char kProjects[] = "projects/";
  if (name.ptr == NULL) return NULL;
  bool prefix = name.len >= sizeof(kProjects) - 1U && memcmp(name.ptr, kProjects, sizeof(kProjects) - 1U) == 0;
  size_t after_db = prefix ? fs_after_first(name, sizeof(kProjects) - 1U, "/databases/") : name.len + 1U;
  size_t start = after_db <= name.len ? fs_after_first(name, after_db, "/documents/") : after_db;
  /* REST parse_parent requires "documents" immediately after the database component. */
  size_t marker = rest ? fs_after_first(name, after_db, "/") : 0U;
  if (start > name.len || (rest && start != marker + sizeof("documents/") - 1U)) {
    if (!rest || !femu_fs_document_name_quotable(name.len) || memchr(name.ptr, 0, name.len)) return NULL;
    bool root = marker <= name.len && femu_slice_eq(femu_slice_from_bytes(name.ptr + marker, name.len - marker),
                                                   femu_slice_from_cstr("documents"));
    const char *suffix = root ? " is not a document name" : "";
    return fs_fmt(arena, "invalid parent: %.*s%s", (int)name.len, (const char *)name.ptr, suffix);
  }
  /* Reuse the diagnosis already rendered by the shared path decoder after checking the parent. */
  if (rest && s_fs_decode_detail) return s_fs_decode_detail;
  if (start == name.len) return rest ? "invalid parent: path is empty" : NULL;
  bool quotable = femu_fs_document_name_quotable(name.len);
  int name_len = (int)name.len;
  size_t segments = 1U;
  for (size_t i = start; i < name.len; i++) segments += name.ptr[i] == '/' ? 1U : 0U;
  if ((segments & 1U) != 0U) {
    return quotable ? fs_fmt(arena, "Document name \"%.*s\" lacks \"/\" at index %zu.", name_len, (const char *)name.ptr, name.len)
                    : rest ? fs_fmt(arena, "invalid parent: document path has %zu segments; expected an even number", segments) : NULL;
  }
  size_t seg_start = start;
  size_t index = 0U;
  for (size_t i = start; i <= name.len; i++) {
    if (i != name.len && name.ptr[i] != '/') continue;
    femu_slice_t seg = femu_slice_from_bytes(name.ptr + seg_start, i - seg_start);
    bool collection = femu_fs_document_segment_is_collection(index);
    if (collection && seg.len > FEMU_MAX_ID_UTF8_BYTES) return "The key path element kind is longer than 1500 bytes.";
    femu_path_err_t fault = femu_firestore_validate_id(seg);
    if (collection && quotable && fault == FEMU_PATH_ERR_DOT_RESERVED) {
      return fs_fmt(arena, "Document name \"%.*s\" contains a collection id \"%.*s\" at index %zu.", name_len,
                    (const char *)name.ptr, (int)seg.len, (const char *)seg.ptr, seg_start);
    }
    if (collection && fault == FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED) {
      return fs_fmt(arena, "Collection id \"%.*s\" is invalid because it is reserved.", (int)seg.len,
                    (const char *)seg.ptr);
    }
    if (fault != FEMU_PATH_OK) {
      if (!rest) return NULL;
      char diagnostic[128];
      const char *problem = fs_identifier_problem(seg, diagnostic);
      return fs_fmt(arena, "invalid parent: segment %zu: %s", index, problem);
    }
    seg_start = i + 1U;
    index++;
  }
  if (segments / 2U > FEMU_MAX_SUBCOLLECTION_DEPTH) return "Key path is too long. Cannot exceed 100 elements.";
  if (name.len - start + 17U > FEMU_MAX_DOCUMENT_NAME_BYTES) return "The document name is longer than 6144 bytes.";
  return NULL;
}

/* --- Production's wording for a stored value over a limit (strict profile) --- */

/* A property path while a document is walked: the names from the top-level property down, and their bytes joined by
 * dots (reference `store.rs` `PropertyPath`). */
typedef struct fs_prop_path {
  const struct fs_prop_path *parent;
  femu_slice_t name;
  size_t bytes;
} fs_prop_path_t;

static femu_slice_t fs_prop_top(const fs_prop_path_t *path) {
  while (path->parent != NULL) path = path->parent;
  return path->name;
}

/* Appends one segment as a field path writes it (plain when `[A-Za-z_][A-Za-z0-9_]*`, else in backticks with a
 * backslash before each backtick and backslash) while it fits in `cap`; `false` once the buffer is full. */
static bool fs_prop_put_segment(char *out, size_t cap, size_t *n, femu_slice_t seg) {
  bool simple = seg.len > 0U;
  for (size_t i = 0U; i < seg.len && simple; i++) {
    uint8_t ch = seg.ptr[i];
    bool alpha = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_';
    simple = alpha || (i > 0U && ch >= '0' && ch <= '9');
  }
  if (!simple) {
    if (*n >= cap) return false;
    out[(*n)++] = '`';
  }
  for (size_t i = 0U; i < seg.len; i++) {
    if (!simple && (seg.ptr[i] == '`' || seg.ptr[i] == '\\')) {
      if (*n >= cap) return false;
      out[(*n)++] = '\\';
    }
    if (*n >= cap) return false;
    out[(*n)++] = (char)seg.ptr[i];
  }
  if (!simple) {
    if (*n >= cap) return false;
    out[(*n)++] = '`';
  }
  return true;
}

/* The dotted canonical form of `path`, as far as `cap` bytes hold it. */
static size_t fs_prop_format(const fs_prop_path_t *path, char *out, size_t cap, bool quoted) {
  const fs_prop_path_t *chain[FEMU_MAX_NESTING_DEPTH + 4U];
  size_t depth = 0U;
  for (const fs_prop_path_t *at = path; at != NULL && depth < sizeof(chain) / sizeof(chain[0]); at = at->parent) {
    chain[depth++] = at;
  }
  size_t n = 0U;
  for (size_t i = depth; i > 0U; i--) {
    if (i != depth) {
      if (n >= cap) return n;
      out[n++] = '.';
    }
    femu_slice_t name = chain[i - 1U]->name;
    if (quoted) {
      if (!fs_prop_put_segment(out, cap, &n, name)) return n;
    } else {
      size_t take = name.len < cap - n ? name.len : cap - n;
      if (take) memcpy(out + n, name.ptr, take);
      n += take;
      if (take < name.len) return n;
    }
  }
  return n;
}

static const char *fs_invalid_nested_entity(femu_arena_t *arena, const fs_prop_path_t *path) {
  femu_slice_t top = fs_prop_top(path);
  return fs_fmt(arena, "Property %.*s contains an invalid nested entity.", (int)top.len, (const char *)top.ptr);
}

/* The smaller of two map keys in the reference's order (its maps are sorted by the key's bytes). */
static bool fs_key_before(femu_slice_t a, femu_slice_t b) {
  size_t common = a.len < b.len ? a.len : b.len;
  int c = common > 0U ? memcmp(a.ptr, b.ptr, common) : 0;
  return c < 0 || (c == 0 && a.len < b.len);
}

/* Production's text for the first fault of a value (reference `store.rs` `validate_value`, with
 * `field_value_too_long` and `invalid_nested_entity`), or NULL: a string or bytes payload over the value limit, an
 * empty or over-long map key, and a key over 1,494 bytes of a map an array holds. A map is read in key order. */
static const char *fs_value_refusal(femu_arena_t *arena, const femu_value_t *v, bool production, bool inside_array, const fs_prop_path_t *path,
                                    uint32_t depth) {
  if (v == NULL || depth > FEMU_MAX_NESTING_DEPTH + 2U) return NULL;
  if ((v->kind == FEMU_VAL_STRING || v->kind == FEMU_VAL_BYTES) && v->u.slice_val.len > FEMU_FS_MAX_VALUE_BYTES) {
    if (path->parent != NULL) return fs_invalid_nested_entity(arena, path);
    char name[2U * FEMU_MAX_FIELD_NAME_BYTES + 2U];
    size_t n = fs_prop_format(path, name, sizeof(name), true);
    return fs_fmt(arena, "The value of property \"%.*s\" is longer than %u bytes.", (int)n, name, FEMU_FS_MAX_VALUE_BYTES);
  }
  if (v->kind == FEMU_VAL_TIMESTAMP &&
      (v->u.timestamp_val.seconds < FEMU_FS_MIN_TIMESTAMP_SECS || v->u.timestamp_val.seconds > FEMU_FS_MAX_TIMESTAMP_SECS))
    return kFsTimestampRange;
  if (v->kind == FEMU_VAL_ARRAY) {
    if (inside_array) return "Nested arrays are not allowed";
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      const char *text = fs_value_refusal(arena, &v->u.array_val.items[i], production, true, path, depth + 1U);
      if (text != NULL) return text;
    }
    return NULL;
  }
  if (v->kind != FEMU_VAL_MAP) return NULL;
  const char *first = NULL;
  femu_slice_t first_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < v->u.map_val.count; i++) {
    femu_slice_t key = v->u.map_val.entries[i].key;
    if (first != NULL && !fs_key_before(key, first_key)) continue;
    const char *text = NULL;
    if (key.len == 0U || key.len > FEMU_MAX_FIELD_NAME_BYTES) {
      text = fs_invalid_nested_entity(arena, path);
    } else if (production && inside_array && key.len > 1494U) {
      text = "Property array contains an invalid nested entity.";
    } else {
      fs_prop_path_t child = {path, key, path->bytes + 1U + key.len};
      text = fs_value_refusal(arena, v->u.map_val.entries[i].value, production, false, &child, depth + 1U);
    }
    if (text != NULL) {
      first = text;
      first_key = key;
    }
  }
  return first;
}

/* Production's text for the first path of more than 1,500 bytes a value implies by nesting (reference `store.rs`
 * `check_stored_field_paths`, `field_path.rs` `implied_path_too_long_message`: "Property " and the path, 400 bytes
 * in all), or NULL. */
static const char *fs_implied_path_refusal(femu_arena_t *arena, const femu_value_t *v, const fs_prop_path_t *path, uint32_t depth, bool production) {
  if (v == NULL || depth > FEMU_MAX_NESTING_DEPTH + 2U) return NULL;
  if (path->bytes > FEMU_FS_MAX_PATH_BYTES) {
    enum { PATH_ROOM = 400 - 9 };
    char text[PATH_ROOM + 4];
    size_t n = fs_prop_format(path, text, sizeof(text), production);
    if (n > (size_t)PATH_ROOM) {
      /* The reference cuts at a character boundary: back up while the first dropped byte continues a character. */
      n = (size_t)PATH_ROOM;
      while (n > 0U && (((uint8_t)text[n]) & 0xC0U) == 0x80U) n--;
    }
    return fs_fmt(arena, "Property %.*s", (int)n, text);
  }
  if (v->kind == FEMU_VAL_ARRAY && production) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      const char *text = fs_implied_path_refusal(arena, &v->u.array_val.items[i], path, depth + 1U, production);
      if (text != NULL) return text;
    }
    return NULL;
  }
  if (v->kind != FEMU_VAL_MAP) return NULL;
  const char *first = NULL;
  femu_slice_t first_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < v->u.map_val.count; i++) {
    femu_slice_t key = v->u.map_val.entries[i].key;
    if (first != NULL && !fs_key_before(key, first_key)) continue;
    fs_prop_path_t child = {path, key, path->bytes + 1U + key.len};
    const char *text = fs_implied_path_refusal(arena, v->u.map_val.entries[i].value, &child, depth + 1U, production);
    if (text != NULL) {
      first = text;
      first_key = key;
    }
  }
  return first;
}

/* `value` in decimal with a comma between groups of three digits (reference `local.rs` `format_decimal`). */
static void fs_format_grouped(uint64_t value, char out[32]) {
  char digits[24];
  int n = snprintf(digits, sizeof(digits), "%llu", (unsigned long long)value);
  size_t w = 0U;
  for (int i = 0; i < n; i++) {
    if (i > 0 && (n - i) % 3 == 0) out[w++] = ',';
    out[w++] = digits[i];
  }
  out[w] = '\0';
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
  if (fields == NULL || fields->kind != FEMU_VAL_MAP) return false;
  const char *text = NULL;
  femu_slice_t text_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < fields->u.map_val.count; i++) {
    femu_slice_t key = fields->u.map_val.entries[i].key;
    if (text != NULL && !fs_key_before(key, text_key)) continue;
    fs_prop_path_t root = {NULL, key, key.len};
    const char *found = fs_value_refusal(arena, fields->u.map_val.entries[i].value, production, false, &root, 0U);
    if (found != NULL) {
      text = found;
      text_key = key;
    }
  }
  if (production && text == NULL && whole_document && validate_fields_map_write(fields)) {
    uint64_t size = fs_name_size(doc_name) + 32U + fs_value_size(fields, 0U);
    if (size > (uint64_t)FEMU_FS_MAX_DOCUMENT_BYTES) {
      char current[32], maximum[32];
      fs_format_grouped(size, current);
      fs_format_grouped((uint64_t)FEMU_FS_MAX_DOCUMENT_BYTES, maximum);
      text = fs_fmt(arena,
                    "Document '%.*s' cannot be written because its size (%s bytes) exceeds the maximum allowed size of %s bytes.",
                    (int)doc_name.len, (const char *)doc_name.ptr, current, maximum);
    }
  }
  if ((production || whole_document) && text == NULL) {
    for (size_t i = 0U; i < fields->u.map_val.count; i++) {
      femu_slice_t key = fields->u.map_val.entries[i].key;
      if (text != NULL && !fs_key_before(key, text_key)) continue;
      fs_prop_path_t root = {NULL, key, key.len};
      const char *found = fs_implied_path_refusal(arena, fields->u.map_val.entries[i].value, &root, 0U, production);
      if (found != NULL) {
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
  if (svc->profile.kind != FEMU_PROFILE_STRICT || femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK) {
    return FEMU_SVC_OK;
  }
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, vw.project_id, vw.database_id, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  femu_fs_index_usage_t usage;
  bool oom = false;
  const char *text = femu_fs_document_index_usage(&set, doc_name, fields, arena, &usage, &oom);
  if (oom) return FEMU_SVC_ERR_OOM;
  if (text != NULL) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, text);
  *out_charge = usage.charged_bytes;
  return FEMU_SVC_OK;
}

/* `delete_transaction_check` (strict only): deleting the stored `doc_name` holding `fields` over `route`. */
static femu_svc_err_t fs_delete_charge(femu_services_t *svc, femu_slice_t doc_name, const femu_value_t *fields,
                                       femu_fs_write_route_t route, femu_i128_t now, femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  if (svc->profile.kind != FEMU_PROFILE_STRICT || femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK) {
    return FEMU_SVC_OK;
  }
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, vw.project_id, vw.database_id, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  bool oom = false;
  const char *text = femu_fs_delete_transaction_refusal(&set, doc_name, fields, route, arena, &oom);
  if (oom) return FEMU_SVC_ERR_OOM;
  return text != NULL ? fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, text) : FEMU_SVC_OK;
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
static bool fs_unruled_refuses(const femu_services_t *svc, femu_slice_t database) {
  return femu_services_firestore_ruleset(svc, database) == NULL && svc->profile.refuse_without_ruleset;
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
                                                  femu_arena_t *arena) {
  if (bypass_rules) return FEMU_SVC_OK;
  /* The database's own ruleset (reference `rules.rs` `evaluate`: `rules_for_database`). */
  const femu_cel_ruleset_t *rules = femu_services_firestore_ruleset(svc, vw->database_id);
  if (rules == NULL) {
    return svc->profile.refuse_without_ruleset ? FEMU_SVC_ERR_PERMISSION_DENIED : FEMU_SVC_OK;
  }

  femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
  size_t scnt = 0U;
  segs[scnt++] = femu_slice_from_cstr("databases");
  segs[scnt++] = vw->database_id;
  segs[scnt++] = femu_slice_from_cstr("documents");
  size_t p = 0U;
  while (p < vw->relative_path.len) {
    if (scnt >= FEMU_CEL_MAX_PATH_SEGS) {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    size_t st = p;
    while (p < vw->relative_path.len && vw->relative_path.ptr[p] != '/') p++;
    segs[scnt++] = femu_slice_from_bytes(vw->relative_path.ptr + st, p - st);
    if (p < vw->relative_path.len && vw->relative_path.ptr[p] == '/') p++;
  }

  femu_cel_val_t ex_res, rq_res;
  if (existing_fields != NULL) {
    if (!femu_cel_make_firestore_resource(
            vw->database_id, vw->relative_path, existing_fields, arena, &ex_res)) {
      return FEMU_SVC_ERR_OOM;
    }
  }
  if (include_req_res && req_fields != NULL) {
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
  ereq.request_time = now;
  if (auth != NULL) ereq.auth = *auth;
  ereq.has_existing_resource = (existing_fields != NULL);
  ereq.existing_resource = existing_fields != NULL ? &ex_res : NULL;
  ereq.include_request_resource = include_req_res;
  ereq.has_request_resource = (include_req_res && req_fields != NULL);
  ereq.request_resource = (include_req_res && req_fields != NULL) ? &rq_res : NULL;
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
  if (femu_cel_evaluate(rules, &ereq, arena, &eres) != FEMU_CEL_OK) {
    return FEMU_SVC_ERR_OOM;
  }
  if (multi_budget != NULL && multi_budget->exceeded) {
    return FEMU_SVC_ERR_PERMISSION_DENIED;
  }
  if (fail_on_absent_resource_used && existing_fields == NULL && eres.absent_resource_used) {
    return FEMU_SVC_ERR_PERMISSION_DENIED;
  }
  return eres.decision == FEMU_CEL_DECISION_ALLOW ? FEMU_SVC_OK : FEMU_SVC_ERR_PERMISSION_DENIED;
}

static femu_svc_err_t check_firestore_rules_ex(femu_services_t *svc,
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
                                               femu_arena_t *arena) {
  return check_firestore_rules_query(svc, vw, method, auth, bypass_rules, now, existing_fields,
                                     include_req_res, req_fields, has_q_limit, q_limit, has_q_offset,
                                     q_offset, before_tree, after_tree, max_doc_reads, multi_budget,
                                     fail_on_absent_resource_used, NULL, arena);
}

static femu_svc_err_t check_firestore_rules(femu_services_t *svc,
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
                                            const femu_cow_btree_t *after_tree,
                                            uint32_t max_doc_reads,
                                            femu_arena_t *arena) {
  return check_firestore_rules_ex(svc,
                                  vw,
                                  method,
                                  auth,
                                  bypass_rules,
                                  now,
                                  existing_fields,
                                  include_req_res,
                                  req_fields,
                                  has_q_limit,
                                  q_limit,
                                  has_q_offset,
                                  q_offset,
                                  NULL,
                                  after_tree,
                                  max_doc_reads,
                                  NULL,
                                  false,
                                  arena);
}

static femu_svc_err_t check_precond(const femu_fs_precond_t *pc,
                                    bool exists,
                                    femu_timestamp_t cur_ut,
                                    bool is_update_rpc,
                                    bool is_delete_rpc) {
  if (pc == NULL) return FEMU_SVC_OK;
  if (pc->has_exists && pc->has_update_time) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT; /* Protobuf `oneof condition_type` */
  }
  if (pc->has_exists) {
    /* One table for update, delete and verify (reference `store.rs` check_precondition). */
    (void)is_update_rpc;
    (void)is_delete_rpc;
    if (pc->exists && !exists) return FEMU_SVC_ERR_NOT_FOUND;
    if (!pc->exists && exists) return FEMU_SVC_ERR_ALREADY_EXISTS;
  }
  if (pc->has_update_time) {
    if (!exists || cur_ut.seconds != pc->update_time.seconds ||
        cur_ut.nanos != pc->update_time.nanos) {
      return FEMU_SVC_ERR_FAILED_PRECONDITION;
    }
  }
  return FEMU_SVC_OK;
}

static const char *fs_precond_message(femu_svc_err_t err, femu_slice_t doc_name, femu_arena_t *arena);
static const char *fs_doc_not_found_msg(femu_arena_t *arena, femu_slice_t doc_name);

static femu_svc_err_t fs_rest_write_precond_refusal(femu_services_t *svc, femu_svc_err_t error, femu_slice_t doc_name,
                                                   bool document_route, femu_arena_t *arena) {
  const char *message;
  switch (femu_fs_rest_precondition_kind(error == FEMU_SVC_ERR_ALREADY_EXISTS, error == FEMU_SVC_ERR_NOT_FOUND,
                                         error == FEMU_SVC_ERR_FAILED_PRECONDITION, document_route)) {
    case 1U:
    case 2U:
      message = fs_precond_message(error, doc_name, arena);
      break;
    case 3U:
      message = fs_doc_not_found_msg(arena, doc_name);
      break;
    case 4U:
      message = fs_fmt(arena, "update time precondition failed for %.*s", (int)doc_name.len, (const char *)doc_name.ptr);
      break;
    default:
      return error;
  }
  return message ? fs_record_error(svc, error, message) : error;
}

/* --- Programmatic Firestore CRUD --- */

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
  femu_svc_err_t rerr = check_firestore_rules(svc,
                                              &vw,
                                              FEMU_CEL_METHOD_GET,
                                              auth,
                                              bypass_rules,
                                              now,
                                              exists ? &doc.fields_map : NULL,
                                              false,
                                              NULL,
                                              false,
                                              0LL,
                                              false,
                                              0LL,
                                              NULL,
                                              FEMU_CEL_DOC_READS_SINGLE,
                                              arena);
  if (rerr != FEMU_SVC_OK) return rerr;
  if (!exists) return FEMU_SVC_ERR_NOT_FOUND;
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
  if (fields_map == NULL || fields_map->kind != FEMU_VAL_MAP ||
      fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK ||
      fs_fields_refused(svc, arena, doc_name, fields_map, true) ||
      !validate_fields_map_write(fields_map) ||
      !fs_document_within_size_limit(doc_name, fields_map)) {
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
  femu_timestamp_t ts = i128_to_ts(commit_ns);
  femu_fs_doc_t ndoc;
  ndoc.name = svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && ndoc.name.ptr == NULL) {
    return FEMU_SVC_ERR_OOM;
  }
  ndoc.fields_map = *fields_map;
  ndoc.create_time = ts;
  ndoc.update_time = ts;

  /* Stage post-write CoW view so `getAfter()` / `existsAfter()` sees `ndoc` */
  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (!exists && !save_stored_doc(&staged_tree, &ndoc, arena)) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }
  femu_svc_err_t rerr = check_firestore_rules(svc,
                                              &vw,
                                              FEMU_CEL_METHOD_CREATE,
                                              auth,
                                              bypass_rules,
                                              now,
                                              exists ? &cur.fields_map : NULL,
                                              true,
                                              fields_map,
                                              false,
                                              0LL,
                                              false,
                                              0LL,
                                              &staged_tree,
                                              FEMU_CEL_DOC_READS_SINGLE,
                                              arena);
  if (rerr == FEMU_SVC_OK) {
    /* Locks are judged after the rules and before the write's own preconditions (`store.rs`). */
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }
  if (exists) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_ALREADY_EXISTS;
  }
  if (svc->on_fs_stage_mutated != NULL &&
      !svc->on_fs_stage_mutated(
          svc->trigger_ctx, doc_name, NULL, &ndoc, auth, bypass_rules, commit_ns)) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  }
  femu_fs_timeline_t *timeline = fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id);
  if (timeline == NULL) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns, true);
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
  if (fields_map == NULL || fields_map->kind != FEMU_VAL_MAP ||
      fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK ||
      fs_fields_refused(svc, arena, doc_name, fields_map, false) ||
      !validate_fields_map_write(fields_map)) {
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
  if (update_mask != NULL) {
    if (exists) {
      merged = cur.fields_map;
    } else {
      memset(&merged, 0, sizeof(merged));
      merged.kind = FEMU_VAL_MAP;
    }
    for (size_t i = 0U; i < update_mask->count; i++) {
      femu_slice_t segs[32];
      size_t scnt = split_field_path(update_mask->field_paths[i], segs);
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
  if (fs_fields_refused(svc, arena, doc_name, &merged, true) || !validate_fields_map_write(&merged) ||
      !fs_document_within_size_limit(doc_name, &merged)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  uint64_t charge = 0U;
  femu_svc_err_t cerr = fs_index_charge(svc, doc_name, &merged, now, arena, &charge);
  if (cerr != FEMU_SVC_OK) return cerr;

  femu_i128_t commit_ns = next_firestore_commit_ns(svc, vw.project_id, vw.database_id, now);
  femu_timestamp_t ts = i128_to_ts(commit_ns);
  femu_fs_doc_t ndoc;
  ndoc.name = svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && ndoc.name.ptr == NULL) {
    return FEMU_SVC_ERR_OOM;
  }
  ndoc.fields_map = merged;
  ndoc.create_time = exists ? cur.create_time : ts;
  ndoc.update_time = ts;

  /* Precondition governs method (`rules.rs:1402`) */
  femu_cel_method_t method = FEMU_CEL_METHOD_CREATE;
  if (precond != NULL && ((precond->has_exists && precond->exists) || precond->has_update_time)) {
    method = FEMU_CEL_METHOD_UPDATE;
  } else if ((precond == NULL || !precond->has_exists) && exists) {
    method = FEMU_CEL_METHOD_UPDATE;
  }

  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (!save_stored_doc(&staged_tree, &ndoc, arena)) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }

  femu_svc_err_t rerr = check_firestore_rules(svc,
                                              &vw,
                                              method,
                                              auth,
                                              bypass_rules,
                                              now,
                                              exists ? &cur.fields_map : NULL,
                                              true,
                                              &merged,
                                              false,
                                              0LL,
                                              false,
                                              0LL,
                                              &staged_tree,
                                              FEMU_CEL_DOC_READS_SINGLE,
                                              arena);
  if (rerr == FEMU_SVC_OK) {
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }

  femu_svc_err_t perr = check_precond(precond, exists, cur.update_time, true, false);
  if (perr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rest_precondition ? fs_rest_write_precond_refusal(svc, perr, doc_name, true, arena) : perr;
  }
  /* A write that leaves the stored fields identical is not a change: the document keeps its update time,
   * no commit is recorded and no trigger event is staged (`store.rs` commit staging, `stored_fields_eq`). */
  if (exists && femu_fs_stored_equal(&cur.fields_map, &merged)) {
    femu_btree_destroy(&staged_tree);
    if (out_doc != NULL) *out_doc = cur;
    return FEMU_SVC_OK;
  }
  if (svc->on_fs_stage_mutated != NULL &&
      !svc->on_fs_stage_mutated(
          svc->trigger_ctx, doc_name, exists ? &cur : NULL, &ndoc, auth, bypass_rules, commit_ns)) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  }

  femu_fs_timeline_t *timeline = fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id);
  if (timeline == NULL) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns, true);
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

  femu_svc_err_t rerr = check_firestore_rules(svc,
                                              &vw,
                                              FEMU_CEL_METHOD_DELETE,
                                              auth,
                                              bypass_rules,
                                              now,
                                              exists ? &cur.fields_map : NULL,
                                              true,
                                              NULL,
                                              false,
                                              0LL,
                                              false,
                                              0LL,
                                              &staged_tree,
                                              FEMU_CEL_DOC_READS_SINGLE,
                                              arena);
  if (rerr == FEMU_SVC_OK) {
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }

  femu_svc_err_t perr = check_precond(precond, exists, cur.update_time, false, true);
  if (perr != FEMU_SVC_OK && rest_precondition) {
    (void)fs_rest_write_precond_refusal(svc, perr, doc_name, true, arena);
  }
  if (perr == FEMU_SVC_OK && exists) {
    /* A delete is priced per route (reference `store.rs`, `delete_transaction_check`): this is DeleteDocument. */
    perr = fs_delete_charge(svc, doc_name, &cur.fields_map, FEMU_FS_ROUTE_DELETE_DOCUMENT, now, arena);
  }
  if (perr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return perr;
  }
  if (exists && svc->on_fs_stage_mutated != NULL &&
      !svc->on_fs_stage_mutated(
          svc->trigger_ctx, doc_name, &cur, NULL, auth, bypass_rules, commit_ns)) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  }

  femu_fs_timeline_t *timeline = fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id);
  if (timeline == NULL) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns, exists);
  if (exists && svc->on_trigger_batch_commit != NULL) {
    svc->on_trigger_batch_commit(svc->trigger_ctx);
  }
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

/* --- `StructuredQuery` Evaluator (Memcomparable Order Keys + Composite Filters + Cursors) --- */

static uint8_t fs_val_type_rank(const femu_value_t *v) {
  switch (v->kind) {
    case FEMU_VAL_NULL:      return 1U;
    case FEMU_VAL_BOOL:      return 2U;
    case FEMU_VAL_INT64:
    case FEMU_VAL_DOUBLE:    return 3U;
    case FEMU_VAL_TIMESTAMP: return 4U;
    case FEMU_VAL_STRING:    return 5U;
    case FEMU_VAL_BYTES:     return 6U;
    case FEMU_VAL_REFERENCE: return 7U;
    case FEMU_VAL_GEOPOINT:  return 8U;
    case FEMU_VAL_ARRAY:     return 9U;
    case FEMU_VAL_VECTOR:    return 10U;
    case FEMU_VAL_MAP:       return 11U;
  }
  return 0U;
}

static bool fs_val_is_nan(const femu_value_t *v) {
  return v != NULL && v->kind == FEMU_VAL_DOUBLE && isnan(v->u.double_val);
}

static int fs_cmp_values_checked(const femu_value_t *a,
                                 const femu_value_t *b,
                                 femu_arena_t *arena,
                                 bool *io_oom) {
  femu_slice_t ka, kb;
  femu_codec_err_t ea = femu_encode_order_key(a, arena, &ka);
  if (ea != FEMU_CODEC_OK) {
    if (ea == FEMU_CODEC_ERR_OOM && io_oom != NULL) *io_oom = true;
    return 0;
  }
  femu_codec_err_t eb = femu_encode_order_key(b, arena, &kb);
  if (eb != FEMU_CODEC_OK) {
    if (eb == FEMU_CODEC_ERR_OOM && io_oom != NULL) *io_oom = true;
    return 0;
  }
  return femu_compare_order_keys(ka, kb);
}

static bool fs_values_query_eq_checked(const femu_value_t *a,
                                       const femu_value_t *b,
                                       femu_arena_t *arena,
                                       bool *io_oom) {
  if (fs_val_is_nan(a) || fs_val_is_nan(b)) return false;
  if (b->kind == FEMU_VAL_NULL) return false; /* A null operand or candidate equals nothing */
  if (fs_val_type_rank(a) != fs_val_type_rank(b)) return false;
  int c = fs_cmp_values_checked(a, b, arena, io_oom);
  if (io_oom != NULL && *io_oom) return false;
  return c == 0;
}

static const femu_value_t *resolve_doc_field_or_name(const femu_fs_doc_t *doc,
                                                     femu_slice_t fp,
                                                     femu_value_t *name_tmp) {
  if (femu_slice_eq(fp, femu_slice_from_cstr("__name__"))) {
    memset(name_tmp, 0, sizeof(*name_tmp));
    name_tmp->kind = FEMU_VAL_REFERENCE;
    name_tmp->u.slice_val = doc->name;
    return name_tmp;
  }
  return lookup_field_path(&doc->fields_map, fp);
}

static bool eval_query_filter_checked(const femu_fs_doc_t *doc,
                                      const femu_query_filter_t *f,
                                      femu_arena_t *arena,
                                      bool *io_oom) {
  if (f == NULL) return true;
  if (io_oom != NULL && *io_oom) return false;
  switch (f->kind) {
    case FEMU_FILTER_AND:
      for (size_t i = 0U; i < f->sub_count; i++) {
        if (!eval_query_filter_checked(doc, &f->subfilters[i], arena, io_oom)) return false;
      }
      return true;
    case FEMU_FILTER_OR:
      for (size_t i = 0U; i < f->sub_count; i++) {
        bool m = eval_query_filter_checked(doc, &f->subfilters[i], arena, io_oom);
        if (io_oom != NULL && *io_oom) return false;
        if (m) return true;
      }
      return false;
    case FEMU_FILTER_UNARY: {
      femu_value_t ntmp;
      const femu_value_t *fv = resolve_doc_field_or_name(doc, f->field_path, &ntmp);
      if (fv == NULL) return false; /* Missing field matches NO unary filter in Firestore! */
      switch (f->uop) {
        case FEMU_UOP_IS_NAN:      return fs_val_is_nan(fv);
        case FEMU_UOP_IS_NULL:     return fv->kind == FEMU_VAL_NULL;
        case FEMU_UOP_IS_NOT_NAN:  return !fs_val_is_nan(fv) && fv->kind != FEMU_VAL_NULL;
        case FEMU_UOP_IS_NOT_NULL: return fv->kind != FEMU_VAL_NULL;
      }
      return false;
    }
    case FEMU_FILTER_FIELD: {
      femu_value_t ntmp;
      const femu_value_t *fv = resolve_doc_field_or_name(doc, f->field_path, &ntmp);
      if (fv == NULL) return false;
      /* A null operand matches nothing under any operator (`store.rs` eval_filter); the unary
       * IS_NULL / IS_NOT_NULL filters are how null is asked for. */
      if (f->value.kind == FEMU_VAL_NULL) return false;
      switch (f->fop) {
        case FEMU_QOP_EQUAL:
          return fs_values_query_eq_checked(fv, &f->value, arena, io_oom);
        case FEMU_QOP_NOT_EQUAL: {
          /* `!=` matches existing fields not equal to `f->value` (note: `null != x` is false when `x != null`!) */
          if (f->value.kind != FEMU_VAL_NULL && fv->kind == FEMU_VAL_NULL) return false;
          if (fs_val_is_nan(&f->value)) return fv->kind != FEMU_VAL_NULL;
          if (fs_val_is_nan(fv)) return true;
          if (fs_val_type_rank(fv) != fs_val_type_rank(&f->value)) return true;
          int c = fs_cmp_values_checked(fv, &f->value, arena, io_oom);
          if (io_oom != NULL && *io_oom) return false;
          return c != 0;
        }
        case FEMU_QOP_LESS_THAN:
        case FEMU_QOP_LESS_THAN_OR_EQUAL:
        case FEMU_QOP_GREATER_THAN:
        case FEMU_QOP_GREATER_THAN_OR_EQUAL: {
          if (fv->kind == FEMU_VAL_NULL || f->value.kind == FEMU_VAL_NULL ||
              fs_val_is_nan(fv) || fs_val_is_nan(&f->value)) {
            return false;
          }
          if (fs_val_type_rank(fv) != fs_val_type_rank(&f->value)) return false;
          int c = fs_cmp_values_checked(fv, &f->value, arena, io_oom);
          if (io_oom != NULL && *io_oom) return false;
          if (f->fop == FEMU_QOP_LESS_THAN) return c < 0;
          if (f->fop == FEMU_QOP_LESS_THAN_OR_EQUAL) return c <= 0;
          if (f->fop == FEMU_QOP_GREATER_THAN) return c > 0;
          return c >= 0;
        }
        case FEMU_QOP_ARRAY_CONTAINS: {
          if (fv->kind != FEMU_VAL_ARRAY) return false;
          for (size_t i = 0U; i < fv->u.array_val.count; i++) {
            bool m = fs_values_query_eq_checked(&fv->u.array_val.items[i], &f->value, arena, io_oom);
            if (io_oom != NULL && *io_oom) return false;
            if (m) return true;
          }
          return false;
        }
        case FEMU_QOP_IN: {
          if (f->value.kind != FEMU_VAL_ARRAY) return false;
          for (size_t i = 0U; i < f->value.u.array_val.count; i++) {
            bool m = fs_values_query_eq_checked(fv, &f->value.u.array_val.items[i], arena, io_oom);
            if (io_oom != NULL && *io_oom) return false;
            if (m) return true;
          }
          return false;
        }
        case FEMU_QOP_NOT_IN: {
          if (f->value.kind != FEMU_VAL_ARRAY || fv->kind == FEMU_VAL_NULL) return false;
          for (size_t i = 0U; i < f->value.u.array_val.count; i++) {
            /* A null candidate makes NOT_IN match nothing */
            if (f->value.u.array_val.items[i].kind == FEMU_VAL_NULL) return false;
          }
          for (size_t i = 0U; i < f->value.u.array_val.count; i++) {
            bool m = fs_values_query_eq_checked(fv, &f->value.u.array_val.items[i], arena, io_oom);
            if (io_oom != NULL && *io_oom) return false;
            if (m) return false;
          }
          return true;
        }
        case FEMU_QOP_ARRAY_CONTAINS_ANY: {
          if (fv->kind != FEMU_VAL_ARRAY || f->value.kind != FEMU_VAL_ARRAY) return false;
          for (size_t i = 0U; i < fv->u.array_val.count; i++) {
            for (size_t j = 0U; j < f->value.u.array_val.count; j++) {
              bool m = fs_values_query_eq_checked(
                  &fv->u.array_val.items[i], &f->value.u.array_val.items[j], arena, io_oom);
              if (io_oom != NULL && *io_oom) return false;
              if (m) return true;
            }
          }
          return false;
        }
      }
    }
  }
  return false;
}

typedef struct {
  femu_fs_doc_t doc;
  femu_slice_t composite_sort_key;
} query_cand_t;

typedef struct {
  femu_arena_t *arena;
  femu_slice_t parent_rel;
  femu_slice_t collection_id;
  bool all_descendants;
  const femu_structured_query_t *q;
  const femu_query_order_t *eff_orders;
  size_t eff_order_count;
  query_cand_t *cands;
  size_t count;
  size_t cap;
  bool oom;
} query_scan_ctx_t;

static bool build_composite_order_key(const femu_query_order_t *orders,
                                      size_t order_cnt,
                                      const femu_fs_doc_t *doc,
                                      const femu_value_t *cursor_vals, /* non-NULL for cursor key */
                                      size_t cursor_cnt,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_key,
                                      bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  uint8_t sfast[256];
  size_t sfast_len = 0U;
  svc_buf_t b;
  bool use_heap = false;
  size_t n = doc != NULL ? order_cnt : cursor_cnt;
  for (size_t i = 0U; i < n; i++) {
    femu_value_t ntmp;
    const femu_value_t *v = NULL;
    if (doc != NULL) {
      v = resolve_doc_field_or_name(doc, orders[i].field_path, &ntmp);
      if (v == NULL) {
        if (use_heap) sbuf_free(&b);
        return false; /* Firestore `orderBy` excludes documents missing any ordered field! */
      }
    } else {
      v = &cursor_vals[i];
    }
    femu_slice_t fk;
    femu_codec_err_t cerr = femu_encode_order_key(v, arena, &fk);
    if (cerr != FEMU_CODEC_OK) {
      if (cerr == FEMU_CODEC_ERR_OOM && out_oom != NULL) *out_oom = true;
      if (use_heap) sbuf_free(&b);
      return false;
    }
    if (!use_heap && sfast_len + fk.len + 1U <= sizeof(sfast)) {
      if (!orders[i].descending) {
        memcpy(sfast + sfast_len, fk.ptr, fk.len);
        sfast_len += fk.len;
        sfast[sfast_len++] = 0x00U;
      } else {
        for (size_t k = 0U; k < fk.len; k++) {
          sfast[sfast_len++] = (uint8_t)~fk.ptr[k];
        }
        sfast[sfast_len++] = 0xFFU;
      }
    } else {
      if (!use_heap) {
        sbuf_init(&b, arena, sfast_len + fk.len + 64U);
        (void)sbuf_put(&b, sfast, sfast_len);
        use_heap = true;
      }
      if (!orders[i].descending) {
        if (!sbuf_put(&b, fk.ptr, fk.len) || !sbuf_put_byte(&b, 0x00U)) {
          if (out_oom != NULL) *out_oom = true;
          sbuf_free(&b);
          return false;
        }
      } else {
        for (size_t k = 0U; k < fk.len; k++) {
          if (!sbuf_put_byte(&b, (uint8_t)~fk.ptr[k])) {
            if (out_oom != NULL) *out_oom = true;
            sbuf_free(&b);
            return false;
          }
        }
        if (!sbuf_put_byte(&b, 0xFFU)) {
          if (out_oom != NULL) *out_oom = true;
          sbuf_free(&b);
          return false;
        }
      }
    }
  }
  if (!use_heap) {
    *out_key = svc_arena_dup(arena, femu_slice_from_bytes(sfast, sfast_len));
    if (sfast_len > 0U && out_key->ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    return true;
  }
  if (!sbuf_finish_arena(&b, out_key)) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }
  return true;
}

static bool doc_matches_collection_scope(const femu_doc_path_view_t *vw,
                                         femu_slice_t parent_rel,
                                         femu_slice_t collection_id,
                                         bool all_descendants) {
  femu_slice_t rel = vw->relative_path;
  if (parent_rel.len > 0U) {
    if (rel.len <= parent_rel.len + 1U ||
        memcmp(rel.ptr, parent_rel.ptr, parent_rel.len) != 0 ||
        rel.ptr[parent_rel.len] != '/') {
      return false;
    }
    rel = femu_slice_from_bytes(rel.ptr + parent_rel.len + 1U, rel.len - parent_rel.len - 1U);
  }
  /* Find last `/` in `rel`: segment immediately before docId is the document's collectionId */
  ssize_t last_slash = -1;
  ssize_t prev_slash = -1;
  for (size_t i = 0U; i < rel.len; i++) {
    if (rel.ptr[i] == '/') {
      prev_slash = last_slash;
      last_slash = (ssize_t)i;
    }
  }
  if (last_slash <= 0) return false;
  if (!all_descendants && prev_slash >= 0) {
    return false; /* Subcollection deeper than direct child */
  }
  size_t col_st = prev_slash >= 0 ? (size_t)(prev_slash + 1) : 0U;
  femu_slice_t col = femu_slice_from_bytes(rel.ptr + col_st, (size_t)last_slash - col_st);
  return collection_id.len == 0U || femu_slice_eq(col, collection_id);
}

static bool query_scan_visit_cb(femu_slice_t key, femu_slice_t val, void *user_ctx) {
  query_scan_ctx_t *ctx = (query_scan_ctx_t *)user_ctx;
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(key, &vw) != FEMU_PATH_OK) return true;
  if (!doc_matches_collection_scope(
          &vw, ctx->parent_rel, ctx->collection_id, ctx->all_descendants)) {
    return true;
  }

  femu_fs_doc_t doc;
  bool step_oom = false;
  if (!decode_stored_doc_bytes_ex(key, val, ctx->arena, &doc, &step_oom)) {
    if (step_oom) {
      ctx->oom = true;
      return false;
    }
    return true;
  }

  bool matched = eval_query_filter_checked(&doc, ctx->q->where, ctx->arena, &step_oom);
  if (step_oom) {
    ctx->oom = true;
    return false;
  }
  if (!matched) {
    return true;
  }

  femu_slice_t skey;
  if (!build_composite_order_key(
          ctx->eff_orders, ctx->eff_order_count, &doc, NULL, 0U, ctx->arena, &skey, &step_oom)) {
    if (step_oom) {
      ctx->oom = true;
      return false;
    }
    return true; /* Missing ordered field -> excluded */
  }

  if (ctx->count >= ctx->cap) {
    size_t ncap = ctx->cap == 0U ? 32U : ctx->cap * 2U;
    query_cand_t *nc = (query_cand_t *)realloc(ctx->cands, ncap * sizeof(query_cand_t));
    if (nc == NULL) {
      ctx->oom = true;
      return false;
    }
    ctx->cands = nc;
    ctx->cap = ncap;
  }
  ctx->cands[ctx->count].doc = doc;
  ctx->cands[ctx->count].composite_sort_key = skey;
  ctx->count++;
  return true;
}

static int cmp_query_cand(const void *a, const void *b) {
  const query_cand_t *ca = (const query_cand_t *)a;
  const query_cand_t *cb = (const query_cand_t *)b;
  return femu_slice_cmp(ca->composite_sort_key, cb->composite_sort_key);
}

static int cmp_query_path(const void *a, const void *b) {
  const query_cand_t *ca = (const query_cand_t *)a;
  const query_cand_t *cb = (const query_cand_t *)b;
  return femu_fs_path_order(ca->doc.name, cb->doc.name);
}

static bool cursor_allows_key(femu_slice_t doc_skey,
                              femu_slice_t cur_skey,
                              bool is_start,
                              bool before) {
  /* `cur_skey` may be a prefix of `doc_skey` when cursor specifies fewer columns than `eff_orders` */
  size_t pfx = cur_skey.len <= doc_skey.len ? cur_skey.len : doc_skey.len;
  int c = pfx > 0U ? memcmp(doc_skey.ptr, cur_skey.ptr, pfx) : 0;
  if (is_start) {
    /* `startAt(before=true)` => `doc >= cur`; `startAt(before=false)` (`startAfter`) => `doc > cur` */
    return before ? (c >= 0) : (c > 0);
  }
  /* `endAt(before=true)` (`endBefore`) => `doc < cur`; `endAt(before=false)` (`endAt`) => `doc <= cur` */
  return before ? (c < 0) : (c <= 0);
}

/* Returns `true` iff `v` is an `Int64` or `Double` that shares an identical Firestore canonical
 * order key with a value of the opposite numeric type (`Int(1)` <-> `Float(1.0)`), populating
 * both runtime CEL representations so `list` authorization verifies ALL reachable types! */
static bool fs_number_cross_type_twin(const femu_value_t *v,
                                      femu_arena_t *arena,
                                      femu_cel_val_t *out_primary,
                                      femu_cel_val_t *out_twin,
                                      bool *io_oom) {
  memset(out_primary, 0, sizeof(*out_primary));
  memset(out_twin, 0, sizeof(*out_twin));
  if (v->kind == FEMU_VAL_INT64) {
    out_primary->kind = FEMU_CEL_VAL_INT;
    out_primary->u.int_v = v->u.int64_val;
    femu_value_t dv = {.kind = FEMU_VAL_DOUBLE, .u.double_val = (double)v->u.int64_val};
    femu_slice_t k1, k2;
    femu_codec_err_t e1 = femu_encode_order_key(v, arena, &k1);
    femu_codec_err_t e2 = (e1 == FEMU_CODEC_OK) ? femu_encode_order_key(&dv, arena, &k2) : e1;
    if (e1 == FEMU_CODEC_ERR_OOM || e2 == FEMU_CODEC_ERR_OOM) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    if (e1 == FEMU_CODEC_OK && e2 == FEMU_CODEC_OK && femu_slice_eq(k1, k2)) {
      out_twin->kind = FEMU_CEL_VAL_FLOAT;
      out_twin->u.float_v = dv.u.double_val;
      return true;
    }
    return false;
  }
  if (v->kind == FEMU_VAL_DOUBLE) {
    double d = v->u.double_val;
    out_primary->kind = FEMU_CEL_VAL_FLOAT;
    out_primary->u.float_v = d;
    if (isfinite(d) && trunc(d) == d &&
        d >= -9223372036854775808.0 && d < 9223372036854775808.0) {
      femu_value_t iv = {.kind = FEMU_VAL_INT64, .u.int64_val = (int64_t)d};
      femu_slice_t k1, k2;
      femu_codec_err_t e1 = femu_encode_order_key(v, arena, &k1);
      femu_codec_err_t e2 = (e1 == FEMU_CODEC_OK) ? femu_encode_order_key(&iv, arena, &k2) : e1;
      if (e1 == FEMU_CODEC_ERR_OOM || e2 == FEMU_CODEC_ERR_OOM) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      if (e1 == FEMU_CODEC_OK && e2 == FEMU_CODEC_OK && femu_slice_eq(k1, k2)) {
        out_twin->kind = FEMU_CEL_VAL_INT;
        out_twin->u.int_v = iv.u.int64_val;
        return true;
      }
    }
    return false;
  }
  return false;
}

static bool fs_composite_has_ambiguous_number(const femu_value_t *v, femu_arena_t *arena, bool *io_oom) {
  femu_cel_val_t p, t;
  if (v->kind == FEMU_VAL_INT64 || v->kind == FEMU_VAL_DOUBLE) {
    return fs_number_cross_type_twin(v, arena, &p, &t, io_oom);
  }
  if (v->kind == FEMU_VAL_ARRAY) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (fs_composite_has_ambiguous_number(&v->u.array_val.items[i], arena, io_oom)) return true;
      if (io_oom != NULL && *io_oom) return false;
    }
    return false;
  }
  if (v->kind == FEMU_VAL_MAP) {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (fs_composite_has_ambiguous_number(v->u.map_val.entries[i].value, arena, io_oom)) return true;
      if (io_oom != NULL && *io_oom) return false;
    }
    return false;
  }
  return false;
}

typedef struct {
  femu_cel_kv_t kvs[32];
  femu_cel_val_t vals[32];
  femu_value_t raw_vals[32];
  bool conflicted[32];
  size_t count;
  size_t ambig_slots[4];
  femu_cel_val_t ambig_alt0[4];
  femu_cel_val_t ambig_alt1[4];
  size_t ambig_count;
  femu_slice_t exact_name;
  bool exact_name_conflict;
  bool oom;
} query_eq_plan_t;

/* Collect top-level `field == value` constraints (and optional `__name__ == <doc_path>`) from a query branch */
static void collect_query_eq_constraints(const femu_query_filter_t *f,
                                         femu_arena_t *arena,
                                         query_eq_plan_t *plan) {
  if (f == NULL || plan->oom) return;
  if (f->kind == FEMU_FILTER_AND) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      collect_query_eq_constraints(&f->subfilters[i], arena, plan);
      if (plan->oom) return;
    }
    return;
  }
  femu_query_filter_t null_constraint;
  if (f->kind == FEMU_FILTER_UNARY && f->uop == FEMU_UOP_IS_NULL) {
    /* Rules see the concrete null selected by IS_NULL (reference abstract_resource). */
    null_constraint = *f;
    null_constraint.kind = FEMU_FILTER_FIELD;
    null_constraint.fop = FEMU_QOP_EQUAL;
    null_constraint.value = (femu_value_t){.kind = FEMU_VAL_NULL};
    f = &null_constraint;
  }
  if (f->kind == FEMU_FILTER_FIELD && f->fop == FEMU_QOP_IN) {
    /* An `in` makes its field one of the candidates (reference `rules.rs` `abstract_resource`, `RulesValue::OneOf`),
     * and a comparison with them is decided only when every candidate answers the same (`eval.rs` `unanimous`). The
     * proof here holds a field to one value, so only a list of one value (or of that value repeated) constrains it,
     * as its equality does; any other list leaves the field undetermined. A `__name__` `in` names no exact document. */
    if (f->value.kind != FEMU_VAL_ARRAY || f->value.u.array_val.count == 0U ||
        femu_slice_eq(f->field_path, femu_slice_from_cstr("__name__"))) {
      return;
    }
    const femu_value_t *items = f->value.u.array_val.items;
    for (size_t i = 1U; i < f->value.u.array_val.count; i++) {
      bool same = fs_values_query_eq_checked(&items[0], &items[i], arena, &plan->oom);
      if (plan->oom || !same) return;
    }
    femu_query_filter_t eq = *f;
    eq.fop = FEMU_QOP_EQUAL;
    eq.value = items[0];
    collect_query_eq_constraints(&eq, arena, plan);
    return;
  }
  if (f->kind == FEMU_FILTER_FIELD && f->fop == FEMU_QOP_EQUAL) {
    if (femu_slice_eq(f->field_path, femu_slice_from_cstr("__name__"))) {
      if ((f->value.kind == FEMU_VAL_REFERENCE || f->value.kind == FEMU_VAL_STRING) &&
          f->value.u.slice_val.len > 0U) {
        if (plan->exact_name.len > 0U && !femu_slice_eq(plan->exact_name, f->value.u.slice_val)) {
          plan->exact_name_conflict = true;
        } else {
          plan->exact_name = f->value.u.slice_val;
        }
      }
      return;
    }
    /* Only top-level single-segment field equalities are placed directly in `PartialMap` */
    for (size_t i = 0U; i < f->field_path.len; i++) {
      if (f->field_path.ptr[i] == '.') return;
    }
    for (size_t i = 0U; i < plan->count; i++) {
      if (femu_slice_eq(plan->kvs[i].key, f->field_path)) {
        if (!plan->conflicted[i]) {
          /* Identical null constraints agree even though a query equality to null matches no value. */
          bool eq = (plan->raw_vals[i].kind == FEMU_VAL_NULL && f->value.kind == FEMU_VAL_NULL) ||
                    fs_values_query_eq_checked(&plan->raw_vals[i], &f->value, arena, &plan->oom);
          if (plan->oom) return;
          if (!eq) {
            plan->conflicted[i] = true;
            plan->vals[i].kind = FEMU_CEL_VAL_SOFT_ERR;
          }
        }
        return;
      }
    }
    if (plan->count >= 32U) return;

    femu_cel_val_t alt0, alt1;
    size_t idx = plan->count;
    if ((f->value.kind == FEMU_VAL_ARRAY || f->value.kind == FEMU_VAL_MAP) &&
        fs_composite_has_ambiguous_number(&f->value, arena, &plan->oom)) {
      memset(&plan->vals[idx], 0, sizeof(plan->vals[idx]));
      plan->vals[idx].kind = FEMU_CEL_VAL_SOFT_ERR;
    } else if (plan->oom) {
      return;
    } else if (fs_number_cross_type_twin(&f->value, arena, &alt0, &alt1, &plan->oom)) {
      if (plan->ambig_count < 4U) {
        size_t a = plan->ambig_count++;
        plan->ambig_slots[a] = idx;
        plan->ambig_alt0[a] = alt0;
        plan->ambig_alt1[a] = alt1;
        plan->vals[idx] = alt0;
      } else {
        memset(&plan->vals[idx], 0, sizeof(plan->vals[idx]));
        plan->vals[idx].kind = FEMU_CEL_VAL_SOFT_ERR;
      }
    } else if (plan->oom) {
      return;
    } else {
      if (!femu_cel_val_from_firestore(&f->value, arena, &plan->vals[idx])) {
        plan->oom = true;
        return;
      }
    }
    plan->raw_vals[idx] = f->value;
    plan->kvs[idx].key = f->field_path;
    plan->kvs[idx].val = &plan->vals[idx];
    plan->count++;
  }
}

/* Authorize a `list` query purely from its scope + `where` constraints (`rules.rs:1278`),
 * independent of stored documents, `offset`, or `limit`, universally checking both `Int` and
 * `Float` representations for any cross-numerically ambiguous `EQUAL` literal! */
static femu_svc_err_t authorize_query_from_constraints(femu_services_t *svc,
                                                       femu_slice_t project_id,
                                                       femu_slice_t database_id,
                                                       const femu_structured_query_t *query,
                                                       const femu_cow_btree_t *read_tree_override,
                                                       const femu_cel_auth_t *auth,
                                                       bool bypass_rules,
                                                       femu_i128_t now,
                                                       femu_arena_t *arena,
                                                       bool kindless_direct_list) {
  if (bypass_rules) return FEMU_SVC_OK;
  const femu_cel_ruleset_t *rules = femu_services_firestore_ruleset(svc, database_id);
  if (rules == NULL) {
    return svc->profile.refuse_without_ruleset ? FEMU_SVC_ERR_PERMISSION_DENIED : FEMU_SVC_OK;
  }

  const femu_query_filter_t *branches[32];
  size_t bcnt = 0U;
  if (query->where != NULL && query->where->kind == FEMU_FILTER_OR && query->where->sub_count > 0U) {
    if (query->where->sub_count > 32U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    for (size_t i = 0U; i < query->where->sub_count; i++) {
      branches[bcnt++] = &query->where->subfilters[i];
    }
  } else {
    branches[bcnt++] = query->where; /* May be NULL (unconstrained collection scan) */
  }

  svc_read_budget_t q_budget;
  memset(&q_budget, 0, sizeof(q_budget));

  /* One `request.query` for every proof of this query (`rules.rs:1299`, `rules.rs:1472`). */
  femu_cel_val_t request_query;
  if (!build_request_query_value(database_id, query, arena, &request_query)) {
    return FEMU_SVC_ERR_OOM;
  }

  for (size_t b = 0U; b < bcnt; b++) {
    query_eq_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    collect_query_eq_constraints(branches[b], arena, &plan);
    if (plan.oom) return FEMU_SVC_ERR_OOM;

    if (plan.exact_name.len > 0U && !plan.exact_name_conflict) {
      femu_doc_path_view_t vw;
      if (femu_firestore_parse_document_path(plan.exact_name, &vw) != FEMU_PATH_OK) {
        return FEMU_SVC_ERR_PERMISSION_DENIED;
      }
      femu_fs_doc_t ex_doc;
      bool exists = false;
      const femu_cow_btree_t *rtree =
          read_tree_override != NULL ? read_tree_override : svc->firestore_store;
      if (!load_stored_doc(rtree, plan.exact_name, arena, &exists, &ex_doc)) {
        return FEMU_SVC_ERR_OOM;
      }
      femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                        &vw,
                                                        FEMU_CEL_METHOD_LIST,
                                                        auth,
                                                        false,
                                                        now,
                                                        exists ? &ex_doc.fields_map : NULL,
                                                        false,
                                                        NULL,
                                                        query->has_limit,
                                                        (int64_t)query->limit,
                                                        query->offset > 0U,
                                                        (int64_t)query->offset,
                                                        read_tree_override,
                                                        NULL,
                                                        FEMU_CEL_DOC_READS_MULTI, /* `list`: the multi-document budget */
                                                        &q_budget,
                                                        true, /* `rules.rs:1477`: missing doc + `resource` read -> deny */
                                                        &request_query,
                                                        arena);
      if (rerr != FEMU_SVC_OK) return rerr;
      continue;
    }

    /* Abstract document path for the query. A kindless direct listing leaves both child segments unknown. */
    femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
    size_t scnt = 0U;
    segs[scnt++] = femu_slice_from_cstr("databases");
    segs[scnt++] = database_id;
    segs[scnt++] = femu_slice_from_cstr("documents");
    size_t p = 0U;
    while (p < query->parent_doc.len) {
      if (scnt + 4U > FEMU_CEL_MAX_PATH_SEGS) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      size_t st = p;
      while (p < query->parent_doc.len && query->parent_doc.ptr[p] != '/') p++;
      if (p > st) segs[scnt++] = femu_slice_from_bytes(query->parent_doc.ptr + st, p - st);
      if (p < query->parent_doc.len && query->parent_doc.ptr[p] == '/') p++;
    }
    if (query->all_descendants) {
      segs[scnt++] = femu_slice_from_cstr(FEMU_CEL_ABSTRACT_PREFIX);
    }
    if (query->collection_id.len > 0U) {
      segs[scnt++] = query->collection_id;
    } else if (kindless_direct_list) {
      segs[scnt++] = femu_slice_from_cstr(FEMU_CEL_ABSTRACT_SEGMENT);
    }
    segs[scnt++] = femu_slice_from_cstr(FEMU_CEL_ABSTRACT_SEGMENT);

    /* Abstract `resource` = `{"data": PartialMap(plan.kvs), "id": SoftErr, "__name__": SoftErr}` */
    femu_cel_val_t data_pmap;
    memset(&data_pmap, 0, sizeof(data_pmap));
    data_pmap.kind = FEMU_CEL_VAL_PARTIAL_MAP;
    data_pmap.u.map_v.entries = plan.count > 0U ? plan.kvs : NULL;
    data_pmap.u.map_v.count = plan.count;

    femu_cel_val_t unk_val = {.kind = FEMU_CEL_VAL_SOFT_ERR};
    femu_cel_kv_t res_ents[3] = {
        {femu_slice_from_cstr("data"), &data_pmap},
        {femu_slice_from_cstr("id"), &unk_val},
        {femu_slice_from_cstr("__name__"), &unk_val}};
    femu_cel_val_t abs_res;
    memset(&abs_res, 0, sizeof(abs_res));
    abs_res.kind = FEMU_CEL_VAL_MAP;
    abs_res.u.map_v.entries = res_ents;
    abs_res.u.map_v.count = 3U;

    uint32_t combos = 1U << (uint32_t)plan.ambig_count;
    for (uint32_t mask = 0U; mask < combos; mask++) {
      for (size_t a = 0U; a < plan.ambig_count; a++) {
        size_t slot = plan.ambig_slots[a];
        if (!plan.conflicted[slot]) {
          plan.vals[slot] = ((mask & (1U << (uint32_t)a)) != 0U) ? plan.ambig_alt1[a] : plan.ambig_alt0[a];
        }
      }

      svc_rules_lookup_ctx_t lctx = {svc, project_id, read_tree_override, NULL, &q_budget};
      femu_cel_eval_req_t ereq;
      memset(&ereq, 0, sizeof(ereq));
      ereq.service = FEMU_CEL_SERVICE_FIRESTORE;
      ereq.method = FEMU_CEL_METHOD_LIST;
      ereq.path_segs = segs;
      ereq.path_seg_count = scnt;
      ereq.request_time = now;
      if (auth != NULL) ereq.auth = *auth;
      ereq.has_existing_resource = true;
      ereq.existing_resource = &abs_res;
      ereq.include_request_resource = false;
      ereq.has_query_limit = query->has_limit;
      ereq.query_limit = (int64_t)query->limit;
      ereq.has_query_offset = query->offset > 0U;
      ereq.query_offset = (int64_t)query->offset;
      ereq.request_query = &request_query;
      ereq.abstract_path = true;
      /* A query's rule may read as many documents as a multi-document request (reference `eval.rs` 733-742). */
      ereq.max_doc_reads = FEMU_CEL_DOC_READS_MULTI;
      ereq.doc_lookup = svc_doc_lookup_cb;
      ereq.non_document_access_fails = svc->profile.kind == FEMU_PROFILE_STRICT;
      ereq.doc_lookup_ctx = &lctx;

      femu_cel_eval_res_t eres;
      if (femu_cel_evaluate(rules, &ereq, arena, &eres) != FEMU_CEL_OK) {
        return FEMU_SVC_ERR_OOM;
      }
      if (q_budget.exceeded || eres.decision != FEMU_CEL_DECISION_ALLOW) {
        return FEMU_SVC_ERR_PERMISSION_DENIED;
      }
    }
  }
  return FEMU_SVC_OK;
}

static int cmp_field_path_canonical(femu_slice_t a, femu_slice_t b) {
  femu_slice_t sa[32], sb[32];
  size_t na = split_field_path(a, sa);
  size_t nb = split_field_path(b, sb);
  size_t mn = na < nb ? na : nb;
  for (size_t i = 0U; i < mn; i++) {
    int c = femu_slice_cmp(sa[i], sb[i]);
    if (c != 0) return c;
  }
  if (na < nb) return -1;
  if (na > nb) return 1;
  return 0;
}

static int cmp_field_path_qsort(const void *a, const void *b) {
  return cmp_field_path_canonical(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

/* Field, unary and empty composite filters of `f`: a bound on its distinct inequality fields. */
static size_t fs_filter_leaf_count(const femu_query_filter_t *f) {
  if (f == NULL) return 0U;
  if (f->kind != FEMU_FILTER_AND && f->kind != FEMU_FILTER_OR) return 1U;
  size_t n = 0U;
  for (size_t i = 0U; i < f->sub_count; i++) n += fs_filter_leaf_count(&f->subfilters[i]);
  return n;
}

/* Appends the distinct inequality fields of `f` to `out_fps`, which holds a leaf count of them. */
static void collect_inequality_fields(const femu_query_filter_t *f, femu_slice_t *out_fps, size_t *io_cnt) {
  if (f == NULL) return;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      collect_inequality_fields(&f->subfilters[i], out_fps, io_cnt);
    }
    return;
  }
  bool is_ineq = false;
  if (f->kind == FEMU_FILTER_FIELD) {
    is_ineq = (f->fop == FEMU_QOP_LESS_THAN ||
               f->fop == FEMU_QOP_LESS_THAN_OR_EQUAL ||
               f->fop == FEMU_QOP_GREATER_THAN ||
               f->fop == FEMU_QOP_GREATER_THAN_OR_EQUAL ||
               f->fop == FEMU_QOP_NOT_EQUAL ||
               f->fop == FEMU_QOP_NOT_IN);
  } else if (f->kind == FEMU_FILTER_UNARY) {
    is_ineq = (f->uop == FEMU_UOP_IS_NOT_NULL || f->uop == FEMU_UOP_IS_NOT_NAN);
  }
  if (!is_ineq || f->field_path.len == 0U) return;
  for (size_t i = 0U; i < *io_cnt; i++) {
    if (cmp_field_path_canonical(out_fps[i], f->field_path) == 0) return;
  }
  out_fps[(*io_cnt)++] = f->field_path;
}

/* The distinct inequality fields of `f` in field path order, in `arena`, however many there are
 * (the reference only observes its 10-field limit under its default profile). False when out of
 * memory. */
static bool fs_sorted_inequality_fields(const femu_query_filter_t *f,
                                        femu_arena_t *arena,
                                        femu_slice_t **out_fps,
                                        size_t *out_cnt) {
  *out_fps = NULL;
  *out_cnt = 0U;
  size_t leaves = fs_filter_leaf_count(f);
  if (leaves == 0U) return true;
  femu_slice_t *fps = (femu_slice_t *)femu_arena_alloc(arena, leaves * sizeof(femu_slice_t));
  if (fps == NULL) return false;
  size_t cnt = 0U;
  collect_inequality_fields(f, fps, &cnt);
  // tmt:ignore[comparison-boundary] sorting one field changes nothing
  if (cnt > 1U) {
    qsort(fps, cnt, sizeof(femu_slice_t), cmp_field_path_qsort);
  }
  *out_fps = fps;
  *out_cnt = cnt;
  return true;
}

typedef struct {
  femu_fs_doc_t doc;
  double distance;
  femu_slice_t name_order_key;
  bool descending_dist;
} nearest_cand_t;

static int cmp_nearest_cand(const void *a, const void *b) {
  const nearest_cand_t *ca = (const nearest_cand_t *)a;
  const nearest_cand_t *cb = (const nearest_cand_t *)b;
  if (!ca->descending_dist) {
    if (ca->distance < cb->distance) return -1;
    if (ca->distance > cb->distance) return 1;
  } else {
    /* `DOT_PRODUCT`: larger dot product is nearer (`store.rs:7634`) */
    if (ca->distance > cb->distance) return -1;
    if (ca->distance < cb->distance) return 1;
  }
  /* Ties broken by canonical `__name__` ascending (`store.rs:7640`) */
  return femu_slice_cmp(ca->name_order_key, cb->name_order_key);
}

static femu_svc_err_t validate_find_nearest_clause(const femu_structured_query_t *query,
                                                   double *out_query_norm) {
  const femu_find_nearest_t *fn = &query->find_nearest;
  if (!fn->present) return FEMU_SVC_OK;
  if (query->collection_id.len == 0U || fn->vector_field.len == 0U) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (fn->query_dims == NULL || fn->query_dim_count == 0U ||
      fn->query_dim_count > FEMU_MAX_VECTOR_DIMENSIONS) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  for (size_t i = 0U; i < fn->query_dim_count; i++) {
    if (!isfinite(fn->query_dims[i])) {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  if (fn->measure != FEMU_DIST_EUCLIDEAN &&
      fn->measure != FEMU_DIST_COSINE &&
      fn->measure != FEMU_DIST_DOT_PRODUCT) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (!femu_find_nearest_valid_limit((int64_t)fn->limit)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (fn->has_distance_threshold && !isfinite(fn->distance_threshold)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (fn->distance_result_field.len > 0U) {
    femu_slice_t segs[32];
    size_t scnt = split_field_path(fn->distance_result_field, segs);
    if (scnt == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    for (size_t s = 0U; s < scnt; s++) {
      if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    }
  }
  bool q_all_zero = true;
  double q_max = 0.0;
  for (size_t d = 0U; d < fn->query_dim_count; d++) {
    if (!isfinite(fn->query_dims[d])) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    double av = fabs(fn->query_dims[d]);
    if (av != 0.0) q_all_zero = false;
    if (av > q_max) q_max = av;
  }
  if (fn->measure == FEMU_DIST_COSINE && q_all_zero) {
    return FEMU_SVC_ERR_FAILED_PRECONDITION;
  }
  double q_norm = 0.0;
  if (q_max > 0.0) {
    double ssq = 0.0;
    for (size_t d = 0U; d < fn->query_dim_count; d++) {
      double sc = fn->query_dims[d] / q_max;
      ssq += sc * sc;
    }
    q_norm = q_max * sqrt(ssq);
  }
  if (out_query_norm != NULL) *out_query_norm = q_norm;
  return FEMU_SVC_OK;
}

/* --- StructuredQuery validation (reference `decode.rs` decode_structured_query_in and
 * `query.rs` canonicalize_emulator). Every refusal here is INVALID_ARGUMENT. --- */

#define FEMU_FS_MAX_DISJUNCTIONS 30U

/* `__x__` (4 bytes or more): reserved everywhere except the exact `__name__` where a path allows it. */
static bool fs_name_is_reserved(const uint8_t *p, size_t len) {
  return len >= 4U && p[0] == '_' && p[1] == '_' && p[len - 2U] == '_' && p[len - 1U] == '_';
}

static bool fs_field_path_is_valid(femu_slice_t fp);

bool femu_services_canonical_field_path(femu_slice_t field_path, femu_arena_t *arena, femu_slice_t *out) {
  return fs_field_path_is_valid(field_path) && canonical_field_path(field_path, arena, out);
}

/* `FieldPath::parse` (`field_path.rs`): dot-separated segments, each either
 * `[A-Za-z_][A-Za-z0-9_]*` or backtick-quoted with only `` \` `` and `\\` as escapes. */
/* A grammar fault, a segment validation fault, or the decoded path length limit. */
typedef enum {
  FS_FP_OK = 0, FS_FP_EMPTY, FS_FP_EMPTY_SEGMENT, FS_FP_UNQUOTED, FS_FP_UNTERMINATED,
  FS_FP_CONTROL, FS_FP_RESERVED, FS_FP_SEGMENT_TOO_LONG, FS_FP_TOO_LONG
} fs_fp_fault_kind_t;

typedef struct {
  fs_fp_fault_kind_t kind;
  size_t segment;
  size_t offset;
  size_t bytes;
} fs_fp_fault_t;

static bool fs_fp_fail(fs_fp_fault_t *fault, fs_fp_fault_t value) {
  if (fault != NULL) *fault = value;
  return false;
}

static bool fs_field_control_at(femu_slice_t text, size_t i) {
  uint8_t next = i + 1U < text.len ? text.ptr[i + 1U] : 0U;
  return femu_fs_field_control_byte(text.ptr[i], next);
}

static bool fs_field_path_scan(femu_slice_t fp, fs_fp_fault_t *fault, bool rest_mask) {
  if (fault != NULL) fault->kind = FS_FP_OK;
  if (fp.len == 0U) return fs_fp_fail(fault, (fs_fp_fault_t){.kind = FS_FP_EMPTY});
  size_t i = 0U;
  size_t segment = 0U;
  size_t total = 0U;
  fs_fp_fault_t first_invalid_segment = {.kind = FS_FP_OK};
  for (;;) {
    // tmt:ignore[comparison-boundary,comparison-margin] i > len differs only by reading past the trailing segment
    if (i >= fp.len || fp.ptr[i] == '.') {
      return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_EMPTY_SEGMENT, segment, i, 0U});
    }
    size_t st = i;
    size_t seg_len;
    size_t raw_len;
    size_t control = SIZE_MAX;
    if (fp.ptr[i] == '`') {
      st = ++i;
      size_t escapes = 0U;
      // tmt:ignore[comparison-boundary,comparison-margin] i <= len reads past an unclosed quoted segment
      while (i < fp.len && fp.ptr[i] != '`') {
        if (fp.ptr[i] == '\\') {
          if (i + 1U >= fp.len || (fp.ptr[i + 1U] != '`' && fp.ptr[i + 1U] != '\\')) {
            return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_UNQUOTED, segment, i, 0U});
          }
          i += 2U;
          escapes++;
          continue;
        }
        if (control == SIZE_MAX && fs_field_control_at(fp, i)) {
          if (!rest_mask) return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_CONTROL, segment, i, 0U});
          control = i - st - escapes;
        }
        i++;
      }
      if (i == fp.len) return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_UNTERMINATED, segment, st - 1U, 0U});
      raw_len = i - st;
      seg_len = raw_len - escapes;
      i++; /* closing backtick */
      if (i < fp.len && fp.ptr[i] != '.') return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_UNQUOTED, segment, i, 0U});
    } else {
      do {
        uint8_t ch = fp.ptr[i];
        bool letter = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_';
        if (!letter && !(i != st && ch >= '0' && ch <= '9')) {
          fs_fp_fault_kind_t kind = fs_field_control_at(fp, i) ? FS_FP_CONTROL : FS_FP_UNQUOTED;
          return fs_fp_fail(fault, (fs_fp_fault_t){kind, segment, i, 0U});
        }
        i++;
      } while (i < fp.len && fp.ptr[i] != '.');
      seg_len = i - st;
      raw_len = seg_len;
    }

    fs_fp_fault_t invalid = {.kind = FS_FP_OK};
    if (seg_len == 0U) {
      invalid = (fs_fp_fault_t){FS_FP_EMPTY_SEGMENT, segment, st, 0U};
    } else if (control != SIZE_MAX) {
      invalid = (fs_fp_fault_t){FS_FP_CONTROL, segment, control, 0U};
    } else if (seg_len > FEMU_FS_MAX_PATH_BYTES) {
      invalid = (fs_fp_fault_t){FS_FP_SEGMENT_TOO_LONG, segment, st, seg_len};
    } else if (fs_name_is_reserved(fp.ptr + st, raw_len) && !(raw_len == 8U && memcmp(fp.ptr + st, "__name__", 8U) == 0)) {
      /* An escape writes out a backtick or a backslash, so it cannot change the underscores delimiting a reserved segment. */
      invalid = (fs_fp_fault_t){FS_FP_RESERVED, segment, st, 0U};
    }
    if (invalid.kind != FS_FP_OK) {
      if (!rest_mask) return fs_fp_fail(fault, invalid);
      /* FieldPath::parse checks the complete syntax before checking the decoded segments in order. */
      if (first_invalid_segment.kind == FS_FP_OK) first_invalid_segment = invalid;
    }
    total += seg_len;
    if (!rest_mask && total > FEMU_FS_MAX_PATH_BYTES) {
      return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_TOO_LONG, segment, st, total});
    }
    if (i == fp.len) break;
    i++; /* dot */
    total++;
    segment++;
  }
  if (first_invalid_segment.kind != FS_FP_OK) return fs_fp_fail(fault, first_invalid_segment);
  if (rest_mask && !femu_fs_rest_mask_length_allowed(total)) {
    return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_TOO_LONG, segment, i, total});
  }
  return true;
}

static bool fs_field_path_is_valid(femu_slice_t fp) { return fs_field_path_scan(fp, NULL, false); }

/* At most 1024 bytes of `text` as production echoes it, cut at a character boundary and marked `...` (reference
 * `codec.rs` `echo`). */
static int fs_echo_len(femu_slice_t text, bool *cut) {
  size_t n = text.len;
  *cut = false;
  if (n > 1024U) {
    n = 1024U;
    while (n > 0U && (text.ptr[n] & 0xC0U) == 0x80U) n--;
    *cut = true;
  }
  return (int)n;
}

static const char *fs_property_path_grammar_error(femu_arena_t *arena, femu_slice_t fp, bool limit_echo) {
  bool cut = false;
  int n = limit_echo ? fs_echo_len(fp, &cut) : (int)fp.len;
  return fs_fmt(arena,
                "Invalid property path \"%.*s%s\". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), "
                "and quoted property paths must match regex (`(?:[^`\\\\]|(?:\\\\.))+`)",
                n, (const char *)fp.ptr, cut ? "..." : "");
}

/* Production's refusal of a property path (`query_messages.rs` `property_path_error`); NULL for a path that parses. */
static const char *fs_field_path_refusal(femu_arena_t *arena, femu_slice_t fp) {
  fs_fp_fault_t fault;
  if (fs_field_path_scan(fp, &fault, false)) return NULL;
  bool cut = false;
  int n;
  switch (fault.kind) {
    case FS_FP_EMPTY:
      return "Invalid empty property path string.";
    case FS_FP_TOO_LONG:
    case FS_FP_SEGMENT_TOO_LONG:
      return "property path is longer than 1500 bytes.";
    case FS_FP_RESERVED: {
      /* The segment as the request spelled it: the `segment`-th piece between dots. */
      size_t st = 0U, k = 0U;
      for (size_t i = 0U; i <= fp.len; i++) {
        if (i == fp.len || fp.ptr[i] == '.') {
          if (k == fault.segment) {
            femu_slice_t piece = femu_slice_from_bytes(fp.ptr + st, i - st);
            n = fs_echo_len(piece, &cut);
            return fs_fmt(arena, "Invalid reserved name in field path %.*s%s", n, (const char *)piece.ptr, cut ? "..." : "");
          }
          k++;
          st = i + 1U;
        }
      }
      break;
    }
    case FS_FP_EMPTY_SEGMENT:
    case FS_FP_UNTERMINATED:
    case FS_FP_CONTROL:
    case FS_FP_UNQUOTED:
      /* An unquoted `[` is refused without the grammar. */
      if (fault.offset < fp.len && fp.ptr[fault.offset] == '[') return "Invalid property path";
      break;
    case FS_FP_OK:
      break;
  }
  return fs_property_path_grammar_error(arena, fp, true);
}

/* REST GetDocument and writes use the shared decoder; list syntax is checked separately below. */
static const char *fs_rest_mask_fault_message(femu_arena_t *arena, femu_slice_t path, fs_fp_fault_t fault) {
  switch (fault.kind) {
    case FS_FP_EMPTY: return "invalid field path: field path is empty";
    case FS_FP_EMPTY_SEGMENT:
      if (path.len <= 4096U) return fs_property_path_grammar_error(arena, path, false);
      return fs_fmt(arena, "invalid field path: field path segment %zu is empty", fault.segment);
    case FS_FP_UNQUOTED: return fs_fmt(arena, "invalid field path: character at byte %zu must be backtick-quoted", fault.offset);
    case FS_FP_UNTERMINATED: return fs_fmt(arena, "invalid field path: unterminated backtick quote at byte %zu", fault.offset);
    case FS_FP_CONTROL: return fs_fmt(arena, "invalid field path: control character at byte %zu", fault.offset);
    case FS_FP_RESERVED: return fs_fmt(arena, "invalid field path: segment %zu matches the reserved pattern __.*__", fault.segment);
    case FS_FP_SEGMENT_TOO_LONG:
      return fs_fmt(arena, "invalid field path: segment %zu is %zu bytes, maximum is 1500", fault.segment, fault.bytes);
    case FS_FP_TOO_LONG: return "property path is longer than 1500 bytes.";
    case FS_FP_OK: return NULL;
  }
  return NULL;
}

static femu_svc_err_t fs_rest_mask_check(femu_services_t *svc, femu_arena_t *arena, const femu_fs_mask_t *mask, bool list) {
  fs_fp_fault_t first_length_fault = {.kind = FS_FP_OK};
  for (size_t i = 0U; i < mask->count; i++) {
    femu_slice_t path = mask->field_paths[i];
    fs_fp_fault_t fault;
    if (fs_field_path_scan(path, &fault, true)) continue;
    if (list) {
      if (fault.kind == FS_FP_SEGMENT_TOO_LONG || fault.kind == FS_FP_TOO_LONG) {
        if (first_length_fault.kind == FS_FP_OK) first_length_fault = fault;
        continue;
      }
      const char *problem = fault.kind == FS_FP_EMPTY ? "Invalid empty property path string."
                                                    : fs_property_path_grammar_error(arena, path, true);
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
    }
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_rest_mask_fault_message(arena, path, fault));
  }
  if (first_length_fault.kind != FS_FP_OK) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_rest_mask_fault_message(arena, (femu_slice_t){0}, first_length_fault));
  }
  return FEMU_SVC_OK;
}

/* The bytes of a parsed field path as the reference counts them: its decoded segments and one per dot, so the
 * backticks of a quoted segment and the backslash of an escape are not counted. */
static size_t fs_field_path_decoded_bytes(femu_slice_t fp) {
  size_t bytes = 0U;
  bool quoted = false;
  for (size_t i = 0U; i < fp.len; i++) {
    if (fp.ptr[i] == '`') {
      quoted = !quoted;
      continue;
    }
    if (quoted && fp.ptr[i] == '\\' && i + 1U < fp.len) i++;
    bytes++;
  }
  return bytes;
}

/* Whether the strict profile refuses a write's update mask, leaving production's text: a path that does not parse
 * (`fs_field_path_refusal`), or one of 1,500 decoded bytes or more (reference adapter-grpc `encode.rs`
 * `decode_mask`: "Production accepts 1,499 decoded field-path bytes in a mask but rejects 1,500; the stored-field
 * path limit is a distinct inclusive boundary"). The emulator profile keeps its own bound and text. */
static bool fs_update_mask_refused(femu_services_t *svc, femu_arena_t *arena, const femu_fs_mask_t *mask) {
  if (svc->profile.kind != FEMU_PROFILE_STRICT) return false;
  for (size_t i = 0U; mask != NULL && i < mask->count; i++) {
    femu_slice_t fp = mask->field_paths[i];
    if (!fs_field_path_is_valid(fp)) {
      (void)fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, fp));
      return true;
    }
    if (fs_field_path_decoded_bytes(fp) >= FEMU_FS_MAX_PATH_BYTES) {
      (void)fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "property path is longer than 1500 bytes.");
      return true;
    }
  }
  return false;
}

static bool fs_mask_paths_are_valid(const femu_fs_mask_t *mask) {
  for (size_t i = 0U; mask != NULL && i < mask->count; i++) {
    if (!fs_field_path_is_valid(mask->field_paths[i])) return false;
  }
  return true;
}

/* `CollectionId::try_new` (`ids.rs` validate_path_segment: UTF-8, at most 1500 bytes, no `/`, no
 * C0/C1 control character, not `.`/`..`, not `__.*__`); the empty id is the kindless selector and
 * stays allowed. */
static bool fs_collection_id_is_valid(femu_slice_t id) {
  return id.len == 0U || femu_firestore_validate_id(id) == FEMU_PATH_OK;
}

/* The document a query, listing or collection-id listing hangs below: empty for the database
 * root, else `collection/document` pairs whose every segment is a valid id. */
static bool fs_parent_doc_is_valid(femu_slice_t rel) {
  if (rel.len == 0U) return true;
  size_t segments = 0U;
  size_t start = 0U;
  for (size_t i = 0U; i <= rel.len; i++) {
    if (i == rel.len || rel.ptr[i] == '/') {
      if (femu_firestore_validate_id(femu_slice_from_bytes(rel.ptr + start, i - start)) != FEMU_PATH_OK) return false;
      segments++;
      start = i + 1U;
    }
  }
  return (segments % 2U) == 0U;
}

static bool fs_value_timestamps_in_range(const femu_value_t *v, uint32_t depth) {
  // tmt:ignore[comparison-boundary,integer-threshold] values nest at most 20 deep (the decoders refuse more), so depth never reaches 22
  if (v == NULL || depth > FEMU_MAX_NESTING_DEPTH + 2U) return true;
  if (v->kind == FEMU_VAL_TIMESTAMP) {
    return v->u.timestamp_val.seconds >= FEMU_FS_MIN_TIMESTAMP_SECS &&
           v->u.timestamp_val.seconds <= FEMU_FS_MAX_TIMESTAMP_SECS;
  }
  if (v->kind == FEMU_VAL_ARRAY) {
    // tmt:ignore[comparison-boundary,comparison-margin] i <= count only reads one item past the array
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (!fs_value_timestamps_in_range(&v->u.array_val.items[i], depth + 1U)) return false;
    }
  } else if (v->kind == FEMU_VAL_MAP) {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (!fs_value_timestamps_in_range(v->u.map_val.entries[i].value, depth + 1U)) return false;
    }
  }
  return true;
}

/* A reference used as a document key must lie in the database the request addresses. */
static bool fs_reference_in_database(const femu_value_t *value, femu_slice_t project, femu_slice_t database,
                                     femu_arena_t *arena, const char **why) {
  femu_doc_path_view_t view;
  if (value->kind != FEMU_VAL_REFERENCE ||
      femu_firestore_parse_document_path(value->u.slice_val, &view) != FEMU_PATH_OK) {
    *why = "__key__ filter value must be a Key";
    return false;
  }
  if (femu_slice_eq(view.project_id, project) && femu_slice_eq(view.database_id, database)) return true;
  *why = fs_fmt(arena, "The request was for database 'projects/%.*s/databases/%.*s' but was attempting to access database 'projects/%.*s/databases/%.*s'",
                (int)project.len, (const char *)project.ptr, (int)database.len, (const char *)database.ptr,
                (int)view.project_id.len, (const char *)view.project_id.ptr, (int)view.database_id.len, (const char *)view.database_id.ptr);
  return false;
}

static bool fs_filter_is_leaf(const femu_query_filter_t *f) {
  return f->kind == FEMU_FILTER_FIELD || f->kind == FEMU_FILTER_UNARY;
}

static bool fs_value_structural_eq(const femu_value_t *a, const femu_value_t *b) {
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case FEMU_VAL_NULL: return true;
    case FEMU_VAL_BOOL: return a->u.bool_val == b->u.bool_val;
    case FEMU_VAL_INT64: return a->u.int64_val == b->u.int64_val;
    case FEMU_VAL_DOUBLE: return a->u.double_val == b->u.double_val;
    case FEMU_VAL_TIMESTAMP:
      return a->u.timestamp_val.seconds == b->u.timestamp_val.seconds &&
             a->u.timestamp_val.nanos == b->u.timestamp_val.nanos;
    case FEMU_VAL_STRING:
    case FEMU_VAL_BYTES:
    case FEMU_VAL_REFERENCE: return femu_slice_eq(a->u.slice_val, b->u.slice_val);
    case FEMU_VAL_GEOPOINT:
      return a->u.geopoint_val.latitude == b->u.geopoint_val.latitude &&
             a->u.geopoint_val.longitude == b->u.geopoint_val.longitude;
    case FEMU_VAL_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!fs_value_structural_eq(&a->u.array_val.items[i], &b->u.array_val.items[i])) return false;
      }
      return true;
    case FEMU_VAL_VECTOR:
      if (a->u.vector_val.count != b->u.vector_val.count) return false;
      for (size_t i = 0U; i < a->u.vector_val.count; i++) {
        if (a->u.vector_val.dims[i] != b->u.vector_val.dims[i]) return false;
      }
      return true;
    case FEMU_VAL_MAP:
      if (a->u.map_val.count != b->u.map_val.count) return false;
      for (size_t i = 0U; i < a->u.map_val.count; i++) {
        const femu_value_t *bv = NULL;
        for (size_t j = 0U; j < b->u.map_val.count; j++) {
          if (femu_slice_eq(a->u.map_val.entries[i].key, b->u.map_val.entries[j].key)) {
            bv = b->u.map_val.entries[j].value;
            break;
          }
        }
        if (bv == NULL || a->u.map_val.entries[i].value == NULL ||
            !fs_value_structural_eq(a->u.map_val.entries[i].value, bv)) {
          return false;
        }
      }
      return true;
    default: return femu_fs_stored_equal(a, b);
  }
}

static bool fs_filter_leaf_eq(const femu_query_filter_t *a, const femu_query_filter_t *b) {
  if (a->kind != b->kind || !fs_filter_is_leaf(a) || cmp_field_path_canonical(a->field_path, b->field_path) != 0) return false;
  if (a->kind == FEMU_FILTER_UNARY) return a->uop == b->uop;
  return a->fop == b->fop && fs_value_structural_eq(&a->value, &b->value);
}

/* Canonicalization drops a leaf that repeats an earlier sibling. */
static bool fs_filter_child_is_duplicate(const femu_query_filter_t *parent, size_t idx) {
  if (!fs_filter_is_leaf(&parent->subfilters[idx])) return false;
  for (size_t k = 0U; k < idx; k++) {
    if (fs_filter_leaf_eq(&parent->subfilters[k], &parent->subfilters[idx])) return true;
  }
  return false;
}

typedef struct {
  size_t negations;   /* NOT_EQUAL, NOT_IN, IS_NOT_NAN, IS_NOT_NULL over the whole tree */
  bool has_not_in;
  bool has_in_or_any; /* IN or ARRAY_CONTAINS_ANY */
  bool has_or;        /* an OR that keeps two or more distinct children */
} fs_filter_census_t;

/* The operator's name in production's refusals. */
static const char *fs_fop_name(femu_query_fop_t op) {
  switch (op) {
    case FEMU_QOP_IN:
      return "IN";
    case FEMU_QOP_NOT_IN:
      return "NOT_IN";
    case FEMU_QOP_ARRAY_CONTAINS_ANY:
      return "ARRAY_CONTAINS_ANY";
    default:
      break;
  }
  return "ARRAY_CONTAINS";
}

/* `*why`: production's text for the refusal (NULL: none recorded), formatted in `arena`. */
static bool fs_value_has_overlong_key(const femu_value_t *value) {
  if (value->kind == FEMU_VAL_MAP) {
    for (size_t i = 0U; i < value->u.map_val.count; i++) {
      const femu_map_entry_t *entry = &value->u.map_val.entries[i];
      if (entry->key.len > FEMU_MAX_FIELD_NAME_BYTES || fs_value_has_overlong_key(entry->value)) return true;
    }
  } else if (value->kind == FEMU_VAL_ARRAY) {
    for (size_t i = 0U; i < value->u.array_val.count; i++) {
      if (fs_value_has_overlong_key(&value->u.array_val.items[i])) return true;
    }
  }
  return false;
}

static bool fs_query_map_size_valid(femu_slice_t path, const femu_value_t *value, femu_arena_t *arena) {
  if (!fs_value_has_overlong_key(value)) return true;
  if (!fs_field_path_is_valid(path)) return true;
  femu_slice_t field;
  if (canonical_field_path(path, arena, &field))
    s_fs_map_detail = fs_fmt(arena, "value for %.*s is too large to be used in a query", (int)field.len, (const char *)field.ptr);
  return false;
}

static bool fs_validate_filter_node(const femu_query_filter_t *f,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    uint32_t depth,
                                    fs_filter_census_t *census,
                                    femu_arena_t *arena,
                                    const char **why) {
  if (f == NULL) return true;
  // tmt:ignore[comparison-boundary,integer-threshold] parse_json_filter and pb_parse_filter_msg refuse filters nested more than 16 deep
  if (depth > 32U) return false;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    size_t distinct = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_child_is_duplicate(f, i)) continue;
      distinct++;
      if (!fs_validate_filter_node(&f->subfilters[i], proj, db, depth + 1U, census, arena, why)) return false;
    }
    if (f->kind == FEMU_FILTER_OR && distinct >= 2U) census->has_or = true;
    return true;
  }
  if (!fs_field_path_is_valid(f->field_path)) {
    *why = fs_field_path_refusal(arena, f->field_path);
    return false;
  }
  if (f->kind == FEMU_FILTER_UNARY) {
    if (f->uop == FEMU_UOP_IS_NOT_NAN || f->uop == FEMU_UOP_IS_NOT_NULL) census->negations++;
    return true;
  }
  if (!fs_value_timestamps_in_range(&f->value, 0U)) return false;
  bool wants_array =
      f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_NOT_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY;
  if (wants_array && f->value.kind != FEMU_VAL_ARRAY) {
    *why = fs_fmt(arena, "'%s' requires an ArrayValue.", fs_fop_name(f->fop));
    return false;
  }
  if (wants_array && f->value.u.array_val.count == 0U) {
    *why = fs_fmt(arena, "'%s' requires an non-empty ArrayValue.", fs_fop_name(f->fop));
    return false;
  }
  if (femu_slice_eq(f->field_path, femu_slice_from_cstr("__name__"))) {
    /* "__key__ filter value must be a Key", and a key of this database. */
    if (wants_array) {
      for (size_t i = 0U; i < f->value.u.array_val.count; i++) {
        if (!fs_reference_in_database(&f->value.u.array_val.items[i], proj, db, arena, why)) return false;
      }
    } else if (!fs_reference_in_database(&f->value, proj, db, arena, why)) {
      return false;
    }
  }
  if (f->fop == FEMU_QOP_NOT_EQUAL || f->fop == FEMU_QOP_NOT_IN) census->negations++;
  if (f->fop == FEMU_QOP_NOT_IN) census->has_not_in = true;
  if (f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY) census->has_in_or_any = true;
  return true;
}

/* The first `IN` or `ARRAY_CONTAINS_ANY` filter with more than 30 values (production names its operator first,
 * `query.rs` `check_value_counts`); NULL when none. */
static const femu_query_filter_t *fs_filter_overfull_in(const femu_query_filter_t *f) {
  if (f == NULL) return NULL;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      const femu_query_filter_t *hit = fs_filter_overfull_in(&f->subfilters[i]);
      if (hit != NULL) return hit;
    }
    return NULL;
  }
  bool in = f->kind == FEMU_FILTER_FIELD && (f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY);
  return in && f->value.kind == FEMU_VAL_ARRAY && f->value.u.array_val.count > FEMU_FS_MAX_DISJUNCTIONS ? f : NULL;
}

/* The most filters of operator `op` that any one disjunction holds. */
static size_t fs_filter_max_per_disjunction(const femu_query_filter_t *f, femu_query_fop_t op) {
  if (f == NULL) return 0U;
  if (f->kind == FEMU_FILTER_AND) {
    size_t sum = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_child_is_duplicate(f, i)) continue;
      sum += fs_filter_max_per_disjunction(&f->subfilters[i], op);
    }
    return sum;
  }
  if (f->kind == FEMU_FILTER_OR) {
    size_t best = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      size_t m = fs_filter_max_per_disjunction(&f->subfilters[i], op);
      if (m > best) best = m;
    }
    return best;
  }
  return (f->kind == FEMU_FILTER_FIELD && f->fop == op) ? 1U : 0U;
}

static const femu_query_filter_t *fs_filter_overfull_not_in(const femu_query_filter_t *f) {
  if (f == NULL) return NULL;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      const femu_query_filter_t *hit = fs_filter_overfull_not_in(&f->subfilters[i]);
      if (hit != NULL) return hit;
    }
    return NULL;
  }
  return f->kind == FEMU_FILTER_FIELD && f->fop == FEMU_QOP_NOT_IN && f->value.kind == FEMU_VAL_ARRAY &&
                 !femu_fs_query_not_in_ok(f->value.u.array_val.count)
             ? f
             : NULL;
}

static bool fs_filter_tree_eq(const femu_query_filter_t *a, const femu_query_filter_t *b) {
  if (a == b) return true;
  if (a == NULL || b == NULL || a->kind != b->kind) return false;
  if (fs_filter_is_leaf(a)) return fs_filter_leaf_eq(a, b);
  if (a->sub_count != b->sub_count) return false;
  for (size_t i = 0U; i < a->sub_count; i++) {
    bool found = false;
    for (size_t j = 0U; j < b->sub_count; j++) {
      if (fs_filter_tree_eq(&a->subfilters[i], &b->subfilters[j])) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

static bool fs_canonicalize_filter(const femu_query_filter_t *f,
                                   femu_arena_t *arena,
                                   const femu_query_filter_t **out) {
  *out = NULL;
  if (f == NULL) return true;
  if (fs_filter_is_leaf(f)) {
    *out = f;
    return true;
  }
  size_t cap = 0U;
  const femu_query_filter_t **kids = NULL;
  if (f->sub_count > 0U) {
    kids = (const femu_query_filter_t **)femu_arena_alloc(arena, f->sub_count * sizeof(*kids));
    if (kids == NULL) return false;
  }
  size_t flat_cap = 0U;
  for (size_t i = 0U; i < f->sub_count; i++) {
    if (!fs_canonicalize_filter(&f->subfilters[i], arena, &kids[i])) return false;
    if (kids[i] == NULL) continue;
    flat_cap += (kids[i]->kind == f->kind) ? kids[i]->sub_count : 1U;
  }
  if (flat_cap == 0U) return true;
  femu_query_filter_t *flat =
      (femu_query_filter_t *)femu_arena_alloc(arena, flat_cap * sizeof(femu_query_filter_t));
  if (flat == NULL) return false;
  for (size_t i = 0U; i < f->sub_count; i++) {
    const femu_query_filter_t *c = kids[i];
    if (c == NULL) continue;
    if (c->kind == f->kind) {
      for (size_t j = 0U; j < c->sub_count; j++) {
        bool dup = false;
        for (size_t k = 0U; k < cap; k++) {
          if (fs_filter_tree_eq(&flat[k], &c->subfilters[j])) {
            dup = true;
            break;
          }
        }
        if (!dup) flat[cap++] = c->subfilters[j];
      }
    } else {
      bool dup = false;
      for (size_t k = 0U; k < cap; k++) {
        if (fs_filter_tree_eq(&flat[k], c)) {
          dup = true;
          break;
        }
      }
      if (!dup) flat[cap++] = *c;
    }
  }
  if (cap == 0U) return true;
  if (cap == 1U) {
    *out = &flat[0];
    return true;
  }
  femu_query_filter_t *node = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
  if (node == NULL) return false;
  memset(node, 0, sizeof(*node));
  node->kind = f->kind;
  node->subfilters = flat;
  node->sub_count = cap;
  *out = node;
  return true;
}

static uint64_t fs_sat_mul_u64(uint64_t a, uint64_t b) {
  if (a == 0U || b == 0U) return 0U;
  if (a > UINT64_MAX / b) return UINT64_MAX;
  return a * b;
}

static uint64_t fs_sat_add_u64(uint64_t a, uint64_t b) {
  return (a > UINT64_MAX - b) ? UINT64_MAX : a + b;
}

/* Exact DNF disjunction count and total filter occurrences across all disjunctions on a canonical filter. */
static void fs_filter_dnf_stats(const femu_query_filter_t *f, uint64_t *out_disj, uint64_t *out_comps) {
  if (f == NULL) {
    *out_disj = 1U;
    *out_comps = 0U;
    return;
  }
  if (f->kind == FEMU_FILTER_AND) {
    uint64_t d = 1U;
    uint64_t c = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t cd = 1U, cc = 0U;
      fs_filter_dnf_stats(&f->subfilters[i], &cd, &cc);
      c = fs_sat_add_u64(fs_sat_mul_u64(c, cd), fs_sat_mul_u64(cc, d));
      d = fs_sat_mul_u64(d, cd);
    }
    *out_disj = d;
    *out_comps = c;
    return;
  }
  if (f->kind == FEMU_FILTER_OR) {
    uint64_t d = 0U;
    uint64_t c = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t cd = 1U, cc = 0U;
      fs_filter_dnf_stats(&f->subfilters[i], &cd, &cc);
      d = fs_sat_add_u64(d, cd);
      c = fs_sat_add_u64(c, cc);
    }
    *out_disj = d == 0U ? 1U : d;
    *out_comps = c;
    return;
  }
  if (f->kind == FEMU_FILTER_FIELD && (f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY) &&
      f->value.kind == FEMU_VAL_ARRAY) {
    uint64_t n = (uint64_t)f->value.u.array_val.count;
    *out_disj = n;
    *out_comps = n;
    return;
  }
  *out_disj = 1U;
  *out_comps = 1U;
}

static bool fs_filter_has_array_contains_combo(const femu_query_filter_t *f) {
  if (f == NULL) return false;
  if (f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_has_array_contains_combo(&f->subfilters[i])) return true;
    }
    return false;
  }
  if (f->kind == FEMU_FILTER_AND) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_has_array_contains_combo(&f->subfilters[i])) return true;
    }
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_max_per_disjunction(&f->subfilters[i], FEMU_QOP_ARRAY_CONTAINS) == 0U) continue;
      for (size_t j = 0U; j < f->sub_count; j++) {
        if (i != j && fs_filter_max_per_disjunction(&f->subfilters[j], FEMU_QOP_ARRAY_CONTAINS_ANY) > 0U) return true;
      }
    }
    return false;
  }
  return false;
}

static bool fs_segment_is_simple_ident(femu_slice_t seg) {
  if (seg.len == 0U) return false;
  uint8_t c0 = seg.ptr[0];
  if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_')) return false;
  for (size_t i = 1U; i < seg.len; i++) {
    uint8_t c = seg.ptr[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) return false;
  }
  return true;
}

static void fs_append_normalized_field_path(femu_sbuf_t *sb, femu_slice_t fp) {
  femu_slice_t segs[32];
  size_t n = split_field_path(fp, segs);
  if (n == 0U) {
    (void)femu_sbuf_put(sb, fp.ptr, fp.len);
    return;
  }
  for (size_t i = 0U; i < n; i++) {
    if (i != 0U) (void)femu_sbuf_put_byte(sb, '.');
    if (fs_segment_is_simple_ident(segs[i])) {
      (void)femu_sbuf_put(sb, segs[i].ptr, segs[i].len);
    } else {
      (void)femu_sbuf_put_byte(sb, '`');
      for (size_t j = 0U; j < segs[i].len; j++) {
        uint8_t b = segs[i].ptr[j];
        if (b == '`' || b == '\\') (void)femu_sbuf_put_byte(sb, '\\');
        (void)femu_sbuf_put_byte(sb, b);
      }
      (void)femu_sbuf_put_byte(sb, '`');
    }
  }
}

/* Production's refusal of a collection id in a query's `from` (`query_messages.rs` `collection_id_error`); NULL when
 * production's text is not known. */
static const char *fs_collection_id_refusal(femu_arena_t *arena, femu_slice_t id) {
  bool cut = false;
  int n = fs_echo_len(id, &cut);
  if (id.len > FEMU_FS_MAX_PATH_BYTES) return "The query kind is longer than 1500 bytes.";
  if (memchr(id.ptr, '/', id.len) != NULL) {
    return fs_fmt(arena, "Collection id \"%.*s%s\" is invalid because it contains \"/\".", n, (const char *)id.ptr,
                  cut ? "..." : "");
  }
  bool dot = (id.len == 1U && id.ptr[0] == '.') || (id.len == 2U && id.ptr[0] == '.' && id.ptr[1] == '.');
  if (dot || fs_name_is_reserved(id.ptr, id.len)) {
    return fs_fmt(arena, "Collection id \"%.*s%s\" is invalid because it is reserved.", n, (const char *)id.ptr,
                  cut ? "..." : "");
  }
  return NULL;
}

/* Whether `f` holds an `or` without sub-filters (bounded by the parsers' nesting limit). */
static bool fs_filter_has_empty_or(const femu_query_filter_t *f) {
  if (f == NULL || (f->kind != FEMU_FILTER_AND && f->kind != FEMU_FILTER_OR)) return false;
  if (f->kind == FEMU_FILTER_OR && f->sub_count == 0U) return true;
  for (size_t i = 0U; i < f->sub_count; i++) {
    if (fs_filter_has_empty_or(&f->subfilters[i])) return true;
  }
  return false;
}

static bool fs_filter_has_key_equality(const femu_query_filter_t *f) {
  if (f == NULL) return false;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_has_key_equality(&f->subfilters[i])) return true;
    }
    return false;
  }
  return f->kind == FEMU_FILTER_FIELD && (f->fop == FEMU_QOP_EQUAL || f->fop == FEMU_QOP_IN) &&
         cmp_field_path_canonical(f->field_path, femu_slice_from_cstr("__name__")) == 0;
}

static femu_svc_err_t validate_structured_query_shape(femu_services_t *svc,
                                                      femu_arena_t *arena,
                                                      const femu_structured_query_t *q,
                                                      femu_slice_t proj,
                                                      femu_slice_t db) {
  if (!fs_collection_id_is_valid(q->collection_id)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_collection_id_refusal(arena, q->collection_id));
  }
  if (!fs_parent_doc_is_valid(q->parent_doc)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  /* Production refuses an empty `or`; an empty `and` constrains nothing (reference `query.rs` canonicalize_composite). */
  if (svc->profile.kind == FEMU_PROFILE_STRICT && fs_filter_has_empty_or(q->where)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Composite filter must have at least one sub-filter.");
  }
  const femu_query_filter_t *canon = NULL;
  if (!fs_canonicalize_filter(q->where, arena, &canon)) return FEMU_SVC_ERR_OOM;
  fs_filter_census_t census;
  memset(&census, 0, sizeof(census));
  const char *why = NULL;
  if (!fs_validate_filter_node(canon, proj, db, 0U, &census, arena, &why)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, why);
  }
  for (size_t i = 0U; i < q->order_count; i++) {
    if (!fs_field_path_is_valid(q->order_by[i].field_path)) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, q->order_by[i].field_path));
    }
  }
  for (size_t i = 0U; i < q->select_mask.count; i++) {
    if (!fs_field_path_is_valid(q->select_mask.field_paths[i])) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, q->select_mask.field_paths[i]));
    }
  }
  for (size_t i = 0U; i < q->start_at.value_count; i++) {
    if (!fs_value_timestamps_in_range(&q->start_at.values[i], 0U)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  for (size_t i = 0U; i < q->end_at.value_count; i++) {
    if (!fs_value_timestamps_in_range(&q->end_at.values[i], 0U)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (census.negations > 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "Only a single 'NOT_EQUAL', 'NOT_IN', 'IS_NOT_NAN', or 'IS_NOT_NULL' filter allowed per query.");
  }
  if (census.has_not_in && (census.has_in_or_any || census.has_or)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "'NOT_IN' cannot be used in the same query with 'IN', 'ARRAY_CONTAINS_ANY' or 'OR'.");
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t validate_structured_query_limits(femu_services_t *svc,
                                                       femu_arena_t *arena,
                                                       const femu_structured_query_t *q,
                                                       size_t explicit_order_count) {
  const femu_query_filter_t *canon = NULL;
  if (!fs_canonicalize_filter(q->where, arena, &canon)) return FEMU_SVC_ERR_OOM;
  uint64_t disj = 1U;
  uint64_t filter_comps = 0U;
  fs_filter_dnf_stats(canon, &disj, &filter_comps);
  if (disj > 4096ULL) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "query expands to %llu disjunctions (bound 4096)",
                                  (unsigned long long)disj));
  }
  if (svc->profile.firestore_enterprise) return FEMU_SVC_OK;

  femu_slice_t *ineq_fps = NULL;
  size_t ineq_cnt = 0U;
  if (!fs_sorted_inequality_fields(canon, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
  if (ineq_cnt > 0U && fs_filter_has_key_equality(canon)) {
    bool key_in_ineq = false;
    for (size_t i = 0U; i < ineq_cnt; i++) {
      if (cmp_field_path_canonical(ineq_fps[i], femu_slice_from_cstr("__name__")) == 0) {
        key_in_ineq = true;
        break;
      }
    }
    if (!key_in_ineq) {
      return fs_record_error(
          svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
          "Equality on key is not allowed if there are other inequality fields and key does not appear in inequalities.");
    }
  }

  bool enforce = femu_fs_query_limit_refuses(svc->profile.enforce_limits, 2U);
  const femu_query_filter_t *overfull = fs_filter_overfull_in(canon);
  if (overfull != NULL) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "'%s' supports up to 30 comparison values.", fs_fop_name(overfull->fop)));
  }
  if (fs_filter_overfull_not_in(canon) != NULL) {
    if (enforce) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "'NOT_IN' supports up to 10 comparison values.");
    }
    svc->observed_limit_mask |= FEMU_FS_LIMIT_WARN_NOT_IN;
  }
  if (disj > (uint64_t)FEMU_FS_MAX_DISJUNCTIONS) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "Too many disjunctions after normalization. Result had %llu disjunctions which is more than the maximum of 30",
                                  (unsigned long long)disj));
  }
  if (fs_filter_max_per_disjunction(canon, FEMU_QOP_ARRAY_CONTAINS) > 1U ||
      fs_filter_max_per_disjunction(canon, FEMU_QOP_ARRAY_CONTAINS_ANY) > 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "A maximum of 1 'ARRAY_CONTAINS' filter is allowed per disjunction.");
  }
  if (fs_filter_has_array_contains_combo(canon)) {
    if (enforce) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             "A maximum of 1 'ARRAY_CONTAINS' filter is allowed per disjunction.");
    }
    svc->observed_limit_mask |= FEMU_FS_LIMIT_WARN_ARRAY_COMBO;
  }
  if (!femu_fs_query_inequality_ok(ineq_cnt)) {
    if (enforce) {
      femu_sbuf_t sb;
      femu_sbuf_init(&sb, arena, 256U);
      for (size_t i = 0U; i < ineq_cnt; i++) {
        if (i != 0U) (void)femu_sbuf_puts(&sb, ", ");
        fs_append_normalized_field_path(&sb, ineq_fps[i]);
      }
      femu_slice_t joined;
      if (!femu_sbuf_finish_arena(&sb, &joined)) return FEMU_SVC_ERR_OOM;
      bool cut = false;
      int n = fs_echo_len(joined, &cut);
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             fs_fmt(arena,
                                    "The query contains %zu distinct inequality fields: [%.*s%s]. A query may not have "
                                    "more than 10 distinct inequality fields.",
                                    ineq_cnt, n, (const char *)joined.ptr, cut ? "..." : ""));
    }
    svc->observed_limit_mask |= FEMU_FS_LIMIT_WARN_INEQUALITY_FIELDS;
  }
  uint64_t parent_path = q->parent_doc.len > 0U ? 1ULL : 0ULL;
  uint64_t total_comps = fs_sat_add_u64(fs_sat_add_u64(filter_comps, (uint64_t)explicit_order_count), parent_path);
  if (!femu_fs_query_components_ok(total_comps)) {
    if (enforce) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             fs_fmt(arena,
                                    "The query may not have more than 100 filters + sort orders + ancestor total. "
                                    "Currently there are %llu filters, %zu sort orders, and %s ancestor filter.",
                                    (unsigned long long)filter_comps, explicit_order_count,
                                    parent_path == 0ULL ? "no" : "one"));
    }
    svc->observed_limit_mask |= FEMU_FS_LIMIT_WARN_COMPONENTS;
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t validate_structured_query(femu_services_t *svc,
                                                femu_arena_t *arena,
                                                const femu_structured_query_t *q,
                                                femu_slice_t proj,
                                                femu_slice_t db) {
  femu_svc_err_t err = validate_structured_query_shape(svc, arena, q, proj, db);
  if (err != FEMU_SVC_OK) return err;
  return validate_structured_query_limits(svc, arena, q, q->order_count);
}

/* A projection with no paths keeps no field; `__name__` in a projection contributes none. */
static bool apply_query_projection(const femu_structured_query_t *q,
                                   const femu_value_t *src_map,
                                   femu_arena_t *arena,
                                   femu_value_t *out_map) {
  if (q->select_mask.count == 0U && q->select_present) {
    memset(out_map, 0, sizeof(*out_map));
    out_map->kind = FEMU_VAL_MAP;
    return true;
  }
  return apply_projection_mask(src_map, &q->select_mask, arena, out_map);
}

/* PartitionQuery checks the same effective order and cursor arity before planning, even on an empty page. */
static femu_svc_err_t fs_prepare_query_order(femu_services_t *svc,
                                             const femu_structured_query_t *query,
                                             bool rest_run_query,
                                             femu_arena_t *arena,
                                             femu_query_order_t **out_orders,
                                             size_t *out_count) {
  /* Build effective `orderBy` (`query.rs:782`):
   * 1. Explicit `query->order_by` clauses.
   * 2. Implicit distinct inequality fields (`<, <=, >, >=, !=, NOT_IN, IS_NOT_NULL, IS_NOT_NAN`)
   *    in canonical `FieldPath` order (excluding `__name__`), inheriting `last_desc`.
   * 3. Trailing `__name__` tiebreaker inheriting `last_desc` if not already present. */
  /* No bound on either count (the reference has none): the array holds them all. */
  femu_slice_t *ineq_fps = NULL;
  size_t ineq_cnt = 0U;
  if (!fs_sorted_inequality_fields(query->where, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
  femu_query_order_t *eff_orders =
      (femu_query_order_t *)femu_arena_alloc(arena, (query->order_count + ineq_cnt + 1U) * sizeof(femu_query_order_t));
  if (eff_orders == NULL) return FEMU_SVC_ERR_OOM;
  size_t eff_cnt = 0U;
  bool has_name_order = false;
  for (size_t i = 0U; i < query->order_count; i++) {
    eff_orders[eff_cnt++] = query->order_by[i];
    if (femu_slice_eq(query->order_by[i].field_path, femu_slice_from_cstr("__name__"))) {
      has_name_order = true;
    }
  }
  // tmt:ignore[comparison-boundary] eff_cnt >= 0 only reads before eff_orders when there is no explicit order
  bool last_desc = (eff_cnt > 0U) ? eff_orders[eff_cnt - 1U].descending : false;

  for (size_t i = 0U; i < ineq_cnt; i++) {
    if (femu_slice_eq(ineq_fps[i], femu_slice_from_cstr("__name__"))) continue;
    bool already = false;
    for (size_t k = 0U; k < query->order_count; k++) {
      if (cmp_field_path_canonical(query->order_by[k].field_path, ineq_fps[i]) == 0) {
        already = true;
        break;
      }
    }
    if (!already) {
      eff_orders[eff_cnt].field_path = ineq_fps[i];
      eff_orders[eff_cnt].descending = last_desc;
      eff_cnt++;
    }
  }

  if (!has_name_order) {
    eff_orders[eff_cnt].field_path = femu_slice_from_cstr("__name__");
    eff_orders[eff_cnt].descending = last_desc;
    eff_cnt++;
  } else {
    /* "order by clause cannot contain more fields after the key": the first `__name__` of the
     * effective order must be its last clause, so a second `__name__` is refused as well
     * (`query.rs` canonicalize, OrderAfterDocumentName). */
    size_t first_name = 0U;
    // tmt:ignore[comparison-boundary,comparison-margin] a __name__ clause is always in the effective order here, so the scan stops before eff_cnt
    while (first_name < eff_cnt &&
           !femu_slice_eq(eff_orders[first_name].field_path, femu_slice_from_cstr("__name__"))) {
      first_name++;
    }
    if (first_name + 1U < eff_cnt)
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "order by clause cannot contain more fields after the key");
  }

  {
    /* Production positions a cursor against the explicit order only; the emulator profile counts the implied order
     * as well (reference `query.rs` canonicalize). */
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    size_t arity = strict ? query->order_count : eff_cnt;
    if ((query->start_at.present && query->start_at.value_count > arity) ||
        (query->end_at.present && query->end_at.value_count > arity)) {
      if (strict || rest_run_query) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cursor has too many values.");
      }
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    if (strict) {
      const femu_query_cursor_t *const cursors[] = {&query->start_at, &query->end_at};
      for (size_t c = 0U; c < sizeof(cursors) / sizeof(cursors[0]); c++) {
        const femu_query_cursor_t *cursor = cursors[c];
        if (!cursor->present) continue;
        for (size_t i = 0U; i < cursor->value_count; i++) {
          if (femu_slice_eq(eff_orders[i].field_path, femu_slice_from_cstr("__name__")) &&
              cursor->values[i].kind != FEMU_VAL_REFERENCE) {
            return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cursor __key__ value is not a document reference.");
          }
        }
      }
    }
  }

  *out_orders = eff_orders;
  *out_count = eff_cnt;
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_consume_query(femu_services_t *svc,
                                       femu_slice_t project_id,
                                       femu_slice_t database_id,
                                       const femu_structured_query_t *query,
                                       const femu_cow_btree_t *read_tree_override,
                                       bool apply_select,
                                       bool rest_run_query,
                                       const femu_cel_auth_t *auth,
                                       bool bypass_rules,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_fs_doc_t **out_docs,
                                       size_t *out_count,
                                       size_t *out_skipped,
                                       bool aggregate,
                                       size_t explicit_order_count,
                                       bool skip_limits) {
  if (svc == NULL || query == NULL || arena == NULL || out_count == NULL) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (out_docs != NULL) *out_docs = NULL;
  *out_count = 0U;
  if (out_skipped != NULL) *out_skipped = 0U;

  femu_svc_err_t shape_err = validate_structured_query_shape(svc, arena, query, project_id, database_id);
  if (shape_err != FEMU_SVC_OK) return shape_err;

  double fn_query_norm = 0.0;
  femu_svc_err_t fn_err = validate_find_nearest_clause(query, &fn_query_norm);
  if (fn_err != FEMU_SVC_OK) return fn_err;

  femu_query_order_t *eff_orders = NULL;
  size_t eff_cnt = 0U;
  femu_svc_err_t order_err = fs_prepare_query_order(svc, query, rest_run_query, arena, &eff_orders, &eff_cnt);
  if (order_err != FEMU_SVC_OK) return order_err;

  if (!skip_limits) {
    uint32_t saved_warn = svc->observed_limit_mask;
    femu_svc_err_t lim_err = validate_structured_query_limits(svc, arena, query, explicit_order_count);
    if (lim_err != FEMU_SVC_OK) return lim_err;
    if (aggregate) svc->observed_limit_mask = saved_warn;
  }

  /* Authorize `list` from query constraints first (`rules.rs:1278`), independent of stored data or `offset`/`limit`! */
  femu_svc_err_t qauth_err = authorize_query_from_constraints(
      svc, project_id, database_id, query, read_tree_override, auth, bypass_rules, now, arena, false);
  if (qauth_err != FEMU_SVC_OK) {
    return qauth_err;
  }

  femu_slice_t start_key = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t end_key = femu_slice_from_bytes(NULL, 0U);
  if (query->start_at.present) {
    bool cur_oom = false;
    if (!build_composite_order_key(eff_orders,
                                   eff_cnt,
                                   NULL,
                                   query->start_at.values,
                                   query->start_at.value_count,
                                   arena,
                                   &start_key,
                                   &cur_oom)) {
      return cur_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  if (query->end_at.present) {
    bool cur_oom = false;
    if (!build_composite_order_key(eff_orders,
                                   eff_cnt,
                                   NULL,
                                   query->end_at.values,
                                   query->end_at.value_count,
                                   arena,
                                   &end_key,
                                   &cur_oom)) {
      return cur_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }

  /* A zero-capped aggregation needs the same validation and authorization, without reading documents. */
  if (out_docs == NULL) return FEMU_SVC_OK;

  /* Tight B+Tree prefix scan bounds over `"projects/{p}/databases/{db}/documents/..."`, in the arena: a parent path
   * and a collection id of up to 1500 bytes each fit. */
  const char *pfx;
  if (!query->all_descendants && query->collection_id.len > 0U) {
    if (query->parent_doc.len > 0U) {
      pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/%.*s/%.*s/", (int)project_id.len,
                   (const char *)project_id.ptr, (int)database_id.len, (const char *)database_id.ptr,
                   (int)query->parent_doc.len, (const char *)query->parent_doc.ptr, (int)query->collection_id.len,
                   (const char *)query->collection_id.ptr);
    } else {
      pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/%.*s/", (int)project_id.len,
                   (const char *)project_id.ptr, (int)database_id.len, (const char *)database_id.ptr,
                   (int)query->collection_id.len, (const char *)query->collection_id.ptr);
    }
  } else {
    pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/", (int)project_id.len, (const char *)project_id.ptr,
                 (int)database_id.len, (const char *)database_id.ptr);
  }
  if (pfx == NULL) return FEMU_SVC_ERR_OOM;
  size_t n = strlen(pfx);
  char *pfx_hi = (char *)femu_arena_alloc(arena, n + 1U);
  if (pfx_hi == NULL) return FEMU_SVC_ERR_OOM;
  memcpy(pfx_hi, pfx, n + 1U);
  pfx_hi[n - 1U] = '0'; /* `'/' + 1` */

  query_scan_ctx_t sctx;
  memset(&sctx, 0, sizeof(sctx));
  sctx.arena = arena;
  sctx.parent_rel = query->parent_doc;
  sctx.collection_id = query->collection_id;
  sctx.all_descendants = query->all_descendants;
  sctx.q = query;
  sctx.eff_orders = eff_orders;
  sctx.eff_order_count = eff_cnt;

  const femu_cow_btree_t *scan_tree =
      read_tree_override != NULL ? read_tree_override : svc->firestore_store;
  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)pfx, n)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)pfx_hi, n)};
  (void)femu_btree_range_scan(scan_tree, lo, hi, false, 0U, 0U, query_scan_visit_cb, &sctx);
  if (sctx.oom) {
    free(sctx.cands);
    return FEMU_SVC_ERR_OOM;
  }

  if (sctx.count > 1U) {
    if (!femu_fs_fold_scan_order(aggregate, query->find_nearest.present, query->has_limit, query->offset)) {
      qsort(sctx.cands, sctx.count, sizeof(query_cand_t), cmp_query_cand);
    } else if (query->all_descendants || query->collection_id.len == 0U) {
      /* Different parents can sort differently as path components and as slash-delimited keys. */
      qsort(sctx.cands, sctx.count, sizeof(query_cand_t), cmp_query_path);
    }
  }

  femu_fs_doc_t *stage_arr = NULL;
  if (sctx.count > 0U) {
    stage_arr = (femu_fs_doc_t *)femu_arena_alloc(arena, sctx.count * sizeof(femu_fs_doc_t));
    if (stage_arr == NULL) {
      free(sctx.cands);
      return FEMU_SVC_ERR_OOM;
    }
  }

  size_t skipped = 0U;
  size_t staged_cnt = 0U;
  for (size_t i = 0U; i < sctx.count; i++) {
    if (query->start_at.present &&
        !cursor_allows_key(sctx.cands[i].composite_sort_key, start_key, true, query->start_at.before)) {
      continue;
    }
    if (query->end_at.present &&
        !cursor_allows_key(sctx.cands[i].composite_sort_key, end_key, false, query->end_at.before)) {
      continue;
    }
    if (skipped < query->offset) {
      skipped++;
      continue;
    }
    if (query->has_limit && staged_cnt >= query->limit) {
      break;
    }
    stage_arr[staged_cnt++] = sctx.cands[i].doc;
  }
  free(sctx.cands);
  if (out_skipped != NULL) *out_skipped = skipped;

  /* Optional `findNearest` vector search stage (`store.rs:5998-6120`):
   * Evaluates distances over `stage_arr`, skips missing / non-vector / mismatched-dimension /
   * zero-norm-cosine rows, filters by `distance_threshold`, orders by distance + `__name__ ASC`,
   * truncates to `find_nearest.limit`, and injects `distanceResultField` prior to `select`. */
  if (query->find_nearest.present) {
    const femu_find_nearest_t *fn = &query->find_nearest;
    nearest_cand_t *ncands = NULL;
    size_t ncnt = 0U;
    if (staged_cnt > 0U) {
      ncands = (nearest_cand_t *)malloc(staged_cnt * sizeof(nearest_cand_t));
      if (ncands == NULL) return FEMU_SVC_ERR_OOM;
    }
    for (size_t i = 0U; i < staged_cnt; i++) {
      const femu_value_t *vf = lookup_field_path(&stage_arr[i].fields_map, fn->vector_field);
      if (vf == NULL || vf->kind != FEMU_VAL_VECTOR ||
          vf->u.vector_val.count != fn->query_dim_count) {
        continue;
      }
      const double *vd = vf->u.vector_val.dims;
      double dist = 0.0;
      if (fn->measure == FEMU_DIST_EUCLIDEAN) {
        double dmax = 0.0;
        for (size_t d = 0U; d < fn->query_dim_count; d++) {
          double ad = fabs(vd[d] - fn->query_dims[d]);
          if (ad > dmax) dmax = ad;
        }
        if (dmax > 0.0) {
          double ssq = 0.0;
          for (size_t d = 0U; d < fn->query_dim_count; d++) {
            double sc = (vd[d] - fn->query_dims[d]) / dmax;
            ssq += sc * sc;
          }
          dist = dmax * sqrt(ssq);
        } else {
          dist = 0.0;
        }
        if (!isfinite(dist)) continue;
        if (fn->has_distance_threshold && !(dist <= fn->distance_threshold)) continue;
      } else if (fn->measure == FEMU_DIST_COSINE) {
        bool v_all_zero = true;
        double vmax = 0.0;
        for (size_t d = 0U; d < fn->query_dim_count; d++) {
          double av = fabs(vd[d]);
          if (av != 0.0) v_all_zero = false;
          if (av > vmax) vmax = av;
        }
        if (v_all_zero) {
          free(ncands);
          return FEMU_SVC_ERR_FAILED_PRECONDITION;
        }
        double vsq = 0.0, sdot = 0.0;
        double qmax = 0.0;
        for (size_t d = 0U; d < fn->query_dim_count; d++) {
          double aq = fabs(fn->query_dims[d]);
          if (aq > qmax) qmax = aq;
        }
        for (size_t d = 0U; d < fn->query_dim_count; d++) {
          double sv = vd[d] / vmax;
          double sq = fn->query_dims[d] / qmax;
          vsq += sv * sv;
          sdot += sv * sq;
        }
        double qsq = 0.0;
        for (size_t d = 0U; d < fn->query_dim_count; d++) {
          double sq = fn->query_dims[d] / qmax;
          qsq += sq * sq;
        }
        (void)fn_query_norm;
        double csim = sdot / (sqrt(vsq) * sqrt(qsq));
        if (!isfinite(csim)) continue;
        if (csim > 1.0) csim = 1.0;
        if (csim < -1.0) csim = -1.0;
        dist = 1.0 - csim;
        if (dist < 0.0) dist = 0.0;
        if (dist > 2.0) dist = 2.0;
        if (fn->has_distance_threshold && !(dist <= fn->distance_threshold)) continue;
      } else {
        double dot = 0.0;
        bool dot_ok = true;
        for (size_t d = 0U; d < fn->query_dim_count; d++) {
          double prod = vd[d] * fn->query_dims[d];
          if (!isfinite(vd[d]) || !isfinite(fn->query_dims[d]) || !isfinite(prod)) {
            dot_ok = false;
            break;
          }
          dot += prod;
          if (!isfinite(dot)) {
            dot_ok = false;
            break;
          }
        }
        if (!dot_ok) continue;
        dist = dot;
        if (fn->has_distance_threshold && !(dist >= fn->distance_threshold)) continue;
      }

      femu_value_t nref = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = stage_arr[i].name};
      femu_slice_t nkey;
      if (femu_encode_order_key(&nref, arena, &nkey) != FEMU_CODEC_OK) {
        free(ncands);
        return FEMU_SVC_ERR_OOM;
      }
      ncands[ncnt].doc = stage_arr[i];
      ncands[ncnt].distance = dist;
      ncands[ncnt].name_order_key = nkey;
      ncands[ncnt].descending_dist = (fn->measure == FEMU_DIST_DOT_PRODUCT);
      ncnt++;
    }

    if (ncnt > 1U) {
      qsort(ncands, ncnt, sizeof(nearest_cand_t), cmp_nearest_cand);
    }
    if (ncnt > (size_t)fn->limit) {
      ncnt = (size_t)fn->limit;
    }

    femu_slice_t dr_segs[32];
    size_t dr_scnt = fn->distance_result_field.len > 0U
                         ? split_field_path(fn->distance_result_field, dr_segs)
                         : 0U;
    bool projects = apply_select && (query->select_mask.count > 0U || query->select_present);
    bool inject_dist = (dr_scnt > 0U);
    if (inject_dist && projects) {
      /* `store.rs:5968-5976`: project first, then inject `distanceResultField` iff projection covers it */
      inject_dist = false;
      for (size_t m = 0U; m < query->select_mask.count; m++) {
        femu_slice_t msegs[32];
        size_t msc = split_field_path(query->select_mask.field_paths[m], msegs);
        if (msc > 0U && msc <= dr_scnt) {
          bool pfx_match = true;
          for (size_t s = 0U; s < msc; s++) {
            if (!femu_slice_eq(msegs[s], dr_segs[s])) {
              pfx_match = false;
              break;
            }
          }
          if (pfx_match) {
            inject_dist = true;
            break;
          }
        }
      }
    }
    for (size_t i = 0U; i < ncnt; i++) {
      femu_fs_doc_t nd = ncands[i].doc;
      if (projects) {
        femu_value_t pmap;
        if (!apply_query_projection(query, &nd.fields_map, arena, &pmap)) {
          free(ncands);
          return FEMU_SVC_ERR_OOM;
        }
        nd.fields_map = pmap;
      }
      if (inject_dist) {
        femu_value_t dv = {.kind = FEMU_VAL_DOUBLE, .u.double_val = ncands[i].distance};
        if (!map_set_path(&nd.fields_map, dr_segs, dr_scnt, &dv, arena)) {
          free(ncands);
          return FEMU_SVC_ERR_OOM;
        }
      }
      stage_arr[i] = nd;
    }
    staged_cnt = ncnt;
    free(ncands);
  } else if (apply_select && (query->select_mask.count > 0U || query->select_present)) {
    for (size_t i = 0U; i < staged_cnt; i++) {
      femu_value_t pmap;
      if (!apply_query_projection(query, &stage_arr[i].fields_map, arena, &pmap)) {
        return FEMU_SVC_ERR_OOM;
      }
      stage_arr[i].fields_map = pmap;
    }
  }

  *out_docs = stage_arr;
  *out_count = staged_cnt;
  return FEMU_SVC_OK;
}

static femu_svc_err_t femu_fs_run_query_ex(femu_services_t *svc,
                                           femu_slice_t project_id,
                                           femu_slice_t database_id,
                                           const femu_structured_query_t *query,
                                           const femu_cow_btree_t *read_tree_override,
                                           bool apply_select,
                                           bool rest_run_query,
                                           const femu_cel_auth_t *auth,
                                           bool bypass_rules,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           femu_fs_doc_t **out_docs,
                                           size_t *out_count,
                                           size_t *out_skipped) {
  return fs_consume_query(svc, project_id, database_id, query, read_tree_override, apply_select, rest_run_query,
                          auth, bypass_rules, now, arena, out_docs, out_count, out_skipped, false,
                          query != NULL ? query->order_count : 0U, false);
}

femu_svc_err_t femu_fs_run_query(femu_services_t *svc,
                                 femu_slice_t project_id,
                                 femu_slice_t database_id,
                                 const femu_structured_query_t *query,
                                 const femu_cel_auth_t *auth,
                                 bool bypass_rules,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_fs_doc_t **out_docs,
                                 size_t *out_count) {
  if (out_docs == NULL) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  return femu_fs_run_query_ex(
      svc, project_id, database_id, query, NULL, true, false, auth, bypass_rules, now, arena, out_docs, out_count, NULL);
}

static bool fs_only_counts(const femu_aggregation_t *aggs, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (aggs[i].op != FEMU_AGG_COUNT) return false;
  }
  return true;
}

static bool fs_all_counts_capped_at_zero(const femu_aggregation_t *aggs, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (!femu_agg_is_zero_count(aggs[i].op == FEMU_AGG_COUNT, aggs[i].has_up_to, aggs[i].up_to)) return false;
  }
  return true;
}

static femu_svc_err_t prepare_aggregation_query_plan(femu_services_t *svc,
                                                     const femu_structured_query_t *query,
                                                     const femu_aggregation_t *aggs,
                                                     size_t agg_count,
                                                     femu_arena_t *arena,
                                                     femu_structured_query_t *out_norm_q,
                                                     femu_slice_t out_aliases[5],
                                                     femu_slice_t out_req_fields[5],
                                                     size_t *out_req_field_cnt) {
  if (query == NULL || aggs == NULL || arena == NULL || out_norm_q == NULL ||
      out_req_field_cnt == NULL) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (agg_count == 0U || agg_count > 5U) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }

  size_t req_field_cnt = 0U;
  size_t unnamed_idx = 0U;
  for (size_t i = 0U; i < agg_count; i++) {
    if (aggs[i].op == FEMU_AGG_COUNT) {
      if (aggs[i].has_up_to && aggs[i].up_to < 0LL) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    } else if (aggs[i].op == FEMU_AGG_SUM || aggs[i].op == FEMU_AGG_AVG) {
      if (aggs[i].field_path.len == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      if (femu_slice_eq(aggs[i].field_path, femu_slice_from_cstr("__name__"))) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Aggregations are not supported for the property: __key__");
      }
      femu_slice_t segs[32];
      if (split_field_path(aggs[i].field_path, segs) == 0U) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      bool seen_rf = false;
      for (size_t r = 0U; r < req_field_cnt; r++) {
        if (cmp_field_path_canonical(out_req_fields[r], aggs[i].field_path) == 0) {
          seen_rf = true;
          break;
        }
      }
      if (!seen_rf) {
        out_req_fields[req_field_cnt++] = aggs[i].field_path;
      }
    } else {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }

    if (out_aliases != NULL) {
      if (aggs[i].alias.len > 0U) {
        out_aliases[i] = svc_arena_dup(arena, aggs[i].alias);
        if (out_aliases[i].ptr == NULL) return FEMU_SVC_ERR_OOM;
      } else {
        unnamed_idx++;
        char abuf[24];
        int an = snprintf(abuf, sizeof(abuf), "field_%zu", unnamed_idx);
        out_aliases[i] = svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)abuf, (size_t)an));
        if (out_aliases[i].ptr == NULL) return FEMU_SVC_ERR_OOM;
      }
      for (size_t prev = 0U; prev < i; prev++) {
        if (femu_slice_eq(out_aliases[prev], out_aliases[i])) {
          return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                                         fs_fmt(arena, "Aggregation aliases contain duplicate alias: %.*s.", (int)out_aliases[i].len,
                                        (const char *)out_aliases[i].ptr));
        }
      }
    }
  }

  /* Validate cursor arity against explicit `order_by` BEFORE appending aggregation fields (`store.rs:387-395`) */
  if (!femu_fs_aggregate_cursor_fits(query->order_count,
                                     query->start_at.present ? query->start_at.value_count : 0U,
                                     query->end_at.present ? query->end_at.value_count : 0U)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cursor has too many values.");
  }

  *out_norm_q = *query;
  if (req_field_cnt > 1U) {
    qsort(out_req_fields, req_field_cnt, sizeof(femu_slice_t), cmp_field_path_qsort);
  }
  if (req_field_cnt > 0U) {
    femu_slice_t *ineq_fps = NULL;
    size_t ineq_cnt = 0U;
    if (!fs_sorted_inequality_fields(query->where, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
    femu_query_order_t *norm_orders = (femu_query_order_t *)femu_arena_alloc(
        arena, (query->order_count + ineq_cnt + req_field_cnt) * sizeof(femu_query_order_t));
    if (norm_orders == NULL) return FEMU_SVC_ERR_OOM;
    size_t n_ord = 0U;
    for (size_t i = 0U; i < query->order_count; i++) {
      norm_orders[n_ord++] = query->order_by[i];
    }
    bool last_desc = (n_ord > 0U) ? norm_orders[n_ord - 1U].descending : false;
    for (size_t i = 0U; i < ineq_cnt; i++) {
      if (femu_slice_eq(ineq_fps[i], femu_slice_from_cstr("__name__"))) continue;
      bool present = false;
      for (size_t k = 0U; k < n_ord; k++) {
        if (cmp_field_path_canonical(norm_orders[k].field_path, ineq_fps[i]) == 0) {
          present = true;
          break;
        }
      }
      if (!present) {
        norm_orders[n_ord].field_path = ineq_fps[i];
        norm_orders[n_ord].descending = last_desc;
        n_ord++;
      }
    }
    for (size_t r = 0U; r < req_field_cnt; r++) {
      /* Skip synthetic `distanceResultField` injected by `findNearest` (`store.rs:5975`) */
      if (query->find_nearest.present && query->find_nearest.distance_result_field.len > 0U &&
          cmp_field_path_canonical(out_req_fields[r], query->find_nearest.distance_result_field) == 0) {
        continue;
      }
      bool present = false;
      for (size_t k = 0U; k < n_ord; k++) {
        if (cmp_field_path_canonical(norm_orders[k].field_path, out_req_fields[r]) == 0) {
          present = true;
          break;
        }
      }
      if (!present) {
        norm_orders[n_ord].field_path = out_req_fields[r];
        norm_orders[n_ord].descending = last_desc;
        n_ord++;
      }
    }
    for (size_t k = 0U; k < n_ord; k++) {
      if (femu_slice_eq(norm_orders[k].field_path, femu_slice_from_cstr("__name__")) &&
          k + 1U < n_ord) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "order by clause cannot contain more fields after the key");
      }
    }
    out_norm_q->order_by = norm_orders;
    out_norm_q->order_count = n_ord;
  }
  *out_req_field_cnt = req_field_cnt;
  return FEMU_SVC_OK;
}

/* Explain options of a query: none, plan only (`analyze` false), or analyze. */
typedef enum { FS_EXPLAIN_NONE = 0, FS_EXPLAIN_PLAN = 1, FS_EXPLAIN_ANALYZE = 2 } fs_explain_t;

/* `explainOptions` of a REST query body (`explain_options_from_json`: `analyze` is a boolean, absent means false). */
static fs_explain_t fs_json_explain(const femu_json_val_t *body) {
  const femu_json_val_t *o = femu_json_object_get(body, femu_slice_from_cstr("explainOptions"));
  if (o == NULL || o->kind != FEMU_JSON_OBJECT) return FS_EXPLAIN_NONE;
  const femu_json_val_t *a = femu_json_object_get(o, femu_slice_from_cstr("analyze"));
  /* The transcoder reads `"true"` as true (`check_body` refused every other shape before). */
  bool analyze = a != NULL && ((a->kind == FEMU_JSON_BOOL && a->u.bool_val) ||
                               (a->kind == FEMU_JSON_STRING && femu_slice_eq(a->u.str_val, femu_slice_from_cstr("true"))));
  return analyze ? FS_EXPLAIN_ANALYZE : FS_EXPLAIN_PLAN;
}

/* The composite-index check of the strict profile (reference `gateway.rs` `validate_canonical_query` and `local.rs`
 * `index_rejection`): a query no index serves is refused with production's text, which names the index an Admin create
 * still builds, or one that was deleted. A query the other checks refuse is left to them (they run first in the
 * reference). `plan` (optional) receives the plan. */
static femu_svc_err_t fs_index_gate(femu_services_t *svc,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    const femu_structured_query_t *query,
                                    bool aggregation,
                                    const femu_aggregation_t *aggs,
                                    size_t agg_count,
                                    fs_explain_t explain,
                                    femu_i128_t now,
                                    femu_arena_t *arena,
                                    femu_fs_plan_t *plan) {
  femu_fs_plan_t local;
  femu_fs_plan_t *p = plan != NULL ? plan : &local;
  memset(p, 0, sizeof(*p));
  p->kind = FEMU_FS_PLAN_UNPLANNED;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if ((svc->profile.firestore_enterprise || !strict) && explain == FS_EXPLAIN_NONE) return FEMU_SVC_OK;
  /* Only a query the other checks accept is planned; their refusal comes from the runner. */
  const char *saved_detail = svc->fs_err_detail;
  femu_svc_err_t saved_code = svc->fs_err_detail_code;
  uint32_t saved_warn = svc->observed_limit_mask;
  femu_svc_err_t shape = validate_structured_query(svc, arena, query, proj, db);
  if (shape == FEMU_SVC_OK && aggregation) {
    femu_structured_query_t norm_q;
    femu_slice_t req_fields[5];
    size_t req_cnt = 0U;
    shape = prepare_aggregation_query_plan(svc, query, aggs, agg_count, arena, &norm_q, NULL, req_fields, &req_cnt);
  }
  if (shape == FEMU_SVC_OK) {
    double norm = 0.0;
    shape = validate_find_nearest_clause(query, &norm);
  }
  svc->fs_err_detail = saved_detail;
  svc->fs_err_detail_code = saved_code;
  svc->observed_limit_mask = saved_warn;
  if (shape != FEMU_SVC_OK) return FEMU_SVC_OK;
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, proj, db, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  femu_fs_index_policy_t policy = (!strict || svc->profile.firestore_enterprise) ? FEMU_FS_INDEX_POLICY_EMULATOR
                                  : svc->profile.missing_indexes == FEMU_MISSING_INDEXES_REFUSE
                                      ? FEMU_FS_INDEX_POLICY_PRODUCTION
                                      : FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT;
  if (!femu_fs_index_plan(query, aggregation, aggs, agg_count, &set, policy, arena, p)) return FEMU_SVC_ERR_OOM;
  if (p->kind != FEMU_FS_PLAN_MISSING) return FEMU_SVC_OK;
  if (explain == FS_EXPLAIN_PLAN) return fs_fail(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, FEMU_FS_PLAN_ONLY_MISSING_INDEX);
  char id[16];
  const char *message;
  if (femu_fs_admin_building_index(svc, proj, db, &p->requirement, now, id)) {
    message = femu_fs_index_building_message(proj, db, id, &p->requirement, arena);
  } else if (femu_fs_admin_deleted_index(svc, proj, db, &p->requirement, id)) {
    message = femu_fs_index_deleted_message(proj, db, id, &p->requirement, arena);
  } else {
    message = femu_fs_index_missing_message(proj, db, &p->link, p->multiple_inequalities, arena);
  }
  return fs_fail(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, message);
}

/* --- Explain (reference `service/explain.rs`) --- */

/* What an analyzed query did (`ExplainExecution`). */
typedef struct {
  int64_t results_returned;
  uint64_t entries;
  bool has_index_entries;
  uint64_t index_entries;
  uint64_t duration_ns;
} fs_explain_exec_t;

/* At most this many plan entries are reported (`MAX_PLAN_ENTRIES`). */
#define FS_EXPLAIN_MAX_PLAN_ENTRIES 1024U

static uint64_t fs_monotonic_ns(void) {
  struct timespec ts;
  (void)clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* `zig_zag_entries`: the index entries a zig-zag join of the members reads; each list holds a member's entries as
 * ascending positions in the shared order. `needed` 0 runs to the end. */
static uint64_t fs_zig_zag_entries(size_t **lists, const size_t *lens, size_t members, uint64_t needed, femu_arena_t *arena) {
  size_t *cursor = (size_t *)femu_arena_alloc(arena, (members + 1U) * sizeof(size_t));
  size_t *current = (size_t *)femu_arena_alloc(arena, (members + 1U) * sizeof(size_t));
  bool *has = (bool *)femu_arena_alloc(arena, members + 1U);
  if (cursor == NULL || current == NULL || has == NULL) return 0U;
  memset(cursor, 0, (members + 1U) * sizeof(size_t));
  memset(has, 0, members + 1U);
  size_t target = 0U;
  uint64_t entries = 0U, matches = 0U;
  for (;;) {
    bool aligned = true;
    for (size_t i = 0U; i < members; i++) {
      if (!has[i] || current[i] < target) {
        while (cursor[i] < lens[i] && lists[i][cursor[i]] < target) cursor[i]++;
        if (cursor[i] >= lens[i]) return entries;
        current[i] = lists[i][cursor[i]];
        has[i] = true;
        entries++;
      }
      if (current[i] > target) {
        target = current[i];
        aligned = false;
      }
    }
    bool all = aligned;
    for (size_t i = 0U; all && i < members; i++) all = current[i] == target;
    if (!all) continue;
    matches++;
    if (needed > 0U && matches >= needed) return entries;
    for (size_t i = 0U; i < members; i++) {
      cursor[i]++;
      if (cursor[i] >= lens[i]) return entries;
      current[i] = lists[i][cursor[i]];
      entries++;
    }
    for (size_t i = 0U; i < members; i++) {
      if (current[i] > target) target = current[i];
    }
  }
}

/* `member_atom`: an atom a merge member serves with its prefix; `*contains` for `array-contains(-any)`. */
static bool fs_explain_member_atom(const femu_query_filter_t *f, bool *contains) {
  if (femu_slice_eq(f->field_path, femu_slice_from_cstr("__name__"))) return false;
  if (f->kind == FEMU_FILTER_FIELD && (f->fop == FEMU_QOP_ARRAY_CONTAINS || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY)) {
    *contains = true;
    return true;
  }
  if ((f->kind == FEMU_FILTER_FIELD && f->fop == FEMU_QOP_EQUAL) ||
      (f->kind == FEMU_FILTER_UNARY && (f->uop == FEMU_UOP_IS_NULL || f->uop == FEMU_UOP_IS_NAN))) {
    *contains = false;
    return true;
  }
  return false;
}

/* Whether a path is both a contains field of one member and an ordered field of another (`split_array_member_paths`). */
static bool fs_explain_split_path(const femu_fs_planned_scan_t *scan, femu_slice_t path) {
  bool contains = false, ordered = false;
  for (size_t m = 0U; m < scan->count; m++) {
    for (size_t k = 0U; k < scan->indexes[m].field_count; k++) {
      const femu_fs_index_field_t *f = &scan->indexes[m].fields[k];
      if (!femu_slice_eq(path, femu_slice_from_cstr(f->path))) continue;
      if (f->mode == FEMU_FS_INDEX_CONTAINS) contains = true;
      if (f->mode == FEMU_FS_INDEX_ASCENDING || f->mode == FEMU_FS_INDEX_DESCENDING) ordered = true;
    }
  }
  return contains && ordered;
}

/* `member_filters`: the atoms member `m` (or, with `m` NULL, the shared order alone) satisfies. */
static size_t fs_explain_member_filters(const femu_fs_index_def_t *m,
                                        const femu_fs_disjunct_t *d,
                                        const femu_fs_planned_scan_t *scan,
                                        femu_query_filter_t *out) {
  size_t n = 0U;
  for (size_t i = 0U; i < d->count; i++) {
    bool contains = false;
    bool keep = true;
    if (fs_explain_member_atom(&d->atoms[i], &contains)) {
      keep = false;
      bool split = m != NULL && fs_explain_split_path(scan, d->atoms[i].field_path);
      for (size_t k = 0U; m != NULL && k < m->field_count; k++) {
        if (femu_slice_eq(d->atoms[i].field_path, femu_slice_from_cstr(m->fields[k].path)) &&
            (!split || (m->fields[k].mode == FEMU_FS_INDEX_CONTAINS) == contains)) {
          keep = true;
        }
      }
    }
    if (keep) out[n++] = d->atoms[i];
  }
  return n;
}

/* `disjunct_query` run to the end: the documents of the query restricted to `atoms`, in its order. */
static femu_svc_err_t fs_explain_scan(femu_services_t *svc,
                                      femu_slice_t proj,
                                      femu_slice_t db,
                                      const femu_cow_btree_t *rtree,
                                      const femu_structured_query_t *q,
                                      femu_query_filter_t *atoms,
                                      size_t n,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_fs_doc_t **docs,
                                      size_t *count) {
  femu_structured_query_t sub = *q;
  femu_query_filter_t *and_f = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
  if (and_f == NULL) return FEMU_SVC_ERR_OOM;
  memset(and_f, 0, sizeof(*and_f));
  and_f->kind = FEMU_FILTER_AND;
  and_f->subfilters = atoms;
  and_f->sub_count = n;
  sub.where = n == 0U ? NULL : (n == 1U ? &atoms[0] : and_f);
  sub.has_limit = false;
  sub.limit = 0U;
  sub.offset = 0U;
  sub.find_nearest.present = false;
  sub.select_present = false;
  size_t skipped = 0U;
  const char *saved_detail = svc->fs_err_detail;
  femu_svc_err_t saved_code = svc->fs_err_detail_code;
  femu_svc_err_t err = femu_fs_run_query_ex(svc, proj, db, &sub, rtree, false, false, NULL, true, now, arena, docs, count, &skipped);
  svc->fs_err_detail = saved_detail;
  svc->fs_err_detail_code = saved_code;
  return err;
}

/* `index_entries`: the index entries the plan's scans read. */
static femu_svc_err_t fs_explain_index_entries(femu_services_t *svc,
                                               femu_slice_t proj,
                                               femu_slice_t db,
                                               const femu_cow_btree_t *rtree,
                                               const femu_structured_query_t *q,
                                               bool aggregation,
                                               const femu_aggregation_t *aggs,
                                               size_t agg_count,
                                               const femu_fs_plan_t *plan,
                                               femu_i128_t now,
                                               femu_arena_t *arena,
                                               uint64_t *out) {
  *out = 0U;
  femu_fs_disjunct_t *dnf = NULL;
  size_t dn = 0U;
  if (!femu_fs_index_dnf(q, arena, &dnf, &dn)) return FEMU_SVC_ERR_OOM;
  bool has_cap = q->has_limit;
  uint64_t cap = q->has_limit ? (uint64_t)q->limit + q->offset : 0U;
  if (aggregation && agg_count == 1U && aggs[0].op == FEMU_AGG_COUNT && aggs[0].has_up_to) {
    uint64_t c = (uint64_t)aggs[0].up_to + q->offset;
    cap = has_cap && cap < c ? cap : c;
    has_cap = true;
  }
  uint64_t peek = aggregation ? 0U : 1U;
  uint64_t total = 0U;
  for (size_t i = 0U; i < dn && i < plan->scan_count; i++) {
    const femu_fs_planned_scan_t *scan = &plan->scans[i];
    const femu_fs_disjunct_t *d = &dnf[i];
    uint64_t entries = 0U;
    if (!scan->merge) {
      femu_fs_doc_t *docs = NULL;
      size_t dc = 0U;
      femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, d->atoms, d->count, now, arena, &docs, &dc);
      if (err != FEMU_SVC_OK) return err;
      const femu_fs_index_field_t *vector = NULL;
      for (size_t k = 0U; scan->count > 0U && k < scan->indexes[0].field_count; k++) {
        if (scan->indexes[0].fields[k].mode == FEMU_FS_INDEX_VECTOR) vector = &scan->indexes[0].fields[k];
      }
      if (vector == NULL) {
        entries = dc;
      } else {
        for (size_t k = 0U; k < dc; k++) {
          const femu_value_t *v = lookup_field_path(&docs[k].fields_map, femu_slice_from_cstr(vector->path));
          if (v != NULL && v->kind == FEMU_VAL_VECTOR && v->u.vector_val.count == vector->dimension) entries++;
        }
      }
      if (has_cap && entries > cap) entries = cap + peek;
    } else {
      femu_query_filter_t *buf = (femu_query_filter_t *)femu_arena_alloc(arena, (d->count + 1U) * sizeof(femu_query_filter_t));
      size_t **lists = (size_t **)femu_arena_alloc(arena, (scan->count + 1U) * sizeof(size_t *));
      size_t *lens = (size_t *)femu_arena_alloc(arena, (scan->count + 1U) * sizeof(size_t));
      if (buf == NULL || lists == NULL || lens == NULL) return FEMU_SVC_ERR_OOM;
      femu_fs_doc_t *order = NULL;
      size_t on = 0U;
      size_t bn = fs_explain_member_filters(NULL, d, scan, buf);
      femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, buf, bn, now, arena, &order, &on);
      if (err != FEMU_SVC_OK) return err;
      for (size_t m = 0U; m < scan->count; m++) {
        femu_query_filter_t *mb = (femu_query_filter_t *)femu_arena_alloc(arena, (d->count + 1U) * sizeof(femu_query_filter_t));
        if (mb == NULL) return FEMU_SVC_ERR_OOM;
        size_t mn = fs_explain_member_filters(&scan->indexes[m], d, scan, mb);
        femu_fs_doc_t *mdocs = NULL;
        size_t mc = 0U;
        err = fs_explain_scan(svc, proj, db, rtree, q, mb, mn, now, arena, &mdocs, &mc);
        if (err != FEMU_SVC_OK) return err;
        lists[m] = (size_t *)femu_arena_alloc(arena, (mc + 1U) * sizeof(size_t));
        if (lists[m] == NULL) return FEMU_SVC_ERR_OOM;
        lens[m] = 0U;
        /* Positions in the shared order; both lists are in the same order, so one forward walk maps them. */
        size_t p = 0U;
        for (size_t k = 0U; k < mc; k++) {
          size_t start = p;
          while (p < on && !femu_slice_eq(order[p].name, mdocs[k].name)) p++;
          if (p < on) {
            lists[m][lens[m]++] = p++;
          } else {
            p = start;
          }
        }
      }
      entries = fs_zig_zag_entries(lists, lens, scan->count, has_cap ? cap : 0U, arena);
    }
    total += entries;
  }
  *out = total;
  return FEMU_SVC_OK;
}

/* What an explain answers (`ExplainMetrics`), computed once and written as JSON or protobuf. */
typedef struct {
  const char *properties;
  bool group_scope;
} fs_explain_used_t;

typedef struct {
  fs_explain_used_t *used;
  size_t used_count;
  bool has_exec;
  int64_t results_returned;
  uint64_t duration_ns;
  uint64_t reads; /* 0: omitted */
  bool has_debug;
  uint64_t scanned, documents, billable, knn;
  bool has_knn, min_query_cost;
} fs_explain_metrics_t;

static bool fs_explain_add_used(fs_explain_metrics_t *m, const char *properties, bool group_scope) {
  if (m->used_count >= FS_EXPLAIN_MAX_PLAN_ENTRIES) return true;
  m->used[m->used_count].properties = properties != NULL ? properties : "()";
  m->used[m->used_count].group_scope = group_scope;
  m->used_count++;
  return true;
}

static void fs_explain_set_debug(fs_explain_metrics_t *m, uint64_t scanned, uint64_t documents, uint64_t billable,
                                 bool has_knn, uint64_t knn, bool min_query_cost) {
  m->has_debug = true;
  m->scanned = scanned;
  m->documents = documents;
  m->billable = billable;
  m->has_knn = has_knn;
  m->knn = knn;
  m->min_query_cost = min_query_cost;
}

/* `explain_metrics`: `exec` NULL for a plan-only explain. */
static bool fs_explain_metrics(const femu_structured_query_t *q,
                               bool aggregation,
                               const femu_aggregation_t *aggs,
                               size_t agg_count,
                               const femu_fs_plan_t *plan,
                               const fs_explain_exec_t *exec,
                               femu_arena_t *arena,
                               fs_explain_metrics_t *m) {
  memset(m, 0, sizeof(*m));
  bool planned = plan->kind == FEMU_FS_PLAN_USE_INDEX || plan->kind == FEMU_FS_PLAN_MERGE || plan->kind == FEMU_FS_PLAN_ASSUMED;
  bool empty = q->has_limit && q->limit == 0U;
  if (exec != NULL) {
    m->has_exec = true;
    m->results_returned = exec->results_returned;
    m->duration_ns = exec->duration_ns;
  }
  if (planned) {
    femu_fs_disjunct_t *dnf = NULL;
    size_t dn = 0U;
    if (!femu_fs_index_dnf(q, arena, &dnf, &dn)) return false;
    size_t total = 0U;
    for (size_t i = 0U; i < dn && i < plan->scan_count; i++) total += dnf[i].scans * plan->scans[i].count;
    if (total > FS_EXPLAIN_MAX_PLAN_ENTRIES) total = FS_EXPLAIN_MAX_PLAN_ENTRIES;
    m->used = (fs_explain_used_t *)femu_arena_alloc(arena, (total + 1U) * sizeof(fs_explain_used_t));
    if (m->used == NULL) return false;
    if (!(empty && !aggregation)) {
      for (size_t i = 0U; i < dn && i < plan->scan_count; i++) {
        for (size_t s = 0U; s < dnf[i].scans; s++) {
          for (size_t k = 0U; k < plan->scans[i].count; k++) {
            const femu_fs_index_def_t *ix = &plan->scans[i].indexes[k];
            (void)fs_explain_add_used(m, femu_fs_index_properties(ix, arena), ix->collection_group_scope);
          }
        }
      }
    }
    if (exec != NULL) {
      uint64_t entries = exec->has_index_entries ? exec->index_entries : 0U;
      uint64_t scanned, documents, billable, reads, knn = 0U;
      bool has_knn = false;
      if (aggregation) {
        scanned = empty ? 1U : entries;
        billable = empty ? 0U : entries;
        documents = 0U;
        reads = (billable + 999U) / 1000U;
      } else if (q->find_nearest.present) {
        documents = exec->results_returned > 0 ? (uint64_t)exec->results_returned : 0U;
        scanned = entries;
        billable = 0U;
        has_knn = true;
        knn = entries;
        reads = documents + (entries + 99U) / 100U;
      } else if (empty) {
        scanned = documents = billable = reads = 0U;
      } else {
        scanned = entries;
        documents = exec->entries;
        billable = 0U;
        reads = exec->entries;
      }
      m->reads = reads > 0U ? reads : 1U;
      fs_explain_set_debug(m, scanned, documents, billable, has_knn, knn, reads == 0U);
    }
    return true;
  }
  /* `unplanned_metrics`: only the unconstrained collection name scan is modeled. */
  m->used = (fs_explain_used_t *)femu_arena_alloc(arena, sizeof(fs_explain_used_t));
  if (m->used == NULL) return false;
  bool count_only = aggregation && agg_count == 1U && aggs[0].op == FEMU_AGG_COUNT;
  bool name_order = q->order_count == 0U ||
                    (q->order_count == 1U && femu_slice_eq(q->order_by[0].field_path, femu_slice_from_cstr("__name__")));
  bool name_desc = q->order_count == 1U && q->order_by[0].descending;
  bool modeled = (!aggregation || count_only) && !q->all_descendants && q->where == NULL && !q->find_nearest.present &&
                 !q->start_at.present && !q->end_at.present && name_order;
  if (modeled && (aggregation || !empty)) (void)fs_explain_add_used(m, name_desc ? "(__name__ DESC)" : "(__name__ ASC)", false);
  if (exec != NULL) {
    uint64_t entries = exec->entries;
    if (count_only && aggs[0].has_up_to) {
      uint64_t c = (uint64_t)aggs[0].up_to + q->offset;
      if (entries > c) entries = c;
    }
    uint64_t documents = aggregation ? 0U : entries;
    uint64_t billable = aggregation ? entries : 0U;
    uint64_t reads = aggregation ? (entries + 999U) / 1000U : entries;
    m->reads = modeled ? (reads > 0U ? reads : 1U) : 0U;
    if (modeled) {
      fs_explain_set_debug(m, aggregation ? (entries > 0U ? entries : 1U) : entries, documents, billable, false, 0U,
                           reads == 0U);
    }
  }
  return true;
}

static void fs_explain_put_u64(svc_buf_t *b, const char *key, uint64_t v, bool first) {
  char tmp[96];
  int n = snprintf(tmp, sizeof(tmp), "%s\"%s\":\"%" PRIu64 "\"", first ? "" : ",", key, v);
  (void)sbuf_put(b, tmp, (size_t)n);
}

/* `"explainMetrics":{...}` */
static void fs_explain_put_json(svc_buf_t *b, const fs_explain_metrics_t *m) {
  (void)sbuf_puts(b, "\"explainMetrics\":{\"planSummary\":{");
  for (size_t i = 0U; i < m->used_count; i++) {
    (void)sbuf_puts(b, i == 0U ? "\"indexesUsed\":[{\"properties\":" : ",{\"properties\":");
    (void)sbuf_put_json_str(b, femu_slice_from_cstr(m->used[i].properties));
    (void)sbuf_puts(b, m->used[i].group_scope ? ",\"query_scope\":\"Collection group\"}"
                                              : ",\"query_scope\":\"Collection\"}");
  }
  if (m->used_count > 0U) (void)sbuf_put_byte(b, ']');
  (void)sbuf_put_byte(b, '}');
  if (m->has_exec) {
    char tmp[96];
    (void)sbuf_puts(b, ",\"executionStats\":{");
    if (m->results_returned != 0) {
      int n = snprintf(tmp, sizeof(tmp), "\"resultsReturned\":\"%" PRId64 "\",", m->results_returned);
      (void)sbuf_put(b, tmp, (size_t)n);
    }
    int n = snprintf(tmp, sizeof(tmp), "\"executionDuration\":\"%" PRIu64 ".%09" PRIu64 "s\"", (uint64_t)(m->duration_ns / 1000000000ULL),
                     (uint64_t)(m->duration_ns % 1000000000ULL));
    (void)sbuf_put(b, tmp, (size_t)n);
    if (m->reads > 0U) fs_explain_put_u64(b, "readOperations", m->reads, false);
    if (m->has_debug) {
      (void)sbuf_puts(b, ",\"debugStats\":{");
      fs_explain_put_u64(b, "index_entries_scanned", m->scanned, true);
      fs_explain_put_u64(b, "documents_scanned", m->documents, false);
      (void)sbuf_puts(b, ",\"billing_details\":{");
      fs_explain_put_u64(b, "index_entries_billable", m->billable, true);
      fs_explain_put_u64(b, "documents_billable", m->documents, false);
      fs_explain_put_u64(b, "min_query_cost", m->min_query_cost ? 1U : 0U, false);
      fs_explain_put_u64(b, "small_ops", 0U, false);
      if (m->has_knn) fs_explain_put_u64(b, "knn_vector_index_entries_billable", m->knn, false);
      (void)sbuf_puts(b, "}}");
    }
    (void)sbuf_put_byte(b, '}');
  }
  (void)sbuf_put_byte(b, '}');
}

/* `inner` as the length-delimited field `field_no` of `b`; `inner` is freed. */
static void fs_pb_put_msg(svc_buf_t *b, uint32_t field_no, svc_buf_t *inner) {
  if (inner->oom) b->oom = true;
  (void)sbuf_put_tag_len(b, field_no, inner->len);
  (void)sbuf_put(b, inner->buf, inner->len);
  sbuf_free(inner);
}

static void fs_pb_put_str(svc_buf_t *b, uint32_t field_no, const char *s) {
  size_t n = strlen(s);
  (void)sbuf_put_tag_len(b, field_no, n);
  (void)sbuf_put(b, s, n);
}

/* One `google.protobuf.Struct` field (`1: map<string, Value>`) holding `value` (a `Value` message, freed). */
static void fs_pb_struct_field(svc_buf_t *st, const char *key, svc_buf_t *value) {
  svc_buf_t e;
  sbuf_init(&e, st->arena, 32U);
  fs_pb_put_str(&e, 1U, key);
  fs_pb_put_msg(&e, 2U, value);
  fs_pb_put_msg(st, 1U, &e);
}

/* A Struct field whose value is the decimal string of `v` (`Value { 3: string_value }`). */
static void fs_pb_struct_u64(svc_buf_t *st, const char *key, uint64_t v) {
  char tmp[32];
  (void)snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
  svc_buf_t value;
  sbuf_init(&value, st->arena, 32U);
  fs_pb_put_str(&value, 3U, tmp);
  fs_pb_struct_field(st, key, &value);
}

/* A Struct field whose value is the Struct `inner` (`Value { 5: struct_value }`, freed). */
static void fs_pb_struct_struct(svc_buf_t *st, const char *key, svc_buf_t *inner) {
  svc_buf_t value;
  sbuf_init(&value, st->arena, inner->len + 8U);
  fs_pb_put_msg(&value, 5U, inner);
  fs_pb_struct_field(st, key, &value);
}

/* `ExplainMetrics { 1: PlanSummary { 1: repeated Struct indexes_used }, 2: ExecutionStats { 1: results_returned,
 * 3: Duration execution_duration, 4: read_operations, 5: Struct debug_stats } }` as field `field_no` of `b`. */
static void fs_explain_put_pb(svc_buf_t *b, uint32_t field_no, const fs_explain_metrics_t *m) {
  femu_arena_t *arena = b->arena;
  svc_buf_t metrics, summary;
  sbuf_init(&metrics, arena, 128U);
  sbuf_init(&summary, arena, 64U);
  for (size_t i = 0U; i < m->used_count; i++) {
    svc_buf_t used, value;
    sbuf_init(&used, arena, 64U);
    sbuf_init(&value, arena, 32U);
    fs_pb_put_str(&value, 3U, m->used[i].properties);
    fs_pb_struct_field(&used, "properties", &value);
    sbuf_init(&value, arena, 32U);
    fs_pb_put_str(&value, 3U, m->used[i].group_scope ? "Collection group" : "Collection");
    fs_pb_struct_field(&used, "query_scope", &value);
    fs_pb_put_msg(&summary, 1U, &used);
  }
  fs_pb_put_msg(&metrics, 1U, &summary);
  if (m->has_exec) {
    svc_buf_t stats;
    sbuf_init(&stats, arena, 128U);
    if (m->results_returned != 0) {
      (void)sbuf_put_byte(&stats, 0x08U);
      (void)sbuf_put_varint(&stats, (uint64_t)m->results_returned);
    }
    svc_buf_t duration;
    sbuf_init(&duration, arena, 16U);
    uint64_t secs = m->duration_ns / 1000000000ULL, nanos = m->duration_ns % 1000000000ULL;
    if (secs > 0U) {
      (void)sbuf_put_byte(&duration, 0x08U);
      (void)sbuf_put_varint(&duration, secs);
    }
    if (nanos > 0U) {
      (void)sbuf_put_byte(&duration, 0x10U);
      (void)sbuf_put_varint(&duration, nanos);
    }
    fs_pb_put_msg(&stats, 3U, &duration);
    if (m->reads > 0U) {
      (void)sbuf_put_byte(&stats, 0x20U);
      (void)sbuf_put_varint(&stats, m->reads);
    }
    if (m->has_debug) {
      svc_buf_t debug, billing;
      sbuf_init(&debug, arena, 128U);
      sbuf_init(&billing, arena, 128U);
      fs_pb_struct_u64(&debug, "index_entries_scanned", m->scanned);
      fs_pb_struct_u64(&debug, "documents_scanned", m->documents);
      fs_pb_struct_u64(&billing, "index_entries_billable", m->billable);
      fs_pb_struct_u64(&billing, "documents_billable", m->documents);
      fs_pb_struct_u64(&billing, "min_query_cost", m->min_query_cost ? 1U : 0U);
      fs_pb_struct_u64(&billing, "small_ops", 0U);
      if (m->has_knn) fs_pb_struct_u64(&billing, "knn_vector_index_entries_billable", m->knn);
      fs_pb_struct_struct(&debug, "billing_details", &billing);
      fs_pb_put_msg(&stats, 5U, &debug);
    }
    fs_pb_put_msg(&metrics, 2U, &stats);
  }
  fs_pb_put_msg(b, field_no, &metrics);
}

/* `"explainMetrics":{...}` (`explain_metrics`): `exec` NULL for a plan-only explain. */
static bool fs_explain_put(svc_buf_t *b,
                           const femu_structured_query_t *q,
                           bool aggregation,
                           const femu_aggregation_t *aggs,
                           size_t agg_count,
                           const femu_fs_plan_t *plan,
                           const fs_explain_exec_t *exec,
                           femu_arena_t *arena) {
  fs_explain_metrics_t m;
  if (!fs_explain_metrics(q, aggregation, aggs, agg_count, plan, exec, arena, &m)) return false;
  fs_explain_put_json(b, &m);
  return true;
}

/* What an analyzed aggregation read: the documents the query matches (up to its limit and offset) and the index
 * entries of its plan. */
static femu_svc_err_t fs_explain_aggregation_exec(femu_services_t *svc,
                                                  femu_slice_t proj,
                                                  femu_slice_t db,
                                                  const femu_cow_btree_t *rtree,
                                                  const femu_structured_query_t *q,
                                                  const femu_aggregation_t *aggs,
                                                  size_t agg_count,
                                                  const femu_fs_plan_t *plan,
                                                  uint64_t started,
                                                  femu_i128_t now,
                                                  femu_arena_t *arena,
                                                  fs_explain_exec_t *exec) {
  fs_explain_exec_t e = {1, 0U, false, 0U, 0U};
  femu_fs_doc_t *docs = NULL;
  size_t dc = 0U;
  femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, (femu_query_filter_t *)q->where, q->where != NULL ? 1U : 0U,
                                       now, arena, &docs, &dc);
  if (err != FEMU_SVC_OK) return err;
  e.entries = dc;
  if (q->has_limit && e.entries > (uint64_t)q->limit + q->offset) e.entries = (uint64_t)q->limit + q->offset;
  if (plan->scan_count > 0U) {
    err = fs_explain_index_entries(svc, proj, db, rtree, q, true, aggs, agg_count, plan, now, arena, &e.index_entries);
    if (err != FEMU_SVC_OK) return err;
    e.has_index_entries = true;
  }
  e.duration_ns = fs_monotonic_ns() - started;
  *exec = e;
  return FEMU_SVC_OK;
}

/* `ExplainOptions { 1: bool analyze }` of a gRPC request: present means at least a plan. */
static bool fs_pb_explain_options(femu_slice_t pb, fs_explain_t *out) {
  *out = FS_EXPLAIN_PLAN;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) return false;
    pos = next;
    if (fno == 1U && wt == 0U) {
      uint64_t v = 0U;
      uint32_t after = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &v, &after) != 0U) return false;
      pos = after;
      *out = v != 0U ? FS_EXPLAIN_ANALYZE : FS_EXPLAIN_PLAN;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) return false;
      pos = sn;
    }
  }
  return true;
}

/* The REST answer of an explained aggregation (`local.rs` `run_aggregation_query_with_stats`): the plan alone, or the
 * result with the metrics of what it read. */
static femu_svc_err_t fs_reply_aggregation_explain(femu_services_t *svc,
                                                   femu_slice_t proj,
                                                   femu_slice_t db,
                                                   const femu_cow_btree_t *rtree,
                                                   const femu_structured_query_t *q,
                                                   const femu_aggregation_t *aggs,
                                                   size_t agg_count,
                                                   const femu_fs_plan_t *plan,
                                                   fs_explain_t explain,
                                                   const femu_map_entry_t *ents,
                                                   size_t ent_count,
                                                   femu_i128_t read_ns,
                                                   femu_slice_t new_tx_b64,
                                                   uint64_t started,
                                                   femu_i128_t now,
                                                   femu_arena_t *arena,
                                                   femu_slice_t *out_body) {
  svc_buf_t rb;
  sbuf_init(&rb, arena, 512U);
  (void)sbuf_put_byte(&rb, '[');
  (void)sbuf_put_byte(&rb, '{');
  fs_explain_exec_t exec = {1, 0U, false, 0U, 0U};
  if (explain == FS_EXPLAIN_ANALYZE) {
    femu_svc_err_t err = fs_explain_aggregation_exec(svc, proj, db, rtree, q, aggs, agg_count, plan, started, now, arena,
                                                     &exec);
    if (err != FEMU_SVC_OK) return err;
    char rtime[FEMU_RFC3339_MAX_BYTES];
    (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
    (void)sbuf_puts(&rb, "\"result\":{\"aggregateFields\":{");
    for (size_t i = 0U; i < ent_count; i++) {
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      (void)sbuf_put_json_str(&rb, ents[i].key);
      (void)sbuf_put_byte(&rb, ':');
      if (!write_value_json(&rb, ents[i].value)) rb.oom = true;
    }
    (void)sbuf_puts(&rb, "}},\"readTime\":\"");
    (void)sbuf_puts(&rb, rtime);
    (void)sbuf_puts(&rb, "\",");
  }
  if (new_tx_b64.len > 0U) {
    (void)sbuf_puts(&rb, "\"transaction\":\"");
    (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
    (void)sbuf_puts(&rb, "\",");
  }
  if (!fs_explain_put(&rb, q, true, aggs, agg_count, plan, explain == FS_EXPLAIN_ANALYZE ? &exec : NULL, arena)) {
    rb.oom = true;
  }
  (void)sbuf_puts(&rb, "}]");
  return sbuf_finish_arena(&rb, out_body) ? FEMU_SVC_OK : FEMU_SVC_ERR_OOM;
}

femu_svc_err_t femu_fs_run_aggregation_query(femu_services_t *svc,
                                             femu_slice_t project_id,
                                             femu_slice_t database_id,
                                             const femu_structured_query_t *query,
                                             const femu_aggregation_t *aggs,
                                             size_t agg_count,
                                             const femu_cow_btree_t *read_tree_override,
                                             const femu_cel_auth_t *auth,
                                             bool bypass_rules,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_map_entry_t **out_agg_entries,
                                             size_t *out_agg_count) {
  if (svc == NULL || query == NULL || aggs == NULL || arena == NULL ||
      out_agg_entries == NULL || out_agg_count == NULL) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  *out_agg_entries = NULL;
  *out_agg_count = 0U;

  femu_slice_t aliases[5];
  femu_slice_t req_fields[5];
  size_t req_field_cnt = 0U;
  femu_structured_query_t norm_q;
  femu_svc_err_t perr = prepare_aggregation_query_plan(svc,
      query, aggs, agg_count, arena, &norm_q, aliases, req_fields, &req_field_cnt);
  if (perr != FEMU_SVC_OK) return perr;

  /* `findNearest` applies `select` projection before folding aggregations (`store.rs:5968, 6518`),
   * whereas ordinary queries fold unprojected documents (`store.rs:6531`)! */
  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;
  bool zero_count = fs_all_counts_capped_at_zero(aggs, agg_count);
  femu_svc_err_t qerr = fs_consume_query(
      svc, project_id, database_id, &norm_q, read_tree_override, norm_q.find_nearest.present, false, auth, bypass_rules,
      now, arena, zero_count ? NULL : &docs, &dcnt, NULL, true, query->order_count, false);
  if (qerr != FEMU_SVC_OK) return qerr;

  femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, agg_count * sizeof(femu_map_entry_t));
  femu_value_t *vals = (femu_value_t *)femu_arena_alloc(arena, agg_count * sizeof(femu_value_t));
  if (ents == NULL || vals == NULL) return FEMU_SVC_ERR_OOM;

  /* Filter `docs` by `required_fields` index existence (`store.rs:6480-6534`):
   * Documents missing any `SUM`/`AVG` target field are excluded from ALL aggregations in the query! */
  uint64_t matched_rows = 0ULL;
  bool sum_is_double[5] = {false};
  femu_i128_t sum_int[5] = {{0}};
  double sum_f64[5] = {0.0};
  uint64_t avg_cnt[5] = {0ULL};

  for (size_t d = 0U; d < dcnt; d++) {
    if (!norm_q.find_nearest.present) {
      bool all_req_exist = true;
      for (size_t r = 0U; r < req_field_cnt; r++) {
        if (lookup_field_path(&docs[d].fields_map, req_fields[r]) == NULL) {
          all_req_exist = false;
          break;
        }
      }
      if (!all_req_exist) continue;
    }
    matched_rows++;

    for (size_t i = 0U; i < agg_count; i++) {
      if (aggs[i].op == FEMU_AGG_COUNT) continue;
      const femu_value_t *fv = lookup_field_path(&docs[d].fields_map, aggs[i].field_path);
      if (fv == NULL) continue;
      if (fv->kind == FEMU_VAL_INT64) {
        avg_cnt[i]++;
        if (sum_is_double[i]) {
          sum_f64[i] += (double)fv->u.int64_val;
        } else {
          femu_fs_sum_add(sum_int[i].hi, sum_int[i].lo, fv->u.int64_val, &sum_int[i].hi, &sum_int[i].lo);
        }
      } else if (fv->kind == FEMU_VAL_DOUBLE) {
        avg_cnt[i]++;
        if (!sum_is_double[i]) {
          sum_is_double[i] = true;
          sum_f64[i] = (double)femu_i128_to_native(sum_int[i]);
        }
        sum_f64[i] += fv->u.double_val;
      }
    }
  }

  for (size_t i = 0U; i < agg_count; i++) {
    memset(&vals[i], 0, sizeof(vals[i]));
    if (aggs[i].op == FEMU_AGG_COUNT) {
      vals[i].kind = FEMU_VAL_INT64;
      vals[i].u.int64_val = femu_agg_clamp_up_to(matched_rows, aggs[i].has_up_to, aggs[i].up_to);
    } else if (aggs[i].op == FEMU_AGG_SUM) {
      if (!sum_is_double[i] && femu_fs_sum_fits_i64(sum_int[i].hi, sum_int[i].lo)) {
        vals[i].kind = FEMU_VAL_INT64;
        vals[i].u.int64_val = (int64_t)femu_i128_to_native(sum_int[i]);
      } else {
        vals[i].kind = FEMU_VAL_DOUBLE;
        vals[i].u.double_val = sum_is_double[i] ? sum_f64[i] : (double)femu_i128_to_native(sum_int[i]);
      }
    } else {
      if (avg_cnt[i] == 0ULL) {
        vals[i].kind = FEMU_VAL_NULL;
      } else {
        double total = sum_is_double[i] ? sum_f64[i] : (double)femu_i128_to_native(sum_int[i]);
        vals[i].kind = FEMU_VAL_DOUBLE;
        vals[i].u.double_val = total / (double)avg_cnt[i];
      }
    }
    ents[i].key = aliases[i];
    ents[i].value = &vals[i];
  }

  *out_agg_entries = ents;
  *out_agg_count = agg_count;
  return FEMU_SVC_OK;
}

/* --- Auth Service (Identity Toolkit REST + Secure Token JWT) --- */

/* The caller an `Authorization` value names on Firestore (REST, gRPC, Listen), and on the surfaces that share this
 * reading, as the emulator profile reads it (reference `rules.rs`, `principal_from_authorization_with_project`;
 * `jwt.rs`, `verify_firestore_rules_token` and `mock_fallback`): no value is anonymous, `Bearer owner` the
 * owner, and otherwise the value must be `Bearer <token>` with an unsigned token whose `aud` is the project the
 * request names and whose `sub` is a
 * string. The token's issuer, expiry and issue time are not read, nor is the account it names: a revoked, disabled
 * or deleted account's token is taken, and so is one made outside the emulator, as the official Firestore emulator
 * takes it. A signed token is refused. `false`: refused. */
static bool auth_extract_bearer_for(femu_slice_t auth_header,
                                    femu_slice_t audience,
                                    femu_arena_t *arena,
                                    femu_cel_auth_t *out_auth,
                                    bool *out_is_admin_bypass) {
  memset(out_auth, 0, sizeof(*out_auth));
  if (out_is_admin_bypass != NULL) *out_is_admin_bypass = false;
  if (auth_header.len == 0U) return true;
  if (auth_header.len < 8U || memcmp(auth_header.ptr, "Bearer ", 7U) != 0) {
    return false;
  }
  femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
  if (femu_slice_eq(tok, femu_slice_from_cstr("owner"))) {
    if (out_is_admin_bypass != NULL) *out_is_admin_bypass = true;
    return true;
  }

  femu_jwt_verified_t jv;
  if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) != FEMU_CRYPTO_OK ||
      !femu_slice_eq(jv.alg, femu_slice_from_cstr("none")) || jv.payload.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *jaud = femu_json_object_get(&jv.payload, femu_slice_from_cstr("aud"));
  if (jaud == NULL || jaud->kind != FEMU_JSON_STRING) return false;
  if (audience.len == 0U || !femu_slice_eq(jaud->u.str_val, audience)) return false;
  const femu_json_val_t *jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING) {
    return false;
  }

  /* Convert JWT payload JSON object into `femu_cel_val_t` Map for `request.auth.token` */
  femu_value_t fv_tok;
  femu_cel_val_t *cel_tok = (femu_cel_val_t *)femu_arena_alloc(arena, sizeof(femu_cel_val_t));
  if (cel_tok == NULL || !plain_json_to_fs_value(&jv.payload, arena, &fv_tok) ||
      !femu_cel_val_from_firestore(&fv_tok, arena, cel_tok)) {
    return false;
  }

  out_auth->present = true;
  out_auth->uid = svc_arena_dup(arena, jsub->u.str_val);
  out_auth->token_map = cel_tok;
  return true;
}

/* The caller a verified session token names: `request.auth` from its claims. `false`: out of memory. */
static bool auth_from_session_claims(const femu_json_val_t *claims, femu_arena_t *arena, femu_cel_auth_t *out_auth) {
  const femu_json_val_t *jsub = femu_json_object_get(claims, femu_slice_from_cstr("sub"));
  femu_value_t fv_tok;
  femu_cel_val_t *cel_tok = (femu_cel_val_t *)femu_arena_alloc(arena, sizeof(femu_cel_val_t));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING || cel_tok == NULL ||
      !plain_json_to_fs_value(claims, arena, &fv_tok) || !femu_cel_val_from_firestore(&fv_tok, arena, cel_tok)) {
    return false;
  }
  out_auth->present = true;
  out_auth->uid = svc_arena_dup(arena, jsub->u.str_val);
  out_auth->token_map = cel_tok;
  return true;
}

/* A token of a session that signs its tokens (`auth.idTokenSigning: session-rsa`), verified against the session key
 * and judged for `audience` at `now` (`femu_bearer.h`; reference `jwt.rs` `decode_token` with the store's signer,
 * `validate_token_claims`): the strict profile reads the times as production does, the emulator profile only `exp`.
 * `*out_verdict` says why a token was refused. */
static bool auth_session_token_caller(const femu_services_t *svc,
                                      femu_slice_t tok,
                                      femu_slice_t audience,
                                      femu_i128_t now,
                                      int64_t expiry_leeway_secs,
                                      femu_arena_t *arena,
                                      femu_cel_auth_t *out_auth,
                                      femu_bearer_verdict_t *out_verdict,
                                      bool *out_store_unavailable,
                                      femu_bearer_result_t *out_signed_result) {
  femu_bearer_policy_t policy = {audience, femu_services_i128_to_ts(now).seconds, expiry_leeway_secs,
                                 svc->profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED};
  femu_bearer_result_t scratch;
  femu_bearer_result_t *verified = out_signed_result != NULL ? out_signed_result : &scratch;
  /* The token is judged against the store of the project it is for (`store_for`): a named session's own. The store
   * is swapped in for the verification only and put back before returning. */
  femu_services_t *scoped = (femu_services_t *)(uintptr_t)svc;
  femu_session_store_scope_t store;
  if (!femu_session_store_enter(scoped, audience, arena, &store)) {
    if (out_store_unavailable != NULL) *out_store_unavailable = true;
    *out_verdict = FEMU_BEARER_MALFORMED;
    return false;
  }
  *out_verdict = femu_bearer_verify(svc, tok, &policy, arena, verified);
  femu_session_store_leave(scoped, &store);
  if (*out_verdict != FEMU_BEARER_OK) return false;
  if (auth_from_session_claims(&verified->claims, arena, out_auth)) return true;
  *out_verdict = FEMU_BEARER_MALFORMED;
  return false;
}

/* `auth_extract_bearer_for` on a session that may sign its tokens: a signing session takes only a token it signed
 * (`mock_fallback`: a store with a signer admits no unsigned token), and any other session reads the value as
 * before. */
static bool auth_extract_bearer_checked(const femu_services_t *svc,
                                        femu_slice_t auth_header,
                                        femu_slice_t audience,
                                        femu_i128_t now,
                                        int64_t expiry_leeway_secs,
                                        femu_arena_t *arena,
                                        femu_cel_auth_t *out_auth,
                                        bool *out_is_admin_bypass,
                                        bool *out_store_unavailable) {
  if (!femu_bearer_session_signs(svc)) {
    return auth_extract_bearer_for(auth_header, audience, arena, out_auth, out_is_admin_bypass);
  }
  memset(out_auth, 0, sizeof(*out_auth));
  if (out_is_admin_bypass != NULL) *out_is_admin_bypass = false;
  if (auth_header.len == 0U) return true;
  if (auth_header.len < 8U || memcmp(auth_header.ptr, "Bearer ", 7U) != 0) return false;
  femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
  if (femu_slice_eq(tok, femu_slice_from_cstr("owner"))) {
    if (out_is_admin_bypass != NULL) *out_is_admin_bypass = true;
    return true;
  }
  femu_bearer_verdict_t verdict;
  return auth_session_token_caller(svc, tok, audience, now, expiry_leeway_secs, arena, out_auth, &verdict,
                                   out_store_unavailable, NULL);
}

/* `auth_extract_bearer_for` for the emulator's own project. */
bool femu_auth_extract_bearer(const femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass) {
  return auth_extract_bearer_checked(svc, auth_header, svc->project_id, now, 0, arena, out_auth, out_is_admin_bypass, NULL);
}

/* `auth_extract_bearer_for` for the project a request names; an empty `project` is the emulator's own. */
bool femu_auth_extract_bearer_for_project(const femu_services_t *svc,
                                          femu_slice_t auth_header,
                                          femu_slice_t project,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_cel_auth_t *out_auth,
                                          bool *out_is_admin_bypass) {
  return auth_extract_bearer_checked(svc, auth_header, project.len > 0U ? project : svc->project_id, now, 0, arena,
                                     out_auth, out_is_admin_bypass, NULL);
}

femu_svc_err_t femu_auth_extract_bearer_for_project_status(const femu_services_t *svc,
                                          femu_slice_t auth_header,
                                          femu_slice_t project,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_cel_auth_t *out_auth,
                                          bool *out_is_admin_bypass) {
  bool store_unavailable = false;
  bool accepted = auth_extract_bearer_checked(svc, auth_header, project.len > 0U ? project : svc->project_id, now, 0, arena,
                                               out_auth, out_is_admin_bypass, &store_unavailable);
  if (store_unavailable || arena->allocation_failed) return FEMU_SVC_ERR_OOM;
  return accepted ? FEMU_SVC_OK : FEMU_SVC_ERR_PERMISSION_DENIED;
}

/* Production's refusal texts for a credential (reference adapter-grpc `rules.rs`). */
static const char kFsExpiredCredentials[] = "Missing or invalid authentication.";
/* How long past `exp` Firestore still honours an ID token (reference `FIRESTORE_EXPIRY_LEEWAY_SECONDS`). */
#define FS_TOKEN_EXPIRY_LEEWAY_SECS 30
static const char kFsInvalidCredentials[] =
    "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid "
    "authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.";

/* A whole-number claim (`JsonValue::as_i64`). */
static bool fs_claim_i64(const femu_json_val_t *claims, const char *name, int64_t *out) {
  const femu_json_val_t *v = femu_json_object_get(claims, femu_slice_from_cstr(name));
  if (v == NULL || v->kind != FEMU_JSON_INT64) return false;
  *out = v->u.int64_val;
  return true;
}

/* Whether `tok` has the exact shape of the SDK's mock token (reference `jwt.rs` `is_sdk_mock_token`): three segments,
 * a header that decodes to exactly `{"alg":"none","type":"JWT"}`, and an empty signature. */
static bool fs_is_sdk_mock_token(femu_slice_t tok, femu_arena_t *arena) {
  static const char kHeader[] = "{\"alg\":\"none\",\"type\":\"JWT\"}";
  size_t d1 = tok.len, d2 = tok.len, dots = 0U;
  for (size_t i = 0U; i < tok.len; i++) {
    if (tok.ptr[i] != '.') continue;
    if (dots == 0U) d1 = i;
    else if (dots == 1U) d2 = i;
    dots++;
  }
  if (dots != 2U || d2 + 1U != tok.len) return false;
  femu_slice_t raw;
  if (femu_base64url_decode(femu_slice_from_bytes(tok.ptr, d1), arena, &raw) != FEMU_CRYPTO_OK) return false;
  return femu_slice_eq(raw, femu_slice_from_cstr(kHeader));
}

/* The caller an `Authorization` value names on Firestore under the strict profile (reference adapter-grpc `rules.rs`
 * `principal_from_authorization_with_project` with `TokenAcceptance::Verified`; core-auth `jwt.rs`
 * `verify_firestore_rules_token`, `validate_token_claims`, `check_auth_time` and `mock_fallback`): an unsigned token
 * (this build issues no signed one) of this project's issuer and audience, naming a subject, with whole-number
 * `iat` and `auth_time` not in the future and an `exp` less than 30 s past (the account is not read, as Firestore
 * does not); failing that, while unsigned ID tokens are allowed, the SDK's mock token of this project's audience
 * naming a subject. A tenant claim is not judged (the reference verifies it against that tenant's store, or the
 * project's once the tenant is removed). On refusal `*out_err` and the detail are production's: an expired token
 * UNAUTHENTICATED, a value that is no JWT the front end's OAuth text, the rest PERMISSION_DENIED. */
static bool fs_extract_bearer_verified(femu_services_t *svc,
                                       femu_slice_t auth_header,
                                       femu_slice_t project,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_cel_auth_t *out_auth,
                                       bool *out_is_admin_bypass,
                                       femu_svc_err_t *out_err,
                                       femu_bearer_result_t *out_signed_result) {
  memset(out_auth, 0, sizeof(*out_auth));
  *out_is_admin_bypass = false;
  *out_err = FEMU_SVC_OK;
  if (auth_header.len == 0U) return true;
  *out_err = fs_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED, "Missing or insufficient permissions.");
  if (auth_header.len < 8U || memcmp(auth_header.ptr, "Bearer ", 7U) != 0) return false;
  femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
  if (femu_slice_eq(tok, femu_slice_from_cstr("owner"))) {
    svc->fs_err_detail = NULL;
    *out_err = FEMU_SVC_OK;
    *out_is_admin_bypass = true;
    return true;
  }
  size_t dots = 0U;
  for (size_t i = 0U; i < tok.len; i++) dots += tok.ptr[i] == '.' ? 1U : 0U;
  if (dots != 2U) {
    /* A bearer value that is not a JWT is taken for an OAuth access token by the front end. */
    *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsInvalidCredentials);
    return false;
  }
  if (femu_bearer_session_signs(svc)) {
    /* A signing session: only its own RS256 token, and no mock token (`mock_fallback`). Firestore honours a token
     * 30 s past `exp` (`FIRESTORE_EXPIRY_LEEWAY_SECONDS`); only an expired token is UNAUTHENTICATED. */
    femu_bearer_verdict_t verdict;
    if (!auth_session_token_caller(svc, tok, project, now, FS_TOKEN_EXPIRY_LEEWAY_SECS, arena, out_auth, &verdict,
                                   NULL, out_signed_result)) {
      if (verdict == FEMU_BEARER_EXPIRED) *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsExpiredCredentials);
      return false;
    }
    svc->fs_err_detail = NULL;
    *out_err = FEMU_SVC_OK;
    return true;
  }
  femu_jwt_verified_t jv;
  if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) != FEMU_CRYPTO_OK ||
      !femu_slice_eq(jv.alg, femu_slice_from_cstr("none")) || jv.payload.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *claims = &jv.payload;
  const femu_json_val_t *jaud = femu_json_object_get(claims, femu_slice_from_cstr("aud"));
  const femu_json_val_t *jsub = femu_json_object_get(claims, femu_slice_from_cstr("sub"));
  bool aud_ok = project.len > 0U && jaud != NULL && jaud->kind == FEMU_JSON_STRING && femu_slice_eq(jaud->u.str_val, project);
  bool sub_ok = jsub != NULL && jsub->kind == FEMU_JSON_STRING;

  static const char kIssuerPrefix[] = "https://securetoken.google.com/";
  size_t prefix_len = sizeof(kIssuerPrefix) - 1U;
  const femu_json_val_t *jiss = femu_json_object_get(claims, femu_slice_from_cstr("iss"));
  bool verified = jiss != NULL && jiss->kind == FEMU_JSON_STRING && jiss->u.str_val.len == prefix_len + project.len &&
                  memcmp(jiss->u.str_val.ptr, kIssuerPrefix, prefix_len) == 0 &&
                  memcmp(jiss->u.str_val.ptr + prefix_len, project.ptr, project.len) == 0 && aud_ok;
  int64_t now_secs = femu_services_i128_to_ts(now).seconds;
  int64_t exp_at = 0, issued_at = 0, auth_time = 0;
  bool expired = false;
  /* A tenant's token must name a tenant the project made (one that exists, or that left in this run), and a named
   * session's token its current epoch, judged before the expiry (`WrongTenant`, `WrongSessionEpoch`) against the
   * project's own store (`store_for`). */
  if (verified) {
    femu_session_store_scope_t store;
    if (!femu_session_store_enter(svc, project, arena, &store)) return false;
    if (femu_bearer_unsigned_claims_refused(svc, project, claims, arena)) verified = false;
    femu_session_store_leave(svc, &store);
  }
  if (verified) {
    if (!fs_claim_i64(claims, "exp", &exp_at)) {
      verified = false;
    } else if (exp_at <= INT64_MAX - 30 && now_secs >= exp_at + 30) {
      verified = false;
      expired = true;
    }
  }
  if (verified && (!fs_claim_i64(claims, "iat", &issued_at) || issued_at > now_secs)) verified = false;
  if (verified && !sub_ok) verified = false;
  if (verified && (!fs_claim_i64(claims, "auth_time", &auth_time) || auth_time > now_secs)) verified = false;

  if (!verified) {
    /* The mock-token fallback (`mock_fallback`): only the SDK's exact shape, while unsigned ID tokens are allowed. */
    bool mock = svc->profile.auth_allow_unsigned_id_tokens && fs_is_sdk_mock_token(tok, arena) && aud_ok && sub_ok;
    if (!mock) {
      if (expired) *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsExpiredCredentials);
      return false;
    }
  }

  femu_value_t fv_tok;
  femu_cel_val_t *cel_tok = (femu_cel_val_t *)femu_arena_alloc(arena, sizeof(femu_cel_val_t));
  if (cel_tok == NULL || !plain_json_to_fs_value(claims, arena, &fv_tok) ||
      !femu_cel_val_from_firestore(&fv_tok, arena, cel_tok)) {
    return false;
  }
  out_auth->present = true;
  out_auth->uid = svc_arena_dup(arena, jsub->u.str_val);
  out_auth->token_map = cel_tok;
  svc->fs_err_detail = NULL;
  *out_err = FEMU_SVC_OK;
  return true;
}

/* The caller of a Firestore request: the strict profile verifies the token (`fs_extract_bearer_verified`); the
 * emulator profile reads it as `auth_extract_bearer_for` does, refusing with UNAUTHENTICATED. */
static bool fs_extract_bearer(femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_slice_t project,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass,
                              femu_svc_err_t *out_err,
                              femu_bearer_result_t *out_signed_result) {
  if (svc != NULL && svc->rules_disabled) {
    if (out_auth != NULL) memset(out_auth, 0, sizeof(*out_auth));
    if (out_is_admin_bypass != NULL) *out_is_admin_bypass = true;
    if (out_err != NULL) *out_err = FEMU_SVC_OK;
    return true;
  }
  femu_slice_t audience = project.len > 0U ? project : svc->project_id;
  if (svc->profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED) {
    return fs_extract_bearer_verified(svc, auth_header, audience, now, arena, out_auth, out_is_admin_bypass, out_err,
                                      out_signed_result);
  }
  if (!svc->profile.auth_allow_unsigned_id_tokens) {
    bool ok = fs_extract_bearer_verified(svc, auth_header, audience, now, arena, out_auth, out_is_admin_bypass, out_err,
                                         out_signed_result);
    if (!ok) {
      svc->fs_err_detail = NULL;
      *out_err = FEMU_SVC_ERR_UNAUTHENTICATED;
    }
    return ok;
  }
  *out_err = FEMU_SVC_ERR_UNAUTHENTICATED;
  return auth_extract_bearer_checked(svc, auth_header, audience, now, FS_TOKEN_EXPIRY_LEEWAY_SECS, arena, out_auth,
                                     out_is_admin_bypass, NULL);
}

/* The audience an HTTP request's token must name: the project of a `v1/projects/{p}/...` path, else the emulator's
 * own (Storage's buckets, Identity Toolkit and the rest are the emulator's project's). */
static femu_slice_t http_request_audience(const femu_services_t *svc, const femu_http1_req_t *req, femu_arena_t *arena) {
  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  // tmt:ignore[comparison-boundary,integer-threshold] a path of 13 or 14 bytes under /v1/projects/ names no endpoint, so its audience is never used
  if (req->path_raw.len > 13U && memcmp(req->path_raw.ptr, "/v1/projects/", 13U) == 0 &&
      // tmt:ignore[comparison-boundary,integer-threshold] two segments leave segments[2] empty (the fallback); three name no endpoint
      femu_rest_split_and_decode_path(req->path_raw, arena, &rp) == FEMU_WIRE_OK && rp.segment_count >= 3U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("projects")) && rp.segments[2].len > 0U) {
    return rp.segments[2];
  }
  return svc->project_id;
}

/* Whether an HTTP request is to Firestore's REST surface (`/v1/projects/{p}/databases/...`). */
static bool http_request_is_firestore(const femu_http1_req_t *req) {
  static const char kPrefix[] = "/v1/projects/";
  static const char kDatabases[] = "/databases/";
  size_t n = sizeof(kPrefix) - 1U, m = sizeof(kDatabases) - 1U;
  femu_slice_t p = req->path_raw;
  if (p.len <= n || memcmp(p.ptr, kPrefix, n) != 0) return false;
  size_t at = n;
  while (at < p.len && p.ptr[at] != '/') at++;
  return p.len - at > m && memcmp(p.ptr + at, kDatabases, m) == 0;
}

/* The gRPC method a Firestore REST route transcodes to, as production's front end names it in the `ErrorInfo` of a
 * refused credential (reference adapter-grpc `rest/mod.rs` `transcoded_method`): a document read is
 * `GetOrListDocuments`; the action is the text after the last `:` of the raw path's last segment, read before
 * decoding. NULL for any other route. */
static const char *fs_rest_transcoded_method(const femu_http1_req_t *req) {
  femu_slice_t p = req->path_raw;
  size_t seg = p.len;
  while (seg > 0U && p.ptr[seg - 1U] != '/') seg--;
  size_t colon = p.len;
  for (size_t i = seg; i < p.len; i++) {
    if (p.ptr[i] == ':') colon = i;
  }
  femu_slice_t m = req->method;
  if (colon == p.len) {
    static const char *const kPlain[][2] = {{"GET", "GetOrListDocuments"},
                                             {"POST", "CreateDocument"},
                                             {"PATCH", "UpdateDocument"},
                                             {"DELETE", "DeleteDocument"}};
    for (size_t i = 0U; i < sizeof(kPlain) / sizeof(kPlain[0]); i++) {
      if (femu_slice_eq(m, femu_slice_from_cstr(kPlain[i][0]))) return kPlain[i][1];
    }
    return NULL;
  }
  if (!femu_slice_eq(m, femu_slice_from_cstr("POST"))) return NULL;
  femu_slice_t action = femu_slice_from_bytes(p.ptr + colon + 1U, p.len - colon - 1U);
  static const char *const kActions[][2] = {{"commit", "Commit"},
                                             {"batchWrite", "BatchWrite"},
                                             {"batchGet", "BatchGetDocuments"},
                                             {"beginTransaction", "BeginTransaction"},
                                             {"rollback", "Rollback"},
                                             {"runQuery", "RunQuery"},
                                             {"runAggregationQuery", "RunAggregationQuery"},
                                             {"listCollectionIds", "ListCollectionIds"},
                                             {"partitionQuery", "PartitionQuery"},
                                             {"executePipeline", "ExecutePipeline"}};
  for (size_t i = 0U; i < sizeof(kActions) / sizeof(kActions[0]); i++) {
    if (femu_slice_eq(action, femu_slice_from_cstr(kActions[i][0]))) return kActions[i][1];
  }
  return NULL;
}

static bool fs_lowercase_hyphenated_id_is_valid(femu_slice_t id) {
  if (id.len == 0U || id.len > 63U) return false;
  if (id.ptr[0] == '-' || id.ptr[id.len - 1U] == '-') return false;
  for (size_t i = 0U; i < id.len; i++) {
    uint8_t ch = id.ptr[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) return false;
  }
  return true;
}

/* A signed token rejected for the target audience can still name an authenticated caller of another project.
 * Recheck the already signature-verified claims only to distinguish a RunQuery audience denial from a front-end denial. */
static femu_bearer_verdict_t fs_foreign_run_query_caller(femu_services_t *svc,
                                       const femu_http1_req_t *req,
                                       femu_slice_t target,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_bearer_result_t *signed_result,
                                       femu_rest_path_t *path) {
  if (!fs_lowercase_hyphenated_id_is_valid(target) || !signed_result->decoded ||
      (signed_result->verdict != FEMU_BEARER_ISSUER && signed_result->verdict != FEMU_BEARER_AUDIENCE)) {
    return FEMU_BEARER_MALFORMED;
  }
  const femu_json_val_t *aud = femu_json_object_get(&signed_result->claims, femu_slice_from_cstr("aud"));
  if (aud == NULL || aud->kind != FEMU_JSON_STRING || aud->u.str_val.len == 0U ||
      femu_slice_eq(aud->u.str_val, target)) {
    return FEMU_BEARER_MALFORMED;
  }
  femu_slice_t issuer_project = aud->u.str_val;
  if (!femu_slice_eq(issuer_project, svc->project_id) && !femu_session_is_named(svc, issuer_project)) return FEMU_BEARER_MALFORMED;
  if (femu_rest_split_and_decode_path(req->path_raw, arena, path) != FEMU_WIRE_OK ||
      path->segment_count < 6U || !femu_slice_eq(path->segments[5], femu_slice_from_cstr("documents")) ||
      !femu_slice_eq(path->custom_method, femu_slice_from_cstr("runQuery"))) {
    return FEMU_BEARER_MALFORMED;
  }

  femu_session_store_scope_t scope;
  if (!femu_session_store_enter(svc, issuer_project, arena, &scope)) return FEMU_BEARER_MALFORMED;
  femu_bearer_policy_t policy = {
      issuer_project, femu_services_i128_to_ts(now).seconds, FS_TOKEN_EXPIRY_LEEWAY_SECS, true};
  femu_bearer_verdict_t verdict = femu_bearer_check_claims(svc, &policy, arena, signed_result);
  femu_session_store_leave(svc, &scope);
  return verdict;
}

/* --- Query-String & REST StructuredQuery / Commit Parsers --- */

#define FS_DECODE_EMPTY_PATH "Invalid empty property path string."
#define FS_DECODE_NEAREST_LIMIT "FindNearest.limit must be a positive integer of no more than 1000"

/* An enum member left unspecified: its `*_UNSPECIFIED` name, or a number (the transcoder refuses an unknown name). */
static bool fs_json_enum_unspecified(const femu_json_val_t *v, const char *unspecified) {
  return (v->kind == FEMU_JSON_STRING && femu_slice_eq(v->u.str_val, femu_slice_from_cstr(unspecified))) ||
         v->kind == FEMU_JSON_INT64;
}

/* Keep the wire defaults until the target decoder applies the semantic checks. */
typedef struct {
  const femu_json_val_t *path;
  int64_t op;
  bool has_value;
  femu_value_t value;
} fs_rq_simple_filter_t;

static const femu_json_val_t *fs_rest_member(const femu_json_val_t *object, const char *json, const char *proto, bool strict);
static const char *fs_rq_unary_filter(const femu_json_val_t *filter, bool strict, fs_rq_simple_filter_t *out);

static bool parse_json_filter(const femu_json_val_t *jf,
                              bool strict,
                              femu_arena_t *arena,
                              uint32_t depth,
                              femu_query_filter_t *out) {
  if (jf == NULL || jf->kind != FEMU_JSON_OBJECT || depth > 16U) return false;
  memset(out, 0, sizeof(*out));

  const femu_json_val_t *jff = femu_json_object_get(jf, femu_slice_from_cstr("fieldFilter"));
  if (jff != NULL && jff->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jfield = femu_json_object_get(jff, femu_slice_from_cstr("field"));
    const femu_json_val_t *jop = femu_json_object_get(jff, femu_slice_from_cstr("op"));
    const femu_json_val_t *jval = femu_json_object_get(jff, femu_slice_from_cstr("value"));
    if (jfield == NULL) return fs_decode_refuse(FS_DECODE_EMPTY_PATH);
    if (jfield->kind != FEMU_JSON_OBJECT) return false;
    if (jop == NULL || fs_json_enum_unspecified(jop, "OPERATOR_UNSPECIFIED")) {
      return fs_decode_refuse("Unknown FieldFilter operator.");
    }
    if (jop->kind != FEMU_JSON_STRING) return false;
    if (jval == NULL) return fs_decode_refuse("Cannot convert firestore.v1.Value with type unset.");
    const femu_json_val_t *jfp = femu_json_object_get(jfield, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;

    femu_slice_t os = jop->u.str_val;
    if (femu_slice_eq(os, femu_slice_from_cstr("LESS_THAN"))) out->fop = FEMU_QOP_LESS_THAN;
    else if (femu_slice_eq(os, femu_slice_from_cstr("LESS_THAN_OR_EQUAL"))) out->fop = FEMU_QOP_LESS_THAN_OR_EQUAL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("GREATER_THAN"))) out->fop = FEMU_QOP_GREATER_THAN;
    else if (femu_slice_eq(os, femu_slice_from_cstr("GREATER_THAN_OR_EQUAL"))) out->fop = FEMU_QOP_GREATER_THAN_OR_EQUAL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("EQUAL"))) out->fop = FEMU_QOP_EQUAL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("NOT_EQUAL"))) out->fop = FEMU_QOP_NOT_EQUAL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("ARRAY_CONTAINS"))) out->fop = FEMU_QOP_ARRAY_CONTAINS;
    else if (femu_slice_eq(os, femu_slice_from_cstr("IN"))) out->fop = FEMU_QOP_IN;
    else if (femu_slice_eq(os, femu_slice_from_cstr("ARRAY_CONTAINS_ANY"))) out->fop = FEMU_QOP_ARRAY_CONTAINS_ANY;
    else if (femu_slice_eq(os, femu_slice_from_cstr("NOT_IN"))) out->fop = FEMU_QOP_NOT_IN;
    else return false;

    if (!femu_fs_json_to_value(jval, arena, &out->value) ||
        !fs_query_map_size_valid(jfp->u.str_val, &out->value, arena)) return false;
    out->kind = FEMU_FILTER_FIELD;
    out->field_path = svc_arena_dup(arena, jfp->u.str_val);
    return true;
  }

  const femu_json_val_t *juf = fs_rest_member(jf, "unaryFilter", "unary_filter", strict);
  if (juf != NULL) {
    fs_rq_simple_filter_t decoded;
    const char *refusal = fs_rq_unary_filter(juf, strict, &decoded);
    if (refusal) return fs_decode_refuse(refusal);
    femu_slice_t path = decoded.path ? decoded.path->u.str_val : femu_slice_from_cstr("");
    uint32_t decision = femu_listen_unary_operator(decoded.path != NULL, fs_field_path_is_valid(path), (uint64_t)decoded.op);
    if (decision == FEMU_FILTER_NO_OPERAND) return fs_decode_refuse("Unsupported UnaryFilter operand type (non-FIELD).");
    if (decision == FEMU_FILTER_NO_PATH) return fs_decode_refuse(fs_field_path_refusal(arena, path));
    if (decision == FEMU_FILTER_BAD_OPERATOR) return fs_decode_refuse("Unknown UnaryFilter operator.");
    out->kind = FEMU_FILTER_UNARY;
    out->uop = (femu_query_uop_t)decoded.op;
    out->field_path = svc_arena_dup(arena, path);
    return true;
  }

  const femu_json_val_t *jcf = femu_json_object_get(jf, femu_slice_from_cstr("compositeFilter"));
  if (jcf != NULL && jcf->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jop = femu_json_object_get(jcf, femu_slice_from_cstr("op"));
    const femu_json_val_t *jarr = femu_json_object_get(jcf, femu_slice_from_cstr("filters"));
    if (jop == NULL || fs_json_enum_unspecified(jop, "OPERATOR_UNSPECIFIED")) {
      return fs_decode_refuse("Unsupported CompositeFilter operator.");
    }
    if (jop->kind != FEMU_JSON_STRING || jarr == NULL || jarr->kind != FEMU_JSON_ARRAY) {
      return false;
    }
    if (femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("AND"))) out->kind = FEMU_FILTER_AND;
    else if (femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("OR"))) out->kind = FEMU_FILTER_OR;
    else return false;
    size_t cnt = jarr->u.array_val.count;
    femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_query_filter_t));
    if (subs == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      if (!parse_json_filter(&jarr->u.array_val.items[i], strict, arena, depth + 1U, &subs[i])) return false;
    }
    out->subfilters = subs;
    out->sub_count = cnt;
    return true;
  }

  if (jff == NULL && jcf == NULL) return fs_decode_refuse("Unknown Filter type.");
  return false;
}

static bool parse_json_cursor(const femu_json_val_t *jc,
                              bool default_before,
                              femu_arena_t *arena,
                              femu_query_cursor_t *out) {
  if (jc == NULL || jc->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jvals = femu_json_object_get(jc, femu_slice_from_cstr("values"));
  const femu_json_val_t *jbef = femu_json_object_get(jc, femu_slice_from_cstr("before"));
  if (jvals == NULL || jvals->kind != FEMU_JSON_ARRAY) return false;
  size_t cnt = jvals->u.array_val.count;
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_value_t));
  if (vs == NULL) return false;
  for (size_t i = 0U; i < cnt; i++) {
    if (!femu_fs_json_to_value(&jvals->u.array_val.items[i], arena, &vs[i])) return false;
  }
  out->present = true;
  out->before = (jbef != NULL && jbef->kind == FEMU_JSON_BOOL) ? jbef->u.bool_val : default_before;
  out->values = vs;
  out->value_count = cnt;
  return true;
}

static bool fs_rust_parse_int(femu_slice_t text, int64_t min, int64_t max, int64_t *out);

/* A query's `offset` / `limit` as the reference reads it (`rest/json.rs` int32): a number, its
 * decimal text, or `{"value": ...}` of either. Absent and null are no value (`*present` false). */
static bool fs_json_query_count(const femu_json_val_t *v, bool *present, int64_t *out) {
  *present = false;
  *out = 0LL;
  while (v != NULL && v->kind == FEMU_JSON_OBJECT) v = femu_json_object_get(v, femu_slice_from_cstr("value"));
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  *present = true;
  if (v->kind == FEMU_JSON_INT64) {
    *out = v->u.int64_val;
    return true;
  }
  return v->kind == FEMU_JSON_STRING && fs_rust_parse_int(v->u.str_val, INT32_MIN, INT32_MAX, out);
}

typedef struct {
  int64_t offset;
  int64_t limit;
  bool has_limit;
} fs_rest_query_counts_t;

static bool parse_json_structured_query(const femu_json_val_t *jsq,
                                        bool strict,
                                        femu_slice_t parent_rel,
                                        femu_arena_t *arena,
                                        const fs_rest_query_counts_t *strict_counts,
                                        femu_structured_query_t *out) {
  if (jsq == NULL || jsq->kind != FEMU_JSON_OBJECT) return false;
  memset(out, 0, sizeof(*out));
  out->parent_doc = parent_rel;

  const femu_json_val_t *jfrom = femu_json_object_get(jsq, femu_slice_from_cstr("from"));
  if (jfrom != NULL) {
    if (jfrom->kind == FEMU_JSON_ARRAY && femu_fs_query_cardinality_error(false, jfrom->u.array_val.count))
      return fs_decode_refuse("StructuredQuery.from cannot have more than one collection selector.");
    if (jfrom->kind != FEMU_JSON_ARRAY || jfrom->u.array_val.count != 1U ||
        jfrom->u.array_val.items[0].kind != FEMU_JSON_OBJECT) {
      return false;
    }
    const femu_json_val_t *jf0 = &jfrom->u.array_val.items[0];
    const femu_json_val_t *jcid = femu_json_object_get(jf0, femu_slice_from_cstr("collectionId"));
    const femu_json_val_t *jall = femu_json_object_get(jf0, femu_slice_from_cstr("allDescendants"));
    if (jcid != NULL && jcid->kind == FEMU_JSON_STRING) {
      out->collection_id = svc_arena_dup(arena, jcid->u.str_val);
    }
    if (jall != NULL && jall->kind == FEMU_JSON_BOOL) {
      out->all_descendants = jall->u.bool_val;
    }
  }

  const femu_json_val_t *jwhere = femu_json_object_get(jsq, femu_slice_from_cstr("where"));
  if (jwhere != NULL) {
    femu_query_filter_t *wf = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
    if (wf == NULL || !parse_json_filter(jwhere, strict, arena, 0U, wf)) return false;
    out->where = wf;
  }

  const femu_json_val_t *jord = femu_json_object_get(jsq, femu_slice_from_cstr("orderBy"));
  if (jord != NULL) {
    if (jord->kind != FEMU_JSON_ARRAY) return false; /* no bound on the clause count, as `rest/json.rs` */
    size_t cnt = jord->u.array_val.count;
    femu_query_order_t *ords = (femu_query_order_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      const femu_json_val_t *oi = &jord->u.array_val.items[i];
      if (oi->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jf = femu_json_object_get(oi, femu_slice_from_cstr("field"));
      const femu_json_val_t *jd = femu_json_object_get(oi, femu_slice_from_cstr("direction"));
      if (jf == NULL || jf->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jfp = femu_json_object_get(jf, femu_slice_from_cstr("fieldPath"));
      if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
      ords[i].field_path = svc_arena_dup(arena, jfp->u.str_val);
      /* `DESCENDING`, or its enum number 2 (`rest/json.rs`: `Some(2) => Descending`). */
      ords[i].descending =
          jd != NULL && ((jd->kind == FEMU_JSON_STRING && femu_slice_eq(jd->u.str_val, femu_slice_from_cstr("DESCENDING"))) ||
                         (jd->kind == FEMU_JSON_INT64 && jd->u.int64_val == 2));
    }
    out->order_by = ords;
    out->order_count = cnt;
  }

  const femu_json_val_t *jstart = femu_json_object_get(jsq, femu_slice_from_cstr("startAt"));
  if (jstart != NULL && !parse_json_cursor(jstart, false, arena, &out->start_at)) return false;

  const femu_json_val_t *jend = femu_json_object_get(jsq, femu_slice_from_cstr("endAt"));
  if (jend != NULL && !parse_json_cursor(jend, false, arena, &out->end_at)) return false;

  bool count_present = false;
  int64_t count = 0LL;
  if (strict_counts != NULL) {
    count = strict_counts->offset;
  } else if (!fs_json_query_count(femu_json_object_get(jsq, femu_slice_from_cstr("offset")), &count_present, &count)) {
    return false;
  }
  if (count < 0LL) return fs_decode_refuse(kFsNegativeOffset);
  out->offset = (uint32_t)count;

  if (strict_counts != NULL) {
    count = strict_counts->limit;
    count_present = strict_counts->has_limit;
  } else if (!fs_json_query_count(femu_json_object_get(jsq, femu_slice_from_cstr("limit")), &count_present, &count)) {
    return false;
  }
  if (count < 0LL) return fs_decode_refuse(kFsNegativeLimit);
  if (count_present) {
    out->has_limit = true;
    out->limit = (uint32_t)count;
  }

  const femu_json_val_t *jsel = femu_json_object_get(jsq, femu_slice_from_cstr("select"));
  if (jsel != NULL && jsel->kind == FEMU_JSON_OBJECT) {
    out->select_present = true;
    const femu_json_val_t *jfs = femu_json_object_get(jsel, femu_slice_from_cstr("fields"));
    if (jfs != NULL && jfs->kind == FEMU_JSON_ARRAY && jfs->u.array_val.count > 0U) {
      size_t cnt = jfs->u.array_val.count;
      femu_slice_t *fps = (femu_slice_t *)femu_arena_alloc(arena, cnt * sizeof(femu_slice_t));
      if (fps == NULL) return false;
      for (size_t i = 0U; i < cnt; i++) {
        const femu_json_val_t *fi = &jfs->u.array_val.items[i];
        if (fi->kind != FEMU_JSON_OBJECT) return false;
        const femu_json_val_t *jfp = femu_json_object_get(fi, femu_slice_from_cstr("fieldPath"));
        if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
        fps[i] = svc_arena_dup(arena, jfp->u.str_val);
      }
      out->select_mask.field_paths = fps;
      out->select_mask.count = cnt;
    }
  }

  const femu_json_val_t *jfn = femu_json_object_get(jsq, femu_slice_from_cstr("findNearest"));
  if (jfn != NULL) {
    if (jfn->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jvf = femu_json_object_get(jfn, femu_slice_from_cstr("vectorField"));
    const femu_json_val_t *jqv = femu_json_object_get(jfn, femu_slice_from_cstr("queryVector"));
    const femu_json_val_t *jdm = femu_json_object_get(jfn, femu_slice_from_cstr("distanceMeasure"));
    const femu_json_val_t *jflim = femu_json_object_get(jfn, femu_slice_from_cstr("limit"));
    /* Production's texts in the reference's order (`decode.rs` decode_find_nearest). */
    if (jvf != NULL && jvf->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jvfp = jvf != NULL ? femu_json_object_get(jvf, femu_slice_from_cstr("fieldPath")) : NULL;
    if (jvfp != NULL && jvfp->kind != FEMU_JSON_STRING) return false;
    if (jvfp == NULL || jvfp->u.str_val.len == 0U) return fs_decode_refuse(FS_DECODE_EMPTY_PATH);
    if (jqv == NULL) return fs_decode_refuse("Cannot convert firestore.v1.Value with type unset.");
    femu_value_t qvec;
    if (!femu_fs_json_to_value(jqv, arena, &qvec)) return false;
    if (qvec.kind != FEMU_VAL_VECTOR) return fs_decode_refuse("Query Value must be of type vector.");
    if (jdm == NULL || (jdm->kind == FEMU_JSON_STRING &&
                        femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("DISTANCE_MEASURE_UNSPECIFIED"))) ||
        (jdm->kind == FEMU_JSON_INT64 && jdm->u.int64_val == 0LL)) {
      return fs_decode_refuse("Unknown Distance Measure.");
    }
    if (jflim == NULL) return fs_decode_refuse(FS_DECODE_NEAREST_LIMIT);

    femu_distance_measure_t dm = FEMU_DIST_UNSPECIFIED;
    if (jdm->kind == FEMU_JSON_STRING) {
      if (femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("EUCLIDEAN"))) dm = FEMU_DIST_EUCLIDEAN;
      else if (femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("COSINE"))) dm = FEMU_DIST_COSINE;
      else if (femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("DOT_PRODUCT"))) dm = FEMU_DIST_DOT_PRODUCT;
      else return false;
    } else if (jdm->kind == FEMU_JSON_INT64 && jdm->u.int64_val >= 1LL && jdm->u.int64_val <= 3LL) {
      dm = (femu_distance_measure_t)jdm->u.int64_val;
    } else {
      return false;
    }

    int64_t fn_lim = -1LL;
    if (jflim->kind == FEMU_JSON_INT64) fn_lim = jflim->u.int64_val;
    else if (jflim->kind == FEMU_JSON_STRING) {
      if (!parse_i64_decimal_slice(jflim->u.str_val, &fn_lim)) return false;
    } else if (jflim->kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jlv = femu_json_object_get(jflim, femu_slice_from_cstr("value"));
      if (jlv != NULL && jlv->kind == FEMU_JSON_INT64) fn_lim = jlv->u.int64_val;
      else if (jlv != NULL && jlv->kind == FEMU_JSON_STRING &&
               !parse_i64_decimal_slice(jlv->u.str_val, &fn_lim)) return false;
    }
    if (!femu_find_nearest_valid_limit(fn_lim)) return fs_decode_refuse(FS_DECODE_NEAREST_LIMIT);

    out->find_nearest.present = true;
    out->find_nearest.vector_field = svc_arena_dup(arena, jvfp->u.str_val);
    out->find_nearest.query_dims = qvec.u.vector_val.dims;
    out->find_nearest.query_dim_count = qvec.u.vector_val.count;
    out->find_nearest.measure = dm;
    out->find_nearest.limit = (uint32_t)fn_lim;

    const femu_json_val_t *jdrf = femu_json_object_get(jfn, femu_slice_from_cstr("distanceResultField"));
    if (jdrf != NULL) {
      if (jdrf->kind != FEMU_JSON_STRING) return false;
      out->find_nearest.distance_result_field = svc_arena_dup(arena, jdrf->u.str_val);
    }
    const femu_json_val_t *jdth = femu_json_object_get(jfn, femu_slice_from_cstr("distanceThreshold"));
    if (jdth != NULL) {
      double dth = 0.0;
      if (jdth->kind == FEMU_JSON_DOUBLE) dth = jdth->u.double_val;
      else if (jdth->kind == FEMU_JSON_INT64) dth = (double)jdth->u.int64_val;
      else if (jdth->kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jdv = femu_json_object_get(jdth, femu_slice_from_cstr("value"));
        if (jdv != NULL && jdv->kind == FEMU_JSON_DOUBLE) dth = jdv->u.double_val;
        else if (jdv != NULL && jdv->kind == FEMU_JSON_INT64) dth = (double)jdv->u.int64_val;
        else return false;
      } else {
        return false;
      }
      if (!isfinite(dth)) return false;
      out->find_nearest.has_distance_threshold = true;
      out->find_nearest.distance_threshold = dth;
    }
  }
  return true;
}

static bool parse_json_structured_aggregation_query(const femu_json_val_t *jsaq,
                                                    bool strict,
                                                    femu_slice_t parent_rel,
                                                    femu_arena_t *arena,
                                                    femu_structured_query_t *out_sq,
                                                    femu_aggregation_t *out_aggs,
                                                    size_t *out_agg_cnt) {
  if (jsaq == NULL || jsaq->kind != FEMU_JSON_OBJECT) return false;
  memset(out_sq, 0, sizeof(*out_sq));
  out_sq->parent_doc = parent_rel;
  *out_agg_cnt = 0U;

  const femu_json_val_t *jsq = femu_json_object_get(jsaq, femu_slice_from_cstr("structuredQuery"));
  if (jsq != NULL) {
    if (!parse_json_structured_query(jsq, strict, parent_rel, arena, NULL, out_sq)) return false;
  }
  const femu_json_val_t *jaggs = femu_json_object_get(jsaq, femu_slice_from_cstr("aggregations"));
  if (jaggs == NULL || (jaggs->kind == FEMU_JSON_ARRAY && femu_fs_query_cardinality_error(true, jaggs->u.array_val.count)))
    return fs_decode_refuse("Aggregations can not be empty.");
  if (jaggs->kind != FEMU_JSON_ARRAY || jaggs->u.array_val.count > 5U) {
    return false;
  }
  size_t acnt = jaggs->u.array_val.count;
  for (size_t i = 0U; i < acnt; i++) {
    const femu_json_val_t *ai = &jaggs->u.array_val.items[i];
    if (ai->kind != FEMU_JSON_OBJECT) return false;
    memset(&out_aggs[i], 0, sizeof(out_aggs[i]));
    const femu_json_val_t *jal = femu_json_object_get(ai, femu_slice_from_cstr("alias"));
    if (jal != NULL) {
      if (jal->kind != FEMU_JSON_STRING) return false;
      out_aggs[i].alias = svc_arena_dup(arena, jal->u.str_val);
    }
    const femu_json_val_t *jcnt = femu_json_object_get(ai, femu_slice_from_cstr("count"));
    const femu_json_val_t *jsum = femu_json_object_get(ai, femu_slice_from_cstr("sum"));
    const femu_json_val_t *javg = femu_json_object_get(ai, femu_slice_from_cstr("avg"));
    if ((jcnt != NULL) + (jsum != NULL) + (javg != NULL) != 1) return false;
    if (jcnt != NULL) {
      if (jcnt->kind != FEMU_JSON_OBJECT) return false;
      out_aggs[i].op = FEMU_AGG_COUNT;
      const femu_json_val_t *jup = femu_json_object_get(jcnt, femu_slice_from_cstr("upTo"));
      if (jup != NULL) {
        int64_t uv = -1LL;
        if (jup->kind == FEMU_JSON_INT64) uv = jup->u.int64_val;
        else if (jup->kind == FEMU_JSON_STRING) {
          if (!parse_i64_decimal_slice(jup->u.str_val, &uv)) return false;
        } else if (jup->kind == FEMU_JSON_OBJECT) {
          const femu_json_val_t *jvv = femu_json_object_get(jup, femu_slice_from_cstr("value"));
          if (jvv != NULL && jvv->kind == FEMU_JSON_INT64) uv = jvv->u.int64_val;
          else if (jvv != NULL && jvv->kind == FEMU_JSON_STRING &&
                   !parse_i64_decimal_slice(jvv->u.str_val, &uv)) return false;
        }
        if (uv < 0LL) return fs_decode_refuse(kFsCountNegative);
        out_aggs[i].has_up_to = true;
        out_aggs[i].up_to = uv;
      }
    } else {
      const femu_json_val_t *jop_obj = jsum != NULL ? jsum : javg;
      if (jop_obj->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jf = femu_json_object_get(jop_obj, femu_slice_from_cstr("field"));
      if (jf == NULL || jf->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jfp = femu_json_object_get(jf, femu_slice_from_cstr("fieldPath"));
      if (jfp == NULL || jfp->kind != FEMU_JSON_STRING || jfp->u.str_val.len == 0U) return false;
      out_aggs[i].op = jsum != NULL ? FEMU_AGG_SUM : FEMU_AGG_AVG;
      out_aggs[i].field_path = svc_arena_dup(arena, jfp->u.str_val);
    }
  }
  *out_agg_cnt = acnt;
  return true;
}

/* --- HTTP/1.1 Response Formatting Helpers --- */

static bool reply_json_err(femu_arena_t *arena,
                           uint16_t code,
                           const char *reason,
                           const char *status_str,
                           const char *msg,
                           uint16_t *out_status,
                           const char **out_reason,
                           const char **out_ct,
                           femu_slice_t *out_body) {
  *out_status = code;
  *out_reason = reason;
  *out_ct = "application/json";
  svc_buf_t b;
  sbuf_init(&b, arena, 192U);
  char hdr[96];
  int n = snprintf(hdr, sizeof(hdr), "{\"error\":{\"code\":%u,\"status\":\"%s\",\"message\":",
                   (unsigned)code, status_str);
  (void)sbuf_put(&b, hdr, (size_t)n);
  (void)sbuf_put_json_str(&b, femu_slice_from_cstr(msg));
  (void)sbuf_puts(&b, "}}");
  if (!sbuf_finish_arena(&b, out_body)) {
    *out_status = 500U;
    *out_reason = "Internal Server Error";
    *out_body = femu_slice_from_cstr(
        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\",\"message\":\"Out of memory\"}}");
  }
  return true;
}

/* The front end's refusal of a bearer value that is no JWT, as REST answers it (reference `production_status.rs`
 * `credentials_missing`): an `ErrorInfo` with no domain naming the service and the transcoded method. */
static bool reply_fs_credentials_missing(const char *rpc,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_ct,
                                         femu_slice_t *out_body) {
  svc_buf_t b;
  sbuf_init(&b, arena, 640U);
  (void)sbuf_puts(&b, "{\"error\":{\"code\":401,\"status\":\"UNAUTHENTICATED\",\"message\":");
  (void)sbuf_put_json_str(&b, femu_slice_from_cstr(kFsInvalidCredentials));
  (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":"
                      "\"CREDENTIALS_MISSING\",\"metadata\":{\"method\":\"google.firestore.v1.Firestore.");
  (void)sbuf_puts(&b, rpc);
  (void)sbuf_puts(&b, "\",\"service\":\"firestore.googleapis.com\"}}]}}");
  *out_status = 401U;
  *out_reason = "Unauthorized";
  *out_ct = "application/json";
  if (!sbuf_finish_arena(&b, out_body)) {
    return reply_json_err(arena, 500U, "Internal Server Error", "INTERNAL", "Out of memory", out_status, out_reason, out_ct,
                          out_body);
  }
  return true;
}

/* `Document "<name>" not found.`: the reference's text for a get of a missing document
 * (`local.rs` encode_get_document), over gRPC and REST. `doc_name` has passed the document-name
 * check, so it holds no control character. NUL-terminated in `arena`; the plain text on OOM. */
static const char *fs_doc_not_found_msg(femu_arena_t *arena, femu_slice_t doc_name) {
  static const char kHead[] = "Document \"";
  static const char kTail[] = "\" not found.";
  size_t total = (sizeof(kHead) - 1U) + doc_name.len + sizeof(kTail);
  char *msg = (char *)femu_arena_alloc(arena, total);
  if (msg == NULL) return "Document not found";
  memcpy(msg, kHead, sizeof(kHead) - 1U);
  if (doc_name.len > 0U) memcpy(msg + (sizeof(kHead) - 1U), doc_name.ptr, doc_name.len);
  memcpy(msg + (sizeof(kHead) - 1U) + doc_name.len, kTail, sizeof(kTail));
  return msg;
}

/* Detail recorded for this request and error. Unforwarded decode detail is only used in the strict profile. */
static const char *fs_err_text(const femu_services_t *svc, femu_svc_err_t err, const char *generic) {
  if (svc != NULL && svc->fs_err_detail != NULL && svc->fs_err_detail_code == err) return svc->fs_err_detail;
  if (svc != NULL && err == FEMU_SVC_ERR_INVALID_ARGUMENT && s_fs_map_detail) return s_fs_map_detail;
  if (svc != NULL && err == FEMU_SVC_ERR_INVALID_ARGUMENT && s_fs_decode_detail != NULL &&
      svc->profile.kind == FEMU_PROFILE_STRICT) {
    return s_fs_decode_detail;
  }
  return generic;
}

static bool reply_svc_err(const femu_services_t *svc,
                          femu_svc_err_t err,
                          femu_arena_t *arena,
                          uint16_t *out_status,
                          const char **out_reason,
                          const char **out_ct,
                          femu_slice_t *out_body) {
  switch (err) {
    case FEMU_SVC_ERR_NOT_FOUND:
      return reply_json_err(arena, 404U, "Not Found", "NOT_FOUND", fs_err_text(svc, err, "Document not found"),
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_ALREADY_EXISTS:
      return reply_json_err(arena, 409U, "Conflict", "ALREADY_EXISTS", fs_err_text(svc, err, "Document already exists"),
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_ABORTED:
      return reply_json_err(arena, 409U, "Conflict", "ABORTED",
                            fs_err_text(svc, err, "Transaction was aborted due to a concurrent modification or expiry."),
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_CONTENTION:
      return reply_json_err(arena, 409U, "Conflict", "ABORTED", FS_TX_TOO_MUCH_CONTENTION,
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_DEADLOCK:
      return reply_json_err(arena, 409U, "Conflict", "ABORTED", FS_TX_CROSS_TRANSACTION_CONTENTION,
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_RESOURCE_EXHAUSTED:
      return reply_json_err(arena, 429U, "Too Many Requests", "RESOURCE_EXHAUSTED",
                            "Resource exhausted",
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_UNIMPLEMENTED:
      return reply_json_err(arena, 501U, "Not Implemented", "UNIMPLEMENTED",
                            "Operation is not implemented",
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_FAILED_PRECONDITION:
      return reply_json_err(arena, 400U, "Bad Request", "FAILED_PRECONDITION",
                            fs_err_text(svc, err, "Precondition failed"), out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_PERMISSION_DENIED:
      return reply_json_err(arena, 403U, "Forbidden", "PERMISSION_DENIED",
                            fs_err_text(svc, err, "Missing or insufficient permissions."),
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_UNAUTHENTICATED:
      return reply_json_err(arena, 401U, "Unauthorized", "UNAUTHENTICATED", fs_err_text(svc, err, "Unauthenticated"),
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_INVALID_ARGUMENT: {
      const char *message = fs_err_text(svc, err, NULL);
      if (svc && s_fs_refused_name.ptr && (!message || message == s_fs_decode_detail)) {
        message = fs_doc_name_refusal(arena, s_fs_refused_name, true);
      }
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", message ? message : "Invalid argument",
                            out_status, out_reason, out_ct, out_body);
    }
    default:
      return reply_json_err(arena, 500U, "Internal Server Error", "INTERNAL", "Internal error",
                            out_status, out_reason, out_ct, out_body);
  }
}

bool femu_services_reply_json_err(femu_arena_t *arena,
                                  uint16_t code,
                                  const char *reason,
                                  const char *status_str,
                                  const char *msg,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_ct,
                                  femu_slice_t *out_body) {
  return reply_json_err(arena, code, reason, status_str, msg, out_status, out_reason, out_ct, out_body);
}

bool femu_services_reply_svc_err(femu_svc_err_t err,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_ct,
                                 femu_slice_t *out_body) {
  return reply_svc_err(NULL, err, arena, out_status, out_reason, out_ct, out_body);
}

bool femu_services_eval_storage_rules(femu_services_t *svc,
                                      const femu_cel_ruleset_t *st_rules,
                                      femu_slice_t default_project_id,
                                      femu_cel_method_t method,
                                      const femu_slice_t *path_segs,
                                      size_t path_seg_count,
                                      bool abstract_path,
                                      const femu_cel_auth_t *auth,
                                      femu_i128_t now,
                                      bool has_existing_res,
                                      const femu_cel_val_t *existing_res,
                                      bool include_req_res,
                                      bool has_req_res,
                                      const femu_cel_val_t *req_res,
                                      femu_arena_t *arena,
                                      bool *out_allowed) {
  if (st_rules == NULL) {
    *out_allowed = svc->storage_targets == NULL;
    return true;
  }
  svc_rules_lookup_ctx_t lctx = {svc, default_project_id, NULL, NULL, NULL};
  femu_cel_eval_req_t ereq;
  memset(&ereq, 0, sizeof(ereq));
  ereq.service = FEMU_CEL_SERVICE_STORAGE;
  ereq.method = method;
  ereq.path_segs = path_segs;
  ereq.path_seg_count = path_seg_count;
  ereq.request_time = now;
  if (auth != NULL) ereq.auth = *auth;
  ereq.has_existing_resource = has_existing_res;
  ereq.existing_resource = existing_res;
  ereq.include_request_resource = include_req_res;
  ereq.has_request_resource = has_req_res;
  ereq.request_resource = req_res;
  ereq.abstract_path = abstract_path;
  ereq.max_doc_reads = FEMU_CEL_DOC_READS_STORAGE;
  ereq.doc_lookup = svc_doc_lookup_cb;
  ereq.doc_lookup_ctx = &lctx;

  femu_cel_eval_res_t eres;
  if (femu_cel_evaluate(st_rules, &ereq, arena, &eres) != FEMU_CEL_OK) {
    *out_allowed = false;
    return false;
  }
  *out_allowed = (eres.decision == FEMU_CEL_DECISION_ALLOW);
  return true;
}

/* --- HTTP/1.1 Auth, Storage, Security Rules, & Firestore v1 Dispatcher --- */

static bool fs_handle_put_rules(femu_services_t *svc,
                                femu_slice_t database,
                                bool firestore_route,
                                femu_slice_t body,
                                femu_arena_t *arena,
                                uint16_t *out_status,
                                const char **out_reason,
                                const char **out_content_type,
                                femu_slice_t *out_body) {
  femu_slice_t rsrc = body;
  bool official_envelope = false;
  femu_json_val_t jr;
  if (femu_json_parse(body, arena, &jr) == FEMU_JSON_OK && jr.kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jsrc = femu_json_object_get(&jr, femu_slice_from_cstr("source"));
    if (jsrc != NULL && jsrc->kind == FEMU_JSON_STRING) {
      rsrc = jsrc->u.str_val;
    } else {
      const femu_json_val_t *jrules = femu_json_object_get(&jr, femu_slice_from_cstr("rules"));
      if (jrules != NULL && jrules->kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jfiles = femu_json_object_get(jrules, femu_slice_from_cstr("files"));
        if (jfiles == NULL || jfiles->kind != FEMU_JSON_ARRAY || jfiles->u.array_val.count != 1U ||
            jfiles->u.array_val.items[0].kind != FEMU_JSON_OBJECT) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                                "rules.files must contain exactly one rules file",
                                out_status, out_reason, out_content_type, out_body);
        }
        const femu_json_val_t *jc =
            femu_json_object_get(&jfiles->u.array_val.items[0], femu_slice_from_cstr("content"));
        if (jc == NULL || jc->kind != FEMU_JSON_STRING) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                                "rules.files[0].content must be a string",
                                out_status, out_reason, out_content_type, out_body);
        }
        rsrc = jc->u.str_val;
        official_envelope = true;
      }
    }
  }
  uint32_t ln = 1U, cl = 1U;
  femu_cel_diagnostic_t diagnostic = FEMU_CEL_DIAGNOSTIC_NONE;
  femu_cel_err_t cerr = fs_load_database_rules(svc, database, rsrc, false, &ln, &cl, &diagnostic);
  if (cerr == FEMU_CEL_ERR_OOM && !femu_slice_eq(database, femu_slice_from_cstr("(default)"))) {
    return reply_json_err(arena, 429U, "Too Many Requests", "RESOURCE_EXHAUSTED",
                          "femu_cli holds no more rulesets of named databases", out_status, out_reason,
                          out_content_type, out_body);
  }
  if (cerr != FEMU_CEL_OK) {
    const char *message = "Failed to compile security rules";
    char positioned[96];
    if (firestore_route && official_envelope && diagnostic == FEMU_CEL_DIAGNOSTIC_SEMICOLON_AS_EXPRESSION) {
      (void)snprintf(positioned, sizeof(positioned), "Error compiling rules:\nL%" PRIu32 ":%" PRIu32
                     " expected expression, found `;`", ln, cl);
      message = positioned;
    }
    return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", message,
                          out_status, out_reason, out_content_type, out_body);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr("{\"status\":\"ok\"}");
  return true;
}

bool femu_services_handle_put_rules(femu_services_t *svc,
                                    femu_slice_t body,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  return fs_handle_put_rules(svc, femu_slice_from_cstr("(default)"), false, body, arena, out_status,
                             out_reason, out_content_type, out_body);
}

bool femu_services_handle_put_database_rules(femu_services_t *svc,
                                             femu_slice_t database,
                                             femu_slice_t body,
                                             femu_arena_t *arena,
                                             uint16_t *out_status,
                                             const char **out_reason,
                                             const char **out_content_type,
                                             femu_slice_t *out_body) {
  return fs_handle_put_rules(svc, database, true, body, arena, out_status, out_reason, out_content_type, out_body);
}

typedef enum {
  FEMU_FT_SERVER_VALUE_UNSPECIFIED = 0,
  FEMU_FT_REQUEST_TIME = 1,
  FEMU_FT_INCREMENT = 2,
  FEMU_FT_MAXIMUM = 3,
  FEMU_FT_MINIMUM = 4,
  FEMU_FT_APPEND_MISSING = 5,
  FEMU_FT_REMOVE_ALL = 6
} femu_ft_kind_t;

typedef struct {
  femu_slice_t field_path;
  femu_ft_kind_t kind;
  femu_value_t operand;
} femu_field_transform_t;

/* Canonical `IndexValue` equality (`store.rs:7498-7529`):
 * `Int(1) == Double(1.0)`, `0 == +0.0 == -0.0`, and `Double(NaN) == Double(NaN)`! */
static bool fs_values_canonical_eq(const femu_value_t *a,
                                   const femu_value_t *b,
                                   femu_arena_t *arena,
                                   bool *io_oom) {
  femu_slice_t ka, kb;
  femu_codec_err_t ea = femu_encode_order_key(a, arena, &ka);
  if (ea != FEMU_CODEC_OK) {
    if (ea == FEMU_CODEC_ERR_OOM && io_oom != NULL) *io_oom = true;
    return false;
  }
  femu_codec_err_t eb = femu_encode_order_key(b, arena, &kb);
  if (eb != FEMU_CODEC_OK) {
    if (eb == FEMU_CODEC_ERR_OOM && io_oom != NULL) *io_oom = true;
    return false;
  }
  return femu_slice_eq(ka, kb);
}

enum { FEMU_FS_MAX_FIELD_TRANSFORMS = 500U };

static bool apply_field_transforms_ast(const femu_field_transform_t *tfs,
                                       size_t cnt,
                                       femu_timestamp_t commit_ts,
                                       femu_value_t *io_merged,
                                       femu_arena_t *arena,
                                       femu_value_t **out_results,
                                       size_t *out_result_count,
                                       bool *out_oom,
                                       const char **out_problem) {
  if (out_oom != NULL) *out_oom = false;
  if (out_results != NULL) *out_results = NULL;
  if (out_result_count != NULL) *out_result_count = 0U;
  if (cnt == 0U) return true;
  if (cnt > FEMU_FS_MAX_FIELD_TRANSFORMS) return false;

  femu_value_t *results = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
  if (results == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  for (size_t t = 0U; t < cnt; t++) {
    const femu_field_transform_t *tf = &tfs[t];
    femu_slice_t segs[32];
    size_t scnt = split_field_path(tf->field_path, segs);
    if (scnt == 0U) return false;
    for (size_t s = 0U; s < scnt; s++) {
      if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) return false;
    }

    const femu_value_t *old_v = lookup_field_path(io_merged, tf->field_path);
    memset(&results[t], 0, sizeof(results[t]));

    if (tf->kind == FEMU_FT_REQUEST_TIME) {
      femu_value_t tv = {.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = commit_ts};
      if (!map_set_path(io_merged, segs, scnt, &tv, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      results[t] = tv;
    } else if (tf->kind == FEMU_FT_INCREMENT) {
      const femu_value_t *inc_v = &tf->operand;
      if (inc_v->kind != FEMU_VAL_INT64 && inc_v->kind != FEMU_VAL_DOUBLE) {
        *out_problem = "Input must be a number.";
        return false;
      }
      femu_value_t res_v = *inc_v;
      if (old_v != NULL && old_v->kind == FEMU_VAL_INT64 && inc_v->kind == FEMU_VAL_INT64) {
        res_v.kind = FEMU_VAL_INT64;
        res_v.u.int64_val = saturating_add_i64(old_v->u.int64_val, inc_v->u.int64_val);
      } else if (old_v != NULL &&
                 (old_v->kind == FEMU_VAL_INT64 || old_v->kind == FEMU_VAL_DOUBLE) &&
                 (inc_v->kind == FEMU_VAL_INT64 || inc_v->kind == FEMU_VAL_DOUBLE)) {
        double a = old_v->kind == FEMU_VAL_INT64 ? (double)old_v->u.int64_val : old_v->u.double_val;
        double b = inc_v->kind == FEMU_VAL_INT64 ? (double)inc_v->u.int64_val : inc_v->u.double_val;
        res_v.kind = FEMU_VAL_DOUBLE;
        res_v.u.double_val = a + b;
      }
      if (!map_set_path(io_merged, segs, scnt, &res_v, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      results[t] = res_v;
    } else if (tf->kind == FEMU_FT_MAXIMUM || tf->kind == FEMU_FT_MINIMUM) {
      const femu_value_t *op_v = &tf->operand;
      if (op_v->kind != FEMU_VAL_INT64 && op_v->kind != FEMU_VAL_DOUBLE) {
        *out_problem = "maximum / minimum operand must be numeric";
        return false;
      }
      femu_value_t res_v = *op_v;
      bool old_is_num =
          (old_v != NULL && (old_v->kind == FEMU_VAL_INT64 || old_v->kind == FEMU_VAL_DOUBLE));
      if (old_is_num) {
        if (fs_val_is_nan(old_v)) {
          res_v = *old_v;
        } else if (fs_val_is_nan(op_v)) {
          res_v = *op_v; /* `NaN` operand poisons existing numeric value (`store.rs:7436, 7449`) */
        } else {
          bool cmp_oom = false;
          int c = fs_cmp_values_checked(old_v, op_v, arena, &cmp_oom);
          if (cmp_oom) {
            if (out_oom != NULL) *out_oom = true;
            return false;
          }
          uint8_t cmp_tag = c < 0 ? 0U : (c == 0 ? 1U : 2U);
          bool take_op =
              FemuTxAggSpec_tx_extremum_take_operand(tf->kind == FEMU_FT_MAXIMUM, cmp_tag);
          res_v = take_op ? *op_v : *old_v;
        }
      }
      if (!map_set_path(io_merged, segs, scnt, &res_v, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      results[t] = res_v;
    } else if (tf->kind == FEMU_FT_APPEND_MISSING || tf->kind == FEMU_FT_REMOVE_ALL) {
      if (tf->operand.kind != FEMU_VAL_ARRAY) return false;
      const femu_value_t *base_items =
          (old_v != NULL && old_v->kind == FEMU_VAL_ARRAY) ? old_v->u.array_val.items : NULL;
      size_t base_cnt =
          (old_v != NULL && old_v->kind == FEMU_VAL_ARRAY) ? old_v->u.array_val.count : 0U;
      const femu_value_t *op_items = tf->operand.u.array_val.items;
      size_t op_cnt = tf->operand.u.array_val.count;

      size_t max_out = (tf->kind == FEMU_FT_APPEND_MISSING) ? (base_cnt + op_cnt) : base_cnt;
      femu_value_t *out_items = NULL;
      if (max_out > 0U) {
        out_items = (femu_value_t *)femu_arena_alloc(arena, max_out * sizeof(femu_value_t));
        if (out_items == NULL) {
          if (out_oom != NULL) *out_oom = true;
          return false;
        }
      }
      size_t out_cnt = 0U;

      if (tf->kind == FEMU_FT_APPEND_MISSING) {
        for (size_t i = 0U; i < base_cnt; i++) {
          out_items[out_cnt++] = base_items[i];
        }
        for (size_t j = 0U; j < op_cnt; j++) {
          bool present = false;
          for (size_t i = 0U; i < out_cnt; i++) {
            bool eq_oom = false;
            bool eq = fs_values_canonical_eq(&out_items[i], &op_items[j], arena, &eq_oom);
            if (eq_oom) {
              if (out_oom != NULL) *out_oom = true;
              return false;
            }
            if (eq) {
              present = true;
              break;
            }
          }
          if (!present) {
            out_items[out_cnt++] = op_items[j];
          }
        }
      } else {
        for (size_t i = 0U; i < base_cnt; i++) {
          bool remove_it = false;
          for (size_t j = 0U; j < op_cnt; j++) {
            bool eq_oom = false;
            bool eq = fs_values_canonical_eq(&base_items[i], &op_items[j], arena, &eq_oom);
            if (eq_oom) {
              if (out_oom != NULL) *out_oom = true;
              return false;
            }
            if (eq) {
              remove_it = true;
              break;
            }
          }
          if (!remove_it) {
            out_items[out_cnt++] = base_items[i];
          }
        }
      }

      femu_value_t arr_v;
      memset(&arr_v, 0, sizeof(arr_v));
      arr_v.kind = FEMU_VAL_ARRAY;
      arr_v.u.array_val.items = out_cnt > 0U ? out_items : NULL;
      arr_v.u.array_val.count = out_cnt;
      if (!map_set_path(io_merged, segs, scnt, &arr_v, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      /* `write.proto:154,166` / `store.rs:7471`: array transforms ALWAYS return `Value::Null`! */
      results[t].kind = FEMU_VAL_NULL;
    } else {
      return false;
    }
  }

  if (out_results != NULL) *out_results = results;
  if (out_result_count != NULL) *out_result_count = cnt;
  return true;
}

static bool parse_json_array_value_payload(const femu_json_val_t *jav,
                                           femu_arena_t *arena,
                                           femu_value_t *out_arr,
                                           bool *io_oom) {
  if (jav == NULL || jav->kind != FEMU_JSON_OBJECT) return false;
  memset(out_arr, 0, sizeof(*out_arr));
  out_arr->kind = FEMU_VAL_ARRAY;
  const femu_json_val_t *jvals = femu_json_object_get(jav, femu_slice_from_cstr("values"));
  if (jvals == NULL) return true;
  if (jvals->kind != FEMU_JSON_ARRAY) return false;
  size_t cnt = jvals->u.array_val.count;
  if (cnt == 0U) return true;
  femu_value_t *items = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
  if (items == NULL) {
    if (io_oom != NULL) *io_oom = true;
    return false;
  }
  for (size_t i = 0U; i < cnt; i++) {
    if (!fs_json_to_value_ex(&jvals->u.array_val.items[i], arena, &items[i], io_oom)) {
      return false;
    }
  }
  out_arr->u.array_val.items = items;
  out_arr->u.array_val.count = cnt;
  return true;
}

static bool parse_doc_fields_object(const femu_json_val_t *root,
                                    femu_arena_t *arena,
                                    femu_value_t *out_fields_map,
                                    bool *out_is_legacy_raw,
                                    bool *out_oom,
                                    bool validate_root_names,
                                    const char **create_problem) {
  memset(out_fields_map, 0, sizeof(*out_fields_map));
  out_fields_map->kind = FEMU_VAL_MAP;
  const femu_json_val_t *jf = femu_json_object_get(root, femu_slice_from_cstr("fields"));
  if (jf != NULL) {
    if (jf->kind != FEMU_JSON_OBJECT) return false;
    size_t cnt = jf->u.object_val.count;
    if (cnt == 0U) return true;
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
    femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
    if (ents == NULL || vs == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    for (size_t i = 0U; i < cnt; i++) {
      femu_slice_t k = jf->u.object_val.members[i].key;
      if ((validate_root_names && femu_firestore_validate_field_name(k, false) != FEMU_PATH_OK) ||
          !fs_json_to_value_ex(jf->u.object_val.members[i].value, arena, &vs[i], out_oom)) {
        if (create_problem && !*out_oom)
          *create_problem = fs_document_value_problem(jf, NULL, arena, out_oom, NULL);
        return false;
      }
      ents[i].key = svc_arena_dup(arena, k);
      if (ents[i].key.ptr == NULL) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      ents[i].value = &vs[i];
    }
    out_fields_map->u.map_val.entries = ents;
    out_fields_map->u.map_val.count = cnt;
    return true;
  }
  if (root->u.object_val.count == 0U) return true;
  /* Support empty/name-only `Document` OR legacy M3 `PUT` flat JSON */
  if (root->u.object_val.count == 1U &&
      femu_json_object_get(root, femu_slice_from_cstr("name")) != NULL) {
    return true;
  }
  if (out_is_legacy_raw != NULL) *out_is_legacy_raw = true;
  return plain_json_to_fs_value_ex(root, arena, out_fields_map, out_oom);
}

static bool parse_doc_fields_body_ex(femu_slice_t body,
                                     femu_arena_t *arena,
                                     femu_value_t *out_fields_map,
                                     bool *out_is_legacy_raw,
                                     bool *out_oom,
                                     const char **create_problem) {
  if (out_oom != NULL) *out_oom = false;
  if (out_is_legacy_raw != NULL) *out_is_legacy_raw = false;
  if (body.len == 0U) {
    *out_fields_map = (femu_value_t){.kind = FEMU_VAL_MAP};
    return true;
  }

  femu_json_val_t jroot;
  femu_json_err_t jerr = femu_json_parse(body, arena, &jroot);
  if (jerr != FEMU_JSON_OK || jroot.kind != FEMU_JSON_OBJECT) {
    if (jerr == FEMU_JSON_ERR_OOM && out_oom != NULL) *out_oom = true;
    return false;
  }
  return parse_doc_fields_object(&jroot, arena, out_fields_map, out_is_legacy_raw, out_oom, true, create_problem);
}

static bool parse_doc_fields_body(femu_slice_t body,
                                  femu_arena_t *arena,
                                  femu_value_t *out_fields_map,
                                  bool *out_is_legacy_raw) {
  return parse_doc_fields_body_ex(body, arena, out_fields_map, out_is_legacy_raw, NULL, NULL);
}

typedef struct {
  const femu_slice_t *keys;
  const femu_slice_t *vals;
  size_t count;
} fs_query_parameters_t;

static bool extract_query_mask_entries(const fs_query_parameters_t *qp,
                                       const char *mask_key,
                                       const char *mask_alias,
                                       femu_arena_t *arena,
                                       femu_fs_mask_t *out_mask,
                                       femu_fs_precond_t *out_precond) {
  memset(out_mask, 0, sizeof(*out_mask));
  memset(out_precond, 0, sizeof(*out_precond));
  femu_slice_t small_paths[32];
  femu_slice_t *paths = small_paths;
  if (qp->count > sizeof(small_paths) / sizeof(small_paths[0])) {
    paths = femu_arena_calloc(arena, qp->count, sizeof(*paths));
    if (paths == NULL) return false;
  }
  size_t mcnt = 0U;
  for (size_t i = 0U; i < qp->count; i++) {
    if (femu_slice_eq(qp->keys[i], femu_slice_from_cstr(mask_key))) {
      paths[mcnt++] = qp->vals[i];
    } else if (femu_slice_eq(qp->keys[i], femu_slice_from_cstr("currentDocument.exists"))) {
      if (out_precond->has_update_time) return false;
      if (femu_slice_eq(qp->vals[i], femu_slice_from_cstr("true"))) {
        out_precond->exists = true;
      } else if (femu_slice_eq(qp->vals[i], femu_slice_from_cstr("false"))) {
        out_precond->exists = false;
      } else {
        return false;
      }
      out_precond->has_exists = true;
    } else if (femu_slice_eq(qp->keys[i], femu_slice_from_cstr("currentDocument.updateTime"))) {
      if (out_precond->has_exists) return false;
      femu_i128_t inst;
      if (femu_parse_rfc3339(qp->vals[i], &inst, NULL) != FEMU_CLOCK_OK) return false;
      out_precond->has_update_time = true;
      out_precond->update_time = i128_to_ts(inst);
    }
  }
  /* ListDocuments' strict alias is a separate repeated group, following the canonical group. */
  if (mask_alias != NULL) {
    femu_slice_t alias = femu_slice_from_cstr(mask_alias);
    for (size_t i = 0U; i < qp->count; i++) {
      if (femu_slice_eq(qp->keys[i], alias)) paths[mcnt++] = qp->vals[i];
    }
  }
  if (mcnt > 0U && paths == small_paths) {
    paths = femu_arena_alloc(arena, mcnt * sizeof(*paths));
    if (paths == NULL) return false;
    memcpy(paths, small_paths, mcnt * sizeof(*paths));
  }
  if (mcnt > 0U) out_mask->field_paths = paths;
  out_mask->count = mcnt;
  return true;
}

static bool extract_query_masks_and_precond(const femu_qparams_t *qp, const char *mask_key, femu_arena_t *arena,
                                            femu_fs_mask_t *out_mask, femu_fs_precond_t *out_precond) {
  const fs_query_parameters_t params = {qp->keys, qp->vals, qp->count};
  return extract_query_mask_entries(&params, mask_key, NULL, arena, out_mask, out_precond);
}

static const char kFsPayloadInvalid[] = "Payload isn't valid for request.";

static const femu_json_val_t *fs_json_nonnull_field(const femu_json_val_t *obj, const char *key) {
  const femu_json_val_t *field = femu_json_object_get(obj, femu_slice_from_cstr(key));
  return field != NULL && field->kind != FEMU_JSON_NULL ? field : NULL;
}

static bool fs_json_keys_within(const femu_json_val_t *obj, const char *const *allowed, size_t allowed_cnt);

static bool parse_json_precond(const femu_json_val_t *jcd, femu_fs_precond_t *out_pc, const char **out_problem) {
  static const char *const keys[] = {"exists", "updateTime"};
  if (jcd->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(jcd, keys, sizeof(keys) / sizeof(keys[0]))) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  const femu_json_val_t *exists = fs_json_nonnull_field(jcd, "exists");
  const femu_json_val_t *update_time = fs_json_nonnull_field(jcd, "updateTime");
  if (femu_fs_rest_oneof_count(exists != NULL, update_time != NULL, false, false, false, false) > 1U) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  if (exists != NULL) {
    if (exists->kind != FEMU_JSON_BOOL) {
      *out_problem = "currentDocument.exists must be a boolean";
      return false;
    }
    out_pc->has_exists = true;
    out_pc->exists = exists->u.bool_val;
  } else if (update_time != NULL) {
    femu_i128_t ui;
    if (update_time->kind != FEMU_JSON_STRING ||
        femu_parse_rfc3339(update_time->u.str_val, &ui, NULL) != FEMU_CLOCK_OK) return false;
    out_pc->has_update_time = true;
    out_pc->update_time = i128_to_ts(ui);
  }
  return true;
}

static bool reply_svc_err_stream(const femu_services_t *svc,
                                 femu_svc_err_t err,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_ct,
                                 femu_slice_t *out_body) {
  femu_slice_t inner = femu_slice_from_cstr("");
  (void)reply_svc_err(svc, err, arena, out_status, out_reason, out_ct, &inner);
  uint8_t *wrapped = (uint8_t *)femu_arena_alloc(arena, inner.len + 3U);
  if (wrapped == NULL) {
    *out_status = 500U;
    *out_reason = "Internal Server Error";
    *out_ct = "application/json";
    *out_body = femu_slice_from_cstr(
        "[{\"error\":{\"code\":500,\"status\":\"INTERNAL\",\"message\":\"Out of memory\"}}]");
    return true;
  }
  wrapped[0] = '[';
  if (inner.len > 0U) memcpy(wrapped + 1U, inner.ptr, inner.len);
  wrapped[1U + inner.len] = ']';
  wrapped[2U + inner.len] = '\0';
  *out_body = femu_slice_from_bytes(wrapped, inner.len + 2U);
  return true;
}

/* --- MVCC Transaction Manager & Shared Atomic Write Batch Engine --- */

static femu_i128_t fs_timeline_now(const femu_fs_timeline_t *item, femu_i128_t now) {
  if (item != NULL && item->has_commit && femu_i128_cmp(item->commit_ns, now) > 0) return item->commit_ns;
  return now;
}

static femu_i128_t eff_firestore_now(const femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_i128_t now) {
  return fs_timeline_now(fs_timeline_lookup(svc, proj, db), now);
}

static femu_svc_err_t observe_firestore_read_ns(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                               femu_i128_t now, femu_i128_t *out) {
  femu_fs_timeline_t *item = fs_timeline_get(svc, proj, db);
  if (item == NULL) return FEMU_SVC_ERR_OOM;
  *out = fs_timeline_now(item, now);
  if (!item->has_read || femu_i128_cmp(*out, item->read_ns) > 0) {
    item->read_ns = *out;
    item->has_read = true;
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t lookup_read_time_snapshot(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                                femu_i128_t req_read_ns, const femu_cow_btree_t **out_tree,
                                                femu_i128_t *out_commit_ns) {
  const femu_fs_timeline_t *item = fs_timeline_lookup(svc, proj, db);
  if (item == NULL || !item->has_commit) {
    *out_tree = svc->firestore_store;
    if (out_commit_ns != NULL) *out_commit_ns = femu_i128_from_i64(0);
    return FEMU_SVC_OK;
  }
  if (femu_i128_cmp(req_read_ns, item->commit_ns) >= 0) {
    *out_tree = svc->firestore_store;
    if (out_commit_ns != NULL) *out_commit_ns = item->commit_ns;
    return FEMU_SVC_OK;
  }
  const femu_tx_history_entry_t *best = NULL;
  if (item->history != NULL) {
    for (size_t i = 0U; i < FEMU_TX_HISTORY_SLOTS; i++) {
      const femu_tx_history_entry_t *entry = &item->history[i];
      if (entry->valid && femu_i128_cmp(entry->commit_ns, req_read_ns) <= 0 &&
          (best == NULL || femu_i128_cmp(entry->commit_ns, best->commit_ns) > 0)) {
        best = entry;
      }
    }
  }
  if (best == NULL) {
    svc->fs_err_detail = "The requested 'read_time' is no longer retained by this database.";
    svc->fs_err_detail_code = FEMU_SVC_ERR_FAILED_PRECONDITION;
    return FEMU_SVC_ERR_FAILED_PRECONDITION;
  }
  *out_tree = &best->tree;
  if (out_commit_ns != NULL) *out_commit_ns = best->commit_ns;
  return FEMU_SVC_OK;
}

static femu_svc_err_t lookup_read_time_tree(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                           femu_i128_t req_read_ns, const femu_cow_btree_t **out_tree) {
  return lookup_read_time_snapshot(svc, proj, db, req_read_ns, out_tree, NULL);
}

/* The REST and gRPC selectors share the precision, creation and retention limits. */
static femu_svc_err_t fs_check_read_time(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                          femu_timestamp_t stamp, femu_i128_t now, femu_i128_t *out_ns) {
  switch (femu_grpc_read_nanos_class(stamp.nanos)) {
    case 1U: return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "read_time: nanos out of range");
    case 2U: return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "timestamp cannot have more than microseconds precision");
    default: break;
  }
  femu_i128_t at = femu_i128_from_sec_nanos(stamp.seconds, stamp.nanos);
  if (femu_i128_cmp(at, eff_firestore_now(svc, proj, db, now)) > 0) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The requested 'read_time' cannot be in the future.");
  }
  if (svc->has_grpc_fs_created_ns || svc->has_fs_created_ns) {
    femu_i128_t created = svc->has_grpc_fs_created_ns ? svc->grpc_fs_created_ns : svc->fs_created_ns;
    if (femu_i128_cmp(at, created) < 0) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The requested 'read_time' cannot be before database creation time.");
    }
  }
  femu_i128_t oldest;
  if (femu_i128_checked_sub(now, femu_i128_from_sec_nanos(3600, 0U), &oldest) && femu_i128_cmp(at, oldest) < 0) {
    return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, "The requested 'read_time' is too old.");
  }
  *out_ns = at;
  return FEMU_SVC_OK;
}

static femu_svc_err_t resolve_timestamp_read_time(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                             femu_timestamp_t stamp, femu_i128_t now, femu_i128_t *out_ns,
                                             const femu_cow_btree_t **out_tree) {
  femu_svc_err_t error = fs_check_read_time(svc, proj, db, stamp, now, out_ns);
  if (error != FEMU_SVC_OK) return error;
  return lookup_read_time_tree(svc, proj, db, *out_ns, out_tree);
}

static femu_svc_err_t resolve_read_time_tree(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                             femu_i128_t req_read_ns, femu_i128_t now,
                                             const femu_cow_btree_t **out_tree) {
  femu_i128_t at;
  return resolve_timestamp_read_time(svc, proj, db, i128_to_ts(req_read_ns), now, &at, out_tree);
}

static uint64_t tx_compute_db_hash64(femu_slice_t proj, femu_slice_t db) {
  uint8_t hdr[8];
  uint32_t pl = (uint32_t)proj.len;
  uint32_t dl = (uint32_t)db.len;
  hdr[0] = (uint8_t)(pl >> 24U);
  hdr[1] = (uint8_t)(pl >> 16U);
  hdr[2] = (uint8_t)(pl >> 8U);
  hdr[3] = (uint8_t)pl;
  hdr[4] = (uint8_t)(dl >> 24U);
  hdr[5] = (uint8_t)(dl >> 16U);
  hdr[6] = (uint8_t)(dl >> 8U);
  hdr[7] = (uint8_t)dl;
  size_t tot = 8U + proj.len + db.len;
  uint8_t stack_buf[256];
  uint8_t *buf = tot <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(tot);
  if (buf == NULL) return 0ULL;
  memcpy(buf, hdr, 8U);
  if (proj.len > 0U) memcpy(buf + 8U, proj.ptr, proj.len);
  if (db.len > 0U) memcpy(buf + 8U + proj.len, db.ptr, db.len);
  uint8_t dig[32];
  femu_sha256(femu_slice_from_bytes(buf, tot), dig);
  if (buf != stack_buf) free(buf);
  return femu_tx_unpack_u64_be(dig);
}

static uint64_t tx_project_hash(femu_slice_t project) {
  uint8_t digest[32];
  femu_sha256(project, digest);
  return femu_tx_unpack_u64_be(digest);
}

static void tx_mint_token(const femu_services_t *svc,
                          uint64_t generation,
                          uint64_t tx_id,
                          uint64_t db_hash64,
                          uint8_t out_tok[FEMU_TX_TOKEN_BYTES]) {
  femu_tx_pack_u64_be(out_tok, tx_id);
  femu_tx_pack_u64_be(out_tok + 8U, db_hash64);
  femu_tx_pack_u64_be(out_tok + 16U, generation);
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(out_tok, 24U), mac);
  memcpy(out_tok + 24U, mac, 8U);
}

static femu_svc_err_t tx_verify_token_header(femu_services_t *svc,
                                             femu_slice_t proj,
                                             femu_slice_t db,
                                             femu_slice_t tok,
                                             uint64_t *out_tx_id,
                                             uint64_t *out_db_hash64) {
  if (tok.len != FEMU_TX_TOKEN_BYTES || tok.ptr == NULL) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
  }
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(tok.ptr, 24U), mac);
  if (!femu_ct_slice_eq(femu_slice_from_bytes(tok.ptr + 24U, 8U), femu_slice_from_bytes(mac, 8U))) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
  }
  uint64_t tx_id = femu_tx_unpack_u64_be(tok.ptr);
  uint64_t tok_dbh = femu_tx_unpack_u64_be(tok.ptr + 8U);
  uint64_t tok_inc = femu_tx_unpack_u64_be(tok.ptr + 16U);
  uint64_t exp_dbh = tx_compute_db_hash64(proj, db);
  if (tx_id == 0ULL || tok_dbh != exp_dbh) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (!femu_tx_incarnation_matches(tok_inc, fs_database_generation(svc, proj, db))) {
    return FEMU_SVC_ERR_ABORTED;
  }
  *out_tx_id = tx_id;
  if (out_db_hash64 != NULL) *out_db_hash64 = exp_dbh;
  return FEMU_SVC_OK;
}

/* GetDocument and ListDocuments verify a token before opening the database. An absent database
 * cannot supply a matching live transaction, so there is no transaction to touch on this path. */
static femu_svc_err_t tx_refuse_missing_database_read(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                                     femu_slice_t tok) {
  if (tok.len == 0U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "missing transaction");
  uint64_t tx_id;
  femu_svc_err_t err = tx_verify_token_header(svc, proj, db, tok, &tx_id, NULL);
  if (err == FEMU_SVC_ERR_INVALID_ARGUMENT) return fs_record_error(svc, err, "Invalid transaction.");
  return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
}

static femu_tx_entry_t *tx_find_slot(femu_services_t *svc, uint64_t tx_id) {
  for (size_t i = 0U; i < FEMU_MAX_ACTIVE_TX; i++) {
    if (svc->txs[i].state != FEMU_TX_SLOT_FREE && svc->txs[i].tx_id == tx_id) {
      return &svc->txs[i];
    }
  }
  return NULL;
}

static bool clone_value_to_arena(const femu_value_t *src, femu_arena_t *dst_arena, femu_value_t *out) {
  *out = *src;
  if (src->kind == FEMU_VAL_STRING || src->kind == FEMU_VAL_BYTES || src->kind == FEMU_VAL_REFERENCE) {
    out->u.slice_val = svc_arena_dup(dst_arena, src->u.slice_val);
    return src->u.slice_val.len == 0U || out->u.slice_val.ptr != NULL;
  }
  if (src->kind == FEMU_VAL_VECTOR) {
    size_t cnt = src->u.vector_val.count;
    if (cnt == 0U) return true;
    double *dims = (double *)femu_arena_alloc(dst_arena, cnt * sizeof(double));
    if (dims == NULL) return false;
    memcpy(dims, src->u.vector_val.dims, cnt * sizeof(double));
    out->u.vector_val.dims = dims;
    return true;
  }
  if (src->kind == FEMU_VAL_ARRAY) {
    size_t cnt = src->u.array_val.count;
    if (cnt == 0U) {
      out->u.array_val.items = NULL;
      return true;
    }
    femu_value_t *items = (femu_value_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_value_t));
    if (items == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      if (!clone_value_to_arena(&src->u.array_val.items[i], dst_arena, &items[i])) return false;
    }
    out->u.array_val.items = items;
    return true;
  }
  if (src->kind == FEMU_VAL_MAP) {
    size_t cnt = src->u.map_val.count;
    if (cnt == 0U) {
      out->u.map_val.entries = NULL;
      return true;
    }
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_map_entry_t));
    femu_value_t *vs = (femu_value_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_value_t));
    if (ents == NULL || vs == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      ents[i].key = svc_arena_dup(dst_arena, src->u.map_val.entries[i].key);
      if (src->u.map_val.entries[i].key.len > 0U && ents[i].key.ptr == NULL) return false;
      if (!clone_value_to_arena(src->u.map_val.entries[i].value, dst_arena, &vs[i])) return false;
      ents[i].value = &vs[i];
    }
    out->u.map_val.entries = ents;
    return true;
  }
  return true;
}

static bool clone_filter_to_arena(const femu_query_filter_t *src,
                                  femu_arena_t *dst_arena,
                                  femu_query_filter_t *out) {
  *out = *src;
  if (src->field_path.len > 0U) {
    out->field_path = svc_arena_dup(dst_arena, src->field_path);
    if (out->field_path.ptr == NULL) return false;
  }
  if (src->kind == FEMU_FILTER_FIELD) {
    if (!clone_value_to_arena(&src->value, dst_arena, &out->value)) return false;
  } else if (src->kind == FEMU_FILTER_AND || src->kind == FEMU_FILTER_OR) {
    if (src->sub_count > 0U) {
      femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(
          dst_arena, src->sub_count * sizeof(femu_query_filter_t));
      if (subs == NULL) return false;
      for (size_t i = 0U; i < src->sub_count; i++) {
        if (!clone_filter_to_arena(&src->subfilters[i], dst_arena, &subs[i])) return false;
      }
      out->subfilters = subs;
    } else {
      out->subfilters = NULL;
    }
  }
  return true;
}

static bool clone_structured_query_to_arena(const femu_structured_query_t *src,
                                            femu_arena_t *dst_arena,
                                            femu_structured_query_t *out) {
  memset(out, 0, sizeof(*out));
  if (src->parent_doc.len > 0U) {
    out->parent_doc = svc_arena_dup(dst_arena, src->parent_doc);
    if (out->parent_doc.ptr == NULL) return false;
  }
  if (src->collection_id.len > 0U) {
    out->collection_id = svc_arena_dup(dst_arena, src->collection_id);
    if (out->collection_id.ptr == NULL) return false;
  }
  out->all_descendants = src->all_descendants;
  if (src->where != NULL) {
    femu_query_filter_t *wf =
        (femu_query_filter_t *)femu_arena_alloc(dst_arena, sizeof(femu_query_filter_t));
    if (wf == NULL || !clone_filter_to_arena(src->where, dst_arena, wf)) return false;
    out->where = wf;
  }
  if (src->order_count > 0U) {
    femu_query_order_t *ords = (femu_query_order_t *)femu_arena_alloc(
        dst_arena, src->order_count * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
    for (size_t i = 0U; i < src->order_count; i++) {
      ords[i].descending = src->order_by[i].descending;
      ords[i].field_path = svc_arena_dup(dst_arena, src->order_by[i].field_path);
      if (src->order_by[i].field_path.len > 0U && ords[i].field_path.ptr == NULL) return false;
    }
    out->order_by = ords;
    out->order_count = src->order_count;
  }
  if (src->start_at.present) {
    out->start_at.present = true;
    out->start_at.before = src->start_at.before;
    out->start_at.value_count = src->start_at.value_count;
    if (src->start_at.value_count > 0U) {
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(
          dst_arena, src->start_at.value_count * sizeof(femu_value_t));
      if (vs == NULL) return false;
      for (size_t i = 0U; i < src->start_at.value_count; i++) {
        if (!clone_value_to_arena(&src->start_at.values[i], dst_arena, &vs[i])) return false;
      }
      out->start_at.values = vs;
    }
  }
  if (src->end_at.present) {
    out->end_at.present = true;
    out->end_at.before = src->end_at.before;
    out->end_at.value_count = src->end_at.value_count;
    if (src->end_at.value_count > 0U) {
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(
          dst_arena, src->end_at.value_count * sizeof(femu_value_t));
      if (vs == NULL) return false;
      for (size_t i = 0U; i < src->end_at.value_count; i++) {
        if (!clone_value_to_arena(&src->end_at.values[i], dst_arena, &vs[i])) return false;
      }
      out->end_at.values = vs;
    }
  }
  out->offset = src->offset;
  out->select_present = src->select_present;
  out->has_limit = src->has_limit;
  out->limit = src->limit;
  if (src->find_nearest.present) {
    out->find_nearest = src->find_nearest;
    out->find_nearest.vector_field = svc_arena_dup(dst_arena, src->find_nearest.vector_field);
    // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] svc_arena_dup gives NULL only when out of memory, so the length test matters only then
    if (src->find_nearest.vector_field.len > 0U && out->find_nearest.vector_field.ptr == NULL) {
      return false;
    }
    // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] the commit digest hashes the stored bytes of the documents selected; the distance field's name is not in it
    if (src->find_nearest.distance_result_field.len > 0U) {
      out->find_nearest.distance_result_field =
          svc_arena_dup(dst_arena, src->find_nearest.distance_result_field);
      if (out->find_nearest.distance_result_field.ptr == NULL) return false;
    }
    // tmt:ignore[comparison-boundary] a query vector is never empty here (validate_find_nearest_clause refuses it)
    if (src->find_nearest.query_dim_count > 0U) {
      double *qd = (double *)femu_arena_alloc(
          dst_arena, src->find_nearest.query_dim_count * sizeof(double));
      if (qd == NULL) return false;
      memcpy(qd, src->find_nearest.query_dims, src->find_nearest.query_dim_count * sizeof(double));
      out->find_nearest.query_dims = qd;
    }
  }
  return true;
}

static femu_svc_err_t compute_query_tree_digest(femu_services_t *svc,
                                                femu_slice_t proj,
                                                femu_slice_t db,
                                                const femu_structured_query_t *sq,
                                                const femu_slice_t *req_fields,
                                                size_t req_field_cnt,
                                                const femu_cow_btree_t *tree,
                                                femu_i128_t now,
                                                femu_arena_t *scratch_arena,
                                                uint8_t out_digest[32]) {
  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;
  femu_svc_err_t qerr = fs_consume_query(
      svc, proj, db, sq, tree, false, false, NULL, true, now, scratch_arena, &docs, &dcnt, NULL, false, 0U, true);
  if (qerr != FEMU_SVC_OK) {
    return qerr;
  }
  size_t kept = 0U;
  for (size_t i = 0U; i < dcnt; i++) {
    bool all_req = true;
    for (size_t r = 0U; r < req_field_cnt; r++) {
      if (lookup_field_path(&docs[i].fields_map, req_fields[r]) == NULL) {
        all_req = false;
        break;
      }
    }
    if (all_req) kept++;
  }
  svc_buf_t hb;
  sbuf_init(&hb, scratch_arena, 256U);
  uint8_t be8[8];
  femu_tx_pack_u64_be(be8, (uint64_t)kept);
  (void)sbuf_put(&hb, be8, 8U);
  for (size_t i = 0U; i < dcnt; i++) {
    bool all_req = true;
    for (size_t r = 0U; r < req_field_cnt; r++) {
      if (lookup_field_path(&docs[i].fields_map, req_fields[r]) == NULL) {
        all_req = false;
        break;
      }
    }
    if (!all_req) continue;
    femu_tx_pack_u64_be(be8, (uint64_t)docs[i].name.len);
    (void)sbuf_put(&hb, be8, 8U);
    (void)sbuf_put(&hb, docs[i].name.ptr, docs[i].name.len);
    femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
    (void)femu_btree_get(tree, docs[i].name, &raw);
    femu_tx_pack_u64_be(be8, (uint64_t)raw.len);
    (void)sbuf_put(&hb, be8, 8U);
    if (raw.len > 0U) (void)sbuf_put(&hb, raw.ptr, raw.len);
  }
  if (hb.oom) {
    sbuf_free(&hb);
    return FEMU_SVC_ERR_OOM;
  }
  femu_sha256(femu_slice_from_bytes(hb.buf, hb.len), out_digest);
  sbuf_free(&hb);
  return FEMU_SVC_OK;
}

static bool tx_entry_is_expired(femu_i128_t now, femu_i128_t created_ns, femu_i128_t last_used_ns) {
  femu_i128_t life_dl, idle_dl;
  bool life_exp = !femu_i128_checked_add(
                      created_ns, femu_i128_from_sec_nanos(FEMU_TX_LIFETIME_SECS, 0U), &life_dl) ||
                  femu_i128_cmp(now, life_dl) >= 0;
  bool idle_exp = !femu_i128_checked_add(
                      last_used_ns, femu_i128_from_sec_nanos(FEMU_TX_IDLE_SECS, 0U), &idle_dl) ||
                  femu_i128_cmp(now, idle_dl) >= 0;
  /* Keep F* `FemuTxAggSpec_tx_is_expired` active on coarse second fast-path as well */
  (void)FemuTxAggSpec_tx_is_expired;
  return life_exp || idle_exp;
}

static femu_svc_err_t tx_begin(femu_services_t *svc,
                               bool admin_bypass,
                               bool mode_read_only,
                               femu_slice_t proj,
                               femu_slice_t db,
                               bool is_read_only,
                               bool has_read_time,
                               femu_i128_t read_time_ns,
                               femu_slice_t retry_tok,
                               femu_i128_t now,
                               uint8_t out_tok[FEMU_TX_TOKEN_BYTES]) {
  /* Production refuses an end user, signed in or not, a read-write transaction with its usual denial whatever the
   * rules say, and opens a read-only one (reference `rules.rs` `check_new_transaction`; the strict profile). */
  if (!mode_read_only && !admin_bypass && !svc->profile.end_user_transactions) {
    return FEMU_SVC_ERR_PERMISSION_DENIED;
  }
  if (retry_tok.len > 0U) {
    uint64_t retry_id = 0ULL;
    femu_svc_err_t rve = tx_verify_token_header(svc, proj, db, retry_tok, &retry_id, NULL);
    if (rve == FEMU_SVC_ERR_INVALID_ARGUMENT) {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }

  femu_tx_entry_t *slot = NULL;
  /* Reclaim expired active transactions first, then free/terminal slots */
  for (size_t i = 0U; i < FEMU_MAX_ACTIVE_TX; i++) {
    femu_tx_entry_t *e = &svc->txs[i];
    if ((e->state == FEMU_TX_SLOT_ACTIVE_RW || e->state == FEMU_TX_SLOT_ACTIVE_RO) &&
        tx_entry_is_expired(now, e->created_ns, e->last_used_ns)) {
      tx_slot_release_resources(e);
      e->state = FEMU_TX_SLOT_TERMINATED;
    }
    if (slot == NULL && e->state == FEMU_TX_SLOT_FREE) {
      slot = e;
    }
  }
  if (slot == NULL) {
    for (size_t i = 0U; i < FEMU_MAX_ACTIVE_TX; i++) {
      if (svc->txs[i].state == FEMU_TX_SLOT_TERMINATED ||
          svc->txs[i].state == FEMU_TX_SLOT_ROLLED_BACK) {
        tx_slot_clear(&svc->txs[i]);
        slot = &svc->txs[i];
        break;
      }
    }
  }
  if (slot == NULL) {
    return FEMU_SVC_ERR_FAILED_PRECONDITION;
  }

  const femu_cow_btree_t *ro_src = NULL;
  femu_i128_t ro_ns = eff_firestore_now(svc, proj, db, now);
  if (is_read_only) {
    if (has_read_time) {
      femu_svc_err_t rte = resolve_read_time_tree(svc, proj, db, read_time_ns, now, &ro_src);
      if (rte != FEMU_SVC_OK) return rte;
      ro_ns = read_time_ns;
    } else {
      femu_svc_err_t clock_error = observe_firestore_read_ns(svc, proj, db, now, &ro_ns);
      if (clock_error != FEMU_SVC_OK) return clock_error;
      ro_src = svc->firestore_store;
    }
  }

  const femu_fs_timeline_t *timeline = fs_timeline_get(svc, proj, db);
  if (timeline == NULL) return FEMU_SVC_ERR_OOM;
  tx_slot_clear(slot);
  uint64_t tx_id = svc->next_tx_id++;
  uint64_t db_hash = tx_compute_db_hash64(proj, db);
  slot->state = is_read_only ? FEMU_TX_SLOT_ACTIVE_RO : FEMU_TX_SLOT_ACTIVE_RW;
  slot->tx_id = tx_id;
  slot->db_hash64 = db_hash;
  slot->project_hash64 = tx_project_hash(proj);
  slot->incarnation = timeline->generation;
  slot->created_ns = now;
  slot->last_used_ns = now;
  if (is_read_only) {
    femu_btree_fork_view(ro_src, &slot->pinned_tree);
    slot->pinned_read_ns = ro_ns;
    slot->snapshot_pinned = true;
  }
  tx_mint_token(svc, slot->incarnation, tx_id, db_hash, out_tok);
  return FEMU_SVC_OK;
}

static void tx_remember_rolled_back(femu_services_t *svc, uint64_t tx_id) {
  for (size_t i = 0U; i < 256U; i++) {
    if (svc->rolled_back_ids[i] == tx_id) return;
  }
  svc->rolled_back_ids[svc->rolled_back_head] = tx_id;
  svc->rolled_back_head = (svc->rolled_back_head + 1U) % 256U;
}

static bool tx_was_rolled_back(const femu_services_t *svc, uint64_t tx_id) {
  if (tx_id == 0ULL) return false;
  for (size_t i = 0U; i < 256U; i++) {
    if (svc->rolled_back_ids[i] == tx_id) return true;
  }
  return false;
}

static femu_svc_err_t tx_rollback(femu_services_t *svc,
                                  femu_slice_t proj,
                                  femu_slice_t db,
                                  femu_slice_t tok,
                                  femu_i128_t now) {
  uint64_t tx_id = 0ULL;
  femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tok, &tx_id, NULL);
  if (ve != FEMU_SVC_OK) return ve;
  if (tx_was_rolled_back(svc, tx_id)) {
    return FEMU_SVC_OK; /* Idempotent rollback even after 64-slot eviction */
  }
  femu_tx_entry_t *tx = tx_find_slot(svc, tx_id);
  if (tx != NULL && tx->commit_refused) {
    /* A rollback of a transaction whose refused commit ended it answers OK (reference P02). */
    tx->commit_refused = false;
    tx->state = FEMU_TX_SLOT_ROLLED_BACK;
    tx_remember_rolled_back(svc, tx_id);
    return FEMU_SVC_OK;
  }
  if (tx == NULL || tx->state == FEMU_TX_SLOT_TERMINATED) {
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  if (tx->state == FEMU_TX_SLOT_ROLLED_BACK) {
    tx_remember_rolled_back(svc, tx_id);
    return FEMU_SVC_OK;
  }
  if (tx_entry_is_expired(now, tx->created_ns, tx->last_used_ns)) {
    tx_slot_release_resources(tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  tx_slot_release_resources(tx);
  tx->state = FEMU_TX_SLOT_ROLLED_BACK;
  tx_remember_rolled_back(svc, tx_id);
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_touch_for_read(femu_services_t *svc,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        femu_slice_t tok,
                                        femu_i128_t now,
                                        femu_tx_entry_t **out_tx,
                                        const femu_cow_btree_t **out_tree,
                                        femu_i128_t *out_read_ns) {
  uint64_t tx_id = 0ULL;
  femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tok, &tx_id, NULL);
  if (ve != FEMU_SVC_OK) return ve;
  femu_tx_entry_t *tx = tx_find_slot(svc, tx_id);
  if (tx != NULL && tx->commit_refused) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsTxGone);
  if (tx == NULL || (tx->state != FEMU_TX_SLOT_ACTIVE_RW && tx->state != FEMU_TX_SLOT_ACTIVE_RO)) {
    return tx != NULL && tx->deadlock_victim ? FEMU_SVC_ERR_DEADLOCK : FEMU_SVC_ERR_ABORTED;
  }
  if (tx_entry_is_expired(now, tx->created_ns, tx->last_used_ns)) {
    tx_slot_release_resources(tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
    return FEMU_SVC_ERR_ABORTED;
  }
  if (!tx->snapshot_pinned) {
    femu_svc_err_t clock_error = observe_firestore_read_ns(svc, proj, db, now, &tx->pinned_read_ns);
    if (clock_error != FEMU_SVC_OK) return clock_error;
    femu_btree_fork_view(svc->firestore_store, &tx->pinned_tree);
    tx->snapshot_pinned = true;
  }
  tx->last_used_ns = now;
  if (out_tx != NULL) *out_tx = tx;
  *out_tree = &tx->pinned_tree;
  *out_read_ns = tx->pinned_read_ns;
  return FEMU_SVC_OK;
}

static bool tx_record_doc_read(femu_tx_entry_t *tx, femu_slice_t doc_name) {
  if (tx == NULL || tx->state != FEMU_TX_SLOT_ACTIVE_RW) return true;
  for (size_t i = 0U; i < tx->read_key_count; i++) {
    if (tx->read_key_lens[i] == doc_name.len &&
        memcmp(tx->read_keys[i], doc_name.ptr, doc_name.len) == 0) {
      return true;
    }
  }
  if (tx->read_key_count >= tx->read_key_cap) {
    size_t ncap = tx->read_key_cap == 0U ? 16U : tx->read_key_cap * 2U;
    char **nk = (char **)malloc(ncap * sizeof(char *));
    size_t *nl = (size_t *)malloc(ncap * sizeof(size_t));
    if (nk == NULL || nl == NULL) {
      free(nk);
      free(nl);
      return false;
    }
    if (tx->read_key_count > 0U) {
      memcpy(nk, tx->read_keys, tx->read_key_count * sizeof(char *));
      memcpy(nl, tx->read_key_lens, tx->read_key_count * sizeof(size_t));
    }
    free(tx->read_keys);
    free(tx->read_key_lens);
    tx->read_keys = nk;
    tx->read_key_lens = nl;
    tx->read_key_cap = ncap;
  }
  char *copy = (char *)malloc(doc_name.len + 1U);
  if (copy == NULL) return false;
  if (doc_name.len > 0U) memcpy(copy, doc_name.ptr, doc_name.len);
  copy[doc_name.len] = '\0';
  tx->read_keys[tx->read_key_count] = copy;
  tx->read_key_lens[tx->read_key_count] = doc_name.len;
  tx->read_key_count++;
  return true;
}

static bool tx_record_query_read_ex(femu_services_t *svc,
                                    femu_tx_entry_t *tx,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    const femu_structured_query_t *sq,
                                    const femu_slice_t *req_fields,
                                    size_t req_field_cnt,
                                    femu_i128_t now,
                                    femu_arena_t *scratch_arena) {
  if (tx == NULL || tx->state != FEMU_TX_SLOT_ACTIVE_RW) return true;
  if (!tx->has_tx_arena) {
    if (!femu_arena_init(&tx->tx_arena, 4096U)) return false;
    tx->has_tx_arena = true;
  }
  if (tx->query_count >= tx->query_cap) {
    size_t ncap = tx->query_cap == 0U ? 8U : tx->query_cap * 2U;
    femu_tx_query_rec_t *nq =
        (femu_tx_query_rec_t *)realloc(tx->queries, ncap * sizeof(femu_tx_query_rec_t));
    if (nq == NULL) return false;
    tx->queries = nq;
    tx->query_cap = ncap;
  }
  femu_tx_query_rec_t *rec = &tx->queries[tx->query_count];
  memset(rec, 0, sizeof(*rec));
  if (!clone_structured_query_to_arena(sq, &tx->tx_arena, &rec->sq)) return false;
  rec->req_field_count = req_field_cnt;
  for (size_t r = 0U; r < req_field_cnt && r < 5U; r++) {
    rec->req_fields[r] = svc_arena_dup(&tx->tx_arena, req_fields[r]);
    if (req_fields[r].len > 0U && rec->req_fields[r].ptr == NULL) return false;
  }
  if (compute_query_tree_digest(svc,
                                proj,
                                db,
                                &rec->sq,
                                rec->req_fields,
                                rec->req_field_count,
                                &tx->pinned_tree,
                                now,
                                scratch_arena,
                                rec->digest) != FEMU_SVC_OK) {
    return false;
  }
  tx->query_count++;
  return true;
}

static bool tx_record_query_read(femu_services_t *svc,
                                 femu_tx_entry_t *tx,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 const femu_structured_query_t *sq,
                                 femu_i128_t now,
                                 femu_arena_t *scratch_arena) {
  return tx_record_query_read_ex(svc, tx, proj, db, sq, NULL, 0U, now, scratch_arena);
}

/* --- Pessimistic read locks (reference `store.rs` check_contention, holder_locks_writes) ---
 *
 * Every document an active read-write transaction read, and the range of every query it ran, is
 * locked until the transaction ends. A write that touches a locked document is refused with
 * `FEMU_SVC_ERR_CONTENTION` and sets `svc->tx_wait_contended`, so the server can hold the request
 * and dispatch it again after a release, up to its wait bound (`verification/tla/FirestoreTxLocks.tla`).
 * A commit that runs into the locks of a holder whose own waiting commit collides with the
 * requester's locks closes a cycle: the younger of the two is aborted. */

/* One document a write would change: its name and the stored bytes it would leave. */
typedef struct {
  femu_slice_t name;
  bool has_after;
  femu_slice_t after;
  bool has_transform;
} tx_lock_change_t;

/* Whether stored `raw` of `name` passes `filter`; what cannot be decoded or evaluated passes, so a
 * lock is never narrower than the scan. */
static bool tx_lock_doc_passes(femu_slice_t name,
                               femu_slice_t raw,
                               const femu_query_filter_t *filter,
                               femu_arena_t *arena) {
  femu_fs_doc_t doc;
  bool oom = false;
  if (!decode_stored_doc_bytes_ex(name, raw, arena, &doc, &oom)) return true;
  bool matched = eval_query_filter_checked(&doc, filter, arena, &oom);
  return oom || matched;
}

/* Whether a query's lock covers a change (reference `range_covers_document`): the document is in
 * the query's scope and, under a filter, its stored version or the version the write leaves passes
 * it. Ordering, cursors, offset and limit are ignored; a transformed result is always covered. */
static bool tx_lock_query_covers(const femu_services_t *svc,
                                 const femu_tx_query_rec_t *rec,
                                 const tx_lock_change_t *ch,
                                 femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(ch->name, &vw) != FEMU_PATH_OK) return true;
  if (!doc_matches_collection_scope(&vw, rec->sq.parent_doc, rec->sq.collection_id, rec->sq.all_descendants)) {
    return false;
  }
  if (rec->sq.where == NULL || ch->has_transform) return true;
  femu_slice_t before = femu_slice_from_bytes(NULL, 0U);
  if (femu_btree_get(svc->firestore_store, ch->name, &before) &&
      tx_lock_doc_passes(ch->name, before, rec->sq.where, arena)) {
    return true;
  }
  return ch->has_after && tx_lock_doc_passes(ch->name, ch->after, rec->sq.where, arena);
}

/* Whether the locks of `holder` cover any of `chs`. */
static bool tx_locks_cover(const femu_services_t *svc,
                           const femu_tx_entry_t *holder,
                           const tx_lock_change_t *chs,
                           size_t n,
                           femu_arena_t *arena) {
  for (size_t c = 0U; c < n; c++) {
    for (size_t k = 0U; k < holder->read_key_count; k++) {
      if (holder->read_key_lens[k] == chs[c].name.len &&
          memcmp(holder->read_keys[k], chs[c].name.ptr, chs[c].name.len) == 0) {
        return true;
      }
    }
    for (size_t q = 0U; q < holder->query_count; q++) {
      if (tx_lock_query_covers(svc, &holder->queries[q], &chs[c], arena)) return true;
    }
  }
  return false;
}

/* Whether `holder` waits to commit writes that `requester`'s locks cover: the two would wait on
 * each other. */
static bool tx_wait_collides(const femu_services_t *svc,
                             const femu_tx_entry_t *holder,
                             const femu_tx_entry_t *requester,
                             femu_arena_t *arena) {
  if (holder->wait_owner == 0ULL || holder->wait_write_count == 0U) return false;
  tx_lock_change_t *pend = (tx_lock_change_t *)femu_arena_alloc(arena, holder->wait_write_count * sizeof(*pend));
  if (pend == NULL) return false;
  for (size_t i = 0U; i < holder->wait_write_count; i++) {
    const femu_tx_wait_write_t *w = &holder->wait_writes[i];
    pend[i].name = femu_slice_from_bytes((const uint8_t *)w->name, w->name_len);
    pend[i].has_after = w->has_after;
    pend[i].after = femu_slice_from_bytes(w->after, w->after_len);
    pend[i].has_transform = w->has_transform;
  }
  return tx_locks_cover(svc, requester, pend, holder->wait_write_count, arena);
}

/* Records that a commit of `tx` waits, on behalf of request `owner`, to make `chs`. Without memory
 * the record is left out: the wait still ends by its bound, only a cycle goes undetected. */
static void tx_wait_record_set(femu_tx_entry_t *tx, uint64_t owner, const tx_lock_change_t *chs, size_t n) {
  tx_wait_record_clear(tx);
  femu_tx_wait_write_t *ws = (femu_tx_wait_write_t *)calloc(n, sizeof(*ws));
  if (ws == NULL) return;
  for (size_t i = 0U; i < n; i++) {
    ws[i].name = (char *)malloc(chs[i].name.len + 1U);
    ws[i].after = chs[i].has_after ? (uint8_t *)malloc(chs[i].after.len + 1U) : NULL;
    if (ws[i].name == NULL || (chs[i].has_after && ws[i].after == NULL)) {
      for (size_t j = 0U; j <= i; j++) {
        free(ws[j].name);
        free(ws[j].after);
      }
      free(ws);
      return;
    }
    if (chs[i].name.len > 0U) memcpy(ws[i].name, chs[i].name.ptr, chs[i].name.len);
    ws[i].name_len = chs[i].name.len;
    if (chs[i].has_after && chs[i].after.len > 0U) memcpy(ws[i].after, chs[i].after.ptr, chs[i].after.len);
    ws[i].after_len = chs[i].has_after ? chs[i].after.len : 0U;
    ws[i].has_after = chs[i].has_after;
    ws[i].has_transform = chs[i].has_transform;
  }
  tx->wait_writes = ws;
  tx->wait_write_count = n;
  tx->wait_owner = owner;
}

/* Ends `tx` as the victim of a lock cycle. */
static void tx_abort_as_deadlock_victim(femu_tx_entry_t *tx) {
  tx_slot_release_resources(tx);
  tx->state = FEMU_TX_SLOT_TERMINATED;
  tx->deadlock_victim = true;
}

/* Whether `a` began before `b` (begin instant, then id: ids are issued in begin order). */
static bool tx_is_older(const femu_tx_entry_t *a, const femu_tx_entry_t *b) {
  int c = femu_i128_cmp(a->created_ns, b->created_ns);
  return c < 0 || (c == 0 && a->tx_id < b->tx_id);
}

/* The lock check of a write of `chs` in database `db_hash` by transaction `own` (`NULL` outside a
 * transaction). `FEMU_SVC_OK` when no other active read-write transaction's locks cover it. */
static femu_svc_err_t tx_lock_check(femu_services_t *svc,
                                    femu_tx_entry_t *own,
                                    uint64_t db_hash,
                                    const tx_lock_change_t *chs,
                                    size_t n,
                                    femu_i128_t now,
                                    femu_arena_t *arena) {
  /* Each attempt states its wait anew. */
  if (own != NULL) tx_wait_record_clear(own);
  if (n == 0U) return FEMU_SVC_OK;
  femu_tx_entry_t *holders[FEMU_MAX_ACTIVE_TX];
  bool cycle[FEMU_MAX_ACTIVE_TX];
  size_t hn = 0U;
  for (size_t i = 0U; i < FEMU_MAX_ACTIVE_TX; i++) {
    femu_tx_entry_t *h = &svc->txs[i];
    if (h == own || h->state != FEMU_TX_SLOT_ACTIVE_RW || h->db_hash64 != db_hash) continue;
    if (tx_entry_is_expired(now, h->created_ns, h->last_used_ns)) {
      /* A holder past its budget ends here and frees its locks (reference `prune_transactions`). */
      tx_slot_release_resources(h);
      h->state = FEMU_TX_SLOT_TERMINATED;
      continue;
    }
    if (!tx_locks_cover(svc, h, chs, n, arena)) continue;
    holders[hn] = h;
    cycle[hn] = own != NULL && tx_wait_collides(svc, h, own, arena);
    hn++;
  }
  if (hn == 0U) return FEMU_SVC_OK;
  if (own != NULL) {
    for (size_t i = 0U; i < hn; i++) {
      if (cycle[i] && tx_is_older(holders[i], own)) {
        tx_abort_as_deadlock_victim(own);
        return FEMU_SVC_ERR_DEADLOCK;
      }
    }
    bool remaining = false;
    for (size_t i = 0U; i < hn; i++) {
      if (cycle[i]) {
        tx_abort_as_deadlock_victim(holders[i]);
      } else {
        remaining = true;
      }
    }
    if (!remaining) return FEMU_SVC_OK;
    if (svc->tx_wait_owner != 0ULL) tx_wait_record_set(own, svc->tx_wait_owner, chs, n);
  }
  svc->tx_wait_contended = true;
  return FEMU_SVC_ERR_CONTENTION;
}

/* The lock check of a single-document write outside any transaction: `staged` is the tree the
 * write would leave. */
static femu_svc_err_t tx_lock_check_single(femu_services_t *svc,
                                           const femu_doc_path_view_t *vw,
                                           femu_slice_t doc_name,
                                           const femu_cow_btree_t *staged,
                                           femu_i128_t now,
                                           femu_arena_t *arena) {
  tx_lock_change_t ch;
  ch.name = doc_name;
  ch.after = femu_slice_from_bytes(NULL, 0U);
  ch.has_after = femu_btree_get(staged, doc_name, &ch.after);
  ch.has_transform = false;
  return tx_lock_check(svc, NULL, tx_compute_db_hash64(vw->project_id, vw->database_id), &ch, 1U, now, arena);
}

typedef struct {
  bool is_read_only;
  bool mode_read_only; /* the options name the read-only mode themselves (not only by default) */
  bool has_read_time;
  femu_i128_t read_time_ns;
  femu_slice_t retry_tok;
} parsed_tx_opts_t;

static bool parse_json_tx_options(const femu_json_val_t *jopt,
                                  bool default_read_only,
                                  femu_arena_t *arena,
                                  parsed_tx_opts_t *out) {
  memset(out, 0, sizeof(*out));
  out->is_read_only = default_read_only;
  if (jopt == NULL) return true;
  if (jopt->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jro = femu_json_object_get(jopt, femu_slice_from_cstr("readOnly"));
  const femu_json_val_t *jrw = femu_json_object_get(jopt, femu_slice_from_cstr("readWrite"));
  if (jro != NULL && jrw != NULL) return false;
  if (jro != NULL) {
    if (jro->kind != FEMU_JSON_OBJECT) return false;
    out->is_read_only = true;
    out->mode_read_only = true;
    const femu_json_val_t *jrt = femu_json_object_get(jro, femu_slice_from_cstr("readTime"));
    if (jrt != NULL) {
      if (jrt->kind != FEMU_JSON_STRING ||
          femu_parse_rfc3339(jrt->u.str_val, &out->read_time_ns, NULL) != FEMU_CLOCK_OK) {
        return false;
      }
      out->has_read_time = true;
    }
  } else if (jrw != NULL) {
    if (jrw->kind != FEMU_JSON_OBJECT) return false;
    out->is_read_only = false;
    const femu_json_val_t *jret =
        femu_json_object_get(jrw, femu_slice_from_cstr("retryTransaction"));
    if (jret != NULL && jret->kind != FEMU_JSON_NULL) {
      if (jret->kind != FEMU_JSON_STRING) return false;
      if (jret->u.str_val.len > 0U &&
          femu_base64_std_decode(jret->u.str_val, arena, &out->retry_tok) != FEMU_CRYPTO_OK) {
        return false;
      }
    }
  }
  return true;
}

typedef enum { FS_READ_LATEST, FS_READ_TRANSACTION, FS_READ_NEW_TRANSACTION, FS_READ_TIME } fs_json_read_kind_t;

typedef struct {
  fs_json_read_kind_t kind;
  femu_slice_t transaction;
  parsed_tx_opts_t new_transaction;
  femu_i128_t read_time;
} fs_json_read_selector_t;

static femu_svc_err_t fs_decode_rest_transaction(femu_services_t *svc, femu_slice_t encoded, femu_arena_t *arena,
                                                 femu_slice_t *out) {
  femu_crypto_err_t decoded = femu_base64_std_decode(encoded, arena, out);
  if (decoded == FEMU_CRYPTO_OK) return FEMU_SVC_OK;
  if (decoded == FEMU_CRYPTO_ERR_OOM) return FEMU_SVC_ERR_OOM;
  svc_buf_t message;
  sbuf_init(&message, arena, 128U);
  (void)sbuf_puts(&message, "Invalid value at 'transaction' (TYPE_BYTES), Base64 decoding failed for ");
  (void)sbuf_put_json_str(&message, encoded);
  if (!sbuf_put_byte(&message, 0)) {
    sbuf_free(&message);
    return FEMU_SVC_ERR_OOM;
  }
  femu_slice_t text;
  if (!sbuf_finish_arena(&message, &text)) return FEMU_SVC_ERR_OOM;
  return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, (const char *)text.ptr);
}

/* Decode the selector without acquiring a transaction or observing the read clock. */
static femu_svc_err_t fs_parse_json_read_selector(femu_services_t *svc, const femu_json_val_t *jbody,
                                                  femu_arena_t *arena, fs_json_read_selector_t *selector) {
  const femu_json_val_t *jtx = femu_json_object_get(jbody, femu_slice_from_cstr("transaction"));
  const femu_json_val_t *jntx = femu_json_object_get(jbody, femu_slice_from_cstr("newTransaction"));
  const femu_json_val_t *jrt = femu_json_object_get(jbody, femu_slice_from_cstr("readTime"));
  if (jtx != NULL && jtx->kind == FEMU_JSON_NULL) jtx = NULL;
  if (jntx != NULL && jntx->kind == FEMU_JSON_NULL) jntx = NULL;
  if (jrt != NULL && jrt->kind == FEMU_JSON_NULL) jrt = NULL;
  if (femu_fs_rest_selectors_conflict(jtx != NULL, jrt != NULL, jntx != NULL)) return FEMU_SVC_ERR_INVALID_ARGUMENT;

  if (jtx != NULL) {
    selector->kind = FS_READ_TRANSACTION;
    if (jtx->kind != FEMU_JSON_STRING) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    return fs_decode_rest_transaction(svc, jtx->u.str_val, arena, &selector->transaction);
  }
  if (jntx != NULL) {
    selector->kind = FS_READ_NEW_TRANSACTION;
    return parse_json_tx_options(jntx, true, arena, &selector->new_transaction) ? FEMU_SVC_OK : FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (jrt != NULL) {
    selector->kind = FS_READ_TIME;
    return jrt->kind == FEMU_JSON_STRING &&
           femu_parse_rfc3339(jrt->u.str_val, &selector->read_time, NULL) == FEMU_CLOCK_OK
        ? FEMU_SVC_OK : FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  selector->kind = FS_READ_LATEST;
  return FEMU_SVC_OK;
}

static femu_svc_err_t parse_json_read_consistency(femu_services_t *svc,
                                                  bool admin_bypass,
                                                  femu_slice_t proj,
                                                  femu_slice_t db,
                                                  const femu_json_val_t *jbody,
                                                  bool database_missing,
                                                  bool reserve_latest_read,
                                                  femu_i128_t now,
                                                  femu_arena_t *arena,
                                                  femu_tx_entry_t **out_tx,
                                                  const femu_cow_btree_t **out_tree,
                                                  femu_i128_t *out_read_ns,
                                                  femu_slice_t *out_new_tx_b64) {
  *out_tx = NULL;
  *out_tree = svc->firestore_store;
  *out_read_ns = eff_firestore_now(svc, proj, db, now);
  *out_new_tx_b64 = femu_slice_from_cstr("");

  fs_json_read_selector_t selector;
  femu_svc_err_t decoded = fs_parse_json_read_selector(svc, jbody, arena, &selector);
  if (decoded != FEMU_SVC_OK) return decoded;

  if (selector.kind == FS_READ_TIME) {
    femu_svc_err_t err = fs_check_read_time(svc, proj, db, i128_to_ts(selector.read_time), now, out_read_ns);
    if (err != FEMU_SVC_OK) return err;
    if (database_missing) return FEMU_SVC_ERR_NOT_FOUND;
    return lookup_read_time_tree(svc, proj, db, *out_read_ns, out_tree);
  }
  if (database_missing) return FEMU_SVC_ERR_NOT_FOUND;
  if (selector.kind == FS_READ_TRANSACTION) {
    return tx_touch_for_read(svc, proj, db, selector.transaction, now, out_tx, out_tree, out_read_ns);
  }
  if (selector.kind == FS_READ_NEW_TRANSACTION) {
    const parsed_tx_opts_t *opts = &selector.new_transaction;
    uint8_t tok32[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t be = tx_begin(svc, admin_bypass, opts->mode_read_only, proj, db, opts->is_read_only,
                                opts->has_read_time, opts->read_time_ns, opts->retry_tok, now, tok32);
    if (be != FEMU_SVC_OK) return be;
    femu_svc_err_t te = tx_touch_for_read(
        svc, proj, db, femu_slice_from_bytes(tok32, FEMU_TX_TOKEN_BYTES), now, out_tx, out_tree, out_read_ns);
    if (te != FEMU_SVC_OK) return te;
    if (femu_base64_std_encode(femu_slice_from_bytes(tok32, FEMU_TX_TOKEN_BYTES), arena, out_new_tx_b64) !=
        FEMU_CRYPTO_OK) {
      if (*out_tx != NULL) {
        tx_slot_clear(*out_tx);
        *out_tx = NULL;
      }
      return FEMU_SVC_ERR_OOM;
    }
    return FEMU_SVC_OK;
  }
  if (!reserve_latest_read) return FEMU_SVC_OK;
  return observe_firestore_read_ns(svc, proj, db, now, out_read_ns);
}

typedef enum {
  FEMU_WOP_NONE = 0,
  FEMU_WOP_UPDATE = 1,
  FEMU_WOP_DELETE = 2,
  FEMU_WOP_TRANSFORM = 3,
  FEMU_WOP_VERIFY = 4
} fs_wop_kind_t;

typedef struct {
  fs_wop_kind_t kind;
  femu_slice_t doc_name;
  femu_value_t update_fields;
  bool has_update_mask;
  bool empty_document_transforms;
  femu_fs_mask_t update_mask;
  bool has_precond;
  femu_fs_precond_t precond;
  const femu_field_transform_t *transforms;
  size_t transform_count;
} fs_write_op_t;

typedef struct {
  bool omit_update_time;
  femu_timestamp_t update_time;
  femu_value_t *transform_results;
  size_t transform_result_count;
  /* Internal staging fields */
  bool is_delete;
  bool is_verify;
  femu_cel_method_t rule_method;
  femu_doc_path_view_t vw;
  bool had_existing;
  femu_fs_doc_t before_doc;
  femu_fs_doc_t after_doc;
  femu_slice_t doc_name;
  bool changed; /* This write altered the stored document (drives trigger staging) */
  uint64_t charge; /* The create charge of the document this write leaves (strict; 0 for a delete or a verify) */
} fs_staged_write_t;

/* Exact stored-value equality (`store.rs:4860-4868`):
 * `Int(1)` NEVER equals `Double(1.0)`, `NaN == NaN`, and `+0.0` vs `-0.0` compare by exact bits. */
bool femu_fs_stored_equal(const femu_value_t *a, const femu_value_t *b) {
  if (a == NULL || b == NULL) return a == b;
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case FEMU_VAL_NULL:
      return true;
    case FEMU_VAL_BOOL:
      return a->u.bool_val == b->u.bool_val;
    case FEMU_VAL_INT64:
      return a->u.int64_val == b->u.int64_val;
    case FEMU_VAL_DOUBLE: {
      if (isnan(a->u.double_val) && isnan(b->u.double_val)) return true;
      uint64_t ba = 0ULL, bb = 0ULL;
      memcpy(&ba, &a->u.double_val, 8U);
      memcpy(&bb, &b->u.double_val, 8U);
      return ba == bb;
    }
    case FEMU_VAL_TIMESTAMP:
      return a->u.timestamp_val.seconds == b->u.timestamp_val.seconds &&
             a->u.timestamp_val.nanos == b->u.timestamp_val.nanos;
    case FEMU_VAL_STRING:
    case FEMU_VAL_BYTES:
    case FEMU_VAL_REFERENCE:
      return femu_slice_eq(a->u.slice_val, b->u.slice_val);
    case FEMU_VAL_GEOPOINT:
      /* Stored coordinates use numerical equality, including both signs of zero. */
      return a->u.geopoint_val.latitude == b->u.geopoint_val.latitude &&
             a->u.geopoint_val.longitude == b->u.geopoint_val.longitude;
    case FEMU_VAL_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!femu_fs_stored_equal(&a->u.array_val.items[i], &b->u.array_val.items[i])) {
          return false;
        }
      }
      return true;
    case FEMU_VAL_VECTOR:
      if (a->u.vector_val.count != b->u.vector_val.count) return false;
      for (size_t i = 0U; i < a->u.vector_val.count; i++) {
        double da = a->u.vector_val.dims[i], db = b->u.vector_val.dims[i];
        if (isnan(da) && isnan(db)) continue;
        uint64_t ba = 0ULL, bb = 0ULL;
        memcpy(&ba, &da, 8U);
        memcpy(&bb, &db, 8U);
        if (ba != bb) return false;
      }
      return true;
    case FEMU_VAL_MAP:
      if (a->u.map_val.count != b->u.map_val.count) return false;
      for (size_t i = 0U; i < a->u.map_val.count; i++) {
        const femu_value_t *bv = NULL;
        for (size_t k = 0U; k < b->u.map_val.count; k++) {
          if (femu_slice_eq(b->u.map_val.entries[k].key, a->u.map_val.entries[i].key)) {
            bv = b->u.map_val.entries[k].value;
            break;
          }
        }
        if (bv == NULL || !femu_fs_stored_equal(a->u.map_val.entries[i].value, bv)) {
          return false;
        }
      }
      return true;
  }
  return false;
}

/* A failed exists precondition names its target under strict and in REST BatchWrite row statuses. */
static const char *fs_precond_message(femu_svc_err_t err, femu_slice_t doc_name, femu_arena_t *arena) {
  if (err == FEMU_SVC_ERR_ALREADY_EXISTS)
    return fs_fmt(arena, "Document already exists: %.*s", (int)doc_name.len, (const char *)doc_name.ptr);
  if (err == FEMU_SVC_ERR_NOT_FOUND)
    return fs_fmt(arena, "No document to update: %.*s", (int)doc_name.len, (const char *)doc_name.ptr);
  return NULL;
}

static femu_svc_err_t fs_precond_refusal(femu_services_t *svc, femu_svc_err_t err, femu_slice_t doc_name,
                                         femu_arena_t *arena, femu_slice_t *out_rest_precond_target) {
  if (out_rest_precond_target) {
    *out_rest_precond_target = doc_name;
    return err;
  }
  const char *msg = fs_precond_message(err, doc_name, arena);
  return msg ? fs_fail(svc, err, msg) : err;
}

/* `route` is the RPC the writes came through: production prices deletes per route and sums a commit's documents
 * (reference `index_usage.rs` `WriteRoute`). */
static femu_svc_err_t stage_write_batch(femu_services_t *svc,
                                        femu_fs_write_route_t route,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        const fs_write_op_t *ops,
                                        size_t wcnt,
                                        bool has_tx,
                                        femu_slice_t tx_tok,
                                        const femu_cel_auth_t *auth,
                                        bool admin_bypass,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        femu_cow_btree_t *out_final_tree,
                                        fs_staged_write_t **out_staged,
                                        femu_i128_t *out_commit_ns,
                                        bool *out_has_mutation,
                                        femu_tx_entry_t **out_tx,
                                        femu_slice_t *out_rest_precond_target,
                                        bool rest) {
  *out_staged = NULL;
  *out_has_mutation = false;
  *out_tx = NULL;

  femu_tx_entry_t *tx = NULL;
  if (has_tx) {
    uint64_t tx_id = 0ULL;
    femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tx_tok, &tx_id, NULL);
    if (ve != FEMU_SVC_OK) return ve;
    tx = tx_find_slot(svc, tx_id);
    if (tx != NULL && tx->commit_refused) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsTxGone);
    if (tx == NULL || (tx->state != FEMU_TX_SLOT_ACTIVE_RW && tx->state != FEMU_TX_SLOT_ACTIVE_RO)) {
      if (tx != NULL && tx->deadlock_victim) return FEMU_SVC_ERR_DEADLOCK;
      return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
    }
    if (tx_entry_is_expired(now, tx->created_ns, tx->last_used_ns)) {
      tx_slot_release_resources(tx);
      tx->state = FEMU_TX_SLOT_TERMINATED;
      return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
    }
    if (tx->state == FEMU_TX_SLOT_ACTIVE_RO && wcnt > 0U) {
      /* Production ends the transaction it refused (reference `store.rs` `validate_transaction_commit`). */
      if (svc->profile.kind == FEMU_PROFILE_STRICT) {
        tx_slot_release_resources(tx);
        tx->state = FEMU_TX_SLOT_TERMINATED;
        tx->commit_refused = true;
      }
      const char *detail = "Cannot modify entities in a read-only transaction.";
      return rest ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, detail)
                  : fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, detail);
    }
    if (tx->state == FEMU_TX_SLOT_ACTIVE_RW && tx->snapshot_pinned) {
      for (size_t k = 0U; k < tx->read_key_count; k++) {
        femu_slice_t ks = femu_slice_from_bytes((const uint8_t *)tx->read_keys[k], tx->read_key_lens[k]);
        femu_slice_t p_raw = femu_slice_from_bytes(NULL, 0U);
        femu_slice_t c_raw = femu_slice_from_bytes(NULL, 0U);
        bool p_ok = femu_btree_get(&tx->pinned_tree, ks, &p_raw);
        bool c_ok = femu_btree_get(svc->firestore_store, ks, &c_raw);
        if (p_ok != c_ok || (p_ok && !femu_slice_eq(p_raw, c_raw))) {
          tx_slot_release_resources(tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
          return FEMU_SVC_ERR_ABORTED;
        }
      }
      for (size_t q = 0U; q < tx->query_count; q++) {
        uint8_t cur_dig[32];
        femu_svc_err_t derr = compute_query_tree_digest(svc,
                                                        proj,
                                                        db,
                                                        &tx->queries[q].sq,
                                                        tx->queries[q].req_fields,
                                                        tx->queries[q].req_field_count,
                                                        svc->firestore_store,
                                                        now,
                                                        arena,
                                                        cur_dig);
        if (derr == FEMU_SVC_ERR_OOM) {
          return FEMU_SVC_ERR_OOM;
        }
        if (derr != FEMU_SVC_OK || memcmp(cur_dig, tx->queries[q].digest, 32U) != 0) {
          tx_slot_release_resources(tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
          return FEMU_SVC_ERR_ABORTED;
        }
      }
    }
  }

  fs_staged_write_t *staged = NULL;
  if (wcnt > 0U) {
    staged = (fs_staged_write_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_staged_write_t));
    if (staged == NULL) return FEMU_SVC_ERR_OOM;
  }

  /* Mask and transform field paths are decode-time errors in the reference (`decode.rs`): they
   * fail the whole commit before any write is looked at, and leave a transaction as it was. */
  for (size_t i = 0U; i < wcnt; i++) {
    if (fs_update_mask_refused(svc, arena, &ops[i].update_mask)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (!fs_mask_paths_are_valid(&ops[i].update_mask)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (!rest) {
      for (size_t t = 0U; t < ops[i].transform_count; t++) {
        if (!fs_field_path_is_valid(ops[i].transforms[t].field_path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    } else if (ops[i].transform_count > FEMU_FS_MAX_FIELD_TRANSFORMS) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             "cannot have more than 500 field transforms on a single document");
    }
  }

  bool any_non_verify = false;
  for (size_t i = 0U; i < wcnt; i++) {
    if (ops[i].kind != FEMU_WOP_VERIFY) {
      any_non_verify = true;
      break;
    }
  }

  femu_btree_fork_view(svc->firestore_store, out_final_tree);
  femu_i128_t commit_ns = any_non_verify ? next_firestore_commit_ns(svc, proj, db, now) : eff_firestore_now(svc, proj, db, now);
  femu_timestamp_t commit_ts = i128_to_ts(commit_ns);
  bool actual_mut = false;
  /* Under the strict profile a caller the rules judge is answered by the rules before any precondition (reference
   * adapter-grpc `rules.rs` `authorize_writes`: every write is judged against its preview, the precondition only
   * naming the method, and the store refuses a precondition that does not hold afterwards). The first failed
   * precondition waits here while the batch is staged as if it held; it is answered once every write passed the
   * rules, so a refused caller does not learn whether a document exists or when it changed. */
  bool rules_judge = !admin_bypass && (femu_services_firestore_ruleset(svc, db) != NULL || fs_unruled_refuses(svc, db));
  bool rules_first = rules_judge && svc->profile.kind == FEMU_PROFILE_STRICT;
  femu_svc_err_t held_precond = FEMU_SVC_OK;
  femu_slice_t held_precond_doc = femu_slice_from_bytes(NULL, 0U);

  for (size_t i = 0U; i < wcnt; i++) {
    const fs_write_op_t *op = &ops[i];
    memset(&staged[i], 0, sizeof(staged[i]));
    /* Validate operation shape & transaction requirement BEFORE reading document or checking preconditions */
    if (fs_parse_doc_name(arena, op->doc_name, &staged[i].vw) != FEMU_PATH_OK ||
        !femu_slice_eq(staged[i].vw.project_id, proj) ||
        !femu_slice_eq(staged[i].vw.database_id, db)) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    if (op->kind == FEMU_WOP_DELETE || op->kind == FEMU_WOP_VERIFY) {
      /* A verify needs neither a transaction nor a precondition (`store.rs` apply_write). */
      if (op->has_update_mask || (!rest && op->transform_count > 0U)) {
        femu_btree_destroy(out_final_tree);
        if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    } else if (op->kind == FEMU_WOP_TRANSFORM) {
      if (op->has_update_mask || op->transform_count == 0U) {
        femu_btree_destroy(out_final_tree);
        if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    } else if (op->kind == FEMU_WOP_UPDATE) {
      if (fs_fields_refused(svc, arena, op->doc_name, &op->update_fields, false) ||
          !validate_fields_map_write(&op->update_fields)) {
        femu_btree_destroy(out_final_tree);
        if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    } else {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }

    staged[i].doc_name = op->doc_name;
    if (!load_stored_doc(
            out_final_tree, op->doc_name, arena, &staged[i].had_existing, &staged[i].before_doc)) {
      femu_btree_destroy(out_final_tree);
      return FEMU_SVC_ERR_OOM;
    }

    const femu_fs_precond_t *pc_ptr = op->has_precond ? &op->precond : NULL;
    bool is_del = (op->kind == FEMU_WOP_DELETE);
    bool is_ver = (op->kind == FEMU_WOP_VERIFY);
    femu_svc_err_t perr = check_precond(
        pc_ptr, staged[i].had_existing, staged[i].before_doc.update_time, !is_del && !is_ver, is_del);
    if (perr != FEMU_SVC_OK && rules_first && perr != FEMU_SVC_ERR_INVALID_ARGUMENT) {
      if (held_precond == FEMU_SVC_OK) {
        held_precond = perr;
        held_precond_doc = op->doc_name;
      }
    } else if (perr != FEMU_SVC_OK) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return fs_precond_refusal(svc, perr, op->doc_name, arena, out_rest_precond_target);
    }

    if ((is_del || is_ver) && op->transform_count > 0U && perr == FEMU_SVC_OK) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             is_del ? "a delete must not specify a update transform." : "transforms on a verify");
    }

    if (op->kind == FEMU_WOP_DELETE) {
      staged[i].is_delete = true;
      staged[i].omit_update_time = true;
      staged[i].rule_method = FEMU_CEL_METHOD_DELETE;
      /* A delete of what the batch holds is priced per route once its precondition holds (reference `store.rs`
       * `commit`: `delete_transaction_check` on the working copy). */
      femu_svc_err_t derr = perr == FEMU_SVC_OK && staged[i].had_existing
                                ? fs_delete_charge(svc, op->doc_name, &staged[i].before_doc.fields_map, route, now, arena)
                                : FEMU_SVC_OK;
      if (derr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (derr != FEMU_SVC_ERR_OOM && tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return derr;
      }
      if (staged[i].had_existing) {
        if (femu_btree_remove(out_final_tree, op->doc_name, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(out_final_tree);
          return FEMU_SVC_ERR_OOM;
        }
        actual_mut = true;
        staged[i].changed = true;
      }
    } else if (op->kind == FEMU_WOP_VERIFY) {
      staged[i].is_verify = true;
      staged[i].rule_method = FEMU_CEL_METHOD_GET;
      staged[i].omit_update_time = !staged[i].had_existing;
      staged[i].update_time = staged[i].before_doc.update_time;
    } else {

      femu_value_t merged;
      if (op->kind == FEMU_WOP_TRANSFORM) {
        merged = staged[i].had_existing ? staged[i].before_doc.fields_map
                                        : (femu_value_t){.kind = FEMU_VAL_MAP};
      } else if (op->has_update_mask) {
        merged = staged[i].had_existing ? staged[i].before_doc.fields_map
                                        : (femu_value_t){.kind = FEMU_VAL_MAP};
        for (size_t m = 0U; m < op->update_mask.count; m++) {
          femu_slice_t fp = op->update_mask.field_paths[m];
          femu_slice_t segs[32];
          size_t scnt = split_field_path(fp, segs);
          if (scnt == 0U) {
            femu_btree_destroy(out_final_tree);
            if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
            return FEMU_SVC_ERR_INVALID_ARGUMENT;
          }
          for (size_t s = 0U; s < scnt; s++) {
            if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) {
              femu_btree_destroy(out_final_tree);
              if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
              return FEMU_SVC_ERR_INVALID_ARGUMENT;
            }
          }
          const femu_value_t *nv = lookup_field_path(&op->update_fields, fp);
          if (!map_set_path(&merged, segs, scnt, nv, arena)) {
            femu_btree_destroy(out_final_tree);
            return FEMU_SVC_ERR_OOM;
          }
        }
      } else {
        merged = op->update_fields;
      }

      bool tf_oom = false;
      const char *problem = NULL;
      if (!apply_field_transforms_ast(op->transforms,
                                      op->transform_count,
                                      commit_ts,
                                      &merged,
                                      arena,
                                      &staged[i].transform_results,
                                      &staged[i].transform_result_count,
                                      &tf_oom,
                                      &problem)) {
        femu_btree_destroy(out_final_tree);
        if (!tf_oom && tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        if (rest && problem != NULL) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
        return tf_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      if (fs_fields_refused(svc, arena, op->doc_name, &merged, true) || !validate_fields_map_write(&merged) ||
          !fs_document_within_size_limit(op->doc_name, &merged)) {
        femu_btree_destroy(out_final_tree);
        if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      femu_svc_err_t cerr = fs_index_charge(svc, op->doc_name, &merged, now, arena, &staged[i].charge);
      if (cerr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (cerr != FEMU_SVC_ERR_OOM && tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return cerr;
      }

      staged[i].rule_method =
          ((op->has_precond && ((op->precond.has_exists && op->precond.exists) ||
                                op->precond.has_update_time)) ||
           ((!op->has_precond || !op->precond.has_exists) && staged[i].had_existing))
              ? FEMU_CEL_METHOD_UPDATE
              : FEMU_CEL_METHOD_CREATE;
      staged[i].after_doc.name = op->doc_name;
      staged[i].after_doc.fields_map = merged;
      staged[i].after_doc.create_time = staged[i].had_existing ? staged[i].before_doc.create_time : commit_ts;
      bool unchanged = staged[i].had_existing &&
                       femu_fs_stored_equal(&staged[i].before_doc.fields_map, &merged);
      if (unchanged) {
        staged[i].after_doc.update_time = staged[i].before_doc.update_time;
        staged[i].update_time = staged[i].before_doc.update_time;
      } else {
        staged[i].after_doc.update_time = commit_ts;
        staged[i].update_time = commit_ts;
        staged[i].changed = true;
        if (!save_stored_doc(out_final_tree, &staged[i].after_doc, arena)) {
          femu_btree_destroy(out_final_tree);
          return FEMU_SVC_ERR_OOM;
        }
        actual_mut = true;
      }
    }
  }

  /* Production prices a commit, not each document (reference `check_commit_charge`): the create charges of the
   * documents the batch leaves written, each counted once by its last write (a verify leaves it as it was). Every
   * route here sums (`sums_commit_charges`); the managed chunks it exempts are not staged through this function. */
  {
    uint64_t total = 0U;
    for (size_t i = 0U; i < wcnt; i++) {
      bool last = !staged[i].is_verify;
      for (size_t k = i + 1U; k < wcnt && last; k++) {
        if (!staged[k].is_verify && femu_slice_eq(staged[k].doc_name, staged[i].doc_name)) last = false;
      }
      if (last) total = femu_fs_charge_add(total, staged[i].charge);
    }
    if (femu_fs_commit_charge(total) != FEMU_FS_CHARGE_OK) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, FEMU_FS_TRANSACTION_TOO_BIG_TEXT);
    }
  }

  /* Evaluate Security Rules (`get()` = pre-batch store, `getAfter()` = `out_final_tree`) */
  if (rules_judge && wcnt > 0U) {
    svc_read_budget_t commit_budget;
    memset(&commit_budget, 0, sizeof(commit_budget));
    for (size_t i = 0U; i < wcnt; i++) {
      bool inc_req = !staged[i].is_verify;
      const femu_value_t *req_f =
          (staged[i].is_delete || staged[i].is_verify) ? NULL : &staged[i].after_doc.fields_map;
      femu_svc_err_t rerr = check_firestore_rules_ex(
          svc,
          &staged[i].vw,
          staged[i].rule_method,
          auth,
          false,
          now,
          staged[i].had_existing ? &staged[i].before_doc.fields_map : NULL,
          inc_req,
          req_f,
          false,
          0LL,
          false,
          0LL,
          NULL,
          out_final_tree,
          FEMU_CEL_DOC_READS_SINGLE,
          &commit_budget,
          false,
          arena);
      if (rerr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (rerr != FEMU_SVC_ERR_OOM && tx != NULL) {
          tx_slot_release_resources(tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
        }
        return rerr;
      }
    }
  }
  if (held_precond != FEMU_SVC_OK) {
    femu_btree_destroy(out_final_tree);
    if (tx != NULL) { tx_slot_release_resources(tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
    return fs_precond_refusal(svc, held_precond, held_precond_doc, arena, out_rest_precond_target);
  }

  /* Another active read-write transaction's locks: the write waits or is refused, and changes
   * nothing (a deadlock victim among the requester and the holders has ended already). */
  if (wcnt > 0U) {
    tx_lock_change_t *chs = (tx_lock_change_t *)femu_arena_alloc(arena, wcnt * sizeof(*chs));
    if (chs == NULL) {
      femu_btree_destroy(out_final_tree);
      return FEMU_SVC_ERR_OOM;
    }
    for (size_t i = 0U; i < wcnt; i++) {
      chs[i].name = staged[i].doc_name;
      chs[i].after = femu_slice_from_bytes(NULL, 0U);
      chs[i].has_after = femu_btree_get(out_final_tree, staged[i].doc_name, &chs[i].after);
      chs[i].has_transform = ops[i].transform_count > 0U;
    }
    femu_tx_entry_t *own = (tx != NULL && tx->state == FEMU_TX_SLOT_ACTIVE_RW) ? tx : NULL;
    femu_svc_err_t lerr = tx_lock_check(svc, own, tx_compute_db_hash64(proj, db), chs, wcnt, now, arena);
    if (lerr != FEMU_SVC_OK) {
      femu_btree_destroy(out_final_tree);
      return lerr;
    }
  }

  *out_staged = staged;
  if (!actual_mut) {
    femu_svc_err_t clock_error = observe_firestore_read_ns(svc, proj, db, now, &commit_ns);
    if (clock_error != FEMU_SVC_OK) {
      femu_btree_destroy(out_final_tree);
      return clock_error;
    }
  }
  *out_commit_ns = commit_ns;
  *out_has_mutation = actual_mut;
  *out_tx = tx;
  return FEMU_SVC_OK;
}

/* Two-phase atomic batch commit: pre-stages and reserves all matching Cloud Functions trigger
 * payloads BEFORE adopting `final_tree`. If outbox reservation fails, rolls back `final_tree`
 * and returns the corresponding error without mutating `svc->firestore_store`. */
static femu_svc_err_t try_commit_staged_write_batch(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                          femu_cow_btree_t *final_tree,
                                          const fs_staged_write_t *staged,
                                          size_t wcnt,
                                          const femu_cel_auth_t *auth,
                                          bool admin_bypass,
                                          bool has_mutation,
                                          femu_i128_t commit_ns,
                                          femu_tx_entry_t *tx) {
  if (has_mutation) {
    femu_fs_timeline_t *timeline = fs_timeline_prepare_commit(svc, proj, db);
    if (timeline == NULL) {
      femu_btree_destroy(final_tree);
      return FEMU_SVC_ERR_OOM;
    }
    if (svc->on_fs_stage_mutated != NULL && staged != NULL) {
      /* One change per document, from its pre-commit state to its final state (`store.rs` stages writes in
       * a per-path map: `before` is read once, later writes to the same path see the working copy). */
      for (size_t i = 0U; i < wcnt; i++) {
        femu_slice_t name = staged[i].doc_name;
        bool first_for_doc = true;
        for (size_t k = 0U; k < i && first_for_doc; k++) {
          if (femu_slice_eq(staged[k].doc_name, name)) first_for_doc = false;
        }
        if (!first_for_doc) continue;
        bool changed = false;
        size_t last = i;
        for (size_t k = i; k < wcnt; k++) {
          if (!femu_slice_eq(staged[k].doc_name, name)) continue;
          changed = changed || staged[k].changed;
          if (!staged[k].is_verify) last = k;
        }
        const femu_fs_doc_t *before = staged[i].had_existing ? &staged[i].before_doc : NULL;
        const femu_fs_doc_t *after = NULL;
        if (!staged[last].is_verify && !staged[last].is_delete) {
          after = &staged[last].after_doc;
        } else if (staged[last].is_verify) {
          after = before;
        }
        if (!changed || (before == NULL && after == NULL)) continue;
        if (!svc->on_fs_stage_mutated(svc->trigger_ctx, name, before, after, auth, admin_bypass, commit_ns)) {
          if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
          femu_btree_destroy(final_tree);
          return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
        }
      }
    }
    femu_btree_adopt_fork(svc->firestore_store, final_tree);
    record_firestore_commit(svc, timeline, commit_ns, true);
    if (svc->on_trigger_batch_commit != NULL) {
      svc->on_trigger_batch_commit(svc->trigger_ctx);
    }
  } else {
    femu_btree_destroy(final_tree);
  }
  if (tx != NULL) {
    tx_slot_release_resources(tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
  }
  return FEMU_SVC_OK;
}

static bool parse_json_transforms_array(const femu_json_val_t *jarr,
                                        femu_arena_t *arena,
                                        const femu_field_transform_t **out_tfs,
                                        size_t *out_cnt,
                                        bool *out_oom,
                                        const char **out_problem,
                                        const char *bad_array_message) {
  *out_tfs = NULL;
  *out_cnt = 0U;
  if (jarr == NULL) return true;
  if (jarr->kind != FEMU_JSON_ARRAY) {
    *out_problem = bad_array_message;
    return false;
  }
  size_t cnt = jarr->u.array_val.count;
  if (cnt == 0U) return true;

  femu_field_transform_t *tfs =
      (femu_field_transform_t *)femu_arena_calloc(arena, cnt, sizeof(femu_field_transform_t));
  if (tfs == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }
  for (size_t t = 0U; t < cnt; t++) {
    const femu_json_val_t *tf = &jarr->u.array_val.items[t];
    const femu_json_val_t *jfp = femu_json_object_get(tf, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) {
      *out_problem = "fieldTransform.fieldPath is required";
      return false;
    }
    tfs[t].field_path = jfp->u.str_val;

    const femu_json_val_t *jsv = fs_json_nonnull_field(tf, "setToServerValue");
    const femu_json_val_t *jinc = fs_json_nonnull_field(tf, "increment");
    const femu_json_val_t *jmax = fs_json_nonnull_field(tf, "maximum");
    const femu_json_val_t *jmin = fs_json_nonnull_field(tf, "minimum");
    const femu_json_val_t *japp = fs_json_nonnull_field(tf, "appendMissingElements");
    const femu_json_val_t *jrem = fs_json_nonnull_field(tf, "removeAllFromArray");
    const uint32_t operation_count = femu_fs_rest_oneof_count(jsv != NULL, jinc != NULL, jmax != NULL,
                                                            jmin != NULL, japp != NULL, jrem != NULL);
    if (operation_count != 1U) {
      *out_problem = operation_count == 0U ? "fieldTransform without a transform" : kFsPayloadInvalid;
      return false;
    }

    if (jsv != NULL) {
      if ((jsv->kind == FEMU_JSON_STRING && femu_slice_eq(jsv->u.str_val, femu_slice_from_cstr("REQUEST_TIME"))) ||
          (jsv->kind == FEMU_JSON_INT64 && jsv->u.int64_val == 1LL)) {
        tfs[t].kind = FEMU_FT_REQUEST_TIME;
      } else if ((jsv->kind == FEMU_JSON_STRING &&
                  femu_slice_eq(jsv->u.str_val, femu_slice_from_cstr("SERVER_VALUE_UNSPECIFIED"))) ||
                 (jsv->kind == FEMU_JSON_INT64 && jsv->u.int64_val == 0LL)) {
        tfs[t].kind = FEMU_FT_SERVER_VALUE_UNSPECIFIED;
      } else {
        *out_problem = jsv->kind == FEMU_JSON_STRING || jsv->kind == FEMU_JSON_INT64 || jsv->kind == FEMU_JSON_DOUBLE
                           ? "unknown setToServerValue" : "setToServerValue must be a string or enum number";
        return false;
      }
    } else if (jinc != NULL || jmax != NULL || jmin != NULL) {
      const femu_json_val_t *jop = jinc != NULL ? jinc : (jmax != NULL ? jmax : jmin);
      if (!fs_json_to_value_ex(jop, arena, &tfs[t].operand, out_oom)) return false;
      tfs[t].kind = jinc != NULL ? FEMU_FT_INCREMENT
                                 : (jmax != NULL ? FEMU_FT_MAXIMUM : FEMU_FT_MINIMUM);
    } else {
      const femu_json_val_t *jarr_op = japp != NULL ? japp : jrem;
      if (!parse_json_array_value_payload(jarr_op, arena, &tfs[t].operand, out_oom)) {
        return false;
      }
      tfs[t].kind = japp != NULL ? FEMU_FT_APPEND_MISSING : FEMU_FT_REMOVE_ALL;
    }
  }
  *out_tfs = tfs;
  *out_cnt = cnt;
  return true;
}

static bool parse_json_write_mask(const femu_json_val_t *mask, femu_arena_t *arena, fs_write_op_t *op,
                                  bool *out_oom, const char **out_problem) {
  if (mask == NULL) return true;
  static const char *const keys[] = {"fieldPaths"};
  if (mask->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(mask, keys, sizeof(keys) / sizeof(keys[0]))) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  /* The standalone transform supplies its own empty mask. JSON still validates a supplied mask. */
  op->has_update_mask = op->kind != FEMU_WOP_TRANSFORM;
  const femu_json_val_t *paths = fs_json_nonnull_field(mask, "fieldPaths");
  if (paths == NULL) return true;
  if (paths->kind != FEMU_JSON_ARRAY) {
    *out_problem = "mask.fieldPaths must be an array";
    return false;
  }
  const size_t count = paths->u.array_val.count;
  femu_slice_t *stored = NULL;
  if (op->has_update_mask && count > 0U) {
    stored = (femu_slice_t *)femu_arena_calloc(arena, count, sizeof(*stored));
    if (stored == NULL) {
      *out_oom = true;
      return false;
    }
    op->update_mask = (femu_fs_mask_t){.field_paths = stored, .count = count};
  }
  for (size_t i = 0U; i < count; ++i) {
    const femu_json_val_t *path = &paths->u.array_val.items[i];
    if (path->kind != FEMU_JSON_STRING) {
      *out_problem = "field paths must be strings";
      return false;
    }
    if (stored != NULL) stored[i] = path->u.str_val;
  }
  return true;
}

static bool parse_json_write_payload(const femu_json_val_t *wi,
                                     femu_arena_t *arena,
                                     fs_write_op_t *out_op,
                                     bool *out_oom,
                                     const char **out_problem) {
  if (out_oom != NULL) *out_oom = false;
  static const char *const keys[] = {"delete", "update", "transform", "verify", "updateMask", "updateTransforms",
                                    "currentDocument"};
  if (wi == NULL || wi->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(wi, keys, sizeof(keys) / sizeof(keys[0]))) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  memset(out_op, 0, sizeof(*out_op));

  const femu_json_val_t *jdel = fs_json_nonnull_field(wi, "delete");
  const femu_json_val_t *jupd = fs_json_nonnull_field(wi, "update");
  const femu_json_val_t *jtr = fs_json_nonnull_field(wi, "transform");
  const femu_json_val_t *jver = fs_json_nonnull_field(wi, "verify");

  const uint32_t operation_count = femu_fs_rest_oneof_count(jdel != NULL, jupd != NULL, jtr != NULL, jver != NULL,
                                                          false, false);
  if (operation_count > 1U) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  const femu_field_transform_t *document_transforms = NULL;
  size_t document_count = 0U;
  if (jdel != NULL) {
    if (jdel->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_DELETE;
    out_op->doc_name = jdel->u.str_val;
  } else if (jver != NULL) {
    if (jver->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_VERIFY;
    out_op->doc_name = jver->u.str_val;
  } else if (jupd != NULL) {
    if (jupd->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jn = femu_json_object_get(jupd, femu_slice_from_cstr("name"));
    if (jn == NULL || jn->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_UPDATE;
    out_op->doc_name = jn->u.str_val;
    /* Decoding stored root names happens after conversion of the request's JSON values. */
    if (!parse_doc_fields_object(jupd, arena, &out_op->update_fields, NULL, out_oom, false, NULL)) return false;
  } else if (jtr != NULL) {
    static const char *const transform_keys[] = {"document", "fieldTransforms"};
    if (jtr->kind != FEMU_JSON_OBJECT) {
      *out_problem = "transform must be an object";
      return false;
    }
    if (!fs_json_keys_within(jtr, transform_keys, sizeof(transform_keys) / sizeof(transform_keys[0]))) {
      *out_problem = kFsPayloadInvalid;
      return false;
    }
    const femu_json_val_t *jdn = femu_json_object_get(jtr, femu_slice_from_cstr("document"));
    out_op->kind = FEMU_WOP_TRANSFORM;
    out_op->doc_name = jdn != NULL && jdn->kind == FEMU_JSON_STRING ? jdn->u.str_val : femu_slice_from_cstr("");
    const femu_json_val_t *inner = fs_json_nonnull_field(jtr, "fieldTransforms");
    if (!parse_json_transforms_array(inner, arena, &document_transforms, &document_count, out_oom, out_problem,
                                     "fieldTransforms must be an array")) return false;
    out_op->empty_document_transforms = document_count == 0U;
  }

  if (!parse_json_write_mask(fs_json_nonnull_field(wi, "updateMask"), arena, out_op, out_oom, out_problem)) return false;
  if (!parse_json_transforms_array(fs_json_nonnull_field(wi, "updateTransforms"), arena, &out_op->transforms,
                                   &out_op->transform_count, out_oom, out_problem, "updateTransforms must be an array")) {
    return false;
  }
  if (document_count == 0U) return true;
  if (out_op->transform_count == 0U) {
    out_op->transforms = document_transforms;
    out_op->transform_count = document_count;
    return true;
  }

  /* Decode and apply updateTransforms before the standalone operation's fieldTransforms. */
  uint64_t total = 0ULL;
  if (!femu_checked_add_u64(out_op->transform_count, document_count, SIZE_MAX / sizeof(*document_transforms), &total)) {
    *out_oom = true;
    return false;
  }
  femu_field_transform_t *combined = (femu_field_transform_t *)femu_arena_alloc(arena, (size_t)total * sizeof(*combined));
  if (combined == NULL) {
    *out_oom = true;
    return false;
  }
  memcpy(combined, out_op->transforms, out_op->transform_count * sizeof(*combined));
  memcpy(combined + out_op->transform_count, document_transforms, document_count * sizeof(*combined));
  out_op->transforms = combined;
  out_op->transform_count = (size_t)total;
  return true;
}

static bool parse_json_write_op(const femu_json_val_t *wi, femu_arena_t *arena, fs_write_op_t *out_op,
                                bool *out_oom, const char **out_problem) {
  if (!parse_json_write_payload(wi, arena, out_op, out_oom, out_problem)) return false;
  const femu_json_val_t *condition = fs_json_nonnull_field(wi, "currentDocument");
  out_op->has_precond = condition != NULL;
  return condition == NULL || parse_json_precond(condition, &out_op->precond, out_problem);
}

/* A decoded write shape is checked only after the entire request converts from JSON. */
static const char *fs_rest_write_decode_problem(const fs_write_op_t *op, femu_arena_t *arena) {
  if (op->has_precond && !op->precond.has_exists && !op->precond.has_update_time) {
    return "invalid query: precondition without condition_type";
  }
  for (size_t t = 0U; t < op->transform_count; t++) {
    const femu_slice_t path = op->transforms[t].field_path;
    fs_fp_fault_t fault;
    if (!fs_field_path_scan(path, &fault, false)) {
      if (fault.kind == FS_FP_EMPTY_SEGMENT) {
        return fs_fmt(arena, "invalid field path: field path segment %zu is empty", fault.segment);
      }
      return fs_rest_mask_fault_message(arena, path, fault);
    }
    if (op->transforms[t].kind == FEMU_FT_SERVER_VALUE_UNSPECIFIED) {
      return "invalid query: set_to_server_value must be REQUEST_TIME";
    }
  }
  if (op->kind == FEMU_WOP_NONE) return "empty write operation";
  if (op->empty_document_transforms) {
    return "invalid query: document transform without field transforms";
  }
  return NULL;
}

/* A delete or verify cannot carry an update mask, even when its list of paths is empty. */
static femu_svc_err_t fs_rest_write_mask_check(femu_services_t *svc, femu_arena_t *arena, const fs_write_op_t *op) {
  if (!op->has_update_mask) return FEMU_SVC_OK;
  if (op->kind != FEMU_WOP_UPDATE) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "invalid query: update_mask is only valid with an update operation");
  }
  return fs_rest_mask_check(svc, arena, &op->update_mask, false);
}

/* Commit decodes a root name as one stored segment, so dots in the spelling are literal. */
static const char *fs_rest_stored_root_refusal(const femu_json_val_t *write, femu_arena_t *arena) {
  const femu_json_val_t *update = femu_json_object_get(write, femu_slice_from_cstr("update"));
  const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
  if (!fields || fields->kind != FEMU_JSON_OBJECT) return NULL;
  for (size_t i = 0U; i < fields->u.object_val.count; ++i) {
    femu_slice_t key = fields->u.object_val.members[i].key;
    switch (femu_firestore_validate_field_name(key, false)) {
      case FEMU_PATH_ERR_EMPTY_ID: return "The property.name is the empty string.";
      case FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED:
        return fs_fmt(arena, "field name %.*s is reserved", (int)key.len, (const char *)key.ptr);
      case FEMU_PATH_ERR_ID_TOO_LONG:
        return fs_fmt(arena, "invalid field path: segment 0 is %zu bytes, maximum is 1500", key.len);
      case FEMU_PATH_ERR_CONTROL_CHAR:
        for (size_t j = 0U; j < key.len; ++j) {
          if (fs_field_control_at(key, j)) return fs_fmt(arena, "invalid field path: control character at byte %zu", j);
        }
        break;
      default: break;
    }
  }
  return NULL;
}

static int fs_slice_qsort_cmp(const void *a, const void *b) {
  return femu_slice_cmp(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

/* BatchGetDocuments answers the found documents first, in name order, then the missing names in
 * name order (reference `local.rs`). Reorders `names` in place; duplicates are kept. */
static bool fs_batch_get_order(const femu_cow_btree_t *tree, femu_slice_t *names, size_t count, femu_arena_t *arena) {
  if (count < 2U) return true;
  femu_slice_t *missing = (femu_slice_t *)femu_arena_alloc(arena, count * sizeof(femu_slice_t));
  if (missing == NULL) return false;
  qsort(names, count, sizeof(femu_slice_t), fs_slice_qsort_cmp);
  size_t found_cnt = 0U;
  size_t missing_cnt = 0U;
  for (size_t i = 0U; i < count; i++) {
    bool exists = false;
    femu_fs_doc_t doc;
    if (!load_stored_doc(tree, names[i], arena, &exists, &doc)) return false;
    if (exists) {
      names[found_cnt++] = names[i];
    } else {
      missing[missing_cnt++] = names[i];
    }
  }
  if (missing_cnt > 0U) memcpy(names + found_cnt, missing, missing_cnt * sizeof(femu_slice_t));
  return true;
}

/* The databases exist from the earliest instant a request was served at. */
static void fs_note_request_time(femu_services_t *svc, femu_i128_t now) {
  if (!svc->has_fs_created_ns || femu_i128_cmp(now, svc->fs_created_ns) < 0) {
    svc->fs_created_ns = now;
    svc->has_fs_created_ns = true;
  }
}

/* One `WriteResult` as JSON: `{}` when it has neither an update time nor transform results. */
static void fs_put_write_result_json(svc_buf_t *rb, const fs_staged_write_t *w) {
  (void)sbuf_put_byte(rb, '{');
  bool wrote_field = false;
  if (!w->omit_update_time) {
    char wtime[FEMU_RFC3339_MAX_BYTES];
    femu_i128_t w_inst = femu_i128_from_sec_nanos(w->update_time.seconds, w->update_time.nanos);
    (void)femu_format_rfc3339(w_inst, true, wtime, NULL);
    (void)sbuf_puts(rb, "\"updateTime\":\"");
    (void)sbuf_puts(rb, wtime);
    (void)sbuf_put_byte(rb, '"');
    wrote_field = true;
  }
  if (w->transform_result_count > 0U) {
    if (wrote_field) (void)sbuf_put_byte(rb, ',');
    (void)sbuf_puts(rb, "\"transformResults\":[");
    for (size_t t = 0U; t < w->transform_result_count; t++) {
      if (t > 0U) (void)sbuf_put_byte(rb, ',');
      if (!write_value_json(rb, &w->transform_results[t])) rb->oom = true;
    }
    (void)sbuf_put_byte(rb, ']');
  }
  (void)sbuf_put_byte(rb, '}');
}

/* --- Listings: ListDocuments, ListCollectionIds, and BatchWrite (reference `local.rs`) --- */

#define FEMU_FS_DEFAULT_LIST_PAGE_SIZE 100U
#define FEMU_FS_MAX_LIST_PAGE_SIZE 300U
#define FEMU_FS_MAX_PAGE_TOKEN_BYTES 16384U

static uint32_t svc_err_to_grpc_code(const femu_services_t *svc, femu_svc_err_t err, const char **out_msg);

static uint64_t fs_fnv1a(uint64_t h, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    h = (h ^ (uint64_t)s.ptr[i]) * 0x00000100000001B3ULL;
  }
  return (h ^ 0x7CU) * 0x00000100000001B3ULL; /* field separator */
}

static bool pb_parse_array_value_msg(femu_slice_t pb, femu_arena_t *arena, femu_value_t *out_arr);

/* The most bytes of order values a `ListDocuments` page token carries (`local.rs`
 * MAX_TOKEN_CURSOR_BYTES). */
#define FEMU_FS_MAX_TOKEN_CURSOR_BYTES 1536U

/* The session a token belongs to: one issued before a reset or a wipe names another listing
 * (the reference's epoch and database generation). */
static uint64_t fs_fnv1a_session(uint64_t h, const femu_services_t *svc, femu_slice_t proj, femu_slice_t db) {
  uint64_t generation = fs_database_generation(svc, proj, db);
  uint8_t gen[8];
  for (size_t i = 0U; i < 8U; i++) gen[i] = (uint8_t)(generation >> (8U * i));
  return fs_fnv1a(h, femu_slice_from_bytes(gen, sizeof(gen)));
}

/* A page token names the last entry of the page it follows and the listing it belongs to:
 * base64url(16 hex digits of the listing identity, '\n', the entry). An ordered `ListDocuments`
 * page adds '\n' and base64url of a `Cursor` message holding the order values that entry had
 * (`order_values`, an array, or NULL), so the next page continues after them whatever became of
 * the document; values past the bound are left out. A token is client-supplied text: anything
 * that does not decode to exactly that for this listing is refused. */
static bool fs_page_token_encode(uint64_t identity,
                                 femu_slice_t last,
                                 const femu_value_t *order_values,
                                 femu_arena_t *arena,
                                 femu_slice_t *out) {
  svc_buf_t raw;
  sbuf_init(&raw, arena, last.len + 24U);
  char hex[20];
  int hn = snprintf(hex, sizeof(hex), "%016" PRIx64 "\n", identity);
  (void)sbuf_put(&raw, hex, (size_t)hn);
  (void)sbuf_put(&raw, last.ptr, last.len);
  if (order_values != NULL && order_values->kind == FEMU_VAL_ARRAY && order_values->u.array_val.count > 0U) {
    svc_buf_t cur;
    sbuf_init(&cur, arena, 64U);
    bool ok = true;
    for (size_t i = 0U; ok && i < order_values->u.array_val.count; i++) {
      svc_buf_t one;
      sbuf_init(&one, arena, 32U);
      ok = encode_pb_value(&one, &order_values->u.array_val.items[i], 0U) &&
           sbuf_put_tag_len(&cur, 1U, one.len) && sbuf_put(&cur, one.buf, one.len);
      sbuf_free(&one);
    }
    if (ok && cur.len > 0U && cur.len <= FEMU_FS_MAX_TOKEN_CURSOR_BYTES) {
      femu_slice_t cur_b64;
      if (femu_base64url_encode(femu_slice_from_bytes(cur.buf, cur.len), arena, &cur_b64) != FEMU_CRYPTO_OK) {
        sbuf_free(&cur);
        sbuf_free(&raw);
        return false;
      }
      (void)sbuf_put_byte(&raw, '\n');
      (void)sbuf_put(&raw, cur_b64.ptr, cur_b64.len);
    }
    sbuf_free(&cur);
    if (!ok) {
      sbuf_free(&raw);
      return false;
    }
  }
  femu_slice_t raw_sl;
  if (!sbuf_finish_arena(&raw, &raw_sl)) return false;
  return femu_base64url_encode(raw_sl, arena, out) == FEMU_CRYPTO_OK;
}

/* `out_values` (may be NULL: the listing takes no order values, and a token that carries any is
 * refused) receives the decoded order values as an array, with no items when the token has none. */
/* Production's refusals of a page token (reference adapter-grpc `local.rs`): one it did not issue, and one it issued
 * for another listing (another collection, order, mask or `show_missing`). */
static const char kFsTokenMalformed[] = "invalid page token";
static const char kFsTokenForeign[] = "Invalid page token.";

/* Whether `token` has the shape `fs_page_token_decode` reads (a listing identity, a newline, a name), whatever the
 * listing it was issued for. */
static bool fs_page_token_is_ours(femu_slice_t token, femu_arena_t *arena) {
  femu_slice_t raw;
  if (token.len == 0U || token.len > FEMU_FS_MAX_PAGE_TOKEN_BYTES ||
      femu_base64url_decode(token, arena, &raw) != FEMU_CRYPTO_OK || raw.len <= 17U || raw.ptr[16] != '\n') {
    return false;
  }
  for (size_t i = 0U; i < 16U; i++) {
    uint8_t ch = raw.ptr[i];
    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
  }
  return true;
}

static bool fs_page_token_decode(femu_slice_t token,
                                 uint64_t identity,
                                 femu_arena_t *arena,
                                 femu_slice_t *out_last,
                                 femu_value_t *out_values) {
  if (out_values != NULL) {
    memset(out_values, 0, sizeof(*out_values));
    out_values->kind = FEMU_VAL_ARRAY;
  }
  // tmt:ignore[integer-threshold] tokens written here stay near 11 KiB (6 KiB name, 1536-byte cursor); one near 16 KiB never decodes
  if (token.len == 0U || token.len > FEMU_FS_MAX_PAGE_TOKEN_BYTES) return false;
  femu_slice_t raw;
  if (femu_base64url_decode(token, arena, &raw) != FEMU_CRYPTO_OK) return false;
  char hex[20];
  int hn = snprintf(hex, sizeof(hex), "%016" PRIx64 "\n", identity);
  if (raw.len <= (size_t)hn || memcmp(raw.ptr, hex, (size_t)hn) != 0) return false;
  size_t last_end = raw.len;
  for (size_t i = (size_t)hn; i < raw.len; i++) {
    if (raw.ptr[i] == '\n' && last_end == raw.len) {
      last_end = i; /* the order values follow; base64url has no control character */
    } else if (raw.ptr[i] < 0x20U || raw.ptr[i] == 0x7FU) {
      return false;
    }
  }
  if (last_end == (size_t)hn) return false;
  *out_last = femu_slice_from_bytes(raw.ptr + (size_t)hn, last_end - (size_t)hn);
  if (last_end == raw.len) return true;
  femu_slice_t cur_b64 = femu_slice_from_bytes(raw.ptr + last_end + 1U, raw.len - last_end - 1U);
  femu_slice_t cur;
  // tmt:ignore[comparison-boundary,integer-threshold] a pre-bound only: 3072 base64 bytes decode past the 1536-byte cursor bound checked next
  if (out_values == NULL || cur_b64.len == 0U || cur_b64.len > 2U * FEMU_FS_MAX_TOKEN_CURSOR_BYTES ||
      femu_base64url_decode(cur_b64, arena, &cur) != FEMU_CRYPTO_OK || cur.len == 0U ||
      cur.len > FEMU_FS_MAX_TOKEN_CURSOR_BYTES) {
    return false;
  }
  return pb_parse_array_value_msg(cur, arena, out_values) && out_values->u.array_val.count > 0U;
}

/* `pageSize`: negative is refused, zero or absent is the default. */
static bool fs_resolve_page_size(int64_t requested, size_t max_page, size_t *out) {
  if (requested < 0 || requested > INT32_MAX) return false;
  size_t ps = requested == 0 ? FEMU_FS_DEFAULT_LIST_PAGE_SIZE : (size_t)requested;
  if (max_page > 0U && ps > max_page) ps = max_page;
  *out = ps;
  return true;
}

typedef struct {
  femu_arena_t *arena;
  size_t prefix_len;
  bool nested_only; /* keep only ids that have something below them */
  femu_slice_t *ids;
  size_t count;
  size_t cap;
  bool oom;
} fs_child_scan_t;

/* Collects the distinct first path segments below a key prefix. Keys sharing a segment are
 * contiguous in the tree, so comparing with the last one kept is enough. */
static bool fs_child_scan_cb(femu_slice_t key, femu_slice_t val, void *user_ctx) {
  (void)val;
  fs_child_scan_t *ctx = (fs_child_scan_t *)user_ctx;
  if (key.len <= ctx->prefix_len) return true;
  const uint8_t *rest = key.ptr + ctx->prefix_len;
  size_t rest_len = key.len - ctx->prefix_len;
  size_t seg_len = 0U;
  while (seg_len < rest_len && rest[seg_len] != '/') seg_len++;
  if (seg_len == 0U || (ctx->nested_only && seg_len == rest_len)) return true;
  femu_slice_t id = femu_slice_from_bytes(rest, seg_len);
  if (ctx->count > 0U && femu_slice_eq(ctx->ids[ctx->count - 1U], id)) return true;
  if (ctx->count == ctx->cap) {
    size_t ncap = ctx->cap == 0U ? 16U : ctx->cap * 2U;
    femu_slice_t *grown = (femu_slice_t *)realloc(ctx->ids, ncap * sizeof(femu_slice_t));
    if (grown == NULL) {
      ctx->oom = true;
      return false;
    }
    ctx->ids = grown;
    ctx->cap = ncap;
  }
  femu_slice_t owned = svc_arena_dup(ctx->arena, id);
  if (owned.ptr == NULL) {
    ctx->oom = true;
    return false;
  }
  ctx->ids[ctx->count++] = owned;
  return true;
}

/* Scans `projects/{p}/databases/{d}/documents/{rel}/` (`rel` may be empty) for the distinct child
 * segments. The caller frees `out->ids`. */
static bool fs_scan_children(const femu_cow_btree_t *tree,
                             femu_slice_t proj,
                             femu_slice_t db,
                             femu_slice_t rel,
                             bool nested_only,
                             femu_arena_t *arena,
                             fs_child_scan_t *out,
                             femu_slice_t *out_prefix) {
  memset(out, 0, sizeof(*out));
  svc_buf_t pb;
  sbuf_init(&pb, arena, 256U);
  (void)sbuf_puts(&pb, "projects/");
  (void)sbuf_put(&pb, proj.ptr, proj.len);
  (void)sbuf_puts(&pb, "/databases/");
  (void)sbuf_put(&pb, db.ptr, db.len);
  (void)sbuf_puts(&pb, "/documents/");
  if (rel.len > 0U) {
    (void)sbuf_put(&pb, rel.ptr, rel.len);
    (void)sbuf_put_byte(&pb, '/');
  }
  femu_slice_t prefix;
  if (!sbuf_finish_arena(&pb, &prefix)) return false;
  uint8_t *hi = (uint8_t *)femu_arena_alloc(arena, prefix.len);
  if (hi == NULL) return false;
  memcpy(hi, prefix.ptr, prefix.len);
  hi[prefix.len - 1U] = '0'; /* '/' + 1 */
  out->arena = arena;
  out->prefix_len = prefix.len;
  out->nested_only = nested_only;
  femu_range_bound_t lo_b = {FEMU_BOUND_INCLUDED, prefix};
  femu_range_bound_t hi_b = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes(hi, prefix.len)};
  (void)femu_btree_range_scan(tree, lo_b, hi_b, false, 0U, 0U, fs_child_scan_cb, out);
  if (out->oom) {
    free(out->ids);
    out->ids = NULL;
    return false;
  }
  *out_prefix = prefix;
  return true;
}

static bool fs_parse_bool_param(femu_slice_t v, bool *out) {
  static const char *const kTrue[] = {"true", "t", "yes", "y", "1"};
  static const char *const kFalse[] = {"false", "f", "no", "n", "0"};
  for (size_t i = 0U; i < sizeof(kTrue) / sizeof(kTrue[0]); i++) {
    if (fs_ascii_ieq(v.ptr, v.len, kTrue[i])) {
      *out = true;
      return true;
    }
    if (fs_ascii_ieq(v.ptr, v.len, kFalse[i])) {
      *out = false;
      return true;
    }
  }
  return false;
}

/* The byte width of the Unicode `White_Space` character at `p[0..n)` (what Rust's `str::trim` and
 * `split_whitespace` skip), or 0: U+0009..U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000..U+200A,
 * U+2028, U+2029, U+202F, U+205F and U+3000. */
static size_t fs_space_width(const uint8_t *p, size_t n) {
  if (p[0] == ' ' || (p[0] >= 0x09U && p[0] <= 0x0DU)) return 1U;
  if (n >= 2U && p[0] == 0xC2U && (p[1] == 0x85U || p[1] == 0xA0U)) return 2U;
  if (n < 3U) return 0U;
  if (p[0] == 0xE1U && p[1] == 0x9AU && p[2] == 0x80U) return 3U;
  if (p[0] == 0xE2U && p[1] == 0x80U &&
      ((p[2] >= 0x80U && p[2] <= 0x8AU) || p[2] == 0xA8U || p[2] == 0xA9U || p[2] == 0xAFU)) {
    return 3U;
  }
  if (p[0] == 0xE2U && p[1] == 0x81U && p[2] == 0x9FU) return 3U;
  if (p[0] == 0xE3U && p[1] == 0x80U && p[2] == 0x80U) return 3U;
  return 0U;
}

/* `ListDocuments.order_by`: comma-separated `field [asc|desc]` clauses (`local.rs` list_order_by). */
static bool fs_parse_list_order_by(femu_slice_t text, femu_query_order_t *orders, size_t cap, size_t *out_count) {
  *out_count = 0U;
  bool blank = true;
  for (size_t i = 0U; i < text.len && blank;) {
    size_t w = fs_space_width(text.ptr + i, text.len - i);
    if (w == 0U) blank = false;
    i += w;
  }
  if (blank) return true;
  size_t pos = 0U;
  for (;;) {
    size_t end = pos;
    while (end < text.len && text.ptr[end] != ',') end++;
    femu_slice_t words[3];
    size_t wc = 0U;
    size_t i = pos;
    while (i < end) {
      size_t w;
      while (i < end && (w = fs_space_width(text.ptr + i, end - i)) > 0U) i += w;
      if (i >= end) break;
      size_t st = i;
      while (i < end && fs_space_width(text.ptr + i, end - i) == 0U) i++;
      if (wc == 3U) return false;
      words[wc++] = femu_slice_from_bytes(text.ptr + st, i - st);
    }
    if (wc == 0U || wc > 2U || *out_count == cap) return false;
    if (!fs_field_path_is_valid(words[0])) return false;
    bool desc = false;
    if (wc == 2U) {
      if (fs_ascii_ieq(words[1].ptr, words[1].len, "desc")) {
        desc = true;
      } else if (!fs_ascii_ieq(words[1].ptr, words[1].len, "asc")) {
        return false;
      }
    }
    /* The query engine denotes the document key by its canonical field path. */
    orders[*out_count].field_path = femu_slice_eq(words[0], femu_slice_from_cstr("`__name__`"))
        ? femu_slice_from_cstr("__name__") : words[0];
    orders[*out_count].descending = desc;
    (*out_count)++;
    if (end >= text.len) return true;
    pos = end + 1U;
  }
}

typedef struct {
  femu_slice_t name;
  const femu_fs_doc_t *doc; /* NULL: a missing document that has descendants */
} fs_listed_doc_t;

static int fs_listed_doc_cmp(const void *a, const void *b) {
  return femu_slice_cmp(((const fs_listed_doc_t *)a)->name, ((const fs_listed_doc_t *)b)->name);
}

#define FS_LIST_FAIL(err) return reply_svc_err(svc, (err), arena, out_status, out_reason, out_content_type, out_body)

/* A `ListDocuments` request, decoded from either transport. */
typedef struct {
  int64_t page_size;      /* as requested; 0 asks for the default */
  bool show_missing;
  bool rest_diagnostics;
  bool grpc;
  bool database_missing;
  femu_slice_t order_by;  /* comma-separated `field [asc|desc]` clauses */
  femu_fs_mask_t mask;
  femu_slice_t page_token; /* empty: the first page */
  bool has_transaction;
  femu_slice_t transaction; /* the raw token */
  bool has_read_time;
  femu_i128_t read_time;
  femu_timestamp_t grpc_read_time;
} fs_list_documents_req_t;

/* One page of a listing: its entries, and the token of the next page (empty when none follows). */
typedef struct {
  const fs_listed_doc_t *entries;
  size_t count;
  femu_slice_t next_page_token;
} fs_list_documents_page_t;

static femu_svc_err_t fs_list_input_error(femu_services_t *svc, const fs_list_documents_req_t *req, const char *message) {
  return req->rest_diagnostics ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message)
                               : fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message);
}

static femu_svc_err_t fs_list_foreign_token(femu_services_t *svc, const fs_list_documents_req_t *req) {
  return req->grpc ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsTokenForeign)
                   : fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsTokenForeign);
}

/* `ListDocuments` of collection `col_id` below `parent_rel`. Authorization is the same `list`
 * proof a query gets, with the page size as the limit the rules see; the names of missing
 * documents are part of that listing. */
static femu_svc_err_t fs_list_documents(femu_services_t *svc,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        femu_slice_t parent_rel,
                                        femu_slice_t col_id,
                                        const fs_list_documents_req_t *req,
                                        const femu_cel_auth_t *auth,
                                        bool admin_bypass,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        fs_list_documents_page_t *out_page) {
  memset(out_page, 0, sizeof(*out_page));
  out_page->next_page_token = femu_slice_from_cstr("");
  size_t page_size = 0U;
  if (!fs_resolve_page_size(req->page_size, FEMU_FS_MAX_LIST_PAGE_SIZE, &page_size)) {
    return fs_list_input_error(svc, req, "Page size must be nonnegative.");
  }
  bool kindless = col_id.len == 0U;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  femu_slice_t order_text = req->order_by;
  /* Show-missing listings refuse any nonempty order text before parsing it. */
  if (req->show_missing && order_text.len != 0U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "cannot specify an order when show_missing is true");
  }
  if (strict && kindless && req->show_missing) {
    return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "collection id must be set when show_missing is true");
  }
  bool show_missing = req->show_missing && !kindless;
  const femu_fs_mask_t mask = req->mask;

  /* The listing a token belongs to: parent, collection, mask, order, `showMissing` and session. */
  uint64_t identity = fs_fnv1a(0xCBF29CE484222325ULL, femu_slice_from_cstr("ListDocuments"));
  identity = fs_fnv1a_session(identity, svc, proj, db);
  identity = fs_fnv1a(identity, proj);
  identity = fs_fnv1a(identity, db);
  identity = fs_fnv1a(identity, parent_rel);
  identity = fs_fnv1a(identity, col_id);
  for (size_t i = 0U; i < mask.count; i++) identity = fs_fnv1a(identity, mask.field_paths[i]);
  identity = fs_fnv1a(identity, order_text);
  identity = fs_fnv1a(identity, femu_slice_from_cstr(show_missing ? "1" : "0"));

  svc_buf_t cb;
  sbuf_init(&cb, arena, 256U);
  (void)sbuf_puts(&cb, "projects/");
  (void)sbuf_put(&cb, proj.ptr, proj.len);
  (void)sbuf_puts(&cb, "/databases/");
  (void)sbuf_put(&cb, db.ptr, db.len);
  (void)sbuf_puts(&cb, "/documents/");
  // tmt:ignore[integer-threshold] a parent document path is at least three bytes (a/b)
  if (parent_rel.len > 0U) {
    (void)sbuf_put(&cb, parent_rel.ptr, parent_rel.len);
    (void)sbuf_put_byte(&cb, '/');
  }
  if (!kindless) {
    (void)sbuf_put(&cb, col_id.ptr, col_id.len);
    (void)sbuf_put_byte(&cb, '/');
  }
  femu_slice_t col_prefix;
  if (!sbuf_finish_arena(&cb, &col_prefix)) return FEMU_SVC_ERR_OOM;

  bool has_after = false;
  femu_slice_t after = femu_slice_from_cstr("");
  femu_value_t after_values;
  memset(&after_values, 0, sizeof(after_values));
  after_values.kind = FEMU_VAL_ARRAY;
  if (req->page_token.len > 0U) {
    if (!fs_page_token_decode(req->page_token, identity, arena, &after, &after_values)) {
      if (!fs_page_token_is_ours(req->page_token, arena)) return fs_list_input_error(svc, req, kFsTokenMalformed);
      return fs_list_foreign_token(svc, req);
    }
    if (after.len <= col_prefix.len || memcmp(after.ptr, col_prefix.ptr, col_prefix.len) != 0) {
      return fs_list_foreign_token(svc, req);
    }
    if (kindless) {
      /* Under the parent prefix, a kindless cursor must name one collection and one document. */
      femu_doc_path_view_t cursor_doc;
      if (femu_firestore_parse_document_path(after, &cursor_doc) != FEMU_PATH_OK ||
          !doc_matches_collection_scope(&cursor_doc, parent_rel, col_id, false)) {
        return fs_list_foreign_token(svc, req);
      }
    } else if (memchr(after.ptr + col_prefix.len, '/', after.len - col_prefix.len) != NULL) {
      return fs_list_foreign_token(svc, req);
    }
    has_after = true;
  }

  if (req->has_transaction && req->has_read_time) {
    return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                   "Invalid value (oneof), oneof field 'consistency_selector' is already set. Cannot set 'transaction'");
  }
  femu_i128_t read_ns;
  if (req->has_read_time) {
    femu_timestamp_t stamp = req->rest_diagnostics ? i128_to_ts(req->read_time) : req->grpc_read_time;
    femu_svc_err_t err = fs_check_read_time(svc, proj, db, stamp, now, &read_ns);
    if (err != FEMU_SVC_OK) return err;
  } else if (req->database_missing && req->has_transaction) {
    return tx_refuse_missing_database_read(svc, proj, db, req->transaction);
  }

  /* As many clauses as the text has commas plus one, with no other bound (`local.rs` list_order_by). */
  size_t order_cap = 1U;
  for (size_t i = 0U; i < order_text.len; i++) order_cap += order_text.ptr[i] == ',' ? 1U : 0U;
  femu_query_order_t *orders = (femu_query_order_t *)femu_arena_alloc(arena, order_cap * sizeof(femu_query_order_t));
  if (orders == NULL) return FEMU_SVC_ERR_OOM;
  size_t order_cnt = 0U;
  if (!fs_parse_list_order_by(order_text, orders, order_cap, &order_cnt)) {
    return fs_list_input_error(svc, req,
                               fs_fmt(arena, "Invalid order by clause \"%.*s\".", (int)order_text.len, (const char *)order_text.ptr));
  }
  /* Production refuses a field ordered twice (`order-and-mask#order-by-duplicate`); the emulator profile orders by
   * the first. */
  if (strict) {
    for (size_t i = 1U; i < order_cnt; i++) {
      for (size_t j = 0U; j < i; j++) {
        if (femu_slice_eq(orders[i].field_path, orders[j].field_path)) {
          return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                         fs_fmt(arena, "order by clause cannot contain duplicate fields %.*s",
                                (int)orders[i].field_path.len, (const char *)orders[i].field_path.ptr));
        }
      }
    }
    if (kindless) {
      for (size_t i = 0U; i < order_cnt; i++) {
        if (orders[i].descending || !femu_slice_eq(orders[i].field_path, femu_slice_from_cstr("__name__"))) {
          return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "kind is required for all orders except __key__ ascending");
        }
      }
    }
  }
  femu_structured_query_t sq;
  memset(&sq, 0, sizeof(sq));
  sq.parent_doc = parent_rel;
  sq.collection_id = col_id;
  sq.order_by = orders;
  sq.order_count = order_cnt;
  femu_svc_err_t shape_err = validate_structured_query(svc, arena, &sq, proj, db);
  if (shape_err != FEMU_SVC_OK) return shape_err;

  /* The order a cursor follows: the explicit clauses, then `__name__` unless one of them is it. */
  size_t cursor_arity = order_cnt;
  // tmt:ignore[comparison-boundary,comparison-margin] one more step reads past the clauses and can only break out of the loop
  for (size_t i = 0U; i < order_cnt; i++) {
    if (femu_slice_eq(orders[i].field_path, femu_slice_from_cstr("__name__"))) break;
    if (i + 1U == order_cnt) cursor_arity = order_cnt + 1U;
  }

  size_t given = after_values.u.array_val.count;
  if (given > 0U) {
    /* Order values, when the token has them: one per clause of the order, ending in the name of
     * the entry itself. */
    const femu_value_t *last_value = &after_values.u.array_val.items[given - 1U];
    if (order_cnt == 0U || given != cursor_arity || last_value->kind != FEMU_VAL_REFERENCE ||
        !femu_slice_eq(last_value->u.slice_val, after)) {
      return fs_list_foreign_token(svc, req);
    }
  }
  if (req->database_missing) return FEMU_SVC_ERR_NOT_FOUND;

  const femu_cow_btree_t *rtree = svc->firestore_store;
  femu_tx_entry_t *rtx = NULL;
  if (req->has_transaction) {
    femu_svc_err_t te = tx_touch_for_read(svc, proj, db, req->transaction, now, &rtx, &rtree, &read_ns);
    if (te != FEMU_SVC_OK) return te;
  } else if (req->has_read_time) {
    femu_svc_err_t rte = lookup_read_time_tree(svc, proj, db, read_ns, &rtree);
    if (rte != FEMU_SVC_OK) return rte;
  }

  if (order_cnt == 1U && orders[0].descending &&
      femu_slice_eq(orders[0].field_path, femu_slice_from_cstr("__name__"))) {
    femu_svc_err_t index_err =
        fs_index_gate(svc, proj, db, &sq, false, NULL, 0U, FS_EXPLAIN_NONE, now, arena, NULL);
    if (index_err != FEMU_SVC_OK) return index_err;
  }

  /* The rules judge the page (`request.query.limit` = page size); the scan itself is unlimited so
   * the token applies before truncation. */
  femu_structured_query_t proof = sq;
  proof.has_limit = true;
  proof.limit = (uint32_t)page_size;
  femu_svc_err_t auth_err =
      authorize_query_from_constraints(svc, proj, db, &proof, rtree, auth, admin_bypass, now, arena, kindless);
  if (auth_err != FEMU_SVC_OK) return auth_err;

  /* A token with order values continues after them (`local.rs`: `page_query.start_at`); the proof
   * above and the read a transaction records are of the listing without the cursor. */
  femu_structured_query_t page_query = sq;
  femu_value_t implicit_name = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = after};
  if (has_after && kindless && order_cnt == 0U) {
    /* The query orders document references by path segment, including across collection IDs. */
    after_values.u.array_val.items = &implicit_name;
    after_values.u.array_val.count = 1U;
  }
  bool after_by_values = has_after && after_values.u.array_val.count > 0U;
  if (after_by_values) {
    page_query.start_at.present = true;
    page_query.start_at.before = false;
    page_query.start_at.values = after_values.u.array_val.items;
    page_query.start_at.value_count = after_values.u.array_val.count;
    /* The token's values include the document name: state the implied `__name__` order (in the last order's
     * direction) explicitly, since the strict profile positions a cursor against the explicit order only. */
    if (page_query.start_at.value_count > sq.order_count) {
      femu_query_order_t *ords =
          (femu_query_order_t *)femu_arena_alloc(arena, (sq.order_count + 1U) * sizeof(femu_query_order_t));
      if (ords == NULL) return FEMU_SVC_ERR_OOM;
      for (size_t i = 0U; i < sq.order_count; i++) ords[i] = sq.order_by[i];
      ords[sq.order_count].field_path = femu_slice_from_cstr("__name__");
      ords[sq.order_count].descending = sq.order_count > 0U && sq.order_by[sq.order_count - 1U].descending;
      page_query.order_by = ords;
      page_query.order_count = sq.order_count + 1U;
    }
  }
  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;
  femu_svc_err_t qerr =
      femu_fs_run_query_ex(svc, proj, db, &page_query, rtree, false, false, auth, true, now, arena, &docs, &dcnt, NULL);
  if (qerr != FEMU_SVC_OK) return qerr;
  if (rtx != NULL && !tx_record_query_read(svc, rtx, proj, db, &sq, now, arena)) return FEMU_SVC_ERR_OOM;

  fs_child_scan_t parents;
  memset(&parents, 0, sizeof(parents));
  if (show_missing) {
    svc_buf_t rel;
    sbuf_init(&rel, arena, 128U);
    // tmt:ignore[integer-threshold] a parent document path is at least three bytes (a/b)
    if (parent_rel.len > 0U) {
      (void)sbuf_put(&rel, parent_rel.ptr, parent_rel.len);
      (void)sbuf_put_byte(&rel, '/');
    }
    (void)sbuf_put(&rel, col_id.ptr, col_id.len);
    femu_slice_t rel_sl;
    femu_slice_t scan_prefix;
    if (!sbuf_finish_arena(&rel, &rel_sl) ||
        !fs_scan_children(rtree, proj, db, rel_sl, true, arena, &parents, &scan_prefix)) {
      return FEMU_SVC_ERR_OOM;
    }
  }
  size_t total_cap = dcnt + parents.count;
  fs_listed_doc_t *listed = NULL;
  size_t listed_cnt = 0U;
  // tmt:ignore[comparison-boundary] the arena gives a usable pointer for a zero-size request, and nothing is written to it
  if (total_cap > 0U) {
    listed = (fs_listed_doc_t *)femu_arena_alloc(arena, total_cap * sizeof(fs_listed_doc_t));
    if (listed == NULL) {
      free(parents.ids);
      return FEMU_SVC_ERR_OOM;
    }
  }
  for (size_t i = 0U; i < dcnt; i++) {
    listed[listed_cnt].name = docs[i].name;
    listed[listed_cnt].doc = &docs[i];
    listed_cnt++;
  }
  for (size_t i = 0U; i < parents.count; i++) {
    svc_buf_t nb;
    sbuf_init(&nb, arena, col_prefix.len + parents.ids[i].len + 1U);
    (void)sbuf_put(&nb, col_prefix.ptr, col_prefix.len);
    (void)sbuf_put(&nb, parents.ids[i].ptr, parents.ids[i].len);
    femu_slice_t full;
    bool exists = false;
    femu_fs_doc_t probe;
    if (!sbuf_finish_arena(&nb, &full) || !load_stored_doc(rtree, full, arena, &exists, &probe)) {
      free(parents.ids);
      return FEMU_SVC_ERR_OOM;
    }
    if (exists) continue;
    listed[listed_cnt].name = full;
    listed[listed_cnt].doc = NULL;
    listed_cnt++;
  }
  free(parents.ids);
  // tmt:ignore[comparison-boundary] sorting one entry changes nothing
  if (show_missing && listed_cnt > 1U) {
    qsort(listed, listed_cnt, sizeof(fs_listed_doc_t), fs_listed_doc_cmp);
  }

  size_t first = 0U;
  if (has_after && !after_by_values) {
    if (order_cnt == 0U) {
      while (first < listed_cnt && femu_slice_cmp(listed[first].name, after) <= 0) first++;
    } else {
      /* A token whose order values were past the bound: after the named document at its place in
       * the order; one that left the result restarts (`local.rs` cursor_after_document). */
      for (size_t i = 0U; i < listed_cnt; i++) {
        if (femu_slice_eq(listed[i].name, after)) {
          first = i + 1U;
          break;
        }
      }
    }
  }
  size_t remaining = listed_cnt - first;
  // tmt:ignore[comparison-boundary,comparison-margin] equal counts give the same page
  size_t emit = remaining > page_size ? page_size : remaining;

  out_page->entries = emit > 0U ? &listed[first] : NULL;
  out_page->count = emit;
  /* A token only while something follows the page. */
  // tmt:ignore[comparison-boundary] a page size is at least one, so emit is 0 only when nothing remains
  if (emit > 0U && remaining > emit) {
    const fs_listed_doc_t *last_entry = &listed[first + emit - 1U];
    femu_value_t order_values;
    memset(&order_values, 0, sizeof(order_values));
    order_values.kind = FEMU_VAL_ARRAY;
    // tmt:ignore[comparison-boundary] without clauses the arity is 0 and the token gets an empty value list, which is written as none
    if (order_cnt > 0U && last_entry->doc != NULL) {
      femu_value_t *items = (femu_value_t *)femu_arena_alloc(arena, cursor_arity * sizeof(femu_value_t));
      if (items == NULL) return FEMU_SVC_ERR_OOM;
      size_t filled = 0U;
      for (size_t i = 0U; i < cursor_arity; i++) {
        femu_value_t name_tmp;
        const femu_value_t *ov = resolve_doc_field_or_name(
            last_entry->doc, i < order_cnt ? orders[i].field_path : femu_slice_from_cstr("__name__"), &name_tmp);
        if (ov == NULL) break;
        items[filled++] = *ov;
      }
      if (filled == cursor_arity) {
        order_values.u.array_val.items = items;
        order_values.u.array_val.count = filled;
      }
    }
    if (!fs_page_token_encode(identity, last_entry->name, &order_values, arena, &out_page->next_page_token)) {
      return FEMU_SVC_ERR_OOM;
    }
  }
  return FEMU_SVC_OK;
}

/* Rust binds sorted names, so a strict proto alias outranks the camel-case spelling.
 * Within either spelling the last occurrence wins, even when its value is empty. */
static bool fs_list_query_scalar(const fs_query_parameters_t *qp, const char *name, const char *alias, femu_slice_t *out) {
  femu_slice_t canonical = femu_slice_from_cstr(name);
  femu_slice_t proto = alias != NULL ? femu_slice_from_cstr(alias) : femu_slice_from_bytes(NULL, 0U);
  bool found = false;
  for (size_t i = qp->count; i > 0U; i--) {
    size_t index = i - 1U;
    if (alias != NULL && femu_slice_eq(qp->keys[index], proto)) {
      *out = qp->vals[index];
      return true;
    }
    if (!found && femu_slice_eq(qp->keys[index], canonical)) {
      *out = qp->vals[index];
      found = true;
    }
  }
  return found;
}

static const char *fs_tc_timestamp_problem(femu_slice_t text);

static bool fs_reply_list_diagnostic(svc_buf_t *message,
                                     const char *field,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_ct,
                                     femu_slice_t *out_body) {
  femu_arena_t *arena = message->arena;
  femu_slice_t text;
  if (sbuf_finish_arena(message, &text)) {
    svc_buf_t b;
    sbuf_init(&b, arena, 256U);
    (void)sbuf_puts(&b, "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":");
    (void)sbuf_put_json_str(&b, text);
    if (field != NULL) {
      (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\","
                         "\"fieldViolations\":[{");
      if (field[0] != '\0') {
        (void)sbuf_puts(&b, "\"field\":");
        (void)sbuf_put_json_str(&b, femu_slice_from_cstr(field));
        (void)sbuf_put_byte(&b, ',');
      }
      (void)sbuf_puts(&b, "\"description\":");
      (void)sbuf_put_json_str(&b, text);
      (void)sbuf_puts(&b, "}]}]");
    }
    (void)sbuf_puts(&b, "}}");
    if (sbuf_finish_arena(&b, out_body)) {
      *out_status = 400U;
      *out_reason = "Bad Request";
      *out_ct = "application/json";
      return true;
    }
  }
  return reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
}

static void fs_list_parameter_message(svc_buf_t *b, const char *field, const char *type, femu_slice_t value) {
  (void)sbuf_puts(b, "Invalid value at '");
  (void)sbuf_puts(b, field);
  (void)sbuf_puts(b, "' (");
  (void)sbuf_puts(b, type);
  (void)sbuf_puts(b, "), \"");
  bool cut;
  int n = fs_echo_len(value, &cut);
  (void)sbuf_put(b, value.ptr, (size_t)n);
  if (cut) (void)sbuf_puts(b, "...");
  (void)sbuf_put_byte(b, '"');
}

/* REST `ListDocuments`: the request from the query string, the page as JSON. */
static bool rest_list_documents(femu_services_t *svc,
                                femu_slice_t proj,
                                femu_slice_t db,
                                femu_slice_t parent_rel,
                                femu_slice_t col_id,
                                const femu_qparams_t *qp,
                                femu_slice_t raw_query,
                                const femu_cel_auth_t *auth,
                                bool admin_bypass,
                                bool database_missing,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                uint16_t *out_status,
                                const char **out_reason,
                                const char **out_content_type,
                                femu_slice_t *out_body) {
  fs_query_parameters_t params = {qp->keys, qp->vals, qp->count};
  /* Only a ListDocuments query can grow beyond the fixed shared scratch array. */
  if (qp->count == sizeof(qp->keys) / sizeof(qp->keys[0])) {
    size_t count = femu_svc_count_qparams(raw_query);
    if (count > qp->count) {
      femu_slice_t *storage = femu_arena_calloc(arena, count, 2U * sizeof(*storage));
      if (storage == NULL) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
      femu_slice_t *values = storage + count;
      size_t parsed = femu_svc_parse_qparams_into(raw_query, arena, storage, values, count);
      if (arena->allocation_failed) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
      params = (fs_query_parameters_t){storage, values, parsed};
    }
  }

  fs_list_documents_req_t lreq;
  memset(&lreq, 0, sizeof(lreq));
  lreq.rest_diagnostics = true;
  lreq.database_missing = database_missing;
  const bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  femu_slice_t v;
  if (fs_list_query_scalar(&params, "pageSize", strict ? "page_size" : NULL, &v)) {
    /* The transcoder reads a signed int32 in either profile, with one optional sign. */
    bool plus = v.len > 0U && v.ptr[0] == '+';
    femu_slice_t digits = plus ? femu_slice_from_bytes(v.ptr + 1U, v.len - 1U) : v;
    if ((plus && digits.len > 0U && digits.ptr[0] == '-') || !parse_i64_decimal_slice(digits, &lreq.page_size) ||
        lreq.page_size > INT32_MAX || lreq.page_size < INT32_MIN) {
      svc_buf_t message;
      sbuf_init(&message, arena, 128U);
      fs_list_parameter_message(&message, "page_size", "TYPE_INT32", v);
      return fs_reply_list_diagnostic(&message, "page_size", out_status, out_reason, out_content_type, out_body);
    }
  }
  if (fs_list_query_scalar(&params, "showMissing", strict ? "show_missing" : NULL, &v) && !fs_parse_bool_param(v, &lreq.show_missing)) {
    svc_buf_t message;
    sbuf_init(&message, arena, 128U);
    fs_list_parameter_message(&message, "show_missing", "TYPE_BOOL", v);
    return fs_reply_list_diagnostic(&message, "show_missing", out_status, out_reason, out_content_type, out_body);
  }
  lreq.order_by = femu_slice_from_cstr("");
  (void)fs_list_query_scalar(&params, "orderBy", strict ? "order_by" : NULL, &lreq.order_by);
  femu_fs_precond_t pc_unused;
  if (!extract_query_mask_entries(&params, "mask.fieldPaths", strict ? "mask.field_paths" : NULL, arena, &lreq.mask, &pc_unused)) {
    FS_LIST_FAIL(arena->allocation_failed ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT);
  }
  femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &lreq.mask, true);
  if (mask_err != FEMU_SVC_OK) FS_LIST_FAIL(mask_err);
  lreq.page_token = femu_slice_from_cstr("");
  (void)fs_list_query_scalar(&params, "pageToken", strict ? "page_token" : NULL, &lreq.page_token);
  femu_slice_t q_tx = femu_slice_from_cstr("");
  femu_slice_t q_rt = femu_slice_from_cstr("");
  lreq.has_transaction = fs_list_query_scalar(&params, "transaction", NULL, &q_tx);
  lreq.has_read_time = fs_list_query_scalar(&params, "readTime", strict ? "read_time" : NULL, &q_rt);
  size_t offset = 0U;
  bool bad_time = lreq.has_read_time && femu_parse_rfc3339(q_rt, &lreq.read_time, &offset) != FEMU_CLOCK_OK;
  const char *problem = strict && bad_time ? fs_tc_timestamp_problem(q_rt) : NULL;
  if (problem != NULL || (lreq.has_transaction && lreq.has_read_time)) {
    svc_buf_t message;
    sbuf_init(&message, arena, 256U);
    if (problem != NULL) {
      (void)sbuf_puts(&message, "Invalid value at 'read_time' (type.googleapis.com/google.protobuf.Timestamp), "
                               "Field 'read_time', ");
      (void)sbuf_puts(&message, problem);
      return fs_reply_list_diagnostic(&message, "read_time", out_status, out_reason, out_content_type, out_body);
    }
    (void)sbuf_puts(&message,
                    "Invalid value (oneof), oneof field 'consistency_selector' is already set. Cannot set 'transaction'");
    return fs_reply_list_diagnostic(&message, "", out_status, out_reason, out_content_type, out_body);
  }
  if (lreq.has_transaction) {
    if (q_tx.len == 0U) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "missing transaction",
                            out_status, out_reason, out_content_type, out_body);
    }
    femu_crypto_err_t result = femu_base64_std_decode(q_tx, arena, &lreq.transaction);
    if (result == FEMU_CRYPTO_ERR_OOM) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
    if (result != FEMU_CRYPTO_OK) {
      svc_buf_t message;
      sbuf_init(&message, arena, 128U);
      (void)sbuf_puts(&message, "Invalid value at 'transaction' (TYPE_BYTES), Base64 decoding failed for ");
      (void)sbuf_put_json_str(&message, q_tx);
      return fs_reply_list_diagnostic(&message, NULL, out_status, out_reason, out_content_type, out_body);
    }
  }
  if (bad_time) {
    svc_buf_t message;
    sbuf_init(&message, arena, 256U);
    (void)sbuf_puts(&message, "invalid timestamp ");
    fs_put_rust_debug_str(&message, q_rt);
    const char *suffix = fs_fmt(arena, ": invalid RFC 3339 timestamp at byte %zu: expected %s",
                               offset, femu_rfc3339_expected(q_rt, offset));
    if (suffix == NULL) message.oom = true;
    else (void)sbuf_puts(&message, suffix);
    return fs_reply_list_diagnostic(&message, NULL, out_status, out_reason, out_content_type, out_body);
  }
  fs_list_documents_page_t page;
  femu_svc_err_t lerr =
      fs_list_documents(svc, proj, db, parent_rel, col_id, &lreq, auth, admin_bypass, now, arena, &page);
  if (lerr != FEMU_SVC_OK) FS_LIST_FAIL(lerr);

  svc_buf_t rb;
  sbuf_init(&rb, arena, 256U);
  (void)sbuf_put_byte(&rb, '{');
  if (page.count > 0U) {
    (void)sbuf_puts(&rb, "\"documents\":[");
    for (size_t i = 0U; i < page.count; i++) {
      const fs_listed_doc_t *entry = &page.entries[i];
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      if (entry->doc == NULL) {
        (void)sbuf_puts(&rb, "{\"name\":");
        (void)sbuf_put_json_str(&rb, entry->name);
        (void)sbuf_put_byte(&rb, '}');
        continue;
      }
      femu_slice_t dj;
      // tmt:ignore[comparison-boundary] apply_projection_mask treats a mask with no paths as none
      if (!femu_fs_doc_to_json(entry->doc, lreq.mask.count > 0U ? &lreq.mask : NULL, arena, &dj)) {
        sbuf_free(&rb);
        FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
      }
      (void)sbuf_put(&rb, dj.ptr, dj.len);
    }
    (void)sbuf_put_byte(&rb, ']');
    // tmt:ignore[integer-threshold] a page token is base64 of a hash and a name, never one character
    if (page.next_page_token.len > 0U) {
      (void)sbuf_puts(&rb, ",\"nextPageToken\":");
      (void)sbuf_put_json_str(&rb, page.next_page_token);
    }
  }
  (void)sbuf_put_byte(&rb, '}');
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* A JSON int32 as proto3 JSON writes it: a number or its decimal text. Absent and null are 0. */
static bool fs_json_int32(const femu_json_val_t *jv, int64_t *out) {
  *out = 0LL;
  if (jv == NULL || jv->kind == FEMU_JSON_NULL) return true;
  int64_t n = 0LL;
  if (jv->kind == FEMU_JSON_INT64) {
    n = jv->u.int64_val;
  } else if (jv->kind == FEMU_JSON_STRING) {
    if (!parse_i64_decimal_slice(jv->u.str_val, &n)) return false;
  } else {
    return false;
  }
  if (n < INT32_MIN || n > INT32_MAX) return false;
  *out = n;
  return true;
}

static bool fs_json_keys_within(const femu_json_val_t *obj, const char *const *allowed, size_t allowed_cnt) {
  for (size_t i = 0U; i < obj->u.object_val.count; i++) {
    bool known = false;
    for (size_t k = 0U; k < allowed_cnt && !known; k++) {
      known = femu_slice_eq(obj->u.object_val.members[i].key, femu_slice_from_cstr(allowed[k]));
    }
    if (!known) return false;
  }
  return true;
}

/* These methods have no Security Rules method of their own. With a ruleset loaded only the owner
 * may call them, whatever the rules allow; without one, anyone may, unless requests without a
 * ruleset are refused (strict) (reference `rules.rs` require_owner). */
static bool fs_owner_only_refuses(const femu_services_t *svc, bool admin_bypass) {
  femu_slice_t def = femu_slice_from_cstr("(default)");
  return (svc->active_rules != NULL || fs_unruled_refuses(svc, def)) && !admin_bypass;
}

/* The listing a `ListCollectionIds` token belongs to: a cursor of collection ids within one
 * database and session, which the reference continues under another parent. */
static uint64_t fs_collection_ids_identity(const femu_services_t *svc, femu_slice_t proj, femu_slice_t db) {
  uint64_t identity = fs_fnv1a(0xCBF29CE484222325ULL, femu_slice_from_cstr("ListCollectionIds"));
  identity = fs_fnv1a_session(identity, svc, proj, db);
  return fs_fnv1a(fs_fnv1a(identity, proj), db);
}

/* One page of the collection ids directly below `parent_rel` (empty: the database root) in
 * `rtree`, after `after` when `has_after`. `*out_token` is empty unless more ids follow. */
static femu_svc_err_t fs_collection_ids_page(const femu_services_t *svc,
                                             const femu_cow_btree_t *rtree,
                                             femu_slice_t proj,
                                             femu_slice_t db,
                                             femu_slice_t parent_rel,
                                             size_t page_size,
                                             bool has_after,
                                             femu_slice_t after,
                                             femu_arena_t *arena,
                                             femu_slice_t **out_ids,
                                             size_t *out_count,
                                             femu_slice_t *out_token) {
  *out_ids = NULL;
  *out_count = 0U;
  *out_token = femu_slice_from_cstr("");
  fs_child_scan_t ids;
  femu_slice_t scan_prefix;
  if (!fs_scan_children(rtree, proj, db, parent_rel, false, arena, &ids, &scan_prefix)) return FEMU_SVC_ERR_OOM;
  // tmt:ignore[comparison-boundary] sorting one id changes nothing
  if (ids.count > 1U) qsort(ids.ids, ids.count, sizeof(femu_slice_t), fs_slice_qsort_cmp);
  size_t first = 0U;
  while (has_after && first < ids.count && femu_slice_cmp(ids.ids[first], after) <= 0) first++;
  size_t remaining = ids.count - first;
  // tmt:ignore[comparison-boundary,comparison-margin] equal counts give the same page
  size_t emit = remaining > page_size ? page_size : remaining;
  bool ok = true;
  // tmt:ignore[comparison-boundary] an empty page copies nothing and gets no token either way
  if (emit > 0U) {
    femu_slice_t *page = (femu_slice_t *)femu_arena_alloc(arena, emit * sizeof(femu_slice_t));
    ok = page != NULL;
    if (ok) {
      memcpy(page, ids.ids + first, emit * sizeof(femu_slice_t));
      *out_ids = page;
      *out_count = emit;
      if (remaining > emit) {
        ok = fs_page_token_encode(fs_collection_ids_identity(svc, proj, db), page[emit - 1U], NULL, arena, out_token);
      }
    }
  }
  free(ids.ids);
  return ok ? FEMU_SVC_OK : FEMU_SVC_ERR_OOM;
}

/* REST `:listCollectionIds` below the database root (`parent_rel` empty) or a document. */
static bool fs_tc_integer(const femu_json_val_t *v, int64_t min, int64_t max, int64_t *out);
static bool fs_reply_collection_ids_transcoder_refusal(const femu_json_val_t *body,
                                                       femu_arena_t *arena,
                                                       uint16_t *out_status,
                                                       const char **out_reason,
                                                       const char **out_ct,
                                                       femu_slice_t *out_body);

static bool rest_list_collection_ids(femu_services_t *svc,
                                     femu_slice_t proj,
                                     femu_slice_t db,
                                     femu_slice_t parent_rel,
                                     femu_slice_t body,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  static const char *const kKeys[] = {"pageSize", "pageToken", "readTime", "requestOptions"};
  static const char *const kProtoKeys[] = {"page_size", "page_token", "read_time", "request_options"};
  femu_json_val_t jbody;
  femu_json_err_t jerr = femu_json_parse(body.len > 0U ? body : femu_slice_from_cstr("{}"), arena, &jbody);
  if (jerr == FEMU_JSON_ERR_OOM) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
    return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", kFsPayloadInvalid,
                          out_status, out_reason, out_content_type, out_body);
  }
  const bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (strict && fs_reply_collection_ids_transcoder_refusal(&jbody, arena, out_status, out_reason,
                                                         out_content_type, out_body)) {
    return true;
  }
  femu_json_member_t normalized[sizeof(kKeys) / sizeof(kKeys[0])];
  const femu_json_val_t *jparent = femu_json_object_get(&jbody, femu_slice_from_cstr("parent"));
  size_t recognized = (size_t)(strict && jparent != NULL && jparent->kind == FEMU_JSON_NULL);
  size_t field_count = 0U;
  for (size_t i = 0U; i < sizeof(kKeys) / sizeof(kKeys[0]); i++) {
    femu_slice_t key = femu_slice_from_cstr(kKeys[i]);
    const femu_json_val_t *canonical = femu_json_object_get(&jbody, key);
    const femu_json_val_t *proto = strict ? femu_json_object_get(&jbody, femu_slice_from_cstr(kProtoKeys[i])) : NULL;
    recognized += (size_t)(canonical != NULL) + (size_t)(proto != NULL);
    /* The transcoder skips nulls and visits canonical keys before their proto aliases. */
    const femu_json_val_t *value = proto != NULL && proto->kind != FEMU_JSON_NULL ? proto : canonical;
    if (value != NULL) normalized[field_count++] = (femu_json_member_t){key, value};
  }
  if (recognized != jbody.u.object_val.count) {
    return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", kFsPayloadInvalid,
                          out_status, out_reason, out_content_type, out_body);
  }
  jbody.u.object_val.members = normalized;
  jbody.u.object_val.count = field_count;
  if (!fs_parent_doc_is_valid(parent_rel)) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  if (fs_owner_only_refuses(svc, admin_bypass)) FS_LIST_FAIL(FEMU_SVC_ERR_PERMISSION_DENIED);

  int64_t requested = 0LL;
  size_t page_size = 0U;
  const femu_json_val_t *jsize = femu_json_object_get(&jbody, femu_slice_from_cstr("pageSize"));
  const bool size_ok = strict ? (jsize == NULL || jsize->kind == FEMU_JSON_NULL ||
                                fs_tc_integer(jsize, INT32_MIN, INT32_MAX, &requested))
                              : fs_json_int32(jsize, &requested);
  if (!size_ok || !fs_resolve_page_size(requested, 0U, &page_size)) {
    FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  }
  bool has_after = false;
  femu_slice_t after = femu_slice_from_cstr("");
  const femu_json_val_t *jtok = femu_json_object_get(&jbody, femu_slice_from_cstr("pageToken"));
  if (jtok != NULL && jtok->kind != FEMU_JSON_NULL) {
    if (jtok->kind != FEMU_JSON_STRING) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
    if (jtok->u.str_val.len > 0U) {
      if (!fs_page_token_decode(jtok->u.str_val, fs_collection_ids_identity(svc, proj, db), arena, &after, NULL)) {
        if (fs_page_token_is_ours(jtok->u.str_val, arena)) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", kFsTokenForeign,
                                out_status, out_reason, out_content_type, out_body);
        }
        FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
      }
      has_after = true;
    }
  }
  femu_tx_entry_t *rtx = NULL;
  const femu_cow_btree_t *rtree = svc->firestore_store;
  femu_i128_t read_ns;
  femu_slice_t new_tx_b64 = femu_slice_from_cstr("");
  /* Latest listings sample the current snapshot without advancing the write floor. */
  femu_svc_err_t cerr =
      parse_json_read_consistency(svc, admin_bypass, proj, db, &jbody, false, false, now, arena, &rtx, &rtree, &read_ns, &new_tx_b64);
  if (cerr != FEMU_SVC_OK) FS_LIST_FAIL(cerr);

  femu_slice_t *ids = NULL;
  size_t count = 0U;
  femu_slice_t tok;
  femu_svc_err_t perr =
      fs_collection_ids_page(svc, rtree, proj, db, parent_rel, page_size, has_after, after, arena, &ids, &count, &tok);
  if (perr != FEMU_SVC_OK) FS_LIST_FAIL(perr);

  svc_buf_t rb;
  sbuf_init(&rb, arena, 128U);
  (void)sbuf_put_byte(&rb, '{');
  if (count > 0U) {
    (void)sbuf_puts(&rb, "\"collectionIds\":[");
    for (size_t i = 0U; i < count; i++) {
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      (void)sbuf_put_json_str(&rb, ids[i]);
    }
    (void)sbuf_put_byte(&rb, ']');
    if (tok.len > 0U) {
      (void)sbuf_puts(&rb, ",\"nextPageToken\":");
      (void)sbuf_put_json_str(&rb, tok);
    }
  }
  (void)sbuf_put_byte(&rb, '}');
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* --- PartitionQuery (reference `partition.rs`, `local.rs` partition_query, `rest/mod.rs`) ---
 *
 * A collection group ordered by `__name__` is split at sampled keys: a key is a sample when an
 * FNV-1a hash of its relative path is a multiple of 141; a request for `partitionCount` cursors
 * gets that many samples in the order of a second hash, returned in key order. A small group has no
 * sample, and so no cursor. The official emulator answers UNIMPLEMENTED; the reference serves it. */

#define FS_PARTITION_SAMPLE_ONE_IN 141U
#define FS_PARTITION_SHAPE_REFUSAL                                                                          \
  "PartitionQuery requires a collection group query ordered by __name__ only (no filters, order bys, limits, " \
  "offsets or cursors)"

/* FNV-1a over `salt`, then the bytes of `rel` (`collection/document/...`), as `partition.rs` key_hash. */
static uint64_t fs_partition_key_hash(const char *salt, femu_slice_t rel) {
  uint64_t h = 0xCBF29CE484222325ULL;
  for (const char *p = salt; *p != '\0'; p++) h = (h ^ (uint64_t)(uint8_t)*p) * 0x00000100000001B3ULL;
  for (size_t i = 0U; i < rel.len; i++) h = (h ^ (uint64_t)rel.ptr[i]) * 0x00000100000001B3ULL;
  return h;
}

typedef struct {
  uint64_t priority;
  size_t index; /* Position in key order */
} fs_partition_sample_t;

static int fs_partition_sample_cmp(const void *a, const void *b) {
  const fs_partition_sample_t *x = (const fs_partition_sample_t *)a;
  const fs_partition_sample_t *y = (const fs_partition_sample_t *)b;
  if (x->priority != y->priority) return x->priority < y->priority ? -1 : 1;
  return x->index < y->index ? -1 : (x->index > y->index ? 1 : 0);
}

static int fs_size_cmp(const void *a, const void *b) {
  size_t x = *(const size_t *)a;
  size_t y = *(const size_t *)b;
  return x < y ? -1 : (x > y ? 1 : 0);
}

bool femu_fs_partition_is_sample(femu_slice_t relative_path) {
  return fs_partition_key_hash("sample", relative_path) % FS_PARTITION_SAMPLE_ONE_IN == 0U;
}

femu_svc_err_t femu_fs_partition_cursors(const femu_slice_t *names,
                                         size_t name_count,
                                         size_t count,
                                         femu_arena_t *arena,
                                         size_t **out_idx,
                                         size_t *out_n) {
  *out_idx = NULL;
  *out_n = 0U;
  if (name_count == 0U || count == 0U) return FEMU_SVC_OK;
  fs_partition_sample_t *samples =
      (fs_partition_sample_t *)femu_arena_alloc(arena, name_count * sizeof(fs_partition_sample_t));
  if (samples == NULL) return FEMU_SVC_ERR_OOM;
  size_t n = 0U;
  for (size_t i = 0U; i < name_count; i++) {
    femu_doc_path_view_t vw;
    if (femu_firestore_parse_document_path(names[i], &vw) != FEMU_PATH_OK) continue;
    if (!femu_fs_partition_is_sample(vw.relative_path)) continue;
    samples[n].priority = fs_partition_key_hash("priority", vw.relative_path);
    samples[n].index = i;
    n++;
  }
  if (n == 0U) return FEMU_SVC_OK;
  qsort(samples, n, sizeof(samples[0]), fs_partition_sample_cmp);
  size_t take = n < count ? n : count;
  size_t *idx = (size_t *)femu_arena_alloc(arena, take * sizeof(size_t));
  if (idx == NULL) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0U; i < take; i++) idx[i] = samples[i].index;
  qsort(idx, take, sizeof(size_t), fs_size_cmp);
  *out_idx = idx;
  *out_n = take;
  return FEMU_SVC_OK;
}

static bool fs_partition_key(femu_slice_t field) {
  return femu_slice_eq(field, femu_slice_from_cstr("__name__")) ||
         femu_slice_eq(field, femu_slice_from_cstr("`__name__`"));
}

static bool fs_partition_has_unary_key(const femu_query_filter_t *filter) {
  if (filter == NULL) return false;
  if (fs_filter_is_leaf(filter))
    return femu_partition_unary_key(filter->kind == FEMU_FILTER_UNARY, fs_partition_key(filter->field_path));
  for (size_t i = 0U; i < filter->sub_count; i++) {
    if (fs_partition_has_unary_key(&filter->subfilters[i])) return true;
  }
  return false;
}

const char *femu_fs_partition_check_query(const femu_structured_query_t *sq,
                                          bool production_refusals,
                                          bool *out_split) {
  *out_split = false;
  if (sq->collection_id.len == 0U && sq->all_descendants) return NULL;
  if (!sq->all_descendants) return "Query must select all descendant collections.";
  if (sq->has_limit) return "Query limit is not supported.";
  if (sq->offset != 0U) return "Query offset is not supported.";
  /* Only production refuses a projection: the emulator profile adds no rejection. */
  if (production_refusals && sq->select_present) return "Property masks are not supported.";
  if (sq->start_at.present) return "Query start cursors are not supported.";
  if (sq->end_at.present) return "Query end cursors are not supported.";
  if (sq->order_count == 0U) return NULL;
  for (size_t i = 0U; i < sq->order_count; i++) {
    if (!fs_partition_key(sq->order_by[i].field_path) || sq->order_by[i].descending) {
      return FS_PARTITION_SHAPE_REFUSAL;
    }
  }
  if (sq->where != NULL) return FS_PARTITION_SHAPE_REFUSAL;
  *out_split = true;
  return NULL;
}

/* The request a page token is bound to: the database, the group, the count, the read time asked
 * for, and the session (a token from before a reset or a wipe is refused). `version` is folded in
 * by `fs_partition_token_bound`, so a token cannot be edited to read another snapshot. */
static uint64_t fs_partition_fingerprint(const femu_services_t *svc,
                                         femu_slice_t proj,
                                         femu_slice_t db,
                                         femu_slice_t collection_id,
                                         size_t count,
                                         bool has_read_time,
                                         femu_i128_t read_time) {
  char nums[96];
  int n = snprintf(nums, sizeof(nums), "%zu|%d|%lld|%llu", count, has_read_time ? 1 : 0,
                   (long long)read_time.hi, (unsigned long long)read_time.lo);
  uint64_t h = fs_fnv1a(0xCBF29CE484222325ULL, femu_slice_from_cstr("PartitionQuery"));
  h = fs_fnv1a(h, proj);
  h = fs_fnv1a(h, db);
  h = fs_fnv1a(h, collection_id);
  h = fs_fnv1a(h, femu_slice_from_bytes((const uint8_t *)nums, n > 0 ? (size_t)n : 0U));
  return fs_fnv1a_session(h, svc, proj, db);
}

static uint64_t fs_partition_token_bound(uint64_t fingerprint, uint64_t version) {
  uint64_t h = fingerprint;
  for (int s = 56; s >= 0; s -= 8) h = (h ^ ((version >> (unsigned)s) & 0xFFU)) * 0x00000100000001B3ULL;
  return h;
}

/* Reads one decimal `uint64_t` of `s` from `*pos` up to `stop` (or the end); false when empty,
 * not decimal, or out of range. */
static bool fs_partition_token_u64(femu_slice_t s, size_t *pos, char stop, uint64_t *out) {
  uint64_t v = 0U;
  size_t start = *pos;
  while (*pos < s.len && s.ptr[*pos] != (uint8_t)stop) {
    uint8_t ch = s.ptr[*pos];
    if (ch < '0' || ch > '9') return false;
    if (v > (UINT64_MAX - (uint64_t)(ch - '0')) / 10U) return false;
    v = v * 10U + (uint64_t)(ch - '0');
    (*pos)++;
  }
  if (*pos == start) return false;
  *out = v;
  return true;
}

/* `<version>:<bound>:<index>`, the reference's token shape; the version is the read time in
 * nanoseconds since the epoch. */
static bool fs_partition_token_parse(femu_slice_t tok, uint64_t *version, uint64_t *bound, uint64_t *index) {
  size_t pos = 0U;
  if (!fs_partition_token_u64(tok, &pos, ':', version) || pos >= tok.len) return false;
  pos++;
  if (!fs_partition_token_u64(tok, &pos, ':', bound) || pos >= tok.len) return false;
  pos++;
  return fs_partition_token_u64(tok, &pos, ':', index) && pos == tok.len;
}

/* A PartitionQuery request, decoded from either transport. */
typedef struct {
  femu_slice_t parent_rel; /* Empty: the database root; anything else is an ancestor query */
  bool has_query;
  int64_t count;
  femu_slice_t page_token;
  int64_t page_size;
  bool has_read_time;
  femu_i128_t read_time;
} fs_partition_req_t;

/* One page of cursors: document names in key order, and the token of the next page (empty on the last). */
typedef struct {
  const femu_slice_t *names;
  size_t name_count;
  char next_token[96];
  size_t next_token_len;
} fs_partition_page_t;

/* `local.rs` partition_query's refusals that come before the query is read, in its order: an ancestor parent, no
 * query, a count that is not positive, a negative page size. Their texts are production's. */
static const char *fs_partition_precheck(const fs_partition_req_t *req) {
  switch (femu_fs_partition_precheck(req->parent_rel.len != 0U, req->has_query, req->count, req->page_size)) {
    case FEMU_PARTITION_ANCESTOR: return "Ancestor queries are not supported.";
    case FEMU_PARTITION_NO_QUERY: return "Query is required.";
    case FEMU_PARTITION_BAD_COUNT: return "Partition count must be greater than zero.";
    case FEMU_PARTITION_BAD_SIZE: return "Page size must be nonnegative.";
    default: return NULL;
  }
}

/* The first non-key leaf in a kindless filter supplies the diagnostic. Field comparisons precede unary tests. */
static const femu_query_filter_t *fs_partition_non_key_filter(const femu_query_filter_t *filter) {
  if (filter == NULL) return NULL;
  if (fs_filter_is_leaf(filter))
    return fs_partition_key(filter->field_path) ? NULL : filter;

  const femu_query_filter_t *first = NULL;
  for (size_t i = 0U; i < filter->sub_count; i++) {
    const femu_query_filter_t *leaf = fs_partition_non_key_filter(&filter->subfilters[i]);
    if (leaf != NULL && (first == NULL || leaf->kind < first->kind ||
                         (leaf->kind == first->kind && cmp_field_path_canonical(leaf->field_path, first->field_path) < 0)))
      first = leaf;
  }
  return first;
}

typedef struct {
  femu_slice_t field;
  size_t position;
} fs_partition_order_field_t;

static int fs_partition_field_cmp(const void *left, const void *right) {
  const fs_partition_order_field_t *a = left, *b = right;
  int diff = femu_slice_cmp(a->field, b->field);
  return diff != 0 ? diff : (a->position > b->position) - (a->position < b->position);
}

static femu_svc_err_t fs_partition_field_error(femu_services_t *svc, femu_arena_t *arena, const char *reason,
                                               femu_slice_t path) {
  femu_slice_t field;
  if (!canonical_field_path(path, arena, &field)) return FEMU_SVC_ERR_OOM;
  bool cut;
  int n = fs_echo_len(field, &cut);
  return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                         fs_fmt(arena, "%s%.*s%s", reason, n, (const char *)field.ptr, cut ? "..." : ""));
}

static femu_svc_err_t fs_partition_strict_order(femu_services_t *svc, femu_arena_t *arena, const femu_structured_query_t *sq) {
  if (fs_partition_has_unary_key(sq->where))
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "__key__ filter value must be a Key");
  if (sq->collection_id.len == 0U) {
    const femu_query_filter_t *filter = fs_partition_non_key_filter(sq->where);
    if (filter != NULL) return fs_partition_field_error(svc, arena, "kind is required for filter: ", filter->field_path);
    for (size_t i = 0U; i < sq->order_count; i++) {
      if (sq->order_by[i].descending || !fs_partition_key(sq->order_by[i].field_path))
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "kind is required for all orders except __key__ ascending");
    }
  }
  if (sq->order_count < 2U) return FEMU_SVC_OK;

  /* Select the first repeated clause in request order without a quadratic scan. */
  fs_partition_order_field_t *sorted = femu_arena_alloc(arena, sq->order_count * sizeof(*sorted));
  if (sorted == NULL) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0U; i < sq->order_count; i++) {
    femu_slice_t field = sq->order_by[i].field_path;
    if (memchr(field.ptr, '`', field.len) != NULL && !canonical_field_path(field, arena, &field)) return FEMU_SVC_ERR_OOM;
    sorted[i] = (fs_partition_order_field_t){field, i};
  }
  qsort(sorted, sq->order_count, sizeof(*sorted), fs_partition_field_cmp);
  size_t duplicate = sq->order_count;
  for (size_t i = 1U; i < sq->order_count; i++) {
    if (sorted[i].position < duplicate && femu_slice_eq(sorted[i - 1U].field, sorted[i].field))
      duplicate = sorted[i].position;
  }
  if (duplicate == sq->order_count) return FEMU_SVC_OK;
  return fs_partition_field_error(svc, arena, "order by clause cannot contain duplicate fields ", sq->order_by[duplicate].field_path);
}

/* The rest of `local.rs` partition_query, shared by REST and gRPC: the query's shape, the page token, the version the
 * cuts are computed at, and the page. On a refusal with production's own text, returns INVALID_ARGUMENT (or
 * UNIMPLEMENTED for findNearest) with `*out_refusal` set; any other failure leaves it NULL. */
static femu_svc_err_t fs_partition_page(femu_services_t *svc,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        const fs_partition_req_t *req,
                                        const femu_structured_query_t *sq,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        fs_partition_page_t *out,
                                        const char **out_refusal) {
  memset(out, 0, sizeof(*out));
  *out_refusal = NULL;
  /* Both transports pass the ordinary query checks even when the partition would be empty. */
  femu_svc_err_t err = validate_structured_query_shape(svc, arena, sq, proj, db);
  if (err != FEMU_SVC_OK) return err;
  if (svc->profile.kind == FEMU_PROFILE_STRICT) {
    err = fs_partition_strict_order(svc, arena, sq);
    if (err != FEMU_SVC_OK) return err;
  }
  femu_query_order_t *orders;
  size_t order_count;
  err = fs_prepare_query_order(svc, sq, true, arena, &orders, &order_count);
  if (err != FEMU_SVC_OK) return err;
  err = validate_structured_query_limits(svc, arena, sq, sq->order_count);
  if (err != FEMU_SVC_OK) return err;
  err = fs_index_gate(svc, proj, db, sq, false, NULL, 0U, FS_EXPLAIN_NONE, now, arena, NULL);
  if (err != FEMU_SVC_OK) return err;

  if (sq->find_nearest.present) {
    *out_refusal = "PartitionQuery does not support findNearest";
    return FEMU_SVC_ERR_UNIMPLEMENTED;
  }
  bool split = false;
  *out_refusal = femu_fs_partition_check_query(sq, svc->profile.kind == FEMU_PROFILE_STRICT, &split);
  if (*out_refusal != NULL) return FEMU_SVC_ERR_INVALID_ARGUMENT;

  uint64_t fingerprint = fs_partition_fingerprint(svc, proj, db, sq->collection_id, (size_t)req->count,
                                                  req->has_read_time, req->read_time);
  bool has_token_version = false;
  uint64_t token_version = 0U;
  uint64_t start = 0U;
  if (req->page_token.len > 0U) {
    uint64_t bound = 0U;
    if (!fs_partition_token_parse(req->page_token, &token_version, &bound, &start)) {
      *out_refusal = "invalid page token";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    if (bound != fs_partition_token_bound(fingerprint, token_version)) {
      *out_refusal = "Invalid page token.";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    has_token_version = true;
  }
  /* New tokens pin a commit, so a write at the same clock instant cannot change a continuation. */
  femu_i128_t version_ns;
  const femu_cow_btree_t *rtree = svc->firestore_store;
  if (has_token_version) {
    version_ns.hi = 0;
    version_ns.lo = token_version;
    if (femu_i128_cmp(version_ns, eff_firestore_now(svc, proj, db, now)) > 0) {
      *out_refusal = "Invalid page token.";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    femu_svc_err_t rerr = lookup_read_time_tree(svc, proj, db, version_ns, &rtree);
    if (rerr != FEMU_SVC_OK) return rerr;
  } else {
    femu_i128_t at = req->has_read_time ? req->read_time : eff_firestore_now(svc, proj, db, now);
    femu_svc_err_t rerr = lookup_read_time_snapshot(svc, proj, db, at, &rtree, &version_ns);
    if (rerr != FEMU_SVC_OK) return rerr;
  }

  size_t *cuts = NULL;
  size_t cut_count = 0U;
  femu_slice_t *names = NULL;
  if (split) {
    femu_fs_doc_t *docs = NULL;
    size_t dcnt = 0U;
    femu_svc_err_t qerr =
        femu_fs_run_query_ex(svc, proj, db, sq, rtree, false, false, NULL, true, now, arena, &docs, &dcnt, NULL);
    if (qerr != FEMU_SVC_OK) return qerr;
    names = (femu_slice_t *)femu_arena_alloc(arena, (dcnt > 0U ? dcnt : 1U) * sizeof(femu_slice_t));
    if (names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < dcnt; i++) names[i] = docs[i].name;
    femu_svc_err_t perr = femu_fs_partition_cursors(names, dcnt, (size_t)req->count, arena, &cuts, &cut_count);
    if (perr != FEMU_SVC_OK) return perr;
  }
  if (start > (uint64_t)cut_count) {
    *out_refusal = "invalid page_token";
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  size_t page = req->page_size > 0 ? (size_t)req->page_size : (cut_count > 0U ? cut_count : 1U);
  size_t end = (size_t)start + page;
  // tmt:ignore[comparison-boundary,comparison-margin] a page is at least one, so end == start only on overflow; end == cut_count is clipped to itself
  if (end > cut_count || end < (size_t)start) end = cut_count;
  if (end > (size_t)start) {
    femu_slice_t *page_names = (femu_slice_t *)femu_arena_alloc(arena, (end - (size_t)start) * sizeof(femu_slice_t));
    if (page_names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = (size_t)start; i < end; i++) page_names[i - (size_t)start] = names[cuts[i]];
    out->names = page_names;
    out->name_count = end - (size_t)start;
  }
  if (end < cut_count) {
    if (version_ns.hi != 0) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    int n = snprintf(out->next_token, sizeof(out->next_token), "%llu:%llu:%zu", (unsigned long long)version_ns.lo,
                     (unsigned long long)fs_partition_token_bound(fingerprint, version_ns.lo), end);
    // tmt:ignore[comparison-boundary,integer-threshold] snprintf of three numbers always writes some
    out->next_token_len = n > 0 ? (size_t)n : 0U;
  }
  return FEMU_SVC_OK;
}

#define FS_PARTITION_REFUSE(msg)                                                                              \
  return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", (msg), out_status, out_reason, \
                        out_content_type, out_body)

static bool fs_partition_schema_refusal(const femu_json_val_t *body,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_ct,
                                        femu_slice_t *out_body);
static bool fs_partition_parse_refusal(const femu_json_val_t *body,
                                       const femu_json_val_t *query,
                                       fs_rest_query_counts_t *counts,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_ct,
                                       femu_slice_t *out_body);

/* REST `:partitionQuery` on `parent_rel` (`rest/mod.rs` partition_query: the body is read whole, then
 * `local.rs` partition_query runs). */
static bool rest_partition_query(femu_services_t *svc,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 femu_slice_t parent_rel,
                                 femu_slice_t body,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body) {
  static const char *const kKeys[] = {"structuredQuery", "partitionCount", "pageToken",
                                      "pageSize",        "readTime",       "requestOptions"};
  femu_json_val_t jbody;
  femu_json_err_t jerr = femu_json_parse(body.len > 0U ? body : femu_slice_from_cstr("{}"), arena, &jbody);
  if (jerr == FEMU_JSON_ERR_OOM) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (jerr != FEMU_JSON_OK || (!strict && jbody.kind != FEMU_JSON_OBJECT)) FS_PARTITION_REFUSE(kFsPayloadInvalid);
  if (strict && fs_partition_schema_refusal(&jbody, arena, out_status, out_reason, out_content_type, out_body)) return true;
  if (strict ? fs_rest_member(&jbody, "parent", NULL, true) != NULL
             : !fs_json_keys_within(&jbody, kKeys, sizeof(kKeys) / sizeof(kKeys[0]))) {
    FS_PARTITION_REFUSE(kFsPayloadInvalid);
  }
  if (fs_owner_only_refuses(svc, admin_bypass)) FS_LIST_FAIL(FEMU_SVC_ERR_PERMISSION_DENIED);
  const femu_json_val_t *jsq = fs_rest_member(&jbody, "structuredQuery", "structured_query", strict);
  if (jsq == NULL) FS_PARTITION_REFUSE("Query is required.");
  fs_rest_query_counts_t counts;
  if (fs_partition_parse_refusal(&jbody, jsq, strict ? &counts : NULL, arena, out_status, out_reason, out_content_type, out_body)) return true;
  fs_partition_req_t req;
  memset(&req, 0, sizeof(req));
  req.parent_rel = parent_rel;
  req.has_query = true;
  req.page_token = femu_slice_from_cstr("");
  req.read_time = femu_i128_from_sec_nanos(0, 0U);
  /* `partitionCount`: an int64, as a string or a number; absent is 0. */
  const femu_json_val_t *jcount = fs_rest_member(&jbody, "partitionCount", "partition_count", strict);
  if (jcount && ((!strict && jcount->kind == FEMU_JSON_DOUBLE) ||
                 !fs_tc_integer(jcount, INT64_MIN, INT64_MAX, &req.count))) {
    FS_PARTITION_REFUSE("partitionCount must be an integer");
  }
  const femu_json_val_t *jtok = fs_rest_member(&jbody, "pageToken", "page_token", strict);
  if (jtok && jtok->kind != FEMU_JSON_NULL) {
    if (jtok->kind != FEMU_JSON_STRING) FS_PARTITION_REFUSE("pageToken must be a string");
    req.page_token = jtok->u.str_val;
  }
  const femu_json_val_t *jsize = fs_rest_member(&jbody, "pageSize", "page_size", strict);
  if (jsize && !(strict ? fs_tc_integer(jsize, INT32_MIN, INT32_MAX, &req.page_size) : fs_json_int32(jsize, &req.page_size))) {
    FS_PARTITION_REFUSE("pageSize must be an int32");
  }
  const femu_json_val_t *jrt = fs_rest_member(&jbody, "readTime", "read_time", strict);
  if (jrt != NULL && jrt->kind != FEMU_JSON_NULL) {
    if (jrt->kind != FEMU_JSON_STRING ||
        femu_parse_rfc3339(jrt->u.str_val, &req.read_time, NULL) != FEMU_CLOCK_OK) {
      FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
    }
    req.has_read_time = true;
  }

  const char *refusal = fs_partition_precheck(&req);
  if (refusal != NULL) FS_PARTITION_REFUSE(refusal);
  /* Semantic errors follow the request preconditions. Index errors precede the partition shape and page token. */
  femu_structured_query_t sq;
  if (!parse_json_structured_query(jsq, strict, femu_slice_from_cstr(""), arena, strict ? &counts : NULL, &sq)) {
    if (s_fs_decode_detail) FS_PARTITION_REFUSE(s_fs_decode_detail);
    FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  }
  fs_partition_page_t page;
  femu_svc_err_t err = fs_partition_page(svc, proj, db, &req, &sq, now, arena, &page, &refusal);
  if (refusal != NULL && err == FEMU_SVC_ERR_UNIMPLEMENTED) {
    return reply_json_err(arena, 501U, "Not Implemented", "UNIMPLEMENTED", refusal, out_status, out_reason,
                          out_content_type, out_body);
  }
  if (refusal != NULL) FS_PARTITION_REFUSE(refusal);
  if (err != FEMU_SVC_OK) FS_LIST_FAIL(err);

  /* proto3 JSON: an empty list and a false `before` are left out. */
  svc_buf_t rb;
  sbuf_init(&rb, arena, 128U);
  (void)sbuf_put_byte(&rb, '{');
  if (page.name_count > 0U) {
    (void)sbuf_puts(&rb, "\"partitions\":[");
    for (size_t i = 0U; i < page.name_count; i++) {
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      (void)sbuf_puts(&rb, "{\"values\":[{\"referenceValue\":");
      (void)sbuf_put_json_str(&rb, page.names[i]);
      (void)sbuf_puts(&rb, "}]}");
    }
    (void)sbuf_put_byte(&rb, ']');
  }
  if (page.next_token_len > 0U) {
    if (page.name_count > 0U) (void)sbuf_put_byte(&rb, ',');
    (void)sbuf_puts(&rb, "\"nextPageToken\":");
    (void)sbuf_put_json_str(&rb, femu_slice_from_bytes((const uint8_t *)page.next_token, page.next_token_len));
  }
  (void)sbuf_put_byte(&rb, '}');
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

static bool encode_pb_write_result_msg(svc_buf_t *b, uint32_t field_no, const fs_staged_write_t *sw);

/* `BatchWrite` refuses a request as a whole when a write names a malformed document or another
 * database, or the same document as another write. */
static femu_svc_err_t fs_batch_write_check(femu_services_t *svc,
                                           femu_slice_t proj,
                                           femu_slice_t db,
                                           const fs_write_op_t *ops,
                                           size_t wcnt,
                                           femu_arena_t *arena,
                                           bool rest) {
  for (size_t i = 0U; i < wcnt; i++) {
    femu_doc_path_view_t vw;
    if (fs_parse_doc_name(arena, ops[i].doc_name, &vw) != FEMU_PATH_OK ||
        !femu_slice_eq(vw.project_id, proj) || !femu_slice_eq(vw.database_id, db) ||
        fs_update_mask_refused(svc, arena, &ops[i].update_mask) || !fs_mask_paths_are_valid(&ops[i].update_mask)) {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    if (!rest) {
      for (size_t t = 0U; t < ops[i].transform_count; t++) {
        if (!fs_field_path_is_valid(ops[i].transforms[t].field_path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    }
  }
  /* "the same document cannot be written more than once in a single request". The reference sets
   * no limit on the number of writes (`local.rs` batch_write_with), so the names are sorted
   * rather than compared pairwise. */
  if (wcnt > 1U) {
    femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(arena, wcnt * sizeof(femu_slice_t));
    if (names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < wcnt; i++) names[i] = ops[i].doc_name;
    qsort(names, wcnt, sizeof(femu_slice_t), fs_slice_qsort_cmp);
    for (size_t i = 1U; i < wcnt; i++) {
      if (femu_slice_eq(names[i - 1U], names[i])) {
        const char *message = "the same document cannot be written more than once in a single request";
        return rest ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message)
                    : fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message);
      }
    }
  }
  return FEMU_SVC_OK;
}

/* Applies each write of a checked `BatchWrite` as its own commit, in order, and appends its
 * result and status to `results` and `statuses`: as JSON array elements (comma-separated), or as
 * `BatchWriteResponse` fields (`1: WriteResult`, `2: google.rpc.Status`) when `as_pb`. A write
 * that fails has an empty result and its code and message as status. */
static void fs_batch_write_apply(femu_services_t *svc,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 fs_write_op_t *ops,
                                 size_t wcnt,
                                 const femu_cel_auth_t *auth,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 bool as_pb,
                                 svc_buf_t *results,
                                 svc_buf_t *statuses) {
  for (size_t i = 0U; i < wcnt; i++) {
    if (i > 0U && !as_pb) {
      (void)sbuf_put_byte(results, ',');
      (void)sbuf_put_byte(statuses, ',');
    }
    femu_cow_btree_t final_tree;
    fs_staged_write_t *staged = NULL;
    femu_i128_t commit_ns = now;
    bool has_mut = false;
    femu_tx_entry_t *matched_tx = NULL;
    svc->fs_err_detail = NULL;
    femu_svc_err_t werr = stage_write_batch(svc, FEMU_FS_ROUTE_BATCH_WRITE, proj, db, &ops[i], 1U, false, femu_slice_from_bytes(NULL, 0U),
                                            auth, admin_bypass, now, arena, &final_tree, &staged, &commit_ns,
                                            &has_mut, &matched_tx, NULL, !as_pb);
    /* A batch is not atomic and does not wait: a write refused for contention keeps ABORTED in its
     * status (reference `local.rs` batch_write). */
    svc->tx_wait_contended = false;
    if (werr == FEMU_SVC_OK) {
      /* The result is formatted before the tree is adopted: `staged` stays valid either way. */
      werr = try_commit_staged_write_batch(
          svc, proj, db, &final_tree, staged, 1U, auth, admin_bypass, has_mut, commit_ns, matched_tx);
    }
    if (werr == FEMU_SVC_OK) {
      if (as_pb) {
        if (!encode_pb_write_result_msg(results, 1U, &staged[0])) results->oom = true;
        (void)sbuf_put_tag_len(statuses, 2U, 0U);
      } else {
        fs_put_write_result_json(results, &staged[0]);
        (void)sbuf_puts(statuses, "{}");
      }
      continue;
    }
    const char *msg = "";
    uint32_t code = svc_err_to_grpc_code(svc, werr, &msg);
    if (!as_pb && svc->profile.kind == FEMU_PROFILE_EMULATOR && ops[i].precond.has_exists) {
      const char *detail = fs_precond_message(werr, ops[i].doc_name, arena);
      if (detail) msg = detail;
    }
    if (as_pb) {
      size_t msg_len = strlen(msg);
      svc_buf_t st;
      sbuf_init(&st, arena, 16U + msg_len);
      (void)sbuf_put_varint(&st, 1U << 3);
      (void)sbuf_put_varint(&st, code);
      if (msg_len > 0U) {
        (void)sbuf_put_tag_len(&st, 2U, msg_len);
        (void)sbuf_put(&st, msg, msg_len);
      }
      (void)sbuf_put_tag_len(results, 1U, 0U);
      if (st.oom || !sbuf_put_tag_len(statuses, 2U, st.len) || !sbuf_put(statuses, st.buf, st.len)) {
        statuses->oom = true;
      }
      sbuf_free(&st);
    } else {
      char head[48];
      int hn = snprintf(head, sizeof(head), "{\"code\":%" PRIu32 ",\"message\":", code);
      (void)sbuf_puts(results, "{}");
      (void)sbuf_put(statuses, head, (size_t)hn);
      (void)sbuf_put_json_str(statuses, femu_slice_from_cstr(msg));
      (void)sbuf_put_byte(statuses, '}');
    }
  }
}

/* Only invoked for a malformed REST batch. Only the outer update.fields map uses source order. */
static const char *fs_batch_value_problem(const femu_json_val_t *value, size_t row, size_t field, femu_arena_t *arena) {
  static const char *const keys[] = {"nullValue", "booleanValue", "integerValue", "doubleValue", "timestampValue",
                                     "stringValue", "bytesValue", "referenceValue", "geoPointValue", "arrayValue", "mapValue"};
  if (value->kind == FEMU_JSON_OBJECT && value->u.object_val.count == 1U) {
    const femu_json_member_t *member = value->u.object_val.members;
    const femu_json_val_t *payload = member->value;
    if (!fs_json_keys_within(value, keys, sizeof(keys) / sizeof(keys[0]))) {
      femu_json_val_t key = {.kind = FEMU_JSON_STRING, .u.str_val = member->key};
      femu_slice_t quoted;
      if (femu_json_write(&key, arena, &quoted) != FEMU_JSON_OK) return NULL;
      return fs_fmt(arena, "Invalid JSON payload received. Unknown name %.*s at 'writes[%zu].update.fields[%zu].value': Cannot find field.",
                    (int)quoted.len, (const char *)quoted.ptr, row, field);
    }
    if (femu_slice_eq(member->key, femu_slice_from_cstr("timestampValue")) && payload->kind == FEMU_JSON_STRING &&
        femu_fs_batch_zone_missing(payload->u.str_val.ptr, payload->u.str_val.len)) {
      return fs_fmt(arena, "Invalid value at 'writes[%zu].update.fields[%zu].value.timestamp_value' (type.googleapis.com/google.protobuf.Timestamp), Field 'timestampValue', Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset.",
                    row, field);
    }
    if (femu_slice_eq(member->key, femu_slice_from_cstr("arrayValue")) && payload->kind == FEMU_JSON_OBJECT &&
        payload->u.object_val.count == 1U) {
      const femu_json_val_t *items = femu_json_object_get(payload, femu_slice_from_cstr("values"));
      if (items && items->kind == FEMU_JSON_STRING) {
        femu_slice_t quoted;
        if (femu_json_write(items, arena, &quoted) != FEMU_JSON_OK) return NULL;
        return fs_fmt(arena, "Invalid value at 'writes[%zu].update.fields[%zu].value.array_value.values' (type.googleapis.com/google.firestore.v1.Value), %.*s",
                      row, field, (int)quoted.len, (const char *)quoted.ptr);
      }
    }
  }
  const fs_json_value_path_t write = {.prefix = "writes", .index = row, .suffix = ""};
  const fs_json_value_path_t path = {.parent = &write, .prefix = ".update.fields", .index = field, .suffix = ".value"};
  return fs_json_value_problem(value, &path, arena);
}

static const char *fs_batch_write_problem(const femu_json_val_t *writes, femu_arena_t *arena) {
  for (size_t i = 0U; i < writes->u.array_val.count; ++i) {
    const femu_json_val_t *write = &writes->u.array_val.items[i];
    if (write->kind != FEMU_JSON_OBJECT) continue;
    const femu_json_val_t *update = femu_json_object_get(write, femu_slice_from_cstr("update"));
    const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
    if (!fields || fields->kind != FEMU_JSON_OBJECT) continue;
    const size_t n = fields->u.object_val.count;
    const femu_json_member_t *members = fields->u.object_val.members;
    if (n > 1U) {
      femu_json_member_t *ordered = femu_arena_calloc(arena, n, sizeof(*ordered));
      if (!ordered) return NULL;
      memcpy(ordered, members, n * sizeof(*ordered));
      qsort(ordered, n, sizeof(*ordered), femu_json_parsed_member_source_cmp);
      members = ordered;
    }
    for (size_t j = 0U; j < n; ++j) {
      const char *problem = fs_batch_value_problem(members[j].value, i, j, arena);
      if (problem || arena->allocation_failed) return problem;
    }
  }
  return NULL;
}

static femu_svc_err_t fs_rest_decode_writes(femu_services_t *svc, const femu_json_val_t *writes,
                                           const fs_write_op_t *ops, size_t count, femu_arena_t *arena) {
  for (size_t i = 0U; i < count; i++) {
    const char *problem = fs_rest_write_decode_problem(&ops[i], arena);
    if (problem == NULL && !arena->allocation_failed && ops[i].kind == FEMU_WOP_UPDATE) {
      problem = fs_rest_stored_root_refusal(&writes->u.array_val.items[i], arena);
    }
    if (arena->allocation_failed) return FEMU_SVC_ERR_OOM;
    if (problem != NULL) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
    const femu_svc_err_t mask_error = fs_rest_write_mask_check(svc, arena, &ops[i]);
    if (mask_error != FEMU_SVC_OK) return mask_error;
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_rest_convert_write(femu_services_t *svc, const femu_json_val_t *writes, size_t index,
                                           fs_write_op_t *op, femu_arena_t *arena, femu_arena_t *conversion_arena,
                                           bool batch) {
  const bool temporary = conversion_arena != arena;
  const char *const saved_map_detail = s_fs_map_detail;
  const char *problem = NULL;
  bool oom = false;
  const bool converted = parse_json_write_op(&writes->u.array_val.items[index], conversion_arena, op, &oom, &problem);
  if (!converted && !oom && !conversion_arena->allocation_failed) {
    if (problem != NULL) {
      if (temporary) problem = fs_fmt(arena, "%s", problem);
    } else {
      problem = batch ? fs_batch_write_problem(writes, arena) : fs_writes_value_problem(writes, arena, &oom);
      if (temporary && problem == NULL && !oom && s_fs_map_detail != NULL && s_fs_map_detail != saved_map_detail) {
        problem = fs_fmt(arena, "%s", s_fs_map_detail);
      }
    }
  }
  if (temporary) s_fs_map_detail = saved_map_detail;
  if (oom || conversion_arena->allocation_failed || arena->allocation_failed) return FEMU_SVC_ERR_OOM;
  if (converted) return FEMU_SVC_OK;
  if (problem != NULL) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
  return FEMU_SVC_ERR_INVALID_ARGUMENT;
}

static femu_svc_err_t fs_rest_parse_writes(femu_services_t *svc, const femu_json_val_t *writes, fs_write_op_t *ops,
                                          size_t count, femu_arena_t *arena, bool batch) {
  femu_arena_t scratch;
  femu_arena_t *conversion_arena = arena;
  size_t decode_count = count;
  femu_svc_err_t error = FEMU_SVC_OK;
  for (size_t i = 0U; i < count; i++) {
    fs_write_op_t discarded;
    fs_write_op_t *op = i < decode_count ? &ops[i] : &discarded;
    error = fs_rest_convert_write(svc, writes, i, op, arena, conversion_arena, batch);
    if (error != FEMU_SVC_OK) break;
    if (conversion_arena != arena) {
      femu_arena_reset_state(&scratch);
    } else if (op->kind == FEMU_WOP_NONE && i + 1U < decode_count) {
      /* Later JSON refusals still take precedence, so convert the remaining rows without retaining their ASTs. */
      decode_count = i + 1U;
      const size_t remaining = arena->max_total_bytes - arena->total_used;
      /* The original arena still permits allocation-free conversion at its limit. */
      if (remaining == 0U) continue;
      if (!femu_arena_init_bounded(&scratch, 0U, remaining)) return FEMU_SVC_ERR_OOM;
      conversion_arena = &scratch;
    }
  }
  if (conversion_arena != arena) femu_arena_destroy(&scratch);
  if (error != FEMU_SVC_OK) return error;
  return fs_rest_decode_writes(svc, writes, ops, decode_count, arena);
}

/* REST `:batchWrite`: every write is its own commit and reports its own status. A request that
 * does not decode, names a document twice or names another database is refused as a whole. */
static bool rest_batch_write(femu_services_t *svc,
                             femu_slice_t proj,
                             femu_slice_t db,
                             femu_slice_t body,
                             const femu_cel_auth_t *auth,
                             bool admin_bypass,
                             femu_i128_t now,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body) {
  static const char *const kKeys[] = {"writes", "labels"};
  femu_json_val_t jbody;
  femu_json_err_t jerr = femu_json_parse(body, arena, &jbody);
  if (jerr == FEMU_JSON_ERR_OOM) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  femu_slice_t unknown = {0};
  for (size_t i = 0U; i < jbody.u.object_val.count; i++) {
    femu_slice_t key = jbody.u.object_val.members[i].key;
    if (femu_slice_eq(key, femu_slice_from_cstr(kKeys[0])) ||
        femu_slice_eq(key, femu_slice_from_cstr(kKeys[1]))) continue;
    if (!unknown.ptr || femu_slice_cmp(key, unknown) < 0) unknown = key;
  }
  if (unknown.ptr) {
    if (!femu_slice_eq(unknown, femu_slice_from_cstr("transaction"))) {
      fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Payload isn't valid for request.");
      FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
    }
    svc_buf_t message;
    sbuf_init(&message, arena, 128U);
    (void)sbuf_puts(&message, "Invalid JSON payload received. Unknown name \"transaction\": Cannot find field.");
    return fs_reply_list_diagnostic(&message, "", out_status, out_reason, out_content_type, out_body);
  }
  if (fs_owner_only_refuses(svc, admin_bypass)) FS_LIST_FAIL(FEMU_SVC_ERR_PERMISSION_DENIED);

  const femu_json_val_t *jwrites = femu_json_object_get(&jbody, femu_slice_from_cstr("writes"));
  if (jwrites != NULL && jwrites->kind != FEMU_JSON_ARRAY) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  size_t wcnt = jwrites != NULL ? jwrites->u.array_val.count : 0U;
  fs_write_op_t *ops = NULL;
  if (wcnt > 0U) {
    ops = (fs_write_op_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_write_op_t));
    if (ops == NULL) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  }
  femu_svc_err_t parse_err = fs_rest_parse_writes(svc, jwrites, ops, wcnt, arena, true);
  if (parse_err != FEMU_SVC_OK) FS_LIST_FAIL(parse_err);
  femu_svc_err_t check_err = fs_batch_write_check(svc, proj, db, ops, wcnt, arena, true);
  if (check_err != FEMU_SVC_OK) FS_LIST_FAIL(check_err);

  svc_buf_t results;
  svc_buf_t statuses;
  sbuf_init(&results, arena, 256U);
  sbuf_init(&statuses, arena, 256U);
  fs_batch_write_apply(svc, proj, db, ops, wcnt, auth, admin_bypass, now, arena, false, &results, &statuses);
  femu_slice_t results_sl;
  femu_slice_t statuses_sl;
  if (!sbuf_finish_arena(&results, &results_sl) || !sbuf_finish_arena(&statuses, &statuses_sl)) {
    FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  }
  svc_buf_t rb;
  sbuf_init(&rb, arena, results_sl.len + statuses_sl.len + 48U);
  if (wcnt == 0U) {
    (void)sbuf_puts(&rb, "{}");
  } else {
    (void)sbuf_puts(&rb, "{\"writeResults\":[");
    (void)sbuf_put(&rb, results_sl.ptr, results_sl.len);
    (void)sbuf_puts(&rb, "],\"status\":[");
    (void)sbuf_put(&rb, statuses_sl.ptr, statuses_sl.len);
    (void)sbuf_puts(&rb, "]}");
  }
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

#undef FS_LIST_FAIL

/* --- REST query bodies as the reference reads them (`rest/json.rs` structured_query_from_json
 * and aggregation_query_from_json, `rest/mod.rs` query_parse_status, `rest/transcode.rs`) ---
 *
 * The reference parses a `:runQuery` / `:runAggregationQuery` body into its proto and refuses the
 * first member it cannot read, in its own words. Strict requests with unary filters first pass
 * through the schema checker. When the first parse refusal is an unknown field
 * filter operator, the emulator profile answers as production's JSON transcoder would instead:
 * every violation of the whole body against the request's proto schema, as a `BadRequest`. */

/* The reference parser's refusal of an operator name or number that names no
 * `FieldFilter.Operator`. */
static const char kFsUnknownFieldOperator[] = "unknown field filter operator";
/* A member the document value decoder refuses: answered with the generic text. */
static const char kFsQueryValueRefused[] = "Invalid argument";
static const char kFsQueryJsonRefused[] = "Invalid JSON value";
static const char kFsQueryOom[] = "Out of memory";

typedef struct {
  const char *name;
  int64_t number;
} fs_tc_enum_value_t;

typedef struct {
  const char *type_url;
  const fs_tc_enum_value_t *values;
  size_t count;
} fs_tc_enum_t;

static const fs_tc_enum_value_t kFsFieldOperatorValues[] = {
    {"OPERATOR_UNSPECIFIED", 0}, {"LESS_THAN", 1}, {"LESS_THAN_OR_EQUAL", 2}, {"GREATER_THAN", 3},
    {"GREATER_THAN_OR_EQUAL", 4}, {"EQUAL", 5}, {"NOT_EQUAL", 6}, {"ARRAY_CONTAINS", 7},
    {"IN", 8}, {"ARRAY_CONTAINS_ANY", 9}, {"NOT_IN", 10}};
static const fs_tc_enum_value_t kFsCompositeOperatorValues[] = {{"OPERATOR_UNSPECIFIED", 0}, {"AND", 1}, {"OR", 2}};
static const fs_tc_enum_value_t kFsUnaryOperatorValues[] = {
    {"OPERATOR_UNSPECIFIED", 0}, {"IS_NAN", 2}, {"IS_NULL", 3}, {"IS_NOT_NAN", 4}, {"IS_NOT_NULL", 5}};
static const fs_tc_enum_value_t kFsDirectionValues[] = {{"DIRECTION_UNSPECIFIED", 0}, {"ASCENDING", 1}, {"DESCENDING", 2}};
static const fs_tc_enum_value_t kFsDistanceMeasureValues[] = {
    {"DISTANCE_MEASURE_UNSPECIFIED", 0}, {"EUCLIDEAN", 1}, {"COSINE", 2}, {"DOT_PRODUCT", 3}};
static const fs_tc_enum_value_t kFsNullValueValues[] = {{"NULL_VALUE", 0}};

#define FS_TC_ENUM(values, url) {url, values, sizeof(values) / sizeof(values[0])}
static const fs_tc_enum_t kFsFieldOperator =
    FS_TC_ENUM(kFsFieldOperatorValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator");
static const fs_tc_enum_t kFsCompositeOperator = FS_TC_ENUM(
    kFsCompositeOperatorValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.CompositeFilter.Operator");
static const fs_tc_enum_t kFsUnaryOperator =
    FS_TC_ENUM(kFsUnaryOperatorValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.UnaryFilter.Operator");
static const fs_tc_enum_t kFsDirection =
    FS_TC_ENUM(kFsDirectionValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.Direction");
static const fs_tc_enum_t kFsDistanceMeasure = FS_TC_ENUM(
    kFsDistanceMeasureValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.FindNearest.DistanceMeasure");
static const fs_tc_enum_t kFsNullValue = FS_TC_ENUM(kFsNullValueValues, "type.googleapis.com/google.protobuf.NullValue");
#undef FS_TC_ENUM

/* The name an enum value is spelled by exactly (prost `from_str_name`). */
static const fs_tc_enum_value_t *fs_tc_named_value(const fs_tc_enum_t *e, femu_slice_t name) {
  for (size_t i = 0U; i < e->count; i++) {
    if (femu_slice_eq(name, femu_slice_from_cstr(e->values[i].name))) return &e->values[i];
  }
  return NULL;
}

/* ProtoJSON enum names are case insensitive. The parser otherwise requires an exact name. */
static const fs_tc_enum_value_t *fs_tc_folded_name(const fs_tc_enum_t *e, femu_slice_t text) {
  for (size_t i = 0U; i < e->count; i++) {
    const char *name = e->values[i].name;
    bool same = strlen(name) == text.len;
    for (size_t k = 0U; same && k < text.len; k++) {
      same = femu_rest_enum_upper(text.ptr[k]) == (uint8_t)name[k];
    }
    if (same) return &e->values[i];
  }
  return NULL;
}

static const femu_json_val_t *fs_jget(const femu_json_val_t *v, const char *key) {
  return femu_json_object_get(v, femu_slice_from_cstr(key));
}

static bool fs_jnull(const femu_json_val_t *v) {
  return v == NULL || v->kind == FEMU_JSON_NULL;
}

/* Rust's `str::parse` of a signed integer: an optional sign, then at least one ASCII digit,
 * within `min..=max`. */
static bool fs_rust_parse_int(femu_slice_t text, int64_t min, int64_t max, int64_t *out) {
  size_t i = 0U;
  bool neg = false;
  if (text.len > 0U && (text.ptr[0] == '+' || text.ptr[0] == '-')) {
    neg = text.ptr[0] == '-';
    i = 1U;
  }
  if (i == text.len) return false;
  uint64_t limit = neg ? (uint64_t)0 - (uint64_t)min : (uint64_t)max;
  uint64_t acc = 0U;
  for (; i < text.len; i++) {
    if (text.ptr[i] < '0' || text.ptr[i] > '9') return false;
    uint64_t d = (uint64_t)(text.ptr[i] - '0');
    if (acc > (limit - d) / 10U) return false;
    acc = acc * 10U + d;
  }
  *out = neg ? (int64_t)((uint64_t)0 - acc) : (int64_t)acc;
  return true;
}

static bool fs_json_is_i32(const femu_json_val_t *v) {
  return v->kind == FEMU_JSON_INT64 && v->u.int64_val >= INT32_MIN && v->u.int64_val <= INT32_MAX;
}

/* --- The reference parser's order and texts --- */

static const char *fs_rq_field_reference(const femu_json_val_t *v) {
  if (v == NULL) return NULL;
  const femu_json_val_t *path = fs_jget(v, "fieldPath");
  return path != NULL && path->kind == FEMU_JSON_STRING ? NULL : "field.fieldPath is required";
}

static const char *fs_rq_decode_value(const femu_json_val_t *v, femu_arena_t *arena, femu_value_t *decoded) {
  bool oom = false;
  if (fs_json_to_value_ex(v, arena, decoded, &oom) && fs_value_timestamps_in_range(decoded, 0U)) return NULL;
  const char *parse_error = oom ? NULL : fs_json_value_problem_ex(v, NULL, arena, &oom, NULL);
  if (oom) return kFsQueryOom;
  if (parse_error) {
    s_fs_map_detail = parse_error;
    return kFsQueryJsonRefused;
  }
  return s_fs_map_detail ? s_fs_map_detail : kFsQueryValueRefused;
}

static const char *fs_rq_value(const femu_json_val_t *v, femu_arena_t *arena) {
  femu_value_t decoded;
  return fs_rq_decode_value(v, arena, &decoded);
}

/* `int32`: a number, a decimal string, or `{"value": n}`; absent and null are no value. */
static const char *fs_rq_int32(const femu_json_val_t *v, const char *refusal) {
  while (v != NULL && v->kind == FEMU_JSON_OBJECT) v = fs_jget(v, "value");
  if (fs_jnull(v)) return NULL;
  int64_t n = 0;
  if (v->kind == FEMU_JSON_INT64) return fs_json_is_i32(v) ? NULL : refusal;
  if (v->kind == FEMU_JSON_STRING) return fs_rust_parse_int(v->u.str_val, INT32_MIN, INT32_MAX, &n) ? NULL : refusal;
  return refusal;
}

static const char *fs_rq_cursor(const femu_json_val_t *v, femu_arena_t *arena) {
  if (fs_jnull(v)) return NULL;
  if (v->kind != FEMU_JSON_OBJECT) return "cursor must be an object";
  const femu_json_val_t *values = fs_jget(v, "values");
  if (!fs_jnull(values)) {
    if (values->kind != FEMU_JSON_ARRAY) return "cursor.values must be an array";
    for (size_t i = 0U; i < values->u.array_val.count; i++) {
      const char *refusal = fs_rq_value(&values->u.array_val.items[i], arena);
      if (refusal != NULL) return refusal;
    }
  }
  const femu_json_val_t *before = fs_jget(v, "before");
  if (!fs_jnull(before) && before->kind != FEMU_JSON_BOOL) return "cursor.before must be a boolean";
  return NULL;
}

/* An enum member read as the reference reads `op`: a known name, or a number within int32. */
static const char *fs_rq_enum_number(const femu_json_val_t *v,
                                     const fs_tc_enum_t *e,
                                     const char *unknown_name,
                                     const char *wrong_type,
                                     int64_t *number) {
  if (!v) *number = 0;
  else if (v->kind == FEMU_JSON_STRING) {
    const fs_tc_enum_value_t *entry = fs_tc_named_value(e, v->u.str_val);
    if (!entry) return unknown_name;
    *number = entry->number;
  } else if (v->kind == FEMU_JSON_INT64 && fs_json_is_i32(v)) *number = v->u.int64_val;
  else return wrong_type;
  return NULL;
}

static const char *fs_rq_enum(const femu_json_val_t *v,
                              const fs_tc_enum_t *e,
                              const char *unknown_name,
                              const char *wrong_type) {
  int64_t ignored;
  return fs_rq_enum_number(v, e, unknown_name, wrong_type, &ignored);
}

static const char *fs_rq_field_filter(const femu_json_val_t *filter, femu_arena_t *arena, fs_rq_simple_filter_t *out) {
  const femu_json_val_t *field = fs_jget(filter, "field");
  const char *refusal = fs_rq_field_reference(field);
  if (refusal) return refusal;
  out->path = fs_jget(field, "fieldPath");
  const femu_json_val_t *op = fs_jget(filter, "op");
  if (!op) out->op = 0;
  else if (op->kind == FEMU_JSON_STRING) {
    const fs_tc_enum_value_t *entry = fs_tc_named_value(&kFsFieldOperator, op->u.str_val);
    if (!entry) return kFsUnknownFieldOperator;
    out->op = entry->number;
  } else if (op->kind == FEMU_JSON_INT64 || op->kind == FEMU_JSON_DOUBLE) {
    if (!fs_json_is_i32(op)) return kFsUnknownFieldOperator;
    out->op = op->u.int64_val;
  } else return "fieldFilter.op must be a string or enum number";
  const femu_json_val_t *value = fs_jget(filter, "value");
  out->has_value = value != NULL;
  return out->has_value ? fs_rq_decode_value(value, arena, &out->value) : NULL;
}

static const femu_json_val_t *fs_rest_member(const femu_json_val_t *object, const char *json, const char *proto, bool strict) {
  const femu_json_val_t *value = fs_jget(object, json);
  const femu_json_val_t *alias = proto ? fs_jget(object, proto) : NULL;
  uint32_t member = femu_rest_unary_member(strict, value != NULL, fs_jnull(value), !fs_jnull(alias));
  if (member == 2U) return alias;
  return member == 1U ? value : NULL;
}

static const char *fs_rq_unary_filter(const femu_json_val_t *filter, bool strict, fs_rq_simple_filter_t *out) {
  const femu_json_val_t *op = fs_rest_member(filter, "op", NULL, strict);
  if (strict && op && op->kind == FEMU_JSON_STRING) {
    const fs_tc_enum_value_t *entry = fs_tc_folded_name(&kFsUnaryOperator, op->u.str_val);
    if (!entry) return "unknown unary filter operator";
    out->op = entry->number;
  } else {
    const char *refusal = fs_rq_enum_number(op, &kFsUnaryOperator, "unknown unary filter operator",
                                            "unaryFilter.op must be a string or enum number", &out->op);
    if (refusal) return refusal;
  }
  const femu_json_val_t *field = fs_rest_member(filter, "field", NULL, strict);
  out->path = fs_rest_member(field, "fieldPath", "field_path", strict);
  if (field && (!out->path || out->path->kind != FEMU_JSON_STRING)) return "field.fieldPath is required";
  out->has_value = false;
  return NULL;
}

static const char *fs_rq_filter(const femu_json_val_t *v, bool strict, femu_arena_t *arena) {
  const femu_json_val_t *composite = fs_jget(v, "compositeFilter");
  if (composite != NULL) {
    if (composite->kind != FEMU_JSON_OBJECT) return "compositeFilter must be an object";
    const char *refusal = fs_rq_enum(fs_jget(composite, "op"), &kFsCompositeOperator, "unknown composite filter operator",
                                     "compositeFilter.op must be a string or enum number");
    if (refusal != NULL) return refusal;
    const femu_json_val_t *filters = fs_jget(composite, "filters");
    if (fs_jnull(filters)) return NULL;
    if (filters->kind != FEMU_JSON_ARRAY) return "compositeFilter.filters must be an array";
    for (size_t i = 0U; i < filters->u.array_val.count; i++) {
      refusal = fs_rq_filter(&filters->u.array_val.items[i], strict, arena);
      if (refusal != NULL) return refusal;
    }
    return NULL;
  }
  fs_rq_simple_filter_t decoded;
  const femu_json_val_t *field_filter = fs_jget(v, "fieldFilter");
  if (field_filter != NULL) return fs_rq_field_filter(field_filter, arena, &decoded);
  const femu_json_val_t *unary = fs_rest_member(v, "unaryFilter", "unary_filter", strict);
  return unary ? fs_rq_unary_filter(unary, strict, &decoded) : NULL;
}

/* The code points Rust's `{:?}` of a string writes as `\u{..}` (`char::escape_debug`: control
 * characters, grapheme extenders, and what `core::unicode::printable` takes as unprintable), as
 * inclusive ranges in order. Generated with rustc 1.100.0 by printing `{:?}` of every
 * one-character string; `\0 \t \n \r` have escapes of their own and are not listed. */
static const struct {
  uint32_t lo;
  uint32_t hi;
} kFsRustDebugEscaped[] = {
    {0x1, 0x8}, {0xB, 0xC}, {0xE, 0x1F}, {0x7F, 0xA0}, {0xAD, 0xAD}, {0x300, 0x36F}, {0x378, 0x379}, {0x380, 0x383},
    {0x38B, 0x38B}, {0x38D, 0x38D}, {0x3A2, 0x3A2}, {0x483, 0x489}, {0x530, 0x530}, {0x557, 0x557}, {0x590, 0x5BD},
    {0x5BF, 0x5BF}, {0x5C1, 0x5C2}, {0x5C4, 0x5C5}, {0x5C7, 0x5CF}, {0x5EB, 0x5EE}, {0x5F5, 0x605}, {0x610, 0x61A},
    {0x61C, 0x61C}, {0x64B, 0x65F}, {0x670, 0x670}, {0x6D6, 0x6DD}, {0x6DF, 0x6E4}, {0x6E7, 0x6E8}, {0x6EA, 0x6ED},
    {0x70E, 0x70F}, {0x711, 0x711}, {0x730, 0x74C}, {0x7A6, 0x7B0}, {0x7B2, 0x7BF}, {0x7EB, 0x7F3}, {0x7FB, 0x7FD},
    {0x816, 0x819}, {0x81B, 0x823}, {0x825, 0x827}, {0x829, 0x82F}, {0x83F, 0x83F}, {0x859, 0x85D}, {0x85F, 0x85F},
    {0x86B, 0x86F}, {0x890, 0x89F}, {0x8CA, 0x902}, {0x93A, 0x93A}, {0x93C, 0x93C}, {0x941, 0x948}, {0x94D, 0x94D},
    {0x951, 0x957}, {0x962, 0x963}, {0x981, 0x981}, {0x984, 0x984}, {0x98D, 0x98E}, {0x991, 0x992}, {0x9A9, 0x9A9},
    {0x9B1, 0x9B1}, {0x9B3, 0x9B5}, {0x9BA, 0x9BC}, {0x9BE, 0x9BE}, {0x9C1, 0x9C6}, {0x9C9, 0x9CA}, {0x9CD, 0x9CD},
    {0x9CF, 0x9DB}, {0x9DE, 0x9DE}, {0x9E2, 0x9E5}, {0x9FE, 0xA02}, {0xA04, 0xA04}, {0xA0B, 0xA0E}, {0xA11, 0xA12},
    {0xA29, 0xA29}, {0xA31, 0xA31}, {0xA34, 0xA34}, {0xA37, 0xA37}, {0xA3A, 0xA3D}, {0xA41, 0xA58}, {0xA5D, 0xA5D},
    {0xA5F, 0xA65}, {0xA70, 0xA71}, {0xA75, 0xA75}, {0xA77, 0xA82}, {0xA84, 0xA84}, {0xA8E, 0xA8E}, {0xA92, 0xA92},
    {0xAA9, 0xAA9}, {0xAB1, 0xAB1}, {0xAB4, 0xAB4}, {0xABA, 0xABC}, {0xAC1, 0xAC8}, {0xACA, 0xACA}, {0xACD, 0xACF},
    {0xAD1, 0xADF}, {0xAE2, 0xAE5}, {0xAF2, 0xAF8}, {0xAFA, 0xB01}, {0xB04, 0xB04}, {0xB0D, 0xB0E}, {0xB11, 0xB12},
    {0xB29, 0xB29}, {0xB31, 0xB31}, {0xB34, 0xB34}, {0xB3A, 0xB3C}, {0xB3E, 0xB3F}, {0xB41, 0xB46}, {0xB49, 0xB4A},
    {0xB4D, 0xB5B}, {0xB5E, 0xB5E}, {0xB62, 0xB65}, {0xB78, 0xB82}, {0xB84, 0xB84}, {0xB8B, 0xB8D}, {0xB91, 0xB91},
    {0xB96, 0xB98}, {0xB9B, 0xB9B}, {0xB9D, 0xB9D}, {0xBA0, 0xBA2}, {0xBA5, 0xBA7}, {0xBAB, 0xBAD}, {0xBBA, 0xBBE},
    {0xBC0, 0xBC0}, {0xBC3, 0xBC5}, {0xBC9, 0xBC9}, {0xBCD, 0xBCF}, {0xBD1, 0xBE5}, {0xBFB, 0xC00}, {0xC04, 0xC04},
    {0xC0D, 0xC0D}, {0xC11, 0xC11}, {0xC29, 0xC29}, {0xC3A, 0xC3C}, {0xC3E, 0xC40}, {0xC45, 0xC57}, {0xC5B, 0xC5B},
    {0xC5E, 0xC5F}, {0xC62, 0xC65}, {0xC70, 0xC76}, {0xC81, 0xC81}, {0xC8D, 0xC8D}, {0xC91, 0xC91}, {0xCA9, 0xCA9},
    {0xCB4, 0xCB4}, {0xCBA, 0xCBC}, {0xCBF, 0xCC0}, {0xCC2, 0xCC2}, {0xCC5, 0xCDB}, {0xCDF, 0xCDF}, {0xCE2, 0xCE5},
    {0xCF0, 0xCF0}, {0xCF4, 0xD01}, {0xD0D, 0xD0D}, {0xD11, 0xD11}, {0xD3B, 0xD3C}, {0xD3E, 0xD3E}, {0xD41, 0xD45},
    {0xD49, 0xD49}, {0xD4D, 0xD4D}, {0xD50, 0xD53}, {0xD57, 0xD57}, {0xD62, 0xD65}, {0xD80, 0xD81}, {0xD84, 0xD84},
    {0xD97, 0xD99}, {0xDB2, 0xDB2}, {0xDBC, 0xDBC}, {0xDBE, 0xDBF}, {0xDC7, 0xDCF}, {0xDD2, 0xDD7}, {0xDDF, 0xDE5},
    {0xDF0, 0xDF1}, {0xDF5, 0xE00}, {0xE31, 0xE31}, {0xE34, 0xE3E}, {0xE47, 0xE4E}, {0xE5C, 0xE80}, {0xE83, 0xE83},
    {0xE85, 0xE85}, {0xE8B, 0xE8B}, {0xEA4, 0xEA4}, {0xEA6, 0xEA6}, {0xEB1, 0xEB1}, {0xEB4, 0xEBC}, {0xEBE, 0xEBF},
    {0xEC5, 0xEC5}, {0xEC7, 0xECF}, {0xEDA, 0xEDB}, {0xEE0, 0xEFF}, {0xF18, 0xF19}, {0xF35, 0xF35}, {0xF37, 0xF37},
    {0xF39, 0xF39}, {0xF48, 0xF48}, {0xF6D, 0xF7E}, {0xF80, 0xF84}, {0xF86, 0xF87}, {0xF8D, 0xFBD}, {0xFC6, 0xFC6},
    {0xFCD, 0xFCD}, {0xFDB, 0xFFF}, {0x102D, 0x1030}, {0x1032, 0x1037}, {0x1039, 0x103A}, {0x103D, 0x103E},
    {0x1058, 0x1059}, {0x105E, 0x1060}, {0x1071, 0x1074}, {0x1082, 0x1082}, {0x1085, 0x1086}, {0x108D, 0x108D},
    {0x109D, 0x109D}, {0x10C6, 0x10C6}, {0x10C8, 0x10CC}, {0x10CE, 0x10CF}, {0x115F, 0x1160}, {0x1249, 0x1249},
    {0x124E, 0x124F}, {0x1257, 0x1257}, {0x1259, 0x1259}, {0x125E, 0x125F}, {0x1289, 0x1289}, {0x128E, 0x128F},
    {0x12B1, 0x12B1}, {0x12B6, 0x12B7}, {0x12BF, 0x12BF}, {0x12C1, 0x12C1}, {0x12C6, 0x12C7}, {0x12D7, 0x12D7},
    {0x1311, 0x1311}, {0x1316, 0x1317}, {0x135B, 0x135F}, {0x137D, 0x137F}, {0x139A, 0x139F}, {0x13F6, 0x13F7},
    {0x13FE, 0x13FF}, {0x1680, 0x1680}, {0x169D, 0x169F}, {0x16F9, 0x16FF}, {0x1712, 0x171E}, {0x1732, 0x1734},
    {0x1737, 0x173F}, {0x1752, 0x175F}, {0x176D, 0x176D}, {0x1771, 0x177F}, {0x17B4, 0x17B5}, {0x17B7, 0x17BD},
    {0x17C6, 0x17C6}, {0x17C9, 0x17D3}, {0x17DD, 0x17DF}, {0x17EA, 0x17EF}, {0x17FA, 0x17FF}, {0x180B, 0x180F},
    {0x181A, 0x181F}, {0x1879, 0x187F}, {0x1885, 0x1886}, {0x18A9, 0x18A9}, {0x18AB, 0x18AF}, {0x18F6, 0x18FF},
    {0x191F, 0x1922}, {0x1927, 0x1928}, {0x192C, 0x192F}, {0x1932, 0x1932}, {0x1939, 0x193F}, {0x1941, 0x1943},
    {0x196E, 0x196F}, {0x1975, 0x197F}, {0x19AC, 0x19AF}, {0x19CA, 0x19CF}, {0x19DB, 0x19DD}, {0x1A17, 0x1A18},
    {0x1A1B, 0x1A1D}, {0x1A56, 0x1A56}, {0x1A58, 0x1A60}, {0x1A62, 0x1A62}, {0x1A65, 0x1A6C}, {0x1A73, 0x1A7F},
    {0x1A8A, 0x1A8F}, {0x1A9A, 0x1A9F}, {0x1AAE, 0x1B03}, {0x1B34, 0x1B3D}, {0x1B42, 0x1B44}, {0x1B4D, 0x1B4D},
    {0x1B6B, 0x1B73}, {0x1B80, 0x1B81}, {0x1BA2, 0x1BA5}, {0x1BA8, 0x1BAD}, {0x1BE6, 0x1BE6}, {0x1BE8, 0x1BE9},
    {0x1BED, 0x1BED}, {0x1BEF, 0x1BFB}, {0x1C2C, 0x1C33}, {0x1C36, 0x1C3A}, {0x1C4A, 0x1C4C}, {0x1C8B, 0x1C8F},
    {0x1CBB, 0x1CBC}, {0x1CC8, 0x1CD2}, {0x1CD4, 0x1CE0}, {0x1CE2, 0x1CE8}, {0x1CED, 0x1CED}, {0x1CF4, 0x1CF4},
    {0x1CF8, 0x1CF9}, {0x1CFB, 0x1CFF}, {0x1DC0, 0x1DFF}, {0x1F16, 0x1F17}, {0x1F1E, 0x1F1F}, {0x1F46, 0x1F47},
    {0x1F4E, 0x1F4F}, {0x1F58, 0x1F58}, {0x1F5A, 0x1F5A}, {0x1F5C, 0x1F5C}, {0x1F5E, 0x1F5E}, {0x1F7E, 0x1F7F},
    {0x1FB5, 0x1FB5}, {0x1FC5, 0x1FC5}, {0x1FD4, 0x1FD5}, {0x1FDC, 0x1FDC}, {0x1FF0, 0x1FF1}, {0x1FF5, 0x1FF5},
    {0x1FFF, 0x200F}, {0x2028, 0x202F}, {0x205F, 0x206F}, {0x2072, 0x2073}, {0x20C5, 0x20FF}, {0x218C, 0x218F},
    {0x242A, 0x243F}, {0x244B, 0x245F}, {0x2B74, 0x2B75}, {0x2CEF, 0x2CF1}, {0x2CF4, 0x2CF8}, {0x2D26, 0x2D26},
    {0x2D28, 0x2D2C}, {0x2D2E, 0x2D2F}, {0x2D68, 0x2D6E}, {0x2D71, 0x2D7F}, {0x2D97, 0x2D9F}, {0x2DA7, 0x2DA7},
    {0x2DAF, 0x2DAF}, {0x2DB7, 0x2DB7}, {0x2DBF, 0x2DBF}, {0x2DC7, 0x2DC7}, {0x2DCF, 0x2DCF}, {0x2DD7, 0x2DD7},
    {0x2DDF, 0x2DFF}, {0x2E5E, 0x2E5F}, {0x2E64, 0x2E7F}, {0x2E9A, 0x2E9A}, {0x2EF4, 0x2EFF}, {0x2FD6, 0x2FEF},
    {0x3000, 0x3000}, {0x302A, 0x302F}, {0x3040, 0x3040}, {0x3097, 0x309A}, {0x3100, 0x3104}, {0x3130, 0x3130},
    {0x3164, 0x3164}, {0x318F, 0x318F}, {0x31E6, 0x31EE}, {0x321F, 0x321F}, {0xA48D, 0xA48F}, {0xA4C7, 0xA4CF},
    {0xA62C, 0xA63F}, {0xA66F, 0xA672}, {0xA674, 0xA67D}, {0xA69E, 0xA69F}, {0xA6F0, 0xA6F1}, {0xA6F8, 0xA6FF},
    {0xA7DE, 0xA7E1}, {0xA7E3, 0xA7F0}, {0xA802, 0xA802}, {0xA806, 0xA806}, {0xA80B, 0xA80B}, {0xA825, 0xA826},
    {0xA82C, 0xA82F}, {0xA83A, 0xA83F}, {0xA878, 0xA87F}, {0xA8C4, 0xA8CD}, {0xA8DA, 0xA8F1}, {0xA8FF, 0xA8FF},
    {0xA926, 0xA92D}, {0xA947, 0xA951}, {0xA953, 0xA95E}, {0xA97D, 0xA982}, {0xA9B3, 0xA9B3}, {0xA9B6, 0xA9B9},
    {0xA9BC, 0xA9BD}, {0xA9C0, 0xA9C0}, {0xA9CE, 0xA9CE}, {0xA9DA, 0xA9DD}, {0xA9E5, 0xA9E5}, {0xA9FF, 0xA9FF},
    {0xAA29, 0xAA2E}, {0xAA31, 0xAA32}, {0xAA35, 0xAA3F}, {0xAA43, 0xAA43}, {0xAA4C, 0xAA4C}, {0xAA4E, 0xAA4F},
    {0xAA5A, 0xAA5B}, {0xAA7C, 0xAA7C}, {0xAAB0, 0xAAB0}, {0xAAB2, 0xAAB4}, {0xAAB7, 0xAAB8}, {0xAABE, 0xAABF},
    {0xAAC1, 0xAAC1}, {0xAAC3, 0xAADA}, {0xAAEC, 0xAAED}, {0xAAF6, 0xAB00}, {0xAB07, 0xAB08}, {0xAB0F, 0xAB10},
    {0xAB17, 0xAB1F}, {0xAB27, 0xAB27}, {0xAB2F, 0xAB2F}, {0xAB6E, 0xAB6F}, {0xABE5, 0xABE5}, {0xABE8, 0xABE8},
    {0xABED, 0xABEF}, {0xABFA, 0xABFF}, {0xD7A4, 0xD7AF}, {0xD7C7, 0xD7CA}, {0xD7FC, 0xF8FF}, {0xFA6E, 0xFA6F},
    {0xFADA, 0xFAFF}, {0xFB07, 0xFB12}, {0xFB18, 0xFB1C}, {0xFB1E, 0xFB1E}, {0xFB37, 0xFB37}, {0xFB3D, 0xFB3D},
    {0xFB3F, 0xFB3F}, {0xFB42, 0xFB42}, {0xFB45, 0xFB45}, {0xFDD0, 0xFDEF}, {0xFE00, 0xFE0F}, {0xFE1A, 0xFE2F},
    {0xFE53, 0xFE53}, {0xFE67, 0xFE67}, {0xFE6C, 0xFE6F}, {0xFE75, 0xFE75}, {0xFEFD, 0xFF00}, {0xFFA0, 0xFFA0},
    {0xFFBF, 0xFFC1}, {0xFFC8, 0xFFC9}, {0xFFD0, 0xFFD1}, {0xFFD8, 0xFFD9}, {0xFFDD, 0xFFDF}, {0xFFE7, 0xFFE7},
    {0xFFEF, 0xFFFB}, {0xFFFE, 0xFFFF}, {0x1000C, 0x1000C}, {0x10027, 0x10027}, {0x1003B, 0x1003B},
    {0x1003E, 0x1003E}, {0x1004E, 0x1004F}, {0x1005E, 0x1007F}, {0x100FB, 0x100FF}, {0x10103, 0x10106},
    {0x10134, 0x10136}, {0x1018F, 0x1018F}, {0x1019D, 0x1019F}, {0x101A1, 0x101CF}, {0x101FD, 0x1027F},
    {0x1029D, 0x1029F}, {0x102D1, 0x102E0}, {0x102FC, 0x102FF}, {0x10324, 0x1032C}, {0x1034B, 0x1034F},
    {0x10376, 0x1037F}, {0x1039E, 0x1039E}, {0x103C4, 0x103C7}, {0x103D6, 0x103FF}, {0x1049E, 0x1049F},
    {0x104AA, 0x104AF}, {0x104D4, 0x104D7}, {0x104FC, 0x104FF}, {0x10528, 0x1052F}, {0x10564, 0x1056E},
    {0x1057B, 0x1057B}, {0x1058B, 0x1058B}, {0x10593, 0x10593}, {0x10596, 0x10596}, {0x105A2, 0x105A2},
    {0x105B2, 0x105B2}, {0x105BA, 0x105BA}, {0x105BD, 0x105BF}, {0x105F4, 0x105FF}, {0x10737, 0x1073F},
    {0x10756, 0x1075F}, {0x10768, 0x1077F}, {0x10786, 0x10786}, {0x107B1, 0x107B1}, {0x107C0, 0x107FF},
    {0x10806, 0x10807}, {0x10809, 0x10809}, {0x10836, 0x10836}, {0x10839, 0x1083B}, {0x1083D, 0x1083E},
    {0x10856, 0x10856}, {0x1089F, 0x108A6}, {0x108B0, 0x108DF}, {0x108F3, 0x108F3}, {0x108F6, 0x108FA},
    {0x1091C, 0x1091E}, {0x1093A, 0x1093E}, {0x1095A, 0x1097F}, {0x109B8, 0x109BB}, {0x109D0, 0x109D1},
    {0x10A01, 0x10A0F}, {0x10A14, 0x10A14}, {0x10A18, 0x10A18}, {0x10A36, 0x10A3F}, {0x10A49, 0x10A4F},
    {0x10A59, 0x10A5F}, {0x10AA0, 0x10ABF}, {0x10AE5, 0x10AEA}, {0x10AF7, 0x10AFF}, {0x10B36, 0x10B38},
    {0x10B56, 0x10B57}, {0x10B73, 0x10B77}, {0x10B92, 0x10B98}, {0x10B9D, 0x10BA8}, {0x10BB0, 0x10BFF},
    {0x10C49, 0x10C7F}, {0x10CB3, 0x10CBF}, {0x10CF3, 0x10CF9}, {0x10D24, 0x10D2F}, {0x10D3A, 0x10D3F},
    {0x10D66, 0x10D6D}, {0x10D86, 0x10D8D}, {0x10D90, 0x10E5F}, {0x10E7F, 0x10E7F}, {0x10EAA, 0x10EAC},
    {0x10EAE, 0x10EAF}, {0x10EB2, 0x10EC1}, {0x10EC8, 0x10EC8}, {0x10ECB, 0x10ECF}, {0x10EEF, 0x10EFF},
    {0x10F28, 0x10F2F}, {0x10F46, 0x10F50}, {0x10F5A, 0x10F6F}, {0x10F82, 0x10F85}, {0x10F8A, 0x10FAF},
    {0x10FCC, 0x10FDF}, {0x10FF7, 0x10FFF}, {0x11001, 0x11001}, {0x11038, 0x11046}, {0x1104E, 0x11051},
    {0x11070, 0x11070}, {0x11073, 0x11074}, {0x11076, 0x11081}, {0x110B3, 0x110B6}, {0x110B9, 0x110BA},
    {0x110BD, 0x110BD}, {0x110C2, 0x110CF}, {0x110E9, 0x110EF}, {0x110FA, 0x11102}, {0x11127, 0x1112B},
    {0x1112D, 0x11135}, {0x11148, 0x1114F}, {0x11173, 0x11173}, {0x11177, 0x11181}, {0x111B6, 0x111BE},
    {0x111C0, 0x111C0}, {0x111C9, 0x111CC}, {0x111CF, 0x111CF}, {0x111E0, 0x111E0}, {0x111F5, 0x111FF},
    {0x11212, 0x11212}, {0x1122F, 0x11231}, {0x11234, 0x11237}, {0x1123E, 0x1123E}, {0x11241, 0x1127F},
    {0x11287, 0x11287}, {0x11289, 0x11289}, {0x1128E, 0x1128E}, {0x1129E, 0x1129E}, {0x112AA, 0x112AF},
    {0x112DF, 0x112DF}, {0x112E3, 0x112EF}, {0x112FA, 0x11301}, {0x11304, 0x11304}, {0x1130D, 0x1130E},
    {0x11311, 0x11312}, {0x11329, 0x11329}, {0x11331, 0x11331}, {0x11334, 0x11334}, {0x1133A, 0x1133C},
    {0x1133E, 0x1133E}, {0x11340, 0x11340}, {0x11345, 0x11346}, {0x11349, 0x1134A}, {0x1134D, 0x1134F},
    {0x11351, 0x1135C}, {0x11364, 0x1137F}, {0x1138A, 0x1138A}, {0x1138C, 0x1138D}, {0x1138F, 0x1138F},
    {0x113B6, 0x113B6}, {0x113B8, 0x113B8}, {0x113BB, 0x113C9}, {0x113CB, 0x113CB}, {0x113CE, 0x113D0},
    {0x113D2, 0x113D2}, {0x113D6, 0x113D6}, {0x113D9, 0x113FF}, {0x11438, 0x1143F}, {0x11442, 0x11444},
    {0x11446, 0x11446}, {0x1145C, 0x1145C}, {0x1145E, 0x1145E}, {0x11462, 0x1147F}, {0x114B0, 0x114B0},
    {0x114B3, 0x114B8}, {0x114BA, 0x114BA}, {0x114BD, 0x114BD}, {0x114BF, 0x114C0}, {0x114C2, 0x114C3},
    {0x114C8, 0x114CF}, {0x114DA, 0x1157F}, {0x115AF, 0x115AF}, {0x115B2, 0x115B7}, {0x115BC, 0x115BD},
    {0x115BF, 0x115C0}, {0x115DC, 0x115FF}, {0x11633, 0x1163A}, {0x1163D, 0x1163D}, {0x1163F, 0x11640},
    {0x11645, 0x1164F}, {0x1165A, 0x1165F}, {0x1166D, 0x1167F}, {0x116AB, 0x116AB}, {0x116AD, 0x116AD},
    {0x116B0, 0x116B7}, {0x116BA, 0x116BF}, {0x116CA, 0x116CF}, {0x116E4, 0x116FF}, {0x1171B, 0x1171D},
    {0x1171F, 0x1171F}, {0x11722, 0x11725}, {0x11727, 0x1172F}, {0x11747, 0x117FF}, {0x1182F, 0x11837},
    {0x11839, 0x1183A}, {0x1183C, 0x1189F}, {0x118F3, 0x118FE}, {0x11907, 0x11908}, {0x1190A, 0x1190B},
    {0x11914, 0x11914}, {0x11917, 0x11917}, {0x11930, 0x11930}, {0x11936, 0x11936}, {0x11939, 0x1193E},
    {0x11943, 0x11943}, {0x11947, 0x1194F}, {0x1195A, 0x1199F}, {0x119A8, 0x119A9}, {0x119D4, 0x119DB},
    {0x119E0, 0x119E0}, {0x119E5, 0x119FF}, {0x11A01, 0x11A0A}, {0x11A33, 0x11A38}, {0x11A3B, 0x11A3E},
    {0x11A47, 0x11A4F}, {0x11A51, 0x11A56}, {0x11A59, 0x11A5B}, {0x11A8A, 0x11A96}, {0x11A98, 0x11A99},
    {0x11AA3, 0x11AAF}, {0x11AF9, 0x11AFF}, {0x11B0B, 0x11B60}, {0x11B62, 0x11B64}, {0x11B66, 0x11B66},
    {0x11B68, 0x11BBF}, {0x11BE2, 0x11BEF}, {0x11BFA, 0x11BFF}, {0x11C09, 0x11C09}, {0x11C30, 0x11C3D},
    {0x11C3F, 0x11C3F}, {0x11C46, 0x11C4F}, {0x11C6D, 0x11C6F}, {0x11C90, 0x11CA8}, {0x11CAA, 0x11CB0},
    {0x11CB2, 0x11CB3}, {0x11CB5, 0x11CFF}, {0x11D07, 0x11D07}, {0x11D0A, 0x11D0A}, {0x11D31, 0x11D45},
    {0x11D47, 0x11D4F}, {0x11D5A, 0x11D5F}, {0x11D66, 0x11D66}, {0x11D69, 0x11D69}, {0x11D8F, 0x11D92},
    {0x11D95, 0x11D95}, {0x11D97, 0x11D97}, {0x11D99, 0x11D9F}, {0x11DAA, 0x11DAF}, {0x11DDC, 0x11DDF},
    {0x11DEA, 0x11DF0}, {0x11DF2, 0x11EDF}, {0x11EF3, 0x11EF4}, {0x11EF9, 0x11F01}, {0x11F11, 0x11F11},
    {0x11F36, 0x11F3D}, {0x11F40, 0x11F42}, {0x11F5A, 0x11FAF}, {0x11FB1, 0x11FBF}, {0x11FF2, 0x11FFE},
    {0x1239A, 0x123FF}, {0x12544, 0x1254F}, {0x12687, 0x12F8F}, {0x12FF3, 0x12FFF}, {0x13430, 0x13440},
    {0x13447, 0x1345F}, {0x143FB, 0x143FF}, {0x14647, 0x160FF}, {0x1611E, 0x16129}, {0x1612D, 0x1612F},
    {0x1613A, 0x167FF}, {0x16A39, 0x16A3F}, {0x16A5F, 0x16A5F}, {0x16A6A, 0x16A6D}, {0x16ABF, 0x16ABF},
    {0x16ACA, 0x16ACF}, {0x16AEE, 0x16AF4}, {0x16AF6, 0x16AFF}, {0x16B30, 0x16B36}, {0x16B46, 0x16B4F},
    {0x16B5A, 0x16B5A}, {0x16B62, 0x16B62}, {0x16B78, 0x16B7C}, {0x16B90, 0x16D3F}, {0x16D7A, 0x16E3F},
    {0x16E9B, 0x16E9F}, {0x16EB9, 0x16EBA}, {0x16ED4, 0x16EFF}, {0x16F4B, 0x16F4F}, {0x16F88, 0x16F92},
    {0x16FA0, 0x16FDF}, {0x16FE4, 0x16FF1}, {0x16FF7, 0x16FFF}, {0x18CDB, 0x18CFE}, {0x18D21, 0x18D7F},
    {0x18DF3, 0x18DFF}, {0x19192, 0x1919F}, {0x191D3, 0x1AFEF}, {0x1AFF4, 0x1AFF4}, {0x1AFFC, 0x1AFFC},
    {0x1AFFF, 0x1AFFF}, {0x1B129, 0x1B131}, {0x1B133, 0x1B14F}, {0x1B153, 0x1B154}, {0x1B156, 0x1B163},
    {0x1B169, 0x1B16F}, {0x1B2FC, 0x1BBFF}, {0x1BC6B, 0x1BC6F}, {0x1BC7D, 0x1BC7F}, {0x1BC89, 0x1BC8F},
    {0x1BC9A, 0x1BC9B}, {0x1BC9D, 0x1BC9E}, {0x1BCA0, 0x1CBFF}, {0x1CCFD, 0x1CCFF}, {0x1CEB4, 0x1CEB9},
    {0x1CED1, 0x1CED1}, {0x1CED5, 0x1CEDC}, {0x1CEFE, 0x1CF4F}, {0x1CFC4, 0x1CFFF}, {0x1D0F6, 0x1D0FF},
    {0x1D127, 0x1D128}, {0x1D165, 0x1D169}, {0x1D16D, 0x1D182}, {0x1D185, 0x1D18B}, {0x1D1AA, 0x1D1AD},
    {0x1D242, 0x1D244}, {0x1D246, 0x1D252}, {0x1D25B, 0x1D25C}, {0x1D25F, 0x1D25F}, {0x1D280, 0x1D2BF},
    {0x1D2D4, 0x1D2DF}, {0x1D2F4, 0x1D2FF}, {0x1D357, 0x1D35F}, {0x1D379, 0x1D3FF}, {0x1D455, 0x1D455},
    {0x1D49D, 0x1D49D}, {0x1D4A0, 0x1D4A1}, {0x1D4A3, 0x1D4A4}, {0x1D4A7, 0x1D4A8}, {0x1D4AD, 0x1D4AD},
    {0x1D4BA, 0x1D4BA}, {0x1D4BC, 0x1D4BC}, {0x1D4C4, 0x1D4C4}, {0x1D506, 0x1D506}, {0x1D50B, 0x1D50C},
    {0x1D515, 0x1D515}, {0x1D51D, 0x1D51D}, {0x1D53A, 0x1D53A}, {0x1D53F, 0x1D53F}, {0x1D545, 0x1D545},
    {0x1D547, 0x1D549}, {0x1D551, 0x1D551}, {0x1D6A7, 0x1D6A7}, {0x1D7CC, 0x1D7CD}, {0x1DA00, 0x1DA36},
    {0x1DA3B, 0x1DA6C}, {0x1DA75, 0x1DA75}, {0x1DA84, 0x1DA84}, {0x1DA8C, 0x1DAFF}, {0x1DB1D, 0x1DEFF},
    {0x1DF82, 0x1DF8F}, {0x1DF97, 0x1DFCC}, {0x1E000, 0x1E02F}, {0x1E06E, 0x1E0FF}, {0x1E12D, 0x1E136},
    {0x1E13E, 0x1E13F}, {0x1E14A, 0x1E14D}, {0x1E150, 0x1E28F}, {0x1E2AE, 0x1E2BF}, {0x1E2EC, 0x1E2EF},
    {0x1E2FA, 0x1E2FE}, {0x1E300, 0x1E4CF}, {0x1E4EC, 0x1E4EF}, {0x1E4FA, 0x1E5CF}, {0x1E5EE, 0x1E5EF},
    {0x1E5FB, 0x1E5FE}, {0x1E600, 0x1E6BF}, {0x1E6DF, 0x1E6DF}, {0x1E6E3, 0x1E6E3}, {0x1E6E6, 0x1E6E6},
    {0x1E6EE, 0x1E6EF}, {0x1E6F5, 0x1E6FD}, {0x1E700, 0x1E7DF}, {0x1E7E7, 0x1E7E7}, {0x1E7EC, 0x1E7EC},
    {0x1E7EF, 0x1E7EF}, {0x1E7FF, 0x1E7FF}, {0x1E8C5, 0x1E8C6}, {0x1E8D0, 0x1E8FF}, {0x1E944, 0x1E94A},
    {0x1E94C, 0x1E94F}, {0x1E95A, 0x1E95D}, {0x1E960, 0x1EC70}, {0x1ECB5, 0x1ED00}, {0x1ED3E, 0x1EDFF},
    {0x1EE04, 0x1EE04}, {0x1EE20, 0x1EE20}, {0x1EE23, 0x1EE23}, {0x1EE25, 0x1EE26}, {0x1EE28, 0x1EE28},
    {0x1EE33, 0x1EE33}, {0x1EE38, 0x1EE38}, {0x1EE3A, 0x1EE3A}, {0x1EE3C, 0x1EE41}, {0x1EE43, 0x1EE46},
    {0x1EE48, 0x1EE48}, {0x1EE4A, 0x1EE4A}, {0x1EE4C, 0x1EE4C}, {0x1EE50, 0x1EE50}, {0x1EE53, 0x1EE53},
    {0x1EE55, 0x1EE56}, {0x1EE58, 0x1EE58}, {0x1EE5A, 0x1EE5A}, {0x1EE5C, 0x1EE5C}, {0x1EE5E, 0x1EE5E},
    {0x1EE60, 0x1EE60}, {0x1EE63, 0x1EE63}, {0x1EE65, 0x1EE66}, {0x1EE6B, 0x1EE6B}, {0x1EE73, 0x1EE73},
    {0x1EE78, 0x1EE78}, {0x1EE7D, 0x1EE7D}, {0x1EE7F, 0x1EE7F}, {0x1EE8A, 0x1EE8A}, {0x1EE9C, 0x1EEA0},
    {0x1EEA4, 0x1EEA4}, {0x1EEAA, 0x1EEAA}, {0x1EEBC, 0x1EEEF}, {0x1EEF2, 0x1EFFF}, {0x1F02C, 0x1F02F},
    {0x1F094, 0x1F09F}, {0x1F0AF, 0x1F0B0}, {0x1F0C0, 0x1F0C0}, {0x1F0D0, 0x1F0D0}, {0x1F0F6, 0x1F0FF},
    {0x1F1AF, 0x1F1E5}, {0x1F203, 0x1F20F}, {0x1F23C, 0x1F23F}, {0x1F249, 0x1F24F}, {0x1F252, 0x1F25F},
    {0x1F266, 0x1F2FF}, {0x1F6DA, 0x1F6DB}, {0x1F6ED, 0x1F6EF}, {0x1F6FD, 0x1F6FF}, {0x1F7DC, 0x1F7DF},
    {0x1F7EC, 0x1F7EF}, {0x1F80C, 0x1F80F}, {0x1F848, 0x1F84F}, {0x1F85A, 0x1F85F}, {0x1F888, 0x1F88F},
    {0x1F8AE, 0x1F8AF}, {0x1F8BC, 0x1F8BF}, {0x1F8C2, 0x1F8CF}, {0x1F8D9, 0x1F8FF}, {0x1FA58, 0x1FA5F},
    {0x1FA6E, 0x1FA6F}, {0x1FA7D, 0x1FA7F}, {0x1FAC7, 0x1FAC7}, {0x1FAC9, 0x1FACB}, {0x1FADE, 0x1FADE},
    {0x1FAEC, 0x1FAEE}, {0x1FAFB, 0x1FAFF}, {0x1FB93, 0x1FB93}, {0x1FBFB, 0x1FFFF}, {0x2A6E0, 0x2A6FF},
    {0x2B81F, 0x2B81F}, {0x2CEAE, 0x2CEAF}, {0x2EBE1, 0x2EBEF}, {0x2EE5E, 0x2F7FF}, {0x2FA1E, 0x2FFFF},
    {0x3134B, 0x3134F}, {0x3347A, 0x3CFFF}, {0x3FC40, 0x10FFFF},
};

static bool fs_rust_debug_escapes(uint32_t cp) {
  size_t lo = 0U;
  size_t hi = sizeof(kFsRustDebugEscaped) / sizeof(kFsRustDebugEscaped[0]);
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (cp < kFsRustDebugEscaped[mid].lo) {
      hi = mid;
    } else if (cp > kFsRustDebugEscaped[mid].hi) {
      lo = mid + 1U;
    } else {
      return true;
    }
  }
  return false;
}

/* Rust's `{:?}` of a string (`<str as Debug>::fmt`): quoted, with `\t \r \n \\ \" \0`, and every
 * other character `fs_rust_debug_escapes` names as `\u{hex}`. A byte that starts no well-formed
 * UTF-8 sequence is copied as it is (the JSON decoder lets none through). */
static void fs_put_rust_debug_str(svc_buf_t *b, femu_slice_t s) {
  (void)sbuf_put_byte(b, '"');
  size_t i = 0U;
  while (i < s.len) {
    uint8_t ch = s.ptr[i];
    size_t width = femu_utf8_step(s.ptr, s.len, i);
    if (width == 0U) width = 1U;
    uint32_t cp = width == 1U ? ch : (uint32_t)(ch & (0xFFU >> (width + 1U)));
    for (size_t k = 1U; k < width; k++) cp = (cp << 6) | (uint32_t)(s.ptr[i + k] & 0x3FU);
    if (ch == '\t') (void)sbuf_puts(b, "\\t");
    else if (ch == '\r') (void)sbuf_puts(b, "\\r");
    else if (ch == '\n') (void)sbuf_puts(b, "\\n");
    else if (ch == '\\') (void)sbuf_puts(b, "\\\\");
    else if (ch == '"') (void)sbuf_puts(b, "\\\"");
    else if (ch == 0U) (void)sbuf_puts(b, "\\0");
    else if (fs_rust_debug_escapes(cp)) {
      char esc[16];
      int n = snprintf(esc, sizeof(esc), "\\u{%" PRIx32 "}", cp);
      (void)sbuf_put(b, esc, (size_t)n);
    } else {
      (void)sbuf_put(b, s.ptr + i, width);
    }
    i += width;
  }
  (void)sbuf_put_byte(b, '"');
}

char *femu_services_debug_string(femu_slice_t text) {
  svc_buf_t b;
  sbuf_init(&b, NULL, 0U);
  fs_put_rust_debug_str(&b, text);
  if (!sbuf_put_byte(&b, 0U)) {
    sbuf_free(&b);
    return NULL;
  }
  return (char *)b.buf;
}

static const char *fs_rq_order_direction(const femu_json_val_t *v, femu_arena_t *arena) {
  if (fs_jnull(v)) return NULL;
  /* Decide before allocating: an accepted direction returns with nothing to free. */
  if (v->kind == FEMU_JSON_STRING) {
    if (fs_tc_named_value(&kFsDirection, v->u.str_val)) return NULL;
  } else if (v->kind == FEMU_JSON_INT64) {
    if (v->u.int64_val >= 0 && v->u.int64_val <= 2) return NULL;
  } else {
    return "orderBy.direction must be a string or enum number";
  }
  svc_buf_t b;
  sbuf_init(&b, arena, 64U);
  (void)sbuf_puts(&b, "unknown order direction ");
  if (v->kind == FEMU_JSON_STRING) {
    fs_put_rust_debug_str(&b, v->u.str_val);
  } else {
    char n[24];
    int k = snprintf(n, sizeof(n), "%lld", (long long)v->u.int64_val);
    (void)sbuf_put(&b, n, (size_t)k);
  }
  (void)sbuf_put_byte(&b, '\0');
  femu_slice_t text;
  if (!sbuf_finish_arena(&b, &text)) return kFsQueryOom;
  return (const char *)text.ptr;
}

static const char *fs_rq_find_nearest(const femu_json_val_t *v, femu_arena_t *arena) {
  static const char *const kKeys[] = {"vectorField", "queryVector", "distanceMeasure",
                                      "limit", "distanceResultField", "distanceThreshold"};
  if (v->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(v, kKeys, sizeof(kKeys) / sizeof(kKeys[0]))) {
    return kFsPayloadInvalid;
  }
  const char *refusal = fs_rq_field_reference(fs_jget(v, "vectorField"));
  if (refusal != NULL) return refusal;
  const femu_json_val_t *query_vector = fs_jget(v, "queryVector");
  if (query_vector != NULL && (refusal = fs_rq_value(query_vector, arena)) != NULL) return refusal;
  refusal = fs_rq_enum(fs_jget(v, "distanceMeasure"), &kFsDistanceMeasure, "unknown distance measure",
                       "findNearest.distanceMeasure must be a string or enum number");
  if (refusal != NULL) return refusal;
  if ((refusal = fs_rq_int32(fs_jget(v, "limit"), "findNearest.limit must be an int32")) != NULL) return refusal;
  const femu_json_val_t *result_field = fs_jget(v, "distanceResultField");
  if (result_field != NULL && result_field->kind != FEMU_JSON_STRING) {
    return "findNearest.distanceResultField must be a string";
  }
  const femu_json_val_t *threshold = fs_jget(v, "distanceThreshold");
  if (threshold != NULL) {
    double unused = 0.0;
    bool number = threshold->kind == FEMU_JSON_INT64 || threshold->kind == FEMU_JSON_DOUBLE ||
                  (threshold->kind == FEMU_JSON_STRING && fs_parse_double_text(threshold->u.str_val, &unused));
    if (!number) return "findNearest.distanceThreshold must be a number";
  }
  return NULL;
}

static const char *fs_rq_from_order(const femu_json_val_t *v, femu_arena_t *arena) {
  if (v->kind != FEMU_JSON_OBJECT) return "structuredQuery must be an object";
  const femu_json_val_t *from = fs_jget(v, "from");
  if (!fs_jnull(from)) {
    if (from->kind != FEMU_JSON_ARRAY) return "from must be an array";
    for (size_t i = 0U; i < from->u.array_val.count; i++) {
      const femu_json_val_t *item = &from->u.array_val.items[i];
      if (item->kind != FEMU_JSON_OBJECT) return "from elements must be objects";
      const femu_json_val_t *id = fs_jget(item, "collectionId");
      if (!fs_jnull(id) && id->kind != FEMU_JSON_STRING) return "from.collectionId must be a string";
      const femu_json_val_t *all = fs_jget(item, "allDescendants");
      if (!fs_jnull(all) && all->kind != FEMU_JSON_BOOL) return "from.allDescendants must be a boolean";
    }
  }
  const char *refusal = NULL;
  const femu_json_val_t *order_by = fs_jget(v, "orderBy");
  if (!fs_jnull(order_by)) {
    if (order_by->kind != FEMU_JSON_ARRAY) return "orderBy must be an array";
    for (size_t i = 0U; i < order_by->u.array_val.count; i++) {
      const femu_json_val_t *item = &order_by->u.array_val.items[i];
      if (item->kind != FEMU_JSON_OBJECT) return "orderBy elements must be objects";
      if ((refusal = fs_rq_order_direction(fs_jget(item, "direction"), arena)) != NULL) return refusal;
      if ((refusal = fs_rq_field_reference(fs_jget(item, "field"))) != NULL) return refusal;
    }
  }
  return NULL;
}

static const char *fs_rq_structured_query(const femu_json_val_t *v, femu_arena_t *arena, bool strict, bool counts_checked) {
  const char *refusal = fs_rq_from_order(v, arena);
  if (refusal) return refusal;
  const femu_json_val_t *select = fs_jget(v, "select");
  if (!fs_jnull(select)) {
    if (select->kind != FEMU_JSON_OBJECT) return "select must be an object";
    const femu_json_val_t *fields = fs_jget(select, "fields");
    if (!fs_jnull(fields)) {
      if (fields->kind != FEMU_JSON_ARRAY) return "select.fields must be an array";
      for (size_t i = 0U; i < fields->u.array_val.count; i++) {
        if ((refusal = fs_rq_field_reference(&fields->u.array_val.items[i])) != NULL) return refusal;
      }
    }
  }
  const femu_json_val_t *find_nearest = fs_jget(v, "findNearest");
  if (!fs_jnull(find_nearest) && (refusal = fs_rq_find_nearest(find_nearest, arena)) != NULL) return refusal;
  const femu_json_val_t *where = fs_jget(v, "where");
  if (!fs_jnull(where) && (refusal = fs_rq_filter(where, strict, arena)) != NULL) return refusal;
  if ((refusal = fs_rq_cursor(fs_jget(v, "startAt"), arena)) != NULL) return refusal;
  if ((refusal = fs_rq_cursor(fs_jget(v, "endAt"), arena)) != NULL) return refusal;
  if (counts_checked) return NULL;
  if ((refusal = fs_rq_int32(fs_jget(v, "offset"), "offset must be an int32")) != NULL) return refusal;
  return fs_rq_int32(fs_jget(v, "limit"), "limit must be an int32");
}

static const char *fs_rq_aggregation_query(const femu_json_val_t *v, femu_arena_t *arena, bool strict) {
  const femu_json_val_t *aggregations = fs_jget(v, "aggregations");
  const char *refusal = NULL;
  if (!fs_jnull(aggregations)) {
    if (aggregations->kind != FEMU_JSON_ARRAY) return "aggregations must be an array";
    for (size_t i = 0U; i < aggregations->u.array_val.count; i++) {
      const femu_json_val_t *a = &aggregations->u.array_val.items[i];
      const femu_json_val_t *count = fs_jget(a, "count");
      const femu_json_val_t *sum = fs_jget(a, "sum");
      const femu_json_val_t *avg = fs_jget(a, "avg");
      if (count != NULL) {
        /* `upTo`: a wrapper's `{"value": ...}` at any depth; an empty one is no cap. */
        const femu_json_val_t *up_to = fs_jget(count, "upTo");
        while (up_to != NULL && up_to->kind == FEMU_JSON_OBJECT) up_to = fs_jget(up_to, "value");
        int64_t n = 0;
        if (!fs_jnull(up_to) && up_to->kind != FEMU_JSON_INT64 &&
            !(up_to->kind == FEMU_JSON_STRING && fs_rust_parse_int(up_to->u.str_val, INT64_MIN, INT64_MAX, &n))) {
          return "count.upTo must be an int64";
        }
      } else if (sum != NULL) {
        refusal = fs_rq_field_reference(fs_jget(sum, "field"));
      } else if (avg != NULL) {
        refusal = fs_rq_field_reference(fs_jget(avg, "field"));
      }
      if (refusal != NULL) return refusal;
    }
  }
  const femu_json_val_t *query = fs_jget(v, "structuredQuery");
  return query != NULL ? fs_rq_structured_query(query, arena, strict, false) : NULL;
}

/* The reference's first refusal of a `:runQuery` (or `:runAggregationQuery`) body, or NULL when
 * its parser reads the body (`rest/mod.rs` run_query, run_aggregation_query). */
static const char *fs_rq_body(const femu_json_val_t *body, bool aggregation, bool strict, bool counts_checked, femu_arena_t *arena) {
  static const char *const kQueryKeys[] = {"structuredQuery", "transaction", "newTransaction",
                                           "readTime", "explainOptions", "requestOptions"};
  static const char *const kAggregationKeys[] = {"structuredAggregationQuery", "transaction", "newTransaction",
                                                 "readTime", "explainOptions", "requestOptions"};
  const char *const *keys = aggregation ? kAggregationKeys : kQueryKeys;
  if (body->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(body, keys, 6U)) return kFsPayloadInvalid;
  const femu_json_val_t *query = fs_jget(body, keys[0]);
  if (query == NULL) {
    return aggregation ? "Only structured aggregation queries are supported." : "only structured queries are supported";
  }
  return aggregation ? fs_rq_aggregation_query(query, arena, strict) : fs_rq_structured_query(query, arena, strict, counts_checked);
}

/* --- Production's JSON transcoder (`rest/transcode.rs` check_body), for the two query methods --- */

typedef enum {
  FS_TC_MESSAGE,
  FS_TC_ENUM,
  FS_TC_INT32,
  FS_TC_INT64,
  FS_TC_BOOL,
  FS_TC_DOUBLE,
  FS_TC_STR,
  FS_TC_BYTES,
  FS_TC_TIMESTAMP,
  FS_TC_WRAP_INT32, /* `google.protobuf.Int32Value` and the like, written as a bare scalar */
  FS_TC_WRAP_INT64,
  FS_TC_WRAP_DOUBLE,
  FS_TC_VALUE_MAP /* `map<string, Value>` */
} fs_tc_kind_t;

typedef struct fs_tc_schema fs_tc_schema_t;

typedef struct {
  const char *json;
  const char *proto;
  fs_tc_kind_t kind;
  const fs_tc_schema_t *message; /* FS_TC_MESSAGE */
  const fs_tc_enum_t *enumeration; /* FS_TC_ENUM */
  bool repeated;
  const char *oneof;
} fs_tc_field_t;

struct fs_tc_schema {
  const char *type_url;
  const fs_tc_field_t *fields;
  size_t count;
};

#define FS_TC_F(json, proto, kind) {json, proto, kind, NULL, NULL, false, NULL}
#define FS_TC_M(json, proto, schema) {json, proto, FS_TC_MESSAGE, &schema, NULL, false, NULL}
#define FS_TC_E(json, proto, e) {json, proto, FS_TC_ENUM, NULL, &e, false, NULL}
#define FS_TC_RM(json, proto, schema) {json, proto, FS_TC_MESSAGE, &schema, NULL, true, NULL}
#define FS_TC_OF(json, proto, kind, oneof) {json, proto, kind, NULL, NULL, false, oneof}
#define FS_TC_OM(json, proto, schema, oneof) {json, proto, FS_TC_MESSAGE, &schema, NULL, false, oneof}
#define FS_TC_SCHEMA(name, url, fields) \
  static const fs_tc_schema_t name = {url, fields, sizeof(fields) / sizeof(fields[0])}

static const fs_tc_schema_t kTcValue;
static const fs_tc_schema_t kTcFilter;

static const fs_tc_field_t kTcLatLngFields[] = {FS_TC_F("latitude", "latitude", FS_TC_DOUBLE),
                                                FS_TC_F("longitude", "longitude", FS_TC_DOUBLE)};
FS_TC_SCHEMA(kTcLatLng, "type.googleapis.com/google.type.LatLng", kTcLatLngFields);
static const fs_tc_field_t kTcArrayValueFields[] = {FS_TC_RM("values", "values", kTcValue)};
FS_TC_SCHEMA(kTcArrayValue, "type.googleapis.com/google.firestore.v1.ArrayValue", kTcArrayValueFields);
static const fs_tc_field_t kTcMapValueFields[] = {FS_TC_F("fields", "fields", FS_TC_VALUE_MAP)};
FS_TC_SCHEMA(kTcMapValue, "type.googleapis.com/google.firestore.v1.MapValue", kTcMapValueFields);
static const fs_tc_field_t kTcFunctionFields[] = {FS_TC_F("name", "name", FS_TC_STR),
                                                  FS_TC_RM("args", "args", kTcValue),
                                                  FS_TC_F("options", "options", FS_TC_VALUE_MAP)};
FS_TC_SCHEMA(kTcFunction, "type.googleapis.com/google.firestore.v1.Function", kTcFunctionFields);
static const fs_tc_field_t kTcStageFields[] = {FS_TC_F("name", "name", FS_TC_STR),
                                               FS_TC_RM("args", "args", kTcValue),
                                               FS_TC_F("options", "options", FS_TC_VALUE_MAP)};
FS_TC_SCHEMA(kTcStage, "type.googleapis.com/google.firestore.v1.Pipeline.Stage", kTcStageFields);
static const fs_tc_field_t kTcPipelineFields[] = {FS_TC_RM("stages", "stages", kTcStage)};
FS_TC_SCHEMA(kTcPipeline, "type.googleapis.com/google.firestore.v1.Pipeline", kTcPipelineFields);
static const fs_tc_field_t kTcValueFields[] = {
    {"nullValue", "null_value", FS_TC_ENUM, NULL, &kFsNullValue, false, "value_type"},
    FS_TC_OF("booleanValue", "boolean_value", FS_TC_BOOL, "value_type"),
    FS_TC_OF("integerValue", "integer_value", FS_TC_INT64, "value_type"),
    FS_TC_OF("doubleValue", "double_value", FS_TC_DOUBLE, "value_type"),
    FS_TC_OF("timestampValue", "timestamp_value", FS_TC_TIMESTAMP, "value_type"),
    FS_TC_OF("stringValue", "string_value", FS_TC_STR, "value_type"),
    FS_TC_OF("bytesValue", "bytes_value", FS_TC_BYTES, "value_type"),
    FS_TC_OF("referenceValue", "reference_value", FS_TC_STR, "value_type"),
    FS_TC_OM("geoPointValue", "geo_point_value", kTcLatLng, "value_type"),
    FS_TC_OM("arrayValue", "array_value", kTcArrayValue, "value_type"),
    FS_TC_OM("mapValue", "map_value", kTcMapValue, "value_type"),
    FS_TC_OF("fieldReferenceValue", "field_reference_value", FS_TC_STR, "value_type"),
    FS_TC_OF("variableReferenceValue", "variable_reference_value", FS_TC_STR, "value_type"),
    FS_TC_OM("functionValue", "function_value", kTcFunction, "value_type"),
    FS_TC_OM("pipelineValue", "pipeline_value", kTcPipeline, "value_type"),
};
static const fs_tc_schema_t kTcValue = {"type.googleapis.com/google.firestore.v1.Value", kTcValueFields,
                                        sizeof(kTcValueFields) / sizeof(kTcValueFields[0])};
static const fs_tc_field_t kTcFieldReferenceFields[] = {FS_TC_F("fieldPath", "field_path", FS_TC_STR)};
FS_TC_SCHEMA(kTcFieldReference, "type.googleapis.com/google.firestore.v1.StructuredQuery.FieldReference",
             kTcFieldReferenceFields);
static const fs_tc_field_t kTcProjectionFields[] = {FS_TC_RM("fields", "fields", kTcFieldReference)};
FS_TC_SCHEMA(kTcProjection, "type.googleapis.com/google.firestore.v1.StructuredQuery.Projection", kTcProjectionFields);
static const fs_tc_field_t kTcCollectionSelectorFields[] = {
    FS_TC_F("collectionId", "collection_id", FS_TC_STR), FS_TC_F("allDescendants", "all_descendants", FS_TC_BOOL)};
FS_TC_SCHEMA(kTcCollectionSelector, "type.googleapis.com/google.firestore.v1.StructuredQuery.CollectionSelector",
             kTcCollectionSelectorFields);
static const fs_tc_field_t kTcCompositeFilterFields[] = {FS_TC_E("op", "op", kFsCompositeOperator),
                                                         FS_TC_RM("filters", "filters", kTcFilter)};
FS_TC_SCHEMA(kTcCompositeFilter, "type.googleapis.com/google.firestore.v1.StructuredQuery.CompositeFilter",
             kTcCompositeFilterFields);
static const fs_tc_field_t kTcFieldFilterFields[] = {FS_TC_M("field", "field", kTcFieldReference),
                                                     FS_TC_E("op", "op", kFsFieldOperator),
                                                     FS_TC_M("value", "value", kTcValue)};
FS_TC_SCHEMA(kTcFieldFilter, "type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter",
             kTcFieldFilterFields);
static const fs_tc_field_t kTcUnaryFilterFields[] = {FS_TC_E("op", "op", kFsUnaryOperator),
                                                     FS_TC_OM("field", "field", kTcFieldReference, "operand_type")};
FS_TC_SCHEMA(kTcUnaryFilter, "type.googleapis.com/google.firestore.v1.StructuredQuery.UnaryFilter",
             kTcUnaryFilterFields);
static const fs_tc_field_t kTcFilterFields[] = {
    FS_TC_OM("compositeFilter", "composite_filter", kTcCompositeFilter, "filter_type"),
    FS_TC_OM("fieldFilter", "field_filter", kTcFieldFilter, "filter_type"),
    FS_TC_OM("unaryFilter", "unary_filter", kTcUnaryFilter, "filter_type"),
};
static const fs_tc_schema_t kTcFilter = {"type.googleapis.com/google.firestore.v1.StructuredQuery.Filter",
                                         kTcFilterFields, sizeof(kTcFilterFields) / sizeof(kTcFilterFields[0])};
static const fs_tc_field_t kTcOrderFields[] = {FS_TC_M("field", "field", kTcFieldReference),
                                               FS_TC_E("direction", "direction", kFsDirection)};
FS_TC_SCHEMA(kTcOrder, "type.googleapis.com/google.firestore.v1.StructuredQuery.Order", kTcOrderFields);
static const fs_tc_field_t kTcCursorFields[] = {FS_TC_RM("values", "values", kTcValue),
                                                FS_TC_F("before", "before", FS_TC_BOOL)};
FS_TC_SCHEMA(kTcCursor, "type.googleapis.com/google.firestore.v1.Cursor", kTcCursorFields);
static const fs_tc_field_t kTcFindNearestFields[] = {
    FS_TC_M("vectorField", "vector_field", kTcFieldReference),
    FS_TC_M("queryVector", "query_vector", kTcValue),
    FS_TC_E("distanceMeasure", "distance_measure", kFsDistanceMeasure),
    FS_TC_F("limit", "limit", FS_TC_WRAP_INT32),
    FS_TC_F("distanceResultField", "distance_result_field", FS_TC_STR),
    FS_TC_F("distanceThreshold", "distance_threshold", FS_TC_WRAP_DOUBLE),
};
FS_TC_SCHEMA(kTcFindNearest, "type.googleapis.com/google.firestore.v1.StructuredQuery.FindNearest",
             kTcFindNearestFields);
static const fs_tc_field_t kTcStructuredQueryFields[] = {
    FS_TC_M("select", "select", kTcProjection),
    FS_TC_RM("from", "from", kTcCollectionSelector),
    FS_TC_M("where", "where", kTcFilter),
    FS_TC_RM("orderBy", "order_by", kTcOrder),
    FS_TC_M("startAt", "start_at", kTcCursor),
    FS_TC_M("endAt", "end_at", kTcCursor),
    FS_TC_F("offset", "offset", FS_TC_INT32),
    FS_TC_F("limit", "limit", FS_TC_WRAP_INT32),
    FS_TC_M("findNearest", "find_nearest", kTcFindNearest),
};
FS_TC_SCHEMA(kTcStructuredQuery, "type.googleapis.com/google.firestore.v1.StructuredQuery", kTcStructuredQueryFields);
static const fs_tc_field_t kTcCountFields[] = {FS_TC_F("upTo", "up_to", FS_TC_WRAP_INT64)};
FS_TC_SCHEMA(kTcCount, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery.Aggregation.Count",
             kTcCountFields);
static const fs_tc_field_t kTcFieldAggregationFields[] = {FS_TC_M("field", "field", kTcFieldReference)};
FS_TC_SCHEMA(kTcSum, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery.Aggregation.Sum",
             kTcFieldAggregationFields);
FS_TC_SCHEMA(kTcAvg, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery.Aggregation.Avg",
             kTcFieldAggregationFields);
static const fs_tc_field_t kTcAggregationFields[] = {
    FS_TC_OM("count", "count", kTcCount, "operator"),
    FS_TC_OM("sum", "sum", kTcSum, "operator"),
    FS_TC_OM("avg", "avg", kTcAvg, "operator"),
    FS_TC_F("alias", "alias", FS_TC_STR),
};
FS_TC_SCHEMA(kTcAggregation, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery.Aggregation",
             kTcAggregationFields);
static const fs_tc_field_t kTcStructuredAggregationQueryFields[] = {
    FS_TC_OM("structuredQuery", "structured_query", kTcStructuredQuery, "query_type"),
    FS_TC_RM("aggregations", "aggregations", kTcAggregation),
};
FS_TC_SCHEMA(kTcStructuredAggregationQuery, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery",
             kTcStructuredAggregationQueryFields);
static const fs_tc_field_t kTcExplainOptionsFields[] = {FS_TC_F("analyze", "analyze", FS_TC_BOOL)};
FS_TC_SCHEMA(kTcExplainOptions, "type.googleapis.com/google.firestore.v1.ExplainOptions", kTcExplainOptionsFields);
static const fs_tc_field_t kTcReadOnlyFields[] = {
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector")};
FS_TC_SCHEMA(kTcReadOnly, "type.googleapis.com/google.firestore.v1.TransactionOptions.ReadOnly", kTcReadOnlyFields);
static const fs_tc_field_t kTcReadWriteFields[] = {FS_TC_F("retryTransaction", "retry_transaction", FS_TC_BYTES)};
FS_TC_SCHEMA(kTcReadWrite, "type.googleapis.com/google.firestore.v1.TransactionOptions.ReadWrite", kTcReadWriteFields);
static const fs_tc_field_t kTcTransactionOptionsFields[] = {FS_TC_OM("readOnly", "read_only", kTcReadOnly, "mode"),
                                                            FS_TC_OM("readWrite", "read_write", kTcReadWrite, "mode")};
FS_TC_SCHEMA(kTcTransactionOptions, "type.googleapis.com/google.firestore.v1.TransactionOptions",
             kTcTransactionOptionsFields);
static const fs_tc_field_t kTcRequestOptionsFields[] = {
    {"requestTags", "request_tags", FS_TC_STR, NULL, NULL, true, NULL}};
FS_TC_SCHEMA(kTcRequestOptions, "type.googleapis.com/google.firestore.v1.RequestOptions", kTcRequestOptionsFields);
static const fs_tc_field_t kTcStructuredPipelineFields[] = {
    FS_TC_M("pipeline", "pipeline", kTcPipeline),
    FS_TC_F("options", "options", FS_TC_VALUE_MAP)};
FS_TC_SCHEMA(kTcStructuredPipeline, "type.googleapis.com/google.firestore.v1.StructuredPipeline", kTcStructuredPipelineFields);
static const fs_tc_field_t kTcExecutePipelineFields[] = {
    FS_TC_F("database", "database", FS_TC_STR),
    FS_TC_OM("structuredPipeline", "structured_pipeline", kTcStructuredPipeline, "pipeline_type"),
    FS_TC_OF("transaction", "transaction", FS_TC_BYTES, "consistency_selector"),
    FS_TC_OM("newTransaction", "new_transaction", kTcTransactionOptions, "consistency_selector"),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_F("autoCommitTransaction", "auto_commit_transaction", FS_TC_BOOL),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions)};
FS_TC_SCHEMA(kTcExecutePipeline, "type.googleapis.com/google.firestore.v1.ExecutePipelineRequest", kTcExecutePipelineFields);
static const fs_tc_field_t kTcRunQueryFields[] = {
    FS_TC_F("parent", "parent", FS_TC_STR),
    FS_TC_OM("structuredQuery", "structured_query", kTcStructuredQuery, "query_type"),
    FS_TC_OF("transaction", "transaction", FS_TC_BYTES, "consistency_selector"),
    FS_TC_OM("newTransaction", "new_transaction", kTcTransactionOptions, "consistency_selector"),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_M("explainOptions", "explain_options", kTcExplainOptions),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions),
};
FS_TC_SCHEMA(kTcRunQuery, "type.googleapis.com/google.firestore.v1.RunQueryRequest", kTcRunQueryFields);
static const fs_tc_field_t kTcRunAggregationQueryFields[] = {
    FS_TC_F("parent", "parent", FS_TC_STR),
    FS_TC_OM("structuredAggregationQuery", "structured_aggregation_query", kTcStructuredAggregationQuery, "query_type"),
    FS_TC_OF("transaction", "transaction", FS_TC_BYTES, "consistency_selector"),
    FS_TC_OM("newTransaction", "new_transaction", kTcTransactionOptions, "consistency_selector"),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_M("explainOptions", "explain_options", kTcExplainOptions),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions),
};
FS_TC_SCHEMA(kTcRunAggregationQuery, "type.googleapis.com/google.firestore.v1.RunAggregationQueryRequest",
             kTcRunAggregationQueryFields);
static const fs_tc_field_t kTcPartitionQueryFields[] = {
    FS_TC_F("parent", "parent", FS_TC_STR),
    FS_TC_OM("structuredQuery", "structured_query", kTcStructuredQuery, "query_type"),
    FS_TC_F("partitionCount", "partition_count", FS_TC_INT64),
    FS_TC_F("pageToken", "page_token", FS_TC_STR),
    FS_TC_F("pageSize", "page_size", FS_TC_INT32),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions),
};
FS_TC_SCHEMA(kTcPartitionQuery, "type.googleapis.com/google.firestore.v1.PartitionQueryRequest", kTcPartitionQueryFields);
static const fs_tc_field_t kTcListCollectionIdsFields[] = {
    FS_TC_F("parent", "parent", FS_TC_STR),
    FS_TC_F("pageSize", "page_size", FS_TC_INT32),
    FS_TC_F("pageToken", "page_token", FS_TC_STR),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions),
};
FS_TC_SCHEMA(kTcListCollectionIds, "type.googleapis.com/google.firestore.v1.ListCollectionIdsRequest",
             kTcListCollectionIdsFields);
#undef FS_TC_F
#undef FS_TC_M
#undef FS_TC_E
#undef FS_TC_RM
#undef FS_TC_OF
#undef FS_TC_OM
#undef FS_TC_SCHEMA

/* The most violations one refusal lists, and the most bytes of a value, key or path one
 * violation echoes (a longer one ends in `...`), as in the reference. */
#define FS_TC_MAX_VIOLATIONS 16U
#define FS_TC_MAX_ECHO 1024U
/* JSON nesting is at most 64 deep; a level adds at most a field, an index and a wrapper's `value`. */
#define FS_TC_MAX_PATH 256U

typedef struct {
  const char *field; /* NULL: an index (or a map entry when `entry`) */
  size_t index;
  bool entry;
} fs_tc_segment_t;

typedef struct {
  femu_arena_t *arena;
  fs_tc_segment_t path[FS_TC_MAX_PATH];
  size_t depth;
  femu_slice_t fields[FS_TC_MAX_VIOLATIONS];
  femu_slice_t descriptions[FS_TC_MAX_VIOLATIONS];
  size_t count;
  bool oom;
} fs_tc_checker_t;

/* Appends `text` within the echo bound: past it, the text is cut at a character boundary and
 * ends in `...`, and nothing more is written (`transcode.rs` Bounded). */
typedef struct {
  svc_buf_t b;
  size_t start;
  bool cut;
} fs_tc_bounded_t;

static void fs_tc_bounded_put(fs_tc_bounded_t *w, const uint8_t *text, size_t len) {
  if (w->cut) return;
  size_t used = w->b.len - w->start;
  // tmt:ignore[comparison-boundary,integer-threshold] used never exceeds 1024, and at 1024 the room is 0 either way
  size_t room = used < FS_TC_MAX_ECHO ? FS_TC_MAX_ECHO - used : 0U;
  if (len <= room) {
    (void)sbuf_put(&w->b, text, len);
    return;
  }
  size_t end = room;
  while (end > 0U && (text[end] & 0xC0U) == 0x80U) end--;
  (void)sbuf_put(&w->b, text, end);
  (void)sbuf_puts(&w->b, "...");
  w->cut = true;
}

static void fs_tc_bounded_puts(fs_tc_bounded_t *w, const char *text) {
  fs_tc_bounded_put(w, (const uint8_t *)text, strlen(text));
}

/* Compact JSON of `v` as serde_json writes it (members in key order), within the echo bound. */
static void fs_tc_echo_json(fs_tc_bounded_t *w, const femu_json_val_t *v) {
  if (w->cut) return;
  switch (v->kind) {
    case FEMU_JSON_NULL: fs_tc_bounded_puts(w, "null"); return;
    case FEMU_JSON_BOOL: fs_tc_bounded_puts(w, v->u.bool_val ? "true" : "false"); return;
    case FEMU_JSON_INT64: {
      char n[24];
      (void)snprintf(n, sizeof(n), "%lld", (long long)v->u.int64_val);
      fs_tc_bounded_puts(w, n);
      return;
    }
    case FEMU_JSON_DOUBLE: {
      char n[FEMU_JSON_F64_MAX_BYTES];
      (void)femu_json_format_f64(v->u.double_val, n);
      fs_tc_bounded_puts(w, n);
      return;
    }
    case FEMU_JSON_STRING: {
      svc_buf_t s;
      sbuf_init(&s, w->b.arena, v->u.str_val.len + 8U);
      (void)sbuf_put_json_str(&s, v->u.str_val);
      if (s.oom) w->b.oom = true;
      else fs_tc_bounded_put(w, s.buf, s.len);
      sbuf_free(&s);
      return;
    }
    case FEMU_JSON_ARRAY:
      fs_tc_bounded_puts(w, "[");
      for (size_t i = 0U; i < v->u.array_val.count && !w->cut; i++) {
        if (i > 0U) fs_tc_bounded_puts(w, ",");
        fs_tc_echo_json(w, &v->u.array_val.items[i]);
      }
      fs_tc_bounded_puts(w, "]");
      return;
    case FEMU_JSON_OBJECT:
      fs_tc_bounded_puts(w, "{");
      for (size_t i = 0U; i < v->u.object_val.count && !w->cut; i++) {
        if (i > 0U) fs_tc_bounded_puts(w, ",");
        femu_json_val_t key;
        memset(&key, 0, sizeof(key));
        key.kind = FEMU_JSON_STRING;
        key.u.str_val = v->u.object_val.members[i].key;
        fs_tc_echo_json(w, &key);
        fs_tc_bounded_puts(w, ":");
        fs_tc_echo_json(w, v->u.object_val.members[i].value);
      }
      fs_tc_bounded_puts(w, "}");
      return;
    default: return;
  }
}

/* The path of the member being checked (`structured_query.where.filters[1]`), within the bound. */
static void fs_tc_put_path(const fs_tc_checker_t *c, fs_tc_bounded_t *w) {
  for (size_t i = 0U; i < c->depth && !w->cut; i++) {
    const fs_tc_segment_t *s = &c->path[i];
    if (s->field != NULL) {
      if (w->b.len > w->start) fs_tc_bounded_puts(w, ".");
      fs_tc_bounded_puts(w, s->field);
    } else {
      char idx[40];
      (void)snprintf(idx, sizeof(idx), s->entry ? "[%zu].value" : "[%zu]", s->index);
      fs_tc_bounded_puts(w, idx);
    }
  }
}

static bool fs_tc_full(const fs_tc_checker_t *c) {
  return c->count >= FS_TC_MAX_VIOLATIONS;
}

static void fs_tc_bounded_init(fs_tc_bounded_t *w, femu_arena_t *arena) {
  sbuf_init(&w->b, arena, 64U);
  w->start = 0U;
  w->cut = false;
}

/* Records a violation at the current path. `kind` selects its text:
 * 0 `Invalid value at '<path>' (<type>), <value>`, 1 an unknown member `key`, 2 a second member
 * `key` of `oneof`, 3 a refused timestamp of member `json` (`problem`). */
typedef struct {
  int kind;
  const char *type_name;
  const femu_json_val_t *value;
  femu_slice_t key;
  const char *oneof;
  const char *json;
  const char *problem;
} fs_tc_violation_t;

static void fs_tc_refuse(fs_tc_checker_t *c, const fs_tc_violation_t *v) {
  if (fs_tc_full(c) || c->oom) return;
  fs_tc_bounded_t path;
  fs_tc_bounded_init(&path, c->arena);
  fs_tc_put_path(c, &path);
  femu_slice_t path_sl;
  if (path.b.oom || !sbuf_finish_arena(&path.b, &path_sl)) {
    c->oom = true;
    return;
  }
  svc_buf_t d;
  sbuf_init(&d, c->arena, 128U);
  if (v->kind == 0 || v->kind == 3) {
    (void)sbuf_puts(&d, "Invalid value at '");
    (void)sbuf_put(&d, path_sl.ptr, path_sl.len);
    (void)sbuf_puts(&d, "' (");
    (void)sbuf_puts(&d, v->type_name);
    (void)sbuf_puts(&d, "), ");
    if (v->kind == 3) {
      (void)sbuf_puts(&d, "Field '");
      (void)sbuf_puts(&d, v->json);
      (void)sbuf_puts(&d, "', ");
      (void)sbuf_puts(&d, v->problem);
    } else {
      fs_tc_bounded_t echo;
      fs_tc_bounded_init(&echo, c->arena);
      fs_tc_echo_json(&echo, v->value);
      if (echo.b.oom) d.oom = true;
      else (void)sbuf_put(&d, echo.b.buf, echo.b.len);
      sbuf_free(&echo.b);
    }
  } else {
    fs_tc_bounded_t echo;
    fs_tc_bounded_init(&echo, c->arena);
    fs_tc_bounded_put(&echo, v->key.ptr, v->key.len);
    if (v->kind == 1) {
      (void)sbuf_puts(&d, "Invalid JSON payload received. Unknown name \"");
      (void)sbuf_put(&d, echo.b.buf, echo.b.len);
      (void)sbuf_put_byte(&d, '"');
    } else {
      (void)sbuf_puts(&d, "Invalid value");
    }
    if (path_sl.len > 0U) {
      (void)sbuf_puts(&d, " at '");
      (void)sbuf_put(&d, path_sl.ptr, path_sl.len);
      (void)sbuf_put_byte(&d, '\'');
    }
    if (v->kind == 1) {
      (void)sbuf_puts(&d, ": Cannot find field.");
    } else {
      (void)sbuf_puts(&d, " (oneof), oneof field '");
      (void)sbuf_puts(&d, v->oneof);
      (void)sbuf_puts(&d, "' is already set. Cannot set '");
      (void)sbuf_put(&d, echo.b.buf, echo.b.len);
      (void)sbuf_put_byte(&d, '\'');
    }
    if (echo.b.oom) d.oom = true;
    sbuf_free(&echo.b);
  }
  femu_slice_t desc;
  if (d.oom || !sbuf_finish_arena(&d, &desc)) {
    c->oom = true;
    return;
  }
  c->fields[c->count] = path_sl;
  c->descriptions[c->count] = desc;
  c->count++;
}

static const char *fs_tc_kind_name(const fs_tc_field_t *f) {
  switch (f->kind) {
    case FS_TC_INT32:
    case FS_TC_WRAP_INT32: return "TYPE_INT32";
    case FS_TC_INT64:
    case FS_TC_WRAP_INT64: return "TYPE_INT64";
    case FS_TC_DOUBLE:
    case FS_TC_WRAP_DOUBLE: return "TYPE_DOUBLE";
    case FS_TC_BOOL: return "TYPE_BOOL";
    case FS_TC_STR: return "TYPE_STRING";
    case FS_TC_BYTES: return "TYPE_BYTES";
    case FS_TC_ENUM: return f->enumeration->type_url;
    case FS_TC_TIMESTAMP: return "type.googleapis.com/google.protobuf.Timestamp";
    case FS_TC_MESSAGE: return f->message->type_url;
    case FS_TC_VALUE_MAP: return "type.googleapis.com/google.firestore.v1.MapValue.FieldsEntry";
    default: return "";
  }
}

static void fs_tc_refuse_value(fs_tc_checker_t *c, const fs_tc_field_t *f, const femu_json_val_t *value) {
  fs_tc_violation_t v;
  memset(&v, 0, sizeof(v));
  v.kind = 0;
  v.type_name = fs_tc_kind_name(f);
  v.value = value;
  fs_tc_refuse(c, &v);
}

static bool fs_tc_push(fs_tc_checker_t *c, const char *field, size_t index, bool entry) {
  if (c->depth >= FS_TC_MAX_PATH) {
    c->oom = true; /* deeper than the JSON parser lets a body be */
    return false;
  }
  c->path[c->depth].field = field;
  c->path[c->depth].index = index;
  c->path[c->depth].entry = entry;
  c->depth++;
  return true;
}

/* An integer from a JSON number (a double with no fraction counts) or a decimal string. */
static bool fs_tc_integer(const femu_json_val_t *v, int64_t min, int64_t max, int64_t *out) {
  int64_t n = 0;
  if (v->kind == FEMU_JSON_INT64) {
    n = v->u.int64_val;
  } else if (v->kind == FEMU_JSON_DOUBLE) {
    double d = v->u.double_val;
    if (d != floor(d) || fabs(d) >= 9.0e18) return false;
    n = (int64_t)d;
  } else if (v->kind == FEMU_JSON_STRING) {
    if (!fs_rust_parse_int(v->u.str_val, INT64_MIN, INT64_MAX, &n)) return false;
  } else {
    return false;
  }
  if (n < min || n > max) return false;
  if (out != NULL) *out = n;
  return true;
}

/* Whether the transcoder takes `v` for a scalar or enum member (`transcode.rs` check_scalar). */
static bool fs_tc_scalar_ok(const fs_tc_field_t *f, const femu_json_val_t *v) {
  switch (f->kind) {
    case FS_TC_ENUM:
      if (v->kind == FEMU_JSON_NULL || v->kind == FEMU_JSON_INT64) return true;
      if (v->kind != FEMU_JSON_STRING) return false;
      return fs_tc_folded_name(f->enumeration, v->u.str_val) != NULL;
    case FS_TC_INT32: return fs_tc_integer(v, INT32_MIN, INT32_MAX, NULL);
    case FS_TC_INT64: return fs_tc_integer(v, INT64_MIN, INT64_MAX, NULL);
    case FS_TC_BOOL:
      return v->kind == FEMU_JSON_BOOL ||
             (v->kind == FEMU_JSON_STRING &&
              (femu_slice_eq(v->u.str_val, femu_slice_from_cstr("true")) ||
               femu_slice_eq(v->u.str_val, femu_slice_from_cstr("false"))));
    case FS_TC_DOUBLE: {
      if (v->kind == FEMU_JSON_INT64 || v->kind == FEMU_JSON_DOUBLE) return true;
      if (v->kind != FEMU_JSON_STRING) return false;
      femu_slice_t s = v->u.str_val;
      if (femu_slice_eq(s, femu_slice_from_cstr("NaN")) || femu_slice_eq(s, femu_slice_from_cstr("Infinity")) ||
          femu_slice_eq(s, femu_slice_from_cstr("-Infinity"))) {
        return true;
      }
      double d = 0.0;
      return fs_parse_double_text(s, &d) && isfinite(d);
    }
    case FS_TC_STR:
    case FS_TC_BYTES: return v->kind == FEMU_JSON_STRING;
    default: return false;
  }
}

/* Why the transcoder refuses an RFC 3339 timestamp, if it does (`transcode.rs` timestamp_problem). */
static const char *fs_tc_timestamp_problem(femu_slice_t text) {
  const uint8_t *b = text.ptr;
  size_t n = text.len;
  // tmt:ignore[comparison-boundary] n >= 0 only reads the byte before an empty text, which is not checked further
  bool offset_ok = (n > 0U && b[n - 1U] == 'Z') || (n > 6U && (b[n - 6U] == '+' || b[n - 6U] == '-') && b[n - 3U] == ':');
  if (!offset_ok) {
    return "Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset.";
  }
  size_t year_len = 0U;
  while (year_len < n && b[year_len] != '-') year_len++;
  bool year_zero = false;
  {
    size_t i = 0U;
    // tmt:ignore[comparison-boundary,integer-threshold] a leading '+' makes year_len at least 1, and a lone '+' year is no digit either way
    if (year_len > 0U && b[0] == '+') i = 1U;
    bool digits = i < year_len;
    bool all_zero = true;
    for (size_t j = i; j < year_len; j++) {
      // tmt:ignore[comparison-boundary,integer-threshold] the year counts only when every byte is '0', which is a digit whatever the bounds
      if (b[j] < '0' || b[j] > '9') digits = false;
      if (b[j] != '0') all_zero = false;
    }
    year_zero = digits && all_zero;
  }
  size_t fraction = 0U;
  // tmt:ignore[comparison-boundary,comparison-margin] the text ends in 'Z' or an offset, so its last byte is never the '.'; one more only reads past it
  for (size_t i = 0U; i < n; i++) {
    if (b[i] == '.') {
      for (size_t j = i + 1U; j < n && b[j] >= '0' && b[j] <= '9'; j++) fraction++;
      break;
    }
  }
  if (year_len > 4U || year_zero || fraction > 9U) return "Timestamp value exceeds limits";
  return NULL;
}

static void fs_tc_message(fs_tc_checker_t *c, const fs_tc_schema_t *schema, const femu_json_val_t *object);

static void fs_tc_kind(fs_tc_checker_t *c, const fs_tc_field_t *f, const femu_json_val_t *v) {
  switch (f->kind) {
    case FS_TC_MESSAGE:
      if (v->kind == FEMU_JSON_OBJECT) {
        fs_tc_message(c, f->message, v);
        return;
      }
      break;
    case FS_TC_VALUE_MAP:
      if (v->kind == FEMU_JSON_OBJECT) {
        for (size_t i = 0U; i < v->u.object_val.count && !fs_tc_full(c) && !c->oom; i++) {
          const femu_json_val_t *entry = v->u.object_val.members[i].value;
          if (entry->kind != FEMU_JSON_OBJECT) continue;
          if (!fs_tc_push(c, NULL, i, true)) return;
          fs_tc_message(c, &kTcValue, entry);
          c->depth--;
        }
        return;
      }
      break;
    case FS_TC_WRAP_INT32:
    case FS_TC_WRAP_INT64:
    case FS_TC_WRAP_DOUBLE: {
      /* A wrapper may also be spelled as its message, `{"value": ...}`. */
      if (v->kind == FEMU_JSON_OBJECT && v->u.object_val.count == 1U &&
          femu_slice_eq(v->u.object_val.members[0].key, femu_slice_from_cstr("value"))) {
        fs_tc_kind(c, f, v->u.object_val.members[0].value);
        return;
      }
      fs_tc_field_t inner = *f;
      inner.kind = f->kind == FS_TC_WRAP_INT32 ? FS_TC_INT32 : f->kind == FS_TC_WRAP_INT64 ? FS_TC_INT64 : FS_TC_DOUBLE;
      if (!fs_tc_push(c, "value", 0U, false)) return;
      fs_tc_kind(c, &inner, v);
      c->depth--;
      return;
    }
    case FS_TC_TIMESTAMP:
      if (v->kind == FEMU_JSON_STRING) {
        const char *problem = fs_tc_timestamp_problem(v->u.str_val);
        if (problem != NULL) {
          fs_tc_violation_t t;
          memset(&t, 0, sizeof(t));
          t.kind = 3;
          t.type_name = "type.googleapis.com/google.protobuf.Timestamp";
          t.json = f->json;
          t.problem = problem;
          fs_tc_refuse(c, &t);
        }
        return;
      }
      break;
    default:
      if (fs_tc_scalar_ok(f, v)) return;
      break;
  }
  fs_tc_refuse_value(c, f, v);
}

static void fs_tc_message(fs_tc_checker_t *c, const fs_tc_schema_t *schema, const femu_json_val_t *object) {
  const char *oneofs[4];
  size_t oneof_count = 0U;
  for (size_t i = 0U; i < object->u.object_val.count; i++) {
    if (fs_tc_full(c) || c->oom) break;
    femu_slice_t key = object->u.object_val.members[i].key;
    const femu_json_val_t *value = object->u.object_val.members[i].value;
    const fs_tc_field_t *f = NULL;
    for (size_t k = 0U; k < schema->count && f == NULL; k++) {
      if (femu_slice_eq(key, femu_slice_from_cstr(schema->fields[k].json)) ||
          femu_slice_eq(key, femu_slice_from_cstr(schema->fields[k].proto))) {
        f = &schema->fields[k];
      }
    }
    if (f == NULL) {
      fs_tc_violation_t u;
      memset(&u, 0, sizeof(u));
      u.kind = 1;
      u.key = key;
      fs_tc_refuse(c, &u);
      continue;
    }
    /* proto3 JSON: null is the default value, except for `NullValue`, whose only value it is. */
    if (value->kind == FEMU_JSON_NULL && !(f->kind == FS_TC_ENUM && f->enumeration == &kFsNullValue)) continue;
    if (f->oneof != NULL) {
      bool seen = false;
      for (size_t k = 0U; k < oneof_count; k++) seen = seen || strcmp(oneofs[k], f->oneof) == 0;
      if (seen) {
        fs_tc_violation_t o;
        memset(&o, 0, sizeof(o));
        o.kind = 2;
        o.key = key;
        o.oneof = f->oneof;
        fs_tc_refuse(c, &o);
        continue;
      }
      if (oneof_count < sizeof(oneofs) / sizeof(oneofs[0])) oneofs[oneof_count++] = f->oneof;
    }
    if (!fs_tc_push(c, f->proto, 0U, false)) return;
    if (!f->repeated) {
      fs_tc_kind(c, f, value);
    } else if (value->kind == FEMU_JSON_ARRAY) {
      for (size_t k = 0U; k < value->u.array_val.count && !fs_tc_full(c) && !c->oom; k++) {
        if (!fs_tc_push(c, NULL, k, false)) return;
        fs_tc_kind(c, f, &value->u.array_val.items[k]);
        c->depth--;
      }
    } else {
      fs_tc_refuse_value(c, f, value);
    }
    c->depth--;
  }
}

static void fs_tc_root(fs_tc_checker_t *c, const fs_tc_schema_t *schema, const femu_json_val_t *body) {
  if (body->kind == FEMU_JSON_OBJECT) {
    fs_tc_message(c, schema, body);
  } else {
    c->descriptions[0] = femu_slice_from_cstr("Invalid JSON payload received. Unknown name \"\": Root element must be a message.");
    c->count = 1U;
  }
}

static bool fs_tc_descriptions(const fs_tc_checker_t *c, femu_slice_t *message) {
  svc_buf_t m;
  sbuf_init(&m, c->arena, 256U);
  for (size_t i = 0U; i < c->count; i++) {
    if (i > 0U) (void)sbuf_put_byte(&m, '\n');
    (void)sbuf_put(&m, c->descriptions[i].ptr, c->descriptions[i].len);
  }
  return sbuf_finish_arena(&m, message);
}

/* Production's `BadRequest` with all reported transcoder violations. Returns false when the body passes. */
static bool fs_reply_schema_refusal(const femu_json_val_t *body,
                                    const fs_tc_schema_t *schema,
                                    bool streaming,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_ct,
                                    femu_slice_t *out_body) {
  fs_tc_checker_t *c = (fs_tc_checker_t *)femu_arena_alloc(arena, sizeof(fs_tc_checker_t));
  if (c == NULL) {
    if (streaming) (void)reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    else (void)reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    return true;
  }
  memset(c, 0, sizeof(*c));
  c->arena = arena;
  fs_tc_root(c, schema, body);
  if (c->oom) {
    if (streaming) (void)reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    else (void)reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    return true;
  }
  if (c->count == 0U) return false;
  svc_buf_t b;
  sbuf_init(&b, arena, 512U);
  if (streaming) (void)sbuf_put_byte(&b, '[');
  (void)sbuf_puts(&b, "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":");
  femu_slice_t message;
  if (!fs_tc_descriptions(c, &message)) b.oom = true;
  else (void)sbuf_put_json_str(&b, message);
  (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[");
  for (size_t i = 0U; i < c->count; i++) {
    if (i > 0U) (void)sbuf_put_byte(&b, ',');
    (void)sbuf_puts(&b, "{\"description\":");
    (void)sbuf_put_json_str(&b, c->descriptions[i]);
    if (c->fields[i].len > 0U) {
      (void)sbuf_puts(&b, ",\"field\":");
      (void)sbuf_put_json_str(&b, c->fields[i]);
    }
    (void)sbuf_put_byte(&b, '}');
  }
  (void)sbuf_puts(&b, "]}]}}");
  if (streaming) (void)sbuf_put_byte(&b, ']');
  if (!sbuf_finish_arena(&b, out_body)) {
    if (streaming) (void)reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    else (void)reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    return true;
  }
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_ct = "application/json";
  return true;
}

static bool fs_reply_transcoder_refusal(const femu_json_val_t *body,
                                        bool aggregation,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_ct,
                                        femu_slice_t *out_body) {
  return fs_reply_schema_refusal(body, aggregation ? &kTcRunAggregationQuery : &kTcRunQuery,
                                 true, arena, out_status, out_reason, out_ct, out_body);
}

static bool fs_reply_collection_ids_transcoder_refusal(const femu_json_val_t *body,
                                                       femu_arena_t *arena,
                                                       uint16_t *out_status,
                                                       const char **out_reason,
                                                       const char **out_ct,
                                                       femu_slice_t *out_body) {
  return fs_reply_schema_refusal(body, &kTcListCollectionIds, false, arena, out_status, out_reason, out_ct, out_body);
}

/* The JSON parser bounds the nesting of composite filters. */
static bool fs_rq_has_unary(const femu_json_val_t *where) {
  if (fs_jget(where, "unaryFilter") || fs_jget(where, "unary_filter")) return true;
  const femu_json_val_t *filters = fs_jget(fs_jget(where, "compositeFilter"), "filters");
  if (filters && filters->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0U; i < filters->u.array_val.count; i++) {
      if (fs_rq_has_unary(&filters->u.array_val.items[i])) return true;
    }
  }
  return false;
}

/* Answers a `:runQuery` / `:runAggregationQuery` body the reference's parser refuses, in its
 * words (`rest/mod.rs` query_parse_status); false when the parser reads it. */
static bool fs_reply_query_parse_refusal(const femu_json_val_t *body,
                                         bool production,
                                         bool aggregation,
                                         bool counts_checked,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_ct,
                                         femu_slice_t *out_body) {
  /* `explainOptions` other than `{"analyze": <bool>}` is the transcoder's refusal, before any other check. */
  const femu_json_val_t *eo = body->kind == FEMU_JSON_OBJECT ? fs_jget(body, "explainOptions") : NULL;
  if (eo != NULL && eo->kind != FEMU_JSON_NULL &&
      fs_reply_transcoder_refusal(body, aggregation, arena, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  const femu_json_val_t *query = fs_jget(body, aggregation ? "structuredAggregationQuery" : "structuredQuery");
  const femu_json_val_t *structured = aggregation ? fs_jget(query, "structuredQuery") : query;
  if (production && ((!fs_jnull(query) && query->kind != FEMU_JSON_OBJECT) || fs_rq_has_unary(fs_jget(structured, "where"))) &&
      fs_reply_transcoder_refusal(body, aggregation, arena, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  const char *refusal = fs_rq_body(body, aggregation, production, counts_checked, arena);
  if (refusal == NULL) return false;
  if (refusal == kFsQueryJsonRefused) {
    if (production && fs_reply_transcoder_refusal(body, aggregation, arena, out_status, out_reason, out_ct, out_body)) return true;
    refusal = s_fs_map_detail;
  }
  if (refusal == kFsQueryOom) {
    return reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  if (refusal == kFsQueryValueRefused) {
    return reply_svc_err_stream(NULL, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_ct, out_body);
  }
  if (refusal == kFsUnknownFieldOperator &&
      fs_reply_transcoder_refusal(body, aggregation, arena, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  femu_slice_t inner;
  (void)reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", refusal, out_status, out_reason, out_ct, &inner);
  svc_buf_t b;
  sbuf_init(&b, arena, inner.len + 2U);
  (void)sbuf_put_byte(&b, '[');
  (void)sbuf_put(&b, inner.ptr, inner.len);
  (void)sbuf_put_byte(&b, ']');
  if (!sbuf_finish_arena(&b, out_body)) {
    return reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  return true;
}

/* The strict ProtoJSON offset is scalar. Limit permits unwrapping a single value field at every level. */
static bool fs_rest_query_counts(const femu_json_val_t *query, fs_rest_query_counts_t *out) {
  const femu_json_val_t *offset = fs_jget(query, "offset");
  const femu_json_val_t *limit = fs_jget(query, "limit");
  *out = (fs_rest_query_counts_t){0};
  if (!fs_jnull(offset) && !fs_tc_integer(offset, INT32_MIN, INT32_MAX, &out->offset)) return false;
  out->has_limit = !fs_jnull(limit);
  if (!out->has_limit) return true;
  while (limit->kind == FEMU_JSON_OBJECT && limit->u.object_val.count == 1U &&
         femu_slice_eq(limit->u.object_val.members[0].key, femu_slice_from_cstr("value"))) {
    limit = limit->u.object_val.members[0].value;
  }
  return fs_tc_integer(limit, INT32_MIN, INT32_MAX, &out->limit);
}

static bool fs_partition_schema_refusal(const femu_json_val_t *body,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body) {
  return fs_reply_schema_refusal(body, &kTcPartitionQuery, false, arena, out_status, out_reason, out_content_type, out_body);
}

/* Only the strict decoder normalizes counts. The emulator consults the schema for unknown field operators. */
static bool fs_partition_parse_refusal(const femu_json_val_t *body,
                                       const femu_json_val_t *query,
                                       fs_rest_query_counts_t *counts,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  bool strict = counts != NULL;
  if (strict && !fs_rest_query_counts(query, counts)) FS_PARTITION_REFUSE(kFsPayloadInvalid);
  const char *refusal = fs_rq_structured_query(query, arena, strict, strict);
  if (!refusal) return false;
  if (refusal == kFsUnknownFieldOperator && !strict &&
      fs_partition_schema_refusal(body, arena, out_status, out_reason, out_content_type, out_body)) return true;
  if (refusal == kFsQueryOom)
    return reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  if (refusal == kFsQueryJsonRefused) refusal = s_fs_map_detail;
  FS_PARTITION_REFUSE(refusal);
}

#undef FS_PARTITION_REFUSE

/* The Rust frontend quotes a byte window as lossy UTF-8. Encode the resulting
 * message as a slice so JSON escaping also sees embedded NUL bytes. */
static void fs_reply_missing_json_colon(femu_arena_t *arena, femu_slice_t body, size_t at,
                                       uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  size_t begin = femu_fs_json_caret_start(at);
  size_t end = femu_fs_json_caret_end(at, body.len);
  static const char kIndent[] = "                    ";
  _Static_assert(sizeof(kIndent) - 1U == FEMU_FS_JSON_CARET_CONTEXT, "caret indentation covers its window");
  svc_buf_t message;
  sbuf_init(&message, arena, 256U);
  (void)sbuf_puts(&message, "Invalid JSON payload received. Expected : between key:value pair.\n");
  for (size_t i = begin; i < end;) {
    size_t width = femu_utf8_step(body.ptr, end, i);
    if (width != 0U) {
      (void)sbuf_put(&message, body.ptr + i, width);
      i += width;
    } else {
      (void)sbuf_puts(&message, "\xef\xbf\xbd");
      i += femu_fs_json_invalid_utf8_prefix(body.ptr, end, i);
    }
  }
  (void)sbuf_put_byte(&message, '\n');
  (void)sbuf_put(&message, kIndent, at - begin);
  (void)sbuf_put_byte(&message, '^');

  bool encoded = false;
  if (!message.oom) {
    svc_buf_t response;
    sbuf_init(&response, arena, 256U);
    (void)sbuf_puts(&response, "[{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":");
    (void)sbuf_put_json_str(&response, femu_slice_from_bytes(message.buf, message.len));
    (void)sbuf_puts(&response, "}}]");
    encoded = sbuf_finish_arena(&response, out);
  }
  sbuf_free(&message);
  if (!encoded) {
    (void)reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
    return;
  }
  *status = 400U;
  *reason = "Bad Request";
  *ct = "application/json";
}

/* Decode a REST RunQuery request without looking up snapshots or transactions.
 * False means the response already contains the request error. */
static bool fs_decode_rest_run_query(femu_services_t *svc,
                                     const femu_rest_path_t *route,
                                     femu_slice_t body,
                                     femu_arena_t *arena,
                                     femu_json_val_t *out_json,
                                     femu_structured_query_t *out_query,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_ct,
                                     femu_slice_t *out_body) {
  femu_slice_t parent_rel = femu_slice_from_cstr("");
  if (route->segment_count > 6U) {
    svc_buf_t parent;
    sbuf_init(&parent, arena, 128U);
    for (size_t i = 6U; i < route->segment_count; i++) {
      if (i > 6U) (void)sbuf_put_byte(&parent, '/');
      (void)sbuf_put(&parent, route->segments[i].ptr, route->segments[i].len);
    }
    if (!sbuf_finish_arena(&parent, &parent_rel)) {
      (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
      return false;
    }
  }

  femu_json_err_t err = femu_json_parse(body, arena, out_json);
  if (err == FEMU_JSON_ERR_OOM) {
    (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    return false;
  }
  if (err == FEMU_JSON_ERR_SYNTAX) {
    size_t at = femu_fs_json_missing_first_colon(body.ptr, body.len);
    if (at != 0U) {
      fs_reply_missing_json_colon(arena, body, at, out_status, out_reason, out_ct, out_body);
      return false;
    }
  }
  const femu_json_val_t *query = err == FEMU_JSON_OK && out_json->kind == FEMU_JSON_OBJECT
                                    ? fs_jget(out_json, "structuredQuery")
                                    : NULL;
  fs_rest_query_counts_t counts;
  const fs_rest_query_counts_t *strict_counts = NULL;
  if (query != NULL && query->kind == FEMU_JSON_OBJECT && svc->profile.kind == FEMU_PROFILE_STRICT) {
    if (!fs_rest_query_counts(query, &counts)) {
      if (!fs_reply_transcoder_refusal(out_json, false, arena, out_status, out_reason, out_ct, out_body)) {
        (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_ct, out_body);
      }
      return false;
    }
    strict_counts = &counts;
  }
  if (err == FEMU_JSON_OK &&
      fs_reply_query_parse_refusal(out_json, svc->profile.kind == FEMU_PROFILE_STRICT, false, strict_counts != NULL, arena, out_status, out_reason, out_ct, out_body)) {
    return false;
  }
  if (query == NULL || !parse_json_structured_query(query, strict_counts != NULL, parent_rel, arena, strict_counts, out_query)) {
    if (s_fs_decode_detail != NULL) {
      (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, s_fs_decode_detail);
    }
    (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_ct, out_body);
    return false;
  }
  return true;
}

static bool fs_reply_foreign_run_query(femu_services_t *svc,
                                        const femu_rest_path_t *route,
                                        femu_slice_t body,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_ct,
                                        femu_slice_t *out_body) {
  femu_json_val_t json;
  femu_structured_query_t query;
  if (!fs_decode_rest_run_query(svc, route, body, arena, &json, &query, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  double query_norm = 0.0;
  femu_svc_err_t err = validate_find_nearest_clause(&query, &query_norm);
  fs_json_read_selector_t selector;
  if (err == FEMU_SVC_OK) err = fs_parse_json_read_selector(svc, &json, arena, &selector);
  if (err == FEMU_SVC_OK) {
    err = validate_structured_query(svc, arena, &query, route->segments[2], route->segments[4]);
  }
  if (err == FEMU_SVC_OK) err = FEMU_SVC_ERR_PERMISSION_DENIED;
  return reply_svc_err_stream(svc, err, arena, out_status, out_reason, out_ct, out_body);
}

/* --- Firestore REST route table (reference `rest/mod.rs` `classify` / `CUSTOM_METHODS`) --- */

/* The plain-text 404 the reference answers for a path or method its route table does not hold. */
static bool reply_not_found_text(uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_ct,
                                 femu_slice_t *out_body) {
  *out_status = 404U;
  *out_reason = "Not Found";
  *out_ct = "text/plain; charset=utf-8";
  *out_body = femu_slice_from_cstr("Not Found\n");
  return true;
}

static bool fs_is_known_custom_method(femu_slice_t m) {
  static const char *const kKnown[] = {"commit",   "batchWrite",          "batchGet",          "beginTransaction",
                                       "rollback", "runQuery",            "runAggregationQuery",
                                       "listCollectionIds", "partitionQuery", "executePipeline"};
  for (size_t i = 0U; i < sizeof(kKnown) / sizeof(kKnown[0]); i++) {
    if (femu_slice_eq(m, femu_slice_from_cstr(kKnown[i]))) return true;
  }
  return false;
}

/* Streaming methods wrap an error in a one-element JSON array. */
static bool fs_is_streaming_custom_method(femu_slice_t m) {
  return femu_slice_eq(m, femu_slice_from_cstr("batchGet")) ||
         femu_slice_eq(m, femu_slice_from_cstr("runQuery")) ||
         femu_slice_eq(m, femu_slice_from_cstr("runAggregationQuery"));
}

static femu_svc_err_t fs_admit_database(femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_arena_t *arena);

static femu_svc_err_t fs_admin_refusal(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                        femu_arena_t *arena, bool *out_live);

/* Pipeline execution uses the Firestore decoder and store helpers defined above. */
#include "femu_pipeline_exec.inc"

/* `(default)` or 1..63 of `[a-z0-9-]` without a leading or trailing hyphen (`ids.rs` `DatabaseId`). */
static bool fs_database_id_is_valid(femu_slice_t db) {
  return fs_is_default_database(db) || fs_lowercase_hyphenated_id_is_valid(db);
}

bool femu_services_declare_database(femu_services_t *svc, femu_slice_t database_id) {
  if (!fs_database_id_is_valid(database_id) || database_id.len >= FEMU_FS_DATABASE_ID_MAX) return false;
  for (size_t i = 0U; i < svc->fs_declared_db_count; i++) {
    if (femu_slice_eq(femu_slice_from_bytes((const uint8_t *)svc->fs_declared_db[i], svc->fs_declared_db_len[i]),
                      database_id)) {
      return true;
    }
  }
  if (svc->fs_declared_db_count >= FEMU_FS_MAX_DECLARED_DATABASES) return false;
  size_t k = svc->fs_declared_db_count++;
  memcpy(svc->fs_declared_db[k], database_id.ptr, database_id.len);
  svc->fs_declared_db_len[k] = (uint8_t)database_id.len;
  return true;
}

/* Whether a database exists without a request having created it (reference `local.rs`
 * `database_exists_unprompted`): `(default)`, or one declared. */
static bool fs_database_exists_unprompted(const femu_services_t *svc, femu_slice_t db) {
  if (femu_slice_eq(db, femu_slice_from_cstr("(default)"))) return true;
  for (size_t i = 0U; i < svc->fs_declared_db_count; i++) {
    if (femu_slice_eq(femu_slice_from_bytes((const uint8_t *)svc->fs_declared_db[i], svc->fs_declared_db_len[i]), db)) {
      return true;
    }
  }
  return false;
}

/* Production's NOT_FOUND text for a database that does not exist (`DecodeError::UnknownDatabase`). */
static const char *fs_unknown_database_text(femu_arena_t *arena, femu_slice_t proj, femu_slice_t db) {
  return fs_fmt(arena,
                "The database %.*s does not exist for project %.*s Please visit "
                "https://console.cloud.google.com/datastore/setup?project=%.*s to add a Cloud Datastore or "
                "Cloud Firestore database. ",
                (int)db.len, (const char *)db.ptr, (int)proj.len, (const char *)proj.ptr, (int)proj.len,
                (const char *)proj.ptr);
}

/* What the Admin catalog says of a data-plane request (reference `local.rs` `admin_refusal`, `catalog.rs`
 * `data_plane_refusal`), under either profile and in production's words, as the reference's: a Datastore-mode
 * database and an Enterprise database without Firestore data access are FAILED_PRECONDITION; a database that exists
 * without a create (`(default)`, the declared ones) and was deleted is NOT_FOUND. `*out_live`: the catalog holds the
 * database (it exists whatever the profile's implicit creation says). */
static femu_svc_err_t fs_admin_refusal(femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_arena_t *arena,
                                       bool *out_live) {
  *out_live = false;
  switch (femu_fs_admin_database_state(svc, proj, db)) {
    case FEMU_FS_ADMIN_DB_DATASTORE:
      svc->fs_err_detail = fs_fmt(arena,
                                  "The Cloud Firestore API is not available for Firestore in Datastore Mode database "
                                  "projects/%.*s/databases/%.*s.",
                                  (int)proj.len, (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
      svc->fs_err_detail_code = FEMU_SVC_ERR_FAILED_PRECONDITION;
      return FEMU_SVC_ERR_FAILED_PRECONDITION;
    case FEMU_FS_ADMIN_DB_NO_NATIVE_ACCESS:
      svc->fs_err_detail =
          "Access to this database via the Firestore in Native mode API is disabled. Database Data Access modes are "
          "configured when a database is created, and cannot be changed.";
      svc->fs_err_detail_code = FEMU_SVC_ERR_FAILED_PRECONDITION;
      return FEMU_SVC_ERR_FAILED_PRECONDITION;
    case FEMU_FS_ADMIN_DB_LIVE:
      *out_live = true;
      return FEMU_SVC_OK;
    case FEMU_FS_ADMIN_DB_DELETED:
      if (fs_database_exists_unprompted(svc, db)) {
        svc->fs_err_detail = fs_unknown_database_text(arena, proj, db);
        svc->fs_err_detail_code = FEMU_SVC_ERR_NOT_FOUND;
        return FEMU_SVC_ERR_NOT_FOUND;
      }
      return FEMU_SVC_OK;
    case FEMU_FS_ADMIN_DB_UNKNOWN:
      break;
  }
  return FEMU_SVC_OK;
}

/* Whether a data-plane request may reach the database `db` of project `proj` (reference `local.rs` `open_database`
 * and `admin_refusal`): with `projects.unknownProjects` `refuse` under the strict profile only the daemon's project
 * and the projects of its named sessions exist (`Permission denied on resource project {p}.`); then the Admin
 * catalog's refusals (`fs_admin_refusal`); without implicit database creation (strict) a database nothing created is
 * production's NOT_FOUND; an id that cannot be a database names none under either profile. */
static femu_svc_err_t fs_admit_database(femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_arena_t *arena) {
  if (svc->profile.kind == FEMU_PROFILE_STRICT && svc->profile.refuse_unknown_projects && svc->project_id.len > 0U &&
      !femu_slice_eq(proj, svc->project_id) && !femu_session_is_named(svc, proj)) {
    return fs_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED,
                   fs_fmt(arena, "Permission denied on resource project %.*s.", (int)proj.len, (const char *)proj.ptr));
  }
  bool live = false;
  femu_svc_err_t refusal = fs_admin_refusal(svc, proj, db, arena, &live);
  if (refusal != FEMU_SVC_OK || live) return refusal;
  if (!fs_database_id_is_valid(db) ||
      (!svc->profile.implicit_database_creation && !fs_database_exists_unprompted(svc, db))) {
    return fs_record_error(svc, FEMU_SVC_ERR_NOT_FOUND, fs_unknown_database_text(arena, proj, db));
  }
  return FEMU_SVC_OK;
}

/* The project and database of a resource name `projects/{p}/databases/{d}[/...]`; false when it names none. */
static bool fs_resource_database(femu_slice_t resource, femu_slice_t *out_proj, femu_slice_t *out_db) {
  static const char kPrefix[] = "projects/";
  size_t n = sizeof(kPrefix) - 1U;
  if (resource.len <= n || memcmp(resource.ptr, kPrefix, n) != 0) return false;
  size_t p_end = n;
  while (p_end < resource.len && resource.ptr[p_end] != '/') p_end++;
  static const char kDatabases[] = "/databases/";
  size_t dn = sizeof(kDatabases) - 1U;
  if (p_end == n || resource.len - p_end <= dn || memcmp(resource.ptr + p_end, kDatabases, dn) != 0) return false;
  size_t d_st = p_end + dn;
  size_t d_end = d_st;
  while (d_end < resource.len && resource.ptr[d_end] != '/') d_end++;
  *out_proj = femu_slice_from_bytes(resource.ptr + n, p_end - n);
  *out_db = femu_slice_from_bytes(resource.ptr + d_st, d_end - d_st);
  return true;
}

/* The same segment syntax applies to collection IDs and document IDs. */
static const char *fs_identifier_problem(femu_slice_t collection, char diagnostic[128]) {
  if (collection.len > FEMU_MAX_ID_UTF8_BYTES) {
    (void)snprintf(diagnostic, 128U, "identifier is %zu UTF-8 bytes, maximum is %u", collection.len, FEMU_MAX_ID_UTF8_BYTES);
    return diagnostic;
  }
  switch (femu_firestore_validate_id(collection)) {
  case FEMU_PATH_OK: return NULL;
  case FEMU_PATH_ERR_EMPTY_ID: return "identifier is empty";
  case FEMU_PATH_ERR_DOT_RESERVED: return "identifier must not be '.' or '..'";
  case FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED: return "identifier matches reserved pattern __.*__";
  case FEMU_PATH_ERR_CONTROL_CHAR:
    for (size_t i = 0U; i < collection.len;) {
      size_t width = femu_utf8_step(collection.ptr, collection.len, i);
      if (femu_utf8_has_control_char(femu_slice_from_bytes(collection.ptr + i, width))) {
        (void)snprintf(diagnostic, 128U, "identifier contains a control character at byte offset %zu", i);
        return diagnostic;
      }
      i += width;
    }
    break;
  default: break;
  }
  return "Invalid collection id";
}

/* Resolve Firestore REST path decoding failures before reading credentials or a document.
 * The generic splitter also serves other products and rejects NUL immediately. Here each
 * segment first checks all escapes, then UTF-8, then slashes, in the Firestore order. */
static bool fs_reply_path_decode_error(const femu_http1_req_t *req, bool production, femu_rest_path_t *route,
                                       femu_wire_err_t *route_error, femu_arena_t *arena,
                                       uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  femu_slice_t raw = req->path_raw;
  static const char documents[] = "/documents/";
  size_t rel = 0U;
  for (size_t i = 0U; raw.len - i >= sizeof(documents) - 1U; i++) {
    if (memcmp(raw.ptr + i, documents, sizeof(documents) - 1U) == 0) {
      rel = i + sizeof(documents) - 1U;
      break;
    }
  }
  if (!rel) return false;
  bool custom_method = false;
  for (size_t i = raw.len; i > 0U && raw.ptr[i - 1U] != '/'; i--) {
    if (raw.ptr[i - 1U] != ':') continue;
    femu_slice_t method = femu_slice_from_bytes(raw.ptr + i, raw.len - i);
    if (!fs_is_known_custom_method(method)) return reply_not_found_text(status, reason, ct, out);
    bool query = femu_slice_eq(method, femu_slice_from_cstr("runQuery")) ||
        femu_slice_eq(method, femu_slice_from_cstr("runAggregationQuery")) ||
        femu_slice_eq(method, femu_slice_from_cstr("partitionQuery"));
    size_t segments = 0U;
    for (size_t j = 0U; j < i - 1U; j++) if (raw.ptr[j] == '/') segments++;
    bool root_collection = segments == 7U && i - 1U > rel;
    custom_method = !(production && query && root_collection);
    if (custom_method) raw.len = i - 1U;
    break;
  }
  const char *error = NULL;
  size_t preceding = 0U;
  for (size_t start = 1U; start < raw.len;) {
    size_t end = start;
    while (end < raw.len && raw.ptr[end] != '/') end++;
    femu_slice_t segment = femu_slice_from_bytes(raw.ptr + start, end - start);
    if (memchr(segment.ptr, '%', segment.len)) {
      if (!femu_rtdb_escapes_well_formed(segment.ptr, segment.len)) {
        error = "malformed percent escape in path";
        break;
      }
      femu_slice_t decoded;
      if (!femu_svc_percent_decode_bytes(segment, false, arena, &decoded)) {
        return reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      }
      if (!femu_utf8_validate(decoded.ptr, decoded.len)) {
        error = "path segment is not UTF-8";
        break;
      }
      if (memchr(decoded.ptr, '/', decoded.len)) {
        size_t last = 0U;
        femu_slice_t relative = femu_slice_from_bytes(raw.ptr + rel, raw.len - rel);
        if (!custom_method && femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
            femu_fs_create_collection_slash(relative, &last)) {
          femu_slice_t collection;
          if (!femu_rtdb_percent_decode(relative.ptr + last, relative.len - last, false, arena, &collection)) {
            return reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
          }
          svc_buf_t message;
          sbuf_init(&message, arena, 128U);
          (void)sbuf_puts(&message, "Collection id \"");
          (void)sbuf_put(&message, collection.ptr, collection.len);
          (void)sbuf_puts(&message, "\" is invalid because it contains \"/\".");
          return fs_reply_list_diagnostic(&message, NULL, status, reason, ct, out);
        }
        error = "encoded '/' in a path segment";
        break;
      }
      /* Firestore decodes NUL in an ID. Complete just this failed final collection segment
       * so the body is decoded before CollectionId rejects it; other splitter callers retain
       * their existing control-byte policy. Previous segments must all have decoded. */
      if (*route_error == FEMU_WIRE_ERR_CONTROL_CHAR && end == raw.len && !custom_method &&
          femu_slice_eq(req->method, femu_slice_from_cstr("POST")) && preceding == route->segment_count &&
          preceding >= 6U && preceding % 2U == 0U && preceding < FEMU_REST_MAX_SEGMENTS &&
          memchr(decoded.ptr, 0, decoded.len)) {
        route->segments[route->segment_count++] = decoded;
        *route_error = FEMU_WIRE_OK;
      }
    }
    preceding++;
    start = end + 1U;
  }
  if (!error) return false;
  return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", error, status, reason, ct, out);
}

bool femu_services_dispatch_http1(femu_services_t *svc,
                                  const femu_http1_req_t *req,
                                  femu_slice_t default_project_id,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_content_type,
                                  femu_http_header_t *out_extra_hdrs,
                                  size_t *out_extra_hdr_count,
                                  femu_slice_t *out_body) {
  *out_extra_hdr_count = 0U;
  fs_note_request_time(svc, now);
  svc->fs_err_detail = NULL;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  s_fs_refused_name = femu_slice_from_bytes(NULL, 0U);

  femu_qparams_t qp;
  femu_svc_parse_qparams(req->query_raw, arena, &qp);

  /* Note: Privileged rules hot-reload (`PUT /v1/rules` on Control port and
   * `PUT /emulator/v1/projects/...:securityRules` on Firestore port) is handled exclusively
   * in `femu_server.c` after browser privileged-route + control-token admission! */

  femu_slice_t auth_hdr = femu_slice_from_bytes(NULL, 0U);
  (void)femu_http1_get_header(req, "authorization", &auth_hdr);
  femu_cel_auth_t auth;
  bool admin_bypass = false;
  femu_svc_err_t auth_err = FEMU_SVC_ERR_UNAUTHENTICATED;
  bool firestore = http_request_is_firestore(req);
  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  femu_wire_err_t rp_err = FEMU_WIRE_OK;
  if (firestore) rp_err = femu_rest_split_and_decode_path(req->path_raw, arena, &rp);
  if (rp_err != FEMU_WIRE_OK && rp_err != FEMU_WIRE_ERR_OOM && memchr(req->path_raw.ptr, '%', req->path_raw.len) &&
      fs_reply_path_decode_error(req, svc->profile.kind == FEMU_PROFILE_STRICT, &rp, &rp_err, arena,
                                 out_status, out_reason, out_content_type, out_body)) return true;
  femu_slice_t audience = svc->project_id;
  if (firestore) {
    if (rp_err == FEMU_WIRE_OK && rp.segment_count >= 3U && rp.segments[2].len > 0U) audience = rp.segments[2];
  } else {
    audience = http_request_audience(svc, req, arena);
  }
  femu_bearer_result_t signed_result = {0};
  bool auth_ok = firestore
                     ? fs_extract_bearer(svc, auth_hdr, audience, now, arena, &auth, &admin_bypass, &auth_err,
                                         &signed_result)
                     : auth_extract_bearer_checked(svc, auth_hdr, audience, now, 0, arena, &auth, &admin_bypass, NULL);
  if (!auth_ok) {
    const char *rpc = firestore ? fs_rest_transcoded_method(req) : NULL;
    if (rpc != NULL && auth_err == FEMU_SVC_ERR_UNAUTHENTICATED && svc->fs_err_detail == kFsInvalidCredentials) {
      return reply_fs_credentials_missing(rpc, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (rpc != NULL && auth_err == FEMU_SVC_ERR_PERMISSION_DENIED && strcmp(rpc, "RunQuery") == 0) {
      femu_rest_path_t route;
      femu_bearer_verdict_t verdict = fs_foreign_run_query_caller(svc, req, audience, now, arena, &signed_result, &route);
      if (verdict == FEMU_BEARER_OK) {
        return fs_reply_foreign_run_query(svc, &route, req->body, arena, out_status, out_reason, out_content_type,
                                          out_body);
      }
      if (verdict == FEMU_BEARER_EXPIRED) {
        auth_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsExpiredCredentials);
      }
    }
    return reply_svc_err(svc, auth_err, arena, out_status, out_reason, out_content_type, out_body);
  }

  /* 1. Firebase Storage (`/v0/b/{bucket}/o[...]`) & GCS Admin (`/b/...`, `/storage/v1/b/...`, `/upload/...`, `/download/...`)
   * Dispatched before `femu_rest_split_and_decode_path` because Storage object names use `%2F` inside a single path component. */
  if (femu_storage_dispatch_http1(svc,
                                  req,
                                  &qp,
                                  default_project_id,
                                  &auth,
                                  admin_bypass,
                                  auth_hdr,
                                  now,
                                  arena,
                                  out_status,
                                  out_reason,
                                  out_content_type,
                                  out_extra_hdrs,
                                  out_extra_hdr_count,
                                  out_body)) {
    return true;
  }

  if (!firestore) rp_err = femu_rest_split_and_decode_path(req->path_raw, arena, &rp);
  if (rp_err == FEMU_WIRE_ERR_OOM) {
    return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  if (rp_err != FEMU_WIRE_OK) {
    return false;
  }

  /* 2. Identity Toolkit Auth REST, Secure Token JWT refresh, & Auth Emulator Inspection / Wipe */
  femu_slice_t appcheck_project = default_project_id;
  if (femu_auth_preflight_emulator_api_key(svc, req, &rp, &qp, default_project_id, arena, &appcheck_project,
                                           out_status, out_reason, out_content_type, out_body)) {
    return true;
  }
  if (!femu_appcheck_gate_auth_http1(svc->appcheck, req, &rp, appcheck_project, admin_bypass, now, arena, out_status,
                                     out_reason, out_content_type, out_body)) {
    return true; /* App Check denied the request before any Auth work */
  }
  if (femu_auth_dispatch_http1(svc,
                               req,
                               &rp,
                               &qp,
                               default_project_id,
                               admin_bypass,
                               now,
                               arena,
                               out_status,
                               out_reason,
                               out_content_type,
                               out_body)) {
    return true;
  }

  /* 5. Firestore REST v1 (`/v1/projects/{project}/databases/{db}/documents...`) */
  // tmt:ignore[integer-threshold] the slots past the segment count are zeroed, so a fifth one never reads 'documents'
  if (rp.segment_count >= 6U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("projects")) &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("databases")) &&
      femu_slice_eq(rp.segments[5], femu_slice_from_cstr("documents"))) {
    femu_slice_t proj = rp.segments[2];
    femu_slice_t db = rp.segments[4];

    if (rp.custom_method.len > 0U &&
        (!fs_is_known_custom_method(rp.custom_method) ||
         !femu_slice_eq(req->method, femu_slice_from_cstr("POST")))) {
      return reply_not_found_text(out_status, out_reason, out_content_type, out_body);
    }
    bool appcheck_owner =
        svc->rules_disabled ? femu_slice_eq(auth_hdr, femu_slice_from_cstr("Bearer owner")) : admin_bypass;
    if (!femu_appcheck_gate_firestore_http1(svc->appcheck, req, proj, rp.custom_method, appcheck_owner, now, arena,
                                            out_status, out_reason, out_content_type, out_body)) {
      return true; /* App Check denied the request before Security Rules and any effect */
    }
    /* Enterprise pipelines validate the request before admitting the database for the read. */
    if (svc->profile.firestore_enterprise && rp.segment_count == 6U &&
        femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("executePipeline"))) {
      return fs_pipeline_collection(svc, proj, db, req->body, &auth, admin_bypass, now, arena,
                                    out_status, out_reason, out_content_type, out_body, NULL);
    }

    bool collection_route = rp.custom_method.len == 0U && rp.segment_count % 2U == 1U;
    bool defer_database = collection_route && femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
                          fs_database_id_is_valid(db);
    femu_svc_err_t admit = defer_database ? FEMU_SVC_OK : fs_admit_database(svc, proj, db, arena);
    bool stream_read = fs_is_streaming_custom_method(rp.custom_method);
    bool database_missing = false;
    /* A valid read against a missing database validates its inputs before returning the admission error. */
    if (admit == FEMU_SVC_ERR_NOT_FOUND && fs_database_id_is_valid(db)) {
      database_missing = (rp.custom_method.len == 0U && rp.segment_count > 6U &&
                          femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) ||
                         (stream_read && (rp.segment_count == 6U ||
                                          !femu_slice_eq(rp.custom_method, femu_slice_from_cstr("batchGet"))));
    }
    if (admit != FEMU_SVC_OK && !database_missing) {
      /* A name that cannot be a database id names no database (`decode.rs` `UnknownDatabase`). */
      if (stream_read) {
        return reply_svc_err_stream(svc, admit, arena, out_status, out_reason, out_content_type, out_body);
      }
      return reply_svc_err(svc, admit, arena, out_status, out_reason, out_content_type, out_body);
    }

    /* 5.0. `:beginTransaction` & `:rollback` */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("beginTransaction")) &&
        rp.segment_count == 6U) {
      femu_json_val_t jbody;
      memset(&jbody, 0, sizeof(jbody));
      if (req->body.len > 0U) {
        femu_json_err_t jerr = femu_json_parse(req->body, arena, &jbody);
        if (jerr == FEMU_JSON_ERR_OOM) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      const femu_json_val_t *jopt =
          req->body.len > 0U ? femu_json_object_get(&jbody, femu_slice_from_cstr("options")) : NULL;
      parsed_tx_opts_t opts;
      if (!parse_json_tx_options(jopt, false, arena, &opts)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      uint8_t tok32[FEMU_TX_TOKEN_BYTES];
      femu_svc_err_t be = tx_begin(svc, admin_bypass, opts.mode_read_only, proj, db, opts.is_read_only, opts.has_read_time, opts.read_time_ns, opts.retry_tok, now, tok32);
      if (be != FEMU_SVC_OK) {
        return reply_svc_err(svc, be, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t b64;
      if (femu_base64_std_encode(femu_slice_from_bytes(tok32, FEMU_TX_TOKEN_BYTES), arena, &b64) !=
          FEMU_CRYPTO_OK) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc_buf_t rb;
      sbuf_init(&rb, arena, 96U);
      (void)sbuf_puts(&rb, "{\"transaction\":\"");
      (void)sbuf_put(&rb, b64.ptr, b64.len);
      (void)sbuf_puts(&rb, "\"}");
      if (!sbuf_finish_arena(&rb, out_body)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("rollback")) &&
        rp.segment_count == 6U) {
      femu_json_val_t jbody;
      femu_json_err_t jerr = femu_json_parse(req->body, arena, &jbody);
      if (jerr == FEMU_JSON_ERR_OOM) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jtx = femu_json_object_get(&jbody, femu_slice_from_cstr("transaction"));
      femu_slice_t tok_raw;
      if (jtx == NULL || jtx->kind != FEMU_JSON_STRING || jtx->u.str_val.len == 0U ||
          femu_base64_std_decode(jtx->u.str_val, arena, &tok_raw) != FEMU_CRYPTO_OK) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_svc_err_t re = tx_rollback(svc, proj, db, tok_raw, now);
      if (re != FEMU_SVC_OK) {
        return reply_svc_err(svc, re, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_cstr("{}");
      return true;
    }

    /* 5.1. `:batchWrite` and `:listCollectionIds` */
    if (femu_slice_eq(rp.custom_method, femu_slice_from_cstr("batchWrite"))) {
      if (rp.segment_count != 6U) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      return rest_batch_write(svc, proj, db, req->body, &auth, admin_bypass, now, arena, out_status, out_reason,
                              out_content_type, out_body);
    }
    if (femu_slice_eq(rp.custom_method, femu_slice_from_cstr("listCollectionIds"))) {
      /* The parent is the database root or a document, never a collection. */
      // tmt:ignore[integer-threshold] < 7 differs only at 7, which the parity check refuses as well
      if (rp.segment_count != 6U && (rp.segment_count < 8U || ((rp.segment_count - 6U) % 2U) != 0U)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc_buf_t pr;
      sbuf_init(&pr, arena, 128U);
      for (size_t k = 6U; k < rp.segment_count; k++) {
        if (k > 6U) (void)sbuf_put_byte(&pr, '/');
        (void)sbuf_put(&pr, rp.segments[k].ptr, rp.segments[k].len);
      }
      femu_slice_t lc_parent;
      if (!sbuf_finish_arena(&pr, &lc_parent)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      return rest_list_collection_ids(svc, proj, db, lc_parent, req->body, admin_bypass, now, arena, out_status,
                                      out_reason, out_content_type, out_body);
    }
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("partitionQuery"))) {
      /* The parent is the database root (a document below it is an ancestor query, which is
       * refused after the body is read), never a collection. */
      // tmt:ignore[integer-threshold] < 7 differs only at 7, which the parity check refuses as well
      if (rp.segment_count != 6U && (rp.segment_count < 8U || ((rp.segment_count - 6U) % 2U) != 0U)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      // tmt:ignore[comparison-boundary,integer-threshold] the count is 6 or an even number from 8 here, and the slot past the count is zeroed
      femu_slice_t pq_parent = rp.segment_count > 6U ? rp.segments[6] : femu_slice_from_cstr("");
      return rest_partition_query(svc, proj, db, pq_parent, req->body, admin_bypass, now, arena, out_status,
                                  out_reason, out_content_type, out_body);
    }

    /* 5a. `:runQuery` */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("runQuery"))) {
      femu_json_val_t jbody;
      femu_structured_query_t sq;
      if (!fs_decode_rest_run_query(svc, &rp, req->body, arena, &jbody, &sq, out_status, out_reason,
                                    out_content_type, out_body)) {
        return true;
      }
      if (database_missing) {
        femu_svc_err_t shape = validate_structured_query(svc, arena, &sq, proj, db);
        double query_norm = 0.0;
        if (shape == FEMU_SVC_OK) shape = validate_find_nearest_clause(&sq, &query_norm);
        if (shape != FEMU_SVC_OK) {
          return reply_svc_err_stream(svc, shape, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      fs_explain_t explain = fs_json_explain(&jbody);
      femu_tx_entry_t *rtx = NULL;
      const femu_cow_btree_t *rtree = svc->firestore_store;
      femu_i128_t read_ns;
      femu_slice_t new_tx_b64 = femu_slice_from_cstr("");
      /* Like the Rust REST query, a plain latest query samples the current snapshot without advancing the write floor. */
      femu_svc_err_t cerr = parse_json_read_consistency(svc, admin_bypass, proj, db, &jbody, database_missing,
                                                         explain != FS_EXPLAIN_NONE, now, arena, &rtx, &rtree, &read_ns, &new_tx_b64);
      if (cerr != FEMU_SVC_OK) {
        return reply_svc_err_stream(svc, cerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_fs_plan_t plan;
      femu_svc_err_t gerr = fs_index_gate(svc, proj, db, &sq, false, NULL, 0U, explain, now, arena, &plan);
      if (gerr != FEMU_SVC_OK) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, gerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      uint64_t explain_started = fs_monotonic_ns();
      femu_fs_doc_t *docs = NULL;
      size_t dcnt = 0U;
      size_t skipped = 0U;
      femu_svc_err_t qerr = femu_fs_run_query_ex(
          svc, proj, db, &sq, rtree, true, true, &auth, admin_bypass, now, arena, &docs, &dcnt, &skipped);
      if (qerr != FEMU_SVC_OK) {
        // tmt:ignore[integer-threshold] a new transaction id is the base64 of its bytes, never a single character
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, qerr, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (rtx != NULL && !tx_record_query_read(svc, rtx, proj, db, &sq, now, arena)) {
        if (new_tx_b64.len > 0U) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (explain == FS_EXPLAIN_PLAN) {
        /* A plan-only explain answers the plan alone (`local.rs` run_query, `query_responses(&[], None, ..)`). */
        svc_buf_t eb;
        sbuf_init(&eb, arena, 256U);
        (void)sbuf_put_byte(&eb, '[');
        if (new_tx_b64.len > 0U) {
          (void)sbuf_puts(&eb, "{\"transaction\":\"");
          (void)sbuf_put(&eb, new_tx_b64.ptr, new_tx_b64.len);
          (void)sbuf_puts(&eb, "\"},");
        }
        (void)sbuf_put_byte(&eb, '{');
        bool ok = fs_explain_put(&eb, &sq, false, NULL, 0U, &plan, NULL, arena);
        (void)sbuf_puts(&eb, "}]");
        if (!ok || !sbuf_finish_arena(&eb, out_body)) {
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }
      fs_explain_exec_t exec = {(int64_t)dcnt, (uint64_t)dcnt + skipped, false, 0U, 0U};
      if (explain == FS_EXPLAIN_ANALYZE && plan.scan_count > 0U) {
        femu_svc_err_t xerr = fs_explain_index_entries(svc, proj, db, rtree, &sq, false, NULL, 0U, &plan, now, arena,
                                                       &exec.index_entries);
        if (xerr != FEMU_SVC_OK) {
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
          return reply_svc_err_stream(svc, xerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        exec.has_index_entries = true;
      }
      exec.duration_ns = fs_monotonic_ns() - explain_started;

      char rtime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      /* Rows in the reference's order (`local.rs` query_responses): a new transaction is its own
       * leading element; a skipped count leads the documents, or stands alone with the read time
       * when no document follows. */
      (void)sbuf_put_byte(&rb, '[');
      {
        size_t elem = 0U;
        // tmt:ignore[integer-threshold] a new transaction id is the base64 of its bytes, never a single character
        if (new_tx_b64.len > 0U) {
          (void)sbuf_puts(&rb, "{\"transaction\":\"");
          (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
          (void)sbuf_puts(&rb, "\"}");
          elem++;
        }
        if (dcnt == 0U || skipped > 0U) {
          if (elem > 0U) (void)sbuf_put_byte(&rb, ',');
          elem++;
          (void)sbuf_puts(&rb, "{\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_put_byte(&rb, '"');
          if (skipped > 0U) {
            char sk[40];
            int skn = snprintf(sk, sizeof(sk), ",\"skippedResults\":%zu", skipped);
            (void)sbuf_put(&rb, sk, (size_t)skn);
          }
          (void)sbuf_put_byte(&rb, '}');
        }
        for (size_t i = 0U; i < dcnt; i++) {
          if (elem > 0U) (void)sbuf_put_byte(&rb, ',');
          elem++;
          femu_slice_t dj;
          if (!femu_fs_doc_to_json(&docs[i], NULL, arena, &dj)) {
            sbuf_free(&rb);
            if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
            return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          (void)sbuf_puts(&rb, "{\"document\":");
          (void)sbuf_put(&rb, dj.ptr, dj.len);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        }
      }
      if (explain == FS_EXPLAIN_ANALYZE && rb.len > 1U) {
        /* The metrics ride on the last element. */
        rb.len--;
        (void)sbuf_put_byte(&rb, ',');
        if (!fs_explain_put(&rb, &sq, false, NULL, 0U, &plan, &exec, arena)) rb.oom = true;
        (void)sbuf_put_byte(&rb, '}');
      }
      (void)sbuf_put_byte(&rb, ']');
      if (!sbuf_finish_arena(&rb, out_body)) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5a.2. `:runAggregationQuery` */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("runAggregationQuery"))) {
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      if (rp.segment_count > 6U) {
        svc_buf_t pr;
        sbuf_init(&pr, arena, 128U);
        for (size_t k = 6U; k < rp.segment_count; k++) {
          if (k > 6U) (void)sbuf_put_byte(&pr, '/');
          (void)sbuf_put(&pr, rp.segments[k].ptr, rp.segments[k].len);
        }
        if (!sbuf_finish_arena(&pr, &parent_rel)) {
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_json_val_t jbody;
      femu_json_err_t jerr = femu_json_parse(req->body, arena, &jbody);
      if (jerr == FEMU_JSON_ERR_OOM) {
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (jerr == FEMU_JSON_OK &&
          fs_reply_query_parse_refusal(&jbody, svc->profile.kind == FEMU_PROFILE_STRICT, true, false, arena, out_status, out_reason, out_content_type, out_body)) {
        return true;
      }
      if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jsaq =
          femu_json_object_get(&jbody, femu_slice_from_cstr("structuredAggregationQuery"));
      femu_structured_query_t sq;
      femu_aggregation_t aggs[5];
      size_t agg_cnt = 0U;
      if (!parse_json_structured_aggregation_query(jsaq, svc->profile.kind == FEMU_PROFILE_STRICT, parent_rel, arena, &sq, aggs, &agg_cnt)) {
        if (s_fs_decode_detail != NULL) (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, s_fs_decode_detail);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_structured_query_t norm_q;
      femu_slice_t agg_req_fields[5];
      size_t agg_req_cnt = 0U;
      femu_slice_t aliases[5];
      femu_svc_err_t perr = prepare_aggregation_query_plan(svc,
          &sq, aggs, agg_cnt, arena, &norm_q, database_missing ? aliases : NULL, agg_req_fields, &agg_req_cnt);
      if (perr == FEMU_SVC_OK && database_missing) {
        perr = validate_structured_query_shape(svc, arena, &sq, proj, db);
        if (perr == FEMU_SVC_OK) {
          femu_query_order_t *o_unused = NULL;
          size_t oc_unused = 0U;
          perr = fs_prepare_query_order(svc, &sq, true, arena, &o_unused, &oc_unused);
        }
        if (perr == FEMU_SVC_OK) {
          perr = validate_structured_query_limits(svc, arena, &sq, sq.order_count);
        }
      }
      if (perr != FEMU_SVC_OK) {
        return reply_svc_err_stream(svc, perr, arena, out_status, out_reason, out_content_type, out_body);
      }
      fs_explain_t explain = fs_json_explain(&jbody);
      bool latest = fs_jnull(fs_jget(&jbody, "transaction")) && fs_jnull(fs_jget(&jbody, "newTransaction")) &&
                    fs_jnull(fs_jget(&jbody, "readTime"));
      bool latest_count = explain == FS_EXPLAIN_NONE && latest && fs_only_counts(aggs, agg_cnt);
      femu_tx_entry_t *rtx = NULL;
      const femu_cow_btree_t *rtree = svc->firestore_store;
      femu_i128_t read_ns;
      femu_slice_t new_tx_b64 = femu_slice_from_cstr("");
      if (latest_count && !database_missing) {
        /* An ordinary count samples the latest snapshot without reserving its read time for future writes. */
        read_ns = fs_all_counts_capped_at_zero(aggs, agg_cnt) ? femu_i128_from_i64(-1000LL) : eff_firestore_now(svc, proj, db, now);
      } else {
        femu_svc_err_t cerr = parse_json_read_consistency(
            svc, admin_bypass, proj, db, &jbody, database_missing, true, now, arena, &rtx, &rtree, &read_ns, &new_tx_b64);
        if (cerr != FEMU_SVC_OK) {
          return reply_svc_err_stream(svc, cerr, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_fs_plan_t plan;
      femu_svc_err_t gerr = fs_index_gate(svc, proj, db, &sq, true, aggs, agg_cnt, explain, now, arena, &plan);
      if (gerr != FEMU_SVC_OK) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, gerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      uint64_t explain_started = fs_monotonic_ns();
      femu_map_entry_t *agg_ents = NULL;
      size_t agg_out_cnt = 0U;
      femu_svc_err_t aerr = femu_fs_run_aggregation_query(
          svc, proj, db, &sq, aggs, agg_cnt, rtree, &auth, admin_bypass, now, arena, &agg_ents, &agg_out_cnt);
      if (aerr != FEMU_SVC_OK) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, aerr, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (rtx != NULL &&
          !tx_record_query_read_ex(
              svc, rtx, proj, db, &norm_q, agg_req_fields, agg_req_cnt, now, arena)) {
        if (new_tx_b64.len > 0U) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (explain != FS_EXPLAIN_NONE) {
        femu_svc_err_t xerr = fs_reply_aggregation_explain(svc, proj, db, rtree, &sq, aggs, agg_cnt, &plan, explain,
                                                           agg_ents, agg_out_cnt, read_ns, new_tx_b64, explain_started,
                                                           now, arena, out_body);
        if (xerr != FEMU_SVC_OK) {
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
          return reply_svc_err_stream(svc, xerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      char rtime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      (void)sbuf_puts(&rb, "[{\"result\":{\"aggregateFields\":{");
      for (size_t i = 0U; i < agg_out_cnt; i++) {
        if (i > 0U) (void)sbuf_put_byte(&rb, ',');
        (void)sbuf_put_json_str(&rb, agg_ents[i].key);
        (void)sbuf_put_byte(&rb, ':');
        if (!write_value_json(&rb, agg_ents[i].value)) rb.oom = true;
      }
      (void)sbuf_puts(&rb, "}},\"readTime\":\"");
      (void)sbuf_puts(&rb, rtime);
      (void)sbuf_put_byte(&rb, '"');
      if (new_tx_b64.len > 0U) {
        (void)sbuf_puts(&rb, ",\"transaction\":\"");
        (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
        (void)sbuf_put_byte(&rb, '"');
      }
      (void)sbuf_puts(&rb, "}]");
      if (!sbuf_finish_arena(&rb, out_body)) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5b. `:batchGet` */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("batchGet")) &&
        rp.segment_count == 6U) {
      femu_json_val_t jbody;
      femu_json_err_t jerr = femu_json_parse(req->body, arena, &jbody);
      if (jerr == FEMU_JSON_ERR_OOM) {
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      static const char *const kBatchGetKeys[] = {"documents", "mask", "transaction", "newTransaction", "readTime"};
      if (!fs_json_keys_within(&jbody, kBatchGetKeys, sizeof(kBatchGetKeys) / sizeof(kBatchGetKeys[0]))) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Payload isn't valid for request.");
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jdocs = femu_json_object_get(&jbody, femu_slice_from_cstr("documents"));
      if (jdocs != NULL && jdocs->kind == FEMU_JSON_NULL) jdocs = NULL;
      const char *documents_error = NULL;
      if (jdocs != NULL) {
        if (jdocs->kind != FEMU_JSON_ARRAY) {
          documents_error = "documents must be an array";
        } else {
          for (size_t i = 0U; i < jdocs->u.array_val.count; i++) {
            if (jdocs->u.array_val.items[i].kind != FEMU_JSON_STRING) {
              documents_error = fs_fmt(arena, "documents[%zu] must be a string", i);
              if (!documents_error) {
                return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
              }
              break;
            }
          }
        }
      }
      if (documents_error) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, documents_error);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jtx = femu_json_object_get(&jbody, femu_slice_from_cstr("transaction"));
      const femu_json_val_t *jrt = femu_json_object_get(&jbody, femu_slice_from_cstr("readTime"));
      const femu_json_val_t *jntx = femu_json_object_get(&jbody, femu_slice_from_cstr("newTransaction"));
      if (femu_fs_rest_selectors_conflict(jtx && jtx->kind != FEMU_JSON_NULL, jrt && jrt->kind != FEMU_JSON_NULL,
                                          jntx && jntx->kind != FEMU_JSON_NULL)) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                        "transaction, readTime and newTransaction are mutually exclusive");
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      /* No documents is an empty stream. */
      size_t bg_cnt = jdocs != NULL ? jdocs->u.array_val.count : 0U;
      femu_slice_t *bg_names = NULL;
      // tmt:ignore[comparison-boundary] the arena gives a usable pointer for a zero-size request, and nothing is written to it
      if (bg_cnt > 0U) {
        bg_names = (femu_slice_t *)femu_arena_alloc(arena, bg_cnt * sizeof(femu_slice_t));
        if (bg_names == NULL) {
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_fs_mask_t bmask = {NULL, 0U};
      const femu_json_val_t *jmask = femu_json_object_get(&jbody, femu_slice_from_cstr("mask"));
      if (jmask != NULL) {
        if (jmask->kind != FEMU_JSON_OBJECT) {
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        const femu_json_val_t *jfps = femu_json_object_get(jmask, femu_slice_from_cstr("fieldPaths"));
        if (jfps != NULL) {
          if (jfps->kind != FEMU_JSON_ARRAY) {
            return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          size_t mcnt = jfps->u.array_val.count;
          // tmt:ignore[comparison-boundary] an empty array gives an empty mask either way, and a mask with no paths projects nothing
          if (mcnt > 0U) {
            femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, mcnt * sizeof(femu_slice_t));
            if (arr == NULL) {
              return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
            }
            for (size_t m = 0U; m < mcnt; m++) {
              if (jfps->u.array_val.items[m].kind != FEMU_JSON_STRING) {
                return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
              }
              arr[m] = jfps->u.array_val.items[m].u.str_val;
            }
            bmask.field_paths = arr;
            bmask.count = mcnt;
          }
        }
      }

      femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &bmask, false);
      if (mask_err != FEMU_SVC_OK) {
        return reply_svc_err_stream(svc, mask_err, arena, out_status, out_reason, out_content_type, out_body);
      }

      /* Pre-validate all document paths and enforce `(proj, db)` scope boundary */
      for (size_t i = 0U; i < bg_cnt; i++) {
        bg_names[i] = jdocs->u.array_val.items[i].u.str_val;
        femu_doc_path_view_t dvw;
        if (fs_parse_doc_name(arena, bg_names[i], &dvw) != FEMU_PATH_OK) {
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_slice_eq(dvw.project_id, proj) || !femu_slice_eq(dvw.database_id, db)) {
          const char *detail = fs_fmt(arena, "document %.*s does not belong to database projects/%.*s/databases/%.*s",
                                      (int)bg_names[i].len, (const char *)bg_names[i].ptr, (int)proj.len,
                                      (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
          femu_svc_err_t err = detail != NULL ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, detail) : FEMU_SVC_ERR_OOM;
          return reply_svc_err_stream(svc, err, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_tx_entry_t *rtx = NULL;
      const femu_cow_btree_t *rtree = svc->firestore_store;
      femu_i128_t read_ns = eff_firestore_now(svc, proj, db, now);
      femu_slice_t new_tx_b64 = femu_slice_from_cstr("");
      femu_svc_err_t cerr = parse_json_read_consistency(svc, admin_bypass, proj, db, &jbody, database_missing, false,
                                                        now, arena, &rtx, &rtree, &read_ns, &new_tx_b64);
      if (cerr != FEMU_SVC_OK) {
        return reply_svc_err_stream(svc, cerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (!fs_batch_get_order(rtree, bg_names, bg_cnt, arena)) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      char rtime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
      svc_read_budget_t batch_budget;
      memset(&batch_budget, 0, sizeof(batch_budget));
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      (void)sbuf_put_byte(&rb, '[');
      size_t elem = 0U;
      // tmt:ignore[integer-threshold] a new transaction id is the base64 of its bytes, never a single character
      if (new_tx_b64.len > 0U) {
        (void)sbuf_puts(&rb, "{\"transaction\":\"");
        (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
        (void)sbuf_puts(&rb, "\"}");
        elem++;
      }
      for (size_t i = 0U; i < bg_cnt; i++) {
        femu_slice_t dname = bg_names[i];
        femu_doc_path_view_t dvw;
        (void)femu_firestore_parse_document_path(dname, &dvw);
        bool exists = false;
        femu_fs_doc_t doc;
        if (!load_stored_doc(rtree, dname, arena, &exists, &doc)) {
          sbuf_free(&rb);
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t rerr = check_firestore_rules_ex(svc,
                                                       &dvw,
                                                       FEMU_CEL_METHOD_GET,
                                                       &auth,
                                                       admin_bypass,
                                                       now,
                                                       exists ? &doc.fields_map : NULL,
                                                       false,
                                                       NULL,
                                                       false,
                                                       0LL,
                                                       false,
                                                       0LL,
                                                       rtree,
                                                       NULL,
                                                       FEMU_CEL_DOC_READS_SINGLE,
                                                       &batch_budget,
                                                       false,
                                                       arena);
        if (rerr != FEMU_SVC_OK) {
          sbuf_free(&rb);
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
          return reply_svc_err_stream(svc, rerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (rtx != NULL && !tx_record_doc_read(rtx, dname)) {
          sbuf_free(&rb);
          if (new_tx_b64.len > 0U) tx_slot_clear(rtx);
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (elem > 0U) (void)sbuf_put_byte(&rb, ',');
        elem++;
        if (exists) {
          femu_slice_t dj;
          if (!femu_fs_doc_to_json(&doc, bmask.count > 0U ? &bmask : NULL, arena, &dj)) {
            sbuf_free(&rb);
            if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
            return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          (void)sbuf_puts(&rb, "{\"found\":");
          (void)sbuf_put(&rb, dj.ptr, dj.len);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        } else {
          (void)sbuf_puts(&rb, "{\"missing\":");
          (void)sbuf_put_json_str(&rb, dname);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        }
      }
      (void)sbuf_put_byte(&rb, ']');
      if (!sbuf_finish_arena(&rb, out_body)) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5c. `:commit` (Atomic multi-write batch + all 6 `FieldTransform`s + `verify` + MVCC transactions!) */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("commit")) &&
        rp.segment_count == 6U) {
      femu_json_val_t jbody;
      /* Allow one refused level for diagnostics and two wrappers for the vector sentinel. */
      enum { COMMIT_JSON_DEPTH = 6U + 3U * (FEMU_MAX_NESTING_DEPTH + 1U + 2U) };
      _Static_assert(COMMIT_JSON_DEPTH <= FEMU_JSON_HARD_MAX_DEPTH, "Commit must stay within the JSON parser limit");
      const femu_json_parse_opts_t opts = {COMMIT_JSON_DEPTH, false};
      femu_json_err_t jerr = femu_json_parse_ex(req->body, arena, opts, &jbody, NULL);
      if (jerr == FEMU_JSON_ERR_OOM) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jwrites = femu_json_object_get(&jbody, femu_slice_from_cstr("writes"));
      if (jwrites != NULL && jwrites->kind == FEMU_JSON_NULL) jwrites = NULL;
      if (jwrites != NULL && jwrites->kind != FEMU_JSON_ARRAY) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "writes must be an array");
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      bool has_tx = false;
      femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
      const femu_json_val_t *jtx = femu_json_object_get(&jbody, femu_slice_from_cstr("transaction"));
      if (jtx != NULL && jtx->kind != FEMU_JSON_NULL) {
        if (jtx->kind != FEMU_JSON_STRING) {
          fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "transaction must be a base64 string");
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (jtx->u.str_val.len != 0U) {
          femu_crypto_err_t decoded = femu_base64_std_decode(jtx->u.str_val, arena, &tx_tok);
          if (decoded == FEMU_CRYPTO_ERR_OOM) {
            return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (decoded != FEMU_CRYPTO_OK) {
            svc_buf_t message;
            sbuf_init(&message, arena, 128U);
            (void)sbuf_puts(&message, "Invalid value at 'transaction' (TYPE_BYTES), Base64 decoding failed for ");
            (void)sbuf_put_json_str(&message, jtx->u.str_val);
            return fs_reply_list_diagnostic(&message, NULL, out_status, out_reason, out_content_type, out_body);
          }
          has_tx = true;
        }
      }

      size_t wcnt = jwrites != NULL ? jwrites->u.array_val.count : 0U;
      fs_write_op_t *ops = NULL;
      if (wcnt > 0U) {
        ops = (fs_write_op_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_write_op_t));
        if (ops == NULL) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t parse_err = fs_rest_parse_writes(svc, jwrites, ops, wcnt, arena, false);
        if (parse_err != FEMU_SVC_OK) {
          return reply_svc_err(svc, parse_err, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_cow_btree_t final_tree;
      fs_staged_write_t *staged = NULL;
      femu_i128_t commit_ns = now;
      bool has_mut = false;
      femu_tx_entry_t *matched_tx = NULL;
      femu_slice_t precond_target = {0};
      femu_svc_err_t serr = stage_write_batch(svc, FEMU_FS_ROUTE_COMMIT,
                                              proj,
                                              db,
                                              ops,
                                              wcnt,
                                              has_tx,
                                              tx_tok,
                                              &auth,
                                              admin_bypass,
                                              now,
                                              arena,
                                              &final_tree,
                                              &staged,
                                              &commit_ns,
                                              &has_mut,
                                              &matched_tx,
                                              has_tx ? NULL : &precond_target, true);
      if (serr != FEMU_SVC_OK) {
        if (precond_target.ptr) (void)fs_rest_write_precond_refusal(svc, serr, precond_target, false, arena);
        return reply_svc_err(svc, serr, arena, out_status, out_reason, out_content_type, out_body);
      }

      /* Format `CommitResponse` into `arena` BEFORE adopting `final_tree` so OOM leaves zero partial state! */
      char ctime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(commit_ns, true, ctime, NULL);
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      /* With no write there is no result and no commit time (`rest/mod.rs`, emulator profile). */
      (void)sbuf_puts(&rb, wcnt == 0U ? "{" : "{\"writeResults\":[");
      for (size_t i = 0U; i < wcnt; i++) {
        if (i > 0U) (void)sbuf_put_byte(&rb, ',');
        fs_put_write_result_json(&rb, &staged[i]);
      }
      if (wcnt > 0U) {
        (void)sbuf_puts(&rb, "],\"commitTime\":\"");
        (void)sbuf_puts(&rb, ctime);
        (void)sbuf_put_byte(&rb, '"');
      }
      (void)sbuf_put_byte(&rb, '}');
      if (!sbuf_finish_arena(&rb, out_body)) {
        femu_btree_destroy(&final_tree);
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_svc_err_t publish_error = try_commit_staged_write_batch(
          svc, proj, db, &final_tree, staged, wcnt, &auth, admin_bypass, has_mut, commit_ns, matched_tx);
      if (publish_error != FEMU_SVC_OK) {
        return reply_svc_err(svc, publish_error, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* The reference treats "/documents/" and "/documents" as the same document target. */
    if (collection_route && femu_fs_document_root_slash(rp.segment_count, rp.segments[rp.segment_count - 1U].len == 0U)) {
      rp.segment_count = 6U;
      collection_route = false;
    }

    /* 5d. Collection routes (`rp.segment_count >= 7`, odd segment count: `CreateDocument` & `ListDocuments`) */
    if (collection_route) {
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      // tmt:ignore[comparison-boundary,integer-threshold] the count is odd here: 7 builds an empty parent either way, and 9 or more exceeds 8 as well
      if (rp.segment_count > 7U) {
        svc_buf_t pr;
        sbuf_init(&pr, arena, 128U);
        for (size_t k = 6U; k + 1U < rp.segment_count; k++) {
          if (k > 6U) (void)sbuf_put_byte(&pr, '/');
          (void)sbuf_put(&pr, rp.segments[k].ptr, rp.segments[k].len);
        }
        if (!sbuf_finish_arena(&pr, &parent_rel)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t col_id = rp.segments[rp.segment_count - 1U];

      if (femu_slice_eq(req->method, femu_slice_from_cstr("POST"))) {
        /* `CreateDocument`: `?documentId={id}` or auto-generated ID */
        femu_value_t fields;
        bool body_oom = false;
        const char *body_problem = NULL;
        if (!parse_doc_fields_body_ex(req->body, arena, &fields, NULL, &body_oom, &body_problem)) {
          if (body_problem) return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", body_problem,
                                                  out_status, out_reason, out_content_type, out_body);
          return reply_svc_err(svc, body_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                               arena, out_status, out_reason, out_content_type, out_body);
        }
        char diagnostic[128];
        const char *problem = fs_identifier_problem(col_id, diagnostic);
        if (problem) return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", problem,
                                           out_status, out_reason, out_content_type, out_body);
        /* Resolve document syntax before looking up a syntactically valid database. */
        if (defer_database) {
          admit = fs_admit_database(svc, proj, db, arena);
          if (admit != FEMU_SVC_OK)
            return reply_svc_err(svc, admit, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t doc_id = femu_slice_from_cstr("");
        if (!femu_svc_get_qparam(&qp, "documentId", &doc_id) || doc_id.len == 0U) {
          char auto_id[FEMU_FS_AUTO_ID_LEN];
          if (!fs_generate_auto_id(auto_id)) {
            return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          doc_id = svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)auto_id, sizeof(auto_id)));
        }
        svc_buf_t dn;
        sbuf_init(&dn, arena, 256U);
        for (size_t k = 1U; k < rp.segment_count; k++) {
          (void)sbuf_put(&dn, rp.segments[k].ptr, rp.segments[k].len);
          (void)sbuf_put_byte(&dn, '/');
        }
        (void)sbuf_put(&dn, doc_id.ptr, doc_id.len);
        femu_slice_t doc_name;
        if (!sbuf_finish_arena(&dn, &doc_name)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }

        femu_fs_doc_t created;
        femu_svc_err_t cerr = femu_fs_create_doc(
            svc, doc_name, &fields, &auth, admin_bypass, now, arena, &created);
        if (cerr != FEMU_SVC_OK) {
          if (cerr == FEMU_SVC_ERR_ALREADY_EXISTS)
            (void)fs_rest_write_precond_refusal(svc, cerr, doc_name, true, arena);
          return reply_svc_err(svc, cerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_fs_doc_to_json(&created, NULL, arena, out_body)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
        /* `ListDocuments` */
        return rest_list_documents(svc, proj, db, parent_rel, col_id, &qp, req->query_raw, &auth, admin_bypass,
                                   database_missing, now, arena, out_status, out_reason, out_content_type, out_body);
      }
    }

    /* Decode the root and DELETE on a collection for the same path diagnostics as a document. */
    if (rp.custom_method.len == 0U &&
        (!collection_route || femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")))) {
      svc_buf_t dn;
      sbuf_init(&dn, arena, 256U);
      for (size_t k = 1U; k < rp.segment_count; k++) {
        if (k > 1U) (void)sbuf_put_byte(&dn, '/');
        (void)sbuf_put(&dn, rp.segments[k].ptr, rp.segments[k].len);
      }
      femu_slice_t doc_name;
      if (!sbuf_finish_arena(&dn, &doc_name)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (collection_route) {
        s_fs_refused_name = doc_name;
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
        femu_doc_path_view_t dvw;
        if (fs_parse_doc_name(arena, doc_name, &dvw) != FEMU_PATH_OK) {
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_fs_mask_t mask;
        femu_fs_precond_t pc_unused;
        if (!extract_query_masks_and_precond(&qp, "mask.fieldPaths", arena, &mask, &pc_unused)) {
          return reply_svc_err(svc, arena->allocation_failed ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                               arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &mask, false);
        if (mask_err != FEMU_SVC_OK) {
          return reply_svc_err(svc, mask_err, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t q_tx = femu_slice_from_cstr("");
        femu_slice_t q_rt = femu_slice_from_cstr("");
        bool has_q_tx = femu_svc_get_qparam(&qp, "transaction", &q_tx);
        bool has_q_rt = femu_svc_get_qparam(&qp, "readTime", &q_rt) && q_rt.len > 0U;
        if (has_q_tx && has_q_rt) {
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }

        const femu_cow_btree_t *rtree = svc->firestore_store;
        femu_tx_entry_t *rtx = NULL;
        if (has_q_rt) {
          femu_i128_t rns;
          if (femu_parse_rfc3339(q_rt, &rns, NULL) != FEMU_CLOCK_OK) {
            return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_svc_err_t err = fs_check_read_time(svc, proj, db, i128_to_ts(rns), now, &rns);
          if (err != FEMU_SVC_OK) {
            return reply_svc_err(svc, err, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (database_missing) {
            return reply_svc_err(svc, FEMU_SVC_ERR_NOT_FOUND, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_svc_err_t rte = lookup_read_time_tree(svc, proj, db, rns, &rtree);
          if (rte != FEMU_SVC_OK) {
            return reply_svc_err(svc, rte, arena, out_status, out_reason, out_content_type, out_body);
          }
        } else if (has_q_tx) {
          femu_slice_t tok_raw;
          femu_svc_err_t err = fs_decode_rest_transaction(svc, q_tx, arena, &tok_raw);
          if (err == FEMU_SVC_OK && database_missing) err = tx_refuse_missing_database_read(svc, proj, db, tok_raw);
          if (err == FEMU_SVC_OK && tok_raw.len == 0U) {
            err = fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "missing transaction");
          }
          if (err != FEMU_SVC_OK) {
            return reply_svc_err(svc, err, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_i128_t rns;
          femu_svc_err_t te = tx_touch_for_read(svc, proj, db, tok_raw, now, &rtx, &rtree, &rns);
          if (te != FEMU_SVC_OK) {
            return reply_svc_err(svc, te, arena, out_status, out_reason, out_content_type, out_body);
          }
        } else if (database_missing) {
          return reply_svc_err(svc, FEMU_SVC_ERR_NOT_FOUND, arena, out_status, out_reason, out_content_type, out_body);
        }
        bool exists = false;
        femu_fs_doc_t doc;
        if (!load_stored_doc(rtree, doc_name, arena, &exists, &doc)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t rerr = check_firestore_rules_ex(svc,
                                                       &dvw,
                                                       FEMU_CEL_METHOD_GET,
                                                       &auth,
                                                       admin_bypass,
                                                       now,
                                                       exists ? &doc.fields_map : NULL,
                                                       false,
                                                       NULL,
                                                       false,
                                                       0LL,
                                                       false,
                                                       0LL,
                                                       rtree,
                                                       NULL,
                                                       FEMU_CEL_DOC_READS_SINGLE,
                                                       NULL,
                                                       false,
                                                       arena);
        if (rerr != FEMU_SVC_OK) {
          return reply_svc_err(svc, rerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (rtx != NULL && !tx_record_doc_read(rtx, doc_name)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!exists) {
          return reply_json_err(arena, 404U, "Not Found", "NOT_FOUND", fs_doc_not_found_msg(arena, doc_name),
                                out_status, out_reason, out_content_type, out_body);
        }
        // tmt:ignore[comparison-boundary] apply_projection_mask treats a mask with no paths as none
        if (!femu_fs_doc_to_json(&doc, mask.count > 0U ? &mask : NULL, arena, out_body)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("PATCH"))) {
        femu_fs_mask_t umask;
        femu_fs_precond_t pc;
        femu_value_t fields;
        if (!extract_query_masks_and_precond(&qp, "updateMask.fieldPaths", arena, &umask, &pc) ||
            !parse_doc_fields_body(req->body, arena, &fields, NULL)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &umask, false);
        if (mask_err != FEMU_SVC_OK) {
          return reply_svc_err(svc, mask_err, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_fs_doc_t updated;
        femu_svc_err_t uerr = fs_update_doc(
            svc,
            doc_name,
            &fields,
            umask.count > 0U ? &umask : NULL,
            (pc.has_exists || pc.has_update_time) ? &pc : NULL,
            &auth,
            admin_bypass,
            now,
            arena,
            &updated,
            true);
        if (uerr != FEMU_SVC_OK) {
          return reply_svc_err(svc, uerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_fs_doc_to_json(&updated, NULL, arena, out_body)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE"))) {
        femu_fs_mask_t unused_m;
        femu_fs_precond_t pc;
        if (!extract_query_masks_and_precond(&qp, "mask.fieldPaths", arena, &unused_m, &pc) ||
            !fs_mask_paths_are_valid(&unused_m)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t derr = fs_delete_doc(
            svc,
            doc_name,
            (pc.has_exists || pc.has_update_time) ? &pc : NULL,
            &auth,
            admin_bypass,
            now,
            arena,
            true);
        if (derr != FEMU_SVC_OK) {
          return reply_svc_err(svc, derr, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        *out_body = femu_slice_from_cstr("{}");
        return true;
      }
    }

    /* No other method on a collection or document path is routed. */
    if (rp.custom_method.len == 0U) {
      return reply_not_found_text(out_status, out_reason, out_content_type, out_body);
    }
  }

  return false;
}

/* --- `h2c` gRPC Unary, Server-Streaming, & Bidirectional (`Listen` / `Write`) Dispatchers --- */

static uint32_t svc_err_to_grpc_code(const femu_services_t *svc, femu_svc_err_t err, const char **out_msg) {
  switch (err) {
    case FEMU_SVC_OK:                     *out_msg = ""; return FEMU_GRPC_OK;
    case FEMU_SVC_ERR_INVALID_ARGUMENT:   *out_msg = fs_err_text(svc, err, "Invalid argument"); return FEMU_GRPC_INVALID_ARGUMENT;
    case FEMU_SVC_ERR_NOT_FOUND:          *out_msg = fs_err_text(svc, err, "Document not found"); return FEMU_GRPC_NOT_FOUND;
    case FEMU_SVC_ERR_ALREADY_EXISTS:     *out_msg = fs_err_text(svc, err, "Document already exists"); return 6U; /* ALREADY_EXISTS */
    case FEMU_SVC_ERR_PERMISSION_DENIED:
      *out_msg = fs_err_text(svc, err, "Missing or insufficient permissions.");
      return 7U; /* PERMISSION_DENIED */
    case FEMU_SVC_ERR_RESOURCE_EXHAUSTED: *out_msg = "Resource exhausted"; return FEMU_GRPC_RESOURCE_EXHAUSTED;
    case FEMU_SVC_ERR_FAILED_PRECONDITION:*out_msg = fs_err_text(svc, err, "Precondition failed"); return 9U; /* FAILED_PRECONDITION */
    case FEMU_SVC_ERR_ABORTED:            *out_msg = "Transaction aborted"; return FEMU_GRPC_ABORTED;
    case FEMU_SVC_ERR_CONTENTION:         *out_msg = FS_TX_TOO_MUCH_CONTENTION; return FEMU_GRPC_ABORTED;
    case FEMU_SVC_ERR_DEADLOCK:           *out_msg = FS_TX_CROSS_TRANSACTION_CONTENTION; return FEMU_GRPC_ABORTED;
    case FEMU_SVC_ERR_UNIMPLEMENTED:      *out_msg = "Unimplemented"; return FEMU_GRPC_UNIMPLEMENTED;
    case FEMU_SVC_ERR_UNAUTHENTICATED:    *out_msg = fs_err_text(svc, err, "Unauthenticated"); return 16U;
    default:                              *out_msg = "Internal error"; return FEMU_GRPC_INTERNAL;
  }
}

static bool sbuf_put_grpc_frame(svc_buf_t *wire, const uint8_t *pb_ptr, size_t pb_len) {
  if (pb_len > (size_t)UINT32_MAX) {
    wire->oom = true;
    return false;
  }
  if (wire->listen_sink) {
    if (pb_len > FEMU_LISTEN_BLOCK_BYTES - 5U) return false;
    if (femu_listen_block_full(wire->len, pb_len + 5U, FEMU_LISTEN_BLOCK_BYTES)) {
      if (!wire->listen_sink->append(wire->listen_sink->ctx, wire->buf, wire->len)) return false;
      wire->len = 0U;
    }
  }
  uint8_t hdr[5];
  femu_grpc_write_frame_header(hdr, 0U, (uint32_t)pb_len);
  if (!sbuf_put(wire, hdr, 5U)) return false;
  return pb_len == 0U || sbuf_put(wire, pb_ptr, pb_len);
}

static bool sbuf_finish_heap(svc_buf_t *b, uint8_t **out_heap, size_t *out_len) {
  if (b->oom) {
    sbuf_free(b);
    *out_heap = NULL;
    *out_len = 0U;
    return false;
  }
  if (b->buf == NULL) {
    b->buf = (uint8_t *)malloc(1U);
    if (b->buf == NULL) {
      *out_heap = NULL;
      *out_len = 0U;
      return false;
    }
  }
  *out_heap = b->buf;
  *out_len = b->len;
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
  return true;
}

/* Parse `"projects/{proj}/databases/{db}"` */
static bool parse_database_resource_name(femu_slice_t db_res,
                                         femu_slice_t *out_proj,
                                         femu_slice_t *out_db) {
  if (db_res.len < 21U || memcmp(db_res.ptr, "projects/", 9U) != 0) return false;
  size_t p_st = 9U;
  size_t p_end = p_st;
  while (p_end < db_res.len && db_res.ptr[p_end] != '/') p_end++;
  if (p_end == p_st || p_end + 11U >= db_res.len ||
      memcmp(db_res.ptr + p_end, "/databases/", 11U) != 0) {
    return false;
  }
  size_t d_st = p_end + 11U;
  for (size_t i = d_st; i < db_res.len; i++) {
    if (db_res.ptr[i] == '/') return false;
  }
  *out_proj = femu_slice_from_bytes(db_res.ptr + p_st, p_end - p_st);
  *out_db = femu_slice_from_bytes(db_res.ptr + d_st, db_res.len - d_st);
  return out_db->len > 0U;
}

/* Parse `"projects/{proj}/databases/{db}/documents[/{parent_doc}]"` */
static bool parse_parent_resource_name(femu_slice_t parent_res,
                                       femu_slice_t *out_proj,
                                       femu_slice_t *out_db,
                                       femu_slice_t *out_parent_rel) {
  if (parent_res.len < 31U || memcmp(parent_res.ptr, "projects/", 9U) != 0) return false;
  size_t p_st = 9U;
  size_t p_end = p_st;
  while (p_end < parent_res.len && parent_res.ptr[p_end] != '/') p_end++;
  if (p_end == p_st || p_end + 11U >= parent_res.len ||
      memcmp(parent_res.ptr + p_end, "/databases/", 11U) != 0) {
    return false;
  }
  size_t d_st = p_end + 11U;
  size_t d_end = d_st;
  while (d_end < parent_res.len && parent_res.ptr[d_end] != '/') d_end++;
  if (d_end == d_st || d_end + 10U > parent_res.len ||
      memcmp(parent_res.ptr + d_end, "/documents", 10U) != 0) {
    return false;
  }
  *out_proj = femu_slice_from_bytes(parent_res.ptr + p_st, p_end - p_st);
  *out_db = femu_slice_from_bytes(parent_res.ptr + d_st, d_end - d_st);
  size_t after_docs = d_end + 10U;
  if (after_docs == parent_res.len) {
    *out_parent_rel = femu_slice_from_cstr("");
    return true;
  }
  if (parent_res.ptr[after_docs] != '/' || after_docs + 1U >= parent_res.len) return false;
  femu_slice_t rel =
      femu_slice_from_bytes(parent_res.ptr + after_docs + 1U, parent_res.len - after_docs - 1U);
  /* Parent document relative path must have an even number of segments (`col/doc[/col/doc...]`) */
  size_t slashes = 0U;
  for (size_t i = 0U; i < rel.len; i++) {
    if (rel.ptr[i] == '/') {
      if (i == 0U || i + 1U == rel.len || rel.ptr[i - 1U] == '/') return false;
      slashes++;
    }
  }
  if ((slashes % 2U) != 1U) return false;
  *out_parent_rel = rel;
  return true;
}

static bool pb_parse_timestamp(femu_slice_t pb, bool read_selector, femu_timestamp_t *out_ts) {
  memset(out_ts, 0, sizeof(*out_ts));
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (wt == 0U && (fno == 1U || fno == 2U)) {
      uint64_t tv = 0ULL;
      uint32_t tvn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &tv, &tvn) != 0U) {
        return false;
      }
      if (fno == 1U) out_ts->seconds = (int64_t)tv;
      else {
        if (!read_selector && tv >= 1000000000ULL) return false;
        out_ts->nanos = (uint32_t)tv;
      }
      pos = tvn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_timestamp_msg(femu_slice_t pb, femu_timestamp_t *out_ts) {
  return pb_parse_timestamp(pb, false, out_ts);
}

static bool pb_parse_int64_wrapper(femu_slice_t pb, int64_t *out_val) {
  *out_val = 0LL;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 0U) {
      uint64_t v = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &v, &vn) != 0U) {
        return false;
      }
      *out_val = (int64_t)v;
      pos = vn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_int32_wrapper(femu_slice_t pb, int32_t *out_val) {
  int64_t v64 = 0LL;
  if (!pb_parse_int64_wrapper(pb, &v64)) return false;
  *out_val = (int32_t)v64;
  return true;
}

static bool pb_parse_double_wrapper(femu_slice_t pb, double *out_val) {
  *out_val = 0.0;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 1U) {
      if (lim - pos < 8U) return false;
      memcpy(out_val, pb.ptr + pos, 8U);
      pos += 8U;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_mask_msg(femu_slice_t pb, femu_arena_t *arena, femu_fs_mask_t *out_mask) {
  memset(out_mask, 0, sizeof(*out_mask));
  femu_slice_t fps[32];
  size_t cnt = 0U;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      if (cnt < 32U) fps[cnt++] = femu_slice_from_bytes(pb.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (cnt > 0U) {
    femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, cnt * sizeof(femu_slice_t));
    if (arr == NULL) return false;
    memcpy(arr, fps, cnt * sizeof(femu_slice_t));
    out_mask->field_paths = arr;
    out_mask->count = cnt;
  }
  /* Same grammar as the REST masks: a malformed path is INVALID_ARGUMENT. */
  return fs_mask_paths_are_valid(out_mask);
}

static bool pb_parse_precond_msg(femu_slice_t pb, femu_fs_precond_t *out_pc) {
  memset(out_pc, 0, sizeof(*out_pc));
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U) {
      if (wt != 0U || out_pc->has_update_time) return false;
      uint64_t v = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &v, &vn) != 0U) {
        return false;
      }
      out_pc->has_exists = true;
      out_pc->exists = (v != 0ULL);
      pos = vn;
    } else if (fno == 2U) {
      if (wt != 2U || out_pc->has_exists) return false;
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_timestamp_msg(femu_slice_from_bytes(pb.ptr + pf, (size_t)(pl - pf)), &out_pc->update_time)) {
        return false;
      }
      out_pc->has_update_time = true;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_decode_field_ref(femu_slice_t pb, femu_arena_t *arena, femu_slice_t *out_fp) {
  *out_fp = femu_slice_from_cstr("");
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 2U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      *out_fp = svc_arena_dup(arena, femu_slice_from_bytes(pb.ptr + pf, (size_t)(pl - pf)));
      if ((pl > pf) && out_fp->ptr == NULL) return false;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_field_ref_msg(femu_slice_t pb, femu_arena_t *arena, femu_slice_t *out_fp) {
  return pb_decode_field_ref(pb, arena, out_fp) && out_fp->len != 0U;
}

static bool pb_parse_tx_options_msg(femu_slice_t pb,
                                    bool default_read_only,
                                    femu_arena_t *arena,
                                    parsed_tx_opts_t *out) {
  memset(out, 0, sizeof(*out));
  out->is_read_only = default_read_only;
  bool seen_ro = false, seen_rw = false;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 2U && wt == 2U) {
      /* `ReadOnly read_only = 2` (`google.protobuf.Timestamp read_time = 2`) */
      if (seen_rw) return false;
      seen_ro = true;
      out->is_read_only = true;
      out->mode_read_only = true;
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 2U && sw == 2U) {
          uint32_t tpf = 0U, tpl = 0U;
          femu_timestamp_t rts;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &tpf, &tpl) != 0U ||
              !pb_parse_timestamp_msg(femu_slice_from_bytes(pb.ptr + tpf, (size_t)(tpl - tpf)), &rts)) {
            return false;
          }
          out->has_read_time = true;
          out->read_time_ns = femu_i128_from_sec_nanos(rts.seconds, rts.nanos);
          sp = tpl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
    } else if (fno == 3U && wt == 2U) {
      /* `ReadWrite read_write = 3` (`bytes retry_transaction = 1`) */
      if (seen_ro) return false;
      seen_rw = true;
      out->is_read_only = false;
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 1U && sw == 2U) {
          uint32_t rpf = 0U, rpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &rpf, &rpl) != 0U) {
            return false;
          }
          out->retry_tok = svc_arena_dup(arena, femu_slice_from_bytes(pb.ptr + rpf, (size_t)(rpl - rpf)));
          sp = rpl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_array_value_msg(femu_slice_t pb, femu_arena_t *arena, femu_value_t *out_arr) {
  memset(out_arr, 0, sizeof(*out_arr));
  out_arr->kind = FEMU_VAL_ARRAY;
  femu_slice_t owned = svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  size_t cnt = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      cnt++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (cnt == 0U) return true;
  femu_value_t *items = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
  if (items == NULL) return false;
  size_t idx = 0U;
  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next);
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl);
      if (fs_decode_pb_value(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, &items[idx]) !=
          FEMU_CODEC_OK) {
        return false;
      }
      idx++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn);
      pos = sn;
    }
  }
  out_arr->u.array_val.items = items;
  out_arr->u.array_val.count = idx;
  return true;
}

static bool pb_parse_field_transform_msg(femu_slice_t pb,
                                         femu_arena_t *arena,
                                         femu_field_transform_t *out_tf) {
  memset(out_tf, 0, sizeof(*out_tf));
  femu_slice_t owned = svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;
  int seen_ops = 0;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      out_tf->field_path = femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else if (fno == 2U && wt == 0U) {
      uint64_t sv = 0ULL;
      uint32_t svn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &sv, &svn) != 0U ||
          sv != 1ULL) {
        return false;
      }
      out_tf->kind = FEMU_FT_REQUEST_TIME;
      seen_ops++;
      pos = svn;
    } else if ((fno == 3U || fno == 4U || fno == 5U) && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          fs_decode_pb_value(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, &out_tf->operand) !=
              FEMU_CODEC_OK) {
        return false;
      }
      if (out_tf->operand.kind != FEMU_VAL_INT64 && out_tf->operand.kind != FEMU_VAL_DOUBLE) {
        return false;
      }
      out_tf->kind = fno == 3U ? FEMU_FT_INCREMENT
                               : (fno == 4U ? FEMU_FT_MAXIMUM : FEMU_FT_MINIMUM);
      seen_ops++;
      pos = pl;
    } else if ((fno == 6U || fno == 7U) && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_array_value_msg(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, &out_tf->operand)) {
        return false;
      }
      out_tf->kind = (fno == 6U) ? FEMU_FT_APPEND_MISSING : FEMU_FT_REMOVE_ALL;
      seen_ops++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return out_tf->field_path.len > 0U && seen_ops == 1;
}

static bool pb_parse_write_msg(femu_slice_t pb, femu_arena_t *arena, fs_write_op_t *out_op) {
  memset(out_op, 0, sizeof(*out_op));
  femu_slice_t owned = svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;

  /* First pass: count `update_transforms` (`7`) or `DocumentTransform.field_transforms` (`6.2`) */
  size_t utr_cnt = 0U;
  femu_slice_t tr_msg = femu_slice_from_bytes(NULL, 0U);
  bool has_tr_msg = false;
  int main_ops = 0;

  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (wt == 2U && (fno == 1U || fno == 2U || fno == 5U || fno == 6U || fno == 7U)) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      if (fno == 7U) {
        utr_cnt++;
      } else {
        main_ops++;
        if (fno == 6U) {
          has_tr_msg = true;
          tr_msg = femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf));
        }
      }
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (main_ops != 1 || utr_cnt > 500U) return false;
  if (has_tr_msg && utr_cnt > 0U) return false;

  femu_field_transform_t *utrs = NULL;
  size_t utr_idx = 0U;
  if (utr_cnt > 0U) {
    utrs = (femu_field_transform_t *)femu_arena_alloc(arena, utr_cnt * sizeof(femu_field_transform_t));
    if (utrs == NULL) return false;
  }

  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next);
    pos = next;
    if (wt == 2U && (fno >= 1U && fno <= 7U)) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      femu_slice_t sl = femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf));
      pos = pl;
      if (fno == 1U) {
        out_op->kind = FEMU_WOP_UPDATE;
        if (!femu_fs_pb_to_doc_fields(sl, arena, &out_op->doc_name, &out_op->update_fields)) {
          return false;
        }
      } else if (fno == 2U) {
        out_op->kind = FEMU_WOP_DELETE;
        out_op->doc_name = sl;
      } else if (fno == 3U) {
        if (!pb_parse_mask_msg(sl, arena, &out_op->update_mask)) return false;
        out_op->has_update_mask = true;
      } else if (fno == 4U) {
        if (!pb_parse_precond_msg(sl, &out_op->precond)) return false;
        out_op->has_precond = (out_op->precond.has_exists || out_op->precond.has_update_time);
      } else if (fno == 5U) {
        out_op->kind = FEMU_WOP_VERIFY;
        out_op->doc_name = sl;
      } else if (fno == 6U) {
        out_op->kind = FEMU_WOP_TRANSFORM;
        /* Parse `DocumentTransform { 1: string document, 2: repeated FieldTransform field_transforms }` */
        size_t dt_cnt = 0U;
        uint32_t dp = 0U, dlim = (uint32_t)tr_msg.len;
        while (dp < dlim) {
          uint32_t df = 0U, dn = 0U;
          uint8_t dw = 0U;
          if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &df, &dw, &dn) != 0U) {
            return false;
          }
          dp = dn;
          if (df == 1U && dw == 2U) {
            uint32_t dpf = 0U, dpl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &dpf, &dpl) != 0U) {
              return false;
            }
            out_op->doc_name = femu_slice_from_bytes(tr_msg.ptr + dpf, (size_t)(dpl - dpf));
            dp = dpl;
          } else if (df == 2U && dw == 2U) {
            uint32_t dpf = 0U, dpl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &dpf, &dpl) != 0U) {
              return false;
            }
            dt_cnt++;
            dp = dpl;
          } else {
            uint32_t dsn = 0U;
            if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dw, dp, dlim, &dsn) != 0U) {
              return false;
            }
            dp = dsn;
          }
        }
        if (dt_cnt == 0U || dt_cnt > 500U || out_op->doc_name.len == 0U) return false;
        femu_field_transform_t *dtfs =
            (femu_field_transform_t *)femu_arena_alloc(arena, dt_cnt * sizeof(femu_field_transform_t));
        if (dtfs == NULL) return false;
        size_t di = 0U;
        dp = 0U;
        while (dp < dlim) {
          uint32_t df = 0U, dn = 0U;
          uint8_t dw = 0U;
          (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &df, &dw, &dn);
          dp = dn;
          if (df == 2U && dw == 2U) {
            uint32_t dpf = 0U, dpl = 0U;
            (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &dpf, &dpl);
            if (!pb_parse_field_transform_msg(
                    femu_slice_from_bytes(tr_msg.ptr + dpf, (size_t)(dpl - dpf)), arena, &dtfs[di])) {
              return false;
            }
            di++;
            dp = dpl;
          } else {
            uint32_t dsn = 0U;
            (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dw, dp, dlim, &dsn);
            dp = dsn;
          }
        }
        out_op->transforms = dtfs;
        out_op->transform_count = di;
      } else if (fno == 7U) {
        if (!pb_parse_field_transform_msg(sl, arena, &utrs[utr_idx])) return false;
        utr_idx++;
      }
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (utr_cnt > 0U) {
    if (out_op->kind != FEMU_WOP_UPDATE) return false;
    out_op->transforms = utrs;
    out_op->transform_count = utr_idx;
  }
  return out_op->doc_name.len > 0U;
}

static bool encode_pb_write_result_msg(svc_buf_t *b, uint32_t field_no, const fs_staged_write_t *sw) {
  svc_buf_t sub;
  sbuf_init(&sub, b->arena, 64U);
  if (!sw->omit_update_time && !encode_pb_timestamp_msg(&sub, 1U, sw->update_time)) {
    sbuf_free(&sub);
    return false;
  }
  for (size_t t = 0U; t < sw->transform_result_count; t++) {
    svc_buf_t vb;
    sbuf_init(&vb, b->arena, 32U);
    if (!encode_pb_value(&vb, &sw->transform_results[t], 0U) ||
        !sbuf_put_tag_len(&sub, 2U, vb.len) || !sbuf_put(&sub, vb.buf, vb.len)) {
      sbuf_free(&vb);
      sbuf_free(&sub);
      return false;
    }
    sbuf_free(&vb);
  }
  bool ok = sbuf_put_tag_len(b, field_no, sub.len) && sbuf_put(b, sub.buf, sub.len);
  sbuf_free(&sub);
  return ok;
}

static bool pb_parse_filter_msg(femu_slice_t pb,
                                femu_arena_t *arena,
                                uint32_t depth,
                                femu_query_filter_t *out) {
  if (depth > 16U) return false;
  memset(out, 0, sizeof(*out));
  femu_slice_t owned = svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;
  int seen = 0;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (wt == 2U && (fno == 1U || fno == 2U || fno == 3U)) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      femu_slice_t sub = femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf));
      pos = pl;
      seen++;
      if (fno == 1U) {
        /* `CompositeFilter { 1: Operator op (1=AND, 2=OR), 2: repeated Filter filters }` */
        uint64_t cop = 0ULL;
        size_t scnt = 0U;
        uint32_t sp = 0U, slim = (uint32_t)sub.len;
        while (sp < slim) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &sf, &sw, &sn) != 0U) {
            return false;
          }
          sp = sn;
          if (sf == 1U && sw == 0U) {
            uint32_t vn = 0U;
            if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &cop, &vn) != 0U) {
              return false;
            }
            sp = vn;
          } else if (sf == 2U && sw == 2U) {
            uint32_t spf = 0U, spl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl) != 0U) {
              return false;
            }
            scnt++;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)sub.ptr, slim, sw, sp, slim, &ssn) != 0U) {
              return false;
            }
            sp = ssn;
          }
        }
        if (cop != 1ULL && cop != 2ULL) return fs_decode_refuse("Unsupported CompositeFilter operator.");
        out->kind = (cop == 1ULL) ? FEMU_FILTER_AND : FEMU_FILTER_OR;
        femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(
            arena, (scnt == 0U ? 1U : scnt) * sizeof(femu_query_filter_t));
        if (subs == NULL) return false;
        size_t si = 0U;
        sp = 0U;
        while (sp < slim) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &sf, &sw, &sn);
          sp = sn;
          if (sf == 2U && sw == 2U) {
            uint32_t spf = 0U, spl = 0U;
            (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl);
            if (!pb_parse_filter_msg(
                    femu_slice_from_bytes(sub.ptr + spf, (size_t)(spl - spf)), arena, depth + 1U, &subs[si])) {
              return false;
            }
            si++;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)sub.ptr, slim, sw, sp, slim, &ssn);
            sp = ssn;
          }
        }
        out->subfilters = subs;
        out->sub_count = si;
      } else if (fno == 2U) {
        /* `FieldFilter { 1: FieldReference field, 2: Operator op, 3: Value value }` */
        out->kind = FEMU_FILTER_FIELD;
        bool has_val = false;
        femu_slice_t value_wire = {0};
        uint64_t fop = 0ULL;
        uint32_t sp = 0U, slim = (uint32_t)sub.len;
        while (sp < slim) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &sf, &sw, &sn) != 0U) {
            return false;
          }
          sp = sn;
          if (sf == 1U && sw == 2U) {
            uint32_t spf = 0U, spl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl) != 0U ||
                !pb_decode_field_ref(
                    femu_slice_from_bytes(sub.ptr + spf, (size_t)(spl - spf)), arena, &out->field_path)) {
              return false;
            }
            sp = spl;
          } else if (sf == 2U && sw == 0U) {
            uint32_t vn = 0U;
            if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &fop, &vn) != 0U) {
              return false;
            }
            sp = vn;
          } else if (sf == 3U && sw == 2U) {
            uint32_t spf = 0U, spl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl) != 0U) return false;
            value_wire = femu_slice_from_bytes(sub.ptr + spf, (size_t)(spl - spf));
            has_val = true;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)sub.ptr, slim, sw, sp, slim, &ssn) != 0U) {
              return false;
            }
            sp = ssn;
          }
        }
        uint32_t decision = femu_listen_filter_operator(out->field_path.len != 0U, fop, has_val);
        if (decision == FEMU_FILTER_NO_PATH) return fs_decode_refuse(FS_DECODE_EMPTY_PATH);
        if (decision == FEMU_FILTER_BAD_OPERATOR) return fs_decode_refuse("Unknown FieldFilter operator.");
        if (decision == FEMU_FILTER_NO_VALUE) return fs_decode_refuse("Cannot convert firestore.v1.Value with type unset.");
        if (fs_decode_pb_value(value_wire, arena, &out->value) != FEMU_CODEC_OK ||
            !fs_query_map_size_valid(out->field_path, &out->value, arena)) return false;
        out->fop = (femu_query_fop_t)fop;
      } else {
        /* `UnaryFilter { 1: Operator op (2..5), 2: FieldReference field }` */
        out->kind = FEMU_FILTER_UNARY;
        bool operand = false;
        uint64_t uop = 0ULL;
        uint32_t sp = 0U, slim = (uint32_t)sub.len;
        while (sp < slim) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &sf, &sw, &sn) != 0U) {
            return false;
          }
          sp = sn;
          if (sf == 1U && sw == 0U) {
            uint32_t vn = 0U;
            if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &uop, &vn) != 0U) {
              return false;
            }
            sp = vn;
          } else if (sf == 2U && sw == 2U) {
            uint32_t spf = 0U, spl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl) != 0U ||
                !pb_decode_field_ref(
                    femu_slice_from_bytes(sub.ptr + spf, (size_t)(spl - spf)), arena, &out->field_path)) {
              return false;
            }
            operand = true;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)sub.ptr, slim, sw, sp, slim, &ssn) != 0U) {
              return false;
            }
            sp = ssn;
          }
        }
        uint32_t decision = femu_listen_unary_operator(operand, fs_field_path_is_valid(out->field_path), uop);
        if (decision == FEMU_FILTER_NO_OPERAND) return fs_decode_refuse("Unsupported UnaryFilter operand type (non-FIELD).");
        if (decision == FEMU_FILTER_NO_PATH) return fs_decode_refuse(fs_field_path_refusal(arena, out->field_path));
        if (decision == FEMU_FILTER_BAD_OPERATOR) return fs_decode_refuse("Unknown UnaryFilter operator.");
        out->uop = (femu_query_uop_t)uop;
      }
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (seen == 0) return fs_decode_refuse("Unknown Filter type.");
  return seen == 1;
}

static bool pb_parse_cursor_msg(femu_slice_t pb, femu_arena_t *arena, femu_query_cursor_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t owned = svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;
  size_t cnt = 0U;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      cnt++;
      pos = pl;
    } else if (fno == 2U && wt == 0U) {
      uint64_t bv = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &bv, &vn) != 0U) {
        return false;
      }
      out->before = (bv != 0ULL);
      pos = vn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_value_t));
  if (vs == NULL) return false;
  size_t idx = 0U;
  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next);
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl);
      if (fs_decode_pb_value(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, &vs[idx]) !=
          FEMU_CODEC_OK) {
        return false;
      }
      idx++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn);
      pos = sn;
    }
  }
  out->present = true;
  out->values = vs;
  out->value_count = idx;
  return true;
}

static bool pb_parse_structured_query_counted(femu_slice_t pb,
                                              femu_slice_t parent_rel,
                                              femu_arena_t *arena,
                                              femu_structured_query_t *out,
                                              size_t *selectors,
                                              bool partition) {
  memset(out, 0, sizeof(*out));
  if (parent_rel.len > 0U) {
    out->parent_doc = svc_arena_dup(arena, parent_rel);
    if (out->parent_doc.ptr == NULL) return false;
  }
  femu_slice_t owned = svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;

  size_t ord_cnt = 0U;
  size_t from_cnt = 0U;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 2U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      from_cnt++;
      pos = pl;
    } else if (fno == 4U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      ord_cnt++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (selectors) *selectors = from_cnt;
  if (from_cnt > 1U) return false;

  femu_query_order_t *ords = NULL;
  size_t ord_idx = 0U;
  if (ord_cnt > 0U) {
    ords = (femu_query_order_t *)femu_arena_alloc(arena, ord_cnt * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
  }

  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next);
    pos = next;
    if (fno == 1U && wt == 2U) {
      /* `Projection select = 1` (`repeated FieldReference fields = 2`) */
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      out->select_present = true;
      femu_slice_t fps[32];
      size_t sc = 0U;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 2U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          femu_slice_t fp;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_parse_field_ref_msg(femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), arena, &fp)) {
            return false;
          }
          if (sc < 32U) fps[sc++] = fp;
          sp = spl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
      if (sc > 0U) {
        femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, sc * sizeof(femu_slice_t));
        if (arr == NULL) return false;
        memcpy(arr, fps, sc * sizeof(femu_slice_t));
        out->select_mask.field_paths = arr;
        out->select_mask.count = sc;
      }
    } else if (fno == 2U && wt == 2U) {
      /* `CollectionSelector { 2: string collection_id, 3: bool all_descendants }` */
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 2U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U) {
            return false;
          }
          out->collection_id = femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf));
          sp = spl;
        } else if (sf == 3U && sw == 0U) {
          uint64_t ad = 0ULL;
          uint32_t vn = 0U;
          if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &ad, &vn) != 0U) {
            return false;
          }
          out->all_descendants = (ad != 0ULL);
          sp = vn;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
    } else if (fno == 3U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      femu_query_filter_t *wf = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
      if (wf == NULL ||
          FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_filter_msg(femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, 0U, wf)) {
        return false;
      }
      out->where = wf;
      pos = pl;
    } else if (fno == 4U && wt == 2U) {
      /* `Order { 1: FieldReference field, 2: Direction direction (1=ASC, 2=DESC) }` */
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl);
      pos = pl;
      memset(&ords[ord_idx], 0, sizeof(ords[ord_idx]));
      uint64_t direction = 0U;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 1U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_decode_field_ref(
                  femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), arena, &ords[ord_idx].field_path) ||
              (!partition && ords[ord_idx].field_path.len == 0U)) {
            return false;
          }
          sp = spl;
        } else if (sf == 2U && sw == 0U) {
          uint32_t vn = 0U;
          if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &direction, &vn) != 0U) {
            return false;
          }
          sp = vn;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
      if (partition) {
        /* A repeated enum uses the final int32 value, as in the generated protobuf decoder. */
        int32_t value = (int32_t)(uint32_t)direction;
        uint32_t order = femu_partition_grpc_order(value, ords[ord_idx].field_path.len != 0U);
        if (order == FEMU_PARTITION_BAD_DIRECTION)
          return fs_decode_refuse(fs_fmt(arena, "invalid query: unknown order direction %d", (int)value));
        if (order == FEMU_PARTITION_EMPTY_FIELD) return fs_decode_refuse(FS_DECODE_EMPTY_PATH);
        /* Finish this clause before decoding the direction of the next one. */
        if (!fs_field_path_is_valid(ords[ord_idx].field_path))
          return fs_decode_refuse(fs_field_path_refusal(arena, ords[ord_idx].field_path));
        ords[ord_idx].descending = order == FEMU_PARTITION_DESC;
      } else {
        if (ords[ord_idx].field_path.len == 0U) return false;
        ords[ord_idx].descending = direction == 2U;
      }
      ord_idx++;
    } else if (fno == 5U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      int32_t lim_v = 0;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_int32_wrapper(femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), &lim_v)) {
        return false;
      }
      if (lim_v < 0) return fs_decode_refuse("limit is negative");
      out->has_limit = true;
      out->limit = (uint32_t)lim_v;
      pos = pl;
    } else if (fno == 6U && wt == 0U) {
      uint64_t off_v = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &off_v, &vn) != 0U) {
        return false;
      }
      if ((int32_t)off_v < 0) return fs_decode_refuse("offset is negative");
      out->offset = (uint32_t)(int32_t)off_v;
      pos = vn;
    } else if ((fno == 7U || fno == 8U) && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_cursor_msg(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)),
              arena,
              fno == 7U ? &out->start_at : &out->end_at)) {
        return false;
      }
      pos = pl;
    } else if (fno == 9U && wt == 2U) {
      /* `FindNearest { 1: FieldReference vector_field, 2: Value query_vector, 3: DistanceMeasure,
       *               4: Int32Value limit, 5: string distance_result_field, 6: DoubleValue distance_threshold }` */
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      out->find_nearest.present = true;
      bool has_qv = false, has_lim = false;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 1U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_parse_field_ref_msg(
                  femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)),
                  arena,
                  &out->find_nearest.vector_field)) {
            return false;
          }
          sp = spl;
        } else if (sf == 2U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          femu_value_t qv;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              fs_decode_pb_value(
                  femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), arena, &qv) !=
                  FEMU_CODEC_OK ||
              qv.kind != FEMU_VAL_VECTOR) {
            return false;
          }
          out->find_nearest.query_dims = qv.u.vector_val.dims;
          out->find_nearest.query_dim_count = qv.u.vector_val.count;
          has_qv = true;
          sp = spl;
        } else if (sf == 3U && sw == 0U) {
          uint64_t dm = 0ULL;
          uint32_t vn = 0U;
          if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &dm, &vn) != 0U ||
              dm < 1ULL || dm > 3ULL) {
            return false;
          }
          out->find_nearest.measure = (femu_distance_measure_t)dm;
          sp = vn;
        } else if (sf == 4U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          int32_t fl = 0;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_parse_int32_wrapper(femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), &fl)) {
            return false;
          }
          if (!femu_find_nearest_valid_limit((int64_t)fl)) {
            return fs_decode_refuse(FS_DECODE_NEAREST_LIMIT);
          }
          out->find_nearest.limit = (uint32_t)fl;
          has_lim = true;
          sp = spl;
        } else if (sf == 5U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U) {
            return false;
          }
          out->find_nearest.distance_result_field =
              femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf));
          sp = spl;
        } else if (sf == 6U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          double dth = 0.0;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_parse_double_wrapper(femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), &dth) ||
              !isfinite(dth)) {
            return false;
          }
          out->find_nearest.has_distance_threshold = true;
          out->find_nearest.distance_threshold = dth;
          sp = spl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
      if (!has_qv || !has_lim || out->find_nearest.vector_field.len == 0U ||
          out->find_nearest.measure == FEMU_DIST_UNSPECIFIED) {
        return false;
      }
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  out->order_by = ords;
  out->order_count = ord_idx;
  return true;
}

static bool pb_parse_structured_query_msg(femu_slice_t pb, femu_slice_t parent_rel,
                                          femu_arena_t *arena, femu_structured_query_t *out) {
  return pb_parse_structured_query_counted(pb, parent_rel, arena, out, NULL, false);
}

static bool pb_parse_structured_agg_query_msg(femu_slice_t pb,
                                              femu_slice_t parent_rel,
                                              femu_arena_t *arena,
                                              femu_structured_query_t *out_sq,
                                              femu_aggregation_t out_aggs[5],
                                              size_t *out_agg_cnt) {
  memset(out_sq, 0, sizeof(*out_sq));
  if (parent_rel.len > 0U) {
    out_sq->parent_doc = svc_arena_dup(arena, parent_rel);
    if (out_sq->parent_doc.ptr == NULL) return false;
  }
  *out_agg_cnt = 0U;
  femu_slice_t owned = svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;

  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_structured_query_msg(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), parent_rel, arena, out_sq)) {
        return false;
      }
      pos = pl;
    } else if (fno == 3U && wt == 2U) {
      /* `Aggregation` (`1: Count { 1: Int64Value up_to }`, `2: Sum { 1: FieldReference field }`,
       *               `3: Avg { 1: FieldReference field }`, `7: string alias`) */
      if (*out_agg_cnt >= 5U) return false;
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      femu_aggregation_t *ag = &out_aggs[*out_agg_cnt];
      memset(ag, 0, sizeof(*ag));
      int ops = 0;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 1U && sw == 2U) {
          uint32_t cpf = 0U, cpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &cpf, &cpl) != 0U) {
            return false;
          }
          sp = cpl;
          ag->op = FEMU_AGG_COUNT;
          ops++;
          uint32_t cp = cpf;
          while (cp < cpl) {
            uint32_t cf = 0U, cn = 0U;
            uint8_t cw = 0U;
            if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, cp, cpl, &cf, &cw, &cn) != 0U) {
              return false;
            }
            cp = cn;
            if (cf == 1U && cw == 2U) {
              uint32_t upf = 0U, upl = 0U;
              int64_t uv = 0LL;
              if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, cp, cpl, &upf, &upl) != 0U ||
                  !pb_parse_int64_wrapper(femu_slice_from_bytes(owned.ptr + upf, (size_t)(upl - upf)), &uv)) {
                return false;
              }
              if (uv < 0LL) return fs_decode_refuse(kFsCountNegative);
              ag->has_up_to = true;
              ag->up_to = uv;
              cp = upl;
            } else {
              uint32_t csn = 0U;
              if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, cw, cp, cpl, &csn) != 0U) {
                return false;
              }
              cp = csn;
            }
          }
        } else if ((sf == 2U || sf == 3U) && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U) {
            return false;
          }
          sp = spl;
          ag->op = (sf == 2U) ? FEMU_AGG_SUM : FEMU_AGG_AVG;
          ops++;
          uint32_t fp = spf;
          while (fp < spl) {
            uint32_t ff = 0U, fn = 0U;
            uint8_t fw = 0U;
            if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, fp, spl, &ff, &fw, &fn) != 0U) {
              return false;
            }
            fp = fn;
            if (ff == 1U && fw == 2U) {
              uint32_t rpf = 0U, rpl = 0U;
              if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, fp, spl, &rpf, &rpl) != 0U ||
                  !pb_parse_field_ref_msg(
                      femu_slice_from_bytes(owned.ptr + rpf, (size_t)(rpl - rpf)), arena, &ag->field_path)) {
                return false;
              }
              fp = rpl;
            } else {
              uint32_t fsn = 0U;
              if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, fw, fp, spl, &fsn) != 0U) {
                return false;
              }
              fp = fsn;
            }
          }
          if (ag->field_path.len == 0U) return false;
        } else if (sf == 7U && sw == 2U) {
          uint32_t apf = 0U, apl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &apf, &apl) != 0U) {
            return false;
          }
          ag->alias = femu_slice_from_bytes(owned.ptr + apf, (size_t)(apl - apf));
          sp = apl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
      if (ops != 1) return false;
      (*out_agg_cnt)++;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return *out_agg_cnt >= 1U;
}

static femu_svc_err_t pb_resolve_read_consistency(femu_services_t *svc,
                                                  bool admin_bypass,
                                                  femu_slice_t proj,
                                                  femu_slice_t db,
                                                  bool has_tx,
                                                  femu_slice_t tx_tok,
                                                  bool has_new_tx,
                                                  const parsed_tx_opts_t *new_tx_opts,
                                                  bool has_read_time,
                                                  femu_timestamp_t read_ts_in,
                                                  femu_i128_t now,
                                                  femu_tx_entry_t **out_tx,
                                                  const femu_cow_btree_t **out_tree,
                                                  femu_i128_t *out_read_ns,
                                                  bool *out_minted_tx,
                                                  uint8_t out_new_tok[FEMU_TX_TOKEN_BYTES]) {
  *out_tx = NULL;
  *out_tree = svc->firestore_store;
  *out_read_ns = eff_firestore_now(svc, proj, db, now);
  *out_minted_tx = false;
  if ((has_tx ? 1 : 0) + (has_new_tx ? 1 : 0) + (has_read_time ? 1 : 0) > 1) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (has_tx) {
    return tx_touch_for_read(svc, proj, db, tx_tok, now, out_tx, out_tree, out_read_ns);
  }
  if (has_new_tx) {
    femu_svc_err_t be = tx_begin(svc, admin_bypass,
                                 new_tx_opts->mode_read_only,
                                 proj,
                                 db,
                                 new_tx_opts->is_read_only,
                                 new_tx_opts->has_read_time,
                                 new_tx_opts->read_time_ns,
                                 new_tx_opts->retry_tok,
                                 now,
                                 out_new_tok);
    if (be != FEMU_SVC_OK) return be;
    *out_minted_tx = true;
    return tx_touch_for_read(svc,
                             proj,
                             db,
                             femu_slice_from_bytes(out_new_tok, FEMU_TX_TOKEN_BYTES),
                             now,
                             out_tx,
                             out_tree,
                             out_read_ns);
  }
  if (has_read_time) {
    return resolve_timestamp_read_time(svc, proj, db, read_ts_in, now, out_read_ns, out_tree);
  }
  return observe_firestore_read_ns(svc, proj, db, now, out_read_ns);
}

bool femu_services_grpc_classify_bidi(femu_slice_t grpc_path,
                                      bool *out_is_listen,
                                      bool *out_is_write) {
  *out_is_listen = false;
  *out_is_write = false;
  if (femu_slice_eq(grpc_path, femu_slice_from_cstr("/google.firestore.v1.Firestore/Listen"))) {
    *out_is_listen = true;
    return true;
  }
  if (femu_slice_eq(grpc_path, femu_slice_from_cstr("/google.firestore.v1.Firestore/Write"))) {
    *out_is_write = true;
    return true;
  }
  return false;
}

/* --- gRPC ListCollectionIds, ListDocuments and BatchWrite: the REST operations of the same names
 * (reference `service.rs`), decoded from and encoded to protobuf --- */

/* One field of a protobuf message: a length-delimited payload or a varint value. */
typedef struct {
  uint32_t number;
  uint8_t wire_type;
  femu_slice_t bytes;
  uint64_t varint;
} grpc_pb_field_t;

/* Reads the field at `*pos` and moves past it; false when the message does not decode. */
static bool grpc_pb_next_field(femu_slice_t msg, uint32_t *pos, grpc_pb_field_t *out) {
  uint8_t *p = (uint8_t *)(uintptr_t)msg.ptr;
  uint32_t lim = (uint32_t)msg.len;
  uint32_t next = 0U;
  memset(out, 0, sizeof(*out));
  if (FemuPbWire_pb_read_tag(p, lim, *pos, lim, &out->number, &out->wire_type, &next) != 0U) return false;
  if (out->wire_type == 0U) {
    uint32_t after = 0U;
    if (FemuPbWire_pb_read_varint64(p, lim, next, lim, &out->varint, &after) != 0U) return false;
    *pos = after;
    return true;
  }
  if (out->wire_type == 2U) {
    uint32_t pf = 0U, pl = 0U;
    if (FemuPbWire_pb_read_len_delim(p, lim, next, lim, &pf, &pl) != 0U) return false;
    out->bytes = femu_slice_from_bytes(msg.ptr + pf, (size_t)(pl - pf));
    *pos = pl;
    return true;
  }
  uint32_t after = 0U;
  if (FemuPbWire_pb_skip_payload(p, lim, out->wire_type, next, lim, &after) != 0U) return false;
  *pos = after;
  return true;
}

#include "femu_pipeline_grpc.inc"

/* A proto3 `int32` as its varint carries it: a negative value is sign-extended to 64 bits. */
static int64_t grpc_pb_int32(uint64_t varint) {
  return (int64_t)(int32_t)(uint32_t)varint;
}

static void grpc_fail(const femu_services_t *svc, femu_svc_err_t err, uint32_t *out_grpc_status, const char **out_grpc_msg) {
  *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
}

/* Frames `msg` as the one message of a unary answer. */
static void grpc_reply(svc_buf_t *msg,
                       femu_arena_t *arena,
                       uint32_t *out_grpc_status,
                       const char **out_grpc_msg,
                       uint8_t **out_framed_heap,
                       size_t *out_framed_len) {
  svc_buf_t wire;
  sbuf_init(&wire, arena, msg->len + 16U);
  if (msg->oom || !sbuf_put_grpc_frame(&wire, msg->buf, msg->len) ||
      !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    sbuf_free(msg);
    sbuf_free(&wire);
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return;
  }
  sbuf_free(msg);
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
}

/* `ListCollectionIds` (`1: parent, 2: page_size, 3: page_token, 4: read_time`). With a ruleset
 * loaded only the owner may call it, checked before the request is read (`service.rs`). */
static void grpc_list_collection_ids(femu_services_t *svc,
                                     femu_slice_t pb_req,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len) {
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t token = femu_slice_from_cstr("");
  int64_t requested = 0LL;
  bool has_rt = false;
  femu_timestamp_t rts = {0};
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok && f.number >= 1U && f.number <= 4U) {
      ok = f.wire_type == (f.number == 2U ? 0U : 2U);
      if (ok && f.number == 1U) parent = f.bytes;
      if (ok && f.number == 2U) requested = grpc_pb_int32(f.varint);
      if (ok && f.number == 3U) token = f.bytes;
      if (ok && f.number == 4U) ok = has_rt = pb_parse_timestamp(f.bytes, true, &rts);
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListCollectionIdsRequest";
      return;
    }
  }
  if (fs_owner_only_refuses(svc, admin_bypass)) {
    grpc_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_status, out_grpc_msg);
    return;
  }

  femu_slice_t proj, db, parent_rel;
  if (!parse_parent_resource_name(parent, &proj, &db, &parent_rel) || !fs_database_id_is_valid(db) ||
      !fs_parent_doc_is_valid(parent_rel)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    return;
  }
  size_t page_size = 0U;
  if (!fs_resolve_page_size(requested, 0U, &page_size)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "page_size must be greater than or equal to zero.";
    return;
  }
  femu_tx_entry_t *rtx = NULL;
  const femu_cow_btree_t *rtree = svc->firestore_store;
  femu_i128_t read_ns = now;
  bool unused_mint = false;
  uint8_t unused_tok[FEMU_TX_TOKEN_BYTES];
  femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, false, femu_slice_from_bytes(NULL, 0U), false, NULL,
                                                    has_rt, rts, now, &rtx, &rtree, &read_ns, &unused_mint, unused_tok);
  if (cerr != FEMU_SVC_OK) {
    grpc_fail(svc, cerr, out_grpc_status, out_grpc_msg);
    return;
  }
  femu_slice_t after = femu_slice_from_cstr("");
  if (token.len > 0U && !fs_page_token_decode(token, fs_collection_ids_identity(svc, proj, db), arena, &after, NULL)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid page token";
    return;
  }
  femu_slice_t *ids = NULL;
  size_t count = 0U;
  femu_slice_t next_token;
  femu_svc_err_t perr = fs_collection_ids_page(
      // tmt:ignore[comparison-boundary,integer-threshold] an empty after sorts before every id, and a one-byte token never decodes (refused above)
      svc, rtree, proj, db, parent_rel, page_size, token.len > 0U, after, arena, &ids, &count, &next_token);
  if (perr != FEMU_SVC_OK) {
    grpc_fail(svc, perr, out_grpc_status, out_grpc_msg);
    return;
  }

  /* `ListCollectionIdsResponse { 1: repeated string collection_ids, 2: next_page_token }` */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 64U);
  for (size_t i = 0U; i < count; i++) {
    (void)sbuf_put_tag_len(&msg, 1U, ids[i].len);
    (void)sbuf_put(&msg, ids[i].ptr, ids[i].len);
  }
  // tmt:ignore[integer-threshold] a page token is base64 of a hash and a name, never one character
  if (next_token.len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, next_token.len);
    (void)sbuf_put(&msg, next_token.ptr, next_token.len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `PartitionQuery` (`1: parent, 2: structured_query, 3: partition_count, 4: page_token, 5: page_size,
 * 6: read_time`): the request is decoded, then only the owner may call it while a ruleset is loaded (`service.rs`
 * partition_query), then `local.rs` partition_query runs as for REST (`fs_partition_precheck`, the query, then
 * `fs_partition_page`). */
static void grpc_partition_query(femu_services_t *svc,
                                 femu_slice_t pb_req,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint32_t *out_grpc_status,
                                 const char **out_grpc_msg,
                                 uint8_t **out_framed_heap,
                                 size_t *out_framed_len) {
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t sq_pb = femu_slice_from_cstr("");
  fs_partition_req_t req;
  memset(&req, 0, sizeof(req));
  req.page_token = femu_slice_from_cstr("");
  req.read_time = femu_i128_from_sec_nanos(0, 0U);
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok && f.number >= 1U && f.number <= 6U) {
      ok = f.wire_type == (f.number == 3U || f.number == 5U ? 0U : 2U);
      if (ok && f.number == 1U) parent = f.bytes;
      if (ok && f.number == 2U) {
        req.has_query = true;
        sq_pb = f.bytes;
      }
      if (ok && f.number == 3U) req.count = (int64_t)f.varint;
      if (ok && f.number == 4U) req.page_token = f.bytes;
      if (ok && f.number == 5U) req.page_size = grpc_pb_int32(f.varint);
      if (ok && f.number == 6U) {
        femu_timestamp_t ts = {0};
        ok = pb_parse_timestamp_msg(f.bytes, &ts);
        req.has_read_time = ok;
        req.read_time = femu_i128_from_sec_nanos(ts.seconds, ts.nanos);
      }
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed PartitionQueryRequest";
      return;
    }
  }
  if (fs_owner_only_refuses(svc, admin_bypass)) {
    grpc_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_status, out_grpc_msg);
    return;
  }
  femu_slice_t proj, db;
  if (!parse_parent_resource_name(parent, &proj, &db, &req.parent_rel)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    return;
  }
  const char *refusal = fs_partition_precheck(&req);
  if (refusal != NULL) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = refusal;
    return;
  }
  femu_structured_query_t sq;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  size_t selectors = 0U;
  bool parsed = pb_parse_structured_query_counted(sq_pb, req.parent_rel, arena, &sq, &selectors, true);
  uint32_t scope = femu_partition_grpc_scope(selectors, sq.all_descendants);
  if (!parsed) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    if (scope == FEMU_PARTITION_MULTIPLE)
      *out_grpc_msg = "StructuredQuery.from cannot have more than one collection selector.";
    else if (s_fs_map_detail != NULL) *out_grpc_msg = s_fs_map_detail;
    else *out_grpc_msg = s_fs_decode_detail != NULL ? s_fs_decode_detail : "Invalid PartitionQueryRequest";
    return;
  }
  sq.all_descendants = scope == FEMU_PARTITION_DESCENDANTS;
  fs_partition_page_t page;
  femu_svc_err_t err = fs_partition_page(svc, proj, db, &req, &sq, now, arena, &page, &refusal);
  if (refusal != NULL) {
    *out_grpc_status = err == FEMU_SVC_ERR_UNIMPLEMENTED ? FEMU_GRPC_UNIMPLEMENTED : FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = refusal;
    return;
  }
  if (err != FEMU_SVC_OK) {
    grpc_fail(svc, err, out_grpc_status, out_grpc_msg);
    return;
  }

  /* `PartitionQueryResponse { 1: repeated Cursor partitions, 2: next_page_token }`, each cursor
   * `{ 1: values [{ 5: reference_value }] }` with `before` false (left out). */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 128U);
  for (size_t i = 0U; i < page.name_count; i++) {
    svc_buf_t value, cursor;
    sbuf_init(&value, arena, page.names[i].len + 8U);
    (void)sbuf_put_tag_len(&value, 5U, page.names[i].len);
    (void)sbuf_put(&value, page.names[i].ptr, page.names[i].len);
    sbuf_init(&cursor, arena, page.names[i].len + 16U);
    fs_pb_put_msg(&cursor, 1U, &value);
    fs_pb_put_msg(&msg, 1U, &cursor);
  }
  if (page.next_token_len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, page.next_token_len);
    (void)sbuf_put(&msg, (const uint8_t *)page.next_token, page.next_token_len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `ListDocuments` (`1: parent, 2: collection_id, 3: page_size, 4: page_token, 6: order_by,
 * 7: mask, 8: transaction, 10: read_time, 12: show_missing`): a `list` query the rules judge. */
static void grpc_list_documents(femu_services_t *svc,
                                femu_slice_t pb_req,
                                const femu_cel_auth_t *auth,
                                bool admin_bypass,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                uint32_t *out_grpc_status,
                                const char **out_grpc_msg,
                                uint8_t **out_framed_heap,
                                size_t *out_framed_len) {
  fs_list_documents_req_t lreq;
  memset(&lreq, 0, sizeof(lreq));
  lreq.grpc = true;
  lreq.order_by = femu_slice_from_cstr("");
  lreq.page_token = femu_slice_from_cstr("");
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t col_id = femu_slice_from_cstr("");
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) {
      switch (f.number) {
        case 1U: ok = f.wire_type == 2U; parent = f.bytes; break;
        case 2U: ok = f.wire_type == 2U; col_id = f.bytes; break;
        case 3U: ok = f.wire_type == 0U; lreq.page_size = grpc_pb_int32(f.varint); break;
        case 4U: ok = f.wire_type == 2U; lreq.page_token = f.bytes; break;
        case 6U: ok = f.wire_type == 2U; lreq.order_by = f.bytes; break;
        case 7U: ok = f.wire_type == 2U && pb_parse_mask_msg(f.bytes, arena, &lreq.mask); break;
        /* `transaction` and `read_time` are one oneof: the last one given stands. */
        case 8U:
          ok = f.wire_type == 2U;
          lreq.has_transaction = true;
          lreq.has_read_time = false;
          lreq.transaction = f.bytes;
          break;
        case 10U: {
          ok = f.wire_type == 2U && pb_parse_timestamp(f.bytes, true, &lreq.grpc_read_time);
          lreq.has_transaction = false;
          lreq.has_read_time = true;
          break;
        }
        case 12U: ok = f.wire_type == 0U; lreq.show_missing = f.varint != 0U; break;
        default: break;
      }
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListDocumentsRequest";
      /* A mask path that does not parse: production's text under the strict profile. */
      for (size_t i = 0U; svc->profile.kind == FEMU_PROFILE_STRICT && i < lreq.mask.count; i++) {
        const char *why = fs_field_path_refusal(arena, lreq.mask.field_paths[i]);
        if (why != NULL) {
          *out_grpc_msg = why;
          break;
        }
      }
      return;
    }
  }
  femu_slice_t proj, db, parent_rel;
  if (!parse_parent_resource_name(parent, &proj, &db, &parent_rel) || !fs_database_id_is_valid(db)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    return;
  }
  fs_list_documents_page_t page;
  femu_svc_err_t lerr =
      fs_list_documents(svc, proj, db, parent_rel, col_id, &lreq, auth, admin_bypass, now, arena, &page);
  if (lerr != FEMU_SVC_OK) {
    grpc_fail(svc, lerr, out_grpc_status, out_grpc_msg);
    return;
  }

  /* `ListDocumentsResponse { 1: repeated Document documents, 2: next_page_token }`; a missing
   * document is its name alone. */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 256U);
  for (size_t i = 0U; i < page.count; i++) {
    const fs_listed_doc_t *entry = &page.entries[i];
    if (entry->doc == NULL) {
      svc_buf_t name_only;
      sbuf_init(&name_only, arena, entry->name.len + 8U);
      (void)sbuf_put_tag_len(&name_only, 1U, entry->name.len);
      (void)sbuf_put(&name_only, entry->name.ptr, entry->name.len);
      if (name_only.oom || !sbuf_put_tag_len(&msg, 1U, name_only.len) ||
          !sbuf_put(&msg, name_only.buf, name_only.len)) {
        msg.oom = true;
      }
      sbuf_free(&name_only);
      continue;
    }
    femu_slice_t doc_pb;
    if (!femu_fs_doc_to_pb(entry->doc, lreq.mask.count > 0U ? &lreq.mask : NULL, arena, &doc_pb)) {
      msg.oom = true;
      break;
    }
    (void)sbuf_put_tag_len(&msg, 1U, doc_pb.len);
    (void)sbuf_put(&msg, doc_pb.ptr, doc_pb.len);
  }
  if (page.next_page_token.len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, page.next_page_token.len);
    (void)sbuf_put(&msg, page.next_page_token.ptr, page.next_page_token.len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `BatchWrite` (`1: database, 2: repeated Write writes, 3: labels`): each write is its own commit
 * with its own status. With a ruleset loaded only the owner may call it, checked before the
 * writes are read (`service.rs`). */
static void grpc_batch_write(femu_services_t *svc,
                             femu_slice_t pb_req,
                             const femu_cel_auth_t *auth,
                             bool admin_bypass,
                             femu_i128_t now,
                             femu_arena_t *arena,
                             uint32_t *out_grpc_status,
                             const char **out_grpc_msg,
                             uint8_t **out_framed_heap,
                             size_t *out_framed_len) {
  femu_slice_t database = femu_slice_from_cstr("");
  size_t wcnt = 0U;
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok && (f.number == 1U || f.number == 2U || f.number == 3U)) ok = f.wire_type == 2U;
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed BatchWriteRequest";
      return;
    }
    if (f.number == 1U) database = f.bytes;
    if (f.number == 2U) wcnt++;
  }
  if (fs_owner_only_refuses(svc, admin_bypass)) {
    grpc_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_status, out_grpc_msg);
    return;
  }
  femu_slice_t proj, db;
  if (!parse_database_resource_name(database, &proj, &db) || !fs_database_id_is_valid(db)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid database name";
    return;
  }
  fs_write_op_t *ops = NULL;
  // tmt:ignore[comparison-boundary] the arena gives a usable pointer for a zero-size request, and nothing is written to it
  if (wcnt > 0U) {
    ops = (fs_write_op_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_write_op_t));
    if (ops == NULL) {
    grpc_fail(svc, FEMU_SVC_ERR_OOM, out_grpc_status, out_grpc_msg);
    return;
  }
  }
  size_t wi = 0U;
  pos = 0U;
  // tmt:ignore[comparison-boundary,comparison-margin] every write was counted in the first pass, so neither bound decides where the second one stops
  while (pos < pb_req.len && wi < wcnt) {
    grpc_pb_field_t f;
    (void)grpc_pb_next_field(pb_req, &pos, &f); /* decoded above */
    if (f.number != 2U) continue;
    if (!pb_parse_write_msg(f.bytes, arena, &ops[wi])) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
      return;
    }
    wi++;
  }
  femu_svc_err_t check_err = fs_batch_write_check(svc, proj, db, ops, wcnt, arena, false);
  if (check_err != FEMU_SVC_OK) {
    grpc_fail(svc, check_err, out_grpc_status, out_grpc_msg);
    return;
  }

  /* `BatchWriteResponse { 1: repeated WriteResult write_results, 2: repeated Status status }` */
  svc_buf_t results;
  svc_buf_t statuses;
  sbuf_init(&results, arena, 128U);
  sbuf_init(&statuses, arena, 64U);
  fs_batch_write_apply(svc, proj, db, ops, wcnt, auth, admin_bypass, now, arena, true, &results, &statuses);
  // tmt:ignore[comparison-boundary,integer-threshold] appending nothing changes nothing, and a status is at least two bytes
  if (!statuses.oom && statuses.len > 0U) (void)sbuf_put(&results, statuses.buf, statuses.len);
  if (statuses.oom) results.oom = true;
  sbuf_free(&statuses);
  grpc_reply(&results, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

static const char kPipelineStandardEmulator[] = "pipelines require firestore.edition = enterprise (Enterprise Native)";
static const char kPipelineStandardStrict[] =
    "Pipeline Operations are only available for Firestore databases in Enterprise edition.\n\n"
    "Please switch to an Enterprise edition database to take advantage of such functionality.";

size_t femu_services_grpc_error_headers(const char *message, femu_http_header_t headers[2]) {
  if (message == kPipelineEmptyEmulator || message == kPipelineEmptyStrict) {
    const char *code = message == kPipelineEmptyStrict ? "FS_PIPE_UNSUPPORTED_STAGE" : "FS_PIPE_INVALID";
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr(code)};
    return 1U;
  }
  if (message != kPipelineStandardEmulator && message != kPipelineStandardStrict) return 0U;
  headers[0] = (femu_http_header_t){femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr("FS_PIPE_EDITION")};
  if (message == kPipelineStandardEmulator) return 1U;
  /* Unpadded Base64 of the production google.rpc.Status with a PIPELINE_REQUIRES_ENTERPRISE_EDITION ErrorInfo
   * and the Firestore database editions Help link. The public differential fixture compares its decoded bytes. */
  headers[1] = (femu_http_header_t){
      femu_slice_from_cstr("grpc-status-details-bin"),
      femu_slice_from_cstr(
          "CAkSrwFQaXBlbGluZSBPcGVyYXRpb25zIGFyZSBvbmx5IGF2YWlsYWJsZSBmb3IgRmlyZXN0b3JlIGRhdGFiYXNl"
          "cyBpbiBFbnRlcnByaXNlIGVkaXRpb24uCgpQbGVhc2Ugc3dpdGNoIHRvIGFuIEVudGVycHJpc2UgZWRpdGlvbiBk"
          "YXRhYmFzZSB0byB0YWtlIGFkdmFudGFnZSBvZiBzdWNoIGZ1bmN0aW9uYWxpdHkuGmwKKHR5cGUuZ29vZ2xlYXBp"
          "cy5jb20vZ29vZ2xlLnJwYy5FcnJvckluZm8SQAokUElQRUxJTkVfUkVRVUlSRVNfRU5URVJQUklTRV9FRElUSU9O"
          "EhhmaXJlc3RvcmUuZ29vZ2xlYXBpcy5jb20aiQEKI3R5cGUuZ29vZ2xlYXBpcy5jb20vZ29vZ2xlLnJwYy5IZWxw"
          "EmIKYAosTGVhcm4gbW9yZSBhYm91dCBGaXJlc3RvcmUgZGF0YWJhc2UgZWRpdGlvbnMSMGh0dHBzOi8vY2xvdWQu"
          "Z29vZ2xlLmNvbS9maXJlc3RvcmUvZG9jcy9lZGl0aW9ucw")};
  return 2U;
}

bool femu_services_grpc_admit_appcheck(femu_services_t *svc, femu_grpc_appcheck_context_t *context,
                                      femu_slice_t auth_header, femu_slice_t project, femu_i128_t now,
                                      femu_arena_t *arena, uint32_t *status, const char **message) {
  if (!context || !context->operation || context->decided) return true;
  /* Two field instances classify as malformed regardless of their bytes. */
  femu_slice_t values[2] = {femu_slice_from_bytes(context->value, context->value_len), {0}};
  bool owner = femu_slice_eq(auth_header, femu_slice_from_cstr("Bearer owner"));
  bool allowed = femu_appcheck_gate_firestore_grpc_with_reason(svc->appcheck, project, owner, context->operation,
      values, context->value_count, now, arena, status, message, &context->denial_reason);
  free(context->value);
  context->value = NULL;
  context->value_len = 0U;
  context->decided = allowed;
  return allowed;
}

/* Stream admission follows database_parent: ill-formed IDs fail while resolving the
 * opening request, before an App Check observation or any user credential check. */
static bool grpc_stream_parent_ids(femu_slice_t project, femu_slice_t database, femu_arena_t *arena,
                                   uint32_t *status, const char **message) {
  if (!fs_lowercase_hyphenated_id_is_valid(project)) {
    *status = FEMU_GRPC_INVALID_ARGUMENT;
    if (project.len > 63U) {
      *message = fs_fmt(arena, "invalid parent: identifier is %zu UTF-8 bytes, maximum is 63", project.len);
    } else {
      *message = "invalid parent: identifier starts or ends with '-'";
      for (size_t i = 0U; i < project.len; i++) {
        uint8_t c = project.ptr[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') continue;
        *message = fs_fmt(arena, "invalid parent: invalid character at byte offset %zu", i);
        break;
      }
    }
  } else if (!fs_database_id_is_valid(database)) {
    *status = FEMU_GRPC_NOT_FOUND;
    *message = fs_unknown_database_text(arena, project, database);
  } else {
    return true;
  }
  if (!*message) {
    *status = FEMU_GRPC_INTERNAL;
    *message = "Out of memory";
  }
  return false;
}

/* A singular protobuf resource takes the last supplied value. Repeated message fields merge:
 * an UpdateDocument fragment that omits the name preserves the earlier fragment's name. */
static femu_slice_t grpc_request_resource(femu_slice_t operation, femu_slice_t message) {
  femu_slice_t resource = femu_slice_from_bytes(NULL, 0U);
  bool nested = femu_slice_eq(operation, femu_slice_from_cstr("UpdateDocument"));
  uint32_t pos = 0U;
  grpc_pb_field_t field;
  while (pos < message.len && grpc_pb_next_field(message, &pos, &field)) {
    if (field.number != 1U || field.wire_type != 2U) continue;
    if (!nested) {
      resource = field.bytes;
      continue;
    }
    uint32_t inner = 0U;
    grpc_pb_field_t member;
    while (inner < field.bytes.len && grpc_pb_next_field(field.bytes, &inner, &member)) {
      if (member.number == 1U && member.wire_type == 2U) resource = member.bytes;
    }
  }
  return resource;
}

femu_slice_t femu_firestore_grpc_appcheck_project(const char *operation, femu_slice_t message) {
  return fs_resource_project(grpc_request_resource(femu_slice_from_cstr(operation), message));
}

bool femu_services_dispatch_grpc_streaming(femu_services_t *svc,
                                        femu_slice_t grpc_path,
                                        femu_slice_t auth_header,
                                        femu_slice_t pb_req,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint32_t *out_grpc_status,
                                        const char **out_grpc_msg,
                                        uint8_t **out_framed_heap,
                                        size_t *out_framed_len,
                                        bool *out_mutated,
                                        femu_grpc_producer_t **out_producer) {
  *out_producer = NULL;
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (out_mutated != NULL) *out_mutated = false;
  fs_note_request_time(svc, now);

  static const char kPfx[] = "/google.firestore.v1.Firestore/";
  size_t pfx_len = sizeof(kPfx) - 1U;
  if (grpc_path.len <= pfx_len || memcmp(grpc_path.ptr, kPfx, pfx_len) != 0) {
    return false;
  }
  femu_slice_t rpc = femu_slice_from_bytes(grpc_path.ptr + pfx_len, grpc_path.len - pfx_len);
  uint64_t prev_mut = svc->mutation_seq;
  svc->fs_err_detail = NULL;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;

  femu_cel_auth_t auth;
  bool admin_bypass = false;
  femu_svc_err_t auth_err = FEMU_SVC_OK;
  femu_slice_t resource = grpc_request_resource(rpc, pb_req);
  if (!fs_extract_bearer(svc, auth_header, fs_resource_project(resource), now, arena, &auth, &admin_bypass,
                         &auth_err, NULL)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
    return true;
  }
  /* The Standard pipeline refusal precedes opening the requested database. */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("ExecutePipeline"))) {
    if (fs_owner_only_refuses(svc, admin_bypass)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
      return true;
    }
    if (!svc->profile.firestore_enterprise) {
      *out_grpc_status = FEMU_GRPC_FAILED_PRECONDITION;
      *out_grpc_msg = svc->profile.kind == FEMU_PROFILE_STRICT ? kPipelineStandardStrict : kPipelineStandardEmulator;
      return true;
    }
    /* Pipeline validation precedes database admission, even for a missing database. */
    grpc_execute_pipeline(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg,
                          out_producer);
    return true;
  }

  {
    /* The database every method names in its field 1 (`UpdateDocument`: its document's name) must exist. */
    femu_slice_t rproj, rdb;
    /* Under the emulator profile every method keeps its own reading of a malformed name. */
    if (fs_resource_database(resource, &rproj, &rdb)) {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, rproj, rdb, arena)
                                                                      : fs_admin_refusal(svc, rproj, rdb, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
  }

  /* 1. `GetDocument` (`1: name`, `2: mask`, `3: transaction`, `5: read_time`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("GetDocument"))) {
    femu_slice_t doc_name = femu_slice_from_bytes(NULL, 0U);
    femu_fs_mask_t mask = {NULL, 0U};
    bool has_tx = false, has_rt = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed GetDocumentRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && (fno == 1U || fno == 2U || fno == 3U || fno == 5U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) doc_name = sl;
        else if (fno == 2U && !pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 3U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_doc_path_view_t dvw;
    if (fs_parse_doc_name(arena, doc_name, &dvw) != FEMU_PATH_OK) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = fs_err_text(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid document path");
      return true;
    }
    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool unused_mint = false;
    uint8_t unused_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass,
                                                      dvw.project_id,
                                                      dvw.database_id,
                                                      has_tx,
                                                      tx_tok,
                                                      false,
                                                      NULL,
                                                      has_rt,
                                                      rts,
                                                      now,
                                                      &rtx,
                                                      &rtree,
                                                      &read_ns,
                                                      &unused_mint,
                                                      unused_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }
    bool exists = false;
    femu_fs_doc_t doc;
    if (!load_stored_doc(rtree, doc_name, arena, &exists, &doc)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    femu_svc_err_t rerr = check_firestore_rules_ex(svc,
                                                   &dvw,
                                                   FEMU_CEL_METHOD_GET,
                                                   &auth,
                                                   admin_bypass,
                                                   now,
                                                   exists ? &doc.fields_map : NULL,
                                                   false,
                                                   NULL,
                                                   false,
                                                   0LL,
                                                   false,
                                                   0LL,
                                                   rtree,
                                                   NULL,
                                                   FEMU_CEL_DOC_READS_SINGLE,
                                                   NULL,
                                                   false,
                                                   arena);
    if (rerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, rerr, out_grpc_msg);
      return true;
    }
    if (rtx != NULL && !tx_record_doc_read(rtx, doc_name)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (!exists) {
      *out_grpc_status = FEMU_GRPC_NOT_FOUND;
      *out_grpc_msg = fs_doc_not_found_msg(arena, doc_name);
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, arena, 256U);
    if (!femu_fs_doc_to_pb(&doc, mask.count > 0U ? &mask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 2. `CreateDocument` (`1: parent`, `2: collection_id`, `3: document_id`, `4: document`, `5: mask`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("CreateDocument"))) {
    femu_slice_t parent = femu_slice_from_cstr("");
    femu_slice_t col_id = femu_slice_from_cstr("");
    femu_slice_t doc_id = femu_slice_from_cstr("");
    femu_slice_t doc_pb = femu_slice_from_cstr("");
    femu_fs_mask_t mask = {NULL, 0U};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed CreateDocumentRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && fno >= 1U && fno <= 5U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed length";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) parent = sl;
        else if (fno == 2U) col_id = sl;
        else if (fno == 3U) doc_id = sl;
        else if (fno == 4U) doc_pb = sl;
        else if (!pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    if (doc_id.len == 0U) {
      char auto_id[FEMU_FS_AUTO_ID_LEN];
      if (!fs_generate_auto_id(auto_id)) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Random source unavailable";
        return true;
      }
      doc_id = svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)auto_id, sizeof(auto_id)));
    }
    svc_buf_t dn;
    sbuf_init(&dn, arena, parent.len + col_id.len + doc_id.len + 4U);
    (void)sbuf_put(&dn, parent.ptr, parent.len);
    (void)sbuf_put_byte(&dn, '/');
    (void)sbuf_put(&dn, col_id.ptr, col_id.len);
    (void)sbuf_put_byte(&dn, '/');
    (void)sbuf_put(&dn, doc_id.ptr, doc_id.len);
    femu_slice_t doc_name;
    if (!sbuf_finish_arena(&dn, &doc_name)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    femu_slice_t ignored_name;
    femu_value_t fields;
    if (!femu_fs_pb_to_doc_fields(doc_pb, arena, &ignored_name, &fields)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Document";
      return true;
    }
    femu_fs_doc_t created;
    femu_svc_err_t err = femu_fs_create_doc(
        svc, doc_name, &fields, &auth, admin_bypass, now, arena, &created);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, arena, 256U);
    if (!femu_fs_doc_to_pb(&created, mask.count > 0U ? &mask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    if (out_mutated != NULL) *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 3. `UpdateDocument` (`1: document`, `2: update_mask`, `3: mask`, `4: current_document`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("UpdateDocument"))) {
    femu_slice_t doc_pb = femu_slice_from_cstr("");
    femu_fs_mask_t umask = {NULL, 0U};
    bool has_umask = false;
    femu_fs_mask_t rmask = {NULL, 0U};
    femu_fs_precond_t pc = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed UpdateDocumentRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && fno >= 1U && fno <= 4U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed length";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) doc_pb = sl;
        else if (fno == 2U) {
          if (!pb_parse_mask_msg(sl, arena, &umask)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed update_mask";
            return true;
          }
          has_umask = true;
        } else if (fno == 3U && !pb_parse_mask_msg(sl, arena, &rmask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 4U && !pb_parse_precond_msg(sl, &pc)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed current_document";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t doc_name;
    femu_value_t fields;
    if (!femu_fs_pb_to_doc_fields(doc_pb, arena, &doc_name, &fields)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Document";
      return true;
    }
    femu_fs_doc_t updated;
    femu_svc_err_t err = femu_fs_update_doc(
        svc,
        doc_name,
        &fields,
        has_umask ? &umask : NULL,
        (pc.has_exists || pc.has_update_time) ? &pc : NULL,
        &auth,
        admin_bypass,
        now,
        arena,
        &updated);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, arena, 256U);
    if (!femu_fs_doc_to_pb(&updated, rmask.count > 0U ? &rmask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    if (out_mutated != NULL) *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 4. `DeleteDocument` (`1: name`, `2: current_document`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("DeleteDocument"))) {
    femu_slice_t doc_name = femu_slice_from_bytes(NULL, 0U);
    femu_fs_precond_t pc = {0};
    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed DeleteDocumentRequest";
        return true;
      }
      pos = next;
      if (fno == 1U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed name";
          return true;
        }
        doc_name = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
      } else if (fno == 2U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U ||
            !pb_parse_precond_msg(femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf)), &pc)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed current_document";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    femu_svc_err_t err = femu_fs_delete_doc(
        svc,
        doc_name,
        (pc.has_exists || pc.has_update_time) ? &pc : NULL,
        &auth,
        admin_bypass,
        now,
        arena);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      return true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, arena, 16U);
    if (!sbuf_put_grpc_frame(&wire, NULL, 0U) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (out_mutated != NULL) *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 5. `BeginTransaction` (`1: database`, `2: TransactionOptions options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BeginTransaction"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    parsed_tx_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.is_read_only = false; /* Default on `BeginTransaction` is `ReadWrite` */

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed BeginTransactionRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && (fno == 1U || fno == 2U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) db_res = sl;
        else if (!pb_parse_tx_options_msg(sl, false, arena, &opts)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed TransactionOptions";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }
    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Invalid database name";
      return true;
    }
    uint8_t tok32[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t be = tx_begin(svc, admin_bypass, opts.mode_read_only, proj, db, opts.is_read_only, opts.has_read_time, opts.read_time_ns, opts.retry_tok, now, tok32);
    if (be != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, be, out_grpc_msg);
      return true;
    }
    /* `BeginTransactionResponse { 1: bytes transaction }` */
    uint8_t resp_pb[2U + FEMU_TX_TOKEN_BYTES];
    resp_pb[0] = 0x0AU;
    resp_pb[1] = (uint8_t)FEMU_TX_TOKEN_BYTES;
    memcpy(resp_pb + 2U, tok32, FEMU_TX_TOKEN_BYTES);
    svc_buf_t wire;
    sbuf_init(&wire, arena, 64U);
    if (!sbuf_put_grpc_frame(&wire, resp_pb, sizeof(resp_pb)) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 6. `Rollback` (`1: database`, `2: bytes transaction`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("Rollback"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RollbackRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && (fno == 1U || fno == 2U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) db_res = sl;
        else tx_tok = sl;
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }
    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db) || tx_tok.len == 0U) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Invalid RollbackRequest";
      return true;
    }
    femu_svc_err_t re = tx_rollback(svc, proj, db, tx_tok, now);
    if (re != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, re, out_grpc_msg);
      if (re == FEMU_SVC_ERR_ABORTED) *out_grpc_msg = fs_err_text(svc, re, *out_grpc_msg);
      return true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, arena, 16U);
    if (!sbuf_put_grpc_frame(&wire, NULL, 0U) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 7. `Commit` (`1: database`, `2: repeated Write writes`, `3: bytes transaction`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("Commit"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    bool has_tx = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    size_t wcnt = 0U;

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed CommitRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && (fno == 1U || fno == 2U || fno == 3U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        if (fno == 1U) db_res = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        else if (fno == 2U) wcnt++;
        else if (pl > pf) {
          has_tx = true;
          tx_tok = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Invalid database name";
      return true;
    }

    fs_write_op_t *ops = NULL;
    if (wcnt > 0U) {
      ops = (fs_write_op_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_write_op_t));
      if (ops == NULL) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      size_t wi = 0U;
      pos = 0U;
      while (pos < lim) {
        uint32_t fno = 0U, next = 0U;
        uint8_t wt = 0U;
        (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
        pos = next;
        if (fno == 2U && wt == 2U) {
          uint32_t pf = 0U, pl = 0U;
          (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl);
          if (!pb_parse_write_msg(
                  femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf)), arena, &ops[wi])) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
            return true;
          }
          wi++;
          pos = pl;
        } else {
          uint32_t sn = 0U;
          (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn);
          pos = sn;
        }
      }
    }

    femu_cow_btree_t final_tree;
    fs_staged_write_t *staged = NULL;
    femu_i128_t commit_ns = now;
    bool has_mut = false;
    femu_tx_entry_t *matched_tx = NULL;
    femu_svc_err_t serr = stage_write_batch(svc, FEMU_FS_ROUTE_COMMIT,
                                            proj,
                                            db,
                                            ops,
                                            wcnt,
                                            has_tx,
                                            tx_tok,
                                            &auth,
                                            admin_bypass,
                                            now,
                                            arena,
                                            &final_tree,
                                            &staged,
                                            &commit_ns,
                                            &has_mut,
                                            &matched_tx, NULL, false);
    if (serr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, serr, out_grpc_msg);
      return true;
    }

    /* Encode `CommitResponse { 1: repeated WriteResult write_results, 2: Timestamp commit_time }` */
    svc_buf_t pb_resp;
    sbuf_init(&pb_resp, arena, 128U);
    for (size_t i = 0U; i < wcnt; i++) {
      if (!encode_pb_write_result_msg(&pb_resp, 1U, &staged[i])) {
        pb_resp.oom = true;
      }
    }
    if (!encode_pb_timestamp_msg(&pb_resp, 2U, i128_to_ts(commit_ns))) {
      pb_resp.oom = true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, arena, pb_resp.len + 16U);
    if (pb_resp.oom || !sbuf_put_grpc_frame(&wire, pb_resp.buf, pb_resp.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&pb_resp);
      sbuf_free(&wire);
      femu_btree_destroy(&final_tree);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&pb_resp);

    femu_svc_err_t publish_error = try_commit_staged_write_batch(
        svc, proj, db, &final_tree, staged, wcnt, &auth, admin_bypass, has_mut, commit_ns, matched_tx);
    if (publish_error != FEMU_SVC_OK) {
      free(*out_framed_heap);
      *out_framed_heap = NULL;
      *out_framed_len = 0U;
      *out_grpc_status = svc_err_to_grpc_code(svc, publish_error, out_grpc_msg);
      if (publish_error == FEMU_SVC_ERR_RESOURCE_EXHAUSTED) *out_grpc_msg = "Functions EventOutbox capacity exhausted";
      return true;
    }
    if (out_mutated != NULL) *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 8. `BatchGetDocuments` (`1: database, 2: repeated documents, 3: mask, 4: tx, 5: new_tx, 7: read_time`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BatchGetDocuments"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    femu_fs_mask_t mask = {NULL, 0U};
    bool has_tx = false, has_new_tx = false, has_rt = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};
    size_t dcnt = 0U;

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed BatchGetDocumentsRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && (fno == 1U || fno == 2U || fno == 3U || fno == 4U || fno == 5U || fno == 7U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) db_res = sl;
        else if (fno == 2U) dcnt++;
        else if (fno == 3U && !pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 4U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 7U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Invalid database name";
      return true;
    }

    femu_slice_t *dnames = NULL;
    if (dcnt > 0U) {
      dnames = (femu_slice_t *)femu_arena_alloc(arena, dcnt * sizeof(femu_slice_t));
      if (dnames == NULL) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      size_t di = 0U;
      pos = 0U;
      while (pos < lim) {
        uint32_t fno = 0U, next = 0U;
        uint8_t wt = 0U;
        (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
        pos = next;
        if (fno == 2U && wt == 2U) {
          uint32_t pf = 0U, pl = 0U;
          (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl);
          dnames[di] = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
          femu_doc_path_view_t dvw;
          if (fs_parse_doc_name(arena, dnames[di], &dvw) != FEMU_PATH_OK ||
              !femu_slice_eq(dvw.project_id, proj) || !femu_slice_eq(dvw.database_id, db)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = fs_err_text(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid document path");
            return true;
          }
          di++;
          pos = pl;
        } else {
          uint32_t sn = 0U;
          (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn);
          pos = sn;
        }
      }
    }

    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns, &minted_tx, new_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }

    if (!fs_batch_get_order(rtree, dnames, dcnt, arena)) {
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    femu_timestamp_t out_rts = i128_to_ts(read_ns);
    svc_read_budget_t batch_budget;
    memset(&batch_budget, 0, sizeof(batch_budget));
    svc_buf_t wire;
    sbuf_init(&wire, arena, 256U);

    if (minted_tx) {
      /* Frame 0: `BatchGetDocumentsResponse { 3: bytes transaction }` */
      uint8_t tx_frame[2U + FEMU_TX_TOKEN_BYTES];
      tx_frame[0] = 0x1AU;
      tx_frame[1] = (uint8_t)FEMU_TX_TOKEN_BYTES;
      memcpy(tx_frame + 2U, new_tok, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put_grpc_frame(&wire, tx_frame, sizeof(tx_frame));
    }

    for (size_t i = 0U; i < dcnt; i++) {
      femu_doc_path_view_t dvw;
      (void)femu_firestore_parse_document_path(dnames[i], &dvw);
      bool exists = false;
      femu_fs_doc_t doc;
      if (!load_stored_doc(rtree, dnames[i], arena, &exists, &doc)) {
        sbuf_free(&wire);
        if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      femu_svc_err_t rerr = check_firestore_rules_ex(svc,
                                                     &dvw,
                                                     FEMU_CEL_METHOD_GET,
                                                     &auth,
                                                     admin_bypass,
                                                     now,
                                                     exists ? &doc.fields_map : NULL,
                                                     false,
                                                     NULL,
                                                     false,
                                                     0LL,
                                                     false,
                                                     0LL,
                                                     rtree,
                                                     NULL,
                                                     FEMU_CEL_DOC_READS_SINGLE,
                                                     &batch_budget,
                                                     false,
                                                     arena);
      if (rerr != FEMU_SVC_OK) {
        sbuf_free(&wire);
        if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
        *out_grpc_status = svc_err_to_grpc_code(svc, rerr, out_grpc_msg);
        return true;
      }
      if (rtx != NULL && !tx_record_doc_read(rtx, dnames[i])) {
        sbuf_free(&wire);
        if (minted_tx) tx_slot_clear(rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      svc_buf_t item_pb;
      sbuf_init(&item_pb, arena, 128U);
      if (exists) {
        femu_slice_t doc_pb;
        if (!femu_fs_doc_to_pb(&doc, mask.count > 0U ? &mask : NULL, arena, &doc_pb) ||
            !sbuf_put_tag_len(&item_pb, 1U, doc_pb.len) ||
            !sbuf_put(&item_pb, doc_pb.ptr, doc_pb.len)) {
          item_pb.oom = true;
        }
      } else {
        if (!sbuf_put_tag_len(&item_pb, 2U, dnames[i].len) ||
            !sbuf_put(&item_pb, dnames[i].ptr, dnames[i].len)) {
          item_pb.oom = true;
        }
      }
      if (!encode_pb_timestamp_msg(&item_pb, 4U, out_rts) || item_pb.oom ||
          !sbuf_put_grpc_frame(&wire, item_pb.buf, item_pb.len)) {
        sbuf_free(&item_pb);
        sbuf_free(&wire);
        if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      sbuf_free(&item_pb);
    }

    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 9. `RunQuery` (`1: parent, 2: structured_query, 5: tx, 6: new_tx, 7: read_time, 10: explain_options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("RunQuery"))) {
    femu_slice_t parent_res = femu_slice_from_cstr("");
    femu_slice_t sq_pb = femu_slice_from_cstr("");
    bool has_sq = false, has_tx = false, has_new_tx = false, has_rt = false;
    fs_explain_t explain = FS_EXPLAIN_NONE;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RunQueryRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && (fno == 1U || fno == 2U || fno == 5U || fno == 6U || fno == 7U || fno == 10U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) parent_res = sl;
        else if (fno == 2U) {
          has_sq = true;
          sq_pb = sl;
        } else if (fno == 5U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 6U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 7U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        } else if (fno == 10U && !fs_pb_explain_options(sl, &explain)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed explain_options";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db, parent_rel;
    femu_structured_query_t sq;
    if (!has_sq || !parse_parent_resource_name(parent_res, &proj, &db, &parent_rel) ||
        !pb_parse_structured_query_msg(sq_pb, parent_rel, arena, &sq)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : svc->profile.kind == FEMU_PROFILE_STRICT && s_fs_decode_detail != NULL ? s_fs_decode_detail
                                                                                              : "Invalid RunQueryRequest";
      return true;
    }

    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns, &minted_tx, new_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }

    femu_fs_plan_t plan;
    femu_svc_err_t gerr = fs_index_gate(svc, proj, db, &sq, false, NULL, 0U, explain, now, arena, &plan);
    if (gerr != FEMU_SVC_OK) {
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, gerr, out_grpc_msg);
      return true;
    }

    uint64_t explain_started = fs_monotonic_ns();
    femu_fs_doc_t *docs = NULL;
    size_t dcnt = 0U;
    size_t skipped = 0U;
    femu_svc_err_t qerr = femu_fs_run_query_ex(
        svc, proj, db, &sq, rtree, true, false, &auth, admin_bypass, now, arena, &docs, &dcnt, &skipped);
    if (qerr != FEMU_SVC_OK) {
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, qerr, out_grpc_msg);
      return true;
    }
    if (rtx != NULL && !tx_record_query_read(svc, rtx, proj, db, &sq, now, arena)) {
      if (minted_tx) tx_slot_clear(rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    fs_explain_metrics_t metrics;
    if (explain != FS_EXPLAIN_NONE) {
      fs_explain_exec_t exec = {(int64_t)dcnt, (uint64_t)dcnt + skipped, false, 0U, 0U};
      if (explain == FS_EXPLAIN_ANALYZE && plan.scan_count > 0U) {
        femu_svc_err_t xerr = fs_explain_index_entries(svc, proj, db, rtree, &sq, false, NULL, 0U, &plan, now, arena,
                                                       &exec.index_entries);
        if (xerr != FEMU_SVC_OK) {
          if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
          *out_grpc_status = svc_err_to_grpc_code(svc, xerr, out_grpc_msg);
          return true;
        }
        exec.has_index_entries = true;
      }
      exec.duration_ns = fs_monotonic_ns() - explain_started;
      if (!fs_explain_metrics(&sq, false, NULL, 0U, &plan, explain == FS_EXPLAIN_ANALYZE ? &exec : NULL, arena,
                              &metrics)) {
        if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
    }

    femu_timestamp_t out_rts = i128_to_ts(read_ns);
    svc_buf_t wire;
    sbuf_init(&wire, arena, 256U);

    /* Frames in the REST element order (reference `local.rs` query_responses): a new transaction
     * is a dedicated first frame that carries nothing else; a skipped count leads the documents,
     * or stands alone with the read time when no document follows. */
    if (minted_tx) {
      svc_buf_t txf;
      sbuf_init(&txf, arena, 32U);
      (void)sbuf_put_tag_len(&txf, 2U, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put(&txf, new_tok, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put_grpc_frame(&wire, txf.buf, txf.len);
      sbuf_free(&txf);
    }
    if (explain == FS_EXPLAIN_PLAN) {
      /* A plan-only explain answers the plan alone (`RunQueryResponse { 11: explain_metrics }`). */
      svc_buf_t mb;
      sbuf_init(&mb, arena, 128U);
      fs_explain_put_pb(&mb, 11U, &metrics);
      (void)sbuf_put_grpc_frame(&wire, mb.buf, mb.len);
      if (mb.oom) wire.oom = true;
      sbuf_free(&mb);
      dcnt = 0U;
    } else if (dcnt == 0U || skipped > 0U) {
      /* `RunQueryResponse { 3: read_time, 4?: skipped_results, 11?: explain_metrics }` */
      svc_buf_t hb;
      sbuf_init(&hb, arena, 64U);
      (void)encode_pb_timestamp_msg(&hb, 3U, out_rts);
      if (skipped > 0U) {
        (void)sbuf_put_byte(&hb, 0x20U); /* field 4, varint */
        (void)sbuf_put_varint(&hb, (uint64_t)skipped);
      }
      if (explain == FS_EXPLAIN_ANALYZE && dcnt == 0U) fs_explain_put_pb(&hb, 11U, &metrics);
      (void)sbuf_put_grpc_frame(&wire, hb.buf, hb.len);
      if (hb.oom) wire.oom = true;
      sbuf_free(&hb);
    }

    for (size_t i = 0U; i < dcnt; i++) {
      femu_slice_t doc_pb;
      svc_buf_t row_pb;
      sbuf_init(&row_pb, arena, 128U);
      if (explain == FS_EXPLAIN_ANALYZE && i + 1U == dcnt) fs_explain_put_pb(&row_pb, 11U, &metrics);
      if (row_pb.oom || !femu_fs_doc_to_pb(&docs[i], NULL, arena, &doc_pb) ||
          !sbuf_put_tag_len(&row_pb, 1U, doc_pb.len) ||
          !sbuf_put(&row_pb, doc_pb.ptr, doc_pb.len) ||
          !encode_pb_timestamp_msg(&row_pb, 3U, out_rts) ||
          !sbuf_put_grpc_frame(&wire, row_pb.buf, row_pb.len)) {
        sbuf_free(&row_pb);
        sbuf_free(&wire);
        if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      sbuf_free(&row_pb);
    }

    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 10. `RunAggregationQuery` (`1: parent, 2: structured_aggregation_query, 4: tx, 5: new_tx, 6: read_time,
   * 8: explain_options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("RunAggregationQuery"))) {
    femu_slice_t parent_res = femu_slice_from_cstr("");
    femu_slice_t saq_pb = femu_slice_from_cstr("");
    bool has_saq = false, has_tx = false, has_new_tx = false, has_rt = false;
    fs_explain_t explain = FS_EXPLAIN_NONE;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RunAggregationQueryRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && (fno == 1U || fno == 2U || fno == 4U || fno == 5U || fno == 6U || fno == 8U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) parent_res = sl;
        else if (fno == 2U) {
          has_saq = true;
          saq_pb = sl;
        } else if (fno == 4U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 6U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        } else if (fno == 8U && !fs_pb_explain_options(sl, &explain)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed explain_options";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db, parent_rel;
    femu_structured_query_t sq;
    femu_aggregation_t aggs[5];
    size_t agg_cnt = 0U;
    if (!has_saq || !parse_parent_resource_name(parent_res, &proj, &db, &parent_rel) ||
        !pb_parse_structured_agg_query_msg(saq_pb, parent_rel, arena, &sq, aggs, &agg_cnt)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : svc->profile.kind == FEMU_PROFILE_STRICT && s_fs_decode_detail != NULL
                          ? s_fs_decode_detail
                          : "Invalid RunAggregationQueryRequest";
      return true;
    }

    bool latest_count = explain == FS_EXPLAIN_NONE && !has_tx && !has_new_tx && !has_rt && fs_only_counts(aggs, agg_cnt);
    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    if (latest_count) {
      read_ns = fs_all_counts_capped_at_zero(aggs, agg_cnt) ? femu_i128_from_i64(-1000LL) : eff_firestore_now(svc, proj, db, now);
    } else {
      femu_svc_err_t cerr = pb_resolve_read_consistency(
          svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns,
          &minted_tx, new_tok);
      if (cerr != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
        return true;
      }
    }

    femu_structured_query_t norm_q;
    femu_slice_t agg_req_fields[5];
    size_t agg_req_cnt = 0U;
    femu_svc_err_t perr = prepare_aggregation_query_plan(svc,
        &sq, aggs, agg_cnt, arena, &norm_q, NULL, agg_req_fields, &agg_req_cnt);
    if (perr != FEMU_SVC_OK) {
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, perr, out_grpc_msg);
      return true;
    }

    femu_fs_plan_t plan;
    femu_svc_err_t gerr = fs_index_gate(svc, proj, db, &sq, true, aggs, agg_cnt, explain, now, arena, &plan);
    if (gerr != FEMU_SVC_OK) {
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, gerr, out_grpc_msg);
      return true;
    }

    uint64_t explain_started = fs_monotonic_ns();
    femu_map_entry_t *agg_ents = NULL;
    size_t agg_out_cnt = 0U;
    femu_svc_err_t aerr = femu_fs_run_aggregation_query(
        svc, proj, db, &sq, aggs, agg_cnt, rtree, &auth, admin_bypass, now, arena, &agg_ents, &agg_out_cnt);
    if (aerr != FEMU_SVC_OK) {
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, aerr, out_grpc_msg);
      return true;
    }
    fs_explain_metrics_t metrics;
    if (explain != FS_EXPLAIN_NONE) {
      fs_explain_exec_t exec = {1, 0U, false, 0U, 0U};
      femu_svc_err_t xerr = FEMU_SVC_OK;
      if (explain == FS_EXPLAIN_ANALYZE) {
        xerr = fs_explain_aggregation_exec(svc, proj, db, rtree, &sq, aggs, agg_cnt, &plan, explain_started, now, arena,
                                           &exec);
      }
      if (xerr == FEMU_SVC_OK && !fs_explain_metrics(&sq, true, aggs, agg_cnt, &plan,
                                                     explain == FS_EXPLAIN_ANALYZE ? &exec : NULL, arena, &metrics)) {
        xerr = FEMU_SVC_ERR_OOM;
      }
      if (xerr != FEMU_SVC_OK) {
        if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
        *out_grpc_status = svc_err_to_grpc_code(svc, xerr, out_grpc_msg);
        return true;
      }
    }
    if (rtx != NULL &&
        !tx_record_query_read_ex(
            svc, rtx, proj, db, &norm_q, agg_req_fields, agg_req_cnt, now, arena)) {
      if (minted_tx) tx_slot_clear(rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    /* `AggregationResult { 2: map<string, Value> aggregate_fields }` */
    svc_buf_t res_pb;
    sbuf_init(&res_pb, arena, 128U);
    for (size_t i = 0U; i < agg_out_cnt; i++) {
      if (!encode_pb_map_entry(&res_pb, agg_ents[i].key, agg_ents[i].value, 2U, 0U)) {
        res_pb.oom = true;
      }
    }
    /* `RunAggregationQueryResponse { 1: AggregationResult result, 2?: transaction, 3: read_time,
     * 10?: explain_metrics }`: a plan-only explain answers no result and no read time. */
    svc_buf_t resp_pb;
    sbuf_init(&resp_pb, arena, res_pb.len + 64U);
    if (explain != FS_EXPLAIN_PLAN) {
      (void)sbuf_put_tag_len(&resp_pb, 1U, res_pb.len);
      (void)sbuf_put(&resp_pb, res_pb.buf, res_pb.len);
    }
    if (minted_tx) {
      (void)sbuf_put_tag_len(&resp_pb, 2U, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put(&resp_pb, new_tok, FEMU_TX_TOKEN_BYTES);
    }
    if (explain != FS_EXPLAIN_PLAN) (void)encode_pb_timestamp_msg(&resp_pb, 3U, i128_to_ts(read_ns));
    if (explain != FS_EXPLAIN_NONE) fs_explain_put_pb(&resp_pb, 10U, &metrics);
    bool res_oom = res_pb.oom;
    sbuf_free(&res_pb);

    svc_buf_t wire;
    sbuf_init(&wire, arena, resp_pb.len + 16U);
    if (res_oom || resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&resp_pb);
      sbuf_free(&wire);
      if (minted_tx && rtx != NULL) tx_slot_clear(rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&resp_pb);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  if (femu_slice_eq(rpc, femu_slice_from_cstr("ListCollectionIds"))) {
    grpc_list_collection_ids(svc, pb_req, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                             out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("PartitionQuery"))) {
    grpc_partition_query(svc, pb_req, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                         out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("ListDocuments"))) {
    grpc_list_documents(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                        out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BatchWrite"))) {
    grpc_batch_write(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                     out_framed_len);
    if (out_mutated != NULL) *out_mutated = (svc->mutation_seq != prev_mut);
    return true;
  }

  *out_grpc_status = FEMU_GRPC_UNIMPLEMENTED;
  *out_grpc_msg = "Method not implemented";
  return true;
}

bool femu_services_dispatch_grpc_framed(femu_services_t *svc,
                                        femu_slice_t grpc_path,
                                        femu_slice_t auth_header,
                                        femu_slice_t pb_req,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint32_t *out_grpc_status,
                                        const char **out_grpc_msg,
                                        uint8_t **out_framed_heap,
                                        size_t *out_framed_len,
                                        bool *out_mutated) {
  femu_grpc_producer_t *producer = NULL;
  bool handled = femu_services_dispatch_grpc_streaming(svc, grpc_path, auth_header, pb_req, now, arena,
      out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len, out_mutated, &producer);
  if (!producer) return handled;
  svc_buf_t wire;
  sbuf_init(&wire, arena, 0U);
  bool ok = true;
  while (ok && !femu_grpc_producer_done(producer)) {
    uint8_t *frame;
    size_t len;
    ok = femu_grpc_producer_next(producer, &frame, &len, NULL) && sbuf_put(&wire, frame, len);
    free(frame);
  }
  femu_grpc_producer_free(producer);
  if (!ok || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    sbuf_free(&wire);
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
  }
  return handled;
}

bool femu_services_dispatch_grpc_unary(femu_services_t *svc,
                                       femu_slice_t grpc_path,
                                       femu_slice_t auth_header,
                                       femu_slice_t pb_req,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg,
                                       femu_slice_t *out_pb_resp) {
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  if (!femu_services_dispatch_grpc_framed(svc,
                                          grpc_path,
                                          auth_header,
                                          pb_req,
                                          now,
                                          arena,
                                          out_grpc_status,
                                          out_grpc_msg,
                                          &framed,
                                          &framed_len,
                                          NULL)) {
    return false;
  }
  if (*out_grpc_status == FEMU_GRPC_OK && framed != NULL && framed_len >= 5U) {
    femu_slice_t unframed;
    size_t consumed = 0U;
    if (femu_grpc_parse_message(femu_slice_from_bytes(framed, framed_len), &unframed, &consumed) ==
        FEMU_WIRE_OK) {
      *out_pb_resp = svc_arena_dup(arena, unframed);
    }
  } else {
    *out_pb_resp = femu_slice_from_bytes(NULL, 0U);
  }
  free(framed);
  return true;
}

/* --- Bidirectional gRPC `Write` Stream (`google.firestore.v1.Firestore/Write`) --- */

struct femu_grpc_write_stream {
  femu_write_terminal_t terminal;
  femu_grpc_appcheck_context_t *appcheck;
  bool handshake_done;
  uint64_t incarnation;
  char *project_id;
  size_t project_id_len;
  char *database_id;
  size_t database_id_len;
  char stream_id[48];
  size_t stream_id_len;
  uint8_t token_prefix[8];
  uint64_t issued_seq;
  uint64_t acked_seq;
};

femu_grpc_write_stream_t *femu_services_write_stream_create(const femu_services_t *svc) {
  femu_grpc_write_stream_t *ws =
      (femu_grpc_write_stream_t *)calloc(1U, sizeof(femu_grpc_write_stream_t));
  if (ws == NULL) return NULL;
  ws->incarnation = svc != NULL ? svc->stream_epoch : 1ULL;
  (void)svc_csprng_bytes(ws->token_prefix, sizeof(ws->token_prefix));
  return ws;
}

void femu_services_write_stream_destroy(femu_grpc_write_stream_t *ws) {
  if (ws == NULL) return;
  free(ws->project_id);
  free(ws->database_id);
  free(ws);
}

femu_write_terminal_t femu_services_write_terminal(const femu_grpc_write_stream_t *ws) {
  return ws->terminal;
}

static bool write_has_no_operation(femu_slice_t write) {
  uint32_t pos = 0U;
  grpc_pb_field_t field;
  while (pos < write.len) {
    if (!grpc_pb_next_field(write, &pos, &field)) return false;
    if (field.number == 1U || field.number == 2U || field.number == 5U || field.number == 6U) return false;
  }
  return true;
}

bool femu_services_write_stream_step(femu_services_t *svc,
                                     femu_grpc_write_stream_t *ws,
                                     femu_slice_t auth_header,
                                     femu_slice_t pb_msg,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len,
                                     bool *out_mutated) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (out_mutated != NULL) *out_mutated = false;
  if (svc == NULL || ws == NULL) return false;
  ws->terminal = FEMU_WRITE_TERMINAL_ORDINARY;
  s_fs_map_detail = NULL;
  svc->fs_err_detail = NULL;

  if (!femu_tx_incarnation_matches(ws->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }

  /* `WriteRequest { 1: string database, 2: string stream_id, 3: repeated Write writes, 4: bytes stream_token }` */
  femu_slice_t db_res = femu_slice_from_cstr("");
  femu_slice_t stream_id = femu_slice_from_cstr("");
  femu_slice_t stream_tok = femu_slice_from_bytes(NULL, 0U);
  size_t wcnt = 0U;
  bool empty_operation = false;

  uint32_t pos = 0U, lim = (uint32_t)pb_msg.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed WriteRequest";
      return true;
    }
    pos = next;
    if (wt == 2U && fno >= 1U && fno <= 4U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed field";
        return true;
      }
      femu_slice_t sl = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      if (fno == 1U) db_res = sl;
      else if (fno == 2U) stream_id = sl;
      else if (fno == 3U) {
        wcnt++;
        if (ws->handshake_done && write_has_no_operation(sl)) empty_operation = true;
      } else stream_tok = sl;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_msg.ptr, lim, wt, pos, lim, &sn) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed field";
        return true;
      }
      pos = sn;
    }
  }

  femu_slice_t proj, db;
  if (empty_operation) {
    ws->terminal = FEMU_WRITE_TERMINAL_EMPTY_OPERATION;
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "empty write operation";
    return true;
  }
  if (!ws->handshake_done) {
    if (stream_tok.len > 0U && stream_id.len == 0U && wcnt == 0U) ws->terminal = FEMU_WRITE_TERMINAL_FIRST_TOKEN;
    if (db_res.len == 0U) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "the first Write request must name the database";
      return true;
    }
    if (stream_id.len > 0U) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "write stream resumption is not supported; start a new stream";
      return true;
    }
    if (stream_tok.len > 0U) {
      *out_grpc_status = FEMU_GRPC_ABORTED;
      *out_grpc_msg = "resuming a stream not supported";
      return true;
    }
    if (wcnt > 0U || !parse_database_resource_name(db_res, &proj, &db)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Write handshake requires database and empty writes";
      return true;
    }
    if (!grpc_stream_parent_ids(proj, db, arena, out_grpc_status, out_grpc_msg)) return true;
    if (!femu_services_grpc_admit_appcheck(svc, ws->appcheck, auth_header, proj, now, arena,
                                         out_grpc_status, out_grpc_msg)) return true;
  }
  femu_cel_auth_t auth;
  bool admin_bypass = false;
  femu_slice_t ws_project = ws->project_id != NULL ? femu_slice_from_bytes((const uint8_t *)ws->project_id, ws->project_id_len)
                                                   : proj;
  femu_svc_err_t auth_err = FEMU_SVC_OK;
  if (!fs_extract_bearer(svc, auth_header, ws_project, now, arena, &auth, &admin_bypass, &auth_err, NULL)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
    return true;
  }

  if (!ws->handshake_done) {
    {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, proj, db, arena)
                                                                      : fs_admin_refusal(svc, proj, db, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
    ws->project_id = (char *)malloc(proj.len + 1U);
    ws->database_id = (char *)malloc(db.len + 1U);
    if (ws->project_id == NULL || ws->database_id == NULL) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ws->project_id, proj.ptr, proj.len);
    ws->project_id[proj.len] = '\0';
    ws->project_id_len = proj.len;
    memcpy(ws->database_id, db.ptr, db.len);
    ws->database_id[db.len] = '\0';
    ws->database_id_len = db.len;

    int sn = snprintf(ws->stream_id, sizeof(ws->stream_id), "fireemu-%" PRIu64, svc->next_write_stream_seq++);
    ws->stream_id_len = (size_t)sn;
    ws->issued_seq = 1ULL;
    ws->acked_seq = 1ULL;
    ws->handshake_done = true;

    uint8_t tok16[16];
    memcpy(tok16, ws->token_prefix, 8U);
    femu_tx_pack_u64_be(tok16 + 8U, ws->issued_seq);

    /* `WriteResponse { 1: stream_id, 2: stream_token }` */
    svc_buf_t resp_pb;
    sbuf_init(&resp_pb, arena, 96U);
    (void)sbuf_put_tag_len(&resp_pb, 1U, ws->stream_id_len);
    (void)sbuf_put(&resp_pb, ws->stream_id, ws->stream_id_len);
    (void)sbuf_put_tag_len(&resp_pb, 2U, 16U);
    (void)sbuf_put(&resp_pb, tok16, 16U);

    svc_buf_t wire;
    sbuf_init(&wire, arena, resp_pb.len + 16U);
    if (resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&resp_pb);
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&resp_pb);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* Subsequent `WriteRequest` frames (`ws->handshake_done == true`) */
  if (db_res.len > 0U || stream_id.len > 0U) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "database and stream_id must be omitted after handshake";
    return true;
  }
  uint64_t next_acked_seq = ws->acked_seq;
  if (stream_tok.len > 0U) {
    if (stream_tok.len != 16U ||
        !femu_ct_slice_eq(femu_slice_from_bytes(stream_tok.ptr, 8U),
                          femu_slice_from_bytes(ws->token_prefix, 8U))) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "unknown write stream token";
      return true;
    }
    uint64_t tok_seq = femu_tx_unpack_u64_be(stream_tok.ptr + 8U);
    if (!FemuTxAggSpec_tx_write_seq_valid(ws->acked_seq, ws->issued_seq, tok_seq)) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "unknown write stream token";
      return true;
    }
    next_acked_seq = tok_seq;
  }

  proj = femu_slice_from_bytes((const uint8_t *)ws->project_id, ws->project_id_len);
  db = femu_slice_from_bytes((const uint8_t *)ws->database_id, ws->database_id_len);
  uint64_t prev_mut = svc->mutation_seq;

  fs_write_op_t *ops = NULL;
  if (wcnt > 0U) {
    ops = (fs_write_op_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_write_op_t));
    if (ops == NULL) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    size_t wi = 0U;
    pos = 0U;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next);
      pos = next;
      if (fno == 3U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl);
        if (!pb_parse_write_msg(
                femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf)), arena, &ops[wi])) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
          return true;
        }
        wi++;
        pos = pl;
      } else {
        uint32_t sn = 0U;
        (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_msg.ptr, lim, wt, pos, lim, &sn);
        pos = sn;
      }
    }
  }

  femu_cow_btree_t final_tree;
  fs_staged_write_t *staged = NULL;
  femu_i128_t commit_ns = eff_firestore_now(svc, proj, db, now);
  bool has_mut = false;
  femu_tx_entry_t *unused_tx = NULL;
  if (wcnt > 0U) {
    femu_svc_err_t serr = stage_write_batch(svc, FEMU_FS_ROUTE_WRITE_STREAM,
                                            proj,
                                            db,
                                            ops,
                                            wcnt,
                                            false,
                                            femu_slice_from_bytes(NULL, 0U),
                                            &auth,
                                            admin_bypass,
                                            now,
                                            arena,
                                            &final_tree,
                                            &staged,
                                            &commit_ns,
                                            &has_mut,
                                            &unused_tx, NULL, false);
    if (serr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, serr, out_grpc_msg);
      return true;
    }
  }

  ws->issued_seq++;
  uint8_t next_tok[16];
  memcpy(next_tok, ws->token_prefix, 8U);
  femu_tx_pack_u64_be(next_tok + 8U, ws->issued_seq);

  /* `WriteResponse { 2: bytes stream_token, 3: repeated WriteResult, 4?: Timestamp commit_time }` */
  svc_buf_t resp_pb;
  sbuf_init(&resp_pb, arena, 128U);
  (void)sbuf_put_tag_len(&resp_pb, 2U, 16U);
  (void)sbuf_put(&resp_pb, next_tok, 16U);
  for (size_t i = 0U; i < wcnt; i++) {
    if (!encode_pb_write_result_msg(&resp_pb, 3U, &staged[i])) {
      resp_pb.oom = true;
    }
  }
  if (wcnt > 0U && !encode_pb_timestamp_msg(&resp_pb, 4U, i128_to_ts(commit_ns))) {
    resp_pb.oom = true;
  }

  svc_buf_t wire;
  sbuf_init(&wire, arena, resp_pb.len + 16U);
  if (resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
      !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    sbuf_free(&resp_pb);
    sbuf_free(&wire);
    if (wcnt > 0U) femu_btree_destroy(&final_tree);
    ws->issued_seq--;
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return true;
  }
  sbuf_free(&resp_pb);

  if (wcnt > 0U) {
    femu_svc_err_t publish_error = try_commit_staged_write_batch(
        svc, proj, db, &final_tree, staged, wcnt, &auth, admin_bypass, has_mut, commit_ns, NULL);
    if (publish_error != FEMU_SVC_OK) {
      free(*out_framed_heap);
      *out_framed_heap = NULL;
      *out_framed_len = 0U;
      ws->issued_seq--;
      *out_grpc_status = svc_err_to_grpc_code(svc, publish_error, out_grpc_msg);
      if (publish_error == FEMU_SVC_ERR_RESOURCE_EXHAUSTED) *out_grpc_msg = "Functions EventOutbox capacity exhausted";
      return true;
    }
  }
  ws->acked_seq = next_acked_seq;
  if (out_mutated != NULL) *out_mutated = (svc->mutation_seq != prev_mut);
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}

/* --- Bidirectional gRPC `Listen` Stream (`google.firestore.v1.Firestore/Listen`) --- */

typedef struct {
  char *doc_name;
  size_t doc_name_len;
  uint8_t *raw_val;
  size_t raw_val_len;
} listen_doc_snap_t;

typedef struct {
  bool active;
  bool assigned;
  int32_t target_id;
  bool is_docs_target;
  char **doc_names;
  size_t *doc_name_lens;
  size_t doc_count;
  bool has_q_arena;
  femu_arena_t q_arena;
  femu_structured_query_t sq;
  uint64_t tag_generation;
  uint8_t target_identity[8];
  uint8_t target_tag8[8];
  bool replay;
  listen_doc_snap_t *view;
  size_t view_count;
} listen_target_t;

struct femu_grpc_listen_stream {
  femu_grpc_listen_stream_t **link;
  femu_grpc_listen_stream_t *next;
  femu_grpc_appcheck_context_t *appcheck;
  bool webchannel;
  bool id_refused;
  bool has_opened_at;
  bool is_end_user;
  femu_i128_t opened_at;
  uint8_t wc_database_identity[8];
  uint8_t wc_database_tag[8];
  uint64_t wc_seen_version;
  bool bound_db;
  uint64_t incarnation;
  char *project_id;
  size_t project_id_len;
  char *database_id;
  size_t database_id_len;
  char *auth_hdr;
  size_t auth_hdr_len;
  uint32_t target_capacity;
  listen_target_t *targets;
};

void femu_services_grpc_stream_bind_appcheck(femu_grpc_listen_stream_t *listen, femu_grpc_write_stream_t *write,
                                           femu_grpc_appcheck_context_t *context) {
  if (listen) listen->appcheck = context;
  if (write) write->appcheck = context;
}

static void listen_free_view(listen_doc_snap_t *view, size_t cnt) {
  if (view == NULL) return;
  for (size_t i = 0U; i < cnt; i++) {
    free(view[i].doc_name);
    free(view[i].raw_val);
  }
  free(view);
}

static void listen_target_clear(listen_target_t *t) {
  if (t->doc_names != NULL) {
    for (size_t i = 0U; i < t->doc_count; i++) free(t->doc_names[i]);
    free(t->doc_names);
  }
  free(t->doc_name_lens);
  if (t->has_q_arena) {
    femu_arena_destroy(&t->q_arena);
  }
  listen_free_view(t->view, t->view_count);
  memset(t, 0, sizeof(*t));
}

void femu_services_listen_stream_open(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t default_project,
                                      femu_i128_t opened_at,
                                      femu_arena_t *arena) {
  if (ls == NULL) return;
  ls->opened_at = opened_at;
  ls->has_opened_at = true;
  if (svc != NULL && !svc->rules_disabled && !ls->webchannel && auth_header.len > 0U && arena != NULL) {
    femu_cel_auth_t auth;
    bool admin_bypass = false;
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (fs_extract_bearer(svc, auth_header, default_project, opened_at, arena, &auth, &admin_bypass, &auth_err, NULL)) {
      ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
      return;
    }
    /* Named-session ID tokens carry their own project in `aud` (`rules.rs:960`). */
    if (auth_header.len > 7U && (auth_header.ptr[0] == 'B' || auth_header.ptr[0] == 'b') &&
        (auth_header.ptr[1] == 'e' || auth_header.ptr[1] == 'E') &&
        (auth_header.ptr[2] == 'a' || auth_header.ptr[2] == 'A') &&
        (auth_header.ptr[3] == 'r' || auth_header.ptr[3] == 'R') &&
        (auth_header.ptr[4] == 'e' || auth_header.ptr[4] == 'E') &&
        (auth_header.ptr[5] == 'r' || auth_header.ptr[5] == 'R') && auth_header.ptr[6] == ' ') {
      femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
      femu_jwt_verified_t jv;
      if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) == FEMU_CRYPTO_OK &&
          jv.payload.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jaud = femu_json_object_get(&jv.payload, femu_slice_from_cstr("aud"));
        if (jaud != NULL && jaud->kind == FEMU_JSON_STRING && jaud->u.str_val.len > 0U &&
            !femu_slice_eq(jaud->u.str_val, default_project) &&
            fs_extract_bearer(svc, auth_header, jaud->u.str_val, opened_at, arena, &auth, &admin_bypass, &auth_err,
                              NULL)) {
          ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
        }
      }
    }
  }
}

bool femu_services_listen_stream_is_end_user(const femu_grpc_listen_stream_t *ls) {
  return ls != NULL && !ls->webchannel && ls->is_end_user;
}

bool femu_services_listen_stream_deadline_reached(const femu_services_t *svc,
                                                  const femu_grpc_listen_stream_t *ls,
                                                  femu_i128_t now) {
  if (svc == NULL || ls == NULL) return false;
  if (svc->rules_disabled || !svc->profile.listen_stream_lifetime_one_hour ||
      !femu_services_listen_stream_is_end_user(ls) || !ls->has_opened_at) {
    return false;
  }
  femu_i128_t deadline;
  if (!femu_i128_checked_add(ls->opened_at, femu_i128_from_sec_nanos(3600, 0U), &deadline)) return false;
  return femu_i128_cmp(now, deadline) >= 0;
}

femu_grpc_listen_stream_t *femu_services_listen_stream_create(femu_services_t *svc) {
  femu_grpc_listen_stream_t *ls =
      (femu_grpc_listen_stream_t *)calloc(1U, sizeof(femu_grpc_listen_stream_t));
  if (ls == NULL) return NULL;
  if (svc != NULL) {
    ls->link = &svc->listeners;
    ls->next = svc->listeners;
    if (ls->next) ls->next->link = &ls->next;
    svc->listeners = ls;
  }
  ls->incarnation = svc != NULL ? svc->stream_epoch : 1ULL;
  return ls;
}

femu_grpc_listen_stream_t *femu_services_wc_listen_stream_create(femu_services_t *svc) {
  femu_grpc_listen_stream_t *ls = femu_services_listen_stream_create(svc);
  if (ls != NULL) ls->webchannel = true;
  return ls;
}

/* The token authenticates a version and, in strict mode, the issuance timestamp
 * and a nonce. The scope tag is an HMAC input rather than a client-visible field. */
enum {
  WC_TOKEN_BODY = 32U,
  WC_TOKEN_MAC = 16U,
  WC_TOKEN_BYTES = WC_TOKEN_BODY + WC_TOKEN_MAC,
};

static void wc_listen_token_mac(const femu_services_t *svc, const uint8_t *body,
                                const uint8_t scope[8], uint8_t mac[32]) {
  uint8_t signed_data[8U + WC_TOKEN_BODY + 8U];
  memcpy(signed_data, "wclisten", 8U);
  memcpy(signed_data + 8U, body, WC_TOKEN_BODY);
  memcpy(signed_data + 8U + WC_TOKEN_BODY, scope, 8U);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(signed_data, sizeof(signed_data)), mac);
}

static bool wc_listen_token_issue(const femu_services_t *svc, uint64_t version, const uint8_t scope[8],
                                  femu_timestamp_t read_time, uint8_t out[WC_TOKEN_BYTES]) {
  memset(out, 0, WC_TOKEN_BODY);
  femu_tx_pack_u64_be(out, version);
  if (svc->profile.kind == FEMU_PROFILE_STRICT) {
    femu_tx_pack_u64_be(out + 8U, (uint64_t)read_time.seconds);
    femu_tx_pack_u64_be(out + 16U, (uint64_t)read_time.nanos);
    if (!svc_csprng_bytes(out + 24U, 8U)) return false;
  }
  uint8_t mac[32];
  wc_listen_token_mac(svc, out, scope, mac);
  memcpy(out + WC_TOKEN_BODY, mac, WC_TOKEN_MAC);
  return true;
}

static bool wc_listen_token_matches(const femu_services_t *svc, femu_slice_t token, const uint8_t scope[8]) {
  if (token.len != WC_TOKEN_BYTES) return false;
  uint8_t mac[32];
  wc_listen_token_mac(svc, token.ptr, scope, mac);
  return femu_ct_slice_eq(femu_slice_from_bytes(token.ptr + WC_TOKEN_BODY, WC_TOKEN_MAC),
                          femu_slice_from_bytes(mac, WC_TOKEN_MAC));
}

static void unlink_listener(femu_grpc_listen_stream_t *ls) {
  if (ls->link == NULL) return;
  *ls->link = ls->next;
  if (ls->next) ls->next->link = ls->link;
  ls->link = NULL;
  ls->next = NULL;
}

static void detach_listeners(femu_services_t *svc) {
  while (svc->listeners) unlink_listener(svc->listeners);
}

/* Keep the reset on each existing target until the transport can drain it. A target added during backpressure already sees the replacement. */
void femu_services_replace_project(femu_services_t *svc, femu_slice_t project) {
  bump_database_incarnation(svc);
  uint64_t owner = tx_project_hash(project);
  for (size_t i = 0U; i < FEMU_MAX_ACTIVE_TX; i++) {
    femu_tx_entry_t *tx = &svc->txs[i];
    if (femu_tx_replaced(tx->state != FEMU_TX_SLOT_FREE, tx->project_hash64, owner)) tx_slot_clear(tx);
  }
  for (femu_grpc_listen_stream_t *ls = svc->listeners; ls; ls = ls->next) {
    if (!ls->bound_db || ls->project_id_len != project.len || memcmp(ls->project_id, project.ptr, project.len) != 0) continue;
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      if (ls->targets[i].active) ls->targets[i].replay = true;
    }
  }
}

void femu_services_listen_stream_destroy(femu_grpc_listen_stream_t *ls) {
  if (ls == NULL) return;
  unlink_listener(ls);
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    if (ls->targets[i].active) listen_target_clear(&ls->targets[i]);
  }
  free(ls->targets);
  free(ls->project_id);
  free(ls->database_id);
  free(ls->auth_hdr);
  free(ls);
}

/* Encode `ListenResponse { 2: TargetChange { 1: type, 2: target_ids, 3?: Status, 4?: resume_token, 6?: read_time } }` */
static bool encode_listen_target_change_frame(svc_buf_t *wire,
                                              femu_arena_t *arena,
                                              uint32_t change_type,
                                              const int32_t *tids,
                                              size_t tid_cnt,
                                              bool has_cause,
                                              uint32_t cause_code,
                                              const char *cause_msg,
                                              femu_slice_t resume_tok,
                                              bool has_read_time,
                                              femu_timestamp_t read_ts) {
  svc_buf_t tc;
  sbuf_init(&tc, arena, 96U);
  if (change_type != 0U) {
    (void)sbuf_put_byte(&tc, 0x08U);
    (void)sbuf_put_varint(&tc, (uint64_t)change_type);
  }
  for (size_t i = 0U; i < tid_cnt; i++) {
    (void)sbuf_put_byte(&tc, 0x10U); /* `2: repeated int32 target_ids` */
    (void)sbuf_put_varint(&tc, (uint64_t)(int64_t)tids[i]);
  }
  if (has_cause) {
    /* `3: google.rpc.Status { 1: int32 code, 2: string message }` */
    svc_buf_t st;
    sbuf_init(&st, arena, 48U);
    if (cause_code != 0U) {
      (void)sbuf_put_byte(&st, 0x08U);
      (void)sbuf_put_varint(&st, (uint64_t)cause_code);
    }
    size_t mlen = cause_msg != NULL ? strlen(cause_msg) : 0U;
    if (mlen > 0U) {
      (void)sbuf_put_tag_len(&st, 2U, mlen);
      (void)sbuf_put(&st, cause_msg, mlen);
    }
    (void)sbuf_put_tag_len(&tc, 3U, st.len);
    (void)sbuf_put(&tc, st.buf, st.len);
    sbuf_free(&st);
  }
  if (resume_tok.len > 0U) {
    (void)sbuf_put_tag_len(&tc, 4U, resume_tok.len);
    (void)sbuf_put(&tc, resume_tok.ptr, resume_tok.len);
  }
  if (has_read_time) {
    /* `read_time = 6` (note: NO field 5 on `TargetChange`!) */
    (void)encode_pb_timestamp_msg(&tc, 6U, read_ts);
  }

  svc_buf_t lr;
  sbuf_init(&lr, arena, tc.len + 16U);
  (void)sbuf_put_tag_len(&lr, 2U, tc.len); /* `ListenResponse.target_change = 2` */
  (void)sbuf_put(&lr, tc.buf, tc.len);
  bool ok = !tc.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&tc);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 3: DocumentChange { 1: Document, 5: target_ids, 6: removed_target_ids } }` */
static bool encode_listen_doc_change_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           const femu_fs_doc_t *doc,
                                           const int32_t *added_tids,
                                           size_t added_cnt,
                                           const int32_t *removed_tids,
                                           size_t removed_cnt) {
  femu_slice_t doc_pb;
  if (!femu_fs_doc_to_pb(doc, NULL, arena, &doc_pb)) return false;
  svc_buf_t dc;
  sbuf_init(&dc, arena, doc_pb.len + 32U);
  (void)sbuf_put_tag_len(&dc, 1U, doc_pb.len);
  (void)sbuf_put(&dc, doc_pb.ptr, doc_pb.len);
  for (size_t i = 0U; i < added_cnt; i++) {
    (void)sbuf_put_byte(&dc, 0x28U); /* `5: repeated int32 target_ids` (`(5 << 3) | 0 = 0x28`) */
    (void)sbuf_put_varint(&dc, (uint64_t)(int64_t)added_tids[i]);
  }
  for (size_t i = 0U; i < removed_cnt; i++) {
    (void)sbuf_put_byte(&dc, 0x30U); /* `6: repeated int32 removed_target_ids` (`(6 << 3) | 0 = 0x30`) */
    (void)sbuf_put_varint(&dc, (uint64_t)(int64_t)removed_tids[i]);
  }
  svc_buf_t lr;
  sbuf_init(&lr, arena, dc.len + 16U);
  (void)sbuf_put_tag_len(&lr, 3U, dc.len); /* `ListenResponse.document_change = 3` */
  (void)sbuf_put(&lr, dc.buf, dc.len);
  bool ok = !dc.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dc);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 4: DocumentDelete { 1: string document, 4: read_time, 6: removed_target_ids } }` */
static bool encode_listen_doc_delete_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           femu_slice_t doc_name,
                                           int32_t removed_tid,
                                           femu_timestamp_t read_ts) {
  svc_buf_t dd;
  sbuf_init(&dd, arena, doc_name.len + 32U);
  (void)sbuf_put_tag_len(&dd, 1U, doc_name.len);
  (void)sbuf_put(&dd, doc_name.ptr, doc_name.len);
  (void)encode_pb_timestamp_msg(&dd, 4U, read_ts);
  (void)sbuf_put_byte(&dd, 0x30U); /* `6: repeated int32 removed_target_ids` */
  (void)sbuf_put_varint(&dd, (uint64_t)(int64_t)removed_tid);

  svc_buf_t lr;
  sbuf_init(&lr, arena, dd.len + 16U);
  (void)sbuf_put_tag_len(&lr, 4U, dd.len); /* `ListenResponse.document_delete = 4` */
  (void)sbuf_put(&lr, dd.buf, dd.len);
  bool ok = !dd.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dd);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 5: ExistenceFilter { 1: int32 target_id, 2: int32 count } }` */
static bool encode_listen_existence_filter_frame(svc_buf_t *wire,
                                                 femu_arena_t *arena,
                                                 int32_t tid,
                                                 size_t doc_count) {
  svc_buf_t ef;
  sbuf_init(&ef, arena, 24U);
  (void)sbuf_put_byte(&ef, 0x08U);
  (void)sbuf_put_varint(&ef, (uint64_t)(int64_t)tid);
  if (doc_count > 0U) {
    (void)sbuf_put_byte(&ef, 0x10U);
    (void)sbuf_put_varint(&ef, (uint64_t)doc_count);
  }
  svc_buf_t lr;
  sbuf_init(&lr, arena, ef.len + 8U);
  (void)sbuf_put_tag_len(&lr, 5U, ef.len); /* `ListenResponse.filter = 5` */
  (void)sbuf_put(&lr, ef.buf, ef.len);
  bool ok = !ef.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&ef);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 6: DocumentRemove { 1: string document, 2: repeated int32 removed_target_ids, 4: read_time } }` */
static bool encode_listen_doc_remove_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           femu_slice_t doc_name,
                                           int32_t removed_tid,
                                           femu_timestamp_t read_ts) {
  svc_buf_t dr;
  sbuf_init(&dr, arena, doc_name.len + 32U);
  (void)sbuf_put_tag_len(&dr, 1U, doc_name.len);
  (void)sbuf_put(&dr, doc_name.ptr, doc_name.len);
  (void)sbuf_put_byte(&dr, 0x10U); /* `2: repeated int32 removed_target_ids` */
  (void)sbuf_put_varint(&dr, (uint64_t)(int64_t)removed_tid);
  (void)encode_pb_timestamp_msg(&dr, 4U, read_ts);

  svc_buf_t lr;
  sbuf_init(&lr, arena, dr.len + 16U);
  (void)sbuf_put_tag_len(&lr, 6U, dr.len); /* `ListenResponse.document_remove = 6` */
  (void)sbuf_put(&lr, dr.buf, dr.len);
  bool ok = !dr.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dr);
  sbuf_free(&lr);
  return ok;
}

static femu_svc_err_t eval_listen_target_view(femu_services_t *svc,
                                              const femu_grpc_listen_stream_t *ls,
                                              const listen_target_t *t,
                                              const femu_cel_auth_t *auth,
                                              bool admin_bypass,
                                              femu_i128_t now,
                                              femu_arena_t *arena,
                                              femu_fs_doc_t **out_docs,
                                              listen_doc_snap_t **out_snaps,
                                              size_t *out_cnt) {
  *out_docs = NULL;
  *out_snaps = NULL;
  *out_cnt = 0U;
  femu_slice_t proj = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
  femu_slice_t db = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);

  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;

  if (t->is_docs_target) {
    if (t->doc_count > 0U) {
      docs = (femu_fs_doc_t *)femu_arena_alloc(arena, t->doc_count * sizeof(femu_fs_doc_t));
      if (docs == NULL) return FEMU_SVC_ERR_OOM;
    }
    svc_read_budget_t budget;
    memset(&budget, 0, sizeof(budget));
    for (size_t i = 0U; i < t->doc_count; i++) {
      femu_slice_t dn = femu_slice_from_bytes((const uint8_t *)t->doc_names[i], t->doc_name_lens[i]);
      femu_doc_path_view_t dvw;
      if (fs_parse_doc_name(arena, dn, &dvw) != FEMU_PATH_OK ||
          !femu_slice_eq(dvw.project_id, proj) || !femu_slice_eq(dvw.database_id, db)) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      bool exists = false;
      femu_fs_doc_t doc;
      if (!load_stored_doc(svc->firestore_store, dn, arena, &exists, &doc)) {
        return FEMU_SVC_ERR_OOM;
      }
      femu_svc_err_t rerr = check_firestore_rules_ex(svc,
                                                     &dvw,
                                                     FEMU_CEL_METHOD_GET,
                                                     auth,
                                                     admin_bypass,
                                                     now,
                                                     exists ? &doc.fields_map : NULL,
                                                     false,
                                                     NULL,
                                                     false,
                                                     0LL,
                                                     false,
                                                     0LL,
                                                     NULL,
                                                     NULL,
                                                     FEMU_CEL_DOC_READS_SINGLE,
                                                     &budget,
                                                     false,
                                                     arena);
      if (rerr != FEMU_SVC_OK) return rerr;
      if (exists) {
        docs[dcnt++] = doc;
      }
    }
  } else {
    femu_svc_err_t qerr = femu_fs_run_query_ex(
        svc, proj, db, &t->sq, NULL, true, false, auth, admin_bypass, now, arena, &docs, &dcnt, NULL);
    if (qerr != FEMU_SVC_OK) return qerr;
  }

  listen_doc_snap_t *snaps = NULL;
  if (dcnt > 0U) {
    snaps = (listen_doc_snap_t *)calloc(dcnt, sizeof(listen_doc_snap_t));
    if (snaps == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < dcnt; i++) {
      femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
      (void)femu_btree_get(svc->firestore_store, docs[i].name, &raw);
      snaps[i].doc_name = (char *)malloc(docs[i].name.len + 1U);
      snaps[i].raw_val = (uint8_t *)malloc(raw.len == 0U ? 1U : raw.len);
      if (snaps[i].doc_name == NULL || snaps[i].raw_val == NULL) {
        listen_free_view(snaps, dcnt);
        return FEMU_SVC_ERR_OOM;
      }
      memcpy(snaps[i].doc_name, docs[i].name.ptr, docs[i].name.len);
      snaps[i].doc_name[docs[i].name.len] = '\0';
      snaps[i].doc_name_len = docs[i].name.len;
      if (raw.len > 0U) memcpy(snaps[i].raw_val, raw.ptr, raw.len);
      snaps[i].raw_val_len = raw.len;
    }
  }
  *out_docs = docs;
  *out_snaps = snaps;
  *out_cnt = dcnt;
  return FEMU_SVC_OK;
}

static void listen_bind_tag(uint64_t generation, const uint8_t identity[8], uint8_t tag[8]) {
  uint8_t input[16], digest[32];
  femu_tx_pack_u64_be(input, generation);
  memcpy(input + 8U, identity, 8U);
  femu_sha256(femu_slice_from_bytes(input, sizeof(input)), digest);
  memcpy(tag, digest, 8U);
}

static femu_svc_err_t listen_snapshot(femu_services_t *svc, femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now, uint64_t *version, femu_i128_t *read_ns) {
  femu_slice_t project = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
  femu_slice_t database = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);
  const femu_fs_timeline_t *timeline = fs_timeline_get(svc, project, database);
  if (timeline == NULL) return FEMU_SVC_ERR_OOM;
  *version = timeline->wc_version;
  if (ls->webchannel) listen_bind_tag(timeline->generation, ls->wc_database_identity, ls->wc_database_tag);
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    listen_target_t *t = &ls->targets[i];
    if (t->active && t->tag_generation != timeline->generation) {
      listen_bind_tag(timeline->generation, t->target_identity, t->target_tag8);
      t->tag_generation = timeline->generation;
    }
  }
  if (ls->webchannel) {
    /* A WebChannel snapshot reads the database clock without advancing the next commit's floor. */
    *read_ns = fs_timeline_now(timeline, now);
    return FEMU_SVC_OK;
  }
  return observe_firestore_read_ns(svc, project, database, now, read_ns);
}

bool femu_services_listen_stream_step(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t pb_msg,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len) {
  return femu_services_listen_stream_step_to(svc, ls, auth_header, pb_msg, now, arena, out_grpc_status,
                                             out_grpc_msg, out_framed_heap, out_framed_len, NULL);
}

bool femu_services_listen_id_refused(const femu_grpc_listen_stream_t *ls) {
  return ls->id_refused;
}

bool femu_services_listen_stream_step_to(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t pb_msg,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len,
                                      const femu_listen_sink_t *sink) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (svc == NULL || ls == NULL) return false;
  ls->id_refused = false;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  svc->fs_err_detail = NULL;

  if (!femu_tx_incarnation_matches(ls->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }
  if (!ls->has_opened_at) {
    ls->opened_at = now;
    ls->has_opened_at = true;
  }
  if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "the stream reached its one-hour lifetime";
    return true;
  }

  /* Save caller auth header for live `sync` re-evaluations */
  if (ls->auth_hdr == NULL && auth_header.len > 0U) {
    ls->auth_hdr = (char *)malloc(auth_header.len + 1U);
    if (ls->auth_hdr == NULL) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ls->auth_hdr, auth_header.ptr, auth_header.len);
    ls->auth_hdr[auth_header.len] = '\0';
    ls->auth_hdr_len = auth_header.len;
  }

  /* `ListenRequest { 1: string database, 2: Target add_target, 3: int32 remove_target, 4: labels }` */
  femu_slice_t db_res = femu_slice_from_cstr("");
  bool has_add = false, has_rem = false;
  femu_slice_t add_pb = femu_slice_from_cstr("");
  int32_t rem_tid = 0;

  uint32_t pos = 0U, lim = (uint32_t)pb_msg.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListenRequest";
      return true;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed database";
        return true;
      }
      db_res = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else if (fno == 2U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (has_rem ||
          FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed add_target";
        return true;
      }
      has_add = true;
      add_pb = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else if (fno == 3U && wt == 0U) {
      uint64_t rv = 0ULL;
      uint32_t vn = 0U;
      if (has_add ||
          FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &rv, &vn) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed remove_target";
        return true;
      }
      has_rem = true;
      rem_tid = (int32_t)rv;
      pos = vn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_msg.ptr, lim, wt, pos, lim, &sn) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed field";
        return true;
      }
      pos = sn;
    }
  }

  femu_slice_t proj, db;
  if (!ls->bound_db) {
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Listen requires database on first request";
      return true;
    }
    if (!grpc_stream_parent_ids(proj, db, arena, out_grpc_status, out_grpc_msg)) return true;
    if (!femu_services_grpc_admit_appcheck(svc, ls->appcheck, auth_header, proj, now, arena,
                                         out_grpc_status, out_grpc_msg)) return true;
  }
  femu_cel_auth_t auth;
  memset(&auth, 0, sizeof(auth));
  bool admin_bypass = false;
  femu_slice_t ls_project = ls->bound_db ? femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len)
                                         : proj;
  if (svc->rules_disabled) {
    admin_bypass = true;
    ls->is_end_user = false;
  } else {
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (!fs_extract_bearer(svc, auth_header, ls_project, now, arena, &auth, &admin_bypass, &auth_err, NULL)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
      return true;
    }
    ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
    if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "the stream reached its one-hour lifetime";
      return true;
    }
  }

  if (!ls->bound_db) {
    {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, proj, db, arena)
                                                                      : fs_admin_refusal(svc, proj, db, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
    ls->project_id = (char *)malloc(proj.len + 1U);
    ls->database_id = (char *)malloc(db.len + 1U);
    if (ls->project_id == NULL || ls->database_id == NULL) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ls->project_id, proj.ptr, proj.len);
    ls->project_id[proj.len] = '\0';
    ls->project_id_len = proj.len;
    memcpy(ls->database_id, db.ptr, db.len);
    ls->database_id[db.len] = '\0';
    ls->database_id_len = db.len;
    ls->bound_db = true;
  } else if (db_res.len > 0U) {
    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db) ||
        !femu_slice_eq(proj, femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len)) ||
        !femu_slice_eq(db, femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len))) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Listen database mismatch";
      return true;
    }
  }

  svc_buf_t wire;
  sbuf_init(&wire, arena, 256U);
  wire.listen_sink = sink;

  if (has_rem) {
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      if (ls->targets[i].active && ls->targets[i].target_id == rem_tid) {
        listen_target_clear(&ls->targets[i]);
        if (!encode_listen_target_change_frame(&wire,
                                               arena,
                                               2U, /* REMOVE */
                                               &rem_tid,
                                               1U,
                                               false,
                                               0U,
                                               NULL,
                                               femu_slice_from_bytes(NULL, 0U),
                                               false,
                                               (femu_timestamp_t){0})) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        break;
      }
    }
    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  if (has_add) {
    /* Parse `Target { 2: QueryTarget, 3: DocumentsTarget, 4: resume_token, 5: target_id, 6: once, 11: read_time }` */
    int32_t tid = 0;
    bool once = false;
    bool has_qt = false, has_dt = false;
    bool has_resume_tok = false, has_resume_rt = false;
    femu_slice_t qt_pb = femu_slice_from_cstr("");
    femu_slice_t dt_pb = femu_slice_from_cstr("");
    femu_slice_t resume_tok_sl = femu_slice_from_bytes(NULL, 0U);
    femu_timestamp_t resume_rts = {0};

    uint32_t tp = 0U, tlim = (uint32_t)add_pb.len;
    while (tp < tlim) {
      uint32_t tf = 0U, tn = 0U;
      uint8_t tw = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &tf, &tw, &tn) != 0U) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed Target";
        return true;
      }
      tp = tn;
      if (tf == 2U && tw == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (has_dt ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed QueryTarget";
          return true;
        }
        has_qt = true;
        qt_pb = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (tf == 3U && tw == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (has_qt ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed DocumentsTarget";
          return true;
        }
        has_dt = true;
        dt_pb = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (tf == 4U && tw == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (has_resume_rt ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed resume_token";
          return true;
        }
        has_resume_tok = (pl > pf);
        resume_tok_sl = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (tf == 11U && tw == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (has_resume_tok ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U ||
            !pb_parse_timestamp_msg(femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf)), &resume_rts)) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed Target read_time";
          return true;
        }
        has_resume_rt = true;
        tp = pl;
      } else if (tf == 5U && tw == 0U) {
        uint64_t tv = 0ULL;
        uint32_t vn = 0U;
        if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &tv, &vn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed target_id";
          return true;
        }
        tid = (int32_t)tv;
        tp = vn;
      } else if (tf == 6U && tw == 0U) {
        uint64_t ov = 0ULL;
        uint32_t vn = 0U;
        if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &ov, &vn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed once";
          return true;
        }
        once = (ov != 0ULL);
        tp = vn;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tw, tp, tlim, &sn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed Target field";
          return true;
        }
        tp = sn;
      }
    }

    /* Track only IDs up to the slot count. Larger explicit IDs cannot affect the first gap. */
    bool automatic = tid == 0;
    bool has_assigned = false, duplicate = false;
    uint8_t used[FEMU_MAX_LISTEN_TARGETS];
    if (automatic) memset(used, 0, ls->target_capacity);
    listen_target_t *slot = NULL;
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      listen_target_t *current = &ls->targets[i];
      if (!current->active) {
        if (slot == NULL) slot = current;
        continue;
      }
      if (current->assigned) has_assigned = true;
      if (current->target_id == tid) duplicate = true;
      if (automatic && current->target_id > 0 && (uint32_t)current->target_id <= ls->target_capacity)
        used[current->target_id - 1] = 1U;
    }
    uint32_t decision = femu_listen_admission(tid, svc->profile.kind == FEMU_PROFILE_STRICT, has_assigned,
                                               duplicate, slot == NULL && ls->target_capacity == FEMU_MAX_LISTEN_TARGETS,
                                               !has_qt && !has_dt);
    if (decision == FEMU_LISTEN_NEGATIVE_ID || decision == FEMU_LISTEN_MIXED_IDS) {
      sbuf_free(&wire);
      ls->id_refused = true;
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = decision == FEMU_LISTEN_NEGATIVE_ID ? "target_id must not be negative" :
          "an explicit target_id cannot follow a server-assigned one on this stream";
      return true;
    }
    if (decision == FEMU_LISTEN_FULL) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_RESOURCE_EXHAUSTED;
      *out_grpc_msg = "this Listen stream already holds 1000 targets";
      return true;
    }
    if (automatic) tid = 1 + (int32_t)femu_listen_first_gap(used, ls->target_capacity);
    if (decision == FEMU_LISTEN_DUPLICATE_ID || decision == FEMU_LISTEN_MISSING_TYPE) {
      char message[64];
      const char *cause = "target without target_type";
      uint32_t code = FEMU_GRPC_INVALID_ARGUMENT;
      if (decision == FEMU_LISTEN_DUPLICATE_ID) {
        (void)snprintf(message, sizeof(message), "Target ID already exists: %" PRId32, tid);
        cause = message;
        code = FEMU_GRPC_ALREADY_EXISTS;
      }
      if (!encode_listen_target_change_frame(&wire, arena, 2U, &tid, 1U, true, code, cause,
                                             femu_slice_from_bytes(NULL, 0U), false, (femu_timestamp_t){0}) ||
          !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      *out_grpc_status = FEMU_GRPC_OK;
      *out_grpc_msg = "";
      return true;
    }

    if (slot == NULL) {
      /* Document buffers, query arena chunks and views live outside the relocatable slot table. */
      uint32_t previous = ls->target_capacity;
      listen_target_t *grown = femu_wc_grow_targets(ls->targets, &ls->target_capacity, sizeof(*grown));
      if (grown == NULL) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      ls->targets = grown;
      slot = &grown[previous];
    }
    memset(slot, 0, sizeof(*slot));
    slot->target_id = tid;
    slot->assigned = automatic;
    const char *query_refusal = NULL;

    if (has_dt) {
      /* `DocumentsTarget { repeated string documents = 2 }` (note: field 2, NOT 1!) */
      slot->is_docs_target = true;
      size_t dcnt = 0U;
      uint32_t dp = 0U, dlim = (uint32_t)dt_pb.len;
      while (dp < dlim) {
        uint32_t df = 0U, dn = 0U;
        uint8_t dw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &df, &dw, &dn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed DocumentsTarget";
          return true;
        }
        dp = dn;
        if (df == 2U && dw == 2U) {
          uint32_t pf = 0U, pl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &pf, &pl) != 0U) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed document name";
            return true;
          }
          dcnt++;
          dp = pl;
        } else {
          uint32_t sn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dw, dp, dlim, &sn) != 0U) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed field";
            return true;
          }
          dp = sn;
        }
      }
      if (dcnt > 0U) {
        slot->doc_names = (char **)calloc(dcnt, sizeof(char *));
        slot->doc_name_lens = (size_t *)calloc(dcnt, sizeof(size_t));
        if (slot->doc_names == NULL || slot->doc_name_lens == NULL) {
          listen_target_clear(slot);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        size_t di = 0U;
        dp = 0U;
        while (dp < dlim) {
          uint32_t df = 0U, dn = 0U;
          uint8_t dw = 0U;
          (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &df, &dw, &dn);
          dp = dn;
          if (df == 2U && dw == 2U) {
            uint32_t pf = 0U, pl = 0U;
            (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &pf, &pl);
            size_t slen = (size_t)(pl - pf);
            slot->doc_names[di] = (char *)malloc(slen + 1U);
            if (slot->doc_names[di] == NULL) {
              slot->doc_count = di;
              listen_target_clear(slot);
              sbuf_free(&wire);
              *out_grpc_status = FEMU_GRPC_INTERNAL;
              *out_grpc_msg = "Out of memory";
              return true;
            }
            if (slen > 0U) memcpy(slot->doc_names[di], dt_pb.ptr + pf, slen);
            slot->doc_names[di][slen] = '\0';
            slot->doc_name_lens[di] = slen;
            di++;
            dp = pl;
          } else {
            uint32_t sn = 0U;
            (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dw, dp, dlim, &sn);
            dp = sn;
          }
        }
        slot->doc_count = di;
      }
    } else {
      /* `QueryTarget { 1: string parent, 2: StructuredQuery structured_query }` */
      femu_slice_t q_parent = femu_slice_from_cstr("");
      femu_slice_t sq_pb = femu_slice_from_cstr("");
      bool has_sq = false;
      uint32_t qp = 0U, qlim = (uint32_t)qt_pb.len;
      while (qp < qlim) {
        uint32_t qf = 0U, qn = 0U;
        uint8_t qw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qp, qlim, &qf, &qw, &qn) != 0U) {
          listen_target_clear(slot);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed QueryTarget";
          return true;
        }
        qp = qn;
        if (qw == 2U && (qf == 1U || qf == 2U)) {
          uint32_t pf = 0U, pl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qp, qlim, &pf, &pl) != 0U) {
            listen_target_clear(slot);
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed QueryTarget field";
            return true;
          }
          if (qf == 1U) q_parent = femu_slice_from_bytes(qt_pb.ptr + pf, (size_t)(pl - pf));
          else {
            has_sq = true;
            sq_pb = femu_slice_from_bytes(qt_pb.ptr + pf, (size_t)(pl - pf));
          }
          qp = pl;
        } else {
          uint32_t sn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qw, qp, qlim, &sn) != 0U) {
            listen_target_clear(slot);
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed QueryTarget field";
            return true;
          }
          qp = sn;
        }
      }
      femu_slice_t proj = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
      femu_slice_t db = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      bool parent_valid = false, same_project = false, same_database = false;
      if (q_parent.len > 0U) {
        femu_slice_t qproj, qdb;
        parent_valid = parse_parent_resource_name(q_parent, &qproj, &qdb, &parent_rel);
        same_project = parent_valid && femu_slice_eq(qproj, proj);
        same_database = parent_valid && femu_slice_eq(qdb, db);
        if (!ls->webchannel && (!same_project || !same_database)) {
          listen_target_clear(slot);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Invalid QueryTarget parent";
          return true;
        }
      }
      if (!femu_arena_init(&slot->q_arena, 2048U)) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      slot->has_q_arena = true;
      size_t selectors = 0U;
      bool decoded = !has_sq || pb_parse_structured_query_counted(sq_pb, parent_rel, &slot->q_arena, &slot->sq, &selectors, false);
      if (ls->webchannel) {
        uint32_t scope = femu_listen_query_scope(parent_valid, same_project, same_database, has_sq, selectors,
                                                 slot->sq.all_descendants);
        if (scope == FEMU_QUERY_BAD_PARENT) {
          query_refusal = fs_doc_name_refusal(arena, q_parent, false);
          if (!query_refusal && femu_fs_document_name_quotable(q_parent.len))
            query_refusal = fs_fmt(arena, "invalid parent: %.*s", (int)q_parent.len, (const char *)q_parent.ptr);
          if (!query_refusal) query_refusal = "invalid parent";
        } else if (scope == FEMU_QUERY_FOREIGN_PARENT) {
          query_refusal = "query parent does not belong to the stream database";
        } else if (scope == FEMU_QUERY_MISSING) {
          query_refusal = "query target requires a structured_query";
        } else if (scope == FEMU_QUERY_MULTIPLE) {
          query_refusal = "StructuredQuery.from cannot have more than one collection selector.";
        } else {
          slot->sq.all_descendants = scope == FEMU_QUERY_DESCENDANTS;
        }
      }
      /* A decoded filter refusal belongs to this target. Malformed wire data still ends the stream. */
      if (!decoded && !query_refusal) query_refusal = s_fs_decode_detail;
      if (!decoded && !query_refusal) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed StructuredQuery";
        return true;
      }
      if (slot->sq.find_nearest.present) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_UNIMPLEMENTED;
        *out_grpc_msg = "Listen does not support findNearest targets";
        return true;
      }
    }

    femu_fs_doc_t *docs = NULL;
    listen_doc_snap_t *snaps = NULL;
    size_t dcnt = 0U;
    femu_svc_err_t verr = query_refusal ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, query_refusal) :
        eval_listen_target_view(svc, ls, slot, &auth, admin_bypass, now, arena, &docs, &snaps, &dcnt);
    if (verr == FEMU_SVC_ERR_OOM) {
      listen_target_clear(slot);
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (verr != FEMU_SVC_OK) {
      /* Per-target rules denial or invalid target keeps stream alive and emits `REMOVE` with `cause` */
      const char *cmsg = NULL;
      uint32_t ccode = svc_err_to_grpc_code(svc, verr, &cmsg);
      /* A path diagnostic may borrow its text from the target's query arena. */
      bool encoded = encode_listen_target_change_frame(&wire, arena, 2U /* REMOVE */, &tid, 1U, true, ccode, cmsg,
                                                        femu_slice_from_bytes(NULL, 0U), false, (femu_timestamp_t){0});
      listen_target_clear(slot);
      if (!encoded || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      *out_grpc_status = FEMU_GRPC_OK;
      *out_grpc_msg = "";
      return true;
    }

    slot->active = true;
    slot->view = snaps;
    slot->view_count = dcnt;

    /* Keep the target identity independent of the database generation so live targets can rebind on replay. */
    {
      uint8_t pre[32];
      femu_tx_pack_u64_be(pre, svc->stream_epoch);
      uint32_t pl = (uint32_t)ls->project_id_len, dl = (uint32_t)ls->database_id_len;
      pre[8] = (uint8_t)(pl >> 24U);
      pre[9] = (uint8_t)(pl >> 16U);
      pre[10] = (uint8_t)(pl >> 8U);
      pre[11] = (uint8_t)pl;
      pre[12] = (uint8_t)(dl >> 24U);
      pre[13] = (uint8_t)(dl >> 16U);
      pre[14] = (uint8_t)(dl >> 8U);
      pre[15] = (uint8_t)dl;
      pre[16] = has_dt ? 1U : 0U;
      femu_slice_t raw_t = has_dt ? dt_pb : qt_pb;
      size_t tot = 17U + ls->project_id_len + ls->database_id_len + raw_t.len;
      uint8_t *tbuf = (uint8_t *)femu_arena_alloc(arena, tot);
      if (tbuf == NULL) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      memcpy(tbuf, pre, 17U);
      if (ls->project_id_len > 0U) memcpy(tbuf + 17U, ls->project_id, ls->project_id_len);
      if (ls->database_id_len > 0U) memcpy(tbuf + 17U + ls->project_id_len, ls->database_id, ls->database_id_len);
      if (ls->webchannel) {
        uint8_t db_hash[32];
        /* A reserved discriminator keeps global and document scopes distinct. */
        tbuf[16] = 2U;
        femu_sha256(femu_slice_from_bytes(tbuf, tot - raw_t.len), db_hash);
        memcpy(ls->wc_database_identity, db_hash, sizeof(ls->wc_database_identity));
        tbuf[16] = pre[16];
      }
      if (raw_t.len > 0U) memcpy(tbuf + 17U + ls->project_id_len + ls->database_id_len, raw_t.ptr, raw_t.len);
      uint8_t thash[32];
      femu_sha256(femu_slice_from_bytes(tbuf, tot), thash);
      memcpy(slot->target_identity, thash, 8U);
    }

    femu_i128_t read_ns;
    uint64_t snapshot_version;
    femu_svc_err_t clock_error = listen_snapshot(svc, ls, now, &snapshot_version, &read_ns);
    if (clock_error != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, clock_error, out_grpc_msg);
      return true;
    }
    femu_timestamp_t read_ts = i128_to_ts(read_ns);
    uint8_t rtok_buf[16];
    femu_tx_pack_u64_be(rtok_buf, snapshot_version);
    memcpy(rtok_buf + 8U, slot->target_tag8, 8U);
    femu_slice_t rtok = femu_slice_from_bytes(rtok_buf, 16U);

    uint8_t wc_global_buf[WC_TOKEN_BYTES];
    uint8_t wc_current_buf[WC_TOKEN_BYTES];
    femu_slice_t current_token = rtok;
    femu_slice_t global_token = rtok;
    femu_timestamp_t resume_time = read_ts;
    bool skip_all_initial = false;
    bool emit_reset_first = false;
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    if (ls->webchannel || (has_dt && has_resume_tok)) {
      if (resume_tok_sl.ptr != NULL) {
        bool valid = ls->webchannel
                         ? wc_listen_token_matches(svc, resume_tok_sl, ls->wc_database_tag) ||
                               (!strict && wc_listen_token_matches(svc, resume_tok_sl, slot->target_tag8))
                         : resume_tok_sl.len == 16U && memcmp(resume_tok_sl.ptr + 8U, slot->target_tag8, 8U) == 0;
        uint64_t version = valid ? femu_tx_unpack_u64_be(resume_tok_sl.ptr) : 0U;
        uint32_t action = femu_wc_resume_action(valid, strict && has_resume_tok, version, snapshot_version);
        if (action == FEMU_WC_RESUME_REFUSE) {
          listen_target_clear(slot);
          if (!encode_listen_target_change_frame(&wire, arena, 2U /* REMOVE */, &tid, 1U, true,
                  FEMU_GRPC_INVALID_ARGUMENT, "bad resume token", (femu_slice_t){0}, false, read_ts) ||
              !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INTERNAL;
            *out_grpc_msg = "Out of memory";
          } else {
            *out_grpc_status = FEMU_GRPC_OK;
            *out_grpc_msg = "";
          }
          return true;
        }
        skip_all_initial = action == FEMU_WC_RESUME_ACCEPT;
        emit_reset_first = action == FEMU_WC_RESUME_RESET;
        if (ls->webchannel && skip_all_initial && strict) {
          uint64_t seconds = femu_tx_unpack_u64_be(resume_tok_sl.ptr + 8U);
          resume_time.seconds = seconds <= INT64_MAX ? (int64_t)seconds : -1 - (int64_t)(UINT64_MAX - seconds);
          resume_time.nanos = (int32_t)femu_tx_unpack_u64_be(resume_tok_sl.ptr + 16U);
        }
      }
    }
    if (ls->webchannel) {
      if (!wc_listen_token_issue(svc, snapshot_version, ls->wc_database_tag, read_ts, wc_global_buf) ||
          (!strict && !wc_listen_token_issue(svc, snapshot_version, slot->target_tag8, read_ts, wc_current_buf))) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Could not issue Listen token";
        return true;
      }
      ls->wc_seen_version = snapshot_version;
      global_token = femu_slice_from_bytes(wc_global_buf, sizeof(wc_global_buf));
      current_token = strict ? global_token : femu_slice_from_bytes(wc_current_buf, sizeof(wc_current_buf));
    } else if (!has_dt && has_resume_tok) {
      if (resume_tok_sl.len == 16U &&
          femu_tx_unpack_u64_be(resume_tok_sl.ptr) == snapshot_version &&
          memcmp(resume_tok_sl.ptr + 8U, slot->target_tag8, 8U) == 0) {
        skip_all_initial = true;
      } else {
        /* Mutations/deletions or target/DB mismatch: emit RESET so the client synchronizes. */
        emit_reset_first = true;
      }
    } else if (has_resume_rt) {
      emit_reset_first = true;
    }

    bool ok_frames = encode_listen_target_change_frame(
        &wire, arena, 1U /* ADD */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    if (ok_frames && emit_reset_first) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 4U /* RESET */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    }
    if (ok_frames && (ls->webchannel || has_dt) && skip_all_initial) {
      femu_slice_t origin = svc->profile.kind == FEMU_PROFILE_STRICT ? resume_tok_sl : global_token;
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, origin, true, resume_time);
    }
    if (!skip_all_initial) {
      for (size_t i = 0U; ok_frames && i < dcnt; i++) {
        ok_frames = encode_listen_doc_change_frame(&wire, arena, &docs[i], &tid, 1U, NULL, 0U);
      }
    }
    if (ok_frames && !ls->webchannel && !has_dt && (has_resume_tok || has_resume_rt)) {
      ok_frames = encode_listen_existence_filter_frame(&wire, arena, tid, dcnt);
    }
    if (ok_frames) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 3U /* CURRENT */, &tid, 1U, false, 0U, NULL, current_token, true, read_ts);
    }
    if (ok_frames) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, global_token, true, read_ts);
    }
    if (once && ok_frames) {
      listen_target_clear(slot);
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 2U /* REMOVE */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    }
    if (!ok_frames || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* Heartbeat / labels-only `ListenRequest` */
  if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return true;
  }
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}

bool femu_services_listen_stream_sync(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len) {
  return femu_services_listen_stream_sync_to(svc, ls, now, arena, out_grpc_status, out_grpc_msg,
                                             out_framed_heap, out_framed_len, NULL);
}

bool femu_services_listen_stream_sync_to(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len,
                                      const femu_listen_sink_t *sink) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (svc == NULL || ls == NULL) return false;
  s_fs_map_detail = NULL;
  svc->fs_err_detail = NULL;
  if (!ls->bound_db) {
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }
  if (!femu_tx_incarnation_matches(ls->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }
  if (!ls->has_opened_at) {
    ls->opened_at = now;
    ls->has_opened_at = true;
  }
  if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "the stream reached its one-hour lifetime";
    return true;
  }

  femu_slice_t auth_sl = ls->auth_hdr != NULL
                             ? femu_slice_from_bytes((const uint8_t *)ls->auth_hdr, ls->auth_hdr_len)
                             : femu_slice_from_bytes(NULL, 0U);
  femu_cel_auth_t auth;
  memset(&auth, 0, sizeof(auth));
  bool admin_bypass = false;
  if (svc->rules_disabled) {
    admin_bypass = true;
    ls->is_end_user = false;
  } else {
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (!fs_extract_bearer(svc, auth_sl, femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len), now,
                           arena, &auth, &admin_bypass, &auth_err, NULL)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
      return true;
    }
    ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
    if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "the stream reached its one-hour lifetime";
      return true;
    }
  }

  femu_i128_t read_ns;
  uint64_t snapshot_version;
  femu_svc_err_t clock_error = listen_snapshot(svc, ls, now, &snapshot_version, &read_ns);
  if (clock_error != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, clock_error, out_grpc_msg);
    return true;
  }
  bool replaced = false;
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    if (ls->targets[i].replay) replaced = true;
  }
  if (femu_listen_skip_refresh(ls->webchannel, replaced, ls->wc_seen_version, snapshot_version)) {
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }
  femu_timestamp_t read_ts = i128_to_ts(read_ns);
  uint8_t rtok_buf[16];
  femu_tx_pack_u64_be(rtok_buf, snapshot_version);
  memset(rtok_buf + 8U, 0, 8U);
  uint32_t ids[FEMU_MAX_LISTEN_TARGETS] = {0};
  uint32_t slots[FEMU_MAX_LISTEN_TARGETS] = {0};
  size_t count = 0U;
  for (uint32_t i = 0U; i < ls->target_capacity; i++) {
    if (!ls->targets[i].active) continue;
    (void)femu_wc_insert_target(ids, slots, count, (uint32_t)ls->targets[i].target_id, i);
    if (!ls->webchannel) {
      for (size_t b = 0U; b < 8U; b++) rtok_buf[8U + b] ^= ls->targets[i].target_tag8[b];
    }
    count++;
  }
  femu_slice_t rtok = femu_slice_from_bytes(rtok_buf, 16U);

  svc_buf_t wire;
  sbuf_init(&wire, arena, 128U);
  wire.listen_sink = sink;
  bool emitted_any = false;
  bool has_targets = false;

  for (size_t i = 0U; i < count; i++) {
    listen_target_t *t = &ls->targets[slots[i]];
    if (!t->replay) continue;
    if (!encode_listen_target_change_frame(&wire, arena, 4U /* RESET */, &t->target_id, 1U, false, 0U, NULL,
                                            (femu_slice_t){0}, false, read_ts)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    listen_free_view(t->view, t->view_count);
    t->view = NULL;
    t->view_count = 0U;
    emitted_any = true;
  }

  for (size_t i = 0U; i < count; i++) {
    listen_target_t *t = &ls->targets[slots[i]];

    femu_fs_doc_t *new_docs = NULL;
    listen_doc_snap_t *new_snaps = NULL;
    size_t new_cnt = 0U;
    femu_svc_err_t verr = eval_listen_target_view(
        svc, ls, t, &auth, admin_bypass, now, arena, &new_docs, &new_snaps, &new_cnt);
    if (verr == FEMU_SVC_ERR_OOM) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (verr != FEMU_SVC_OK) {
      int32_t tid = t->target_id;
      const char *cmsg = NULL;
      uint32_t ccode = svc_err_to_grpc_code(svc, verr, &cmsg);
      listen_target_clear(t);
      if (!encode_listen_target_change_frame(&wire,
                                             arena,
                                             2U /* REMOVE */,
                                             &tid,
                                             1U,
                                             true,
                                             ccode,
                                             cmsg,
                                             femu_slice_from_bytes(NULL, 0U),
                                             false,
                                             read_ts)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      emitted_any = true;
      continue;
    }

    has_targets = true;
    int32_t tid = t->target_id;
    /* 1. Emit `DocumentChange` for newly matched or modified documents */
    for (size_t ni = 0U; ni < new_cnt; ni++) {
      bool unchanged = false;
      for (size_t oi = 0U; oi < t->view_count; oi++) {
        if (t->view[oi].doc_name_len == new_snaps[ni].doc_name_len &&
            memcmp(t->view[oi].doc_name, new_snaps[ni].doc_name, new_snaps[ni].doc_name_len) == 0) {
          if (t->view[oi].raw_val_len == new_snaps[ni].raw_val_len &&
              (new_snaps[ni].raw_val_len == 0U ||
               memcmp(t->view[oi].raw_val, new_snaps[ni].raw_val, new_snaps[ni].raw_val_len) == 0)) {
            unchanged = true;
          }
          break;
        }
      }
      if (!unchanged) {
        if (!encode_listen_doc_change_frame(&wire, arena, &new_docs[ni], &tid, 1U, NULL, 0U)) {
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        emitted_any = true;
      }
    }

    /* 2. Emit `DocumentChange(removed_target_ids=[tid])` if doc left query filter, or `DocumentDelete` if deleted */
    for (size_t oi = 0U; oi < t->view_count; oi++) {
      bool still_in_target = false;
      for (size_t ni = 0U; ni < new_cnt; ni++) {
        if (t->view[oi].doc_name_len == new_snaps[ni].doc_name_len &&
            memcmp(t->view[oi].doc_name, new_snaps[ni].doc_name, new_snaps[ni].doc_name_len) == 0) {
          still_in_target = true;
          break;
        }
      }
      if (!still_in_target) {
        femu_slice_t odn = femu_slice_from_bytes(
            (const uint8_t *)t->view[oi].doc_name, t->view[oi].doc_name_len);
        bool exists_in_db = false;
        femu_fs_doc_t cur_doc;
        if (!load_stored_doc(svc->firestore_store, odn, arena, &exists_in_db, &cur_doc)) {
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        bool ok_rem = false;
        if (!exists_in_db) {
          ok_rem = encode_listen_doc_delete_frame(&wire, arena, odn, tid, read_ts);
        } else {
          /* Check whether Security Rules still permit the listener to view `cur_doc`.
           * If read access was revoked (e.g. `public: true -> false`), emit `DocumentRemove`
           * (field 6, path + `removed_target_ids` only) so private fields are NEVER leaked! */
          femu_doc_path_view_t dvw;
          bool parsed = femu_firestore_parse_document_path(odn, &dvw) == FEMU_PATH_OK;
          femu_slice_t ldb = parsed ? dvw.database_id : femu_slice_from_cstr("(default)");
          bool can_read_cur =
              admin_bypass || (femu_services_firestore_ruleset(svc, ldb) == NULL && !fs_unruled_refuses(svc, ldb));
          if (!can_read_cur && parsed) {
            femu_cel_method_t mth = t->is_docs_target ? FEMU_CEL_METHOD_GET : FEMU_CEL_METHOD_LIST;
            /* A query target is judged as its `list` was: with the nine-key `request.query` of the
             * target's query, not `limit` / `offset` alone. */
            femu_cel_val_t request_query;
            if (!t->is_docs_target && !build_request_query_value(dvw.database_id, &t->sq, arena, &request_query)) {
              listen_free_view(new_snaps, new_cnt);
              sbuf_free(&wire);
              *out_grpc_status = FEMU_GRPC_INTERNAL;
              *out_grpc_msg = "Out of memory";
              return true;
            }
            can_read_cur = (check_firestore_rules_query(svc,
                                                        &dvw,
                                                        mth,
                                                        &auth,
                                                        false,
                                                        now,
                                                        &cur_doc.fields_map,
                                                        false,
                                                        NULL,
                                                        !t->is_docs_target && t->sq.has_limit,
                                                        !t->is_docs_target ? (int64_t)t->sq.limit : 0LL,
                                                        !t->is_docs_target && t->sq.offset > 0U,
                                                        !t->is_docs_target ? (int64_t)t->sq.offset : 0LL,
                                                        NULL,
                                                        NULL,
                                                        FEMU_CEL_DOC_READS_SINGLE,
                                                        NULL,
                                                        false,
                                                        t->is_docs_target ? NULL : &request_query,
                                                        arena) == FEMU_SVC_OK);
          }
          if (!can_read_cur) {
            ok_rem = encode_listen_doc_remove_frame(&wire, arena, odn, tid, read_ts);
          } else {
            if (!t->is_docs_target && t->sq.select_mask.count > 0U) {
              femu_value_t pmap;
              if (!apply_projection_mask(&cur_doc.fields_map, &t->sq.select_mask, arena, &pmap)) {
                listen_free_view(new_snaps, new_cnt);
                sbuf_free(&wire);
                *out_grpc_status = FEMU_GRPC_INTERNAL;
                *out_grpc_msg = "Out of memory";
                return true;
              }
              cur_doc.fields_map = pmap;
            }
            ok_rem = encode_listen_doc_change_frame(&wire, arena, &cur_doc, NULL, 0U, &tid, 1U);
          }
        }
        if (!ok_rem) {
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        emitted_any = true;
      }
    }

    listen_free_view(t->view, t->view_count);
    t->view = new_snaps;
    t->view_count = new_cnt;
    if (t->replay) {
      uint8_t token[WC_TOKEN_BYTES];
      femu_slice_t current = rtok;
      if (ls->webchannel) {
        const uint8_t *scope = svc->profile.kind == FEMU_PROFILE_STRICT ? ls->wc_database_tag : t->target_tag8;
        if (!wc_listen_token_issue(svc, snapshot_version, scope, read_ts, token)) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Could not issue Listen token";
          return true;
        }
        current = femu_slice_from_bytes(token, sizeof(token));
      }
      if (!encode_listen_target_change_frame(&wire, arena, 3U /* CURRENT */, &tid, 1U, false, 0U, NULL, current, true, read_ts)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      t->replay = false;
    }
  }

  if (femu_wc_refresh_boundary(ls->webchannel, has_targets, emitted_any)) {
    uint8_t wc_global_buf[WC_TOKEN_BYTES];
    if (ls->webchannel) {
      if (!wc_listen_token_issue(svc, snapshot_version, ls->wc_database_tag, read_ts, wc_global_buf)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Could not issue Listen token";
        return true;
      }
      rtok = femu_slice_from_bytes(wc_global_buf, sizeof(wc_global_buf));
    }
    if (!encode_listen_target_change_frame(
            &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, rtok, true, read_ts)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
  }

  if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return true;
  }
  if (ls->webchannel) ls->wc_seen_version = snapshot_version;
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}

static bool wc_listen_known_keys(const femu_json_val_t *object, const char *const *known, size_t count) {
  for (size_t i = 0U; i < object->u.object_val.count; i++) {
    femu_slice_t key = object->u.object_val.members[i].key;
    size_t k = 0U;
    for (; k < count && !femu_slice_eq(key, femu_slice_from_cstr(known[k])); k++) {}
    if (k == count) return false;
  }
  return true;
}

static bool wc_listen_int32(const femu_json_val_t *value, int64_t *id) {
  bool present;
  return fs_json_query_count(value, &present, id) && *id >= INT32_MIN && *id <= INT32_MAX;
}

/* The SDK sends an explicit ascending name order for a plain collection subscription. */
static bool wc_listen_name_order(const femu_json_val_t *orders) {
  if (fs_jnull(orders) || orders->u.array_val.count == 0U) return true;
  if (orders->u.array_val.count != 1U) return false;
  const femu_json_val_t *order = &orders->u.array_val.items[0];
  const femu_json_val_t *direction = fs_jget(order, "direction");
  const femu_json_val_t *field = fs_jget(order, "field");
  if (fs_jnull(field)) return false;
  const femu_json_val_t *path = fs_jget(field, "fieldPath");
  /* fs_rq_from_order already checked the field and enum. Omitted and unspecified directions are ascending. */
  if (!femu_slice_eq(path->u.str_val, femu_slice_from_cstr("__name__"))) return false;
  if (fs_jnull(direction)) return true;
  if (direction->kind == FEMU_JSON_INT64) return direction->u.int64_val != 2;
  return !femu_slice_eq(direction->u.str_val, femu_slice_from_cstr("DESCENDING"));
}

static bool wc_listen_message(svc_buf_t *out, uint32_t field, const svc_buf_t *message) {
  return !message->oom && sbuf_put_tag_len(out, field, message->len) && sbuf_put(out, message->buf, message->len);
}

/* Preserve absent operands and unknown enum numbers until the stream has admitted the target ID. */
static bool wc_listen_simple_filter(svc_buf_t *structured, const fs_rq_simple_filter_t *filter, bool unary) {
  if (!filter) return sbuf_put_tag_len(structured, 3U, 0U);
  svc_buf_t field, item, where;
  sbuf_init(&field, structured->arena, 0U);
  sbuf_init(&item, structured->arena, 0U);
  sbuf_init(&where, structured->arena, 0U);
  bool ok = true;
  if (filter->path) {
    femu_slice_t path = filter->path->u.str_val;
    /* UnaryFilter swaps the field and operator numbers used by FieldFilter. */
    ok = sbuf_put_tag_len(&item, 2U, path.len) && sbuf_put(&item, path.ptr, path.len) &&
         wc_listen_message(&field, unary ? 2U : 1U, &item);
  }
  ok = ok && sbuf_put_byte(&field, unary ? 8U : 16U) && sbuf_put_varint(&field, (uint64_t)filter->op);
  if (ok && filter->has_value) {
    item.len = 0U;
    ok = encode_pb_value(&item, &filter->value, 0U) && wc_listen_message(&field, 3U, &item);
  }
  ok = ok && wc_listen_message(&where, unary ? 3U : 2U, &field) && wc_listen_message(structured, 3U, &where);
  sbuf_free(&where);
  sbuf_free(&item);
  sbuf_free(&field);
  return ok;
}

/* Keep selector presence on the wire. The stream must decide parent and cardinality errors after ID admission. */
static uint32_t wc_listen_query_target(const femu_json_val_t *query, svc_buf_t *target, const char **error) {
  static const char *const keys[] = {"parent", "structuredQuery"};
  static const char *const clauses[] = {"from", "orderBy", "where"};
  if (query->kind != FEMU_JSON_OBJECT) {
    *error = "query must be an object";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  if (!wc_listen_known_keys(query, keys, sizeof(keys) / sizeof(keys[0]))) {
    *error = kFsPayloadInvalid;
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *parent = fs_jget(query, "parent");
  const femu_json_val_t *sq = fs_jget(query, "structuredQuery");
  if (!fs_jnull(parent) && parent->kind != FEMU_JSON_STRING) {
    *error = "query.parent must be a string";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *from = NULL, *orders = NULL, *where = NULL, *filter = NULL;
  bool unary = false;
  fs_rq_simple_filter_t decoded;
  if (!fs_jnull(sq)) {
    if (sq->kind == FEMU_JSON_OBJECT && !wc_listen_known_keys(sq, clauses, sizeof(clauses) / sizeof(clauses[0])))
      return FEMU_GRPC_UNIMPLEMENTED;
    *error = fs_rq_from_order(sq, target->arena);
    if (*error) return *error == kFsQueryOom ? FEMU_GRPC_RESOURCE_EXHAUSTED : FEMU_GRPC_INVALID_ARGUMENT;
    where = fs_jget(sq, "where");
    if (!fs_jnull(where)) {
      if (fs_jget(where, "compositeFilter")) return FEMU_GRPC_UNIMPLEMENTED;
      filter = fs_jget(where, "fieldFilter");
      if (!filter) {
        filter = fs_jget(where, "unaryFilter");
        unary = true;
      }
      if (filter) {
        s_fs_map_detail = NULL;
        *error = unary ? fs_rq_unary_filter(filter, false, &decoded) : fs_rq_field_filter(filter, target->arena, &decoded);
        if (*error == kFsQueryJsonRefused) *error = s_fs_map_detail;
        if (*error) return *error == kFsQueryOom ? FEMU_GRPC_RESOURCE_EXHAUSTED : FEMU_GRPC_INVALID_ARGUMENT;
      }
    }
    from = fs_jget(sq, "from");
    orders = fs_jget(sq, "orderBy");
    if (!wc_listen_name_order(orders)) return FEMU_GRPC_UNIMPLEMENTED;
  }
  svc_buf_t qt, structured, selector;
  sbuf_init(&qt, target->arena, 0U);
  sbuf_init(&structured, target->arena, 0U);
  sbuf_init(&selector, target->arena, 0U);
  if (!fs_jnull(parent)) {
    (void)sbuf_put_tag_len(&qt, 1U, parent->u.str_val.len);
    (void)sbuf_put(&qt, parent->u.str_val.ptr, parent->u.str_val.len);
  }
  bool ok = !qt.oom;
  if (!fs_jnull(from)) {
    for (size_t i = 0U; ok && i < from->u.array_val.count; i++) {
      const femu_json_val_t *item = &from->u.array_val.items[i];
      const femu_json_val_t *id = fs_jget(item, "collectionId");
      const femu_json_val_t *all = fs_jget(item, "allDescendants");
      selector.len = 0U;
      if (!fs_jnull(id)) {
        (void)sbuf_put_tag_len(&selector, 2U, id->u.str_val.len);
        (void)sbuf_put(&selector, id->u.str_val.ptr, id->u.str_val.len);
      }
      if (!fs_jnull(all) && all->u.bool_val) {
        (void)sbuf_put_byte(&selector, 24U);
        (void)sbuf_put_byte(&selector, 1U);
      }
      ok = wc_listen_message(&structured, 2U, &selector);
    }
  }
  if (ok && !fs_jnull(where)) ok = wc_listen_simple_filter(&structured, filter ? &decoded : NULL, unary);
  if (ok && !fs_jnull(orders) && orders->u.array_val.count) {
    /* StructuredQuery.order_by = 4, Order.field = 1, FieldReference.field_path = 2, Order.direction = 2. */
    static const uint8_t ascending[] = {34, 14, 10, 10, 18, 8, '_', '_', 'n', 'a', 'm', 'e', '_', '_', 16, 1};
    ok = sbuf_put(&structured, ascending, sizeof(ascending));
  }
  if (ok && !fs_jnull(sq)) ok = wc_listen_message(&qt, 2U, &structured);
  if (ok) ok = wc_listen_message(target, 2U, &qt);
  sbuf_free(&selector);
  sbuf_free(&structured);
  sbuf_free(&qt);
  return ok ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

static uint32_t wc_listen_add_target(const femu_json_val_t *add, femu_arena_t *arena, svc_buf_t *target,
                                     const char **request_error) {
  if (add->kind != FEMU_JSON_OBJECT) return FEMU_GRPC_INVALID_ARGUMENT;
  static const char *const keys[] = {"documents", "targetId", "resumeToken", "query", "readTime", "once", "expectedCount"};
  if (!wc_listen_known_keys(add, keys, sizeof(keys) / sizeof(keys[0]))) return FEMU_GRPC_INVALID_ARGUMENT;
  const femu_json_val_t *doc = femu_json_object_get(add, femu_slice_from_cstr("documents"));
  const femu_json_val_t *query = femu_json_object_get(add, femu_slice_from_cstr("query"));
  if (doc && doc->kind == FEMU_JSON_NULL) doc = NULL;
  if (!fs_jnull(query)) {
    if (doc) {
      *request_error = kFsPayloadInvalid;
      return FEMU_GRPC_INVALID_ARGUMENT;
    }
    uint32_t status = wc_listen_query_target(query, target, request_error);
    if (status != FEMU_GRPC_OK) return status;
    if (!fs_jnull(fs_jget(add, "resumeToken"))) return FEMU_GRPC_UNIMPLEMENTED;
  }
  if (femu_json_object_get(add, femu_slice_from_cstr("readTime")) ||
      femu_json_object_get(add, femu_slice_from_cstr("once"))) return FEMU_GRPC_UNIMPLEMENTED;
  const femu_json_val_t *id = femu_json_object_get(add, femu_slice_from_cstr("targetId"));
  const femu_json_val_t *list = doc ? femu_json_object_get(doc, femu_slice_from_cstr("documents")) : NULL;
  if (doc) {
    if (doc->kind != FEMU_JSON_OBJECT || doc->u.object_val.count != 1U || !list || list->kind != FEMU_JSON_ARRAY)
      return FEMU_GRPC_INVALID_ARGUMENT;
    if (list->u.array_val.count != 1U) return FEMU_GRPC_UNIMPLEMENTED;
    if (list->u.array_val.items[0].kind != FEMU_JSON_STRING) return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *token = femu_json_object_get(add, femu_slice_from_cstr("resumeToken"));
  femu_slice_t raw_token = {0};
  bool has_token = token && token->kind != FEMU_JSON_NULL;
  if (has_token) {
    if (token->kind != FEMU_JSON_STRING) return FEMU_GRPC_INVALID_ARGUMENT;
    femu_crypto_err_t error = femu_base64_std_decode(token->u.str_val, arena, &raw_token);
    if (error == FEMU_CRYPTO_ERR_OOM) return FEMU_GRPC_RESOURCE_EXHAUSTED;
    if (error != FEMU_CRYPTO_OK) return FEMU_GRPC_INVALID_ARGUMENT;
  }
  int64_t target_id;
  if (!wc_listen_int32(id, &target_id)) {
    *request_error = "targetId must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  /* Only resumed queries use the count to select an existence filter. Every target validates it. */
  int64_t expected_count;
  if (!wc_listen_int32(femu_json_object_get(add, femu_slice_from_cstr("expectedCount")), &expected_count)) {
    *request_error = "expectedCount must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  bool ok = sbuf_put_byte(target, 40U) && sbuf_put_varint(target, (uint64_t)target_id);
  if (ok && doc) {
    femu_slice_t name = list->u.array_val.items[0].u.str_val;
    svc_buf_t documents;
    sbuf_init(&documents, arena, 128U);
    (void)sbuf_put_tag_len(&documents, 2U, name.len);
    (void)sbuf_put(&documents, name.ptr, name.len);
    ok = !documents.oom && sbuf_put_tag_len(target, 3U, documents.len) && sbuf_put(target, documents.buf, documents.len);
    sbuf_free(&documents);
  }
  if (ok && has_token) {
    ok = sbuf_put_tag_len(target, 4U, raw_token.len) && sbuf_put(target, raw_token.ptr, raw_token.len);
  }
  return ok ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

/* WebChannel carries the ProtoJSON form of a ListenRequest. Share the existing
 * protobuf stream and reject target or resume features this adapter cannot serve. */
uint32_t femu_services_wc_listen_request(femu_slice_t json, femu_arena_t *arena, femu_slice_t *out, femu_slice_t *project,
                                          const char **request_error) {
  *request_error = NULL;
  femu_json_val_t root;
  femu_json_err_t error = femu_json_parse(json, arena, &root);
  if (error == FEMU_JSON_ERR_OOM) return FEMU_GRPC_RESOURCE_EXHAUSTED;
  if (error != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) return FEMU_GRPC_INVALID_ARGUMENT;
  static const char *const keys[] = {"database", "addTarget", "removeTarget", "labels", "requestOptions"};
  if (!wc_listen_known_keys(&root, keys, sizeof(keys) / sizeof(keys[0]))) return FEMU_GRPC_INVALID_ARGUMENT;
  if (femu_json_object_get(&root, femu_slice_from_cstr("labels")) ||
      femu_json_object_get(&root, femu_slice_from_cstr("requestOptions"))) return FEMU_GRPC_UNIMPLEMENTED;
  const femu_json_val_t *db = femu_json_object_get(&root, femu_slice_from_cstr("database"));
  const femu_json_val_t *add = femu_json_object_get(&root, femu_slice_from_cstr("addTarget"));
  const femu_json_val_t *rem = femu_json_object_get(&root, femu_slice_from_cstr("removeTarget"));
  if ((db && db->kind != FEMU_JSON_STRING) || (add == NULL) == (rem == NULL)) return FEMU_GRPC_INVALID_ARGUMENT;
  *project = femu_slice_from_bytes(NULL, 0U);
  if (db && db->u.str_val.len) {
    femu_slice_t database;
    if (!parse_database_resource_name(db->u.str_val, project, &database)) return FEMU_GRPC_INVALID_ARGUMENT;
  }

  uint32_t status = FEMU_GRPC_OK;
  svc_buf_t request;
  sbuf_init(&request, arena, 128U);
  if (db && db->u.str_val.len) {
    (void)sbuf_put_tag_len(&request, 1U, db->u.str_val.len);
    (void)sbuf_put(&request, db->u.str_val.ptr, db->u.str_val.len);
  }
  if (rem) {
    int64_t target_id;
    if (!wc_listen_int32(rem, &target_id)) {
      *request_error = "removeTarget must be an int32";
      status = FEMU_GRPC_INVALID_ARGUMENT;
    } else {
      (void)sbuf_put_byte(&request, 24U);
      (void)sbuf_put_varint(&request, (uint64_t)target_id);
    }
  } else {
    svc_buf_t target;
    sbuf_init(&target, arena, 128U);
    status = wc_listen_add_target(add, arena, &target, request_error);
    if (status == FEMU_GRPC_OK) {
      (void)sbuf_put_tag_len(&request, 2U, target.len);
      (void)sbuf_put(&request, target.buf, target.len);
    }
    sbuf_free(&target);
  }
  if (status != FEMU_GRPC_OK) {
    sbuf_free(&request);
    return status;
  }
  return sbuf_finish_arena(&request, out) ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

static bool wc_json_int(svc_buf_t *b, int64_t value) {
  char text[32]; int n = snprintf(text, sizeof(text), "%" PRId64, value);
  return n > 0 && sbuf_put(b, text, (size_t)n);
}

static bool wc_json_time(svc_buf_t *b, femu_slice_t pb) {
  femu_timestamp_t ts; char text[FEMU_RFC3339_MAX_BYTES];
  return pb_parse_timestamp_msg(pb, &ts) &&
    femu_format_rfc3339(femu_i128_from_sec_nanos(ts.seconds, ts.nanos), true, text, NULL) == FEMU_CLOCK_OK &&
    sbuf_put_json_str(b, femu_slice_from_cstr(text));
}

/* One unframed ListenResponse as the single-element WebChannel payload. */
bool femu_services_wc_listen_response(femu_slice_t pb, bool strict, femu_arena_t *arena, femu_slice_t *out) {
  uint32_t pos = 0U; grpc_pb_field_t field;
  if (!grpc_pb_next_field(pb, &pos, &field) || field.wire_type != 2U || pos != pb.len) return false;
  svc_buf_t b; sbuf_init(&b, arena, 256U);
  (void)sbuf_puts(&b, "[{");
  if (field.number == 2U) {
    femu_slice_t msg = field.bytes, token = femu_slice_from_bytes(NULL, 0U), time = token, cause = token;
    uint32_t p = 0U; uint64_t type = 0U; int32_t ids[128]; size_t count = 0U;
    bool has_cause = false, has_time = false;
    while (p < msg.len) {
      grpc_pb_field_t f; if (!grpc_pb_next_field(msg, &p, &f)) goto fail;
      if (f.number == 1U && f.wire_type == 0U) type = f.varint;
      else if (f.number == 2U && f.wire_type == 0U) { if (count == 128U) goto fail; ids[count++] = (int32_t)f.varint; }
      else if (f.number == 3U && f.wire_type == 2U) { cause = f.bytes; has_cause = true; }
      else if (f.number == 4U && f.wire_type == 2U) token = f.bytes;
      else if (f.number == 6U && f.wire_type == 2U) { time = f.bytes; has_time = true; }
    }
    static const char *const names[] = {"NO_CHANGE", "ADD", "REMOVE", "CURRENT", "RESET"};
    if (type >= sizeof(names)/sizeof(names[0])) goto fail;
    (void)sbuf_puts(&b, "\"targetChange\":{");
    bool comma = false;
    if (type != 0U || !strict) { (void)sbuf_puts(&b, "\"targetChangeType\":"); (void)sbuf_put_json_str(&b, femu_slice_from_cstr(names[type])); comma = true; }
    if (count > 0U || !strict) { if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"targetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']'); comma = true; }
    if (has_cause) {
      uint32_t cp = 0U; uint64_t code = 0U; femu_slice_t message = femu_slice_from_bytes(NULL, 0U);
      while (cp < cause.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(cause, &cp, &f)) goto fail; if (f.number == 1U && f.wire_type == 0U) code = f.varint; else if (f.number == 2U && f.wire_type == 2U) message = f.bytes; }
      if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"cause\":{\"code\":"); (void)wc_json_int(&b, (int32_t)code);
      (void)sbuf_puts(&b, ",\"message\":"); (void)sbuf_put_json_str(&b, message); (void)sbuf_put_byte(&b, '}'); comma = true;
    }
    if (token.len) { femu_slice_t encoded; if (femu_base64_std_encode(token, arena, &encoded) != FEMU_CRYPTO_OK) goto fail; if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"resumeToken\":"); (void)sbuf_put_json_str(&b, encoded); comma = true; }
    if (has_time) { if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"readTime\":"); if (!wc_json_time(&b, time)) goto fail; }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 3U) {
    femu_slice_t msg = field.bytes, doc = femu_slice_from_bytes(NULL, 0U); int32_t ids[128], removed[128]; size_t count = 0U, removed_count = 0U;
    uint32_t p = 0U;
    while (p < msg.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(msg, &p, &f)) goto fail; if (f.number == 1U && f.wire_type == 2U) doc = f.bytes; else if (f.number == 5U && f.wire_type == 0U) { if (count == 128U) goto fail; ids[count++] = (int32_t)f.varint; } else if (f.number == 6U && f.wire_type == 0U) { if (removed_count == 128U) goto fail; removed[removed_count++] = (int32_t)f.varint; } }
    femu_fs_doc_t d; memset(&d, 0, sizeof(d));
    if (!femu_fs_pb_to_doc_fields(doc, arena, &d.name, &d.fields_map)) goto fail;
    p = 0U; while (p < doc.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(doc, &p, &f)) goto fail; if (f.number == 3U && f.wire_type == 2U && !pb_parse_timestamp_msg(f.bytes, &d.create_time)) goto fail; if (f.number == 4U && f.wire_type == 2U && !pb_parse_timestamp_msg(f.bytes, &d.update_time)) goto fail; }
    femu_slice_t json; if (!femu_fs_doc_to_json(&d, NULL, arena, &json)) goto fail;
    (void)sbuf_puts(&b, "\"documentChange\":{\"document\":"); (void)sbuf_put(&b, json.ptr, json.len);
    (void)sbuf_puts(&b, ",\"targetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']');
    if (removed_count > 0U || !strict) { (void)sbuf_puts(&b, ",\"removedTargetIds\":["); for (size_t i=0; i<removed_count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, removed[i]); } (void)sbuf_put_byte(&b, ']'); }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 4U || field.number == 6U) {
    femu_slice_t msg = field.bytes, doc = femu_slice_from_bytes(NULL, 0U), time = doc;
    int32_t ids[128]; size_t count = 0U; uint32_t p = 0U; bool has_time = false;
    while (p < msg.len) {
      grpc_pb_field_t f; if (!grpc_pb_next_field(msg, &p, &f)) goto fail;
      if (f.number == 1U && f.wire_type == 2U) doc = f.bytes;
      else if (f.number == 4U && f.wire_type == 2U) { time = f.bytes; has_time = true; }
      else if (f.number == (field.number == 4U ? 6U : 2U) && f.wire_type == 0U) {
        if (count == 128U) goto fail; ids[count++] = (int32_t)f.varint;
      }
    }
    if (!doc.len) goto fail;
    (void)sbuf_puts(&b, field.number == 4U ? "\"documentDelete\":{\"document\":" : "\"documentRemove\":{\"document\":");
    (void)sbuf_put_json_str(&b, doc);
    if (field.number == 4U) { (void)sbuf_puts(&b, ",\"readTime\":"); if (has_time) { if (!wc_json_time(&b, time)) goto fail; } else (void)sbuf_puts(&b, "null"); }
    (void)sbuf_puts(&b, ",\"removedTargetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']');
    if (field.number == 6U) { (void)sbuf_puts(&b, ",\"readTime\":"); if (has_time) { if (!wc_json_time(&b, time)) goto fail; } else (void)sbuf_puts(&b, "null"); }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 5U) {
    uint32_t p = 0U; uint64_t id = 0U, count = 0U;
    while (p < field.bytes.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(field.bytes, &p, &f)) goto fail; if (f.wire_type == 0U && f.number == 1U) id = f.varint; if (f.wire_type == 0U && f.number == 2U) count = f.varint; }
    (void)sbuf_puts(&b, "\"filter\":{\"targetId\":"); (void)wc_json_int(&b, (int32_t)id);
    (void)sbuf_puts(&b, ",\"count\":"); (void)wc_json_int(&b, (int32_t)count); (void)sbuf_put_byte(&b, '}');
  } else goto fail;
  (void)sbuf_puts(&b, "}]");
  return sbuf_finish_arena(&b, out);
fail:
  sbuf_free(&b); return false;
}

#endif /* !C2PULSE */
