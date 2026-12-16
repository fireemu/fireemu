/* The REST API of the Realtime Database (fireemu-adapter-database/src/rest.rs, access.rs, scala_map.rs).
 *
 * One request runs through the checks in the official emulator's order (`dispatch`) and is answered before the
 * function returns. Access control (access.rs `may_read`, `may_write`): the owner's credential passes, and so does an
 * administrator while the database allows everything; any other request is judged by the rules loaded for its
 * namespace (femu_rtdb_rules_eval.c), or without them by the rules mode (`RulesMode`). `auth` is built only from a
 * verified token's claims or an accepted administrator's override, never from anything else the client sends. The
 * strict profile refuses a credential that names no one instead of treating it as anonymous. A namespace is chosen by its validated name alone and every read and
 * write goes to that namespace's own tree. */

#include "femu_rtdb_root.h"
#include "femu_rtdb_rest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_crypto.h"
#include "femu_rtdb_ws.h"
#include "femu_rtdb_key.h"
#include "femu_rtdb_push_id.h"
#include "femu_rtdb_rules_eval.h"
#include "femu_rtdb_rules_store.h"
#include "femu_rtdb_coverage.h"
#include "femu_rtdb_update.h"

#define OWNER "owner"
#define PARSE_ERROR femu_rtdb_json_render_diag((femu_rtdb_json_diag_t){.kind = FEMU_RTDB_DIAG_SYNTAX}, NULL)
#define PATCH_ERROR femu_rtdb_json_render_diag((femu_rtdb_json_diag_t){.kind = FEMU_RTDB_DIAG_PATCH}, NULL)
#define ALLOWED_METHODS "OPTIONS,GET,POST,PUT,DELETE,PATCH"
#define REMOTE_REFUSAL                                                                                                 \
  "this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, not the control API, " \
  "rule loading, data clearing or App Check debug-token management"

/* --- C-with-PAL kernels --- */

bool femu_rtdb_access_allowed(uint32_t access, bool allow_all)
  _ensures(return == (access == 1 || allow_all))
{
  return access == 1U || allow_all;
}

bool femu_rtdb_access_administers(uint32_t access, bool allow_all)
  _ensures(return == (access == 1 || (access == 2 && allow_all)))
{
  if (access == 1U) return true;
  return access == 2U && allow_all;
}

/* --- Allocations of this layer (the test hook fails a chosen one) --- */

#if defined(FEMU_TEST_ALLOC_COUNTERS)
static size_t g_fail_at = 0U;
static size_t g_steps = 0U;

void femu_rtdb_rest_debug_fail_at(size_t n) {
  g_fail_at = n;
  g_steps = 0U;
}

size_t femu_rtdb_rest_debug_steps(void) { return g_steps; }

static bool step_ok(void) {
  g_steps++;
  return g_fail_at == 0U || g_steps != g_fail_at;
}
#else
static bool step_ok(void) { return true; }
#endif

static void *rest_malloc(size_t size) { return step_ok() ? malloc(size > 0U ? size : 1U) : NULL; }

static void *rest_realloc(void *ptr, size_t size) { return step_ok() ? realloc(ptr, size) : NULL; }

/* --- The database --- */

typedef struct {
  uint8_t *name;
  size_t name_len;
  femu_rtdb_tree_t tree;
} rest_namespace_t;

typedef struct {
  uint8_t *ns;
  size_t ns_len;
  femu_rtdb_path_t path;
  uint8_t *spec;
  size_t spec_len;
} rest_index_t;

struct femu_rtdb_db {
  femu_rtdb_rest_options_t options;
  char *default_namespace;
  /* One generator for the whole server, so push ids increase across namespaces. */
  femu_rtdb_push_id_gen_t push_ids;
  femu_rtdb_push_id_gen_t sessions;
  uint64_t clients, errors, listen_serial;
  femu_rtdb_ws_t *sockets;
  int64_t last_now_ms;
  /* Sorted by the bytes of the name. */
  rest_namespace_t **namespaces;
  size_t namespace_count;
  size_t namespace_cap;
  rest_index_t *indexes;
  size_t index_count;
  size_t index_cap;
  /* The rules loaded for each namespace (`self.rules`). */
  femu_rtdb_rules_store_t *loaded;
};

void femu_rtdb_rest_options_init(femu_rtdb_rest_options_t *options) {
  memset(options, 0, sizeof(*options));
  femu_rtdb_options_init(&options->core, false);
  options->default_namespace = "fake-server";
  options->rules = FEMU_RTDB_RULES_ALLOW_ALL;
}

femu_rtdb_db_t *femu_rtdb_db_create(const femu_rtdb_rest_options_t *options, uint64_t seed) {
  uint8_t checked[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  size_t checked_len = 0U;
  if (options == NULL || options->default_namespace == NULL || !femu_rtdb_limits_valid(&options->core.limits)) return NULL;
  femu_slice_t name = femu_slice_from_cstr(options->default_namespace);
  /* The default is used as it is, so it must already be a name the router would answer. */
  if (!femu_rtdb_namespace_route(true, name, false, name, name, checked, sizeof(checked), &checked_len) ||
      checked_len != name.len || (name.len > 0U && memcmp(checked, name.ptr, name.len) != 0)) {
    return NULL;
  }
  femu_rtdb_db_t *db = (femu_rtdb_db_t *)rest_malloc(sizeof(*db));
  if (db == NULL) return NULL;
  memset(db, 0, sizeof(*db));
  db->options = *options;
  femu_rtdb_push_id_init(&db->sessions, seed ^ 0x5EED5E551011D5EDULL);
  db->default_namespace = (char *)rest_malloc(name.len + 1U);
  if (db->default_namespace == NULL) {
    free(db);
    return NULL;
  }
  memcpy(db->default_namespace, name.ptr, name.len + 1U);
  db->options.default_namespace = db->default_namespace;
  db->loaded = step_ok() ? femu_rtdb_rules_store_create() : NULL;
  if (db->loaded == NULL) {
    free(db->default_namespace);
    free(db);
    return NULL;
  }
  if (db->options.arena_max_bytes == 0U) db->options.arena_max_bytes = FEMU_RTDB_REST_ARENA_MAX_BYTES;
  if (db->options.response_max_bytes == 0U) db->options.response_max_bytes = FEMU_RTDB_REST_MAX_RESPONSE_BYTES;
  femu_rtdb_push_id_init(&db->push_ids, seed);
  return db;
}

void femu_rtdb_db_destroy(femu_rtdb_db_t *db) {
  if (db == NULL) return;
  for (size_t i = 0U; i < db->namespace_count; i++) {
    femu_rtdb_tree_destroy(&db->namespaces[i]->tree);
    free(db->namespaces[i]->name);
    free(db->namespaces[i]);
  }
  free(db->namespaces);
  for (size_t i = 0U; i < db->index_count; i++) {
    free(db->indexes[i].ns);
    free(db->indexes[i].spec);
  }
  free(db->indexes);
  femu_rtdb_rules_store_destroy(db->loaded);
  free(db->default_namespace);
  free(db);
}

/* The slot of `ns` among the namespaces: its index when `*found`, else where it would be inserted. */
static size_t namespace_slot(const femu_rtdb_db_t *db, femu_slice_t ns, bool *found) {
  size_t lo = 0U, hi = db->namespace_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    const rest_namespace_t *at = db->namespaces[mid];
    int order = femu_slice_cmp(femu_slice_from_bytes(at->name, at->name_len), ns);
    if (order == 0) {
      *found = true;
      return mid;
    }
    if (order < 0) {
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  *found = false;
  return lo;
}

const femu_rtdb_tree_t *femu_rtdb_db_tree(const femu_rtdb_db_t *db, femu_slice_t ns) {
  bool found;
  size_t slot = namespace_slot(db, ns, &found);
  return found ? &db->namespaces[slot]->tree : NULL;
}

size_t femu_rtdb_db_namespace_count(const femu_rtdb_db_t *db) { return db->namespace_count; }
femu_slice_t femu_rtdb_db_namespace_at(const femu_rtdb_db_t *db, size_t index) {
  if (index >= db->namespace_count) return femu_slice_from_bytes(NULL, 0U);
  const rest_namespace_t *ns = db->namespaces[index];
  return femu_slice_from_bytes(ns->name, ns->name_len);
}

/* `Database::namespace`: the tree of `ns`, created empty on first use; NULL when memory ran out. */
static femu_rtdb_tree_t *namespace_tree(femu_rtdb_db_t *db, femu_slice_t ns) {
  bool found;
  size_t slot = namespace_slot(db, ns, &found);
  if (found) return &db->namespaces[slot]->tree;
  if (db->namespace_count == db->namespace_cap) {
    size_t cap = db->namespace_cap == 0U ? 8U : db->namespace_cap * 2U;
    rest_namespace_t **grown = (rest_namespace_t **)rest_realloc(db->namespaces, cap * sizeof(*grown));
    if (grown == NULL) return NULL;
    db->namespaces = grown;
    db->namespace_cap = cap;
  }
  rest_namespace_t *made = (rest_namespace_t *)rest_malloc(sizeof(*made));
  uint8_t *name = (uint8_t *)rest_malloc(ns.len);
  if (made == NULL || name == NULL || !femu_rtdb_tree_init(&made->tree, &db->options.core.limits)) {
    free(made);
    free(name);
    return NULL;
  }
  if (ns.len > 0U) memcpy(name, ns.ptr, ns.len);
  made->name = name;
  made->name_len = ns.len;
  memmove(db->namespaces + slot + 1U, db->namespaces + slot, (db->namespace_count - slot) * sizeof(*db->namespaces));
  db->namespaces[slot] = made;
  db->namespace_count++;
  return &made->tree;
}

static void ws_rules_loaded(femu_rtdb_db_t *db, femu_slice_t ns);

bool femu_rtdb_db_load_rules(femu_rtdb_db_t *db, femu_slice_t ns, femu_slice_t text, char **detail, size_t *detail_len) {
  uint8_t checked[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  size_t checked_len = 0U;
  *detail = NULL;
  *detail_len = 0U;
  /* `load_rules`: the name must be one the router answers as it is. */
  if (!femu_rtdb_namespace_route(true, ns, false, ns, ns, checked, sizeof(checked), &checked_len) ||
      checked_len != ns.len || (ns.len > 0U && memcmp(checked, ns.ptr, ns.len) != 0)) {
    return false;
  }
  if (femu_rtdb_rules_store_set(db->loaded, ns, text.ptr, text.len, detail, detail_len) != FEMU_RTDB_RULES_SET_OK) return false;
  ws_rules_loaded(db, ns);
  return true;
}

bool femu_rtdb_db_declare_index(femu_rtdb_db_t *db, femu_slice_t ns, const femu_rtdb_path_t *path, femu_slice_t spec) {
  if (db->index_count == db->index_cap) {
    size_t cap = db->index_cap == 0U ? 8U : db->index_cap * 2U;
    rest_index_t *grown = (rest_index_t *)rest_realloc(db->indexes, cap * sizeof(*grown));
    if (grown == NULL) return false;
    db->indexes = grown;
    db->index_cap = cap;
  }
  rest_index_t *index = &db->indexes[db->index_count];
  index->ns = (uint8_t *)rest_malloc(ns.len);
  index->spec = (uint8_t *)rest_malloc(spec.len);
  if (index->ns == NULL || index->spec == NULL) {
    free(index->ns);
    free(index->spec);
    return false;
  }
  if (ns.len > 0U) memcpy(index->ns, ns.ptr, ns.len);
  if (spec.len > 0U) memcpy(index->spec, spec.ptr, spec.len);
  index->ns_len = ns.len;
  index->spec_len = spec.len;
  index->path = *path;
  db->index_count++;
  return true;
}

static bool index_declared(const femu_rtdb_db_t *db, femu_slice_t ns, const femu_rtdb_path_t *path, const char *spec) {
  size_t spec_len = strlen(spec);
  for (size_t i = 0U; i < db->index_count; i++) {
    const rest_index_t *index = &db->indexes[i];
    if (index->ns_len == ns.len && (ns.len == 0U || memcmp(index->ns, ns.ptr, ns.len) == 0) &&
        femu_rtdb_path_equal(&index->path, path) && index->spec_len == spec_len &&
        (spec_len == 0U || memcmp(index->spec, spec, spec_len) == 0)) {
      return true;
    }
  }
  return false;
}

/* --- The Scala map order (scala_map.rs) --- */

uint32_t femu_rtdb_scala_hash(const uint8_t *key, size_t len) {
  uint32_t hash = 0U;
  for (size_t i = 0U; i < len;) {
    size_t width = femu_utf8_step(key, len, i);
    uint32_t cp;
    if (width == 2U) {
      cp = ((uint32_t)(key[i] & 0x1FU) << 6) | (uint32_t)(key[i + 1U] & 0x3FU);
    } else if (width == 3U) {
      cp = ((uint32_t)(key[i] & 0x0FU) << 12) | ((uint32_t)(key[i + 1U] & 0x3FU) << 6) | (uint32_t)(key[i + 2U] & 0x3FU);
    } else if (width == 4U) {
      cp = ((uint32_t)(key[i] & 0x07U) << 18) | ((uint32_t)(key[i + 1U] & 0x3FU) << 12) |
           ((uint32_t)(key[i + 2U] & 0x3FU) << 6) | (uint32_t)(key[i + 3U] & 0x3FU);
    } else {
      cp = key[i]; /* ASCII, or a byte that is not UTF-8 (no key holds one) */
      width = 1U;
    }
    if (cp >= 0x10000U) {
      uint32_t v = cp - 0x10000U;
      hash = hash * 31U + (0xD800U + (v >> 10));
      hash = hash * 31U + (0xDC00U + (v & 0x3FFU));
    } else {
      hash = hash * 31U + cp;
    }
    i += width;
  }
  return hash;
}

uint32_t femu_rtdb_scala_improve(uint32_t hash) {
  uint32_t h = hash + ~(hash << 9);
  h ^= h >> 14;
  h += h << 4;
  return h ^ (h >> 10);
}

typedef struct {
  uint32_t hash;
  size_t index;
} scala_item_t;

/* Walks the trie of `items` from `shift` bits up: one entry, or keys whose whole hash is equal (a collision list, in
 * insertion order), are yielded as they stand; the others level by level in index order. */
static void scala_trie_order(scala_item_t *items, size_t count, uint32_t shift, scala_item_t *scratch, size_t *order,
                             size_t *out) {
  if (count <= 1U || shift >= 35U) {
    for (size_t i = 0U; i < count; i++) order[(*out)++] = items[i].index;
    return;
  }
  size_t starts[33];
  memset(starts, 0, sizeof(starts));
  for (size_t i = 0U; i < count; i++) starts[((items[i].hash >> shift) & 31U) + 1U]++;
  for (size_t b = 0U; b < 32U; b++) starts[b + 1U] += starts[b];
  size_t next[32];
  memcpy(next, starts, sizeof(next));
  for (size_t i = 0U; i < count; i++) scratch[next[(items[i].hash >> shift) & 31U]++] = items[i];
  memcpy(items, scratch, count * sizeof(*items));
  for (size_t b = 0U; b < 32U; b++) {
    scala_trie_order(items + starts[b], starts[b + 1U] - starts[b], shift + 5U, scratch + starts[b], order, out);
  }
}

static bool rtdb_scala_hash_order(const femu_slice_t *keys, size_t count, size_t *order) {
  if (count <= 1U) {
    if (count == 1U) order[0] = 0U;
    return true;
  }
  if (count > SIZE_MAX / (2U * sizeof(scala_item_t))) return false;
  scala_item_t *items = (scala_item_t *)rest_malloc(2U * count * sizeof(*items));
  if (items == NULL) return false;
  for (size_t i = 0U; i < count; i++) {
    items[i].hash = femu_rtdb_scala_improve(femu_rtdb_scala_hash(keys[i].ptr, keys[i].len));
    items[i].index = i;
  }
  size_t out = 0U;
  scala_trie_order(items, count, 0U, items + count, order, &out);
  free(items);
  return true;
}

bool femu_rtdb_scala_order(const femu_slice_t *keys, size_t count, size_t *order) {
  if (count <= 4U) {
    for (size_t i = 0U; i < count; i++) order[i] = i;
    return true;
  }
  return rtdb_scala_hash_order(keys, count, order);
}

/* --- Answers --- */

void femu_rtdb_response_free(femu_rtdb_response_t *response) {
  femu_rtdb_text_free(&response->body);
  free(response->owned_value);
  memset(response, 0, sizeof(*response));
}

const char *femu_rtdb_response_header(const femu_rtdb_response_t *response, const char *name) {
  for (size_t i = 0U; i < response->header_count; i++) {
    const char *a = response->headers[i].name, *b = name;
    while (*a != '\0' && *b != '\0') {
      char x = *a, y = *b;
      if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
      if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
      if (x != y) break;
      a++, b++;
    }
    if (*a == '\0' && *b == '\0') return response->headers[i].value;
  }
  return NULL;
}

/* One request on its way to an answer. */
typedef struct {
  femu_rtdb_db_t *db;
  const femu_rtdb_request_t *request;
  femu_rtdb_response_t *response;
  const femu_rtdb_rest_observer_t *observer;
  femu_arena_t *arena;
  int64_t now_ms;
  femu_slice_t ns;
  femu_rtdb_path_t path;
  femu_rtdb_output_t output;
  femu_rtdb_access_t access;
  /* `auth` as the rules see it (`Access::auth`): a user's, an administrator's override, else NULL (null). */
  const femu_rtdb_json_t *auth;
  femu_rtdb_err_t patch_error;
  uint16_t admission_error;
  const femu_rtdb_patch_entry_t *patch_entries;
  bool preserve_patch_order;
  bool want_etag;
  bool has_if_match;
  bool has_if_none_match;
  femu_slice_t condition_tag;
} rest_call_t;

static bool response_within_limit(const rest_call_t *call) {
  return call->response->body.len <= call->db->options.response_max_bytes;
}

static void reset_answer(femu_rtdb_response_t *response) {
  femu_rtdb_text_free(&response->body);
  free(response->owned_value);
  response->owned_value = NULL;
  response->header_count = 0U;
  response->status = 0U;
  response->pending = FEMU_RTDB_PENDING_NONE;
  response->stream = false;
}

static void add_header(femu_rtdb_response_t *response, const char *name, const char *value) {
  if (response->header_count < FEMU_RTDB_RESPONSE_MAX_HEADERS) {
    response->headers[response->header_count].name = name;
    response->headers[response->header_count].value = value;
    response->header_count++;
  }
}

static void json_headers(femu_rtdb_response_t *response) {
  add_header(response, "Content-Type", "application/json; charset=utf-8");
  add_header(response, "Access-Control-Allow-Origin", "*");
  add_header(response, "Cache-Control", "no-cache");
}

/* The answer of a request this server could not finish for lack of memory. Nothing was changed. */
static void answer_out_of_memory(femu_rtdb_response_t *response) {
  static const char k_body[] = "{\n  \"error\" : \"Internal server error: out of memory\"\n}\n";
  reset_answer(response);
  response->status = 500U;
  json_headers(response);
  (void)femu_rtdb_text_append(&response->body, (const uint8_t *)k_body, sizeof(k_body) - 1U);
}

/* `{"error": message}` in Jackson's layout with a final newline (`pretty_text`). */
static bool error_body(femu_rtdb_response_t *response, femu_slice_t message) {
  femu_rtdb_json_t text, object;
  femu_rtdb_member_t member;
  const femu_rtdb_json_t *value = &text;
  memset(&text, 0, sizeof(text));
  memset(&object, 0, sizeof(object));
  text.kind = FEMU_RTDB_JSON_STRING;
  text.text = message.ptr;
  text.text_len = message.len;
  member.key = (const uint8_t *)"error";
  member.key_len = 5U;
  member.value = value;
  object.kind = FEMU_RTDB_JSON_OBJECT;
  object.members = &member;
  object.count = 1U;
  return femu_rtdb_json_render(&object, FEMU_RTDB_JSON_PRETTY, &response->body) &&
         femu_rtdb_text_append(&response->body, (const uint8_t *)"\n", 1U);
}

/* `refusal_response`. */
static void answer_refusal(femu_rtdb_response_t *response, const femu_rtdb_refusal_t *refusal) {
  reset_answer(response);
  if (refusal->status == 0U) {
    answer_out_of_memory(response);
    return;
  }
  response->status = refusal->status;
  bool ok;
  if (refusal->plain) {
    add_header(response, "Content-Type", "text/plain");
    add_header(response, "Access-Control-Allow-Origin", "*");
    ok = femu_rtdb_text_append(&response->body, refusal->message.ptr, refusal->message.len);
  } else {
    json_headers(response);
    ok = error_body(response, refusal->message);
  }
  if (!ok) answer_out_of_memory(response);
}

static void answer_error(femu_rtdb_response_t *response, uint16_t status, const char *message) {
  femu_rtdb_refusal_t refusal = {status, false, femu_slice_from_cstr(message)};
  answer_refusal(response, &refusal);
}

void femu_rtdb_rest_error(femu_rtdb_response_t *response, uint16_t status, const char *message) {
  answer_error(response, status, message);
}

void femu_rtdb_rest_pending(femu_rtdb_pending_t what, femu_rtdb_response_t *response) {
  const char *message = "femu_cli does not serve this request yet";
  switch (what) {
    case FEMU_RTDB_PENDING_PATCH: message = "femu_cli does not serve PATCH and multi-path updates yet (RTDB-6)"; break;
    case FEMU_RTDB_PENDING_STREAM: message = "femu_cli does not serve event streams yet (RTDB-7)"; break;
    case FEMU_RTDB_PENDING_RULES_PUT: message = "femu_cli does not load Realtime Database rules yet (RTDB-13)"; break;
    case FEMU_RTDB_PENDING_NONE: break;
  }
  answer_error(response, 400U, message);
  response->pending = what;
}

/* `malformed_escape`: in the path, the strict profile answers as production (RTDB-REST-20261104-01 malformed-zz: an
 * octet-stream body indented by four, no CORS or cache header); otherwise the official emulator's JSON answer,
 * without a cache header. */
static void answer_malformed_escape(femu_rtdb_response_t *response, femu_slice_t target, bool production_shapes) {
  static const char k_production[] = "{\n    \"error\" : \"Bad request.\"\n}\n";
  size_t path_len = 0U;
  while (path_len < target.len && target.ptr[path_len] != (uint8_t)'?') path_len++;
  reset_answer(response);
  response->status = 400U;
  bool ok;
  if (production_shapes && !femu_rtdb_escapes_well_formed(target.ptr, path_len)) {
    add_header(response, "Content-Type", "application/octet-stream");
    ok = femu_rtdb_text_append(&response->body, (const uint8_t *)k_production, sizeof(k_production) - 1U);
  } else {
    add_header(response, "Content-Type", "application/json; charset=utf-8");
    add_header(response, "Access-Control-Allow-Origin", "*");
    ok = error_body(response, femu_slice_from_cstr("Bad Request"));
  }
  if (!ok) answer_out_of_memory(response);
}

/* `output_headers`: the JSON headers with the content type (and attachment name) the output options choose. */
static bool output_headers(rest_call_t *call) {
  femu_rtdb_response_t *response = call->response;
  const femu_rtdb_output_t *output = &call->output;
  json_headers(response);
  if (output->has_callback) {
    response->headers[0].value = "application/javascript; charset=utf-8";
  } else if (output->has_download) {
    static const char k_before[] = "attachment; filename=\"";
    response->headers[0].value = "application/octet-stream; charset=utf-8";
    /* The official emulator drops quotes and line breaks from the name; control characters go too, so the header
     * stays one parameter. */
    char *value = (char *)rest_malloc(sizeof(k_before) + output->download.len + 1U);
    if (value == NULL) return false;
    size_t n = sizeof(k_before) - 1U;
    memcpy(value, k_before, n);
    for (size_t i = 0U; i < output->download.len; i++) {
      uint8_t b = output->download.ptr[i];
      if (b == (uint8_t)'"' || b < 0x20U || b == 0x7FU) continue;
      if (b == 0xC2U && i + 1U < output->download.len && output->download.ptr[i + 1U] >= 0x80U &&
          output->download.ptr[i + 1U] <= 0x9FU) {
        i++; /* U+0080..U+009F */
        continue;
      }
      value[n++] = (char)b;
    }
    value[n++] = '"';
    value[n] = '\0';
    free(response->owned_value);
    response->owned_value = value;
    add_header(response, "Content-Disposition", value);
  }
  return true;
}

static void etag_headers(femu_rtdb_response_t *response, const char *etag) {
  if (etag == NULL) return;
  if (etag != response->etag) {
    size_t len = strlen(etag);
    if (len >= sizeof(response->etag)) len = sizeof(response->etag) - 1U;
    if (len > 0U) memcpy(response->etag, etag, len);
    response->etag[len] = '\0';
  }
  add_header(response, "Access-Control-Expose-Headers", "ETag");
  add_header(response, "ETag", response->etag);
}

/* `ordered_response`: a JSON answer with the output options applied; `etag` adds the `ETag` header. */
static void answer_ordered(rest_call_t *call, const femu_rtdb_json_ordered_t *json, const char *etag, bool spoken,
                           uint16_t status) {
  femu_rtdb_response_t *response = call->response;
  reset_answer(response);
  if (!output_headers(call)) {
    answer_out_of_memory(response);
    return;
  }
  if (call->output.has_callback) add_header(response, "X-Content-Type-Options", "nosniff");
  etag_headers(response, etag);
  if (call->output.silent && !spoken) {
    response->status = 204U;
    return;
  }
  response->status = status;
  bool ok = true;
  if (call->output.has_callback) {
    ok = femu_rtdb_text_append(&response->body, (const uint8_t *)"/**/ ", 5U) &&
         femu_rtdb_text_append(&response->body, call->output.callback.ptr, call->output.callback.len) &&
         femu_rtdb_text_append(&response->body, (const uint8_t *)"(", 1U);
  }
  ok = ok && femu_rtdb_json_render_ordered(json, call->output.style, &response->body);
  if (ok && call->output.style == FEMU_RTDB_JSON_PRETTY) ok = femu_rtdb_text_append(&response->body, (const uint8_t *)"\n", 1U);
  if (ok && call->output.has_callback) ok = femu_rtdb_text_append(&response->body, (const uint8_t *)");", 2U);
  if (!ok) answer_out_of_memory(response);
}

static void answer_json(rest_call_t *call, const femu_rtdb_json_t *json, const char *etag) {
  femu_rtdb_json_ordered_t ordered = {json, NULL, 0U};
  answer_ordered(call, &ordered, etag, false, 200U);
}

static const femu_rtdb_json_t k_null = {.kind = FEMU_RTDB_JSON_NULL};
static const femu_rtdb_json_t k_true = {.kind = FEMU_RTDB_JSON_BOOL, .boolean = true};
static const femu_rtdb_json_t k_empty_object = {.kind = FEMU_RTDB_JSON_OBJECT};

/* --- Who a request is (access.rs) --- */

static bool header_is(femu_slice_t name, const char *lower) {
  size_t len = strlen(lower);
  if (name.len != len) return false;
  for (size_t i = 0U; i < len; i++) {
    uint8_t b = name.ptr[i];
    if (b >= (uint8_t)'A' && b <= (uint8_t)'Z') b = (uint8_t)(b + 32U);
    if (b != (uint8_t)lower[i]) return false;
  }
  return true;
}

/* The first header `lower` (compared without case). */
static bool request_header(const femu_rtdb_request_t *request, const char *lower, femu_slice_t *value) {
  for (size_t i = 0U; i < request->header_count; i++) {
    if (header_is(request->headers[i].name, lower)) {
      *value = request->headers[i].value;
      return true;
    }
  }
  return false;
}

static bool slice_is(femu_slice_t s, const char *text) {
  size_t len = strlen(text);
  return s.len == len && (len == 0U || memcmp(s.ptr, text, len) == 0);
}

static bool slice_contains(femu_slice_t s, const char *needle, bool fold_case) {
  size_t len = strlen(needle);
  for (size_t at = 0U; at + len <= s.len; at++) {
    size_t i = 0U;
    for (; i < len; i++) {
      uint8_t b = s.ptr[at + i];
      if (fold_case && b >= (uint8_t)'A' && b <= (uint8_t)'Z') b = (uint8_t)(b + 32U);
      if (b != (uint8_t)needle[i]) break;
    }
    if (i == len) return true;
  }
  return false;
}

static femu_rtdb_token_result_t rtdb_jwt_part_decode(femu_slice_t part, femu_arena_t *arena, femu_slice_t *decoded) {
  uint8_t *out = (uint8_t *)femu_arena_alloc(arena, part.len + 1U);
  if (out == NULL) return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
  /* The lenient base64url of the reference: padding skipped, both alphabets read. */
  uint32_t bits = 0U;
  unsigned held = 0U;
  size_t n = 0U;
  for (size_t i = 0U; i < part.len; i++) {
    uint8_t b = part.ptr[i];
    uint32_t value;
    if (b == (uint8_t)'=') continue;
    if (b >= (uint8_t)'A' && b <= (uint8_t)'Z') {
      value = (uint32_t)(b - (uint8_t)'A');
    } else if (b >= (uint8_t)'a' && b <= (uint8_t)'z') {
      value = (uint32_t)(b - (uint8_t)'a') + 26U;
    } else if (b >= (uint8_t)'0' && b <= (uint8_t)'9') {
      value = (uint32_t)(b - (uint8_t)'0') + 52U;
    } else if (b == (uint8_t)'-' || b == (uint8_t)'+') {
      value = 62U;
    } else if (b == (uint8_t)'_' || b == (uint8_t)'/') {
      value = 63U;
    } else {
      return FEMU_RTDB_TOKEN_INVALID;
    }
    bits = (bits << 6) | value;
    held += 6U;
    if (held >= 8U) {
      held -= 8U;
      out[n++] = (uint8_t)((bits >> held) & 0xFFU);
    }
  }
  if (!femu_utf8_validate(out, n)) return FEMU_RTDB_TOKEN_INVALID;
  *decoded = femu_slice_from_bytes(out, n);
  return FEMU_RTDB_TOKEN_VALID;
}

femu_rtdb_token_result_t femu_rtdb_jwt_claims_text(femu_slice_t token, femu_arena_t *arena, femu_slice_t *claims) {
  size_t dots = 0U, first = 0U, second = 0U;
  for (size_t i = 0U; i < token.len; i++) {
    if (token.ptr[i] != (uint8_t)'.') continue;
    dots++;
    if (dots == 1U) first = i;
    if (dots == 2U) second = i;
  }
  if (dots != 2U) return FEMU_RTDB_TOKEN_INVALID;
  return rtdb_jwt_part_decode(femu_slice_from_bytes(token.ptr + first + 1U, second - first - 1U), arena, claims);
}

bool femu_rtdb_claims_name_user(femu_slice_t claims_json, bool strict, femu_arena_t *arena) {
  const femu_rtdb_json_t *auth;
  bool oom;
  return femu_rtdb_auth_from_claims(claims_json, strict, arena, &auth, &oom);
}

/* `Credentials::user`: whether an `auth=` ID token presented to `ns` names a user, and the `auth` it gives. */
static bool token_names_user(const rest_call_t *call, femu_slice_t token, const femu_rtdb_json_t **auth, bool *oom) {
  const femu_rtdb_rest_options_t *options = &call->db->options;
  femu_slice_t claims;
  femu_rtdb_token_result_t result = options->id_tokens != NULL
      ? options->id_tokens(options->id_tokens_ctx, token, call->ns, call->now_ms, call->arena, &claims)
      : femu_rtdb_jwt_claims_text(token, call->arena, &claims);
  if (result == FEMU_RTDB_TOKEN_RESOURCE_FAILURE || call->arena->allocation_failed) {
    *oom = true;
    return false;
  }
  if (result != FEMU_RTDB_TOKEN_VALID) return false;
  return femu_rtdb_auth_from_claims(claims, options->credentials_strict, call->arena, auth, oom);
}

/* `Access::from_rest`: resolve credentials and report allocation failure while building the Rules identity. */
static bool access_from_rest(rest_call_t *call, const femu_rtdb_params_t *params, femu_rtdb_access_t *out, bool *oom) {
  *oom = false;
  bool strict = call->db->options.credentials_strict;
  femu_slice_t authorization, token, text;
  bool has_token = false;
  if (request_header(call->request, "authorization", &authorization) && authorization.len >= 7U &&
      memcmp(authorization.ptr, "Bearer ", 7U) == 0) {
    token = femu_slice_from_bytes(authorization.ptr + 7U, authorization.len - 7U);
    has_token = true;
  } else {
    has_token = femu_rtdb_param(params, "access_token", &token);
  }
  if (has_token) {
    /* `administrator`: the emulator's `owner`; any other access token only under the emulator profile. */
    bool owner = slice_is(token, OWNER);
    if (!owner && strict) return false;
    *out = owner ? FEMU_RTDB_ACCESS_OWNER : FEMU_RTDB_ACCESS_ADMIN;
    if (!femu_rtdb_param(params, "auth_variable_override", &text)) return true;
    /* Only an already accepted administrator can supply Rules input; malformed or scalar overrides fail closed. */
    femu_rtdb_json_read_t read;
    femu_rtdb_json_read_err_t err = femu_rtdb_json_read(text.ptr, text.len, NULL, call->arena, &read);
    *oom = err == FEMU_RTDB_JSON_READ_OOM;
    if (err != FEMU_RTDB_JSON_READ_OK) return false;
    if (read.json->kind == FEMU_RTDB_JSON_NULL) {
      *out = FEMU_RTDB_ACCESS_ADMIN_AS_ANONYMOUS;
      return true;
    }
    if (read.json->kind == FEMU_RTDB_JSON_OBJECT) {
      *out = FEMU_RTDB_ACCESS_ADMIN_AS_USER;
      call->auth = read.json;
      return true;
    }
    return false;
  }
  if (!femu_rtdb_param(params, "auth", &token)) {
    *out = FEMU_RTDB_ACCESS_ANONYMOUS;
    return true;
  }
  const femu_rtdb_json_t *auth = NULL;
  if (token_names_user(call, token, &auth, oom)) {
    *out = FEMU_RTDB_ACCESS_USER;
    call->auth = auth;
    return true;
  }
  if (strict || *oom) return false;
  *out = FEMU_RTDB_ACCESS_ANONYMOUS;
  return true;
}

/* `is_unauthorized_token`: under strict, a non-empty `Authorization: Bearer` token or any `access_token` that is not
 * the owner's. Production answers these 401 `Unauthorized request.` (G10). */
static bool is_unauthorized_token(const rest_call_t *call, const femu_rtdb_params_t *params) {
  femu_slice_t authorization, token;
  bool has = false;
  if (request_header(call->request, "authorization", &authorization) && authorization.len > 7U &&
      memcmp(authorization.ptr, "Bearer ", 7U) == 0) {
    token = femu_slice_from_bytes(authorization.ptr + 7U, authorization.len - 7U);
    has = true;
  } else {
    has = femu_rtdb_param(params, "access_token", &token);
  }
  return has && !slice_is(token, OWNER);
}

/* `is_opaque_auth`: `auth=` carries 1 to 128 ASCII letters and digits that are neither `null` nor `owner`, and the
 * request has no other credential. */
static bool is_opaque_auth(const rest_call_t *call, const femu_rtdb_params_t *params) {
  femu_slice_t unused, token;
  if (request_header(call->request, "authorization", &unused) || femu_rtdb_param(params, "access_token", &unused)) return false;
  if (!femu_rtdb_param(params, "auth", &token) || token.len < 1U || token.len > 128U) return false;
  for (size_t i = 0U; i < token.len; i++) {
    uint8_t b = token.ptr[i];
    bool alnum = (b >= (uint8_t)'0' && b <= (uint8_t)'9') || (b >= (uint8_t)'a' && b <= (uint8_t)'z') ||
                 (b >= (uint8_t)'A' && b <= (uint8_t)'Z');
    if (!alnum) return false;
  }
  return !slice_is(token, "null") && !slice_is(token, OWNER);
}

/* `read_refused`. */
static void refuse_read(femu_rtdb_refusal_t *refusal, bool streaming) {
  refusal->status = 401U;
  refusal->plain = streaming;
  refusal->message = femu_slice_from_cstr("Permission denied");
}

/* `Database::access`: who the request is, or the refusal of a credential that names no one under strict. */
static bool request_access(rest_call_t *call, const femu_rtdb_params_t *params, bool streaming, bool data_read,
                           femu_rtdb_refusal_t *refusal) {
  call->auth = NULL;
  bool oom;
  if (access_from_rest(call, params, &call->access, &oom)) return true;
  call->auth = NULL;
  /* Credential resource failures use the same response as other failed request allocations. */
  if (oom) {
    refusal->status = 0U;
    return false;
  }
  /* What production answered in the G10 recording, for a data read that is not an event stream and only under the
   * strict profile: an access token other than the owner's is an unauthorized request; an opaque `auth=` token
   * names no one, so the request is unauthenticated and no identity is granted. */
  if (call->db->options.credentials_strict && data_read && !streaming) {
    if (is_unauthorized_token(call, params)) {
      refusal->status = 401U;
      refusal->plain = false;
      refusal->message = femu_slice_from_cstr("Unauthorized request.");
      return false;
    }
    if (is_opaque_auth(call, params)) {
      call->access = FEMU_RTDB_ACCESS_ANONYMOUS;
      return true;
    }
  }
  refuse_read(refusal, streaming);
  return false;
}

/* `bypasses`: the owner, or an administrator while everything is allowed (`femu_rtdb_access_administers`). */
static bool bypasses(const rest_call_t *call) {
  return femu_rtdb_access_administers((uint32_t)call->access, call->db->options.rules == FEMU_RTDB_RULES_ALLOW_ALL);
}

/* What a request may do while its namespace has no rules (`RulesMode`). */
static bool rules_mode_allows(const rest_call_t *call) {
  return femu_rtdb_access_allowed((uint32_t)call->access, call->db->options.rules == FEMU_RTDB_RULES_ALLOW_ALL);
}

static femu_rtdb_requester_t requester_of(const rest_call_t *call) {
  femu_rtdb_requester_t who;
  who.auth = call->auth;
  who.now = call->now_ms;
  /* The emulator profile reads a regular expression as the official emulator's jar does (`with_jar_dialect`). */
  who.jar_dialect = !call->db->options.core.production_shapes;
  return who;
}

/* `may_read`: whether the request may read its path with `query` (NULL: none), as a read of `kind`. */
static bool may_read(const rest_call_t *call, const femu_rtdb_query_t *query, femu_rtdb_read_kind_t kind) {
  if (bypasses(call)) return true;
  const femu_rtdb_rules_t *rules = femu_rtdb_rules_store_get(call->db->loaded, call->ns, NULL);
  if (rules == NULL) return rules_mode_allows(call);
  femu_rtdb_requester_t who = requester_of(call);
  return femu_rtdb_rules_can_read(rules, femu_rtdb_db_tree(call->db, call->ns), &call->path, query, kind, &who);
}

bool femu_rtdb_rest_anonymous_can_stream(femu_rtdb_db_t *db, femu_slice_t ns, const femu_rtdb_path_t *path,
                                         const femu_rtdb_query_t *query, int64_t now_ms) {
  rest_call_t read = {.db = db, .ns = ns, .path = *path, .now_ms = now_ms, .access = FEMU_RTDB_ACCESS_ANONYMOUS};
  return may_read(&read, query, FEMU_RTDB_READ_STREAM);
}

static void ws_notify(const rest_call_t *call, const femu_rtdb_path_t *base, const femu_rtdb_path_t *paths,
                      size_t count, const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after);

static const char *admission_message(uint16_t status) {
  return status == 400 ? "This request would cause a function payload exceeding the maximum size allowed."
                       : "Functions event admission unavailable";
}

/* Consume the private candidate. On success the caller receives the old root for listener delivery. */
static bool admit_write(rest_call_t *call, const femu_rtdb_path_t *path, femu_rtdb_tree_t *candidate, femu_rtdb_tree_t *tree) {
  const femu_rtdb_rest_observer_t *obs = call->observer;
  if (obs && obs->admit) {
    call->admission_error = obs->admit(obs->admit_ctx, call->ns, path, tree, candidate, call->access, call->auth);
    if (call->admission_error) {
      femu_rtdb_tree_destroy(candidate);
      if (call->response) answer_error(call->response, call->admission_error, admission_message(call->admission_error));
      return false;
    }
  }
  femu_rtdb_tree_t before;
  femu_rtdb_tree_save_scope(tree, &before);
  femu_rtdb_tree_restore_scope(tree, candidate);
  *candidate = before;
  return true;
}

static void observe_read_permissions(const rest_call_t *call) {
  ws_notify(call, NULL, NULL, 0U, NULL, NULL);
  if (call->observer != NULL && call->observer->read_permissions_changed != NULL) {
    call->observer->read_permissions_changed(call->observer->ctx, call->ns);
  }
}

typedef enum { WRITE_DENIED = 0, WRITE_ALLOWED, WRITE_OOM } write_verdict_t;

/* `may_write` for a set: try the value on a fork and evaluate rules against the original and trial trees.
 * A write the tree refuses is left to the caller, which answers with the tree's refusal. */
static write_verdict_t may_write(rest_call_t *call, const femu_rtdb_path_t *path, const femu_rtdb_json_t *value) {
  if (bypasses(call)) return WRITE_ALLOWED;
  const femu_rtdb_rules_t *rules = femu_rtdb_rules_store_get(call->db->loaded, call->ns, NULL);
  if (rules == NULL) return rules_mode_allows(call) ? WRITE_ALLOWED : WRITE_DENIED;
  const femu_rtdb_limits_t *limits = &call->db->options.core.limits;
  femu_rtdb_tree_t *after = (femu_rtdb_tree_t *)femu_arena_alloc(call->arena, sizeof(*after));
  if (after == NULL) return WRITE_OOM;
  const femu_rtdb_tree_t *before = femu_rtdb_db_tree(call->db, call->ns);
  femu_rtdb_tree_t empty;
  if (before == NULL) {
    if (!femu_rtdb_tree_init(&empty, limits)) return WRITE_OOM;
    before = &empty;
  }
  femu_rtdb_tree_save_scope(before, after);
  femu_rtdb_sv_context_t context = {call->now_ms};
  femu_rtdb_err_t err = femu_rtdb_tree_set(after, path, value, context, NULL);
  write_verdict_t verdict;
  if (err == FEMU_RTDB_ERR_OOM) {
    verdict = WRITE_OOM;
  } else if (err != FEMU_RTDB_OK) {
    verdict = WRITE_ALLOWED;
  } else {
    femu_rtdb_requester_t who = requester_of(call);
    verdict = femu_rtdb_rules_can_write(rules, before, after, path, 1U, &who) ? WRITE_ALLOWED : WRITE_DENIED;
  }
  femu_rtdb_tree_destroy(after);
  if (before == &empty) femu_rtdb_tree_destroy(&empty);
  return verdict;
}

/* Answers a write `may_write` did not allow; false when it did. */
static bool refuse_write(rest_call_t *call, write_verdict_t verdict) {
  if (verdict == WRITE_ALLOWED) return false;
  if (verdict == WRITE_OOM) {
    answer_out_of_memory(call->response);
  } else {
    answer_error(call->response, 401U, "Permission denied");
  }
  return true;
}

/* --- Reads --- */

/* `array_length`: the array length the selected children render as, when every key is a canonical index and the
 * largest is below twice their number. */
static bool selection_array_length(const femu_slice_t *keys, size_t count, size_t *length) {
  size_t max = 0U;
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t key = keys[i];
    if (key.len == 0U || (key.len > 1U && key.ptr[0] == (uint8_t)'0')) return false;
    size_t value = 0U;
    for (size_t k = 0U; k < key.len; k++) {
      if (key.ptr[k] < (uint8_t)'0' || key.ptr[k] > (uint8_t)'9') return false;
      size_t digit = (size_t)(key.ptr[k] - (uint8_t)'0');
      if (value > (SIZE_MAX - digit) / 10U) return false;
      value = value * 10U + digit;
    }
    if (value > max) max = value;
  }
  if (count > SIZE_MAX / 2U || max >= count * 2U) return false;
  *length = max + 1U;
  return true;
}

static size_t index_of_key(femu_slice_t key) {
  size_t value = 0U;
  for (size_t k = 0U; k < key.len; k++) value = value * 10U + (size_t)(key.ptr[k] - (uint8_t)'0');
  return value;
}

/* The answers of the selected children, one per key (`output_json` of each). */
static bool selection_values(femu_arena_t *arena, const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                             const femu_slice_t *keys, size_t count,
                             femu_rtdb_format_t format, const femu_rtdb_json_t ***out) {
  const femu_rtdb_json_t **values = (const femu_rtdb_json_t **)femu_arena_alloc(arena, (count + 1U) * sizeof(*values));
  if (values == NULL) return false;
  for (size_t i = 0U; i < count; i++) {
    femu_rtdb_path_t child;
    if (femu_rtdb_path_child(path, keys[i].ptr, keys[i].len, &child) != FEMU_RTDB_OK ||
        femu_rtdb_json_output(tree, &child, format, arena, &values[i]) != FEMU_RTDB_OK) {
      return false;
    }
  }
  *out = values;
  return true;
}

/* `children_json` of a query selection: the SDK's array conversion, else an object. */
static bool selection_json(femu_arena_t *arena, const femu_slice_t *keys, const femu_rtdb_json_t **values, size_t count,
                           const femu_rtdb_json_t **out) {
  femu_rtdb_json_t *json = (femu_rtdb_json_t *)femu_arena_calloc(arena, 1U, sizeof(*json));
  if (json == NULL) return false;
  size_t length;
  if (selection_array_length(keys, count, &length)) {
    const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)femu_arena_alloc(arena, length * sizeof(*items));
    if (items == NULL) return false;
    for (size_t i = 0U; i < length; i++) items[i] = &k_null;
    for (size_t i = 0U; i < count; i++) items[index_of_key(keys[i])] = values[i];
    json->kind = FEMU_RTDB_JSON_ARRAY;
    json->items = items;
    json->count = length;
  } else {
    femu_rtdb_member_t *members = (femu_rtdb_member_t *)femu_arena_alloc(arena, (count + 1U) * sizeof(*members));
    if (members == NULL) return false;
    for (size_t i = 0U; i < count; i++) {
      members[i].key = keys[i].ptr;
      members[i].key_len = keys[i].len;
      members[i].value = values[i];
    }
    json->kind = FEMU_RTDB_JSON_OBJECT;
    json->members = members;
    json->count = femu_rtdb_json_sort_members(members, count);
  }
  *out = json;
  return true;
}

/* The keys of `keys` as an ordered answer in the order of a Scala map, each with `values[i]` (or `true`). */
static bool scala_members(rest_call_t *call, const femu_slice_t *keys, const femu_rtdb_json_t **values, size_t count,
                          femu_rtdb_json_ordered_t *out) {
  size_t *order = (size_t *)femu_arena_alloc(call->arena, (count + 1U) * sizeof(*order));
  femu_rtdb_json_ordered_member_t *members =
      (femu_rtdb_json_ordered_member_t *)femu_arena_alloc(call->arena, (count + 1U) * sizeof(*members));
  femu_rtdb_json_ordered_t *leaves = (femu_rtdb_json_ordered_t *)femu_arena_calloc(call->arena, count + 1U, sizeof(*leaves));
  if (order == NULL || members == NULL || leaves == NULL || !femu_rtdb_scala_order(keys, count, order)) return false;
  for (size_t i = 0U; i < count; i++) {
    size_t at = order[i];
    leaves[i].value = values != NULL ? values[at] : &k_true;
    members[i].key = keys[at].ptr;
    members[i].key_len = keys[at].len;
    members[i].value = &leaves[i];
  }
  out->value = NULL;
  out->members = members;
  out->count = count;
  return true;
}

/* Copies the keys of the children of the call's path into the arena, in key order. */
static bool child_keys(rest_call_t *call, const femu_rtdb_tree_t *tree, size_t extra, femu_slice_t **out, size_t *count) {
  size_t total = femu_rtdb_tree_child_count(tree, &call->path);
  femu_slice_t *keys = (femu_slice_t *)femu_arena_alloc(call->arena, (total + extra + 1U) * sizeof(*keys));
  uint8_t key[FEMU_RTDB_MAX_PATH_BYTES + 1U];
  size_t key_len = 0U, n = 0U;
  const uint8_t *after = NULL;
  size_t after_len = 0U;
  if (keys == NULL) return false;
  while (n < total && femu_rtdb_tree_next_child(tree, &call->path, after, after_len, key, sizeof(key), &key_len)) {
    uint8_t *copy = (uint8_t *)femu_arena_alloc(call->arena, key_len + 1U);
    if (copy == NULL) return false;
    if (key_len > 0U) memcpy(copy, key, key_len);
    keys[n] = femu_slice_from_bytes(copy, key_len);
    after = copy;
    after_len = key_len;
    n++;
  }
  *out = keys;
  *count = n;
  return true;
}

static int utf16_slice_cmp(const void *a, const void *b) {
  const femu_slice_t *x = (const femu_slice_t *)a, *y = (const femu_slice_t *)b;
  return femu_rtdb_utf16_cmp(x->ptr, x->len, y->ptr, y->len);
}

/* `shallow_keys` and `shallow`: the `shallow=true` answer. An object lists its keys in the order the official
 * emulator writes them (a Scala map): the children in key order, the export format's `.priority` first; a page sorts
 * them as text, keeps those after `startAfter` and the first `limitToFirst`. */
static bool answer_shallow(rest_call_t *call, const femu_rtdb_tree_t *tree, const femu_rtdb_shallow_page_t *page,
                           const char *etag) {
  static const uint8_t k_priority[] = FEMU_RTDB_PRIORITY_KEY;
  femu_rtdb_node_info_t info;
  if (!femu_rtdb_tree_get(tree, &call->path, &info) || !info.has_children) {
    const femu_rtdb_json_t *json;
    if (femu_rtdb_tree_shallow(tree, &call->path, call->arena, &json) != FEMU_RTDB_OK) return false;
    answer_json(call, json, etag);
    return true;
  }
  femu_slice_t *keys;
  size_t count;
  if (!child_keys(call, tree, 1U, &keys, &count)) return false;
  bool has_priority = call->output.export_format && info.priority.kind != FEMU_RTDB_PRIORITY_NONE;
  femu_slice_t priority_key = femu_slice_from_bytes(k_priority, sizeof(k_priority) - 1U);
  if (page->present) {
    if (has_priority) keys[count++] = priority_key;
    if (page->has_start_after) {
      size_t kept = 0U;
      for (size_t i = 0U; i < count; i++) {
        if (femu_rtdb_utf16_cmp(keys[i].ptr, keys[i].len, page->start_after.ptr, page->start_after.len) > 0) keys[kept++] = keys[i];
      }
      count = kept;
    }
    if (count > 1U) qsort(keys, count, sizeof(*keys), utf16_slice_cmp);
    if (page->has_limit && (size_t)page->limit < count) count = (size_t)page->limit;
    if (count == 0U) {
      answer_json(call, &k_null, etag); /* a page past the last key */
      return true;
    }
  } else if (has_priority) {
    memmove(keys + 1, keys, count * sizeof(*keys));
    keys[0] = priority_key;
    count++;
  }
  femu_rtdb_json_ordered_t ordered;
  if (!scala_members(call, keys, NULL, count, &ordered)) return false;
  answer_ordered(call, &ordered, etag, false, 200U);
  return true;
}

/* `ranged`: whether a query's answer comes in query order: a range without a limit. A `startAt(null)` alone selects
 * everything and answers like a query that only orders; a limit answers in key order. */
static bool query_is_ranged(const femu_rtdb_query_t *query) {
  bool everything = query->start.present && query->start.inclusive && query->start.value != NULL &&
                    query->start.value->kind == FEMU_RTDB_JSON_NULL && query->start.key_kind == FEMU_RTDB_BOUND_KEY_MIN;
  return query->limit_kind == FEMU_RTDB_LIMIT_NONE && (query->end.present || (query->start.present && !everything));
}

/* `read`: the answer to a `GET`. False when memory ran out. */
static bool answer_read(rest_call_t *call, const femu_rtdb_tree_t *tree, const femu_rtdb_query_t *query,
                        const femu_rtdb_shallow_page_t *page, const char *etag) {
  femu_rtdb_format_t format = call->output.export_format ? FEMU_RTDB_FORMAT_EXPORT : FEMU_RTDB_FORMAT_PLAIN;
  const femu_rtdb_json_t *json;
  if (femu_rtdb_path_is_priority(&call->path)) {
    if (femu_rtdb_json_priority_at(tree, &call->path, call->arena, &json) != FEMU_RTDB_OK) return false;
    answer_json(call, json, etag);
    return true;
  }
  if (call->output.shallow) return answer_shallow(call, tree, page, etag);
  femu_rtdb_node_info_t info;
  bool has_children = femu_rtdb_tree_get(tree, &call->path, &info) && info.has_children;
  if (query != NULL && has_children) {
    femu_rtdb_query_result_t selected;
    if (femu_rtdb_query_run(query, tree, &call->path, &selected) != FEMU_RTDB_OK) return false;
    const femu_rtdb_json_t **values = NULL;
    bool ok = selection_values(call->arena, tree, &call->path, selected.keys, selected.count, format, &values);
    if (ok && query_is_ranged(query)) {
      if (selected.count == 0U) {
        answer_json(call, &k_empty_object, etag);
      } else {
        femu_rtdb_json_ordered_t ordered;
        ok = scala_members(call, selected.keys, values, selected.count, &ordered);
        if (ok) answer_ordered(call, &ordered, etag, false, 200U);
      }
    } else if (ok) {
      ok = selection_json(call->arena, selected.keys, values, selected.count, &json);
      if (ok) answer_json(call, json, etag);
    }
    femu_rtdb_query_result_destroy(&selected);
    return ok;
  }
  if (femu_rtdb_json_output(tree, &call->path, format, call->arena, &json) != FEMU_RTDB_OK) return false;
  answer_json(call, json, etag);
  return true;
}

bool femu_rtdb_sse_view(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, femu_rtdb_format_t format,
                        const femu_rtdb_query_t *query, femu_arena_t *arena, femu_rtdb_query_result_t *selected,
                        const femu_rtdb_json_t **out) {
  /* A subscription watches an actual node. The REST-only virtual priority path has no node here. */
  if (femu_rtdb_path_is_priority(path)) {
    *out = &k_null;
    return true;
  }
  if (tree == NULL) return false;
  femu_rtdb_node_info_t info;
  if (query == NULL || !femu_rtdb_tree_get(tree, path, &info) || !info.has_children) {
    return femu_rtdb_json_output(tree, path, format, arena, out) == FEMU_RTDB_OK;
  }
  if (femu_rtdb_query_run(query, tree, path, selected) != FEMU_RTDB_OK) return false;
  const femu_rtdb_json_t **values;
  return selection_values(arena, tree, path, selected->keys, selected->count, format, &values) &&
         selection_json(arena, selected->keys, values, selected->count, out);
}

bool femu_rtdb_sse_event(bool patch, femu_slice_t path, const femu_rtdb_json_t *value, femu_rtdb_text_t *out) {
  const char *start = patch ? "event: patch\ndata: {\"path\":" : "event: put\ndata: {\"path\":";
  static const char data[] = ",\"data\":";
  static const char end[] = "}\n\n";
  femu_rtdb_json_t quoted_path = {.kind = FEMU_RTDB_JSON_STRING, .text = path.ptr, .text_len = path.len};
  /* The compact JSON renderer escapes line breaks in strings, so this is a single SSE data line. */
  return femu_rtdb_text_append(out, (const uint8_t *)start, strlen(start)) &&
         femu_rtdb_json_render(&quoted_path, FEMU_RTDB_JSON_COMPACT, out) &&
         femu_rtdb_text_append(out, (const uint8_t *)data, sizeof(data) - 1U) &&
         femu_rtdb_json_render(value, FEMU_RTDB_JSON_COMPACT, out) &&
         femu_rtdb_text_append(out, (const uint8_t *)end, sizeof(end) - 1U);
}

static void answer_initial_stream(rest_call_t *call, const femu_rtdb_query_t *query) {
  femu_rtdb_response_t *response = call->response;
  const femu_rtdb_json_t *view;
  femu_rtdb_query_result_t selected = {0};
  femu_rtdb_format_t format = call->output.export_format ? FEMU_RTDB_FORMAT_EXPORT : FEMU_RTDB_FORMAT_PLAIN;
  bool priority = femu_rtdb_path_is_priority(&call->path);
  const femu_rtdb_tree_t *tree = priority ? NULL : namespace_tree(call->db, call->ns);
  bool ok = femu_rtdb_sse_view(tree, &call->path, format, query, call->arena, &selected, &view) &&
            femu_rtdb_sse_event(false, femu_slice_from_cstr("/"), view, &response->body);
  femu_rtdb_query_result_destroy(&selected); /* Member names borrow the selected keys until rendering completes. */
  if (!ok) {
    answer_out_of_memory(response);
    return;
  }
  bool anonymous = call->access == FEMU_RTDB_ACCESS_ANONYMOUS;
  if (response_within_limit(call) && call->observer != NULL && call->observer->prepare_stream != NULL && !priority &&
      (call->access == FEMU_RTDB_ACCESS_OWNER || anonymous)) {
    if (!call->observer->prepare_stream(call->observer->ctx, call->ns, &call->path, format, query, anonymous)) {
      answer_out_of_memory(response);
      return;
    }
  }
  response->status = 200U;
  response->stream = true;
  add_header(response, "Content-Type", "text/event-stream; charset=utf-8");
  add_header(response, "Cache-Control", "no-cache");
  add_header(response, "Access-Control-Allow-Origin", "*");
}

/* `not_modified`: the output's content type, an explicit zero length, the `ETag` when asked, and no body. */
static void answer_not_modified(rest_call_t *call, const char *etag) {
  femu_rtdb_response_t *response = call->response;
  reset_answer(response);
  if (!output_headers(call)) {
    answer_out_of_memory(response);
    return;
  }
  etag_headers(response, etag);
  add_header(response, "Content-Length", "0");
  response->status = 304U;
}

static void handle_get(rest_call_t *call, bool has_query, const femu_rtdb_query_t *query,
                       const femu_rtdb_shallow_page_t *page) {
  char current[FEMU_RTDB_HASH_CAP];
  const char *etag = NULL;
  femu_rtdb_tree_t *tree = namespace_tree(call->db, call->ns);
  bool ok = tree != NULL;
  if (ok && (call->has_if_none_match || call->want_etag)) {
    ok = femu_rtdb_etag_at(tree, &call->path, current) == FEMU_RTDB_OK;
    etag = current;
    if (ok && call->has_if_none_match && slice_is(call->condition_tag, current)) {
      answer_not_modified(call, call->want_etag ? current : NULL);
      return;
    }
  }
  if (!ok || !answer_read(call, tree, has_query ? query : NULL, page, etag)) answer_out_of_memory(call->response);
}

/* --- Writes --- */

/* `key_refusal`: the position of the first key a write refuses, or the parse text. */
static void answer_key_refusal(rest_call_t *call, const femu_rtdb_body_t *body) {
  if (body != NULL && body->has_refused_key) {
    char text[FEMU_RTDB_JSON_DIAG_BYTES];
    femu_rtdb_json_diag_t diag = {FEMU_RTDB_DIAG_KEY, body->refused_line, body->refused_column};
    answer_error(call->response, 400U, femu_rtdb_json_render_diag(diag, text));
    return;
  }
  answer_error(call->response, 400U, PARSE_ERROR);
}

/* `change_refusal` for a write the tree did not accept. */
static void answer_write_refusal(rest_call_t *call, femu_rtdb_err_t err, const femu_rtdb_body_t *body) {
  if (err == FEMU_RTDB_ERR_OOM) {
    answer_out_of_memory(call->response);
  } else if (err == FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE) {
    answer_error(call->response, 400U, "could not set priority on non-existent node");
  } else {
    answer_key_refusal(call, body);
  }
}

/* `precondition_failed`: the current value, with its `ETag` when `with_etag`. A conditional request is never silent,
 * so the body is always sent. */
static bool answer_precondition_failed(rest_call_t *call, const femu_rtdb_tree_t *tree, bool with_etag) {
  char tag[FEMU_RTDB_HASH_CAP];
  const femu_rtdb_json_t *json;
  if (with_etag && femu_rtdb_etag(tree, &call->path, tag) != FEMU_RTDB_OK) return false;
  if (femu_rtdb_json_output(tree, &call->path, FEMU_RTDB_FORMAT_PLAIN, call->arena, &json) != FEMU_RTDB_OK) return false;
  femu_rtdb_json_ordered_t ordered = {json, NULL, 0U};
  answer_ordered(call, &ordered, with_etag ? tag : NULL, true, 412U);
  return true;
}

/* `written`: the answer to a `PUT`: what was written, in the form it was written; a value with server values
 * answers what they resolved to. */
static bool answer_written(rest_call_t *call, const femu_rtdb_tree_t *tree, const femu_rtdb_json_t *value,
                           const femu_rtdb_tree_t *node, bool want_etag) {
  char tag[FEMU_RTDB_HASH_CAP];
  const femu_rtdb_json_t *json;
  femu_rtdb_path_t root;
  femu_rtdb_path_root(&root);
  if (femu_rtdb_path_is_priority(&call->path)) {
    json = value;
    if (value->kind != FEMU_RTDB_JSON_NUMBER && value->kind != FEMU_RTDB_JSON_STRING &&
        femu_rtdb_json_written_priority_at(tree, &call->path, call->arena, &json) != FEMU_RTDB_OK) {
      return false;
    }
    if (want_etag && femu_rtdb_etag_at(tree, &call->path, tag) != FEMU_RTDB_OK) return false;
    answer_json(call, json, want_etag ? tag : NULL);
    return true;
  }
  /* The node as written: an equal value stays stored in its own form, but the answer and its ETag are what was
   * written, as the official emulator's. */
  if (want_etag && femu_rtdb_etag(node, &root, tag) != FEMU_RTDB_OK) return false;
  json = &k_null;
  if (!call->output.silent && femu_rtdb_json_output(node, &root, FEMU_RTDB_FORMAT_EXPORT, call->arena, &json) != FEMU_RTDB_OK) {
    return false;
  }
  answer_json(call, json, want_etag ? tag : NULL);
  return true;
}

/* `put`: a `PUT`, or a `DELETE` (`body` NULL: a null). The comparison of a conditional write and the write happen
 * here in one step. */
static void handle_put(rest_call_t *call, const femu_rtdb_body_t *body) {
  const femu_rtdb_json_t *value = body != NULL ? body->json : &k_null;
  bool conditional = call->has_if_match || call->has_if_none_match;
  /* A conditional write answers with the value it compares, so it needs the read as well as the write, both checked
   * before the comparison (a body that does not parse is not judged as a write). */
  if (conditional) {
    write_verdict_t verdict = value != NULL ? may_write(call, &call->path, value) : WRITE_ALLOWED;
    if (verdict == WRITE_ALLOWED && !may_read(call, NULL, FEMU_RTDB_READ_CHECK)) verdict = WRITE_DENIED;
    if (refuse_write(call, verdict)) return;
  }
  femu_rtdb_tree_t *tree = namespace_tree(call->db, call->ns);
  if (tree == NULL) {
    answer_out_of_memory(call->response);
    return;
  }
  if (conditional) {
    char current[FEMU_RTDB_HASH_CAP];
    if (femu_rtdb_etag_at(tree, &call->path, current) != FEMU_RTDB_OK) {
      answer_out_of_memory(call->response);
      return;
    }
    bool same = slice_is(call->condition_tag, current);
    if (call->has_if_match ? !same : same) {
      /* A failed `if-match` answers the ETag; a failed `if-none-match` only when asked (X-Firebase-ETag). */
      if (!answer_precondition_failed(call, tree, call->has_if_match || call->want_etag)) answer_out_of_memory(call->response);
      return;
    }
  }
  if (value == NULL) {
    answer_error(call->response, 400U, PARSE_ERROR);
    return;
  }
  if (refuse_write(call, may_write(call, &call->path, value))) return;
  /* Only direct keys of an HTTP root PUT count the leading slash. Imports and URL keys retain the full limit. */
  if (femu_rtdb_path_is_root(&call->path) && value->kind == FEMU_RTDB_JSON_OBJECT) {
    for (size_t i = 0; i < value->count; ++i) {
      const femu_rtdb_member_t *member = &value->members[i];
      if (member->key_len != 0U && member->key[0] != '.' && !femu_rtdb_root_key_fits(member->key_len, call->db->options.core.limits.max_path_bytes)) {
        answer_error(call->response, 400U, PARSE_ERROR);
        return;
      }
    }
  }
  femu_rtdb_tree_t written;
  if (!femu_rtdb_tree_init(&written, &call->db->options.core.limits)) {
    answer_out_of_memory(call->response);
    return;
  }
  femu_rtdb_sv_context_t context = {call->now_ms};
  bool observed = call->db->sockets != NULL || (call->observer && (call->observer->committed_set || call->observer->admit));
  femu_rtdb_tree_t before;
  if (observed) femu_rtdb_tree_save_scope(tree, &before);
  femu_rtdb_err_t err = femu_rtdb_tree_set(observed ? &before : tree, &call->path, value, context, &written);
  if (observed) {
    if (err == FEMU_RTDB_OK) {
      if (!admit_write(call, &call->path, &before, tree)) {
        femu_rtdb_tree_destroy(&written);
        return;
      }
      ws_notify(call, &call->path, NULL, 1U, &before, tree);
      if (call->observer && call->observer->committed_set) {
        call->observer->committed_set(call->observer->ctx, call->ns, &call->path, &before, tree, false);
      }
    }
    femu_rtdb_tree_destroy(&before);
  }
  if (err != FEMU_RTDB_OK) {
    answer_write_refusal(call, err, body);
  } else if (!answer_written(call, tree, value, &written, call->want_etag || (!call->has_if_match && call->has_if_none_match))) {
    /* The write is made; only its echo could not be built. */
    answer_out_of_memory(call->response);
  }
  femu_rtdb_tree_destroy(&written);
}

/* `post`: a push. The id is drawn before the checks, as the reference draws it. */
static void handle_post(rest_call_t *call, const femu_rtdb_body_t *body) {
  static const uint8_t k_name[] = "name";
  const femu_rtdb_limits_t *limits = &call->db->options.core.limits;
  if (body->json == NULL) {
    answer_error(call->response, 400U, PARSE_ERROR);
    return;
  }
  char id[FEMU_RTDB_PUSH_ID_LEN];
  femu_rtdb_push_id_next(&call->db->push_ids, call->now_ms < 0 ? 0U : (uint64_t)call->now_ms, id);
  /* The push child is longer than the parsed path: a body the official emulator finds too long there is refused as
   * data before the rules, a branch that a repeated key replaces included. */
  if (!femu_rtdb_body_push_fits(body->json, &call->path, FEMU_RTDB_PUSH_ID_LEN, limits) ||
      (body->measured != NULL && !femu_rtdb_body_push_fits(body->measured, &call->path, FEMU_RTDB_PUSH_ID_LEN, limits))) {
    answer_error(call->response, 400U, PARSE_ERROR);
    return;
  }
  femu_rtdb_path_t pushed;
  bool has_child_path =
      femu_rtdb_path_child(&call->path, (const uint8_t *)id, FEMU_RTDB_PUSH_ID_LEN, &pushed) == FEMU_RTDB_OK;
  if (!has_child_path) {
    /* The push child is past what a path holds: the tree refuses it below. */
    pushed = call->path;
  }
  if (refuse_write(call, may_write(call, &pushed, body->json))) return;
  femu_rtdb_tree_t *tree = namespace_tree(call->db, call->ns);
  if (tree == NULL) {
    answer_out_of_memory(call->response);
    return;
  }
  femu_rtdb_sv_context_t context = {call->now_ms};
  bool observed = has_child_path && (call->db->sockets != NULL || (call->observer && (call->observer->committed_set || call->observer->admit)));
  femu_rtdb_tree_t before;
  if (observed) femu_rtdb_tree_save_scope(tree, &before);
  femu_rtdb_err_t err =
      femu_rtdb_tree_set_child(observed ? &before : tree, &call->path, (const uint8_t *)id, FEMU_RTDB_PUSH_ID_LEN, body->json, context, NULL);
  if (observed) {
    if (err == FEMU_RTDB_OK) {
      if (!admit_write(call, &pushed, &before, tree)) {
        return;
      }
      ws_notify(call, &pushed, NULL, 1U, &before, tree);
      if (call->observer && call->observer->committed_set) {
        call->observer->committed_set(call->observer->ctx, call->ns, &pushed, &before, tree, true);
      }
    }
    femu_rtdb_tree_destroy(&before);
  }
  if (err != FEMU_RTDB_OK) {
    answer_write_refusal(call, err, NULL);
    return;
  }
  femu_rtdb_json_t text, object;
  femu_rtdb_member_t member = {k_name, sizeof(k_name) - 1U, &text};
  memset(&text, 0, sizeof(text));
  memset(&object, 0, sizeof(object));
  text.kind = FEMU_RTDB_JSON_STRING;
  text.text = (const uint8_t *)id;
  text.text_len = FEMU_RTDB_PUSH_ID_LEN;
  object.kind = FEMU_RTDB_JSON_OBJECT;
  object.members = &member;
  object.count = 1U;
  /* Asked for, the ETag is the new child's. */
  char tag[FEMU_RTDB_HASH_CAP];
  if (call->want_etag) {
    if (!has_child_path || femu_rtdb_etag(tree, &pushed, tag) != FEMU_RTDB_OK) {
      answer_out_of_memory(call->response);
      return;
    }
  }
  answer_json(call, &object, call->want_etag ? tag : NULL);
}

/* The answer to a request whose parse or update does not fit the request's memory: refused as too large. */
static void answer_too_large(femu_rtdb_response_t *response) {
  femu_rtdb_refusal_t refusal = {413U, true, femu_slice_from_cstr("Request body too large.")};
  answer_refusal(response, &refusal);
}

static void answer_patch_error(rest_call_t *call, femu_rtdb_err_t err) {
  call->patch_error = err;
  if (err == FEMU_RTDB_ERR_OOM) {
    answer_out_of_memory(call->response);
  } else if (err == FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE) {
    answer_error(call->response, 400U, "could not set priority on non-existent node");
  } else {
    answer_error(call->response, 400U, PATCH_ERROR);
  }
}

static void ws_commit_patch(rest_call_t *call, const femu_rtdb_path_t *paths, size_t count,
                            const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after) {
  ws_notify(call, &call->path, paths, count, before, after);
  if (call->observer && call->observer->committed_patch) {
    call->observer->committed_patch(call->observer->ctx, call->ns, &call->path, paths, count, before, after);
  }
}

/* `patch`: a multi-path update at the request's path. The response resolves server values against the original
 * tree, and each loaded rule sees all the proposed changes together. */
static void handle_patch(rest_call_t *call, const femu_rtdb_body_t *body) {
  const femu_rtdb_limits_t *limits = &call->db->options.core.limits;
  femu_rtdb_patch_entry_t *entries = NULL;
  size_t count = 0U;
  switch (femu_rtdb_patch_entries(body->json, body->order, body->order_count, limits, call->arena, &entries, &count)) {
    case FEMU_RTDB_PATCH_OK: break;
    case FEMU_RTDB_PATCH_REFUSED: answer_error(call->response, 400U, PATCH_ERROR); return;
    case FEMU_RTDB_PATCH_OOM: answer_too_large(call->response); return;
  }
  call->patch_entries = entries;
  bool bypass = bypasses(call);
  const femu_rtdb_rules_t *rules = bypass ? NULL : femu_rtdb_rules_store_get(call->db->loaded, call->ns, NULL);
  femu_rtdb_tree_t *tree = NULL;
  if (rules == NULL) {
    /* Default access is decided before joined path checks, as it was before Rules evaluation was available. */
    if (!bypass && !rules_mode_allows(call)) {
      answer_error(call->response, 401U, "Permission denied");
      return;
    }
    tree = namespace_tree(call->db, call->ns);
    if (tree == NULL) {
      answer_out_of_memory(call->response);
      return;
    }
  }
  femu_rtdb_path_t *paths = (femu_rtdb_path_t *)femu_arena_calloc(call->arena, count + 1U, sizeof(*paths));
  const femu_rtdb_path_t **joined = (const femu_rtdb_path_t **)femu_arena_calloc(call->arena, count + 1U, sizeof(*joined));
  const femu_rtdb_json_t **values = (const femu_rtdb_json_t **)femu_arena_calloc(call->arena, count + 1U, sizeof(*values));
  if (paths == NULL || joined == NULL || values == NULL) {
    answer_too_large(call->response);
    return;
  }
  for (size_t i = 0U; i < count; i++) {
    /* The whole path is parsed again: `.info` and `.priority` placement and the limits hold for it. */
    if (femu_rtdb_path_join_parse(&call->path, entries[i].key.ptr, entries[i].key.len, limits, &paths[i]) != FEMU_RTDB_OK) {
      answer_error(call->response, 400U, PATCH_ERROR);
      return;
    }
    joined[i] = &paths[i];
    values[i] = entries[i].value;
  }
  const femu_rtdb_tree_t *before = tree;
  femu_rtdb_tree_t empty;
  femu_rtdb_tree_t trial;
  femu_rtdb_sv_context_t context = {call->now_ms};
  if (rules != NULL) {
    before = femu_rtdb_db_tree(call->db, call->ns);
    if (before == NULL) {
      if (!femu_rtdb_tree_init(&empty, limits)) {
        answer_out_of_memory(call->response);
        return;
      }
      before = &empty;
    }
    femu_rtdb_tree_save_scope(before, &trial);
    femu_rtdb_err_t err = femu_rtdb_tree_update_parsed(&trial, joined, values, count, context);
    if (err != FEMU_RTDB_OK) {
      femu_rtdb_tree_destroy(&trial);
      if (before == &empty) femu_rtdb_tree_destroy(&empty);
      answer_patch_error(call, err);
      return;
    }
    femu_rtdb_requester_t who = requester_of(call);
    if (count != 0U && !femu_rtdb_rules_can_write(rules, before, &trial, paths, count, &who)) {
      femu_rtdb_tree_destroy(&trial);
      if (before == &empty) femu_rtdb_tree_destroy(&empty);
      answer_error(call->response, 401U, "Permission denied");
      return;
    }
  }
  femu_rtdb_json_ordered_t echo = {0};
  bool echo_ready =
      call->output.silent || femu_rtdb_patch_echo(before, &call->path, entries, joined, count, call->now_ms, call->arena, &echo);
  if (before == &empty) femu_rtdb_tree_destroy(&empty);
  if (!echo_ready) {
    if (rules != NULL) femu_rtdb_tree_destroy(&trial);
    answer_too_large(call->response);
    return;
  }
  bool observed = count != 0U && (call->db->sockets != NULL || (call->observer && (call->observer->committed_patch || call->observer->admit)));
  femu_rtdb_tree_t original;
  if (rules == NULL) {
    if (observed) femu_rtdb_tree_save_scope(tree, &original);
    femu_rtdb_err_t err = femu_rtdb_tree_update_parsed(observed ? &original : tree, joined, values, count, context);
    if (observed) {
      if (err == FEMU_RTDB_OK) {
        if (!admit_write(call, &call->path, &original, tree)) return;
        ws_commit_patch(call, paths, count, &original, tree);
      }
      femu_rtdb_tree_destroy(&original);
    }
    if (err != FEMU_RTDB_OK) {
      answer_patch_error(call, err);
      return;
    }
    if (count == 0U) observe_read_permissions(call);
  }
  if (call->output.silent) {
    answer_json(call, &k_null, NULL);
  } else {
    answer_ordered(call, &echo, NULL, false, 200U);
  }
  if (rules != NULL) {
    /* Publish the authorized trial only if the response can be sent. The outer handler reports an oversized response. */
    if ((call->response->status == 200U || call->response->status == 204U) && response_within_limit(call)) {
      tree = namespace_tree(call->db, call->ns);
      if (tree != NULL && count != 0U) {
        if (observed) {
          if (!admit_write(call, &call->path, &trial, tree)) return;
          ws_commit_patch(call, paths, count, &trial, tree);
          femu_rtdb_tree_destroy(&trial);
        } else femu_rtdb_tree_restore_scope(tree, &trial);
        return;
      }
      if (tree == NULL) answer_out_of_memory(call->response);
      else observe_read_permissions(call);
    }
    femu_rtdb_tree_destroy(&trial);
  }
}

/* The body of a write (`body`): false when the answer is already made. */
static bool read_body(rest_call_t *call, femu_rtdb_body_method_t method, femu_rtdb_body_t *body) {
  switch (femu_rtdb_body_read(call->request->body.ptr, call->request->body.len, method,
                              call->db->options.core.production_shapes, call->arena, body)) {
    case FEMU_RTDB_BODY_OK: return true;
    case FEMU_RTDB_BODY_EMPTY: answer_error(call->response, 400U, "No data supplied."); return false;
    case FEMU_RTDB_BODY_NOT_UTF8:
      answer_error(call->response, 400U, method == FEMU_RTDB_BODY_PATCH ? PATCH_ERROR : PARSE_ERROR);
      return false;
    case FEMU_RTDB_BODY_OOM: break;
  }
  /* A body whose parse does not fit the request's memory is refused as too large. */
  answer_too_large(call->response);
  return false;
}

/* --- The rules route and the inspection route --- */

static femu_slice_t default_rules(const rest_call_t *call) {
  bool allow_all = call->db->options.rules == FEMU_RTDB_RULES_ALLOW_ALL;
  const char *fallback = allow_all ? "{\n    \"rules\": {\n        \".read\": true,\n        \".write\": true\n    }\n}"
                                     : "{\n    \"rules\": {\n        \".read\": false,\n        \".write\": false\n    }\n}";
  return femu_slice_from_cstr(fallback);
}

/* `settings`: `/.settings/rules.json`, for an administrator: a read answers the rules text of the namespace (what was
 * loaded, else the default of the rules mode), a `PUT` loads its body as the namespace's rules. */
static void handle_settings(rest_call_t *call, femu_slice_t raw_path, femu_slice_t method) {
  bool allow_all = call->db->options.rules == FEMU_RTDB_RULES_ALLOW_ALL;
  size_t start = 0U, end = raw_path.len;
  while (start < end && raw_path.ptr[start] == (uint8_t)'/') start++;
  while (end > start && raw_path.ptr[end - 1U] == (uint8_t)'/') end--;
  if (!femu_rtdb_access_administers((uint32_t)call->access, allow_all) ||
      !slice_is(femu_slice_from_bytes(raw_path.ptr + start, end - start), ".settings/rules.json")) {
    answer_error(call->response, 403U, "Permission denied.");
    return;
  }
  if (slice_is(method, "GET")) {
    femu_slice_t text = default_rules(call);
    (void)femu_rtdb_rules_store_get(call->db->loaded, call->ns, &text);
    reset_answer(call->response);
    call->response->status = 200U;
    json_headers(call->response);
    if (!femu_rtdb_text_append(&call->response->body, text.ptr, text.len)) answer_out_of_memory(call->response);
    return;
  }
  if (slice_is(method, "PUT")) {
    static const char k_ok[] = "{\"status\":\"ok\"}";
    char *detail = NULL;
    size_t detail_len = 0U;
    switch (femu_rtdb_rules_store_set(call->db->loaded, call->ns, call->request->body.ptr, call->request->body.len,
                                      &detail, &detail_len)) {
      case FEMU_RTDB_RULES_SET_OK:
        observe_read_permissions(call);
        reset_answer(call->response);
        call->response->status = 200U;
        json_headers(call->response);
        if (!femu_rtdb_text_append(&call->response->body, (const uint8_t *)k_ok, sizeof(k_ok) - 1U)) {
          answer_out_of_memory(call->response);
        }
        break;
      case FEMU_RTDB_RULES_SET_REFUSED: {
        femu_rtdb_refusal_t refusal = {400U, false, femu_slice_from_bytes((const uint8_t *)detail, detail_len)};
        answer_refusal(call->response, &refusal);
        break;
      }
      case FEMU_RTDB_RULES_SET_OOM:
        answer_out_of_memory(call->response);
        break;
    }
    free(detail);
    return;
  }
  answer_error(call->response, 405U, "Unsupported request type");
}

#include "femu_rtdb_coverage_viewer.h"

static bool coverage_append_bounded(femu_rtdb_text_t *out, const uint8_t *src, size_t len, size_t max_bytes,
                                    bool *too_large) {
  if (max_bytes > 0U && (len > max_bytes || out->len > max_bytes - len)) {
    *too_large = true;
    return false;
  }
  return femu_rtdb_text_append(out, src, len);
}

static bool coverage_html(const femu_rtdb_text_t *report, size_t max_bytes, femu_rtdb_text_t *out, bool *too_large) {
  if (!coverage_append_bounded(out, (const uint8_t *)coverage_before, sizeof(coverage_before) - 1U, max_bytes,
                               too_large)) {
    return false;
  }
  const uint8_t *p = report->bytes;
  size_t start = 0;
  for (size_t i = 0; i < report->len; i++) {
    const char *escape;
    size_t width = 1;
    if (p[i] == '<') escape = "\\u003c";
    else if (p[i] == '&') escape = "\\u0026";
    else if (report->len - i >= 3U && p[i] == 0xe2 && p[i+1] == 0x80 && (p[i+2] == 0xa8 || p[i+2] == 0xa9)) {
      escape = p[i+2] == 0xa8 ? "\\u2028" : "\\u2029";
      width = 3;
    } else continue;
    if (!coverage_append_bounded(out, p + start, i - start, max_bytes, too_large) ||
        !coverage_append_bounded(out, (const uint8_t *)escape, 6U, max_bytes, too_large)) return false;
    start = i + width;
    i = start - 1U;
  }
  return coverage_append_bounded(out, p + start, report->len - start, max_bytes, too_large) &&
         coverage_append_bounded(out, (const uint8_t *)coverage_after, sizeof(coverage_after) - 1U, max_bytes,
                                 too_large);
}

static bool coverage_json_string(const femu_rtdb_text_t *report, size_t max_bytes, femu_rtdb_text_t *out,
                                 bool *too_large) {
  static const char hex[] = "0123456789abcdef";
  if (!coverage_append_bounded(out, (const uint8_t *)"\"", 1U, max_bytes, too_large)) return false;
  const uint8_t *p = report->bytes;
  size_t run = 0U;
  for (size_t i = 0U; i < report->len; i++) {
    uint8_t b = p[i];
    if (b >= 0x20U && b != (uint8_t)'"' && b != (uint8_t)'\\') continue;
    if (i > run && !coverage_append_bounded(out, p + run, i - run, max_bytes, too_large)) return false;
    char esc[6];
    size_t elen = 2U;
    esc[0] = '\\';
    if (b == (uint8_t)'"') esc[1] = '"';
    else if (b == (uint8_t)'\\') esc[1] = '\\';
    else if (b == (uint8_t)'\b') esc[1] = 'b';
    else if (b == (uint8_t)'\f') esc[1] = 'f';
    else if (b == (uint8_t)'\n') esc[1] = 'n';
    else if (b == (uint8_t)'\r') esc[1] = 'r';
    else if (b == (uint8_t)'\t') esc[1] = 't';
    else {
      esc[1] = 'u'; esc[2] = '0'; esc[3] = '0';
      esc[4] = hex[(b >> 4U) & 0x0fU]; esc[5] = hex[b & 0x0fU];
      elen = 6U;
    }
    if (!coverage_append_bounded(out, (const uint8_t *)esc, elen, max_bytes, too_large)) return false;
    run = i + 1U;
  }
  if (report->len > run && !coverage_append_bounded(out, p + run, report->len - run, max_bytes, too_large)) {
    return false;
  }
  return coverage_append_bounded(out, (const uint8_t *)"\"", 1U, max_bytes, too_large);
}

static void answer_coverage(rest_call_t *call, bool html) {
  femu_slice_t text = default_rules(call);
  const femu_rtdb_rules_t *rules = femu_rtdb_rules_store_get(call->db->loaded, call->ns, &text);
  femu_rtdb_rules_t *fallback = rules ? NULL : femu_rtdb_rules_load(text.ptr, text.len);
  size_t max_bytes = call->db->options.response_max_bytes;
  femu_rtdb_text_t report = {0};
  bool too_large = false;
  bool ok = femu_rtdb_coverage_report(rules ? rules : fallback, text, rules != NULL, max_bytes, &report, &too_large);
  femu_rtdb_rules_free(fallback);
  femu_rtdb_response_t *response = call->response;
  reset_answer(response);
  response->status = 200U;
  if (html) {
    add_header(response, "Content-Type", "text/html; charset=UTF-8");
    ok = ok && coverage_html(&report, max_bytes, &response->body, &too_large);
  } else {
    json_headers(response);
    ok = ok && coverage_json_string(&report, max_bytes, &response->body, &too_large);
  }
  femu_rtdb_text_free(&report);
  if (!ok) {
    if (too_large) answer_error(response, 500U, "The answer is larger than this server sends");
    else answer_out_of_memory(response);
  }
}

/* `inspect`: `databases.json` lists every namespace a request reached, the one asked about included. */
static void handle_inspect(rest_call_t *call, femu_slice_t name, femu_slice_t method) {
  if (!slice_is(method, "GET")) {
    answer_error(call->response, 405U, "Unsupported request type");
    return;
  }
  bool coverage = slice_is(name, "coverage.json") || slice_is(name, "coverage");
  if (!coverage && !slice_is(name, "databases.json")) {
    answer_error(call->response, 404U, "404 Not Found");
    return;
  }
  if (call->db->options.inspect_needs_owner && call->access != FEMU_RTDB_ACCESS_OWNER) {
    answer_error(call->response, 401U, "Permission denied");
    return;
  }
  if (namespace_tree(call->db, call->ns) == NULL) {
    answer_out_of_memory(call->response);
    return;
  }
  if (coverage) {
    answer_coverage(call, slice_is(name, "coverage"));
    return;
  }
  size_t count = call->db->namespace_count;
  femu_rtdb_json_t *array = (femu_rtdb_json_t *)femu_arena_calloc(call->arena, 1U, sizeof(*array));
  const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)femu_arena_alloc(call->arena, count * sizeof(*items));
  femu_rtdb_json_t *nodes = (femu_rtdb_json_t *)femu_arena_calloc(call->arena, count * 2U, sizeof(*nodes));
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)femu_arena_alloc(call->arena, count * sizeof(*members));
  if (array == NULL || items == NULL || nodes == NULL || members == NULL) {
    answer_out_of_memory(call->response);
    return;
  }
  for (size_t i = 0U; i < count; i++) {
    femu_rtdb_json_t *text = &nodes[2U * i], *object = &nodes[2U * i + 1U];
    text->kind = FEMU_RTDB_JSON_STRING;
    text->text = call->db->namespaces[i]->name;
    text->text_len = call->db->namespaces[i]->name_len;
    members[i].key = (const uint8_t *)"name";
    members[i].key_len = 4U;
    members[i].value = text;
    object->kind = FEMU_RTDB_JSON_OBJECT;
    object->members = &members[i];
    object->count = 1U;
    items[i] = object;
  }
  array->kind = FEMU_RTDB_JSON_ARRAY;
  array->items = items;
  array->count = count;
  reset_answer(call->response);
  call->response->status = 200U;
  json_headers(call->response);
  if (!femu_rtdb_json_render(array, FEMU_RTDB_JSON_COMPACT, &call->response->body)) answer_out_of_memory(call->response);
}

/* --- One request --- */

/* `condition`: the conditional header of a request, refused on the methods the official emulator refuses it on. */
static bool read_condition(rest_call_t *call, femu_slice_t method, femu_rtdb_refusal_t *refusal) {
  femu_slice_t if_match, if_none_match;
  bool has_match = request_header(call->request, "if-match", &if_match);
  bool has_none = request_header(call->request, "if-none-match", &if_none_match);
  if (has_match && (slice_is(method, "GET") || slice_is(method, "PATCH") || slice_is(method, "POST"))) {
    refusal->status = 400U;
    refusal->plain = false;
    refusal->message = femu_slice_from_cstr("The 'if-match' header is not supported with GET, PATCH or POST requests");
    return false;
  }
  if (has_none && (slice_is(method, "DELETE") || slice_is(method, "PATCH") || slice_is(method, "POST"))) {
    refusal->status = 400U;
    refusal->plain = false;
    refusal->message =
        femu_slice_from_cstr("The 'if-none-match' header is not supported with PUT, POST, PATCH or DELETE requests");
    return false;
  }
  call->has_if_match = has_match;
  call->has_if_none_match = !has_match && has_none;
  call->condition_tag = has_match ? if_match : if_none_match;
  return true;
}

/* `check_index`: a query ordered by a child or by value needs its index declared. */
static bool check_index(rest_call_t *call, const femu_rtdb_query_t *query, femu_rtdb_refusal_t *refusal) {
  char spec[FEMU_RTDB_MAX_PATH_BYTES + 8U], shown[FEMU_RTDB_PATH_CAP_BYTES + 8U], text[sizeof(spec) + sizeof(shown) + 96U];
  if (!femu_rtdb_required_index(query, spec, sizeof(spec))) return true;
  /* Loaded rules declare the indexes; without them, what tests declared directly. */
  const femu_rtdb_rules_t *rules = femu_rtdb_rules_store_get(call->db->loaded, call->ns, NULL);
  if (rules != NULL) {
    size_t count = 0U, spec_len = strlen(spec);
    const femu_rtdb_rules_name_t *names = femu_rtdb_rules_index_on(rules, &call->path, &count);
    for (size_t i = 0U; i < count; i++) {
      if (names[i].len == spec_len && (spec_len == 0U || memcmp(names[i].text, spec, spec_len) == 0)) return true;
    }
  } else if (index_declared(call->db, call->ns, &call->path, spec)) {
    return true;
  }
  size_t shown_len = femu_rtdb_path_format(&call->path, shown, sizeof(shown));
  int n = snprintf(text, sizeof(text), "Index not defined, add \".indexOn\": \"%s\", for path \"%.*s\", to the rules", spec,
                   (int)shown_len, shown);
  uint8_t *copy = n > 0 ? (uint8_t *)femu_arena_alloc(call->arena, (size_t)n + 1U) : NULL;
  refusal->status = 0U;
  refusal->plain = false;
  if (copy == NULL) return false;
  memcpy(copy, text, (size_t)n);
  refusal->status = 400U;
  refusal->message = femu_slice_from_bytes(copy, (size_t)n);
  return false;
}

/* `dispatch`: one request's path through the checks, in the official emulator's order. */
static void dispatch(rest_call_t *call) {
  const femu_rtdb_request_t *request = call->request;
  femu_rtdb_db_t *db = call->db;
  const femu_rtdb_rest_options_t *options = &db->options;
  femu_rtdb_refusal_t refusal = {0U, false, {NULL, 0U}};
  size_t authorization_count = 0U;
  for (size_t i = 0U; i < request->header_count; i++) {
    if (header_is(request->headers[i].name, "authorization")) authorization_count++;
  }
  if (!femu_rtdb_check_ambiguity(request->target, authorization_count, call->arena, &refusal)) {
    answer_refusal(call->response, &refusal);
    return;
  }
  /* The method, `X-HTTP-Method-Override` first, in upper case. */
  femu_slice_t raw_method = request->method, host, value, authorization;
  (void)request_header(request, "x-http-method-override", &raw_method);
  uint8_t *upper = (uint8_t *)femu_arena_alloc(call->arena, raw_method.len + 1U);
  femu_rtdb_params_t *params = (femu_rtdb_params_t *)femu_arena_alloc(call->arena, sizeof(*params));
  femu_slice_t raw_path;
  if (upper == NULL || params == NULL) {
    answer_out_of_memory(call->response);
    return;
  }
  for (size_t i = 0U; i < raw_method.len; i++) {
    uint8_t b = raw_method.ptr[i];
    upper[i] = (b >= (uint8_t)'a' && b <= (uint8_t)'z') ? (uint8_t)(b - 32U) : b;
  }
  femu_slice_t method = femu_slice_from_bytes(upper, raw_method.len);
  if (!femu_rtdb_split_target(request->target, call->arena, &raw_path, params)) {
    answer_out_of_memory(call->response);
    return;
  }
  uint8_t *ns = (uint8_t *)femu_arena_alloc(call->arena, FEMU_RTDB_NAMESPACE_MAX_BYTES);
  size_t ns_len = 0U;
  if (ns == NULL) {
    answer_out_of_memory(call->response);
    return;
  }
  bool has_ns = femu_rtdb_param(params, "ns", &value);
  bool has_host = request_header(request, "host", &host);
  if (!femu_rtdb_namespace_route(has_ns, value, has_host, host, femu_slice_from_cstr(options->default_namespace), ns,
                                 FEMU_RTDB_NAMESPACE_MAX_BYTES, &ns_len)) {
    answer_error(call->response, 403U, "Invalid Firebase database name");
    return;
  }
  call->ns = femu_slice_from_bytes(ns, ns_len);
  if (slice_is(method, "OPTIONS")) {
    reset_answer(call->response);
    call->response->status = 200U;
    add_header(call->response, "Allow", ALLOWED_METHODS);
    add_header(call->response, "Access-Control-Allow-Methods", ALLOWED_METHODS);
    add_header(call->response, "Access-Control-Allow-Origin", "*");
    return;
  }
  bool is_get = slice_is(method, "GET"), is_put = slice_is(method, "PUT"), is_post = slice_is(method, "POST");
  bool is_patch = slice_is(method, "PATCH"), is_delete = slice_is(method, "DELETE");
  if (!is_get && !is_put && !is_post && !is_patch && !is_delete) {
    answer_error(call->response, 405U, "Unsupported request type");
    return;
  }
  bool writing = !is_get;
  femu_slice_t accept;
  bool has_accept = request_header(request, "accept", &accept);
  bool streaming = has_accept && slice_contains(accept, "text/event-stream", false);
  /* The G10 answers cover a data read that is no event stream in any spelling of the media type (`streaming` itself
   * keeps its case-sensitive reading). */
  bool event_stream_any_case = has_accept && slice_contains(accept, "text/event-stream", true);
  femu_rtdb_location_t *location = (femu_rtdb_location_t *)femu_arena_alloc(call->arena, sizeof(*location));
  if (location == NULL) {
    answer_out_of_memory(call->response);
    return;
  }
  bool data_read = false;
  if (!writing && !event_stream_any_case) {
    femu_rtdb_refusal_t ignored = {0U, false, {NULL, 0U}};
    data_read = femu_rtdb_location(raw_path, false, &options->core.limits, call->arena, location, &ignored) &&
                location->kind == FEMU_RTDB_LOCATION_DATA;
  }
  if (!request_access(call, params, streaming, data_read, &refusal) ||
      !femu_rtdb_location(raw_path, writing, &options->core.limits, call->arena, location, &refusal)) {
    answer_refusal(call->response, &refusal);
    return;
  }
  if (location->kind == FEMU_RTDB_LOCATION_SETTINGS) {
    handle_settings(call, raw_path, method);
    return;
  }
  if (location->kind == FEMU_RTDB_LOCATION_INSPECT) {
    handle_inspect(call, location->inspect, method);
    return;
  }
  call->path = location->path;
  bool has_authorization = request_header(request, "authorization", &authorization);
  if ((writing && !femu_rtdb_check_write_size_limit(params, options->core.production_shapes, &refusal)) ||
      !femu_rtdb_check_disable_triggers(params, writing, has_authorization, authorization, &refusal) ||
      !read_condition(call, method, &refusal) || !femu_rtdb_output(params, writing, &call->output, &refusal)) {
    answer_refusal(call->response, &refusal);
    return;
  }
  /* The reference writes any callback text into the script it answers; this server answers only a name that can
   * run nothing else. */
  if (call->output.has_callback && !femu_rtdb_callback_is_safe(call->output.callback.ptr, call->output.callback.len)) {
    answer_error(call->response, 400U, "callback must be a JavaScript identifier path (letters, digits, _, $ and .)");
    return;
  }
  bool conditional = call->has_if_match || call->has_if_none_match;
  bool has_query = femu_rtdb_has_query(params);
  bool read_shape = !writing && (call->output.shallow || has_query);
  /* A silent PUT with if-none-match is answered (204, or 412 with the value); a silent read or if-match write is
   * refused, as by the official emulator. */
  bool silent_refused = call->output.silent && !(is_put && call->has_if_none_match);
  if (conditional && (silent_refused || read_shape)) {
    answer_error(call->response, 400U,
                 "Mixing 'shallow', querying parameters or 'print=silent' and if-match or if-none-match requests is not "
                 "supported");
    return;
  }
  if (writing && has_query) {
    answer_error(call->response, 400U, "Querying related parameters not supported on this request type");
    return;
  }
  femu_rtdb_shallow_page_t page;
  femu_rtdb_query_t *query = (femu_rtdb_query_t *)femu_arena_alloc(call->arena, sizeof(*query));
  memset(&page, 0, sizeof(page));
  if (query == NULL) {
    answer_out_of_memory(call->response);
    return;
  }
  has_query = false;
  if (!writing && call->output.shallow) {
    if (!femu_rtdb_shallow_page(params, &page, &refusal)) {
      answer_refusal(call->response, &refusal);
      return;
    }
  } else if (!writing) {
    /* A conditional read is refused with a query above and ignores `timeout`. */
    if (!femu_rtdb_request_query(params, !conditional, !options->core.production_shapes, call->arena, &has_query, query,
                                 &refusal)) {
      answer_refusal(call->response, &refusal);
      return;
    }
  }
  /* An event stream whose query only orders loads all the data, and the official emulator follows it as a plain
   * stream: judged without the query, needing no index. */
  if (has_query && streaming && !query->start.present && !query->end.present && query->limit_kind == FEMU_RTDB_LIMIT_NONE) {
    has_query = false;
  }
  /* The rules come before the index (the official emulator's order). */
  femu_rtdb_read_kind_t kind =
      streaming ? FEMU_RTDB_READ_STREAM : call->output.shallow ? FEMU_RTDB_READ_CHECK : FEMU_RTDB_READ_GET;
  if (!writing && !may_read(call, has_query ? query : NULL, kind)) {
    refuse_read(&refusal, streaming);
    answer_refusal(call->response, &refusal);
    return;
  }
  if (has_query && !check_index(call, query, &refusal)) {
    answer_refusal(call->response, &refusal);
    return;
  }
  call->want_etag = request_header(request, "x-firebase-etag", &value) && header_is(value, "true");
  if (is_get && streaming) {
    answer_initial_stream(call, has_query ? query : NULL);
    return;
  }
  femu_rtdb_body_t body;
  if (is_get) {
    handle_get(call, has_query, query, &page);
  } else if (is_put) {
    if (read_body(call, FEMU_RTDB_BODY_PUT, &body)) handle_put(call, &body);
  } else if (is_delete) {
    handle_put(call, NULL);
  } else if (is_post) {
    /* The official emulator refuses a push below `.priority` before it validates the body (even an empty one) or
     * reads the rules, and so does production (RTDB-PRIORITY-20261207-01, rows `pp-*`). */
    if (femu_rtdb_path_is_priority(&call->path)) {
      answer_error(call->response, 400U, "Invalid path");
    } else if (read_body(call, FEMU_RTDB_BODY_POST, &body)) {
      handle_post(call, &body);
    }
  } else if (read_body(call, FEMU_RTDB_BODY_PATCH, &body)) {
    handle_patch(call, &body);
  }
}

void femu_rtdb_rest_handle_observed(femu_rtdb_db_t *db, const femu_rtdb_request_t *request, int64_t now_ms, bool remote,
                                    const femu_rtdb_rest_observer_t *observer, femu_rtdb_response_t *response) {
  femu_arena_t arena;
  rest_call_t call;
  reset_answer(response);
  if (!step_ok() || !femu_arena_init_bounded(&arena, 0U, db->options.arena_max_bytes)) {
    answer_out_of_memory(response);
    return;
  }
  memset(&call, 0, sizeof(call));
  call.db = db;
  call.request = request;
  call.response = response;
  call.observer = observer;
  call.arena = &arena;
  db->last_now_ms = now_ms;
  call.now_ms = now_ms;
  size_t path_len = 0U;
  while (path_len < request->target.len && request->target.ptr[path_len] != (uint8_t)'?') path_len++;
  if (remote && femu_rtdb_names_settings(femu_slice_from_bytes(request->target.ptr, path_len), &arena)) {
    /* The rules route answers loopback peers only. */
    answer_error(response, 403U, REMOTE_REFUSAL);
  } else if (!femu_rtdb_escapes_well_formed(request->target.ptr, request->target.len)) {
    answer_malformed_escape(response, request->target, db->options.core.production_shapes);
  } else {
    dispatch(&call);
  }
  if (!response_within_limit(&call)) {
    answer_error(response, 500U, "The answer is larger than this server sends");
  }
  femu_arena_destroy(&arena);
}


void femu_rtdb_rest_handle(femu_rtdb_db_t *db, const femu_rtdb_request_t *request, int64_t now_ms, bool remote,
                           femu_rtdb_response_t *response) {
  femu_rtdb_rest_handle_observed(db, request, now_ms, remote, NULL, response);
}

#include "femu_rtdb_ws.inc"
