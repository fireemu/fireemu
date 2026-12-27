/* Firebase v5 messages, sharing the database's authorization and commit paths. RFC 6455 is handled by the product port. */
#include "femu_rtdb_sse_query.h"
#include "femu_rtdb_sse_value.h"
#include "femu_rtdb_sorted.h"
#include "femu_rtdb_ws_index.h"
#include "femu_rtdb_ws_order.h"
#include "femu_rtdb_server_dispatch.h"
#include "femu_rtdb_ws_wire.h"
#include "femu_rtdb_ws_params.h"
#include "femu_rtdb_ws_listen.h"
#include "femu_rtdb_ws_window_plan.h"
#include "femu_rtdb_ws_notify_plan.h"
#include "femu_rtdb_server_stream.h"
#include "femu_rtdb_request_plan.h"
#include "femu_rtdb_ws_write_plan.h"
#include "femu_rtdb_ws_request_plan.h"
#include "femu_rtdb_ws_pending_plan.h"

_Static_assert(FEMU_RTDB_ORDER_PRIORITY == 0 && FEMU_RTDB_ORDER_KEY == 1 && FEMU_RTDB_ORDER_VALUE == 2 &&
               FEMU_RTDB_ORDER_CHILD == 3, "The query adapter must use the wire order kinds");
_Static_assert(FEMU_RTDB_BOUND_KEY_MIN == 0 && FEMU_RTDB_BOUND_KEY_MAX == 1 && FEMU_RTDB_BOUND_KEY_NAME == 2,
               "The query adapter must use the bound key kinds");
_Static_assert(FEMU_RTDB_LIMIT_FIRST == 1 && FEMU_RTDB_LIMIT_LAST == 2, "Wire limit directions");
_Static_assert(FEMU_RTDB_JSON_READ_OK == 0 && FEMU_RTDB_JSON_READ_OOM == 2, "Wire parser result codes");
enum { WS_ABSENT = 6 };

typedef femu_rtdb_json_t ws_json_t;
typedef femu_rtdb_text_t ws_text_t;
typedef femu_rtdb_path_t ws_path_t;
typedef femu_rtdb_ws_t ws_t;

typedef struct ws_listen {
  struct ws_listen *next;
  uint64_t resource_id;
  ws_path_t path;
  int64_t tag;
  femu_rtdb_sse_query_t *filter;
  bool window;
} ws_listen_t;

typedef struct ws_pending ws_pending_t;

struct femu_rtdb_ws {
  ws_t *next;
  femu_rtdb_db_t *db;
  femu_rtdb_ws_send_t send;
  void *ctx;
  uint64_t client;
  uint8_t name[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  femu_slice_t ns;
  femu_rtdb_access_t access;
  femu_arena_t identity;
  const ws_json_t *auth;
  ws_listen_t *listens;
  ws_pending_t *pending;
  uint32_t remaining;
  ws_text_t joined, host;
  bool failed, long_poll;
};

void femu_rtdb_visit_listens(const femu_rtdb_db_t *db, femu_rtdb_root_fn visit, void *context) {
  for (const ws_t *ws = db->sockets; ws; ws = ws->next) {
    for (const ws_listen_t *sub = ws->listens; sub; sub = sub->next)
      visit(context, ws->ns, sub->resource_id, 1, false);
  }
}

static const ws_json_t ws_ok = {.kind = FEMU_RTDB_JSON_STRING, .text = (const uint8_t *)""};
static const ws_json_t ws_empty = {.kind = FEMU_RTDB_JSON_OBJECT};

static const ws_json_t *ws_get(const ws_json_t *j, const char *key) {
  return j == NULL ? NULL : femu_rtdb_json_member(j, key);
}

static bool ws_is(const ws_json_t *j, const char *s) {
  return j && j->kind == FEMU_RTDB_JSON_STRING &&
         femu_rtdb_bytes_is(j->text, j->text_len, (const uint8_t *)s, strlen(s));
}

static bool ws_integer(const ws_json_t *j) {
  return j && j->kind == FEMU_RTDB_JSON_NUMBER && !j->number.is_double;
}

static ws_json_t ws_str(const char *s) {
  return (ws_json_t){.kind = FEMU_RTDB_JSON_STRING, .text = (const uint8_t *)s, .text_len = strlen(s)};
}

static bool ws_append(ws_text_t *out, const char *s) {
  return femu_rtdb_text_append(out, (const uint8_t *)s, strlen(s));
}

static bool ws_render(ws_text_t *out, const ws_json_t *j) {
  return j && femu_rtdb_json_render(j, FEMU_RTDB_JSON_COMPACT, out);
}

static bool ws_quote(ws_text_t *out, const uint8_t *s, size_t n) {
  ws_json_t j = {.kind = FEMU_RTDB_JSON_STRING, .text = s, .text_len = n};
  return ws_render(out, &j);
}

static void ws_frame(ws_t *ws, const uint8_t *s, size_t n) {
  if (!ws->failed && !ws->send(ws->ctx, femu_slice_from_bytes(s, n))) ws->failed = true;
}

/* Count Unicode scalar values, not bytes or UTF-16 units. All inputs have already been rendered as UTF-8. */
static void ws_flush(ws_t *ws, ws_text_t *out, bool ok) {
  if (!ok) ws->failed = true;
  if (ws->long_poll) {
    ws_frame(ws, out->bytes, out->len);
    femu_rtdb_text_free(out);
    return;
  }
  size_t chars = out->len ? ws_wire_characters(out->bytes, out->len) : 0U;
  size_t frames = ws_wire_frames(chars);
  if (frames > 1U) {
    char count[32];
    snprintf(count, sizeof(count), "%zu", frames);
    ws_frame(ws, (const uint8_t *)count, strlen(count));
  }
  size_t from = 0U, used = 0U;
  for (size_t i = 0U; i < out->len && !ws->failed; ++i) {
    size_t next;
    if (ws_wire_split(out->bytes[i], used, &next)) {
      ws_frame(ws, out->bytes + from, i - from);
      from = i;
    }
    used = next;
  }
  if (from < out->len) ws_frame(ws, out->bytes + from, out->len - from);
  femu_rtdb_text_free(out);
}

static void ws_answer(ws_t *ws, int64_t r, const char *status, const ws_json_t *data) {
  char prefix[128];
  snprintf(prefix, sizeof(prefix), "{\"t\":\"d\",\"d\":{\"r\":%lld,\"b\":{\"s\":\"%s\",\"d\":", (long long)r, status);
  ws_text_t out = {0};
  bool ok = ws_append(&out, prefix) && ws_render(&out, data) && ws_append(&out, "}}}");
  ws_flush(ws, &out, ok);
}

static void ws_error(ws_t *ws, int64_t r, const char *status, const char *message) {
  ws_json_t j = ws_str(message);
  ws_answer(ws, r, status, &j);
}

static void ws_malformed(ws_t *ws) {
  char msg[200];
  snprintf(msg, sizeof(msg), "{\"t\":\"c\",\"d\":{\"t\":\"e\",\"d\":\"ClientId[%llu]:ErrorId[%llu]: Error on incoming message\"}}",
           (unsigned long long)ws->client, (unsigned long long)++ws->db->errors);
  ws_frame(ws, (const uint8_t *)msg, strlen(msg));
}

static void ws_denied(ws_t *ws, int64_t r) {
  ws_error(ws, r, "permission_denied", "Permission denied");
}

static rest_call_t ws_call(ws_t *ws, femu_arena_t *arena, int64_t now) {
  return (rest_call_t){.db = ws->db, .ns = ws->ns, .arena = arena, .now_ms = now,
                       .access = ws->access, .auth = ws->auth, .output.silent = true};
}

static bool ws_query_bound(const ws_json_t *q, bool start, femu_rtdb_bound_t *bound) {
  const ws_json_t *value = ws_get(q, start ? "sp" : "ep");
  const ws_json_t *name = ws_get(q, start ? "sn" : "en");
  const ws_json_t *flag = ws_get(q, start ? "sin" : "ein");
  int action = ws_param_bound(value ? (uint32_t)value->kind : WS_ABSENT, name ? (uint32_t)name->kind : WS_ABSENT,
                              flag ? (uint32_t)flag->kind : WS_ABSENT);
  if (action <= 0) return action == 0;
  bound->present = true;
  bound->value = value;
  uint32_t key = ws_param_key(start, name && name->kind != FEMU_RTDB_JSON_NULL, ws_is(name, "[MIN_NAME]"),
                              ws_is(name, "[MAX_NAME]"), flag != NULL, flag && flag->boolean, &bound->inclusive);
  bound->key_kind = (femu_rtdb_bound_key_t)key;
  if (key == FEMU_RTDB_BOUND_KEY_NAME) {
    bound->key = name->text;
    bound->key_len = name->text_len;
  }
  return true;
}

static bool ws_query(ws_t *ws, int64_t r, const ws_json_t *q, femu_rtdb_query_t *query) {
  static const char *const fields[] = {"i", "sp", "sn", "sin", "ep", "en", "ein", "l", "vf"};
  size_t known = 0U;
  for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]); ++i) known += ws_get(q, fields[i]) != NULL;
  const ws_json_t *index = ws_get(q, "i"), *limit = ws_get(q, "l"), *side = ws_get(q, "vf");
  int order = ws_param_order(known, q->count, index ? (uint32_t)index->kind : WS_ABSENT,
                             side ? (uint32_t)side->kind : WS_ABSENT, ws_is(index, ".key"), ws_is(index, ".value"),
                             ws_is(index, ".priority"));
  if (order < 0) goto malformed;
  if (order != FEMU_RTDB_ORDER_PRIORITY) query->order = (femu_rtdb_order_t)order;
  if (order == FEMU_RTDB_ORDER_CHILD) {
    if (femu_rtdb_path_parse(index->text, index->text_len, &ws->db->options.core.limits, &query->child) != FEMU_RTDB_OK) {
      ws_error(ws, r, "invalid_parameters", "Invalid query index");
      return false;
    }
  }
  if (!ws_query_bound(q, true, &query->start) || !ws_query_bound(q, false, &query->end)) goto malformed;
  if (limit) {
    bool number = limit->kind == FEMU_RTDB_JSON_NUMBER;
    uint32_t amount;
    int direction = ws_param_limit(number, number && limit->number.is_double, ws_integer(limit) ? limit->number.i : 0,
                                   ws_is(side, "r"), ws_is(side, "l"), &amount);
    if (direction == -1) goto malformed;
    if (direction == -2) {
      ws_error(ws, r, "invalid_parameters", "Invalid query limit");
      return false;
    }
    query->limit_kind = (femu_rtdb_limit_kind_t)direction;
    query->limit = amount;
  }
  return true;
malformed:
  ws_malformed(ws);
  return false;
}

static const ws_json_t *ws_value(const femu_rtdb_tree_t *tree, const ws_path_t *path, femu_arena_t *arena) {
  const ws_json_t *j = NULL;
  return femu_rtdb_json_value_at(tree, path, arena, &j) == FEMU_RTDB_OK ? j : NULL;
}

static const ws_json_t *ws_view(const femu_rtdb_tree_t *tree, const ws_path_t *path, const femu_rtdb_query_t *query,
                                femu_arena_t *arena, char *hash, bool get) {
  const ws_json_t *j = NULL;
  int mode = ws_param_view(query != NULL, get, femu_rtdb_path_is_priority(path));
  if (mode != 2) {
    if (hash && femu_rtdb_etag_at(tree, path, hash) != FEMU_RTDB_OK) return NULL;
    if (hash && strcmp(hash, "null_etag") == 0) hash[0] = '\0';
    femu_rtdb_err_t e = mode == 1 ? femu_rtdb_json_priority_at(tree, path, arena, &j)
                                     : femu_rtdb_json_wire(tree, path, arena, &j);
    return e == FEMU_RTDB_OK ? j : NULL;
  }
  femu_rtdb_node_info_t node;
  if (get && (!femu_rtdb_tree_get(tree, path, &node) || !node.exists || !node.has_children)) return &k_null;
  femu_rtdb_query_result_t result = {0};
  if (femu_rtdb_query_run(query, tree, path, &result) != FEMU_RTDB_OK) return NULL;
  if (hash && femu_rtdb_children_hash(tree, path, result.keys, result.count, hash) != FEMU_RTDB_OK) goto done;
  int shape = ws_param_result(result.count, get, query->limit_kind != FEMU_RTDB_LIMIT_NONE);
  if (shape != 2) {
    j = shape == 1 ? &ws_empty : &k_null;
    goto done;
  }
  ws_json_t *object = femu_arena_alloc(arena, sizeof(*object));
  femu_rtdb_member_t *members = femu_arena_calloc(arena, result.count, sizeof(*members));
  if (!object || !members) goto done;
  for (size_t i = 0; i < result.count; ++i) {
    ws_path_t child;
    femu_slice_t key = result.keys[i];
    if (femu_rtdb_path_child(path, key.ptr, key.len, &child) != FEMU_RTDB_OK) goto done;
    uint8_t *owned = femu_arena_alloc(arena, key.len);
    if (!owned) goto done;
    memcpy(owned, key.ptr, key.len);
    members[i] = (femu_rtdb_member_t){owned, key.len, ws_value(tree, &child, arena)};
    if (!members[i].value) goto done;
  }
  *object = (ws_json_t){.kind = FEMU_RTDB_JSON_OBJECT, .members = members,
                        .count = femu_rtdb_json_sort_members(members, result.count)};
  j = object;
done:
  femu_rtdb_query_result_destroy(&result);
  return j;
}

static bool ws_cancel_query(ws_text_t *out, const femu_rtdb_query_t *q) {
  if (!q) return ws_append(out, "null");
  if (!ws_append(out, "[{")) return false;
  if (q->order != FEMU_RTDB_ORDER_PRIORITY) {
    if (!ws_append(out, "\"i\":")) return false;
    if (q->order == FEMU_RTDB_ORDER_CHILD) {
      if (!ws_quote(out, q->child.text, q->child.len)) return false;
    } else if (!ws_append(out, q->order == FEMU_RTDB_ORDER_KEY ? "\".key\"" : "\".value\"")) return false;
    if (!ws_append(out, ",")) return false;
  }
  for (unsigned i = 0; i < 2; i++) {
    const femu_rtdb_bound_t *b = i ? &q->end : &q->start;
    bool inclusive;
    int bound = ws_param_cancel(b->present, b->present ? (uint32_t)b->key_kind : 0U, b->present && b->inclusive, &inclusive);
    if (bound) {
      if (bound == 2 &&
          (!ws_append(out, i ? "\"en\":" : "\"sn\":") || !ws_quote(out, b->key, b->key_len) || !ws_append(out, ","))) return false;
      if (!ws_append(out, i ? "\"ep\":" : "\"sp\":") || !ws_render(out, b->value) || !ws_append(out, ",")) return false;
    }
    if (!ws_append(out, i ? "\"ein\":" : "\"sin\":") || !ws_append(out, inclusive ? "true" : "false") ||
        (!i && !ws_append(out, ","))) return false;
  }
  if (q->limit_kind != FEMU_RTDB_LIMIT_NONE) {
    char limit[64];
    snprintf(limit, sizeof(limit), ",\"l\":%u,\"vf\":\"%c\"", q->limit, q->limit_kind == FEMU_RTDB_LIMIT_FIRST ? 'l' : 'r');
    if (!ws_append(out, limit)) return false;
  }
  return ws_append(out, "}]");
}

static void ws_push(ws_t *ws, ws_listen_t *sub, const ws_path_t *path, char action, const ws_json_t *data) {
  ws_text_t out = {0};
  bool ok = ws_append(&out, "{\"t\":\"d\",\"d\":{\"b\":{\"p\":") && ws_quote(&out, path->text, path->len);
  bool has_tag;
  int kind = ws_wire_push((uint8_t)action, sub->window, &has_tag);
  if (kind == 0) {
    ok = ok && ws_append(&out, ",\"q\":") && ws_cancel_query(&out, sub->filter ? &sub->filter->query : NULL);
  } else {
    ok = ok && ws_append(&out, ",\"d\":");
    if (kind == 2) {
      ok = ok && ws_append(&out, "{");
      for (size_t i = 0; ok && i < data->count; i++) {
        const femu_rtdb_member_t *m = &data->members[i];
        ok = (!i || ws_append(&out, ",")) && ws_quote(&out, m->key, m->key_len) && ws_append(&out, ":") && ws_render(&out, m->value);
      }
      ok = ok && ws_append(&out, "}");
    } else ok = ok && ws_render(&out, data);
    if (has_tag) {
      char tag[48];
      snprintf(tag, sizeof(tag), ",\"t\":%lld", (long long)sub->tag);
      ok = ok && ws_append(&out, tag);
    }
  }
  char suffix[32];
  snprintf(suffix, sizeof(suffix), "},\"a\":\"%c\"}}", action);
  ws_flush(ws, &out, ok && ws_append(&out, suffix));
}

static void ws_remove(ws_listen_t **link) {
  ws_listen_t *sub = *link;
  *link = sub->next;
  free(sub->filter);
  free(sub);
}

static void ws_recheck(ws_t *ws, int64_t now) {
  rest_call_t read = ws_call(ws, NULL, now);
  for (ws_listen_t **link = &ws->listens; *link;) {
    ws_listen_t *sub = *link;
    read.path = sub->path;
    if (may_read(&read, sub->filter ? &sub->filter->query : NULL, FEMU_RTDB_READ_STREAM)) {
      link = &sub->next;
    } else {
      ws_push(ws, sub, &sub->path, 'c', NULL);
      ws_remove(link);
    }
  }
}

static void ws_rules_loaded(femu_rtdb_db_t *db, femu_slice_t ns, int64_t now_ms) {
  rest_call_t call = {.db = db, .ns = ns, .now_ms = now_ms};
  observe_read_permissions(&call);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
/* Listens that hashed their place, and whether every listen has to, as the comparison of the frames wants. */
static _Thread_local size_t ws_test_hashes;
static _Thread_local bool ws_test_reference;
size_t femu_rtdb_ws_debug_hashes(void) { return ws_test_hashes; }
void femu_rtdb_ws_debug_reference(bool on) { ws_test_reference = on; }
#endif

static void ws_read(ws_t *ws, rest_call_t *call, int64_t r, const ws_json_t *body, bool get, bool remove) {
  const ws_json_t *tag = get ? NULL : ws_get(body, "t"), *q = ws_get(body, "q"), *h = ws_get(body, "h");
  bool integer = ws_integer(tag);
  int tag_action = ws_listen_tag(tag != NULL, integer, integer ? tag->number.i : 0,
                                 tag && tag->kind == FEMU_RTDB_JSON_NULL, ws->long_poll);
  if (tag_action != 0) {
    if (tag_action > 0) {
      ws_error(ws, r, "internal_error", "An internal error occurred");
      if (tag_action == 1) {
        ws->failed = true;
        return;
      }
      ws_text_t reset = {0};
      bool ok = ws_append(&reset, "{\"t\":\"c\",\"d\":{\"t\":\"r\",\"d\":") &&
                ws_quote(&reset, ws->host.bytes, ws->host.len) && ws_append(&reset, "}}");
      ws_flush(ws, &reset, ok);
    }
    ws->failed = true;
    return;
  }
  int64_t id = tag ? tag->number.i : INT64_MIN;
  femu_rtdb_query_t query = {0};
  bool object = q && q->kind == FEMU_RTDB_JSON_OBJECT;
  int plan = ws_listen_query(remove, object, object ? q->count : 0U);
  bool filtered = plan == 1;
  if (filtered && !ws_query(ws, r, q, &query)) return;
  if (plan >= 0 && !may_read(call, filtered ? &query : NULL, FEMU_RTDB_READ_STREAM)) {
    ws_denied(ws, r);
    return;
  }
  ws_listen_t **link = &ws->listens;
  if (!get) {
    while (*link) {
      if ((*link)->tag == id && femu_rtdb_path_equal(&(*link)->path, &call->path)) ws_remove(link);
      else link = &(*link)->next;
    }
  }
  if (remove) {
    ws_answer(ws, r, "ok", &ws_ok);
    return;
  }
  femu_rtdb_refusal_t refusal = {0};
  bool missing = filtered && (get || tag) && !check_index(call, &query, &refusal);
  bool warning_needed;
  int index = ws_listen_index(filtered, get, tag != NULL, missing, &warning_needed);
  if (index < 0) {
    ws_json_t message = {.kind = FEMU_RTDB_JSON_STRING, .text = refusal.message.ptr, .text_len = refusal.message.len};
    ws_answer(ws, r, "no_index", &message);
    return;
  }
  bool window = index == 1;
  char hash[FEMU_RTDB_HASH_CAP];
  const femu_rtdb_tree_t *tree = namespace_tree(ws->db, ws->ns);
  bool text = h && h->kind == FEMU_RTDB_JSON_STRING;
  bool hashed = !get && ws_listen_hashed(text, text ? h->text_len : 0U);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (ws_test_reference) hashed = !get;
  if (hashed) ws_test_hashes++;
#endif
  const ws_json_t *view = tree ? ws_view(tree, &call->path, window ? &query : NULL, call->arena, hashed ? hash : NULL, get) : NULL;
  if (!view) {
    ws->failed = true;
    return;
  }
  if (get) {
    ws_answer(ws, r, "ok", view);
    return;
  }
  ws_listen_t *sub = calloc(1, sizeof(*sub));
  if (!sub || (filtered && !(sub->filter = femu_rtdb_query_copy_bounded(&query, FEMU_RTDB_WS_LIMIT)))) {
    free(sub);
    ws->failed = true;
    return;
  }
  ws->db->listen_serial = port_subscription_serial(ws->db->listen_serial);
  sub->resource_id = ws->db->listen_serial;
  sub->tag = id;
  sub->path = call->path;
  sub->window = window;
  *link = sub;
  bool holds = ws_listen_holds(view->kind == FEMU_RTDB_JSON_NULL, view->kind == FEMU_RTDB_JSON_OBJECT, view->count);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (ws_test_reference) holds = hash[0] != '\0';
#endif
  bool matches = ws_listen_matches(hashed, hashed && ws_is(h, hash), ws_is(h, ""), holds);
  if (ws_listen_initial(h != NULL, matches, holds)) ws_push(ws, sub, &sub->path, 'd', view);
  ws_json_t warning = ws_str("no_index");
  const ws_json_t *item = &warning;
  ws_json_t warnings = {.kind = FEMU_RTDB_JSON_ARRAY, .items = &item, .count = 1U};
  femu_rtdb_member_t member = {(const uint8_t *)"w", 1U, &warnings};
  ws_json_t result = {.kind = FEMU_RTDB_JSON_OBJECT, .members = &member, .count = warning_needed ? 1U : 0U};
  ws_answer(ws, r, "ok", &result);
}

static const ws_json_t *ws_child(const ws_json_t *view, const uint8_t *key, size_t len) {
  for (size_t i = 0; i < view->count; ++i) {
    const femu_rtdb_member_t *m = &view->members[i];
    if (femu_rtdb_bytes_is(m->key, m->key_len, key, len)) return m->value;
  }
  return NULL;
}

/* The keys a window update looks up, sorted once so that each lookup is a binary search: the children of the old and
 * the new view, and the keys the written paths name below the listened place. A lookup in a view by scanning it
 * would make the update quadratic in the children of the place. */
typedef struct {
  const uint8_t *key;
  size_t len;
  const ws_json_t *old_value;   /* the child in the old view, NULL when it is not there */
  const ws_json_t *fresh_value; /* the child in the new view, NULL when it is not there */
  bool added;                   /* an entry of this key is already in the update */
  bool written;                 /* a written path lies at or below this child */
} ws_slot_t;

typedef struct {
  ws_slot_t *slots;
  size_t count;
} ws_keys_t;

static int ws_key_order(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  size_t common = femu_rtdb_sorted_common(a_len, b_len);
  return femu_rtdb_sorted_then(common == 0U ? 0 : memcmp(a, b, common), a_len, b_len);
}

static int ws_slot_order(const void *a, const void *b) {
  const ws_slot_t *x = a, *y = b;
  return ws_key_order(x->key, x->len, y->key, y->len);
}

/* The slot of `key`, NULL when no key of the update is `key`. */
static ws_slot_t *ws_keys_find(const ws_keys_t *keys, const uint8_t *key, size_t len) {
  size_t lo = 0U, hi = keys->count;
  while (lo < hi) {
    size_t mid = femu_rtdb_bisect_mid(lo, hi);
    int cmp = ws_key_order(keys->slots[mid].key, keys->slots[mid].len, key, len);
    if (cmp == 0) return &keys->slots[mid];
    size_t next_lo = femu_rtdb_bisect_lo(lo, hi, cmp);
    hi = femu_rtdb_bisect_hi(lo, hi, cmp);
    lo = next_lo;
  }
  return NULL;
}

static void ws_keys_put(ws_keys_t *keys, const uint8_t *key, size_t len) {
  keys->slots[keys->count++] = (ws_slot_t){.key = key, .len = len};
}

/* Sorts the slots and merges the slots of one key (a key is listed once per view and once per path naming it). */
static void ws_keys_settle(ws_keys_t *keys) {
  if (keys->count > 1U) qsort(keys->slots, keys->count, sizeof(*keys->slots), ws_slot_order);
  size_t kept = 0U;
  for (size_t i = 0; i < keys->count; ++i) {
    if (kept > 0U && ws_slot_order(&keys->slots[kept - 1U], &keys->slots[i]) == 0) continue;
    keys->slots[kept++] = keys->slots[i];
  }
  keys->count = kept;
}

/* The keys of the update to `loc`'s window: the two views' children, and for each written path its key at the
 * place's depth (marked written when the path is below the place) and, in a merge, its suffix below `prefix`. */
static bool ws_keys_build(ws_keys_t *keys, const ws_json_t *old, const ws_json_t *fresh, const ws_path_t *loc,
                          const ws_path_t *prefix, const ws_path_t **inside, size_t n, bool patch,
                          femu_arena_t *arena) {
  keys->count = 0U;
  keys->slots = femu_arena_calloc(arena, (size_t)femu_rtdb_ws_keys_room(old->count, fresh->count, n), sizeof(*keys->slots));
  if (!keys->slots) return false;
  for (size_t i = 0; i < old->count; ++i) ws_keys_put(keys, old->members[i].key, old->members[i].key_len);
  for (size_t i = 0; i < fresh->count; ++i) ws_keys_put(keys, fresh->members[i].key, fresh->members[i].key_len);
  size_t skip = femu_rtdb_path_suffix_offset(prefix->len);
  for (size_t i = 0; i < n; ++i) {
    const uint8_t *key;
    size_t len;
    if (femu_rtdb_path_key(inside[i], loc->depth, &key, &len)) ws_keys_put(keys, key, len);
    if (patch && inside[i]->len >= skip) ws_keys_put(keys, inside[i]->text + skip, inside[i]->len - skip);
  }
  ws_keys_settle(keys);
  for (size_t i = 0; i < old->count; ++i)
    ws_keys_find(keys, old->members[i].key, old->members[i].key_len)->old_value = old->members[i].value;
  for (size_t i = 0; i < fresh->count; ++i)
    ws_keys_find(keys, fresh->members[i].key, fresh->members[i].key_len)->fresh_value = fresh->members[i].value;
  for (size_t i = 0; i < n; ++i) {
    const uint8_t *key;
    size_t len;
    if (inside[i]->depth > loc->depth && femu_rtdb_path_contains(loc, inside[i]) &&
        femu_rtdb_path_key(inside[i], loc->depth, &key, &len))
      ws_keys_find(keys, key, len)->written = true;
  }
  return true;
}

static const ws_json_t *ws_old_child(const ws_keys_t *keys, const uint8_t *key, size_t len) {
  const ws_slot_t *slot = ws_keys_find(keys, key, len);
  return slot ? slot->old_value : NULL;
}

static const ws_json_t *ws_fresh_child(const ws_keys_t *keys, const uint8_t *key, size_t len) {
  const ws_slot_t *slot = ws_keys_find(keys, key, len);
  return slot ? slot->fresh_value : NULL;
}

/* The first and the last child of the old window in the query order (by their index values before the write), found
 * once per update; `found` is false when no child of the old window has an index value. */
typedef struct {
  bool found;
  femu_rtdb_member_t first, last;
  femu_rtdb_index_t first_index, last_index;
} ws_ends_t;

static ws_ends_t ws_window_ends(const femu_rtdb_query_t *q, const ws_path_t *loc, const ws_json_t *old,
                                const femu_rtdb_tree_t *before) {
  ws_ends_t ends = {.found = false};
  for (size_t i = 0; i < old->count; ++i) {
    femu_rtdb_member_t m = old->members[i];
    femu_rtdb_index_t prior;
    if (!femu_rtdb_query_index(q, before, loc, m.key, m.key_len, &prior)) continue;
    if (!ends.found) {
      ends = (ws_ends_t){.found = true, .first = m, .last = m, .first_index = prior, .last_index = prior};
      continue;
    }
    if (femu_rtdb_ws_window_end_moves(femu_rtdb_query_compare_children(q, m.key, m.key_len, &prior, ends.first.key,
                                                                       ends.first.key_len, &ends.first_index),
                                      true)) {
      ends.first = m;
      ends.first_index = prior;
    }
    if (femu_rtdb_ws_window_end_moves(femu_rtdb_query_compare_children(q, m.key, m.key_len, &prior, ends.last.key,
                                                                       ends.last.key_len, &ends.last_index),
                                      false)) {
      ends.last = m;
      ends.last_index = prior;
    }
  }
  return ends;
}

/* An entry can sort inside the previous window even if another entry displaces it in the new one: some child of the
 * old window sorts at or before it and some at or after it, that is the first at or before and the last at or after
 * (`ends` is computed on the first call). */
static bool ws_old_window_holds(const femu_rtdb_query_t *q, const ws_path_t *loc, const ws_json_t *old,
                                const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after,
                                const uint8_t *key, size_t len, ws_ends_t *ends, bool *ends_known) {
  femu_rtdb_index_t current;
  if (!femu_rtdb_query_index(q, after, loc, key, len, &current) || !femu_rtdb_query_in_range(q, key, len, &current)) return false;
  if (!femu_rtdb_ws_window_full(q->limit_kind != FEMU_RTDB_LIMIT_NONE, old->count, q->limit)) return true;
  if (!*ends_known) {
    *ends = ws_window_ends(q, loc, old, before);
    *ends_known = true;
  }
  if (!ends->found) return false;
  int first_cmp = femu_rtdb_query_compare_children(q, ends->first.key, ends->first.key_len, &ends->first_index, key,
                                                   len, &current);
  int last_cmp = femu_rtdb_query_compare_children(q, ends->last.key, ends->last.key_len, &ends->last_index, key, len,
                                                  &current);
  return femu_rtdb_ws_window_holds(first_cmp, last_cmp);
}

static void ws_window(ws_t *ws, ws_listen_t *sub, const ws_path_t *base, const ws_path_t **inside, size_t n,
                      bool patch, const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after, femu_arena_t *arena) {
  const ws_path_t *loc = &sub->path;
  const femu_rtdb_query_t *q = &sub->filter->query;
  const ws_json_t *old = ws_view(before, loc, q, arena, NULL, false);
  const ws_json_t *fresh = ws_view(after, loc, q, arena, NULL, false);
  if (!old || !fresh) goto fail;
  size_t slots;
  if (!ws_window_size(old->count, fresh->count, n, SIZE_MAX / sizeof(femu_rtdb_member_t), &slots)) goto fail;
  femu_rtdb_member_t *entries = femu_arena_calloc(arena, slots, sizeof(*entries));
  if (!entries) goto fail;
  size_t count = 0U, kept = 0U, whole = 0U;
  bool limited = q->limit_kind != FEMU_RTDB_LIMIT_NONE;
  bool deeper = femu_rtdb_path_contains(loc, base) && base->depth > loc->depth;
  const ws_path_t *prefix = deeper ? base : loc;
  ws_keys_t keys;
  if (!ws_keys_build(&keys, old, fresh, loc, prefix, inside, n, patch, arena)) goto fail;
  ws_ends_t ends;
  bool ends_known = false;
  if (patch) {
    for (size_t i = 0; i < n; ++i) {
      const ws_path_t *p = inside[i];
      const uint8_t *key;
      size_t len;
      if (!femu_rtdb_path_key(p, loc->depth, &key, &len)) goto fail;
      bool shown = ws_old_child(&keys, key, len) != NULL;
      const ws_json_t *entered = ws_fresh_child(&keys, key, len);
      bool holds = !shown && !entered && ws_old_window_holds(q, loc, old, before, after, key, len, &ends, &ends_known);
      bool load;
      int action = ws_window_keep(shown, entered != NULL, holds, deeper, &load);
      if (!action) continue;
      if (load) {
        ws_path_t child;
        if (femu_rtdb_path_child(loc, key, len, &child) != FEMU_RTDB_OK) goto fail;
        entered = ws_value(after, &child, arena);
        if (!entered) goto fail;
      }
      kept++;
      size_t next;
      if (action == 1) {
        ws_slot_t *slot = ws_keys_find(&keys, key, len);
        if (!ws_window_add(shown, &slot->added, count, slots, &next)) continue;
        entries[count] = (femu_rtdb_member_t){key, len, entered};
        count = next;
        whole++;
      } else {
        size_t skip = femu_rtdb_path_suffix_offset(prefix->len);
        size_t suffix;
        if (!port_member_slot(skip, p->len, count, slots, &next, &suffix)) goto fail;
        ws_slot_t *slot = ws_keys_find(&keys, p->text + skip, suffix);
        if (slot) slot->added = true;
        entries[count] = (femu_rtdb_member_t){p->text + skip, suffix, ws_value(after, p, arena)};
        count = next;
      }
    }
    int complete = ws_window_complete(kept, deeper, limited, n);
    if (complete) {
      if (complete == 2) {
        for (size_t i = 0; i < fresh->count; i++) {
          femu_rtdb_member_t m = fresh->members[i];
          ws_slot_t *slot = ws_keys_find(&keys, m.key, m.key_len);
          size_t next;
          if (ws_window_add(slot->old_value != NULL, &slot->added, count, slots, &next)) {
            entries[count] = m;
            count = next;
          }
        }
        if (whole && count == 1U) goto single;
        for (size_t i = 0; i < count / 2U; i++) {
          size_t peer = ws_window_peer(i, count);
          femu_rtdb_member_t tmp = entries[i];
          entries[i] = entries[peer];
          entries[peer] = tmp;
        }
      }
      goto merge;
    }
    count = 0U;
  }
  prefix = loc;
  for (size_t i = 0; i < fresh->count; ++i) {
    femu_rtdb_member_t m = fresh->members[i];
    const ws_json_t *prior = ws_old_child(&keys, m.key, m.key_len);
    bool equal = prior && femu_rtdb_sse_equal(prior, m.value, true);
    if (ws_window_member(prior != NULL, true, equal, false, false)) entries[count++] = m;
  }
  for (size_t i = 0; i < old->count; ++i) {
    femu_rtdb_member_t m = old->members[i];
    if (ws_fresh_child(&keys, m.key, m.key_len)) continue;
    ws_path_t child;
    if (femu_rtdb_path_child(loc, m.key, m.key_len, &child) != FEMU_RTDB_OK) goto fail;
    m.value = ws_value(after, &child, arena);
    if (!m.value) goto fail;
    bool written = ws_keys_find(&keys, m.key, m.key_len)->written;
    if (ws_window_member(true, false, false, written, m.value->kind == FEMU_RTDB_JSON_NULL)) entries[count++] = m;
  }
  if (!count) {
    for (size_t i = 0; i < n; ++i) {
      const uint8_t *key;
      size_t len;
      if (!femu_rtdb_path_key(inside[i], loc->depth, &key, &len)) goto fail;
      bool shown = ws_old_child(&keys, key, len) != NULL;
      bool fits = !q->start.present && !q->end.present;
      if (q->order == FEMU_RTDB_ORDER_KEY) {
        femu_rtdb_index_t index = {.kind = FEMU_RTDB_INDEX_STRING, .text = key, .text_len = len};
        fits = femu_rtdb_query_in_range(q, key, len, &index);
      }
      const ws_json_t *v = ws_value(after, inside[i], arena);
      if (ws_window_delete(v && v->kind == FEMU_RTDB_JSON_NULL, shown, fits, limited, old->count, limited ? q->limit : 0U))
        ws_push(ws, sub, inside[i], 'd', v);
    }
    return;
  }
  if (count == 1U) {
single:;
    ws_path_t child;
    if (femu_rtdb_path_child(loc, entries[0].key, entries[0].key_len, &child) != FEMU_RTDB_OK) goto fail;
    bool covers = !patch && femu_rtdb_path_contains(&child, base);
    if (ws_window_single(patch, covers, covers && ws_old_child(&keys, entries[0].key, entries[0].key_len),
                         covers && ws_fresh_child(&keys, entries[0].key, entries[0].key_len)))
      ws_push(ws, sub, base, 'd', ws_value(after, base, arena));
    else ws_push(ws, sub, &child, 'd', entries[0].value);
    return;
  }
merge:;
  ws_json_t data = {.kind = FEMU_RTDB_JSON_OBJECT, .members = entries, .count = count};
  ws_push(ws, sub, prefix, 'm', &data);
  return;
fail:
  ws->failed = true;
}

/* For a merge, walk the same Scala map as the REST echo. Keep the original array intact for SSE. */
static size_t *ws_write_order(const rest_call_t *call, const ws_path_t *paths, size_t count) {
  femu_arena_t *arena = call->arena;
  femu_slice_t *raw = femu_arena_calloc(arena, count, sizeof(*raw));
  const femu_slice_t **keys = femu_arena_calloc(arena, count, sizeof(*keys));
  size_t *depths = femu_arena_calloc(arena, count, sizeof(*depths));
  size_t *order = femu_arena_calloc(arena, count, sizeof(*order));
  if (!raw || !keys || !depths || !order) return NULL;
  for (size_t i = 0; i < count; ++i) {
    raw[i] = call->patch_entries[i].key;
    size_t depth;
    size_t slots = ws_write_depth(call->path.depth, paths[i].depth, SIZE_MAX / sizeof(femu_slice_t), &depth);
    if (!slots) return NULL;
    femu_slice_t *list = femu_arena_calloc(arena, slots, sizeof(*list));
    if (!list) return NULL;
    depths[i] = femu_rtdb_keys_after(paths[i].text, paths[i].len, call->path.depth, list, depth);
    keys[i] = list;
  }
  femu_rtdb_write_node_t root;
  if (!femu_rtdb_write_tree(raw, keys, depths, count, arena, &root) ||
      femu_rtdb_write_order(&root, order, count) != count) return NULL;
  return order;
}

typedef struct {
  ws_listen_t *sub;
  size_t group, rank, depth, registration;
} ws_delivery_t;

static int ws_hearing_order(const void *left, const void *right) {
  const ws_delivery_t *a = left, *b = right;
  int path_cmp = a->group == b->group && a->group == 1U ? femu_rtdb_path_cmp(&a->sub->path, &b->sub->path) : 0;
  return femu_rtdb_ws_order(a->group, b->group, path_cmp, a->rank, b->rank, a->depth, b->depth, a->registration,
                            b->registration);
}

static void ws_notify(const rest_call_t *call, const ws_path_t *base, const ws_path_t *paths, size_t count,
                      const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after) {
  const ws_path_t **changed = NULL;
  bool changed_failed = false;
  size_t effective = 0;
  for (ws_t *ws = call->db->sockets; ws; ws = ws->next) {
    if (!femu_slice_eq(ws->ns, call->ns) || ws->failed) continue;
    ws_recheck(ws, call->now_ms);
    int refresh = ws_notify_refresh(base != NULL, ws->listens != NULL, changed_failed, changed != NULL);
    if (refresh == 0) continue;
    if (refresh < 0) {
      ws->failed = true;
      continue;
    }
    if (refresh == 1) {
      const ws_path_t **tmp = femu_arena_calloc(call->arena, count, sizeof(*tmp));
      if (!tmp) {
        changed_failed = true;
        ws->failed = true;
        continue;
      }
      size_t *order = NULL;
      if (paths && count > 1U && !call->preserve_patch_order) {
        order = ws_write_order(call, paths, count);
        if (!order) {
          changed_failed = true;
          ws->failed = true;
          continue;
        }
      }
      for (size_t i = 0; i < count; i++) {
        const ws_path_t *p = paths ? &paths[order ? order[i] : i] : base;
        const ws_json_t *v = ws_value(after, p, call->arena);
        const ws_json_t *prior = ws_value(before, p, call->arena);
        bool removed = v && v->kind == FEMU_RTDB_JSON_NULL;
        bool equal = v && prior && !removed && femu_rtdb_sse_value_equal(v, prior);
        size_t next;
        if (ws_notify_change(v != NULL, prior != NULL, removed, equal, effective, count, &next)) {
          tmp[effective] = p;
          effective = next;
        }
      }
      changed = tmp;
    }
    if (!effective) continue;
    bool covered = false;
    size_t listeners = 0;
    for (ws_listen_t *sub = ws->listens; sub; sub = sub->next) {
      covered |= !sub->window && femu_rtdb_path_contains(&sub->path, base);
      listeners++;
    }
    ws_delivery_t *queue = femu_arena_calloc(call->arena, listeners, sizeof(*queue));
    if (!queue) {
      ws->failed = true;
      continue;
    }
    size_t length = 0;
    for (ws_listen_t *sub = ws->listens; sub; sub = sub->next) {
      const ws_path_t *loc = &sub->path;
      bool above = femu_rtdb_path_contains(loc, base);
      size_t next;
      int group = ws_notify_group(above, !above && femu_rtdb_path_contains(base, loc), sub->window, paths != NULL,
                                  covered, length, listeners, &next);
      if (group < 0) continue;
      ws_delivery_t *item = &queue[length];
      item->registration = length;
      length = next;
      item->sub = sub;
      item->group = (size_t)group;
      if (group == 2) {
        item->depth = loc->depth;
        while (item->rank < effective && !femu_rtdb_path_contains(changed[item->rank], loc) &&
               !femu_rtdb_path_contains(loc, changed[item->rank])) item->rank++;
      }
    }
    if (length > 1U) qsort(queue, length, sizeof(*queue), ws_hearing_order);
    for (size_t at = 0; at < length && !ws->failed; at++) {
      ws_listen_t *sub = queue[at].sub;
      const ws_path_t *loc = &sub->path;
      femu_arena_t arena;
      if (!femu_arena_init_bounded(&arena, 0, ws->db->options.arena_max_bytes)) {
        ws->failed = true;
        break;
      }
      const ws_path_t **inside = femu_arena_calloc(&arena, count, sizeof(*inside));
      bool snapshot = false;
      size_t n = 0;
      if (!inside) ws->failed = true;
      for (size_t i = 0; i < effective && !ws->failed; i++) {
        const ws_path_t *p = changed[i];
        bool covers = femu_rtdb_path_contains(p, loc);
        size_t next;
        if (ws_notify_target(covers, !covers && femu_rtdb_path_contains(loc, p), &snapshot, n, count, &next)) {
          inside[n] = p;
          n = next;
        }
      }
      bool priority = snapshot && !paths && !sub->window && femu_rtdb_path_is_priority(loc);
      int action = ws_notify_kind(snapshot, n, sub->window, paths != NULL, priority, priority && femu_rtdb_path_equal(loc, base));
      if (action == 1 || action == 2) {
        const ws_json_t *value = action == 1 ? ws_value(after, loc, &arena)
                                              : ws_view(after, loc, sub->window ? &sub->filter->query : NULL, &arena, NULL, false);
        ws_push(ws, sub, loc, 'd', value);
      } else if (action == 3) {
        ws_window(ws, sub, base, inside, n, paths != NULL, before, after, &arena);
      } else if (action == 4) {
        ws_push(ws, sub, base, 'd', ws_value(after, base, &arena));
      } else if (action == 5) {
        const ws_path_t *prefix = femu_rtdb_path_contains(loc, base) ? base : loc;
        size_t skip = femu_rtdb_path_suffix_offset(prefix->len);
        femu_rtdb_member_t *entries = femu_arena_calloc(&arena, n, sizeof(*entries));
        if (!entries) ws->failed = true;
        else {
          for (size_t i = 0; i < n; i++) {
            const ws_path_t *p = inside[i];
            size_t next, suffix;
            if (!port_member_slot(skip, p->len, i, n, &next, &suffix)) {
              ws->failed = true;
              break;
            }
            entries[i] = (femu_rtdb_member_t){p->text + skip, suffix, ws_value(after, p, &arena)};
          }
          ws_json_t data = {.kind = FEMU_RTDB_JSON_OBJECT, .members = entries, .count = n};
          if (!ws->failed) ws_push(ws, sub, prefix, 'm', &data);
        }
      }
      femu_arena_destroy(&arena);
    }
  }
}

static void ws_auth(ws_t *ws, rest_call_t *call, int64_t r, const ws_json_t *body, bool admin, bool logout) {
  const ws_json_t *cred = ws_get(body, "cred"), *override = ws_get(body, "authvar");
  if (admin && !cred) return;
  femu_arena_t identity;
  if (!femu_arena_init_bounded(&identity, 0, ws->db->options.arena_max_bytes)) {
    ws->failed = true;
    return;
  }
  femu_rtdb_access_t access = FEMU_RTDB_ACCESS_ANONYMOUS;
  const ws_json_t *auth = NULL;
  bool project_mismatch = false;
  bool valid = logout, strict = ws->db->options.credentials_strict;
  if (admin) {
    const ws_json_t *noauth = ws_get(body, "noauth");
    int role = ws_admin_role(ws_is(cred, "owner"), strict, override ? (uint32_t)override->kind : WS_ABSENT,
                             noauth ? (uint32_t)noauth->kind : WS_ABSENT,
                             noauth && noauth->kind == FEMU_RTDB_JSON_BOOL && noauth->boolean);
    if (role == -2) {
      femu_arena_destroy(&identity);
      ws_malformed(ws);
      return;
    }
    valid = role >= 0;
    if (valid) access = (femu_rtdb_access_t)role;
    if (role == FEMU_RTDB_ACCESS_ADMIN_AS_USER) {
      ws_text_t text = {0};
      femu_rtdb_json_read_t read;
      valid = ws_render(&text, override) &&
              femu_rtdb_json_read(text.bytes, text.len, NULL, &identity, &read) == FEMU_RTDB_JSON_READ_OK;
      femu_rtdb_text_free(&text);
      if (!valid) {
        femu_arena_destroy(&identity);
        ws->failed = true;
        return;
      }
      auth = read.json;
    }
  } else if (!logout && cred && cred->kind == FEMU_RTDB_JSON_STRING) {
    rest_call_t verify = *call;
    verify.arena = &identity;
    bool oom = false;
    valid = token_names_user(&verify, femu_slice_from_bytes(cred->text, cred->text_len), &auth, &oom);
    if (oom) {
      femu_arena_destroy(&identity);
      ws->failed = true;
      return;
    }
    project_mismatch = verify.project_mismatch || verify.foreign_token;
    if (valid) access = FEMU_RTDB_ACCESS_USER;
  }
  bool publish;
  int reply = ws_auth_result(valid, strict, admin, logout, cred && cred->kind == FEMU_RTDB_JSON_STRING, &publish);
  if (publish) {
    femu_arena_destroy(&ws->identity);
    ws->identity = identity;
    ws->access = access;
    ws->auth = valid ? auth : NULL;
    ws_recheck(ws, call->now_ms);
  } else femu_arena_destroy(&identity);
  if (reply == -1) ws_denied(ws, r);
  else if (reply == -2) ws_error(ws, r, "invalid_token", project_mismatch
      ? "Auth token project does not match the database project." : "Could not parse auth token.");
  else if (reply == 0) ws_error(ws, r, "ok", "unauthenticated");
  else {
    ws_json_t expires = {.kind = FEMU_RTDB_JSON_NUMBER, .number = femu_rtdb_number_int(ws_auth_expiry(call->now_ms))};
    femu_rtdb_member_t members[] = {{(const uint8_t *)"auth", 4, admin ? &k_null : auth},
                                    {(const uint8_t *)"expires", 7, admin ? &expires : &k_null}};
    ws_json_t result = {.kind = FEMU_RTDB_JSON_OBJECT, .members = members, .count = 2};
    ws_answer(ws, r, "ok", &result);
  }
}

static void ws_put(ws_t *ws, rest_call_t *call, int64_t r, const ws_json_t *value, const ws_json_t *hash) {
  write_verdict_t write = may_write(call, &call->path, value);
  bool readable = write != WRITE_ALLOWED || !hash || may_read(call, NULL, FEMU_RTDB_READ_CHECK);
  if (rest_conditional_verdict(write, readable) != WRITE_ALLOWED) {
    ws_denied(ws, r);
    return;
  }
  femu_rtdb_tree_t *tree = namespace_tree(ws->db, ws->ns);
  char current[FEMU_RTDB_HASH_CAP];
  bool hashed = tree && hash && femu_rtdb_node_hash(tree, &call->path, current) == FEMU_RTDB_OK;
  int lookup = ws_write_lookup(tree != NULL, hash != NULL, hashed, hashed && ws_is(hash, current));
  if (lookup < 0) {
    ws->failed = true;
    return;
  }
  if (!lookup) {
    ws_error(ws, r, "datastale", "Transaction ETag does not match");
    return;
  }
  femu_rtdb_tree_t before;
  femu_rtdb_tree_save_scope(tree, &before);
  femu_rtdb_sv_context_t context = {call->now_ms};
  femu_rtdb_err_t err = femu_rtdb_tree_set(&before, &call->path, value, context, NULL);
  if (err == FEMU_RTDB_OK) {
    if (!admit_write(call, &call->path, &before, tree)) {
      ws_error(ws, r, call->admission_error == 400 ? "invalid_parameters" : "unavailable", admission_message(call->admission_error));
      return;
    }
    ws_notify(call, &call->path, NULL, 1, &before, tree);
    if (call->observer && call->observer->committed_set)
      call->observer->committed_set(call->observer->ctx, ws->ns, &call->path, &before, tree, false);
    const ws_json_t *answer = &ws_ok;
    if (hash && femu_rtdb_json_wire(tree, &call->path, call->arena, &answer) != FEMU_RTDB_OK) ws->failed = true;
    else if (!ws->failed) ws_answer(ws, r, "ok", answer);
  } else if (err == FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE) {
    ws_error(ws, r, "invalid_parameters", "could not set priority on non-existent node");
  } else ws_malformed(ws);
  femu_rtdb_tree_destroy(&before);
}

static void ws_patch(ws_t *ws, rest_call_t *call, int64_t r, const ws_json_t *value, const femu_rtdb_json_read_t *read) {
  femu_rtdb_response_t response = {0};
  femu_rtdb_body_t body = {.json = value};
  if (read && read->key_count) {
    femu_rtdb_json_key_at_t *order = femu_arena_calloc(call->arena, read->key_count, sizeof(*order));
    if (!order) {
      ws->failed = true;
      return;
    }
    bool branch[3] = {false};
    for (size_t i = 0; i < read->key_count; i++) {
      const femu_rtdb_json_key_at_t *key = &read->keys[i];
      size_t next;
      bool single = key->depth < 3U && key->key_len == 1U;
      if (ws_patch_key(branch, key->depth, single, single ? key->key[0] : 0U, body.order_count, read->key_count, &next)) {
        order[body.order_count] = *key;
        body.order_count = next;
      }
    }
    body.order = order;
  }
  call->response = &response;
  handle_patch(call, &body);
  int reply = ws_write_reply(call->admission_error, response.status, call->patch_error);
  if (reply == 2 || reply == 3)
    ws_error(ws, r, reply == 2 ? "invalid_parameters" : "unavailable", admission_message(call->admission_error));
  else if (reply == 0) ws_denied(ws, r);
  else if (reply == 1) ws_answer(ws, r, "ok", &ws_ok);
  else if (reply == -1)
    ws_error(ws, r, "invalid_parameters", "could not set priority on non-existent node");
  else ws_malformed(ws);
  femu_rtdb_response_free(&response);
}

/* Keep placeholders unresolved until disconnect. Materialize just the branches touched by a descendant edit. */
static const ws_json_t *ws_edit(femu_arena_t *arena, const ws_json_t *old, const ws_path_t *path, size_t depth,
                                const ws_json_t *value) {
  if (depth == path->depth) return value;
  const uint8_t *key;
  size_t len;
  if (!femu_rtdb_path_key(path, depth, &key, &len)) return NULL;
  bool object = old->kind == FEMU_RTDB_JSON_OBJECT;
  const ws_json_t *wrapped = object ? ws_get(old, ".value") : NULL;
  bool leaf = !object || wrapped;
  bool priority = slice_is(femu_slice_from_bytes(key, len), ".priority");
  size_t size = object ? old->count : 0;
  int plan = ws_edit_plan(leaf, wrapped != NULL, priority, value->kind == FEMU_RTDB_JSON_NULL,
                          old->kind == FEMU_RTDB_JSON_NULL, size);
  if (plan == 0) return old;
  size_t slots = rest_selection_slots(size, 1U, SIZE_MAX / sizeof(femu_rtdb_member_t));
  if (!slots) return NULL;
  femu_rtdb_member_t *members = femu_arena_calloc(arena, slots, sizeof(*members));
  ws_json_t *out = femu_arena_alloc(arena, sizeof(*out));
  if (!members || !out) return NULL;
  size_t count = 0;
  const ws_json_t *prior = &k_null;
  if (plan == 1) return wrapped;
  if (plan == 2)
    members[count++] = (femu_rtdb_member_t){(const uint8_t *)".value", 6, old};
  for (size_t i = 0; i < size; ++i) {
    femu_rtdb_member_t m = old->members[i];
    bool same = femu_rtdb_bytes_is(key, len, m.key, m.key_len);
    bool metadata = !same && leaf && !priority && slice_is(femu_slice_from_bytes(m.key, m.key_len), ".priority");
    size_t next;
    int action = ws_edit_member(same, leaf, priority, metadata, count, slots, &next);
    if (action < 0) prior = m.value;
    else if (action == 1) members[count] = m;
    count = next;
  }
  const ws_json_t *edited = ws_edit(arena, prior, path, depth + 1U, value);
  if (!edited) return NULL;
  bool append = edited->kind != FEMU_RTDB_JSON_NULL;
  if (append) members[count] = (femu_rtdb_member_t){key, len, edited};
  bool first_priority = count == 0U ? priority :
      count == 1U && !append && slice_is(femu_slice_from_bytes(members[0].key, members[0].key_len), ".priority");
  size_t next;
  if (!ws_edit_shape(append, first_priority, count, slots, &next)) return &k_null;
  count = next;
  *out = (ws_json_t){.kind = FEMU_RTDB_JSON_OBJECT, .members = members, .count = femu_rtdb_json_sort_members(members, count)};
  return out;
}

static const ws_json_t *ws_without_nulls(femu_arena_t *arena, const ws_json_t *value) {
  if (value->kind != FEMU_RTDB_JSON_OBJECT) return value;
  if (!value->count) return &k_null;
  ws_json_t *result = femu_arena_alloc(arena, sizeof(*result));
  femu_rtdb_member_t *members = femu_arena_calloc(arena, value->count, sizeof(*members));
  if (!members || !result) return NULL;
  size_t count = 0;
  for (size_t i = 0; i < value->count; ++i) {
    femu_rtdb_member_t m = value->members[i];
    m.value = ws_without_nulls(arena, m.value);
    size_t next;
    int action = ws_clean_append(m.value != NULL, m.value && m.value->kind == FEMU_RTDB_JSON_NULL, count, value->count, &next);
    if (action < 0) return NULL;
    if (action > 0) members[count] = m;
    count = next;
  }
  if (!count) return &k_null;
  *result = (ws_json_t){.kind = FEMU_RTDB_JSON_OBJECT, .members = members, .count = count};
  return result;
}

static int ws_member_name_cmp(const void *a, const void *b) {
  const femu_rtdb_member_t *x = (const femu_rtdb_member_t *)a;
  const femu_rtdb_member_t *y = (const femu_rtdb_member_t *)b;
  return femu_rtdb_name_compare(x->key, x->key_len, y->key, y->key_len);
}

/* Whether cancelling `path[depth..]` leaves nothing of `value` (on_disconnect.rs `vanishes`). */
static bool ws_vanishes(const ws_json_t *value, const ws_path_t *path, size_t depth) {
  bool object = depth < path->depth && value->kind == FEMU_RTDB_JSON_OBJECT;
  int plan = ws_vanish_step(depth, path->depth, object, object && ws_get(value, ".value"));
  if (plan != 2) return plan == 1;
  const uint8_t *key;
  size_t len;
  if (!femu_rtdb_path_key(path, depth, &key, &len)) return false;
  size_t non_null = 0U;
  const ws_json_t *matched = NULL;
  for (size_t i = 0U; i < value->count; i++) {
    if (value->members[i].value->kind == FEMU_RTDB_JSON_NULL) continue;
    non_null++;
    if (femu_rtdb_bytes_is(value->members[i].key, value->members[i].key_len, key, len)) {
      matched = value->members[i].value;
    }
  }
  return matched != NULL && non_null == 1U && ws_vanishes(matched, path, depth + 1U);
}

#include "femu_rtdb_ws_pending.inc"

static void ws_write(ws_t *ws, rest_call_t *call, int64_t r, int operation, const ws_json_t *body,
                     const femu_rtdb_json_read_t *read) {
  const ws_json_t *value = ws_get(body, "d"), *hash = ws_get(body, "h");
  if (!value) value = &k_null;
  if (operation == 4) {
    ws_put(ws, call, r, value, hash);
    return;
  }
  bool cancel = operation == 8, merge = operation == 5;
  bool object = value->kind == FEMU_RTDB_JSON_OBJECT;
  size_t count;
  int route = ws_write_operation(cancel, merge, operation == 7, hash != NULL, object, object ? value->count : 0U, &count);
  if (route < 0) {
    ws_malformed(ws);
    return;
  }
  bool multi = route == 1;
  size_t slots = rest_selection_slots(count, 0U, SIZE_MAX / sizeof(ws_path_t));
  if (!slots) goto fail;
  ws_path_t *paths = femu_arena_calloc(call->arena, slots, sizeof(*paths));
  const femu_rtdb_limits_t *limits = &ws->db->options.core.limits;
  if (!paths) goto fail;
  for (size_t i = 0; i < count; i++) {
    paths[i] = call->path;
    if (!multi) break;
    femu_rtdb_member_t m = value->members[i];
    ws_path_t relative;
    femu_rtdb_err_t err = femu_rtdb_path_parse(m.key, m.key_len, limits, &relative);
    bool valid = err == FEMU_RTDB_OK && femu_rtdb_path_join(&call->path, &relative, &paths[i]) == FEMU_RTDB_OK;
    int issue = ws_write_path_issue(valid, merge, ws->db->options.core.production_shapes, err == FEMU_RTDB_ERR_PATH_TOO_LONG,
                                    m.key_len, valid ? paths[i].depth : 0U, limits->max_depth);
    if (issue != 0 && issue <= 2) {
      if (issue < 0) ws_malformed(ws);
      else ws_error(ws, r, "invalid_parameters", issue == 1 ?
                    "Path specified exceeds the maximum length that can be written (768 bytes)." : "Invalid token in path");
      return;
    }
    if (issue >= 3) {
      ws_error(ws, r, "invalid_parameters", issue == 3 ? "Empty strings are not valid keys" :
               "Path specified exceeds the maximum depth that can be written (32).");
      return;
    }
  }
  if (count > 1U) {
    const ws_path_t **sorted = femu_arena_calloc(call->arena, count, sizeof(*sorted));
    if (!sorted) goto fail;
    for (size_t i = 0; i < count; ++i) sorted[i] = &paths[i];
    if (femu_rtdb_paths_check_disjoint(sorted, count) != FEMU_RTDB_OK) {
      for (size_t i = 1; i < count; ++i) {
        if (!femu_rtdb_path_contains(sorted[i - 1U], sorted[i])) continue;
        femu_rtdb_member_t a = value->members[sorted[i - 1U] - paths], b = value->members[sorted[i] - paths];
        size_t cap = ws_overlap_capacity(a.key_len, b.key_len, SIZE_MAX);
        if (!cap) goto fail;
        char *message = femu_arena_alloc(call->arena, cap);
        if (!message) goto fail;
        snprintf(message, cap, "Path '%.*s' is ancestor of '%.*s'", (int)a.key_len, a.key, (int)b.key_len, b.key);
        ws_error(ws, r, "invalid_parameters", message);
        return;
      }
      goto fail;
    }
  }
  if (merge) {
    ws_patch(ws, call, r, value, read);
    return;
  }
  for (size_t i = 0; !cancel && i < count; i++) {
    const ws_json_t *v = multi ? value->members[i].value : value, *resolved;
    femu_rtdb_tree_t empty;
    if (!femu_rtdb_tree_init(&empty, limits)) goto fail;
    bool ok = femu_rtdb_json_resolve(&empty, &paths[i], v, call->now_ms, call->arena, &resolved) == FEMU_RTDB_OK &&
              femu_rtdb_node_from_json(resolved, &paths[i], limits, &empty) == FEMU_RTDB_OK;
    femu_rtdb_tree_destroy(&empty);
    int validation = ws_write_validation(ok, ok && may_write(call, &paths[i], v) == WRITE_ALLOWED);
    if (validation < 0) {
      ws_malformed(ws);
      return;
    }
    if (!validation) {
      ws_denied(ws, r);
      return;
    }
  }
  /* The message changes the queued operations in place, every change journaled, and is undone whole if it fails. */
  bool created = ws->pending == NULL;
  if (created && !(ws->pending = calloc(1U, sizeof(*ws->pending)))) goto fail;
  ws_journal_t journal = {0};
  for (size_t i = 0; i < count; i++) {
    const ws_json_t *v = cancel ? NULL : multi ? value->members[i].value : value;
    if (v && !(v = ws_without_nulls(call->arena, v))) goto rollback;
    if (v) {
      if (!ws_pending_place(ws->pending, call->arena, &paths[i], 0U, v, &journal)) goto rollback;
    } else {
      bool empty = false;
      if (!ws_pending_forget(ws->pending, call->arena, &paths[i], 0U, &empty, &journal)) goto rollback;
    }
  }
  ws_journal_commit(&journal);
  if (ws_write_cleanup(true, created, ws->pending->has_value, ws->pending->children != NULL)) {
    ws_pending_free(ws->pending);
    ws->pending = NULL;
  }
  ws_answer(ws, r, "ok", &ws_ok);
  return;
rollback:
  ws_journal_undo(&journal);
  if (ws_write_cleanup(false, created, false, false)) {
    ws_pending_free(ws->pending);
    ws->pending = NULL;
  }
fail:
  ws->failed = true;
}

static void ws_appcheck(ws_t *ws, rest_call_t *call, int64_t r, const ws_json_t *body) {
  const ws_json_t *tok = ws_get(body, "token");
  femu_slice_t raw = (tok && tok->kind == FEMU_RTDB_JSON_STRING)
                         ? femu_slice_from_bytes(tok->text, tok->text_len)
                         : femu_slice_from_bytes(NULL, 0U);
  size_t first, second;
  if (!raw.len || femu_rtdb_rest_token_dots(raw.ptr, raw.len, &first, &second) != 2U) {
    ws_error(ws, r, "invalid_token", "Could not parse token.");
    return;
  }
  femu_slice_t pay_dec = {0};
  femu_rtdb_token_result_t pr = rtdb_jwt_part_decode(
      femu_slice_from_bytes(raw.ptr + first + 1U, second - first - 1U), call->arena, &pay_dec);
  if (pr == FEMU_RTDB_TOKEN_RESOURCE_FAILURE) {
    ws->failed = true;
    return;
  }
  femu_rtdb_json_read_t pay_json;
  femu_rtdb_json_read_err_t pe =
      pr == FEMU_RTDB_TOKEN_VALID ? femu_rtdb_json_read(pay_dec.ptr, pay_dec.len, NULL, call->arena, &pay_json)
                                  : FEMU_RTDB_JSON_READ_SYNTAX;
  int payload = ws_app_payload(pe, pe == FEMU_RTDB_JSON_READ_OK && pay_json.json->kind == FEMU_RTDB_JSON_OBJECT);
  if (payload < 0) {
    ws->failed = true;
    return;
  }
  if (!payload) {
    ws_error(ws, r, "invalid_token", "Could not parse token.");
    return;
  }
  /* Header decoding is best-effort (reference realtime.rs:1188): only an explicit `"alg":"none"` is refused. */
  femu_slice_t hdr_dec = {0};
  femu_rtdb_token_result_t hr = rtdb_jwt_part_decode(
      femu_slice_from_bytes(raw.ptr, first), call->arena, &hdr_dec);
  if (hr == FEMU_RTDB_TOKEN_RESOURCE_FAILURE) {
    ws->failed = true;
    return;
  }
  femu_rtdb_json_read_t hdr_json;
  if (hr == FEMU_RTDB_TOKEN_VALID) {
    femu_rtdb_json_read_err_t he = femu_rtdb_json_read(hdr_dec.ptr, hdr_dec.len, NULL, call->arena, &hdr_json);
    bool object = he == FEMU_RTDB_JSON_READ_OK && hdr_json.json->kind == FEMU_RTDB_JSON_OBJECT;
    int header = ws_app_header(he, object, object && ws_is(ws_get(hdr_json.json, "alg"), "none"));
    if (header < 0) {
      ws->failed = true;
      return;
    }
    if (!header) {
      ws_error(ws, r, "invalid_token", "Unsupported jwt algorithm: none");
      return;
    }
  }
  ws_answer(ws, r, "ok", &ws_ok);
}

static void ws_dispatch(ws_t *ws, rest_call_t *call, const femu_rtdb_json_read_t *read) {
  const ws_json_t *type = ws_get(read->json, "t"), *d = ws_get(read->json, "d");
  if (!d || d->kind != FEMU_RTDB_JSON_OBJECT) goto malformed;
  if (ws_is(type, "c")) {
    static const uint8_t pong[] = "{\"t\":\"c\",\"d\":{\"t\":\"o\",\"d\":null}}";
    if (ws_is(ws_get(d, "t"), "p")) ws_frame(ws, pong, sizeof(pong) - 1U);
    return;
  }
  const ws_json_t *request = ws_get(d, "r"), *a = ws_get(d, "a"), *body = ws_get(d, "b");
  int64_t r;
  bool integer = ws_integer(request);
  if (!ws_request_header(ws_is(type, "d"), request != NULL, integer, integer ? request->number.i : 0,
                         a && a->kind == FEMU_RTDB_JSON_STRING, !body || body->kind == FEMU_RTDB_JSON_OBJECT, &r)) goto malformed;
  if (ws_is(a, "auth") || ws_is(a, "gauth") || ws_is(a, "unauth")) {
    ws_auth(ws, call, r, body, ws_is(a, "gauth"), ws_is(a, "unauth"));
    return;
  }
  if (ws_is(a, "appcheck")) {
    ws_appcheck(ws, call, r, body);
    return;
  }
  if (ws_is(a, "s")) {
    const ws_json_t *c = ws_get(body, "c");
    int stats = ws_request_stats(c ? (uint32_t)c->kind : WS_ABSENT);
    if (stats < 0) ws->failed = true;
    if (stats <= 0) return;
    if (stats != 1) goto malformed;
    for (size_t i = 0; i < c->count; i++) {
      const ws_json_t *v = c->members[i].value;
      if (v->kind != FEMU_RTDB_JSON_NULL && !ws_integer(v)) return;
    }
    ws_answer(ws, r, "ok", &ws_ok);
    return;
  }
  if (ws_is(a, "echo")) {
    const ws_json_t *value = ws_get(body, "d");
    if (!value || value->kind == FEMU_RTDB_JSON_STRING) ws_answer(ws, r, "ok", value ? value : &k_null);
    else {
      ws_text_t text = {0};
      if (ws_render(&text, value)) {
        ws_json_t str = {.kind = FEMU_RTDB_JSON_STRING, .text = text.bytes, .text_len = text.len};
        ws_answer(ws, r, "ok", &str);
      } else ws->failed = true;
      femu_rtdb_text_free(&text);
    }
    return;
  }
  int operation = a->text_len ? ws_request_operation(a->text, a->text_len) : 0;
  if (!operation) goto malformed;
  bool writing = operation >= 4;
  const ws_json_t *p = ws_get(body, "p");
  int path_kind = ws_request_path(operation >= 6, p ? (uint32_t)p->kind : WS_ABSENT);
  if (path_kind == -2) goto malformed;
  if (path_kind <= 0) {
    ws->failed = path_kind < 0;
    return;
  }
  ws_text_t numeric = {0};
  if (path_kind == 2 && !ws_render(&numeric, p)) {
    femu_rtdb_text_free(&numeric);
    ws->failed = true;
    return;
  }
  femu_rtdb_err_t e = femu_rtdb_path_parse(numeric.len ? numeric.bytes : p->text, numeric.len ? numeric.len : p->text_len,
                                            &ws->db->options.core.limits, &call->path);
  femu_rtdb_text_free(&numeric);
  int issue = req_path_result(e, e == FEMU_RTDB_OK && femu_rtdb_path_is_info(&call->path), writing,
                              e == FEMU_RTDB_OK ? call->path.depth : 0U, ws->db->options.core.limits.max_depth);
  if (issue == 1 || issue == 2) {
    ws_error(ws, r, "invalid_parameters", issue == 1 ?
             "Path specified exceeds the maximum length that can be written (768 bytes)." : "Invalid token in path");
  } else if (issue == 3) {
    ws_error(ws, r, "invalid_parameters", "Path specified exceeds the maximum depth that can be written (32).");
  } else if (writing) ws_write(ws, call, r, operation, body, read);
  else ws_read(ws, call, r, body, operation == 3, operation == 2);
  return;
malformed:
  ws_malformed(ws);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
bool femu_test_fail_ws_handshake;
#endif

bool femu_rtdb_ws_failed(const ws_t *ws) {
  return ws != NULL && ws->failed;
}

femu_slice_t femu_rtdb_ws_namespace(const ws_t *ws) {
  return ws != NULL ? ws->ns : femu_slice_from_bytes(NULL, 0U);
}

ws_t *femu_rtdb_ws_open(femu_rtdb_db_t *db, femu_slice_t ns, femu_slice_t host, int64_t now,
                        femu_rtdb_ws_send_t send, void *ctx) {
  if (!db || !send || ns.len > FEMU_RTDB_NAMESPACE_MAX_BYTES) return NULL;
  ws_t *ws = calloc(1, sizeof(*ws));
  if (!ws) return NULL;
  if (host.len && !femu_rtdb_text_append(&ws->host, host.ptr, host.len)) {
    free(ws);
    return NULL;
  }
  ws->db = db;
  ws->send = send;
  ws->ctx = ctx;
  ws->client = ++db->clients;
  memcpy(ws->name, ns.ptr, ns.len);
  ws->ns = femu_slice_from_bytes(ws->name, ns.len);
  ws->next = db->sockets;
  db->sockets = ws;
  char prefix[128], session[33] = {0};
  /* The session id uses the same 62 symbols as long polling, with one generator step per symbol. */
  for (size_t i = 0; i < 32; i++) session[i] = (char)lp_sample((uint8_t)(femu_rtdb_split_mix(&db->sessions) % 62U));
  snprintf(prefix, sizeof(prefix), "{\"t\":\"c\",\"d\":{\"t\":\"h\",\"d\":{\"ts\":%lld,\"v\":\"5\",\"h\":", (long long)now);
  ws_text_t out = {0};
  bool fail_alloc = false;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  fail_alloc = femu_test_fail_ws_handshake;
  femu_test_fail_ws_handshake = false;
#endif
  bool ok = !fail_alloc && ws_append(&out, prefix) && ws_quote(&out, host.ptr, host.len) &&
            ws_append(&out, ",\"s\":\"") && ws_append(&out, session) && ws_append(&out, "\"}}}");
  ws_flush(ws, &out, ok);
  return ws;
}

uint64_t femu_rtdb_ws_for_long_polling(ws_t *ws) {
  ws->long_poll = true;
  return ws->client;
}

int femu_rtdb_ws_receive(ws_t *ws, femu_slice_t frame, int64_t now, const femu_rtdb_rest_observer_t *observer) {
  if (ws->failed) return -1;
  if (frame.len > FEMU_RTDB_WS_LIMIT || !femu_rtdb_ws_fits((uint32_t)ws->joined.len, (uint32_t)frame.len)) return 1009;
  if (ws->remaining) {
    bool appended = !frame.len || femu_rtdb_text_append(&ws->joined, frame.ptr, frame.len);
    int action = ws_wire_fragment(&ws->remaining, appended);
    if (action <= 0) return action;
    frame = femu_slice_from_bytes(ws->joined.bytes, ws->joined.len);
  } else {
    uint32_t count;
    if (femu_rtdb_ws_fragment_count(frame.ptr, frame.len, &count)) {
      ws->remaining = count;
      return 0;
    }
  }
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 0U, ws->db->options.arena_max_bytes)) return -1;
  rest_call_t call = ws_call(ws, &arena, now);
  call.observer = observer;
  femu_rtdb_json_read_opts_t opts = {.lone = FEMU_RTDB_JSON_LONE_FRAME, .lone_with = '?', .record_keys = true};
  femu_rtdb_json_read_t read;
  femu_rtdb_json_read_err_t err = frame.len ? femu_rtdb_json_read(frame.ptr, frame.len, &opts, &arena, &read) : FEMU_RTDB_JSON_READ_SYNTAX;
  int action = ws_wire_json(err, err == FEMU_RTDB_JSON_READ_OK && read.replaced, ws->db->options.core.production_shapes);
  if (action < 0) ws->failed = true;
  else if (action == 0) ws_malformed(ws);
  else ws_dispatch(ws, &call, &read);
  femu_arena_destroy(&arena);
  femu_rtdb_text_free(&ws->joined);
  return ws->failed ? -1 : 0;
}

static size_t ws_pending_leaf_count(const ws_pending_t *node) {
  if (!node) return 0U;
  if (node->has_value) return 1U;
  size_t total = 0U;
  for (const ws_pending_t *c = node->children; c; c = c->next)
    total = ws_pending_sum(total, ws_pending_leaf_count(c), SIZE_MAX);
  return total;
}

static bool ws_pending_collect(const ws_pending_t *node, const ws_path_t *prefix, rest_call_t *call,
                               femu_rtdb_member_t *members, size_t cap, size_t *count, bool *root_put,
                               const ws_json_t **root_val) {
  if (node->has_value) {
    femu_rtdb_json_read_t read;
    if (femu_rtdb_json_read(node->data.bytes, node->data.len, NULL, call->arena, &read) != FEMU_RTDB_JSON_READ_OK)
      return false;
    write_verdict_t verdict = may_write(call, prefix, read.json);
    size_t next;
    int action = ws_pending_member(verdict, prefix->depth == 0U, *count, cap, &next);
    if (action < 0) return false;
    if (!action) return true;
    if (action == 1) {
      *root_put = true;
      *root_val = read.json;
      return true;
    }
    uint8_t *kcopy = femu_arena_alloc(call->arena, prefix->len);
    if (!kcopy) return false;
    memcpy(kcopy, prefix->text, prefix->len);
    members[*count] = (femu_rtdb_member_t){kcopy, prefix->len, read.json};
    *count = next;
    return true;
  }
  size_t n = 0U;
  for (const ws_pending_t *c = node->children; c; c = c->next) n = ws_pending_sum(n, 1U, SIZE_MAX);
  if (!n) return true;
  if (!ws_pending_tables(n, SIZE_MAX / sizeof(const ws_pending_t *), SIZE_MAX / sizeof(femu_slice_t),
                         SIZE_MAX / sizeof(size_t))) return false;
  const ws_pending_t **kids = femu_arena_calloc(call->arena, n, sizeof(*kids));
  femu_slice_t *skeys = femu_arena_calloc(call->arena, n, sizeof(*skeys));
  size_t *ord = femu_arena_calloc(call->arena, n, sizeof(*ord));
  if (!kids || !skeys || !ord) return false;
  size_t idx = 0U;
  for (const ws_pending_t *c = node->children; c; c = c->next, idx++) {
    kids[idx] = c;
    skeys[idx] = femu_slice_from_bytes(c->key, c->key_len);
    (void)rest_identity(idx, n, &ord[idx]);
  }
  if (femu_rtdb_ws_hash_ordered(n, node->hashed) && !rtdb_scala_hash_order(skeys, n, ord)) return false;
  for (size_t i = 0U; i < n; i++) {
    if (ord[i] >= n) return false;
    const ws_pending_t *c = kids[ord[i]];
    ws_path_t child_path;
    if (femu_rtdb_path_child(prefix, c->key, c->key_len, &child_path) != FEMU_RTDB_OK) return false;
    if (!ws_pending_collect(c, &child_path, call, members, cap, count, root_put, root_val)) return false;
    if (*root_put) return true;
  }
  return true;
}

static void ws_apply_pending(ws_t *ws, rest_call_t *call, size_t cap, size_t bytes) {
  femu_rtdb_member_t *members = femu_arena_calloc(call->arena, bytes, 1U);
  if (!members) return;
  size_t count = 0U;
  bool root_put = false;
  const ws_json_t *root_val = NULL;
  ws_path_t root_path;
  femu_rtdb_path_root(&root_path);
  bool collected = ws_pending_collect(ws->pending, &root_path, call, members, cap, &count, &root_put, &root_val);
  int action = ws_pending_output(collected, root_put, count, SIZE_MAX / sizeof(femu_rtdb_json_key_at_t));
  if (action == 1) {
    ws_put(ws, call, 0, root_val, NULL);
    return;
  }
  if (action == 2) {
    femu_rtdb_json_key_at_t *keys = femu_arena_calloc(call->arena, count, sizeof(*keys));
    if (!keys) return;
    for (size_t i = 0; i < count; i++) {
      keys[i].key = members[i].key;
      keys[i].key_len = members[i].key_len;
    }
    ws_json_t update = {.kind = FEMU_RTDB_JSON_OBJECT, .members = members, .count = femu_rtdb_json_sort_members(members, count)};
    femu_rtdb_body_t body = {.json = &update, .order = keys, .order_count = count};
    femu_rtdb_response_t response = {0};
    call->response = &response;
    call->preserve_patch_order = true;
    handle_patch(call, &body);
    call->preserve_patch_order = false;
    femu_rtdb_response_free(&response);
  }
}

void femu_rtdb_ws_disconnect(ws_t *ws, int64_t now, const femu_rtdb_rest_observer_t *observer) {
  if (!ws) return;
  ws_t **link = &ws->db->sockets;
  while (*link && *link != ws) link = &(*link)->next;
  if (*link) *link = ws->next;
  ws->failed = true;
  while (ws->listens) ws_remove(&ws->listens);
  /* Use an unbounded growable arena so multiple individually acked o/om ops never fail the per-request arena cap
   * and still apply atomically in one merged patch matching Rust on_disconnect.rs. */
  femu_arena_t arena;
  if (ws->pending && femu_arena_init(&arena, 65536U)) {
    rest_call_t call = ws_call(ws, &arena, now);
    call.observer = observer;
    size_t leaves = ws_pending_leaf_count(ws->pending);
    size_t bytes = ws_pending_bytes(leaves, sizeof(femu_rtdb_member_t), SIZE_MAX);
    if (bytes) ws_apply_pending(ws, &call, leaves, bytes);
    femu_arena_destroy(&arena);
  }
  ws_pending_free(ws->pending);
  femu_rtdb_text_free(&ws->joined);
  femu_arena_destroy(&ws->identity);
  femu_rtdb_text_free(&ws->host);
  free(ws);
}
