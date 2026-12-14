#include "femu_rules_report.h"
#include "femu_server.h"
#include "femu_auth_internal.h"
#include "femu_clock.h"
#include "femu_session_registry.h"

#include <math.h>
#include <stdarg.h>
#include <strings.h>
#include <time.h>

static void put(femu_sbuf_t *b, const char *s) {
  (void)femu_sbuf_puts(b, s);
}

static void format(femu_sbuf_t *b, const char *fmt, ...) {
  char text[512];
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(text, sizeof(text), fmt, args);
  va_end(args);
  if (n < 0 || (size_t)n >= sizeof(text)) b->oom = true;
  else (void)femu_sbuf_put(b, text, (size_t)n);
}

static void string(femu_sbuf_t *b, femu_slice_t s) {
  if (s.ptr) (void)femu_sbuf_put_json_str(b, s);
  else put(b, "null");
}

static bool eq(femu_slice_t s, const char *text) {
  return femu_slice_eq(s, femu_slice_from_cstr(text));
}

static const char *boolean(bool value) {
  return value ? "true" : "false";
}

static bool finish(femu_sbuf_t *b, femu_server_route_reply_t *reply, uint16_t status, bool html) {
  if (!femu_sbuf_finish_arena(b, &reply->body)) {
    reply->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    status = 500;
    html = false;
  }
  reply->status = status;
  reply->reason = status == 200 ? "OK" : status == 400 ? "Bad Request" :
                  status == 404 ? "Not Found" : status == 409 ? "Conflict" : "Internal Server Error";
  reply->content_type = html ? "text/html; charset=utf-8" : "application/json; charset=utf-8";
  return true;
}

static bool error_reply(femu_sbuf_t *b, femu_server_route_reply_t *reply, uint16_t code, const char *message) {
  b->len = 0;
  format(b, "{\"error\":{\"code\":%u,\"message\":", (unsigned)code);
  string(b, femu_slice_from_cstr(message));
  put(b, "}}");
  return finish(b, reply, code, false);
}

static void position(femu_sbuf_t *b, const femu_cel_position_t *p) {
  format(b, "\"line\":%u,\"column\":%u,\"currentOffset\":%u,\"endOffset\":%u",
         p->line, p->column, p->start, p->end);
}

static void value_json(femu_sbuf_t *b, const femu_cel_observation_t *v, const femu_cel_position_t *p, bool trace) {
  const femu_cel_val_t *a = &v->value;
  switch (a->kind) {
    case FEMU_CEL_VAL_NULL: put(b, trace ? "\"kind\":\"null\"" : "\"nullValue\":null"); break;
    case FEMU_CEL_VAL_BOOL:
      put(b, trace ? "\"kind\":\"bool\",\"bool\":" : "\"boolValue\":");
      put(b, boolean(a->u.bool_v));
      break;
    case FEMU_CEL_VAL_INT:
      put(b, trace ? "\"kind\":\"int\",\"int\":" : "\"intValue\":");
      format(b, "\"%" PRId64 "\"", a->u.int_v);
      break;
    case FEMU_CEL_VAL_FLOAT:
      put(b, trace ? "\"kind\":\"float\",\"float\":" : "\"floatValue\":");
      if (isfinite(a->u.float_v)) format(b, "%.17g", a->u.float_v);
      else put(b, "null");
      break;
    case FEMU_CEL_VAL_STRING:
      put(b, trace ? "\"kind\":\"string\",\"string\":" : "\"stringValue\":");
      string(b, a->u.slice_v);
      if (v->truncated) put(b, ",\"truncated\":true");
      break;
    case FEMU_CEL_VAL_HARD_ERR:
    case FEMU_CEL_VAL_SOFT_ERR:
      put(b, trace ? "\"kind\":\"undefined\",\"cause\":{" : "\"undefined\":{\"sourcePosition\":{");
      position(b, v->cause ? v->cause : p);
      put(b, trace ? ",\"message\":" : "},\"causeMessage\":");
      if (v->member.len) {
        femu_sbuf_t message;
        femu_sbuf_init(&message, b->arena, 0);
        put(&message, v->null_member ? "member " : "missing member ");
        (void)femu_sbuf_put(&message, v->member.ptr, v->member.len);
        if (v->null_member) put(&message, " of null");
        if (message.oom) b->oom = true;
        else string(b, femu_slice_from_bytes(message.buf, message.len));
        femu_sbuf_free(&message);
        put(b, "}");
      } else put(b, a->kind == FEMU_CEL_VAL_HARD_ERR ? "\"evaluation limit exceeded\"}" : "\"evaluation error\"}");
      break;
    default: {
      static const char *const kinds[] = {"bytes", "timestamp", "duration", "latlng", "path", "list",
                                          "set", "map", "map", "map_diff", "namespace"};
      put(b, trace ? "\"kind\":\"composite\",\"type\":" : "\"typeValue\":");
      unsigned index = (unsigned)a->kind - FEMU_CEL_VAL_BYTES;
      string(b, femu_slice_from_cstr(index < sizeof(kinds) / sizeof(*kinds) ? kinds[index] : "unknown"));
    }
  }
}

static void values(femu_sbuf_t *b, const femu_cel_coverage_t *c, uint32_t i, bool trace) {
  if (!c->counts) return;
  const femu_cel_counts_t *node = &c->counts[i];
  bool first = true;
  for (const femu_cel_observation_t *v = node->values; v; v = v->next) {
    if (trace && v->last_request != c->serial) continue;
    put(b, first ? ",\"values\":[" : ",");
    first = false;
    put(b, "{\"value\":{");
    value_json(b, v, &c->positions[i], trace);
    format(b, "},\"count\":%" PRIu64 "}", trace ? v->request_count : v->count);
  }
  if (!first) put(b, "]");
  else if (trace) put(b, ",\"values\":[]");
  uint64_t omitted = trace ? node->request_omitted : node->omitted;
  if (omitted) format(b, ",\"valuesOmitted\":%" PRIu64 ",\"valuesCountMayBeLower\":true", omitted);
}

static uint32_t expressions(femu_sbuf_t *b, const femu_cel_coverage_t *c) {
  uint32_t line = 0;
  put(b, ",\"expressions\":[");
  for (uint32_t i = 0; c->counts && i < c->size; i++) {
    if (c->counts[i].last_request != c->serial) continue;
    if (line) put(b, ",");
    else line = c->positions[i].line;
    put(b, "{");
    position(b, &c->positions[i]);
    values(b, c, i, true);
    put(b, "}");
  }
  put(b, "]");
  return c->evaluated_line ? c->evaluated_line : line;
}

static void decision(femu_sbuf_t *b, const char *method, femu_slice_t path, femu_slice_t uid,
                     bool allowed, bool fs, bool evaluated) {
  format(b, ",\"method\":\"%s\",\"path\":", method);
  string(b, path);
  put(b, ",\"uid\":");
  string(b, uid);
  format(b, ",\"allowed\":%s,\"reason\":", boolean(allowed));
  if (allowed) put(b, "\"\"");
  else {
    femu_sbuf_t reason;
    femu_sbuf_init(&reason, b->arena, 0);
    if (fs) {
      format(&reason, "%s on ", method);
      (void)femu_sbuf_put(&reason, path.ptr, path.len);
      put(&reason, " denied by Security Rules: ");
    }
    put(&reason, evaluated ? "no allow statement evaluated to true" : "no match block covers this path");
    if (reason.oom) b->oom = true;
    else string(b, femu_slice_from_bytes(reason.buf, reason.len));
    femu_sbuf_free(&reason);
  }
}

/* Trace serialization uses a separate arena so collecting diagnostics cannot exhaust the request's budget. */
femu_cel_err_t femu_rules_evaluate(femu_services_t *svc, const femu_cel_ruleset_t *rules,
                                   femu_slice_t project, femu_cel_eval_req_t *req,
                                   femu_arena_t *arena, femu_cel_eval_res_t *res) {
  femu_cel_coverage_t *c = femu_cel_coverage(rules, req->service);
  if (c && femu_cel_coverage_init(c, rules)) req->coverage = c;
  femu_cel_err_t err = femu_cel_evaluate(rules, req, arena, res);
  if (err != FEMU_CEL_OK || !c || !c->tracing || !req->coverage) return err;
  femu_arena_t scratch;
  if (!femu_arena_init_bounded(&scratch, 4096U, 1024U * 1024U)) return err;
  femu_sbuf_t b, path;
  femu_sbuf_init(&b, &scratch, 0);
  femu_sbuf_init(&path, &scratch, 0);
  bool fs = req->service == FEMU_CEL_SERVICE_FIRESTORE;
  size_t first = fs ? 3U : 0U;
  for (size_t i = first; i < req->path_seg_count; i++) {
    if (i > first) put(&path, "/");
    (void)femu_sbuf_put(&path, req->path_segs[i].ptr, req->path_segs[i].len);
  }
  char time[FEMU_RFC3339_MAX_BYTES];
  struct timespec wall = {0};
  (void)clock_gettime(CLOCK_REALTIME, &wall);
  femu_i128_t recorded = femu_i128_from_sec_nanos(wall.tv_sec, (uint32_t)(wall.tv_nsec / 1000000L) * 1000000U);
  if (femu_format_rfc3339(recorded, true, time, NULL) != FEMU_CLOCK_OK) time[0] = 0;
  format(&b, "{\"sequence\":%" PRIu64 ",\"service\":\"%s\",\"recordedAt\":\"%s\"",
         c->sequence + 1U, fs ? "firestore" : "storage", time);
  if (fs && req->path_seg_count > 1) {
    put(&b, ",\"project\":");
    string(&b, project);
    put(&b, ",\"database\":");
    string(&b, req->path_segs[1]);
  }
  static const char *const methods[] = {"get", "list", "create", "update", "delete"};
  decision(&b, (unsigned)req->method < 5 ? methods[req->method] : "unknown",
           path.len ? femu_slice_from_bytes(path.buf, path.len) : femu_slice_from_cstr(""),
           req->auth.present ? req->auth.uid : (femu_slice_t){0}, res->decision == FEMU_CEL_DECISION_ALLOW, fs, res->expressions_evaluated != 0);
  expressions(&b, c);
  put(&b, "}");
  (void)femu_sbuf_put_byte(&b, 0);
  if (!path.oom && !b.oom && b.len <= 1024U * 1024U) {
    femu_cel_trace_t *slot = &c->traces[c->sequence++ % FEMU_CEL_TRACE_CAPACITY];
    free(slot->json);
    slot->json = (char *)b.buf;
    slot->order = ++svc->rules_trace_order;
    b.buf = NULL;
  }
  femu_sbuf_free(&path);
  femu_sbuf_free(&b);
  femu_arena_destroy(&scratch);
  return err;
}

static void node_json(femu_sbuf_t *b, const femu_cel_coverage_t *c, uint32_t i) {
  const femu_cel_position_t *p = &c->positions[i];
  put(b, "{\"sourcePosition\":{");
  position(b, p);
  put(b, "}");
  values(b, c, i, false);
  if (i + 1U < p->after_subtree) {
    put(b, ",\"children\":[");
    for (uint32_t j = i + 1U; j < p->after_subtree; j = c->positions[j].after_subtree) {
      if (j != i + 1U) put(b, ",");
      node_json(b, c, j);
    }
    put(b, "]");
  }
  put(b, "}");
}

static void escape(femu_sbuf_t *b, const uint8_t *s, size_t len, bool script) {
  size_t start = 0;
  for (size_t i = 0; i < len; i++) {
    const char *replacement = NULL;
    if (s[i] == '<') replacement = script ? "\\u003c" : "&lt;";
    if (s[i] == '>') replacement = script ? "\\u003e" : "&gt;";
    if (s[i] == '&') replacement = script ? "\\u0026" : "&amp;";
    if (!replacement) continue;
    (void)femu_sbuf_put(b, s + start, i - start);
    put(b, replacement);
    start = i + 1U;
  }
  if (len > start) (void)femu_sbuf_put(b, s + start, len - start);
}

static void node_html(femu_sbuf_t *b, femu_slice_t source, const femu_cel_coverage_t *c,
                      uint32_t i, size_t *cursor) {
  const femu_cel_position_t *p = &c->positions[i];
  if (p->start < *cursor || p->end > source.len || p->start > p->end) return;
  escape(b, source.ptr + *cursor, p->start - *cursor, false);
  *cursor = p->start;
  const femu_cel_counts_t *n = c->counts ? &c->counts[i] : NULL;
  bool hit = n && (n->values || n->omitted);
  if (hit) {
    put(b, "<span class=\"coverage-expr\" title=\"");
    for (const femu_cel_observation_t *v = n->values; v; v = v->next) {
      const char *label = v->value.kind == FEMU_CEL_VAL_BOOL ? boolean(v->value.u.bool_v) :
                          v->value.kind >= FEMU_CEL_VAL_SOFT_ERR ? "undefined" : "value";
      format(b, "%s x%" PRIu64 " ", label, v->count);
    }
    put(b, "\">");
  }
  for (uint32_t j = i + 1U; j < p->after_subtree; j = c->positions[j].after_subtree)
    node_html(b, source, c, j, cursor);
  if (p->end > *cursor) {
    escape(b, source.ptr + *cursor, p->end - *cursor, false);
    *cursor = p->end;
  }
  if (hit) put(b, "</span>");
}

static int by_source(const void *a, const void *b) {
  const femu_cel_position_t *x = *(const femu_cel_position_t *const *)a;
  const femu_cel_position_t *y = *(const femu_cel_position_t *const *)b;
  return (x->start > y->start) - (x->start < y->start);
}

static bool ends(femu_slice_t path, const char *suffix) {
  size_t n = strlen(suffix);
  return path.len >= n && !memcmp(path.ptr + path.len - n, suffix, n);
}

bool femu_rules_report_data_route(femu_server_t *srv, const femu_http1_req_t *req, bool control_token_ok,
                                  femu_i128_t now, femu_server_route_reply_t *reply) {
  (void)control_token_ok;
  (void)now;
  static const char prefix[] = "/emulator/v1/projects/";
  femu_slice_t path = req->path_raw;
  bool html = ends(path, ":ruleCoverage.html");
  if ((!html && !ends(path, ":ruleCoverage")) || path.len < sizeof(prefix) - 1U ||
      memcmp(path.ptr, prefix, sizeof(prefix) - 1U)) return false;
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 0);
  size_t fixed = sizeof(prefix) - 1U + strlen(html ? ":ruleCoverage.html" : ":ruleCoverage");
  if (!eq(req->method, "GET") || path.len <= fixed || memchr(path.ptr + sizeof(prefix) - 1U, '/', path.len - fixed))
    return error_reply(&b, reply, 400, "INVALID_ARGUMENT : coverage requires GET and a named project");
  femu_services_t *svc = &srv->services;
  femu_cel_coverage_t *c = femu_cel_coverage(svc->active_rules, FEMU_CEL_SERVICE_FIRESTORE);
  femu_slice_t source = femu_slice_from_bytes((const uint8_t *)svc->active_rules_source, svc->active_rules_source_len);
  const femu_cel_position_t **roots = NULL;
  size_t count = 0;
  if (c && c->size) {
    roots = femu_arena_calloc(b.arena, c->size, sizeof(*roots));
    if (!roots) return error_reply(&b, reply, 500, "INTERNAL");
    for (uint32_t i = 0; i < c->size; i = c->positions[i].after_subtree) roots[count++] = &c->positions[i];
    qsort(roots, count, sizeof(*roots), by_source);
  }
  put(&b, "{\"rules\":{\"files\":[");
  if (source.ptr) {
    put(&b, "{\"name\":\"firestore.rules\",\"content\":");
    string(&b, source);
    put(&b, "}");
  }
  put(&b, "]},\"report\":[");
  for (size_t k = 0; k < count; k++) {
    if (k) put(&b, ",");
    node_json(&b, c, (uint32_t)(roots[k] - c->positions));
  }
  put(&b, "]}");
  if (!html) return finish(&b, reply, 200, false);
  femu_sbuf_t page;
  femu_sbuf_init(&page, b.arena, 0);
  put(&page, "<!DOCTYPE html><meta charset=\"utf-8\"><title>Firestore Rule Coverage Report</title>"
             "<style>pre{color:#777}span{color:#164;text-decoration:underline}</style>"
             "<h1>Firestore Rule Coverage Report</h1><pre>");
  size_t cursor = 0;
  for (size_t k = 0; k < count; k++) node_html(&page, source, c, (uint32_t)(roots[k] - c->positions), &cursor);
  if (cursor < source.len) escape(&page, source.ptr + cursor, source.len - cursor, false);
  put(&page, "</pre><script id=\"coverage-data\" type=\"application/json\">");
  if (b.oom) page.oom = true;
  else escape(&page, b.buf, b.len, true);
  put(&page, "</script>");
  femu_sbuf_free(&b);
  return finish(&page, reply, 200, true);
}

static void rules_info(femu_sbuf_t *b, const char *source, uint64_t generation) {
  format(b, ",\"loaded\":%s,\"generation\":\"%" PRIu64 "\",\"source\":", boolean(source != NULL), generation);
  string(b, femu_slice_from_cstr(source));
}

static int newest(const void *a, const void *b) {
  const femu_cel_trace_t *x = a, *y = b;
  return (x->order < y->order) - (x->order > y->order);
}

static void requests(femu_sbuf_t *b, femu_services_t *svc) {
  femu_cel_coverage_t *slots[FEMU_FS_MAX_DATABASE_RULESETS + FEMU_STORAGE_RULE_TARGETS + 2U];
  slots[0] = femu_cel_coverage(svc->active_rules, FEMU_CEL_SERVICE_FIRESTORE);
  slots[1] = svc->storage_targets ? NULL :
      femu_cel_coverage(svc->storage_rules ? svc->storage_rules : svc->active_rules, FEMU_CEL_SERVICE_STORAGE);
  size_t slot_count = svc->fs_db_ruleset_count + 2U;
  femu_slice_t storage_source = femu_slice_from_cstr(svc->storage_rules_source);
  if (svc->storage_targets) {
    for (size_t i = 0; i < FEMU_STORAGE_RULE_TARGETS; i++) {
      const femu_cel_ruleset_t *rules = svc->storage_targets->rules[i];
      if (!rules) continue;
      femu_cel_coverage_t *target = femu_cel_coverage(rules, FEMU_CEL_SERVICE_STORAGE);
      if (!storage_source.ptr) storage_source = target->storage_source;
      slots[slot_count++] = target;
    }
  }
  format(b, "{\"capacity\":%u", FEMU_CEL_TRACE_CAPACITY);
  rules_info(b, svc->active_rules_source, svc->rules_generation);
  put(b, ",\"databases\":[{\"database\":\"(default)\"");
  rules_info(b, svc->active_rules_source, svc->rules_generation);
  put(b, "}");
  for (size_t i = 0; i < svc->fs_db_ruleset_count; i++) {
    const femu_fs_database_ruleset_t *db = &svc->fs_db_rulesets[i];
    slots[i + 2U] = femu_cel_coverage(db->rules, FEMU_CEL_SERVICE_FIRESTORE);
    put(b, ",{\"database\":");
    string(b, femu_slice_from_bytes((const uint8_t *)db->database, db->database_len));
    rules_info(b, db->source, db->generation);
    put(b, "}");
  }
  format(b, "],\"storageLoaded\":%s,\"storageSource\":", boolean(svc->storage_rules != NULL || svc->storage_targets != NULL));
  string(b, storage_source);
  put(b, ",\"requests\":[");
  femu_cel_trace_t *entries = femu_arena_calloc(b->arena, slot_count * FEMU_CEL_TRACE_CAPACITY,
                                                sizeof(*entries));
  if (!entries) {
    b->oom = true;
    return;
  }
  size_t count = 0;
  for (size_t i = 0; i < slot_count; i++) {
    if (!slots[i]) continue;
    slots[i]->tracing = true;
    for (size_t j = 0; j < FEMU_CEL_TRACE_CAPACITY; j++)
      if (slots[i]->traces[j].json) entries[count++] = slots[i]->traces[j];
  }
  qsort(entries, count, sizeof(*entries), newest);
  for (size_t i = 0; i < count && i < FEMU_CEL_TRACE_CAPACITY; i++) {
    if (i) put(b, ",");
    put(b, entries[i].json);
  }
  put(b, "]}");
}

static bool field(const femu_json_val_t *obj, const char *key, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  if (!v || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind != FEMU_JSON_STRING) return false;
  *out = v->u.str_val;
  return true;
}

static bool decimal(const femu_json_val_t *obj, const char *key, uint64_t *number) {
  femu_slice_t s = {0};
  if (!field(obj, key, &s) || !s.len) return false;
  *number = 0;
  for (size_t i = 0; i < s.len; i++) {
    unsigned d = (unsigned)s.ptr[i] - '0';
    if (d > 9 || *number > (UINT64_MAX - d) / 10U) return false;
    *number = *number * 10U + d;
  }
  return true;
}

static bool replay(femu_server_t *srv, femu_sbuf_t *b, const femu_json_val_t *body,
                   femu_i128_t now, femu_server_route_reply_t *reply) {
  femu_services_t *svc = &srv->services;
  femu_slice_t service = femu_slice_from_cstr("firestore"), method = femu_slice_from_cstr("get");
  femu_slice_t database = {0}, path = {0}, uid = {0}, email = {0};
  if (!field(body, "service", &service) || !eq(service, "firestore"))
    return error_reply(b, reply, 400, "INVALID_ARGUMENT : only Firestore Security Rules replay is supported");
  if (!field(body, "method", &method) || method.len != 3 || strncasecmp((const char *)method.ptr, "get", 3))
    return error_reply(b, reply, 400, "INVALID_ARGUMENT : only read-only document get replay is supported");
  if (!field(body, "database", &database)) return error_reply(b, reply, 400, "INVALID_ARGUMENT : database must be a string");
  while (database.len && FEMU_JSON_IS_WS(database.ptr[0])) { database.ptr++; database.len--; }
  while (database.len && FEMU_JSON_IS_WS(database.ptr[database.len - 1U])) database.len--;
  if (!database.len) database = femu_slice_from_cstr("(default)");
  if (memchr(database.ptr, '/', database.len) || database.len > 63)
    return error_reply(b, reply, 400, "INVALID_ARGUMENT : invalid database id");
  if (!field(body, "path", &path) || !path.len) return error_reply(b, reply, 400, "INVALID_ARGUMENT : path is required");
  if (!field(body, "uid", &uid)) return error_reply(b, reply, 400, "INVALID_ARGUMENT : uid must be a string or null");
  if (!uid.len) uid = (femu_slice_t){0};
  if (path.ptr[0] == '/') { path.ptr++; path.len--; }
  femu_sbuf_t name;
  femu_sbuf_init(&name, b->arena, 0);
  format(&name, "projects/%s/", srv->project_id);
  size_t db_start = name.len;
  put(&name, "databases/");
  (void)femu_sbuf_put(&name, database.ptr, database.len);
  put(&name, "/documents/");
  size_t segments = 1;
  for (size_t i = 0; i < path.len; i++) if (path.ptr[i] == '/') segments++;
  if (segments % 2U && !name.oom) {
    size_t offset = path.len >= 9 && !memcmp(path.ptr, "projects/", 9) ? 0 : db_start;
    size_t prefix = name.len - offset;
    if (path.len <= prefix || memcmp(path.ptr, name.buf + offset, prefix)) {
      femu_sbuf_free(&name);
      return error_reply(b, reply, 400, "INVALID_ARGUMENT : invalid document path");
    }
    path.ptr += prefix;
    path.len -= prefix;
  }
  (void)femu_sbuf_put(&name, path.ptr, path.len);
  femu_slice_t full;
  if (!femu_sbuf_finish_arena(&name, &full)) return error_reply(b, reply, 500, "INTERNAL");
  const femu_cel_ruleset_t *rules = femu_services_firestore_ruleset(svc, database);
  if (!rules) return error_reply(b, reply, 409, "FAILED_PRECONDITION : no Firestore ruleset is loaded");
  const char *source = svc->active_rules_source;
  uint64_t generation = svc->rules_generation;
  for (size_t i = 0; i < svc->fs_db_ruleset_count; i++) {
    if (svc->fs_db_rulesets[i].rules == rules) {
      source = svc->fs_db_rulesets[i].source;
      generation = svc->fs_db_rulesets[i].generation;
    }
  }
  femu_cel_auth_t auth = {0};
  if (uid.len) {
    bool found = false;
    auth_user_rec_t user = {0};
    if (!load_user_by_uid(&svc->auth_store, uid, b->arena, &found, &user, NULL))
      return error_reply(b, reply, 500, "INTERNAL");
    if (!found || user.disabled) return error_reply(b, reply, 404, "NOT_FOUND : user not found");
    if (user.email.len) email = user.email;
    femu_sbuf_t token;
    femu_sbuf_init(&token, b->arena, 0);
    put(&token, "{");
    if (user.custom_claims && user.custom_claims->kind == FEMU_JSON_OBJECT && user.custom_claims->u.object_val.count) {
      femu_slice_t claims;
      if (femu_json_write(user.custom_claims, b->arena, &claims) != FEMU_JSON_OK || claims.len < 2) token.oom = true;
      else (void)femu_sbuf_put(&token, claims.ptr + 1, claims.len - 2);
      put(&token, ",");
    }
    put(&token, "\"sub\":");
    string(&token, uid);
    put(&token, ",\"user_id\":");
    string(&token, uid);
    if (email.len) {
      put(&token, ",\"email\":");
      string(&token, email);
      format(&token, ",\"email_verified\":%s", boolean(user.email_verified));
    }
    put(&token, "}");
    femu_slice_t json;
    femu_json_val_t claims;
    if (!femu_sbuf_finish_arena(&token, &json) || femu_json_parse(json, b->arena, &claims) != FEMU_JSON_OK ||
        !femu_rules_auth_from_claims(&claims, b->arena, &auth)) return error_reply(b, reply, 500, "INTERNAL");
  }
  femu_cel_coverage_t local = {0};
  if (!femu_cel_coverage_init(&local, rules)) return error_reply(b, reply, 500, "INTERNAL");
  femu_svc_err_t err = femu_rules_replay_get(svc, full, &auth, now, &local, b->arena);
  if (err != FEMU_SVC_OK && err != FEMU_SVC_ERR_PERMISSION_DENIED) {
    femu_cel_coverage_destroy(&local);
    if (err == FEMU_SVC_ERR_INVALID_ARGUMENT) return error_reply(b, reply, 400, "INVALID_ARGUMENT : invalid document path");
    return error_reply(b, reply, 500, "INTERNAL");
  }
  put(b, "{\"service\":\"firestore\",\"database\":");
  string(b, database);
  format(b, ",\"generation\":\"%" PRIu64 "\",\"source\":", generation);
  string(b, femu_slice_from_cstr(source));
  put(b, ",\"email\":");
  string(b, email);
  decision(b, "get", path, uid, err == FEMU_SVC_OK, true, local.observations != 0);
  uint32_t line = expressions(b, &local);
  if (line) format(b, ",\"evaluatedLine\":%u}", line);
  else put(b, ",\"evaluatedLine\":null}");
  femu_cel_coverage_destroy(&local);
  return finish(b, reply, 200, false);
}

bool femu_rules_report_control_route(femu_server_t *srv, const femu_http1_req_t *req, bool control_token_ok,
                                     femu_i128_t now, femu_server_route_reply_t *reply) {
  (void)control_token_ok;
  static const char prefix[] = "/v1/sessions/";
  size_t start = sizeof(prefix) - 1U;
  femu_slice_t path = req->path_raw;
  if (path.len <= start || memcmp(path.ptr, prefix, start)) return false;
  const uint8_t *slash = memchr(path.ptr + start, '/', path.len - start);
  if (!slash) return false;
  femu_slice_t session = femu_slice_from_bytes(path.ptr + start, (size_t)(slash - (path.ptr + start)));
  femu_slice_t action = femu_slice_from_bytes(slash, path.len - start - session.len);
  bool clear = eq(action, "/rules/diagnostics:clear"), play = eq(action, "/rules/replay");
  bool list = eq(action, "/rules/requests");
  if (!list && !play && !clear && !eq(action, "/rules/diagnostics")) return false;
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 0);
  if (!eq(session, "default")) {
    if (!srv->sessions || !femu_sessions_project(srv->sessions, session))
      return error_reply(&b, reply, 404, "NOT_FOUND : no session");
    return error_reply(&b, reply, 400, "FAILED_PRECONDITION : Firestore rule diagnostics belong to the default session");
  }
  if (!eq(req->method, play || clear ? "POST" : "GET"))
    return error_reply(&b, reply, 400, play ? "INVALID_ARGUMENT : Security Rules replay uses POST" :
                       list ? "INVALID_ARGUMENT : the request trace is read with GET" :
                       "INVALID_ARGUMENT : diagnostic inspection uses GET and explicit clear uses POST");
  femu_services_t *svc = &srv->services;
  if (list) {
    requests(&b, svc);
    return finish(&b, reply, 200, false);
  }
  femu_cel_coverage_t *c = femu_cel_coverage(svc->active_rules, FEMU_CEL_SERVICE_FIRESTORE);
  if (play || clear) {
    femu_json_val_t body;
    if (femu_json_parse(req->body, b.arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT)
      return error_reply(&b, reply, 400, "INVALID_ARGUMENT : body must be a JSON object");
    if (play) return replay(srv, &b, &body, now, reply);
    uint64_t gen, interval;
    if (!decimal(&body, "expectedGeneration", &gen) || !decimal(&body, "expectedInterval", &interval))
      return error_reply(&b, reply, 400, "INVALID_ARGUMENT : expectedGeneration and expectedInterval must be decimal u64 strings");
    if (gen != svc->rules_generation || interval != svc->rules_interval || interval == UINT64_MAX)
      return error_reply(&b, reply, 409, "FAILED_PRECONDITION : stale rules generation or interval");
    if (c) {
      bool tracing = c->tracing;
      uint64_t sequence = c->sequence;
      const femu_cel_position_t *positions = c->positions;
      uint32_t size = c->size;
      femu_cel_coverage_destroy(c);
      c->positions = positions;
      c->size = size;
      c->tracing = tracing;
      c->sequence = sequence;
    }
    svc->rules_interval++;
  }
  unsigned traces = 0;
  if (c) for (unsigned i = 0; i < FEMU_CEL_TRACE_CAPACITY; i++) traces += c->traces[i].json != NULL;
  format(&b, "{\"service\":\"firestore\",\"loaded\":%s,\"generation\":\"%" PRIu64 "\",\"interval\":\"%" PRIu64 "\"",
         boolean(c != NULL), svc->rules_generation, svc->rules_interval);
  format(&b, ",\"expressionCount\":%" PRIu64 ",\"distinctValueCount\":%" PRIu64 ",\"observationCount\":%" PRIu64
         ",\"estimatedCoverageBytes\":%" PRIu64 ",\"requestTraceCount\":%u,\"requestTraceCapacity\":%u}",
         c ? c->expressions : 0, c ? c->distinct : 0, c ? c->observations : 0, c ? c->bytes : 0, traces, FEMU_CEL_TRACE_CAPACITY);
  return finish(&b, reply, 200, false);
}
