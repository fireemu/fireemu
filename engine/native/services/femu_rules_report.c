#include "femu_rules_report.h"
#include "femu_firestore_admin.h"
#include "femu_server.h"
#include "femu_auth_internal.h"
#include "femu_clock.h"
#include "femu_session_registry.h"
#include "femu_fs_json_syntax.h"
#include "femu_pretty_scan.h"
#include "femu_report_decisions.h"
#include "femu_report_policy.h"
#include "femu_report_scan.h"
#include "femu_report_text.h"
#include "femu_storage_versions_scan.h"
#include "femu_svc_same.h"
#include "femu_svc_ascii.h"

#include <math.h>
#include <stdarg.h>
#include <strings.h>
#include <time.h>

_Static_assert(FEMU_CEL_VAL_BYTES == 6 && FEMU_CEL_VAL_NAMESPACE == 16 && FEMU_CEL_VAL_HARD_ERR == 18, "CEL kinds used by the trace policy.");
_Static_assert(FEMU_CEL_METHOD_GET == 0 && FEMU_CEL_METHOD_LIST == 1 && FEMU_CEL_METHOD_CREATE == 2 && FEMU_CEL_METHOD_UPDATE == 3 && FEMU_CEL_METHOD_DELETE == 4, "CEL methods used by the trace policy.");
_Static_assert(FEMU_CEL_OK == 0 && FEMU_CEL_TRACE_CAPACITY == 100U, "Trace slot sentinel.");
_Static_assert(FEMU_FS_MAX_DATABASE_RULESETS == 4096U && FEMU_STORAGE_RULE_TARGETS == 64U, "Trace sources per service.");
_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_STRING == 4, "Optional field kinds.");
_Static_assert(FEMU_SVC_OK == 0 && FEMU_SVC_ERR_INVALID_ARGUMENT == 2 && FEMU_SVC_ERR_PERMISSION_DENIED == 7, "Replay outcomes.");

static void format(femu_sbuf_t *b, const char *fmt, ...) {
  char text[512];
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(text, sizeof(text), fmt, args);
  va_end(args);
  if (!femu_pretty_fits(n, sizeof(text))) b->oom = true;
  else (void)femu_sbuf_put(b, text, (size_t)n);
}

static void string(femu_sbuf_t *b, femu_slice_t s) {
  if (s.ptr) (void)femu_sbuf_put_json_str(b, s);
  else femu_sbuf_puts(b, "null");
}

static bool finish(femu_sbuf_t *b, femu_server_route_reply_t *reply, uint16_t status, bool html) {
  bool copied = femu_sbuf_finish_arena(b, &reply->body);
  if (!copied) reply->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
  reply->status = femu_report_finish(status, html, copied, &html);
  reply->reason = femu_report_reason(reply->status);
  reply->content_type = html ? "text/html; charset=utf-8" : "application/json; charset=utf-8";
  return true;
}

static bool error_reply(femu_sbuf_t *b, femu_server_route_reply_t *reply, uint16_t code, const char *message) {
  b->len = 0;
  format(b, "{\"error\":{\"code\":%u,\"message\":", (unsigned)code);
  string(b, femu_slice_from_cstr(message));
  femu_sbuf_puts(b, "}}");
  return finish(b, reply, code, false);
}

static void position(femu_sbuf_t *b, const femu_cel_position_t *p) {
  format(b, "\"line\":%u,\"column\":%u,\"currentOffset\":%u,\"endOffset\":%u",
         p->line, p->column, p->start, p->end);
}

static void value_json(femu_sbuf_t *b, const femu_cel_observation_t *v, const femu_cel_position_t *p, bool trace) {
  const femu_cel_val_t *a = &v->value;
  switch (a->kind) {
    case FEMU_CEL_VAL_NULL: femu_sbuf_puts(b, trace ? "\"kind\":\"null\"" : "\"nullValue\":null"); break;
    case FEMU_CEL_VAL_BOOL:
      femu_sbuf_puts(b, trace ? "\"kind\":\"bool\",\"bool\":" : "\"boolValue\":");
      femu_sbuf_puts(b, femu_report_boolean(a->u.bool_v));
      break;
    case FEMU_CEL_VAL_INT:
      femu_sbuf_puts(b, trace ? "\"kind\":\"int\",\"int\":" : "\"intValue\":");
      format(b, "\"%" PRId64 "\"", a->u.int_v);
      break;
    case FEMU_CEL_VAL_FLOAT: {
      femu_sbuf_puts(b, trace ? "\"kind\":\"float\",\"float\":" : "\"floatValue\":");
      char num[FEMU_JSON_F64_MAX_BYTES];
      size_t n = isfinite(a->u.float_v) ? femu_json_format_f64(a->u.float_v, num) : 0U;
      if (n > 0U) (void)femu_sbuf_put(b, num, n);
      else femu_sbuf_puts(b, "null");
      break;
    }
    case FEMU_CEL_VAL_STRING:
      femu_sbuf_puts(b, trace ? "\"kind\":\"string\",\"string\":" : "\"stringValue\":");
      string(b, a->u.slice_v);
      if (v->truncated) femu_sbuf_puts(b, ",\"truncated\":true");
      break;
    case FEMU_CEL_VAL_HARD_ERR:
    case FEMU_CEL_VAL_SOFT_ERR: {
      uint32_t error = femu_report_error(a->kind, v->member.len, v->null_member);
      femu_sbuf_puts(b, trace ? "\"kind\":\"undefined\",\"cause\":{" : "\"undefined\":{\"sourcePosition\":{");
      position(b, v->cause ? v->cause : p);
      femu_sbuf_puts(b, trace ? ",\"message\":" : "},\"causeMessage\":");
      if (error == REPORT_NULL_MEMBER || error == REPORT_MISSING_MEMBER) {
        femu_sbuf_t message;
        femu_sbuf_init(&message, b->arena, 0);
        femu_sbuf_puts(&message, error == REPORT_NULL_MEMBER ? "member " : "missing member ");
        (void)femu_sbuf_put(&message, v->member.ptr, v->member.len);
        if (error == REPORT_NULL_MEMBER) femu_sbuf_puts(&message, " of null");
        if (message.oom) b->oom = true;
        else string(b, femu_slice_from_bytes(message.buf, message.len));
        femu_sbuf_free(&message);
        femu_sbuf_puts(b, "}");
      } else femu_sbuf_puts(b, error == REPORT_EVAL_LIMIT ? "\"evaluation limit exceeded\"}" : "\"evaluation error\"}");
      break;
    }
    default: {
      static const char *const kinds[] = {"bytes", "timestamp", "duration", "latlng", "path", "list",
                                          "set", "map", "map", "map_diff", "namespace", "unknown"};
      femu_sbuf_puts(b, trace ? "\"kind\":\"composite\",\"type\":" : "\"typeValue\":");
      string(b, femu_slice_from_cstr(kinds[femu_report_composite(a->kind)]));
    }
  }
}

static void values(femu_sbuf_t *b, const femu_cel_coverage_t *c, uint32_t i, bool trace) {
  if (!c->counts) return;
  const femu_cel_counts_t *node = &c->counts[i];
  bool first = true;
  for (const femu_cel_observation_t *v = node->values; v; v = v->next) {
    uint64_t count;
    if (!femu_report_value(trace, v->last_request, c->serial, v->count, v->request_count, &count)) continue;
    femu_sbuf_puts(b, first ? ",\"values\":[" : ",");
    first = false;
    femu_sbuf_puts(b, "{\"value\":{");
    value_json(b, v, &c->positions[i], trace);
    format(b, "},\"count\":%" PRIu64 "}", count);
  }
  if (!first) femu_sbuf_puts(b, "]");
  else if (trace) femu_sbuf_puts(b, ",\"values\":[]");
  uint64_t omitted = trace ? node->request_omitted : node->omitted;
  if (omitted) format(b, ",\"valuesOmitted\":%" PRIu64 ",\"valuesCountMayBeLower\":true", omitted);
}

static uint32_t expressions(femu_sbuf_t *b, const femu_cel_coverage_t *c) {
  uint32_t line = 0;
  femu_sbuf_puts(b, ",\"expressions\":[");
  for (uint32_t i = 0; c->counts && i < c->size; i++) {
    uint32_t next;
    if (!femu_report_expression(c->counts[i].last_request, c->serial, line, c->positions[i].line, &next)) continue;
    if (line) femu_sbuf_puts(b, ",");
    line = next;
    femu_sbuf_puts(b, "{");
    position(b, &c->positions[i]);
    values(b, c, i, true);
    femu_sbuf_puts(b, "}");
  }
  femu_sbuf_puts(b, "]");
  return c->evaluated_line ? c->evaluated_line : line;
}

static void decision(femu_sbuf_t *b, const char *method, femu_slice_t path, femu_slice_t uid,
                     bool allowed, bool fs, bool evaluated) {
  format(b, ",\"method\":\"%s\",\"path\":", method);
  string(b, path);
  femu_sbuf_puts(b, ",\"uid\":");
  string(b, uid);
  format(b, ",\"allowed\":%s,\"reason\":", femu_report_boolean(allowed));
  bool show_path;
  uint32_t kind = femu_report_reason_fields(allowed, fs, evaluated, &show_path);
  if (kind == REPORT_ALLOWED) femu_sbuf_puts(b, "\"\"");
  else {
    femu_sbuf_t reason;
    femu_sbuf_init(&reason, b->arena, 0);
    if (show_path) {
      format(&reason, "%s on ", method);
      (void)femu_sbuf_put(&reason, path.ptr, path.len);
      femu_sbuf_puts(&reason, " denied by Security Rules: ");
    }
    femu_sbuf_puts(&reason, kind == REPORT_DENIED ? "no allow statement evaluated to true" : "no match block covers this path");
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
  if (c && req->service == FEMU_CEL_SERVICE_FIRESTORE && req->path_seg_count >= 2U) {
    femu_slice_t db = req->path_segs[1];
    if (!femu_report_project(rules == femu_services_firestore_ruleset(svc, (femu_slice_t){0}, db),
                             !svc->project_id.len || femu_slice_eq(project, svc->project_id),
                             rules != svc->active_rules || femu_slice_eq(db, femu_slice_from_cstr("(default)"))))
      c = NULL;
  }
  if (c && femu_cel_coverage_init(c, rules)) req->coverage = c;
  femu_cel_err_t err = femu_cel_evaluate(rules, req, arena, res);
  if (!femu_report_trace_allowed(err, c && c->tracing, req->coverage != NULL)) return err;
  femu_arena_t scratch;
  if (!femu_arena_init_bounded(&scratch, 4096U, 1024U * 1024U)) return err;
  femu_sbuf_t b, path;
  femu_sbuf_init_heap(&b, &scratch, 0);
  femu_sbuf_init(&path, &scratch, 0);
  bool fs = req->service == FEMU_CEL_SERVICE_FIRESTORE;
  bool show_database;
  size_t first = femu_report_path_start(fs, req->path_seg_count, &show_database);
  for (size_t i = first; i < req->path_seg_count; i++) {
    if (i > first) femu_sbuf_puts(&path, "/");
    (void)femu_sbuf_put(&path, req->path_segs[i].ptr, req->path_segs[i].len);
  }
  char time[FEMU_RFC3339_MAX_BYTES];
  struct timespec wall = {0};
  (void)clock_gettime(CLOCK_REALTIME, &wall);
  femu_i128_t recorded = femu_i128_from_sec_nanos(wall.tv_sec, femu_report_timestamp((uint32_t)wall.tv_nsec));
  if (femu_format_rfc3339(recorded, true, time, NULL) != FEMU_CLOCK_OK) time[0] = 0;
  format(&b, "{\"sequence\":%" PRIu64 ",\"service\":\"%s\",\"recordedAt\":\"%s\"",
         c->sequence + 1U, fs ? "firestore" : "storage", time);
  if (show_database) {
    femu_sbuf_puts(&b, ",\"project\":");
    string(&b, project);
    femu_sbuf_puts(&b, ",\"database\":");
    string(&b, req->path_segs[1]);
  }
  decision(&b, femu_report_method(req->method),
           path.len ? femu_slice_from_bytes(path.buf, path.len) : femu_slice_from_cstr(""),
           req->auth.present ? req->auth.uid : (femu_slice_t){0}, res->decision == FEMU_CEL_DECISION_ALLOW, fs, res->expressions_evaluated != 0);
  expressions(&b, c);
  femu_sbuf_puts(&b, "}");
  (void)femu_sbuf_put_byte(&b, 0);
  uint32_t at = femu_report_trace_slot(path.oom, b.oom, b.len, c->sequence);
  if (at < FEMU_CEL_TRACE_CAPACITY) {
    femu_cel_trace_t *slot = &c->traces[at];
    c->sequence++;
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
  femu_sbuf_puts(b, "{\"sourcePosition\":{");
  position(b, p);
  femu_sbuf_puts(b, "}");
  values(b, c, i, false);
  if (i + 1U < p->after_subtree) {
    femu_sbuf_puts(b, ",\"children\":[");
    for (uint32_t j = i + 1U; j < p->after_subtree; j = c->positions[j].after_subtree) {
      if (j != i + 1U) femu_sbuf_puts(b, ",");
      node_json(b, c, j);
    }
    femu_sbuf_puts(b, "]");
  }
  femu_sbuf_puts(b, "}");
}

static void escape(femu_sbuf_t *b, const uint8_t *s, size_t len, bool script) {
  for (size_t start = 0; start < len;) {
    size_t end = femu_pretty_escape_at(s, start, len, true);
    (void)femu_sbuf_put(b, s + start, end - start);
    if (end == len) break;
    femu_sbuf_puts(b, femu_pretty_replacement(s[end], script));
    start = end + 1U;
  }
}

static void node_html(femu_sbuf_t *b, femu_slice_t source, const femu_cel_coverage_t *c,
                      uint32_t i, size_t *cursor) {
  const femu_cel_position_t *p = &c->positions[i];
  size_t gap;
  if (!femu_report_html_span(*cursor, p->start, p->end, source.len, &gap)) return;
  escape(b, source.ptr + *cursor, gap, false);
  *cursor = p->start;
  const femu_cel_counts_t *n = c->counts ? &c->counts[i] : NULL;
  bool hit = n && (n->values || n->omitted);
  if (hit) {
    femu_sbuf_puts(b, "<span class=\"coverage-expr\" title=\"");
    for (const femu_cel_observation_t *v = n->values; v; v = v->next) {
      const char *label = v->value.kind == FEMU_CEL_VAL_BOOL ? femu_report_boolean(v->value.u.bool_v) :
                          v->value.kind == FEMU_CEL_VAL_SOFT_ERR || v->value.kind == FEMU_CEL_VAL_HARD_ERR ? "undefined" : "value";
      format(b, "%s x%" PRIu64 " ", label, v->count);
    }
    femu_sbuf_puts(b, "\">");
  }
  for (uint32_t j = i + 1U; j < p->after_subtree; j = c->positions[j].after_subtree)
    node_html(b, source, c, j, cursor);
  if (p->end > *cursor) {
    escape(b, source.ptr + *cursor, p->end - *cursor, false);
    *cursor = p->end;
  }
  if (hit) femu_sbuf_puts(b, "</span>");
}

static int by_source(const void *a, const void *b) {
  const femu_cel_position_t *x = *(const femu_cel_position_t *const *)a;
  const femu_cel_position_t *y = *(const femu_cel_position_t *const *)b;
  return femu_report_order(x->start, y->start, false);
}

bool femu_rules_report_data_route(femu_server_t *srv, const femu_http1_req_t *req, bool control_token_ok,
                                  femu_i128_t now, femu_server_route_reply_t *reply) {
  (void)control_token_ok;
  (void)now;
  static const char prefix[] = "/emulator/v1/projects/";
  femu_slice_t path = req->path_raw;
  static const uint8_t html_suffix[] = ":ruleCoverage.html", json_suffix[] = ":ruleCoverage";
  bool html = femu_fs_json_syntax_ends_with(path.ptr, path.len, html_suffix, sizeof(html_suffix) - 1U);
  bool matches = (html || femu_fs_json_syntax_ends_with(path.ptr, path.len, json_suffix, sizeof(json_suffix) - 1U)) &&
                 femu_svc_prefix(path.ptr, path.len, (const uint8_t *)prefix, sizeof(prefix) - 1U);
  if (!matches) return false;
  femu_rest_path_t route = {0};
  femu_wire_err_t parsed = femu_rest_split_and_decode_path(path, &srv->scratch_arena, &route);
  bool get = femu_slice_eq(req->method, femu_slice_from_cstr("GET"));
  bool named = parsed == FEMU_WIRE_OK && route.segment_count == 6U &&
               femu_slice_eq(route.segments[4], femu_slice_from_cstr("databases")) &&
               femu_fs_database_id_creatable(route.segments[5]);
  uint16_t status = femu_report_coverage_action(matches, get, parsed == FEMU_WIRE_OK && route.segment_count >= 4U && route.segments[3].len,
                                                route.segment_count, named);
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 0);
  if (parsed == FEMU_WIRE_ERR_OOM) return error_reply(&b, reply, 500, "INTERNAL");
  if (status == 400U)
    return error_reply(&b, reply, 400, "INVALID_ARGUMENT : coverage requires GET and a named project");
  femu_services_t *svc = &srv->services;
  femu_slice_t project = route.segments[3];
  femu_slice_t database = named ? route.segments[5] : femu_slice_from_cstr("(default)");
  const femu_cel_ruleset_t *rules = femu_services_firestore_ruleset(svc, project, database);
  bool local = femu_slice_eq(project, femu_slice_from_cstr(srv->project_id));
  if (rules && !femu_report_project(rules == femu_services_firestore_ruleset(svc, (femu_slice_t){0}, database),
                                    local, rules != svc->active_rules || femu_slice_eq(database, femu_slice_from_cstr("(default)"))))
    rules = NULL;
  femu_cel_coverage_t *c = femu_cel_coverage(rules, FEMU_CEL_SERVICE_FIRESTORE);
  femu_slice_t source = {0};
  if (rules && rules == svc->active_rules)
    source = femu_slice_from_bytes((const uint8_t *)svc->active_rules_source, svc->active_rules_source_len);
  for (size_t i = 0; rules && i < svc->fs_db_ruleset_count; ++i) {
    const femu_fs_database_ruleset_t *entry = &svc->fs_db_rulesets[i];
    if (entry->rules == rules) source = femu_slice_from_bytes((const uint8_t *)entry->source, entry->source_len);
  }
  const femu_cel_position_t **roots = NULL;
  size_t count = 0;
  if (c && c->size) {
    roots = femu_arena_calloc(b.arena, c->size, sizeof(*roots));
    if (!roots) return error_reply(&b, reply, 500, "INTERNAL");
    for (uint32_t i = 0; i < c->size; i = c->positions[i].after_subtree) roots[count++] = &c->positions[i];
    qsort(roots, count, sizeof(*roots), by_source);
  }
  femu_sbuf_puts(&b, "{\"rules\":{\"files\":[");
  if (source.ptr) {
    femu_sbuf_puts(&b, "{\"name\":\"firestore.rules\",\"content\":");
    string(&b, source);
    femu_sbuf_puts(&b, "}");
  }
  femu_sbuf_puts(&b, "]},\"report\":[");
  for (size_t k = 0; k < count; k++) {
    if (k) femu_sbuf_puts(&b, ",");
    node_json(&b, c, (uint32_t)(roots[k] - c->positions));
  }
  femu_sbuf_puts(&b, "]}");
  if (!html) return finish(&b, reply, 200, false);
  femu_sbuf_t page;
  femu_sbuf_init(&page, b.arena, 0);
  femu_sbuf_puts(&page, "<!DOCTYPE html><meta charset=\"utf-8\"><title>Firestore Rule Coverage Report</title>"
             "<style>pre{color:#777}span{color:#164;text-decoration:underline}</style>"
             "<h1>Firestore Rule Coverage Report</h1><pre>");
  size_t cursor = 0;
  for (size_t k = 0; k < count; k++) node_html(&page, source, c, (uint32_t)(roots[k] - c->positions), &cursor);
  if (cursor < source.len) escape(&page, source.ptr + cursor, source.len - cursor, false);
  femu_sbuf_puts(&page, "</pre><script id=\"coverage-data\" type=\"application/json\">");
  if (b.oom) page.oom = true;
  else escape(&page, b.buf, b.len, true);
  femu_sbuf_puts(&page, "</script>");
  femu_sbuf_free(&b);
  return finish(&page, reply, 200, true);
}

static void rules_info(femu_sbuf_t *b, const char *source, uint64_t generation) {
  format(b, ",\"loaded\":%s,\"generation\":\"%" PRIu64 "\",\"source\":", femu_report_boolean(source != NULL), generation);
  string(b, femu_slice_from_cstr(source));
}

static int newest(const void *a, const void *b) {
  const femu_cel_trace_t *x = a, *y = b;
  return femu_report_order(x->order, y->order, true);
}

static void requests(femu_sbuf_t *b, femu_services_t *svc) {
  size_t capacity = femu_report_slots(svc->fs_db_ruleset_count, FEMU_STORAGE_RULE_TARGETS);
  femu_cel_coverage_t **slots = femu_arena_calloc(b->arena, capacity, sizeof(*slots));
  if (!capacity || !slots) { b->oom = true; return; }
  slots[0] = femu_cel_coverage(svc->active_rules, FEMU_CEL_SERVICE_FIRESTORE);
  slots[1] = svc->storage_targets ? NULL :
      femu_cel_coverage(svc->storage_rules ? svc->storage_rules : svc->active_rules, FEMU_CEL_SERVICE_STORAGE);
  size_t slot_count = femu_report_slots(svc->fs_db_ruleset_count, 0U);
  size_t buckets = 0U;
  if (!slot_count) { b->oom = true; return; }
  femu_slice_t storage_source = femu_slice_from_cstr(svc->storage_rules_source);
  if (svc->storage_targets) {
    for (size_t i = 0; i < FEMU_STORAGE_RULE_TARGETS; i++) {
      const femu_cel_ruleset_t *rules = svc->storage_targets->rules[i];
      if (!rules) continue;
      femu_cel_coverage_t *target = femu_cel_coverage(rules, FEMU_CEL_SERVICE_STORAGE);
      if (!storage_source.ptr) storage_source = target->storage_source;
      size_t next = femu_report_slots(svc->fs_db_ruleset_count, ++buckets);
      if (!next) { b->oom = true; return; }
      slots[slot_count] = target;
      slot_count = next;
    }
  }
  format(b, "{\"capacity\":%u", FEMU_CEL_TRACE_CAPACITY);
  rules_info(b, svc->active_rules_source, svc->rules_generation);
  femu_sbuf_puts(b, ",\"databases\":[{\"database\":\"(default)\"");
  rules_info(b, svc->active_rules_source, svc->rules_generation);
  femu_sbuf_puts(b, "}");
  for (size_t i = 0; i < svc->fs_db_ruleset_count; i++) {
    const femu_fs_database_ruleset_t *db = &svc->fs_db_rulesets[i];
    if (db->project_len && !femu_slice_eq(svc->project_id, femu_slice_from_bytes((const uint8_t *)db->project, db->project_len)))
      continue;
    slots[i + 2U] = femu_cel_coverage(db->rules, FEMU_CEL_SERVICE_FIRESTORE);
    femu_sbuf_puts(b, ",{\"database\":");
    string(b, femu_slice_from_bytes((const uint8_t *)db->database, db->database_len));
    rules_info(b, db->source, db->generation);
    femu_sbuf_puts(b, "}");
  }
  format(b, "],\"storageLoaded\":%s,\"storageSource\":", femu_report_boolean(svc->storage_rules != NULL || svc->storage_targets != NULL));
  string(b, storage_source);
  femu_sbuf_puts(b, ",\"requests\":[");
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
    if (i) femu_sbuf_puts(b, ",");
    femu_sbuf_puts(b, entries[i].json);
  }
  femu_sbuf_puts(b, "]}");
}

static bool field(const femu_json_val_t *obj, const char *key, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  uint32_t action = femu_report_field_action(v ? v->kind : FEMU_JSON_NULL, v != NULL);
  if (action != REPORT_FIELD_STRING) return action == REPORT_FIELD_DEFAULT;
  *out = v->u.str_val;
  return true;
}

static bool decimal(const femu_json_val_t *obj, const char *key, uint64_t *number) {
  femu_slice_t s = {0};
  if (!field(obj, key, &s) || !s.len) return false;
  return femu_svc_decimal_bounded(s.ptr, 0U, s.len, UINT64_MAX, number);
}

static bool replay(femu_server_t *srv, femu_sbuf_t *b, const femu_json_val_t *body,
                   femu_i128_t now, femu_server_route_reply_t *reply) {
  femu_services_t *svc = &srv->services;
  femu_slice_t service = femu_slice_from_cstr("firestore"), method = femu_slice_from_cstr("get");
  femu_slice_t database = {0}, path = {0}, uid = {0}, email = {0};
  if (!field(body, "service", &service) || !femu_slice_eq(service, femu_slice_from_cstr("firestore")))
    return error_reply(b, reply, 400, "INVALID_ARGUMENT : only Firestore Security Rules replay is supported");
  if (!field(body, "method", &method) || method.len != 3 || strncasecmp((const char *)method.ptr, "get", 3))
    return error_reply(b, reply, 400, "INVALID_ARGUMENT : only read-only document get replay is supported");
  if (!field(body, "database", &database)) return error_reply(b, reply, 400, "INVALID_ARGUMENT : database must be a string");
  if (database.len) {
    size_t lo = femu_storage_vs_blank_end(database.ptr, 0U, database.len);
    size_t hi = femu_storage_vs_blank_start(database.ptr, lo, database.len);
    database = femu_slice_from_bytes(database.ptr + lo, hi - lo);
  }
  if (!database.len) database = femu_slice_from_cstr("(default)");
  if (!femu_report_database(database.ptr, database.len))
    return error_reply(b, reply, 400, "INVALID_ARGUMENT : invalid database id");
  if (!field(body, "path", &path) || !path.len) return error_reply(b, reply, 400, "INVALID_ARGUMENT : path is required");
  if (!field(body, "uid", &uid)) return error_reply(b, reply, 400, "INVALID_ARGUMENT : uid must be a string or null");
  if (!uid.len) uid = (femu_slice_t){0};
  if (path.ptr[0] == '/') { path.ptr++; path.len--; }
  femu_sbuf_t name;
  femu_sbuf_init(&name, b->arena, 0);
  format(&name, "projects/%s/", srv->project_id);
  size_t db_start = name.len;
  femu_sbuf_puts(&name, "databases/");
  (void)femu_sbuf_put(&name, database.ptr, database.len);
  femu_sbuf_puts(&name, "/documents/");
  if (!name.oom && femu_report_needs_prefix(path.ptr, path.len)) {
    bool absolute = femu_svc_prefix(path.ptr, path.len, (const uint8_t *)"projects/", 9U);
    size_t offset, prefix;
    if (!femu_report_prefix_span(path.len, name.len, db_start, absolute, &offset, &prefix) ||
        !femu_svc_prefix(path.ptr, path.len, name.buf + offset, prefix)) {
      femu_sbuf_free(&name);
      return error_reply(b, reply, 400, "INVALID_ARGUMENT : invalid document path");
    }
    path.ptr += prefix;
    path.len -= prefix;
  }
  (void)femu_sbuf_put(&name, path.ptr, path.len);
  femu_slice_t full;
  if (!femu_sbuf_finish_arena(&name, &full)) return error_reply(b, reply, 500, "INTERNAL");
  const femu_cel_ruleset_t *rules = femu_services_firestore_ruleset(svc, femu_slice_from_cstr(srv->project_id), database);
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
    bool loaded = load_user_by_uid(&svc->auth_store, uid, b->arena, &found, &user, NULL);
    uint16_t status = femu_report_replay_user(loaded, found, found && user.disabled);
    if (status == 500U) return error_reply(b, reply, 500, "INTERNAL");
    if (status == 404U) return error_reply(b, reply, 404, "NOT_FOUND : user not found");
    if (user.email.len) email = user.email;
    femu_sbuf_t token;
    femu_sbuf_init(&token, b->arena, 0);
    femu_sbuf_puts(&token, "{");
    if (user.custom_claims && user.custom_claims->kind == FEMU_JSON_OBJECT && user.custom_claims->u.object_val.count) {
      femu_slice_t claims = {0};
      size_t bytes;
      bool encoded = femu_json_write(user.custom_claims, b->arena, &claims) == FEMU_JSON_OK;
      if (!femu_report_claim_bytes(encoded, claims.len, &bytes)) token.oom = true;
      else (void)femu_sbuf_put(&token, claims.ptr + 1, bytes);
      femu_sbuf_puts(&token, ",");
    }
    femu_sbuf_puts(&token, "\"sub\":");
    string(&token, uid);
    femu_sbuf_puts(&token, ",\"user_id\":");
    string(&token, uid);
    if (email.len) {
      femu_sbuf_puts(&token, ",\"email\":");
      string(&token, email);
      format(&token, ",\"email_verified\":%s", femu_report_boolean(user.email_verified));
    }
    femu_sbuf_puts(&token, "}");
    femu_slice_t json;
    femu_json_val_t claims;
    if (!femu_sbuf_finish_arena(&token, &json) || femu_json_parse(json, b->arena, &claims) != FEMU_JSON_OK ||
        !femu_rules_auth_from_claims(&claims, b->arena, &auth)) return error_reply(b, reply, 500, "INTERNAL");
  }
  femu_cel_coverage_t local = {0};
  if (!femu_cel_coverage_init(&local, rules)) return error_reply(b, reply, 500, "INTERNAL");
  femu_svc_err_t err = femu_rules_replay_get(svc, full, &auth, now, &local, b->arena);
  uint16_t status = femu_report_replay_status(err);
  if (status != 200U) {
    femu_cel_coverage_destroy(&local);
    if (status == 400U) return error_reply(b, reply, 400, "INVALID_ARGUMENT : invalid document path");
    return error_reply(b, reply, 500, "INTERNAL");
  }
  femu_sbuf_puts(b, "{\"service\":\"firestore\",\"database\":");
  string(b, database);
  format(b, ",\"generation\":\"%" PRIu64 "\",\"source\":", generation);
  string(b, femu_slice_from_cstr(source));
  femu_sbuf_puts(b, ",\"email\":");
  string(b, email);
  decision(b, "get", path, uid, err == FEMU_SVC_OK, true, local.observations != 0);
  uint32_t line = expressions(b, &local);
  if (line) format(b, ",\"evaluatedLine\":%u}", line);
  else femu_sbuf_puts(b, ",\"evaluatedLine\":null}");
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
  size_t slash = femu_svc_find(path.ptr, start, path.len, '/');
  if (slash == path.len) return false;
  femu_slice_t session = femu_slice_from_bytes(path.ptr + start, slash - start);
  femu_slice_t action = femu_slice_from_bytes(path.ptr + slash, path.len - slash);
  uint32_t op = femu_report_operation(femu_slice_eq(action, femu_slice_from_cstr("/rules/diagnostics:clear")),
                                      femu_slice_eq(action, femu_slice_from_cstr("/rules/replay")),
                                      femu_slice_eq(action, femu_slice_from_cstr("/rules/requests")),
                                      femu_slice_eq(action, femu_slice_from_cstr("/rules/diagnostics")));
  if (op == REPORT_NONE) return false;
  bool clear = op == REPORT_CLEAR, play = op == REPORT_REPLAY, list = op == REPORT_LIST;
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 0);
  bool is_default = femu_slice_eq(session, femu_slice_from_cstr("default"));
  bool registered = !is_default && srv->sessions && femu_sessions_project(srv->sessions, session);
  bool method_ok = is_default && (play || clear ? femu_slice_eq(req->method, femu_slice_from_cstr("POST")) : femu_slice_eq(req->method, femu_slice_from_cstr("GET")));
  uint16_t status = femu_report_control_status(is_default, registered, method_ok);
  if (status == 404U) return error_reply(&b, reply, 404, "NOT_FOUND : no session");
  if (!is_default)
    return error_reply(&b, reply, 400, "FAILED_PRECONDITION : Firestore rule diagnostics belong to the default session");
  if (status == 400U)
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
    uint64_t next;
    if (!femu_report_clear(svc->rules_generation, svc->rules_interval, gen, interval, &next))
      return error_reply(&b, reply, 409, "FAILED_PRECONDITION : stale rules generation or interval");
    if (c) femu_cel_coverage_reset(c);
    svc->rules_interval = next;
  }
  unsigned traces = 0;
  if (c) for (unsigned i = 0; i < FEMU_CEL_TRACE_CAPACITY; i++) traces += c->traces[i].json != NULL;
  format(&b, "{\"service\":\"firestore\",\"loaded\":%s,\"generation\":\"%" PRIu64 "\",\"interval\":\"%" PRIu64 "\"",
         femu_report_boolean(c != NULL), svc->rules_generation, svc->rules_interval);
  format(&b, ",\"expressionCount\":%" PRIu64 ",\"distinctValueCount\":%" PRIu64 ",\"observationCount\":%" PRIu64
         ",\"estimatedCoverageBytes\":%" PRIu64 ",\"requestTraceCount\":%u,\"requestTraceCapacity\":%u}",
         c ? c->expressions : 0, c ? c->distinct : 0, c ? c->observations : 0, c ? c->bytes : 0, traces, FEMU_CEL_TRACE_CAPACITY);
  return finish(&b, reply, 200, false);
}
