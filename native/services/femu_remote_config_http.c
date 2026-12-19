#include "femu_remote_config.h"
#include "femu_dec2flt.h"
#include "femu_google_json.h"
#include "femu_json_pretty.h"
#include "femu_services_internal.h"
#include "femu_functions_runtime.h"
#include <stdarg.h>
#include <ctype.h>
#include "femu_unicode.h"
#include "femu_tzdb_bundle.h"
#include <strings.h>
#include <limits.h>
#ifndef FEMU_NO_ZLIB
#include <zlib.h>
#endif

typedef struct {
  femu_server_t *srv;
  femu_arena_t *arena;
  femu_rc_store_t *store;
  femu_rc_reply_t *out;
  const femu_http1_req_t *req;
  femu_qparams_t query;
  uint64_t project_number;
  bool server, client;
} request_t;

static void put(femu_sbuf_t *b, const char *text) {
  femu_sbuf_puts(b, text);
}

static void print(femu_sbuf_t *b, const char *fmt, ...) {
  char buf[512];
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);
  if (n < 0 || (size_t)n >= sizeof(buf)) b->oom = true;
  else femu_sbuf_put(b, buf, (size_t)n);
}

static void json(femu_sbuf_t *b, rc_json_t *value) {
  femu_slice_t wire;
  if (femu_json_write(value, b->arena, &wire)) b->oom = true;
  else femu_sbuf_put(b, wire.ptr, wire.len);
}

static void string(femu_sbuf_t *b, const char *text) {
  femu_sbuf_put_json_str(b, femu_slice_from_cstr(text));
}

static bool internal(request_t *r) {
  r->out->status = 500;
  r->out->reason = "Internal Server Error";
  r->out->tag = (femu_slice_t){0};
  r->out->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}");
  return true;
}

static bool finish(request_t *r, femu_sbuf_t *b) {
  if (strstr(r->out->type, "charset=")) {
    femu_json_val_t root;
    if (b->oom || femu_json_parse(femu_slice_from_bytes(b->buf,b->len), r->arena, &root)) {
      femu_sbuf_free(b);
      return internal(r);
    }
    femu_sbuf_t formatted = {.arena=r->arena};
    femu_json_pretty(&formatted, &root, 0U, r->client);
    put(&formatted,"\n");
    femu_sbuf_free(b);
    *b = formatted;
  }
  if (!femu_sbuf_finish_arena(b, &r->out->body)) return internal(r);
  return true;
}

static bool error_detail(request_t *r, uint16_t code, const char *status, const char *msg, const char *field) {
  r->out->status = code;
  r->out->reason = code == 401 ? "Unauthorized" : code == 404 ? "Not Found" : code == 405 ? "Method Not Allowed" :
                   code == 413 ? "Payload Too Large" : code == 412 ? "Precondition Failed" : code == 429 ? "Too Many Requests" : code == 503 ? "Service Unavailable" : "Bad Request";
  r->out->tag = (femu_slice_t){0};
  femu_sbuf_t b = {.arena = r->arena};
  print(&b, "{\"error\":{\"code\":%u,\"status\":\"%s\",\"message\":", code, status);
  string(&b, msg);
  if (field && *field) {
    put(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":");
    string(&b, field);
    put(&b, ",\"description\":");
    string(&b, msg);
    put(&b, "}]}]");
  }
  put(&b, "}}");
  return finish(r, &b);
}

static bool error_reply(request_t *r, uint16_t code, const char *status, const char *msg) {
  return error_detail(r, code, status, msg, NULL);
}

static bool invalid(request_t *r, const char *msg) {
  return error_reply(r, 400, "INVALID_ARGUMENT", msg);
}

static femu_slice_t query(request_t *r, const char *key) {
  femu_slice_t s = {0};
  femu_svc_get_qparam(&r->query, key, &s);
  return s;
}

static bool allowed(request_t *r, const char *list) {
  static const char *const names[][2] = {
    {"page_size","pageSize"}, {"page_token","pageToken"}, {"version_number","versionNumber"},
    {"end_version_number","endVersionNumber"}, {"start_time","startTime"}, {"end_time","endTime"},
    {"validate_only","validateOnly"}, {"format","format"}
  };
  femu_svc_parse_qparams(r->req->query_raw, r->arena, &r->query);
  for (size_t i = 0; i < r->query.count; i++) {
    femu_slice_t *key = &r->query.keys[i];
    bool ok = false;
    for (size_t j = 0; j < sizeof(names)/sizeof(names[0]); j++) {
      if (rc_eq(*key, names[j][0]) || rc_eq(*key, names[j][1])) {
        *key = femu_slice_from_cstr(names[j][1]);
        ok = strstr(list, names[j][1]) != NULL;
        break;
      }
    }
    if (!ok) return false;
    for (size_t j = 0; j < i; j++) if (femu_slice_eq(*key, r->query.keys[j])) return false;
  }
  return true;
}

static femu_slice_t etag(request_t *r, uint64_t number, bool validate) {
  femu_sbuf_t b = {.arena = r->arena};
  if (r->project_number && (validate || number || r->store->head))
    print(&b, "etag-%" PRIu64 "-%" PRIu64, r->project_number, validate ? UINT64_C(0) : number);
  else print(&b, "etag-fireemu-%s-%" PRIu64 "%s", r->store->id, number, validate ? "-0" : "");
  femu_rc_version_t *ver = number ? femu_rc_find(r->store, number) : NULL;
  uint64_t gen = ver ? ver->generation : r->srv->remote_generation;
  if (!validate && number && gen) print(&b, "-g%" PRIu64, gen);
  femu_slice_t tag;
  if (!femu_sbuf_finish_arena(&b, &tag)) return (femu_slice_t){0};
  return tag;
}

static void metadata(request_t *r, femu_sbuf_t *b, const femu_rc_version_t *v, bool history, bool validate, bool event) {
  rc_json_t *description = rc_get(rc_get(&v->root, "version"), "description");
  put(b, "{");
  if (event) put(b, "\"@type\":\"type.googleapis.com/google.events.firebase.remoteconfig.v1.RemoteConfigEventData\",");
  if (!validate) {
    print(b, "\"versionNumber\":\"%" PRIu64 "\",\"updateTime\":\"%s\",\"updateOrigin\":\"REST_API\",\"updateType\":\"%s\"",
          v->number, v->timestamp, v->source ? "ROLLBACK" : v->forced ? "FORCED_UPDATE" : "INCREMENTAL_UPDATE");
    const char (*user)[2049] = r->srv->services.profile.remote_update_user;
    if (user[0][0]) {
      put(b, ",\"updateUser\":{\"email\":");
      string(b, user[0]);
      if (history || event) {
        put(b, ",\"name\":");
        string(b, event ? "" : user[1]);
        put(b, ",\"imageUrl\":");
        string(b, event ? "" : user[2]);
      }
      put(b, "}");
    }
  }
  if (v->source) print(b, ",\"rollbackSource\":\"%" PRIu64 "\",\"description\":\"Rollback to version %" PRIu64 "\"", v->source, v->source);
  else {
    if (event) put(b, ",\"rollbackSource\":\"0\"");
    if ((description && description->kind == FEMU_JSON_STRING) || event) {
      put(b, validate ? "\"description\":" : ",\"description\":");
      femu_sbuf_put_json_str(b, rc_text(description));
    }
  }
  put(b, "}");
}

static void parameters(femu_sbuf_t *b, rc_json_t *map, bool reading, bool plane) {
  put(b, "{");
  for (size_t i = 0; i < rc_count(map); i++) {
    const femu_json_member_t *m = &map->u.object_val.members[i];
    if (i) put(b, ",");
    femu_sbuf_put_json_str(b, m->key);
    put(b, ":{\"defaultValue\":");
    rc_json_t *d = rc_get(m->value, "defaultValue");
    if (rc_count(d)) json(b, d);
    else put(b, "{\"value\":\"\"}");
    bool typed = false;
    for (size_t j = 0; j < rc_count(m->value); j++) {
      const femu_json_member_t *f = &m->value->u.object_val.members[j];
      if (rc_eq(f->key, "defaultValue")) continue;
      if (rc_eq(f->key, "valueType")) {
        if (plane || rc_eq(rc_text(f->value), "PARAMETER_VALUE_TYPE_UNSPECIFIED")) continue;
        typed = true;
      }
      put(b, ",");
      femu_sbuf_put_json_str(b, f->key);
      put(b, ":");
      json(b, f->value);
    }
    if (reading && !typed) put(b, ",\"valueType\":\"STRING\"");
    put(b, "}");
  }
  put(b, "}");
}

static bool document(request_t *r, femu_rc_version_t *v, bool reading, bool validate) {
  femu_sbuf_t b = {.arena = r->arena};
  rc_json_t *params = rc_get(&v->root, "parameters"), *groups = rc_get(&v->root, "parameterGroups");
  rc_json_t *conditions = rc_get(&v->root, "conditions");
  put(&b, "{\"version\":");
  metadata(r, &b, v, false, validate, false);
  if (rc_count(conditions)) {
    put(&b, ",\"conditions\":");
    json(&b, conditions);
  }
  if (rc_count(params)) {
    put(&b, ",\"parameters\":");
    parameters(&b, params, reading, false);
  }
  if (rc_count(groups)) {
    put(&b, ",\"parameterGroups\":{");
    for (size_t i = 0; i < rc_count(groups); i++) {
      const femu_json_member_t *g = &groups->u.object_val.members[i];
      if (i) put(&b, ",");
      femu_sbuf_put_json_str(&b, g->key);
      put(&b, ":{\"parameters\":");
      parameters(&b, rc_get(g->value, "parameters"), reading, false);
      for (size_t j = 0; j < rc_count(g->value); j++) {
        const femu_json_member_t *m = &g->value->u.object_val.members[j];
        if (rc_eq(m->key, "parameters")) continue;
        put(&b, ",");
        femu_sbuf_put_json_str(&b, m->key);
        put(&b, ":");
        json(&b, m->value);
      }
      put(&b, "}");
    }
    put(&b, "}");
  }
  put(&b, "}");
  return finish(r, &b);
}

static int by_key(const void *a, const void *b) {
  return femu_slice_cmp(((const femu_json_member_t *)a)->key, ((const femu_json_member_t *)b)->key);
}

/* Defaults preserve the writer's order. Fetch hashes the flattened map in sorted order. */
static femu_json_member_t *flatten(request_t *r, rc_json_t *doc, size_t *count, bool sorted) {
  rc_json_t *params = rc_get(doc, "parameters"), *groups = rc_get(doc, "parameterGroups");
  size_t n = rc_count(params), ng = rc_count(groups);
  for (size_t i = 0; i < ng; i++) n += rc_count(rc_get(groups->u.object_val.members[i].value, "parameters"));
  femu_json_member_t *rows = femu_arena_alloc(r->arena, (n + ng + 1) * sizeof(*rows));
  if (!rows) return NULL;
  femu_json_member_t *order = rows + n;
  if (ng) {
    memcpy(order, groups->u.object_val.members, ng * sizeof(*rows));
    if (!sorted) qsort(order, ng, sizeof(*rows), femu_json_parsed_member_source_cmp);
  }
  size_t at = 0;
  for (size_t g = 0; g <= ng; g++) {
    rc_json_t *map = g ? rc_get(order[g-1].value, "parameters") : params;
    size_t len = rc_count(map);
    if (!len) continue;
    memcpy(rows + at, map->u.object_val.members, len * sizeof(*rows));
    if (!sorted) qsort(rows + at, len, sizeof(*rows), femu_json_parsed_member_source_cmp);
    at += len;
  }
  if (sorted) qsort(rows, n, sizeof(*rows), by_key);
  *count = n;
  return rows;
}

static void escaped(femu_sbuf_t *b, femu_slice_t s, bool as_json, bool plist) {
  if (as_json) {
    femu_json_val_t str = {.kind = FEMU_JSON_STRING, .u.str_val = s};
    if (femu_json_write(&str, b->arena, &s)) { b->oom = true; return; }
  }
  if (plist && (memchr(s.ptr, '<', s.len) || memchr(s.ptr, '&', s.len))) {
    bool safe = true;
    for (size_t i = 2; i < s.len; i++) if (!memcmp(s.ptr+i-2, "]]>", 3)) safe = false;
    if (safe) {
      put(b, "<![CDATA[");
      femu_sbuf_put(b, s.ptr, s.len);
      put(b, "]]>");
      return;
    }
  }
  for (size_t i = 0; i < s.len; i++) {
    if (s.ptr[i] == '<') put(b, as_json ? "\\u003c" : "&lt;");
    else if (s.ptr[i] == '&') put(b, as_json ? "\\u0026" : "&amp;");
    else femu_sbuf_put_byte(b, s.ptr[i]);
  }
}

static bool download(request_t *r, rc_json_t *doc) {
  femu_slice_t fmt = query(r, "format");
  bool plist = rc_eq(fmt, "PLIST"), js = rc_eq(fmt, "JSON");
  if (!fmt.len || rc_eq(fmt, "FORMAT_UNSPECIFIED"))
    return invalid(r, "[VALIDATION_ERROR]: The message's format field is unspecified or unrecognized.");
  if (!plist && !js && !rc_eq(fmt, "XML")) {
    char msg[512];
    femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_INVALID, "format",
                       "type.googleapis.com/google.firebase.remoteconfig.v1.DownloadDefaultsRequest.Format", FEMU_GOOGLE_JSON, fmt);
    return error_detail(r, 400, "INVALID_ARGUMENT", msg, "format");
  }
  size_t n;
  femu_json_member_t *rows = flatten(r, doc, &n, false);
  if (!rows) return internal(r);
  r->out->type = js ? "application/json" : plist ? "application/x-plist" : "application/xml";
  femu_sbuf_t b = {.arena = r->arena};
  if (!n) return finish(r, &b);
  put(&b, js ? "{\n" : plist ? "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n" :
                              "<?xml version=\"1.0\" encoding=\"UTF-8\"?><defaults>\n");
  for (size_t i = 0; i < n; i++) {
    femu_slice_t value = rc_text(rc_get(rc_get(rows[i].value, "defaultValue"), "value"));
    put(&b, js ? (i ? ",\n  " : "  ") : plist ? "\t<key>" : "  <entry>\n    <key>");
    escaped(&b, rows[i].key, js, false);
    put(&b, js ? ": " : plist ? "</key>\n\t<string>" : value.len ? "</key>\n    <value>" : "</key>\n    <value/>");
    escaped(&b, value, js, plist);
    if (!js) put(&b, plist ? "</string>\n" : value.len ? "</value>\n  </entry>\n" : "\n  </entry>\n");
  }
  put(&b, js ? "\n}" : plist ? "</dict>\n</plist>" : "</defaults>");
  return finish(r, &b);
}

static rc_json_t *alias(rc_json_t *obj, const char *key, const char *other) {
  rc_json_t *v = rc_get(obj, key);
  return v ? v : rc_get(obj, other);
}

static bool web_app(femu_slice_t id) {
  if (id.len < 9 || memcmp(id.ptr,"1:",2)) return false;
  size_t i = 2;
  while (i < id.len && isdigit(id.ptr[i])) i++;
  return i > 2 && i+5 < id.len && !memcmp(id.ptr+i,":web:",5) && !memchr(id.ptr+i+5,':',id.len-i-5);
}

/* Some native SDKs gzip a JSON5 object with unquoted keys and single-quoted values. */
static bool native_payload(femu_slice_t raw, femu_arena_t *arena, femu_json_val_t *input) {
  femu_sbuf_t b = {.arena=arena};
  uint8_t quote = 0, previous = 0;
  unsigned depth = 0;
  if (raw.len > INT32_MAX) return false;
  for (size_t i = 0; i < raw.len; i++) {
    uint8_t c = raw.ptr[i];
    if (quote) {
      if (c == quote) {
        quote = 0;
        femu_sbuf_put_byte(&b, '"');
      } else if (c == '\\' && i+1 < raw.len) {
        c = raw.ptr[++i];
        if (c == '\r' || c == '\n') {
          if (c == '\r' && i+1 < raw.len && raw.ptr[i+1] == '\n') i++;
          continue;
        }
        if (c == 'x') {
          if (raw.len - i < 3 || !isxdigit(raw.ptr[i+1]) || !isxdigit(raw.ptr[i+2])) return false;
          put(&b, "\\u00");
          femu_sbuf_put(&b, raw.ptr+i+1, 2);
          i += 2;
        } else if (c == 'v' || c == '0') {
          if (c == '0' && i+1 < raw.len && isdigit(raw.ptr[i+1])) return false;
          put(&b, c == 'v' ? "\\u000b" : "\\u0000");
        } else {
          if (!c || isdigit(c)) return false;
          /* JSON5 identity escapes contribute the character without the backslash. */
          if (strchr("\"\\bfnrtu", c)) femu_sbuf_put_byte(&b, '\\');
          femu_sbuf_put_byte(&b, c);
        }
      } else {
        if (c == '"') femu_sbuf_put_byte(&b, '\\');
        femu_sbuf_put_byte(&b, c);
      }
      continue;
    }
    if (isspace(c)) {
      femu_sbuf_put_byte(&b, c);
      continue;
    }
    if (c == '/' || !c) return false;
    if (c == '{' || c == '[') {
      if (++depth > 32) return false;
    } else if (c == '}' || c == ']') {
      if (!depth) return false;
      depth--;
    }
    if (c == 39 || c == '"') {
      quote = c;
      femu_sbuf_put_byte(&b, '"');
    } else if (c == ',') {
      size_t next = i+1;
      while (next < raw.len && isspace(raw.ptr[next])) next++;
      if (previous == ',' || previous == '{' || previous == '[') return false;
      if (next == raw.len || (raw.ptr[next] != '}' && raw.ptr[next] != ']')) femu_sbuf_put_byte(&b, c);
    } else if ((previous == '{' || previous == ',') &&
               (isalpha(c) || c == '_' || c == '$' || c >= 128 || c == '\\')) {
      size_t start = i, end = i;
      while (end < raw.len) {
        uint8_t ch = raw.ptr[end];
        if (isalpha(ch) || ch == '_' || ch == '$' || (end > start && isdigit(ch))) {
          end++;
          continue;
        }
        int32_t cp;
        int32_t pos = (int32_t)end;
        if (ch == '\\' && raw.len-end >= 6 && raw.ptr[end+1] == 'u') {
          cp = 0;
          for (size_t j = end+2; j < end+6; j++) {
            uint8_t h = raw.ptr[j];
            int digit = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 :
                        h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1;
            if (digit < 0) return false;
            cp = cp*16 + digit;
          }
          pos += 6;
        } else if (ch >= 128) {
          cp = fu_next(raw.ptr, &pos, (int32_t)raw.len);
        } else break;
        if (!(fu_prop(cp) & (end == start ? FU_Start : FU_Continue))) return false;
        end = (size_t)pos;
      }
      if (end == start) return false;
      size_t next = end;
      while (next < raw.len && isspace(raw.ptr[next])) next++;
      bool key = next < raw.len && raw.ptr[next] == ':';
      if (key) femu_sbuf_put_byte(&b, '"');
      if (!key && ((end-start == 8 && !memcmp(raw.ptr+start, "Infinity", 8)) ||
                   (end-start == 3 && !memcmp(raw.ptr+start, "NaN", 3)))) put(&b, "null");
      else femu_sbuf_put(&b, raw.ptr+start, end-start);
      if (key) femu_sbuf_put_byte(&b, '"');
      i = end-1;
    } else if ((!previous || previous == ':' || previous == '[' || previous == ',') &&
               (isdigit(c) || c == '+' || c == '-' || c == '.' || c == 'N' || c == 'I')) {
      bool negative = c == '-';
      if (negative || c == '+') {
        if (++i == raw.len) return false;
        c = raw.ptr[i];
      }
      /* serde_json::Value maps non-finite floating point values to null. */
      if (raw.len-i >= 8 && !memcmp(raw.ptr+i, "Infinity", 8)) {
        put(&b, "null");
        i += 7;
      } else if (raw.len-i >= 3 && !memcmp(raw.ptr+i, "NaN", 3)) {
        put(&b, "null");
        i += 2;
      } else if (c == '0' && raw.len-i >= 3 && (raw.ptr[i+1] == 'x' || raw.ptr[i+1] == 'X')) {
        i += 2;
        if (!isxdigit(raw.ptr[i])) return false;
        uint64_t high = 0, low = 0;
        do {
          uint8_t ch = raw.ptr[i];
          unsigned digit = isdigit(ch) ? ch-'0' : tolower(ch)-'a'+10;
          if (!femu_rc_hex_append(high, (uint8_t)(low >> 60), &high)) return false;
          low = (low << 4) | digit;
        } while (++i < raw.len && isxdigit(raw.ptr[i]));
        i--;
        /* json5 parses signed i128 or unsigned u128, then visits large values as f64. */
        if (negative && (high > (1ULL << 63) || (high == (1ULL << 63) && low))) return false;
        if (high || (negative && low > (1ULL << 63))) {
          double value = (double)(((__uint128_t)high << 64) | low);
          femu_json_val_t number = {.kind = FEMU_JSON_DOUBLE, .u.double_val = negative ? -value : value};
          json(&b, &number);
        } else if (negative && !low) put(&b, "-0.0");
        else print(&b, "%s%llu", negative ? "-" : "", (unsigned long long)low);
      } else {
        if (negative) femu_sbuf_put_byte(&b, '-');
        if (c == '.') {
          if (i+1 == raw.len || !isdigit(raw.ptr[i+1])) return false;
          femu_sbuf_put_byte(&b, '0');
        } else if (!isdigit(c)) return false;
        size_t start = i;
        while (i+1 < raw.len && isdigit(raw.ptr[i+1])) i++;
        if (c != '.' && i+1 < raw.len && raw.ptr[i+1] == '.') i++;
        femu_sbuf_put(&b, raw.ptr+start, i-start+1);
        if (raw.ptr[i] == '.' && (i+1 == raw.len || !isdigit(raw.ptr[i+1]))) femu_sbuf_put_byte(&b, '0');
      }
    } else femu_sbuf_put_byte(&b, c);
    previous = c;
  }
  if (quote || depth) return false;
  femu_slice_t normalized;
  return femu_sbuf_finish_arena(&b,&normalized) && !femu_json_parse_preserve_number_kinds(normalized,arena,input);
}

static size_t headers(const femu_http1_req_t *req, const char *name);

static int decode(request_t *r, femu_json_val_t *input) {
  femu_slice_t encoding, raw = r->req->body;
  bool compressed = false, plaintext = false;
  if (femu_http1_get_header(r->req,"content-encoding",&encoding)) {
    if (headers(r->req,"content-encoding") != 1) return 400;
    if (encoding.len == 4 && !strncasecmp((const char *)encoding.ptr,"gzip",4)) {
      compressed = raw.len >= 2 && raw.ptr[0] == 31 && raw.ptr[1] == 139;
      plaintext = !compressed;
    } else if (encoding.len != 8 || strncasecmp((const char *)encoding.ptr,"identity",8)) return 400;
  }
  if (compressed) {
#ifdef FEMU_NO_ZLIB
    return 415;
#else
    const unsigned capacity = 256U*1024U+1;
    uint8_t *buf = femu_arena_alloc(r->arena,capacity);
    if (!buf) return 500;
    z_stream stream = {.next_in=(Bytef *)raw.ptr,.avail_in=(uInt)raw.len,.next_out=buf,.avail_out=capacity};
    if (inflateInit2(&stream,16+MAX_WBITS) != Z_OK) return 500;
    int status;
    do {
      status = inflate(&stream,Z_FINISH);
      if (status != Z_STREAM_END || !stream.avail_in || !stream.avail_out) break;
      status = inflateReset(&stream);
    } while (status == Z_OK);
    unsigned length = capacity-stream.avail_out;
    inflateEnd(&stream);
    if (length == capacity) return 413;
    if (status != Z_STREAM_END) return 400;
    raw = femu_slice_from_bytes(buf,length);
#endif
  }
  if (femu_json_parse(raw,r->arena,input) && !(compressed && native_payload(raw,r->arena,input))) return 400;
  if (input->kind != FEMU_JSON_OBJECT) return 400;
  if (plaintext && (!web_app(rc_text(rc_get(input,"app_id"))) || rc_get(input,"appId") ||
      !rc_text(rc_get(input,"sdk_version")).len || !rc_text(rc_get(input,"app_instance_id")).len)) return 400;
  return 200;
}

static bool fetch(request_t *r, rc_json_t *doc, femu_slice_t project) {
  femu_json_val_t input;
  int decoded = decode(r,&input);
  if (decoded == 500) return internal(r);
  if (decoded == 413) return error_reply(r,413,"RESOURCE_EXHAUSTED","Request payload exceeds the size limit.");
  if (decoded != 200)
    return invalid(r, "Invalid JSON payload received.");
  rc_json_t *conditions = rc_get(doc, "conditions"), *signals = alias(&input, "custom_signals", "customSignals");
  femu_slice_t instance = rc_text(alias(&input, "app_instance_id", "appInstanceId"));
  femu_slice_t *matched = femu_arena_alloc(r->arena, (rc_count(conditions)+1) * sizeof(*matched));
  size_t nm = 0, n;
  femu_json_member_t *rows = flatten(r, doc, &n, true);
  if (!matched || !rows) return internal(r);
  for (size_t i = 0; i < rc_count(conditions); i++) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    if (femu_rc_matches(rc_text(rc_get(c, "expression")), signals, instance, r->arena))
      matched[nm++] = rc_text(rc_get(c, "name"));
  }
  femu_sbuf_t map = {.arena = r->arena};
  put(&map, "{");
  bool comma = false;
  for (size_t i = 0; i < n; i++) {
    rc_json_t *p = rows[i].value, *refs = rc_get(p, "conditionalValues"), *chosen = NULL;
    for (size_t j = 0; refs && !chosen && j < nm; j++) chosen = femu_json_object_get(refs, matched[j]);
    bool fallback = !chosen;
    if (fallback) chosen = rc_get(p, "defaultValue");
    rc_json_t *value = rc_get(chosen, "value");
    if (!value && !(fallback && !rc_count(chosen))) continue;
    if (comma) put(&map, ",");
    comma = true;
    femu_sbuf_put_json_str(&map, rows[i].key);
    put(&map, ":");
    femu_sbuf_put_json_str(&map, rc_text(value));
  }
  put(&map, "}");
  femu_slice_t entries;
  if (!femu_sbuf_finish_arena(&map, &entries)) return internal(r);
  uint8_t version[8], digest[32];
  for (unsigned i = 0; i < 8; i++) version[7-i] = (uint8_t)(r->store->head >> (8*i));
  femu_sha256_ctx_t hash;
  femu_sha256_init(&hash);
  femu_sha256_update(&hash, version, 8);
  femu_sha256_update(&hash, entries.ptr, entries.len);
  femu_sha256_final(&hash, digest);
  uint32_t number = 0;
  for (unsigned i = 0; i < 4; ++i) number = number * 256 + digest[i];
  femu_sbuf_t b = {.arena = r->arena};
  print(&b, "etag-%.*s-firebase-fetch-%" PRId32, RC_FMT(project), (int32_t)number);
  if (!femu_sbuf_finish_arena(&b, &r->out->tag)) return internal(r);
  femu_slice_t previous = {0}, app = rc_text(alias(&input, "app_id", "appId"));
  femu_http1_get_header(r->req, "if-none-match", &previous);
  size_t k = 0;
  while (k < app.len && app.ptr[k] != ':') k++;
  size_t second = k + 1;
  while (second < app.len && app.ptr[second] != ':') second++;
  bool web = web_app(app);
  if (!doc) put(&b, "{\"state\":\"NO_TEMPLATE\"}");
  else {
    print(&b, "{\"templateVersion\":\"%" PRIu64 "\",\"state\":", r->store->head);
    if (femu_slice_eq(previous, r->out->tag)) put(&b, "\"NO_CHANGE\"");
    else if (web && !n && !rc_count(conditions) && !rc_count(rc_get(doc, "parameterGroups"))) put(&b, "\"EMPTY_CONFIG\"");
    else {
      put(&b, "\"UPDATE\",\"entries\":");
      femu_sbuf_put(&b, entries.ptr, entries.len);
      femu_slice_t package = rc_text(alias(&input, "package_name", "packageName"));
      if (package.len && ((second + 5 <= app.len && !memcmp(app.ptr+second, ":ios:", 5)) ||
                          (second + 9 <= app.len && !memcmp(app.ptr+second, ":android:", 9)))) {
        put(&b, ",\"appName\":");
        femu_sbuf_put_json_str(&b, package);
      }
    }
    put(&b, "}");
  }
  return finish(r, &b);
}

static bool history(request_t *r) {
  femu_slice_t page = query(r,"pageSize"), token = query(r,"pageToken"), end = query(r,"endVersionNumber");
  femu_slice_t start_time = query(r,"startTime"), end_time = query(r,"endTime");
  uint64_t limit = 0, from = UINT64_MAX, last = 0;
  char msg[512];
  if (page.ptr && page.len && page.ptr[0] == '-') {
    snprintf(msg, sizeof(msg), "[VALIDATION_ERROR]: Page size must be non-negative, but was %.*s.", RC_FMT(page));
    return invalid(r, msg);
  }
  if (page.ptr && (!femu_svc_parse_u64_strict(page,&limit) || limit > INT32_MAX)) return invalid(r, "Invalid page size");
  if (!limit || limit > FEMU_RC_LIMIT) limit = FEMU_RC_LIMIT;
  if (token.len && !femu_svc_parse_u64_strict(token, &from)) {
    snprintf(msg, sizeof(msg), "[VALIDATION_ERROR]: PageToken [%.*s] is not properly formatted.", RC_FMT(token));
    return invalid(r, msg);
  }
  if (token.len && token.ptr[0] == '0') return invalid(r, "Invalid or expired page token");
  if (end.len > 1 && end.ptr[0] == '-') {
    snprintf(msg,sizeof(msg),"[VALIDATION_ERROR]: End version number must be at least 0 [%.*s specified].",RC_FMT(end));
    return invalid(r,msg);
  }
  if (end.ptr && !femu_svc_parse_u64_strict(end, &last)) return invalid(r, "Invalid end version number");
  femu_i128_t lo = {0}, hi = {0};
  if (start_time.ptr && femu_parse_rfc3339(start_time, &lo, NULL)) return invalid(r, "Invalid start_time");
  if (end_time.ptr && femu_parse_rfc3339(end_time, &hi, NULL)) return invalid(r, "Invalid end_time");
  if (start_time.ptr && end_time.ptr && femu_i128_cmp(lo,hi) >= 0) {
    snprintf(msg,sizeof(msg),"[VALIDATION_ERROR]: start_time [%.*s] must be before end_time [%.*s].",RC_FMT(start_time),RC_FMT(end_time));
    return invalid(r,msg);
  }
  femu_i128_t earliest;
  if (end_time.ptr && femu_i128_checked_sub(femu_rc_now(r->srv), femu_i128_from_sec_nanos(91*86400,0), &earliest) &&
      femu_i128_cmp(hi, earliest) < 0) {
    char when[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(earliest,true,when,NULL)) return internal(r);
    snprintf(msg,sizeof(msg),"[VALIDATION_ERROR]: end_time must be no earlier than %s [%.*s specified].",when,RC_FMT(end_time));
    return invalid(r,msg);
  }
  femu_sbuf_t b = {.arena = r->arena};
  uint64_t next = 0;
  unsigned count = 0;
  for (uint64_t i = r->store->head; i && r->store->head - i < FEMU_RC_LIMIT; i--) {
    femu_rc_version_t *v = femu_rc_find(r->store, i);
    if (i > from || (last && i > last) || (start_time.ptr && femu_i128_cmp(v->time, lo) < 0) ||
        (end_time.ptr && femu_i128_cmp(v->time, hi) >= 0)) continue;
    if (count == limit) { next = i; break; }
    put(&b, count++ ? "," : "{\"versions\":[");
    metadata(r, &b, v, true, false, false);
  }
  put(&b, count ? "]" : "{");
  if (next) print(&b, ",\"nextPageToken\":\"%" PRIu64 "\"", next);
  put(&b, "}");
  return finish(r, &b);
}

static int notify(request_t *r, const femu_rc_version_t *v) {
  if (r->server || !r->srv->fn_rt) return 0;
  femu_slice_t events[2];
  const char *project = r->srv->project_id;
  char id[32];
  femu_fn_remote_event_id(project, v->number, id);
  femu_rc_version_t first = *v;
  char *dot = strchr(first.timestamp, '.');
  if (dot) {
    char *end = strchr(dot, 'Z');
    while (end > dot + 1 && end[-1] == '0') end--;
    strcpy(end == dot + 1 ? dot : end, "Z");
  }
  for (unsigned gen = 0; gen < 2; gen++) {
    femu_sbuf_t b = {.arena = r->arena};
    if (!gen) print(&b, "{\"context\":{\"eventId\":\"%s\",\"timestamp\":\"%s\",\"eventType\":\"google.firebase.remoteconfig.update\",\"resource\":{\"service\":\"firebaseremoteconfig.googleapis.com\",\"name\":\"projects/%s\"}},\"data\":", id,first.timestamp,project);
    else print(&b, "{\"id\":\"%s\",\"time\":\"%s\",\"specversion\":\"1.0\",\"project\":\"%s\",\"source\":\"//firebaseremoteconfig.googleapis.com/projects/%s\",\"type\":\"google.firebase.remoteconfig.remoteConfig.v1.updated\",\"data\":", id,v->timestamp,project,project);
    metadata(r,&b,gen ? v : &first,false,false,gen != 0);
    put(&b, "}");
    if (!femu_sbuf_finish_arena(&b, &events[gen])) return 503;
  }
  return femu_fn_runtime_remote_update(r->srv->fn_rt, events[0], events[1]);
}

static bool stale(request_t *r, femu_slice_t match) {
  uint64_t project = 0, version = 0;
  const uint8_t *dash = match.len > 5 && !memcmp(match.ptr,"etag-",5) ? memchr(match.ptr+5,'-',match.len-5) : NULL;
  bool numeric = dash && femu_svc_parse_u64_strict(femu_slice_from_bytes(match.ptr+5,(size_t)(dash-match.ptr)-5),&project) &&
                 femu_svc_parse_u64_strict(femu_slice_from_bytes(dash+1,match.len-(size_t)(dash-match.ptr)-1),&version);
  if (r->server || (numeric && project != r->project_number))
    return error_reply(r,412,"FAILED_PRECONDITION","The Remote Config ETag does not match");
  char message[1024];
  if (numeric) snprintf(message,sizeof(message),"[VERSION_MISMATCH]: Expected version %" PRIu64 ", found %" PRIu64 " for project: ProjectKey{projectNumber=%" PRIu64 ", namespace=firebase}",version,r->store->head,r->project_number);
  else snprintf(message,sizeof(message),"[VERSION_MISMATCH]: The provided ETag [%.*s] is not of the format \"etag-<project number>-<version number>\".",RC_FMT(match));
  error_reply(r,400,"FAILED_PRECONDITION",message);
  r->out->status = 412;
  r->out->reason = "Precondition Failed";
  return true;
}

static femu_slice_t unwrapped(femu_slice_t s) {
  if (s.len < 3 || s.ptr[0] != '(' || s.ptr[s.len-1] != ')') return s;
  unsigned depth = 0;
  uint8_t quote = 0;
  bool nonempty = false;
  for (size_t i = 1; i + 1 < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (!isspace(c)) nonempty = true;
    if (quote) {
      if (quote == c) quote = 0;
    } else if (c == 39 || c == 34) quote = c;
    else if (c == '(') depth++;
    else if (c == ')') {
      if (!depth) return s;
      depth--;
    }
  }
  return depth || quote || !nonempty ? s : femu_slice_from_bytes(s.ptr+1,s.len-2);
}

/* Client writes remove one whole pair of parentheses. */
static void normalize(femu_rc_version_t *v) {
  rc_json_t *conditions = rc_get(&v->root,"conditions");
  if (!conditions || conditions->kind != FEMU_JSON_ARRAY) return;
  for (size_t i = 0; i < rc_count(conditions); i++) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    rc_json_t *expression = rc_get(c,"expression");
    if (!expression || expression->kind != FEMU_JSON_STRING) continue;
    femu_slice_t inner = unwrapped(expression->u.str_val);
    if (inner.len == expression->u.str_val.len) continue;
    /* The version owns the parser's mutable arena, and has not been published yet. */
    ((femu_json_val_t *)expression)->u.str_val = inner;
  }
}

typedef struct {
  femu_slice_t text;
  char kind;
  size_t column;
} token_t;

static size_t tokenize(femu_slice_t s, token_t *tokens) {
  size_t count = 0, column = 1;
  for (size_t i = 0; i < s.len;) {
    uint8_t c = s.ptr[i];
    if (isspace(c)) { i++; column++; continue; }
    size_t start = i++;
    token_t t = {.column=column, .kind='s'};
    if (isalpha(c) || c == '_') {
      t.kind = 'w';
      while (i < s.len && (isalnum(s.ptr[i]) || s.ptr[i] == '_')) i++;
    } else if (isdigit(c) || (c == '-' && i < s.len && isdigit(s.ptr[i]))) {
      t.kind = '#';
      while (i < s.len && (isdigit(s.ptr[i]) || s.ptr[i] == '.')) i++;
    } else if (c == 39 || c == 34) {
      t.kind = 'q';
      while (i < s.len && c != s.ptr[i]) i++;
      if (i == s.len) return 0;
      i++;
    } else if (i < s.len && (((c == '&' || c == '|') && s.ptr[i] == c) ||
               (strchr("<>!=",c) && s.ptr[i] == '='))) i++;
    size_t quote = t.kind == 'q';
    t.text = femu_slice_from_bytes(s.ptr+start+quote, i-start-2*quote);
    for (size_t j = start; j < i; j++) column += (s.ptr[j] & 192U) != 128U;
    tokens[count++] = t;
  }
  return count;
}

static bool balanced(femu_slice_t s) {
  bool in_class = false;
  unsigned depth = 0;
  for (size_t i = 0; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c == '\\') i++;
    else if (in_class) in_class = c != ']';
    else if (c == '[') in_class = true;
    else if (c == '(') depth++;
    else if (c == ')') {
      if (!depth) return false;
      depth--;
    }
  }
  return !in_class && !depth;
}

static bool id_valid(femu_slice_t id) {
  if (id.len != 22 || id.ptr[0] < 'c' || id.ptr[0] > 'f') return false;
  for (size_t i = 1; i < id.len; i++)
    if (!isalnum(id.ptr[i]) && id.ptr[i] != '-' && id.ptr[i] != '_') return false;
  return true;
}

static bool decimal_micro(femu_slice_t s, uint64_t *out) {
  uint64_t whole = 0, fraction = 0, scale = 1000000;
  bool point = false;
  for (size_t i = 0; i < s.len; i++) {
    if (!point && s.ptr[i] == '.') { point = true; continue; }
    if (!isdigit(s.ptr[i])) return false;
    if (point) {
      scale /= 10;
      fraction += scale * (s.ptr[i]-'0');
    } else {
      if (whole > UINT64_MAX/10000000-1) return false;
      whole = whole * 10 + (s.ptr[i]-'0');
    }
  }
  if (whole > (UINT64_MAX-fraction)/1000000) return false;
  *out = whole * 1000000 + fraction;
  return true;
}

static const char *percent_error(femu_slice_t s) {
  if (s.len && *s.ptr == '-') return "Percent value cannot be negative";
  uint64_t val;
  if (!decimal_micro(s,&val) || val > 100000000) return "A percent value is out of range";
  const uint8_t *dot = memchr(s.ptr,'.',s.len);
  if (dot && s.len-(size_t)(dot-s.ptr)>7) return "A percent value has more than 6 significant digits after the decimal point";
  return NULL;
}

#define TOK(i,s) ((i) < n && t[i].kind != 'q' && rc_eq(t[i].text,s))
#define PARSE(i,why) do { snprintf(msg,size,"[VALIDATION_ERROR]: at line 1, column %zu. %s",t[i].column,why); return msg; } while (0)
#define ATOM(atom,...) do { \
    char reason[3072]; snprintf(reason,sizeof(reason),__VA_ARGS__); \
    snprintf(msg,size,"[VALIDATION_ERROR]: CONDITION_ATOMS_FAIL_VALIDATION Validation error: %s @ %.*s.OR[0].AND[0].%s",reason,RC_FMT(name),atom); \
    return msg; \
  } while (0)
static bool percentage_value(token_t t, uint64_t *out) {
  return t.kind == '#' && t.text.len && t.text.ptr[t.text.len-1] != '.' &&
         !percent_error(t.text) && decimal_micro(t.text,out);
}

static bool plain_target(femu_slice_t value, bool version) {
  if (version) {
    unsigned parts = 1;
    for (size_t start = 0; start < value.len;) {
      size_t end = start;
      while (end < value.len && isdigit(value.ptr[end])) end++;
      if (end == start || (end-start > 1 && value.ptr[start]=='0')) return false;
      if (end == value.len) return true;
      if (value.ptr[end] != '.' || ++parts > 5) return false;
      start = end+1;
    }
    return false;
  }
  for (size_t i = 0; i < value.len; i++) {
    uint8_t c = value.ptr[i];
    if (isalnum(c) || (c && strchr("_- .",c)) || (!i && c == '^') || (i+1 == value.len && c == '$')) continue;
    return false;
  }
  return true;
}

static bool atom(femu_sbuf_t *b, const token_t *t, size_t n) {
  if (TOK(0,"percent")) {
    bool seeded = TOK(1,"(") && n >= 4 && t[2].kind == 'q' && TOK(3,")");
    size_t pos = seeded ? 4 : 1;
    uint64_t low, high;
    if (n < pos+2 || !percentage_value(t[pos+1],&low)) return false;
    put(b,"{\"percent\":{");
    if (seeded) {
      put(b,"\"seed\":");
      femu_sbuf_put_json_str(b,t[2].text);
      put(b,",");
    }
    if (n == pos+2 && (TOK(pos,"<=") || (seeded && TOK(pos,">")))) {
      print(b,"\"percentOperator\":\"%s\",\"microPercent\":%" PRIu64,TOK(pos,"<=") ? "LESS_OR_EQUAL" : "GREATER_THAN",low);
    } else if (seeded && n == pos+4 && TOK(pos,"between") && TOK(pos+2,"and") && percentage_value(t[pos+3],&high) && low <= high) {
      print(b,"\"percentOperator\":\"BETWEEN\",\"microPercentRange\":{\"microPercentLowerBound\":%" PRIu64 ",\"microPercentUpperBound\":%" PRIu64 "}",low,high);
    } else return false;
    put(b,"}}");
    return true;
  }
  bool version = TOK(0,"version") && TOK(1,"(");
  size_t k = version ? 2 : 0;
  if (n < k+8 || !TOK(k,"app") || !TOK(k+1,".") || !TOK(k+2,"customSignal") || !TOK(k+3,"[") ||
      t[k+4].kind != 'q' || !TOK(k+5,"]")) return false;
  put(b,"{\"customSignal\":{\"customSignalKey\":");
  femu_sbuf_put_json_str(b,t[k+4].text);
  put(b,",\"customSignalOperator\":");
  if (!version && TOK(6,".")) {
    if (n < 13 || !(n%2) || !TOK(8,"(") || !TOK(9,"[") || !TOK(n-2,"]") || !TOK(n-1,")")) return false;
    const char *method = TOK(7,"contains") ? "STRING_CONTAINS" : TOK(7,"notContains") ? "STRING_DOES_NOT_CONTAIN" :
                         TOK(7,"matches") ? "STRING_CONTAINS_REGEX" : TOK(7,"exactlyMatches") ? "STRING_EXACTLY_MATCHES" : NULL;
    if (!method) return false;
    string(b,method);
    put(b,",\"targetCustomSignalValues\":[");
    for (size_t i = 10; i < n-2; i+=2) {
      if (t[i].kind != 'q' || (i>10 && !TOK(i-1,",")) || (TOK(7,"matches") && !plain_target(t[i].text,false))) return false;
      if (i>10) put(b,",");
      femu_sbuf_put_json_str(b,t[i].text);
    }
  } else {
    size_t op = version ? 9 : 6;
    if (n != op+2) return false;
    if (version) {
      if (!TOK(8,")") || t[10].kind != 'q' || !plain_target(t[10].text,true)) return false;
    } else {
      if (t[7].kind != '#') return false;
      for (size_t i=0; i<t[7].text.len; i++) if (!isdigit(t[7].text.ptr[i])) return false;
    }
    const char *cmp = TOK(op,"<") ? "LESS_THAN" : TOK(op,"<=") ? "LESS_EQUAL" : TOK(op,"==") ? "EQUAL" :
                      TOK(op,"!=") ? "NOT_EQUAL" : TOK(op,">") ? "GREATER_THAN" : TOK(op,">=") ? "GREATER_EQUAL" : NULL;
    if (!cmp) return false;
    print(b,"\"%s_%s\",\"targetCustomSignalValues\":[",version ? "SEMANTIC_VERSION" : "NUMERIC",cmp);
    femu_sbuf_put_json_str(b,t[op+1].text);
  }
  put(b,"]}}");
  return true;
}

static bool chain_valid(femu_sbuf_t *b, const token_t *t, size_t n) {
  for (size_t start = 0, i = 0; i <= n; i++) {
    if (i < n && !TOK(i,"&&")) continue;
    if (start) put(b,",");
    if (!atom(b,t+start,i-start)) return false;
    start = i+1;
  }
  return n != 0;
}

static void structured(femu_sbuf_t *b, femu_slice_t expression) {
  token_t *t = femu_arena_alloc(b->arena,(expression.len+1)*sizeof(*t));
  if (!t) { b->oom = true; return; }
  size_t n = tokenize(expression,t);
  size_t before = b->len;
  put(b,"{\"orCondition\":{\"conditions\":[{\"andCondition\":{\"conditions\":[");
  if (memchr(expression.ptr,34,expression.len) || memchr(expression.ptr,92,expression.len) || !chain_valid(b,t,n)) {
    b->len = before;
    put(b,"{}");
  } else put(b,"]}}]}}");
}

static bool server_template(request_t *r, femu_rc_version_t *head) {
  if (!head) {
    char msg[256];
    snprintf(msg,sizeof(msg),"[NOT_FOUND]: Template not found for project %s and namespace firebase-server",r->srv->project_id);
    return error_reply(r,404,"NOT_FOUND",msg);
  }
  r->out->tag = etag(r,head->number,false);
  femu_sbuf_t b = {.arena=r->arena};
  rc_json_t *conditions = rc_get(&head->root,"conditions");
  size_t n;
  femu_json_member_t *rows = flatten(r,&head->root,&n,true);
  if (!rows) return internal(r);
  if (!n && !rc_count(conditions) && !rc_count(rc_get(&head->root,"parameterGroups"))) {
    print(&b,"{\n  \"version\": {\n    \"versionNumber\": \"%" PRIu64 "\",\n    \"isLegacy\": true\n  }\n}\n",head->number);
    if (!femu_sbuf_finish_arena(&b,&r->out->body)) return internal(r);
    return true;
  }
  print(&b,"{\"version\":{\"versionNumber\":\"%" PRIu64 "\",\"isLegacy\":true}",head->number);
  if (n || rc_count(rc_get(&head->root,"parameterGroups"))) {
    femu_json_val_t map = {.kind=FEMU_JSON_OBJECT,.u.object_val={rows,n}};
    put(&b,",\"parameters\":");
    parameters(&b,&map,false,true);
  }
  if (rc_count(conditions)) {
    put(&b,",\"conditions\":[");
    for (size_t i=0; i<rc_count(conditions); i++) {
      rc_json_t *c = &conditions->u.array_val.items[i];
      if (i) put(&b,",");
      put(&b,"{\"name\":");
      json(&b,rc_get(c,"name"));
      put(&b,",\"condition\":");
      structured(&b,rc_text(rc_get(c,"expression")));
      put(&b,"}");
    }
    put(&b,"]");
  }
  put(&b,"}");
  return finish(r,&b);
}

static const char *strict_error(request_t *r, rc_json_t *root, char *msg, size_t size) {
  if (r->srv->services.profile.kind != FEMU_PROFILE_STRICT) return NULL;
  rc_json_t *conditions = rc_get(root,"conditions");
  for (size_t i = 0; i < rc_count(conditions); i++) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    femu_slice_t name = rc_text(rc_get(c,"name")), s = rc_text(rc_get(c,"expression"));
    token_t *t = femu_arena_alloc(r->arena,(s.len+1)*sizeof(*t));
    if (!t) return "Out of memory";
    size_t n = tokenize(s,t);
    if (!n) continue;
    if (r->server) {
      if (memchr(s.ptr,34,s.len) || memchr(s.ptr,92,s.len)) continue;
      femu_sbuf_t scratch = {.arena=r->arena};
      size_t sep = 0;
      while (sep < n && !TOK(sep,"||")) sep++;
      bool disjunction = sep < n && chain_valid(&scratch,t,sep) && chain_valid(&scratch,t+sep+1,n-sep-1);
      bool negation = n >= 4 && TOK(0,"!") && TOK(1,"(") && TOK(n-1,")") && chain_valid(&scratch,t+2,n-3);
      femu_sbuf_free(&scratch);
      if (disjunction) {
        snprintf(msg,size,"[VALIDATION_ERROR]: Expected exactly one term in OR condition for condition with name [%.*s], found 2",RC_FMT(name));
        return msg;
      }
      if (negation) ATOM("NOT","NOT condition is not allowed here");
      if (n == 1 && TOK(0,"true")) ATOM("ALWAYS_TRUE","ALWAYS_TRUE condition is not allowed here");
      if (n == 1 && TOK(0,"false")) ATOM("ALWAYS_FALSE","ALWAYS_FALSE condition is not allowed here");
      continue;
    }
    int depth = 0;
    size_t ors = 0;
    bool chain = false;
    for (size_t j = 0; j < n; j++) {
      if (TOK(j,"(") || TOK(j,"[")) depth++;
      else if (TOK(j,")") || TOK(j,"]")) depth--;
      else if (!depth && TOK(j,"||")) ors++;
      else if (!depth && TOK(j,"&&")) chain = true;
    }
    if (ors) {
      if (ors == 1 && n == 7 && TOK(0,"percent") && TOK(3,"||") && TOK(4,"percent") &&
          (TOK(1,"<=") || TOK(1,">")) && (TOK(5,"<=") || TOK(5,">")) && t[2].kind == '#' && t[6].kind == '#' &&
          !percent_error(t[2].text) && !percent_error(t[6].text)) {
        snprintf(msg,size,"[VALIDATION_ERROR]: Expected exactly one term in OR condition for condition with name [%.*s], found 2",RC_FMT(name));
        return msg;
      }
      continue;
    }
    if (chain) continue;
    if (TOK(0,"!") && TOK(1,"(") && TOK(n-1,")")) ATOM("NOT","NOT condition is not allowed here");
    if (t[0].kind == 'w' && !TOK(0,"app") && !TOK(0,"device") && !TOK(0,"version") && !TOK(0,"true") &&
        !TOK(0,"false") && !TOK(0,"percent") && !TOK(0,"dateTime"))
      return "[VALIDATION_ERROR]: at line 1, column 1. Was expecting one of: '(' '!' 'true' 'false' 'app' 'dateTime' 'device' 'percent' 'version'";
    if (TOK(0,"app") && TOK(1,".")) {
      if (TOK(2,"build") || TOK(2,"version")) {
        if (n == 5 && TOK(3,">=") && (t[4].kind == '#' || t[4].kind == 'q')) PARSE(3,"Was expecting: '.'");
        if (n == 8 && TOK(3,".") && TOK(4,">=") && TOK(5,"(") && t[6].kind == 'q' && TOK(7,")")) PARSE(6,"Was expecting: '['");
      }
      if (n == 7 && TOK(2,"firstOpenTimestamp") && TOK(3,">=") && TOK(4,"(") && t[5].kind == 'q' && TOK(6,")"))
        PARSE(3,"Was expecting one of: '<=' '>'");
      if (n == 8 && TOK(2,"customSignal") && TOK(3,"[") && t[4].kind == 'q' && TOK(5,"]") && TOK(6,">=") && t[7].kind == '#') {
        size_t chars = t[5].column-t[4].column-2;
        if (chars > 250) ATOM("CUSTOM_SIGNAL","Custom signal name too long (max 250, found %zu)",chars);
      }
    }
    if (TOK(0,"dateTime") && TOK(2,"dateTime") && TOK(3,"(") && n >= 6 && t[4].kind == 'q' &&
        ((n == 6 && TOK(5,")")) || (n == 8 && TOK(5,",") && t[6].kind == 'q' && TOK(7,")")))) {
      if (TOK(1,"<=")) PARSE(1,"Was expecting one of: '<' '>='");
      if (TOK(1,"<") && n == 8) {
        femu_slice_t zone = t[6].text;
        char z[256];
        const uint8_t *bytes;
        size_t len;
        if (snprintf(z,sizeof(z),"%.*s",RC_FMT(zone)) >= (int)sizeof(z) || !femu_tzdb_lookup(z,&bytes,&len))
          ATOM("TIME","Invalid time zone: '%.*s'",RC_FMT(zone));
      }
    }
    if (n == 3 && TOK(0,"percent") && (TOK(1,"<=") || TOK(1,">")) && t[2].kind == '#') {
      const char *why = percent_error(t[2].text);
      if (why) PARSE(2,why);
    }
    if (n == 5 && TOK(0,"percent") && TOK(1,"between") && t[2].kind == '#' && TOK(3,"and") && t[4].kind == '#') {
      uint64_t low, high;
      if (decimal_micro(t[2].text,&low) && decimal_micro(t[4].text,&high) && low > high)
        ATOM("PERCENT","Invalid micro percent range (%" PRIu64 ", %" PRIu64 "].",low,high);
    }
    bool ids = TOK(0,"app") && TOK(1,".") && TOK(2,"firebaseInstallationId") && TOK(3,"in");
    bool countries = TOK(0,"device") && TOK(1,".") && TOK(2,"country") && TOK(3,"in");
    bool regex = TOK(0,"app") && TOK(1,".") && TOK(2,"version") && TOK(3,".") && TOK(4,"matches") && TOK(5,"(") && TOK(n-1,")");
    if (!ids && !countries && !regex) continue;
    size_t open = regex ? 6 : 4, close = n - 1 - regex;
    if (!TOK(open,"[") || !TOK(close,"]") || close < open+2 || (close-open)%2) continue;
    bool list = true;
    for (size_t j = open+1; j < close; j++) list &= (j-open)%2 ? t[j].kind == 'q' : TOK(j,",");
    if (!list) continue;
    size_t count = (close-open)/2;
    if (ids && count > 50) ATOM("FIREBASE_INSTALLATION_ID","Too many target firebase installation ids (50 allowed, %zu found)",count);
    char bad[2048] = {0};
    bool found = false;
    for (size_t j = open+1; j < close; j+=2) {
      femu_slice_t value = t[j].text;
      if (countries && (value.len != 2 || !isalpha(value.ptr[0]) || !isalpha(value.ptr[1])))
        ATOM("COUNTRIES","Invalid country code '%.*s'",RC_FMT(value));
      if (regex && !balanced(value)) ATOM("APP_VERSION","Invalid app version regex target value: %.*s",RC_FMT(value));
      if (ids && !id_valid(value)) {
        size_t pos = strlen(bad);
        snprintf(bad+pos,sizeof(bad)-pos,"%s%.*s",found ? ", " : "",RC_FMT(value));
        found = true;
      }
    }
    if (found) ATOM("FIREBASE_INSTALLATION_ID","Invalid firebase installation ids : [%s]",bad);
  }
  return NULL;
}
#undef TOK
#undef PARSE
#undef ATOM

static bool write_version(request_t *r, bool rollback) {
  femu_slice_t raw = r->req->body, match = {0}, check = query(r, "validateOnly");
  bool validate = rc_eq(check, "true");
  if (check.ptr && !validate && !rc_eq(check, "false")) return invalid(r, "validateOnly must be a boolean");
  uint64_t source = 0;
  if (rollback) {
    femu_json_val_t input;
    if (femu_json_parse(raw, r->arena, &input) || rc_count(&input) != 1) return invalid(r, "Invalid rollback request");
    rc_json_t *num = alias(&input,"versionNumber","version_number");
    if (num && num->kind == FEMU_JSON_INT64 && num->u.int64_val >= 0) source = (uint64_t)num->u.int64_val;
    else if (!num || num->kind != FEMU_JSON_STRING) return invalid(r, "Invalid rollback request");
    else if (!femu_svc_parse_u64_strict(rc_text(num), &source)) return invalid(r,"Invalid rollback version");
    femu_rc_version_t *old = femu_rc_find(r->store, source);
    if (!old) {
      char missing[256];
      snprintf(missing,sizeof(missing),"[NOT_FOUND]: Template version [%" PRIu64 "] not found for project [ProjectKey{projectNumber=%" PRIu64 ", namespace=firebase}]",source,r->project_number);
      return error_reply(r,404,"NOT_FOUND",r->server ? "Remote Config template version not found" : missing);
    }
    raw = old->raw;
  }
  femu_rc_version_t *v = calloc(1,sizeof(*v));
  if (!v) return internal(r);
  if (!femu_arena_init(&v->arena, 4096) || !(v->raw = femu_svc_arena_dup(&v->arena, raw)).ptr) {
    femu_rc_release(v);
    return internal(r);
  }
  if (femu_json_parse(v->raw, &v->arena, &v->root)) {
    femu_rc_release(v);
    return invalid(r, "Invalid JSON payload");
  }
  char field[128] = {0}, message[4096];
  const char *error = femu_rc_validate_fields(v, message, sizeof(message), field);
  if (error) {
    femu_rc_release(v);
    return error_detail(r,400,"INVALID_ARGUMENT",error,field);
  }
  if (!rollback) {
    if (!femu_http1_get_header(r->req, "if-match", &match)) {
      femu_rc_release(v);
      return error_reply(r,400,"FAILED_PRECONDITION","[VERSION_MISMATCH]: No If-Match header found in ConditionRequestContext or HTTP headers on UpdateRemoteConfig call");
    }
    v->forced = rc_eq(match, "*");
    if (!v->forced && (!match.len || !femu_slice_eq(match,etag(r,r->store->head,false)))) {
      femu_rc_release(v);
      return stale(r,match);
    }
  }
  error = femu_rc_validate(v,message,sizeof(message));
  if (!error && !rollback) error = strict_error(r,&v->root,message,sizeof(message));
  if (error) {
    femu_rc_release(v);
    return invalid(r,error);
  }
  if (!r->server) normalize(v);
  v->source = source;
  v->number = r->store->head + (validate ? 0 : 1);
  v->time = femu_rc_now(r->srv);
  if ((!validate && !v->number) || femu_format_rfc3339(v->time, true, v->timestamp, NULL)) {
    femu_rc_release(v);
    return internal(r);
  }
  char *frac = strchr(v->timestamp,'.');
  if (frac && strlen(frac) > 8) {
    size_t digits = !memcmp(frac+1,"000000",6) ? 0 : !memcmp(frac+4,"000",3) ? 4 : 7;
    strcpy(frac + digits, "Z");
  }
  r->out->tag = etag(r, v->number, validate);
  if (!r->out->tag.len) {
    femu_rc_release(v);
    return internal(r);
  }
  document(r,v,false,validate);
  if (validate || r->out->status != 200) {
    femu_rc_release(v);
    return true;
  }
  int failure = notify(r,v);
  if (failure) {
    femu_rc_release(v);
    return failure == 429 ? error_reply(r,429,"RESOURCE_EXHAUSTED","the functions event queue is at capacity") :
                            error_reply(r,503,"UNAVAILABLE","the functions runtime cannot admit events");
  }
  v->generation = r->srv->remote_generation;
  femu_rc_append(r->store,v);
  if (!r->server) femu_server_notify_rc_streams(r->srv);
  return true;
}

static bool split(femu_slice_t *path, femu_slice_t *part) {
  const uint8_t *slash = memchr(path->ptr, '/', path->len);
  if (!slash) return false;
  *part = femu_slice_from_bytes(path->ptr, (size_t)(slash - path->ptr));
  path->ptr = slash + 1;
  path->len -= part->len + 1;
  return true;
}

static size_t headers(const femu_http1_req_t *req, const char *name) {
  size_t count = 0;
  for (size_t i = 0; i < req->header_count; i++) {
    femu_slice_t k = req->headers[i].name;
    count += k.len == strlen(name) && !strncasecmp((const char *)k.ptr,name,k.len);
  }
  return count;
}

static bool stream_invalidations(request_t *r) {
  femu_json_val_t input;
  int decoded = decode(r, &input);
  uint64_t last_known = 0U;
  if (decoded == 500) return internal(r);
  if (decoded == 413) return error_reply(r, 413, "RESOURCE_EXHAUSTED", "Request payload exceeds the size limit.");
  if (decoded == 200) {
    rc_json_t *lk = rc_get(&input, "lastKnownVersionNumber");
    if (lk && lk->kind == FEMU_JSON_STRING) {
      (void)femu_svc_parse_u64_strict(lk->u.str_val, &last_known);
    } else if (lk && lk->kind == FEMU_JSON_INT64 && lk->u.int64_val >= 0) {
      last_known = (uint64_t)lk->u.int64_val;
    } else if (lk && lk->kind == FEMU_JSON_UINT64) {
      last_known = lk->u.uint64_val;
    }
  } else {
    femu_slice_t enc = {0};
    if (femu_http1_get_header(r->req, "content-encoding", &enc) &&
        !(enc.len == 8U && strncasecmp((const char *)enc.ptr, "identity", 8U) == 0)) {
      return invalid(r, "Invalid JSON payload received.");
    }
  }
  uint64_t observed = r->store ? r->store->head : 0U;
  uint64_t prev = observed > 0U ? observed - 1U : 0U;
  uint64_t sent = (last_known > observed) ? prev : (last_known > prev ? last_known : prev);
  r->out->stream = true;
  r->out->stream_sent = sent;
  r->out->body = femu_slice_from_bytes(NULL, 0U);
  return true;
}

static uint64_t rc_project_number(const femu_server_t *srv) {
  uint64_t hash = UINT64_C(0xcbf29ce484222325);
  for (const char *c = srv->project_id; *c; ++c) hash = (hash ^ (uint8_t)*c) * UINT64_C(0x100000001b3);
  uint64_t num = 100000000000ULL + hash % 900000000000ULL;
  const femu_profile_t *profile = &srv->services.profile;
  for (size_t i = 0; i < profile->auth_project_number_count; ++i) {
    if (rc_eq(profile->auth_project_numbers[i].project, srv->project_id)) num = profile->auth_project_numbers[i].number;
  }
  return num;
}

bool femu_rc_is_client_preflight(const femu_server_t *srv, const femu_http1_req_t *req) {
  femu_slice_t path = req->path_raw, project;
  if (path.len < 13U || memcmp(path.ptr, "/v1/projects/", 13U) != 0) return false;
  path.ptr += 13U;
  path.len -= 13U;
  if (!split(&path, &project)) return false;
  if (!rc_eq(path, "namespaces/firebase:fetch") &&
      !rc_eq(path, "namespaces/firebase:streamFetchInvalidations")) {
    return false;
  }
  femu_slice_t acrm = {0};
  if (!femu_http1_get_header(req, "access-control-request-method", &acrm) || !rc_eq(acrm, "POST")) {
    return false;
  }
  if (rc_eq(project, srv->project_id)) return true;
  uint64_t num = rc_project_number(srv);
  char number[32];
  snprintf(number, sizeof(number), "%" PRIu64, num);
  return num != 0U && rc_eq(project, number);
}

bool femu_rc_dispatch(femu_server_t *srv, const femu_http1_req_t *req, bool authorized, bool ui, femu_rc_reply_t *out) {
  femu_slice_t path = req->path_raw, project, ns = femu_slice_from_cstr("firebase");
  if (path.len < 13 || memcmp(path.ptr, "/v1/projects/",13)) return false;
  path.ptr += 13;
  path.len -= 13;
  if (!split(&path,&project)) return false;
  bool post = rc_eq(req->method,"POST"), get = rc_eq(req->method,"GET");
  bool client_fetch = post && !ui && rc_eq(path,"namespaces/firebase:fetch");
  bool client_stream = post && !ui && rc_eq(path,"namespaces/firebase:streamFetchInvalidations");
  bool client = client_fetch || client_stream;
  bool explicit_ns = !client && path.len >= 11 && !memcmp(path.ptr,"namespaces/",11);
  if (explicit_ns) {
    path.ptr += 11;
    path.len -= 11;
    if (!split(&path,&ns)) return false;
  }
  bool admin = rc_eq(path,"remoteConfig"), list = rc_eq(path,"remoteConfig:listVersions");
  bool rollback = rc_eq(path,"remoteConfig:rollback"), defaults = rc_eq(path,"remoteConfig:downloadDefaults");
  bool plane = rc_eq(ns,"firebase-server") && rc_eq(path,"serverRemoteConfig");
  if (!client && !admin && !list && !rollback && !defaults && !plane) return false;
  *out = (femu_rc_reply_t){.client=client,.status=200,.reason="OK",.type="application/json; charset=UTF-8"};
  request_t r = {.srv=srv,.arena=&srv->scratch_arena,.out=out,.req=req,.server=rc_eq(ns,"firebase-server"),.client=client};
  if (!ui && get && admin && !authorized && !headers(req,"authorization")) {
    out->status = 401;
    out->reason = "Unauthorized";
    out->body = femu_slice_from_cstr("{\"error\":{\"code\":401,\"status\":\"UNAUTHENTICATED\","
        "\"message\":\"Request is missing required authentication credential. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.\","
        "\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"CREDENTIALS_MISSING\",\"domain\":\"googleapis.com\","
        "\"metadata\":{\"method\":\"google.firebase.remoteconfig.v1.RemoteConfigService.GetRemoteConfig\",\"service\":\"firebaseremoteconfig.googleapis.com\"}}]}}");
    return true;
  }
  if (!client && (!authorized || (!ui && headers(req,"authorization") > 1)))
    return error_reply(&r,401,"UNAUTHENTICATED","Remote Config administration requires the local control capability");
  uint64_t hash = UINT64_C(0xcbf29ce484222325);
  for (const char *c = srv->project_id; *c; ++c) hash = (hash ^ (uint8_t)*c) * UINT64_C(0x100000001b3);
  r.project_number = 100000000000ULL + hash % 900000000000ULL;
  const femu_profile_t *profile = &srv->services.profile;
  for (size_t i = 0; i < profile->auth_project_number_count; ++i)
    if (rc_eq(profile->auth_project_numbers[i].project,srv->project_id)) r.project_number = profile->auth_project_numbers[i].number;
  char number[32];
  snprintf(number,sizeof(number),"%" PRIu64,r.project_number);
  if (!rc_eq(project,srv->project_id) && !(!ui && r.project_number && rc_eq(project,number) && (client || (!explicit_ns && admin && get && !req->query_raw.len)))) {
    out->project_mismatch = true;
    return error_reply(&r,404,"NOT_FOUND","Remote Config project not found");
  }
  if (req->body.len > 256U*1024U)
    return error_reply(&r,413,"RESOURCE_EXHAUSTED",client ? "Request payload exceeds the size limit." : "Remote Config request exceeds the local body bound");
  if (!client && !ui && headers(req,"if-match") > 1) return invalid(&r,"Duplicate If-Match header");
  if (!r.server && !rc_eq(ns,"firebase")) {
    char message[512];
    snprintf(message,sizeof(message),"[VALIDATION_ERROR]: template_id field value %.*s unrecognized.",RC_FMT(ns));
    return invalid(&r,message);
  }
  r.store = femu_rc_get_store(srv, r.server);
  if (!r.store) return internal(&r);
  femu_rc_version_t *head = femu_rc_find(r.store,r.store->head);
  rc_json_t *doc = head ? &head->root : NULL;
  if (client_stream) return stream_invalidations(&r);
  if (client_fetch) return fetch(&r,doc,femu_slice_from_cstr(srv->project_id));
  if (!(admin && (get || rc_eq(req->method,"PUT"))) && !(list && get) && !(rollback && post) && !(defaults && get) && !(plane && get))
    return error_reply(&r,405,"METHOD_NOT_ALLOWED","Method not allowed");
  if (!allowed(&r,list ? "pageSize pageToken startTime endTime endVersionNumber" : defaults ? "format" :
                  (rollback || plane) ? "" : get ? "versionNumber" : "validateOnly"))
    return invalid(&r,"Unsupported or duplicate Remote Config query parameter");
  if (plane) return server_template(&r,head);
  if (list) return history(&r);
  if (defaults) return download(&r,doc);
  if (!get) return write_version(&r,rollback);
  femu_slice_t requested = query(&r,"versionNumber");
  uint64_t n = 0;
  if (requested.ptr) {
    bool negative = requested.len && requested.ptr[0] == '-';
    femu_slice_t digits = requested;
    if (negative) { digits.ptr++; digits.len--; }
    if (!femu_svc_parse_u64_strict(digits,&n) || n > (uint64_t)INT64_MAX + negative) {
      for (size_t i = 0; i < requested.len; ++i) {
        if (isdigit(requested.ptr[i]) || requested.ptr[i] == '-') continue;
        char msg[512];
        femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_INVALID, "version_number", "TYPE_INT64", FEMU_GOOGLE_JSON, requested);
        return error_detail(&r,400,"INVALID_ARGUMENT",msg,"version_number");
      }
      return invalid(&r,"Invalid version number");
    }
    if (negative) n = 0;
  }
  femu_rc_version_t *v = n ? femu_rc_find(r.store,n) : head;
  if (head || (r.server && !n)) out->tag = etag(&r,v ? v->number : 0,false);
  if (v) return document(&r,v,true,false);
  out->body = femu_slice_from_cstr("{}\n");
  return true;
}

static femu_slice_t encoding_part(femu_slice_t *rest, uint8_t delimiter) {
  size_t n = 0;
  while (n < rest->len && rest->ptr[n] != delimiter) n++;
  femu_slice_t part = femu_slice_from_bytes(rest->ptr,n);
  size_t consumed = n + (n < rest->len);
  rest->ptr += consumed;
  rest->len -= consumed;
  while (part.len && isspace(*part.ptr)) { part.ptr++; part.len--; }
  while (part.len && isspace(part.ptr[part.len-1])) part.len--;
  return part;
}

static bool accepts_gzip(const femu_http1_req_t *req) {
  bool explicit_gzip = false, gzip = false, wildcard = false;
  for (size_t i = 0; i < req->header_count; i++) {
    femu_slice_t key = req->headers[i].name, rest = req->headers[i].value;
    if (key.len != 15 || strncasecmp((const char *)key.ptr,"accept-encoding",15)) continue;
    while (rest.len) {
      femu_slice_t item = encoding_part(&rest,',');
      femu_slice_t coding = encoding_part(&item,';');
      bool named = coding.len == 4 && !strncasecmp((const char *)coding.ptr,"gzip",4);
      if (!named && !rc_eq(coding,"*")) continue;
      bool enabled = true;
      while (item.len) {
        femu_slice_t param = encoding_part(&item,';');
        if (param.len < 2 || strncasecmp((const char *)param.ptr,"q=",2)) continue;
        /* The reference's `quality.trim().parse::<f64>()`: Rust's float grammar at any length; the last q that
         * parses decides. A header value has no whitespace but space and tab, which `isspace` covers. */
        femu_slice_t value = femu_slice_from_bytes(param.ptr+2,param.len-2);
        while (value.len && isspace(*value.ptr)) { value.ptr++; value.len--; }
        double q = 0.0;
        if (femu_parse_f64(value.ptr,value.len,&q)) enabled = q > 0;
      }
      if (named) { explicit_gzip = true; gzip |= enabled; }
      else wildcard |= enabled;
    }
  }
  return explicit_gzip ? gzip : wildcard;
}

bool femu_rc_wire(femu_arena_t *arena, const femu_http1_req_t *req, femu_rc_reply_t *reply,
                  femu_http_header_t out[5], size_t *count) {
  size_t n = 0;
  if (!reply->client) {
    out[n++] = (femu_http_header_t){femu_slice_from_cstr("Cache-Control"),femu_slice_from_cstr("no-store")};
    out[n++] = (femu_http_header_t){femu_slice_from_cstr("Vary"),femu_slice_from_cstr("accept-encoding")};
    if (!reply->body.len || !accepts_gzip(req)) {
      *count = n;
      return true;
    }
#ifdef FEMU_NO_ZLIB
    (void)arena;
#else
    if (reply->body.len > UINT_MAX) return false;
    z_stream stream = {.next_in=(Bytef *)reply->body.ptr,.avail_in=(uInt)reply->body.len};
    if (deflateInit2(&stream,Z_NO_COMPRESSION,Z_DEFLATED,16+MAX_WBITS,8,Z_DEFAULT_STRATEGY) != Z_OK) return false;
    uLong capacity = deflateBound(&stream,stream.avail_in);
    stream.next_out = capacity <= UINT_MAX ? femu_arena_alloc(arena,capacity) : NULL;
    stream.avail_out = (uInt)capacity;
    Bytef *bytes = stream.next_out;
    bool ok = bytes && deflate(&stream,Z_FINISH) == Z_STREAM_END;
    deflateEnd(&stream);
    if (!ok) return false;
    reply->body = femu_slice_from_bytes(bytes,stream.total_out);
    out[n++] = (femu_http_header_t){femu_slice_from_cstr("Content-Encoding"),femu_slice_from_cstr("gzip")};
#endif
  }
  if (reply->tag.len) out[n++] = (femu_http_header_t){femu_slice_from_cstr("ETag"),reply->tag};
  if (reply->client || reply->tag.len) {
    out[n++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Expose-Headers"),femu_slice_from_cstr("etag")};
  }
  *count = n;
  return true;
}
