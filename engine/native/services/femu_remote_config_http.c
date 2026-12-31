#include <ctype.h>
#include <stdatomic.h>
#include "femu_dx.h"
#include "femu_remote_config.h"
#include "femu_format.h"
#include "femu_text_fit.h"
#include "femu_dec2flt.h"
#include "femu_google_json.h"
#include "femu_gfe_page.h"
#include "femu_json_pretty.h"
#include "femu_services_internal.h"
#include "femu_functions_runtime.h"
#include "femu_fn_core_rules.h"
#include <stdarg.h>
#include "femu_auth_scan.h"
#include "femu_cel_lex.h"
#include "femu_fs_admin_text.h"
#include "femu_svc_split.h"
#include "femu_storage_bytes_order.h"
#include "femu_tx_pal.h"
#include "femu_rc_encoding.h"
#include "femu_rc_fields.h"
#include "femu_rc_hex.h"
#include "femu_rc_lex.h"
#include "femu_rc_client.h"
#include "femu_rc_lifecycle.h"
#include "femu_rc_output.h"
#include "femu_rc_payload.h"
#include "femu_rc_publish.h"
#include "femu_rc_reply.h"
#include "femu_rc_route.h"
#include "femu_rc_text.h"
#include "femu_rc_template.h"
#include "femu_rc_validation.h"
#include "femu_unicode.h"
#include "femu_tzdb_bundle.h"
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

static void print(femu_sbuf_t *b, const char *fmt, ...) {
  char buf[512];
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);
  if (!femu_pretty_fits(n, sizeof(buf))) b->oom = true;
  else femu_sbuf_put(b, buf, (size_t)n);
}

/* Template messages may contain explicit nulls, including inside condition and value objects. */
static void json(femu_sbuf_t *b, rc_json_t *value) {
  if (value->kind == FEMU_JSON_OBJECT || value->kind == FEMU_JSON_ARRAY) {
    bool object = value->kind == FEMU_JSON_OBJECT, comma = false;
    femu_sbuf_puts(b, object ? "{" : "[");
    for (size_t i = 0; i < rc_count(value); ++i) {
      const femu_json_member_t *m = object ? &value->u.object_val.members[i] : NULL;
      if (m && femu_rc_optional_kind(m->value) == RC_MISSING) continue;
      if (comma) femu_sbuf_puts(b, ",");
      comma = true;
      if (m) {
        femu_sbuf_put_json_str(b, m->key);
        femu_sbuf_puts(b, ":");
      }
      json(b, m ? m->value : &value->u.array_val.items[i]);
    }
    femu_sbuf_puts(b, object ? "}" : "]");
    return;
  }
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
    femu_sbuf_puts(&formatted,"\n");
    femu_sbuf_free(b);
    *b = formatted;
  }
  if (!femu_sbuf_finish_arena(b, &r->out->body)) return internal(r);
  return true;
}

static bool error_detail(request_t *r, uint16_t code, const char *status, const char *msg, const char *field) {
  r->out->status = code;
  r->out->reason = femu_rc_reason(code);
  r->out->tag = (femu_slice_t){0};
  femu_sbuf_t b = {.arena = r->arena};
  print(&b, "{\"error\":{\"code\":%u,\"status\":\"%s\",\"message\":", code, status);
  string(&b, msg);
  if (field && *field) {
    femu_sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":");
    string(&b, field);
    femu_sbuf_puts(&b, ",\"description\":");
    string(&b, msg);
    femu_sbuf_puts(&b, "}]}]");
  }
  femu_sbuf_puts(&b, "}}");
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

static bool allowed(request_t *r, uint32_t mode) {
  static const char *const names[][2] = {
    {"page_size","pageSize"}, {"page_token","pageToken"}, {"version_number","versionNumber"},
    {"end_version_number","endVersionNumber"}, {"start_time","startTime"}, {"end_time","endTime"},
    {"validate_only","validateOnly"}, {"format","format"}
  };
  bool seen[sizeof(names)/sizeof(names[0])] = {false};
  femu_svc_parse_qparams(r->req->query_raw, r->arena, &r->query);
  for (size_t i = 0; i < r->query.count; i++) {
    femu_slice_t *key = &r->query.keys[i];
    bool ok = false;
    for (size_t j = 0; j < sizeof(names)/sizeof(names[0]); j++) {
      if (rc_eq(*key, names[j][0]) || rc_eq(*key, names[j][1])) {
        *key = femu_slice_from_cstr(names[j][1]);
        ok = femu_rc_option(mode, j, seen[j]);
        seen[j] = true;
        break;
      }
    }
    if (!ok) return false;
  }
  return true;
}

static femu_slice_t etag(request_t *r, uint64_t number, bool validate) {
  femu_sbuf_t b = {.arena = r->arena};
  femu_rc_version_t *ver = number ? femu_rc_find(r->store, number) : NULL;
  uint64_t gen = ver ? ver->generation : r->srv->remote_generation;
  uint64_t version, suffix;
  uint32_t style = femu_rc_tag_style(r->project_number, r->store->head, number, validate, gen, &version, &suffix);
  if (style == RC_TAG_PROJECT) print(&b, "etag-%" PRIu64 "-%" PRIu64, r->project_number, version);
  else print(&b, "etag-fireemu-%s-%" PRIu64 "%s", r->store->id, version, style == RC_TAG_LOCAL_VALIDATE ? "-0" : "");
  if (suffix) print(&b, "-g%" PRIu64, suffix);
  femu_slice_t tag;
  if (!femu_sbuf_finish_arena(&b, &tag)) return (femu_slice_t){0};
  return tag;
}

static void metadata(request_t *r, femu_sbuf_t *b, const femu_rc_version_t *v, bool history, bool validate, bool event) {
  rc_json_t *description = rc_get(rc_get(&v->root, "version"), "description");
  femu_sbuf_puts(b, "{");
  if (event) femu_sbuf_puts(b, "\"@type\":\"type.googleapis.com/google.events.firebase.remoteconfig.v1.RemoteConfigEventData\",");
  if (!validate) {
    print(b, "\"versionNumber\":\"%" PRIu64 "\",\"updateTime\":\"%s\",\"updateOrigin\":\"REST_API\",\"updateType\":\"%s\"",
          v->number, v->timestamp, femu_rc_update_type(v->source, v->forced));
    const char (*user)[2049] = r->srv->services.profile.remote_update_user;
    uint32_t fields = femu_rc_user_fields(validate, history, event, user[0][0] != 0);
    if (fields != RC_USER_OMIT) {
      femu_sbuf_puts(b, ",\"updateUser\":{\"email\":");
      string(b, user[0]);
      if (fields == RC_USER_FULL || fields == RC_USER_EVENT) {
        femu_sbuf_puts(b, ",\"name\":");
        string(b, fields == RC_USER_EVENT ? "" : user[1]);
        femu_sbuf_puts(b, ",\"imageUrl\":");
        string(b, fields == RC_USER_EVENT ? "" : user[2]);
      }
      femu_sbuf_puts(b, "}");
    }
  }
  if (v->source) print(b, ",\"rollbackSource\":\"%" PRIu64 "\",\"description\":\"Rollback to version %" PRIu64 "\"", v->source, v->source);
  else {
    if (event) femu_sbuf_puts(b, ",\"rollbackSource\":\"0\"");
    if ((description && description->kind == FEMU_JSON_STRING) || event) {
      femu_sbuf_puts(b, validate ? "\"description\":" : ",\"description\":");
      femu_sbuf_put_json_str(b, rc_text(description));
    }
  }
  femu_sbuf_puts(b, "}");
}

static void parameters(femu_sbuf_t *b, rc_json_t *map, bool reading, bool plane) {
  femu_sbuf_puts(b, "{");
  for (size_t i = 0; i < rc_count(map); i++) {
    const femu_json_member_t *m = &map->u.object_val.members[i];
    if (i) femu_sbuf_puts(b, ",");
    femu_sbuf_put_json_str(b, m->key);
    femu_sbuf_puts(b, ":{\"defaultValue\":");
    rc_json_t *d = rc_get(m->value, "defaultValue");
    rc_json_t *value = rc_get(d, "value"), *use = rc_get(d, "useInAppDefault");
    if (femu_rc_value_fields(rc_count(d), value && value->kind == FEMU_JSON_NULL, use && use->kind == FEMU_JSON_NULL)) json(b, d);
    else femu_sbuf_puts(b, "{\"value\":\"\"}");
    bool typed = false;
    for (size_t j = 0; j < rc_count(m->value); j++) {
      const femu_json_member_t *f = &m->value->u.object_val.members[j];
      bool type = rc_eq(f->key, "valueType");
      uint32_t action = femu_rc_parameter_field(rc_eq(f->key, "defaultValue"), type, plane,
                                               type && !plane && rc_eq(rc_text(f->value), "PARAMETER_VALUE_TYPE_UNSPECIFIED"));
      if (action == RC_FIELD_OMIT || femu_rc_optional_kind(f->value) == RC_MISSING) continue;
      if (action == RC_FIELD_TYPED) typed = true;
      femu_sbuf_puts(b, ",");
      femu_sbuf_put_json_str(b, f->key);
      femu_sbuf_puts(b, ":");
      json(b, f->value);
    }
    if (reading && !typed) femu_sbuf_puts(b, ",\"valueType\":\"STRING\"");
    femu_sbuf_puts(b, "}");
  }
  femu_sbuf_puts(b, "}");
}

static bool document(request_t *r, femu_rc_version_t *v, bool reading, bool validate) {
  femu_sbuf_t b = {.arena = r->arena};
  rc_json_t *params = rc_get(&v->root, "parameters"), *groups = rc_get(&v->root, "parameterGroups");
  rc_json_t *conditions = rc_get(&v->root, "conditions");
  femu_sbuf_puts(&b, "{\"version\":");
  metadata(r, &b, v, false, validate, false);
  if (rc_count(conditions)) {
    femu_sbuf_puts(&b, ",\"conditions\":");
    json(&b, conditions);
  }
  if (rc_count(params)) {
    femu_sbuf_puts(&b, ",\"parameters\":");
    parameters(&b, params, reading, false);
  }
  if (rc_count(groups)) {
    femu_sbuf_puts(&b, ",\"parameterGroups\":{");
    for (size_t i = 0; i < rc_count(groups); i++) {
      const femu_json_member_t *g = &groups->u.object_val.members[i];
      if (i) femu_sbuf_puts(&b, ",");
      femu_sbuf_put_json_str(&b, g->key);
      femu_sbuf_puts(&b, ":{\"parameters\":");
      parameters(&b, rc_get(g->value, "parameters"), reading, false);
      for (size_t j = 0; j < rc_count(g->value); j++) {
        const femu_json_member_t *m = &g->value->u.object_val.members[j];
        if (rc_eq(m->key, "parameters") || femu_rc_optional_kind(m->value) == RC_MISSING) continue;
        femu_sbuf_puts(&b, ",");
        femu_sbuf_put_json_str(&b, m->key);
        femu_sbuf_puts(&b, ":");
        json(&b, m->value);
      }
      femu_sbuf_puts(&b, "}");
    }
    femu_sbuf_puts(&b, "}");
  }
  femu_sbuf_puts(&b, "}");
  return finish(r, &b);
}

static int by_key(const void *a, const void *b) {
  const femu_json_member_t *left = a, *right = b;
  return femu_storage_bytes_cmp(left->key.ptr, left->key.len, right->key.ptr, right->key.len);
}

/* Defaults preserve the writer's order. Fetch hashes the flattened map in sorted order. */
static femu_json_member_t *flatten(request_t *r, rc_json_t *doc, size_t *count, bool sorted) {
  rc_json_t *params = rc_get(doc, "parameters"), *groups = rc_get(doc, "parameterGroups");
  size_t n = rc_count(params), ng = rc_count(groups);
  for (size_t i = 0; i < ng; i++) {
    size_t len = rc_count(rc_get(groups->u.object_val.members[i].value, "parameters"));
    if (len > SIZE_MAX - n) return NULL;
    n += len;
  }
  size_t slots = femu_rc_array_slots(n, ng, SIZE_MAX / sizeof(femu_json_member_t));
  if (!slots) return NULL;
  femu_json_member_t *rows = femu_arena_alloc(r->arena, slots * sizeof(*rows));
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
  if (plist && femu_rc_cdata(s.ptr, s.len)) {
    femu_sbuf_puts(b, "<![CDATA[");
    femu_sbuf_put(b, s.ptr, s.len);
    femu_sbuf_puts(b, "]]>");
    return;
  }
  for (size_t i = 0; i < s.len; i++) {
    if (femu_rc_escape_close(s.ptr, i, as_json)) femu_sbuf_puts(b, "&gt;");
    else if (s.ptr[i] == '<' || s.ptr[i] == '&') femu_sbuf_puts(b, femu_pretty_replacement(s.ptr[i], as_json));
    else femu_sbuf_put_byte(b, s.ptr[i]);
  }
}

static bool download(request_t *r, rc_json_t *doc) {
  femu_slice_t fmt = query(r, "format");
  uint32_t format = femu_rc_format(fmt.len, rc_eq(fmt, "FORMAT_UNSPECIFIED"), rc_eq(fmt, "PLIST"), rc_eq(fmt, "JSON"), rc_eq(fmt, "XML"));
  bool plist = format == RC_FORMAT_PLIST, js = format == RC_FORMAT_JSON;
  if (format == RC_FORMAT_MISSING)
    return invalid(r, "[VALIDATION_ERROR]: The message's format field is unspecified or unrecognized.");
  if (format == RC_FORMAT_BAD) {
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
  femu_sbuf_puts(&b, js ? "{\n" : plist ? "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n" :
                              "<?xml version=\"1.0\" encoding=\"UTF-8\"?><defaults>\n");
  for (size_t i = 0; i < n; i++) {
    femu_slice_t value = rc_text(rc_get(rc_get(rows[i].value, "defaultValue"), "value"));
    femu_sbuf_puts(&b, js ? (i ? ",\n  " : "  ") : plist ? "\t<key>" : "  <entry>\n    <key>");
    escaped(&b, rows[i].key, js, false);
    femu_sbuf_puts(&b, js ? ": " : plist ? "</key>\n\t<string>" : value.len ? "</key>\n    <value>" : "</key>\n    <value/>");
    escaped(&b, value, js, plist);
    if (!js) femu_sbuf_puts(&b, plist ? "</string>\n" : value.len ? "</value>\n  </entry>\n" : "\n  </entry>\n");
  }
  femu_sbuf_puts(&b, js ? "\n}" : plist ? "</dict>\n</plist>" : "</defaults>");
  return finish(r, &b);
}

static rc_json_t *alias(rc_json_t *obj, const char *key, const char *other) {
  rc_json_t *v = rc_get(obj, key);
  return v ? v : rc_get(obj, other);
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
      uint32_t action = femu_rc_string_byte(quote, c, i + 1 < raw.len);
      if (action == RC_STRING_END) {
        quote = 0;
        femu_sbuf_put_byte(&b, '"');
      } else if (action == RC_STRING_ESCAPE) {
        c = raw.ptr[++i];
        uint8_t next = i + 1 < raw.len ? raw.ptr[i+1] : 0;
        uint32_t digit;
        bool hex = c == 'x' && raw.len - i >= 3 && femu_cel_hex_val(next, &digit) && femu_cel_hex_val(raw.ptr[i+2], &digit);
        uint32_t escape = femu_rc_escape(c, next, hex);
        if (escape == RC_ESCAPE_INVALID) goto invalid_payload;
        if (escape == RC_ESCAPE_LINE) {
          if (c == '\r' && next == '\n') i++;
          continue;
        }
        if (escape == RC_ESCAPE_HEX) {
          femu_sbuf_puts(&b, "\\u00");
          femu_sbuf_put(&b, raw.ptr+i+1, 2);
          i += 2;
        } else if (escape == RC_ESCAPE_UNICODE) {
          femu_sbuf_puts(&b, c == 'v' ? "\\u000b" : "\\u0000");
        } else {
          /* JSON5 identity escapes contribute the character without the backslash. */
          if (escape == RC_ESCAPE_STANDARD) femu_sbuf_put_byte(&b, '\\');
          femu_sbuf_put_byte(&b, c);
        }
      } else {
        if (action == RC_STRING_QUOTE) femu_sbuf_put_byte(&b, '\\');
        femu_sbuf_put_byte(&b, c);
      }
      continue;
    }
    if (FEMU_RC_SPACE(c)) {
      femu_sbuf_put_byte(&b, c);
      continue;
    }
    if (!femu_rc_nest(depth, c, &depth)) goto invalid_payload;
    uint32_t token = femu_rc_payload_token(previous, c);
    if (token == RC_PAYLOAD_QUOTE) {
      quote = c;
      femu_sbuf_put_byte(&b, '"');
    } else if (token == RC_PAYLOAD_COMMA) {
      size_t next = i + 1;
      next += femu_fs_trim_start(raw.ptr + next, raw.len - next);
      uint32_t comma = femu_rc_comma(previous, next < raw.len ? raw.ptr[next] : 0);
      if (comma == RC_COMMA_INVALID) goto invalid_payload;
      if (comma == RC_COMMA_KEEP) femu_sbuf_put_byte(&b, c);
    } else if (token == RC_PAYLOAD_WORD) {
      size_t start = i, end = i;
      while (end < raw.len) {
        uint8_t ch = raw.ptr[end];
        uint32_t part = femu_rc_identifier(ch, end == start, raw.len - end, end + 1 < raw.len ? raw.ptr[end+1] : 0);
        if (part == RC_IDENT_BYTE) {
          end++;
          continue;
        }
        int32_t cp;
        int32_t pos = (int32_t)end;
        if (part == RC_IDENT_ESCAPE) {
          uint32_t value = 0;
          for (size_t j = end+2; j < end+6; j++) {
            uint32_t digit;
            if (!femu_cel_hex_val(raw.ptr[j], &digit)) goto invalid_payload;
            value = femu_cel_hex_step(value, digit);
          }
          cp = (int32_t)value;
          pos += 6;
        } else if (part == RC_IDENT_UTF8) {
          cp = fu_next(raw.ptr, &pos, (int32_t)raw.len);
        } else break;
        if (!(fu_prop(cp) & (end == start ? FU_Start : FU_Continue))) goto invalid_payload;
        end = (size_t)pos;
      }
      if (end == start) goto invalid_payload;
      size_t next = end + femu_fs_trim_start(raw.ptr + end, raw.len - end);
      bool key = next < raw.len && raw.ptr[next] == ':';
      if (key) femu_sbuf_put_byte(&b, '"');
      if (!key && ((end-start == 8 && !memcmp(raw.ptr+start, "Infinity", 8)) ||
                   (end-start == 3 && !memcmp(raw.ptr+start, "NaN", 3)))) femu_sbuf_puts(&b, "null");
      else femu_sbuf_put(&b, raw.ptr+start, end-start);
      if (key) femu_sbuf_put_byte(&b, '"');
      i = end-1;
    } else if (token == RC_PAYLOAD_NUMBER) {
      bool negative = c == '-';
      if (negative || c == '+') {
        if (++i == raw.len) goto invalid_payload;
        c = raw.ptr[i];
      }
      /* serde_json::Value maps non-finite floating point values to null. */
      if (femu_svc_prefix(raw.ptr+i, raw.len-i, (const uint8_t *)"Infinity", 8U)) {
        femu_sbuf_puts(&b, "null");
        i += 7;
      } else if (femu_svc_prefix(raw.ptr+i, raw.len-i, (const uint8_t *)"NaN", 3U)) {
        femu_sbuf_puts(&b, "null");
        i += 2;
      } else if (c == '0' && raw.len-i >= 3 && (raw.ptr[i+1] == 'x' || raw.ptr[i+1] == 'X')) {
        i += 2;
        size_t used;
        uint64_t high, low;
        if (!femu_rc_hex_digits(raw.ptr + i, raw.len - i, &high, &low, &used)) goto invalid_payload;
        i += used - 1U;
        /* json5 parses signed i128 or unsigned u128, then visits large values as f64. */
        uint32_t kind = femu_rc_hex_kind(negative, high, low);
        if (kind == RC_HEX_INVALID) goto invalid_payload;
        if (kind == RC_HEX_DOUBLE) {
          double value = (double)(((__uint128_t)high << 64) | low);
          femu_json_val_t number = {.kind = FEMU_JSON_DOUBLE, .u.double_val = negative ? -value : value};
          json(&b, &number);
        } else if (kind == RC_HEX_MINUS_ZERO) femu_sbuf_puts(&b, "-0.0");
        else print(&b, "%s%llu", negative ? "-" : "", (unsigned long long)low);
      } else {
        if (negative) femu_sbuf_put_byte(&b, '-');
        bool pad;
        size_t end = femu_rc_mantissa(raw.ptr, raw.len, i, &pad);
        if (end == i) goto invalid_payload;
        if (c == '.') femu_sbuf_put_byte(&b, '0');
        femu_sbuf_put(&b, raw.ptr+i, end-i);
        if (pad) femu_sbuf_put_byte(&b, '0');
        i = end - 1;
      }
    } else femu_sbuf_put_byte(&b, c);
    previous = c;
  }
  if (quote || depth) goto invalid_payload;
  femu_slice_t normalized;
  return femu_sbuf_finish_arena(&b,&normalized) && !femu_json_parse_preserve_number_kinds(normalized,arena,input);

invalid_payload:
  femu_sbuf_free(&b);
  return false;
}

static size_t headers(const femu_http1_req_t *req, const char *name);

static int decode(request_t *r, femu_json_val_t *input) {
  femu_slice_t encoding, raw = r->req->body;
  uint32_t kind = RC_BODY_JSON;
  if (femu_http1_get_header(r->req,"content-encoding",&encoding)) {
    bool gzip = femu_svc_ieq(encoding.ptr, encoding.len, (const uint8_t *)"gzip", 4U);
    bool identity = femu_svc_ieq(encoding.ptr, encoding.len, (const uint8_t *)"identity", 8U);
    bool magic = raw.len >= 2 && raw.ptr[0] == 31 && raw.ptr[1] == 139;
    kind = femu_rc_body_kind(headers(r->req, "content-encoding"), gzip, identity, magic);
    if (kind == RC_BODY_INVALID) return 400;
  }
  bool compressed = kind == RC_BODY_GZIP;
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
    uint32_t length;
    uint16_t result = femu_rc_inflate_status(stream.avail_out, status == Z_STREAM_END, &length);
    inflateEnd(&stream);
    if (result != 200) return result;
    raw = femu_slice_from_bytes(buf,length);
#endif
  }
  if (femu_json_parse_preserve_number_kinds(raw,r->arena,input) && !(compressed && native_payload(raw,r->arena,input))) return 400;
  if (input->kind != FEMU_JSON_OBJECT) return 400;
  if (kind == RC_BODY_WEB) {
    femu_slice_t app = rc_text(rc_get(input, "app_id"));
    if (!femu_rc_web_payload(femu_rc_web_app(app.ptr, app.len), rc_get(input, "appId") != NULL,
                             rc_text(rc_get(input, "sdk_version")).len, rc_text(rc_get(input, "app_instance_id")).len)) return 400;
  }
  return 200;
}

typedef struct {
  femu_slice_t text;
  char kind;
  size_t column;
} token_t;

static size_t tokenize(femu_slice_t s, token_t *tokens);

static bool fetch(request_t *r, femu_rc_version_t *head, femu_slice_t project) {
  rc_json_t *doc = head ? &head->root : NULL;
  femu_json_val_t input;
  int decoded = decode(r,&input);
  if (decoded == 500) return internal(r);
  if (decoded == 413) return error_reply(r,413,"RESOURCE_EXHAUSTED","Request payload exceeds the size limit.");
  if (decoded != 200)
    return invalid(r, "Invalid JSON payload received.");
  rc_json_t *conditions = rc_get(doc, "conditions"), *signals = alias(&input, "custom_signals", "customSignals");
  femu_slice_t instance = rc_text(alias(&input, "app_instance_id", "appInstanceId"));
  size_t slots = femu_rc_array_slots(rc_count(conditions), 0U, SIZE_MAX / sizeof(femu_slice_t));
  if (!slots) return internal(r);
  femu_slice_t *matched = femu_arena_alloc(r->arena, slots * sizeof(*matched));
  size_t nm = 0, n;
  femu_json_member_t *rows = flatten(r, doc, &n, true);
  if (!matched || !rows) return internal(r);
  femu_rc_client_t client = {&input, signals, instance, r->arena, femu_rc_now(r->srv)};
  for (size_t i = 0; i < rc_count(conditions); i++) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    femu_slice_t expression = rc_text(rc_get(c, "expression")), name = rc_text(rc_get(c, "name"));
    bool supported;
    if (femu_rc_evaluate(expression, &client, &supported)) matched[nm++] = name;
    else if (!supported && !atomic_exchange(&head->warned[i], true)) {
      char label[129], detail[257];
      size_t n = name.len < sizeof label ? name.len : sizeof label - 1;
      size_t m = expression.len < sizeof detail ? expression.len : sizeof detail - 1;
      for (size_t j = 0; j < n; ++j) label[j] = (char)femu_rc_note_byte(name.ptr[j]);
      for (size_t j = 0; j < m; ++j) detail[j] = (char)femu_rc_note_byte(expression.ptr[j]);
      label[n] = detail[m] = 0;
      const char *hint = tokenize(expression, NULL) == 1U ? " (use a Server Template for version(...))" : "";
      fprintf(stderr, "note: Remote Config client :fetch unsupported condition '%s' evaluates to false: %s%s\n", label, detail, hint);
    }
  }
  femu_sbuf_t map = {.arena = r->arena};
  femu_sbuf_puts(&map, "{");
  bool comma = false;
  for (size_t i = 0; i < n; i++) {
    rc_json_t *p = rows[i].value, *refs = rc_get(p, "conditionalValues"), *chosen = NULL;
    for (size_t j = 0; refs && !chosen && j < nm; j++) chosen = femu_json_object_get(refs, matched[j]);
    bool fallback = !chosen;
    if (fallback) chosen = rc_get(p, "defaultValue");
    rc_json_t *value = rc_get(chosen, "value"), *use = rc_get(chosen, "useInAppDefault");
    size_t fields = femu_rc_value_fields(rc_count(chosen), value && value->kind == FEMU_JSON_NULL,
                                         use && use->kind == FEMU_JSON_NULL);
    if (!femu_rc_emit_value(fallback, femu_rc_optional_kind(value) != RC_MISSING, fields)) continue;
    if (comma) femu_sbuf_puts(&map, ",");
    comma = true;
    femu_sbuf_put_json_str(&map, rows[i].key);
    femu_sbuf_puts(&map, ":");
    femu_sbuf_put_json_str(&map, rc_text(value));
  }
  femu_sbuf_puts(&map, "}");
  femu_slice_t entries;
  if (!femu_sbuf_finish_arena(&map, &entries)) return internal(r);
  uint8_t version[8], digest[32];
  femu_tx_pack_u64_be(version, r->store->head);
  femu_sha256_ctx_t hash;
  femu_sha256_init(&hash);
  femu_sha256_update(&hash, version, 8);
  femu_sha256_update(&hash, entries.ptr, entries.len);
  femu_sha256_final(&hash, digest);
  uint32_t number = femu_rc_fetch_number(digest);
  femu_sbuf_t b = {.arena = r->arena};
  print(&b, "etag-%.*s-firebase-fetch-%" PRId32, RC_FMT(project), (int32_t)number);
  if (!femu_sbuf_finish_arena(&b, &r->out->tag)) return internal(r);
  femu_slice_t previous = {0}, app = rc_text(alias(&input, "app_id", "appId"));
  femu_http1_get_header(r->req, "if-none-match", &previous);
  uint32_t parts = femu_rc_template_parts(n, rc_count(rc_get(doc, "parameterGroups")), rc_count(conditions));
  uint32_t state = femu_rc_fetch_state(doc != NULL, femu_slice_eq(previous, r->out->tag), femu_rc_web_app(app.ptr, app.len), parts);
  if (state == RC_FETCH_ABSENT) femu_sbuf_puts(&b, "{\"state\":\"NO_TEMPLATE\"}");
  else {
    print(&b, "{\"templateVersion\":\"%" PRIu64 "\",\"state\":", r->store->head);
    if (state == RC_FETCH_UNCHANGED) femu_sbuf_puts(&b, "\"NO_CHANGE\"");
    else if (state == RC_FETCH_EMPTY) femu_sbuf_puts(&b, "\"EMPTY_CONFIG\"");
    else {
      femu_sbuf_puts(&b, "\"UPDATE\",\"entries\":");
      femu_sbuf_put(&b, entries.ptr, entries.len);
      femu_slice_t package = rc_text(alias(&input, "package_name", "packageName"));
      size_t first = femu_svc_find(app.ptr, 0U, app.len, ':');
      size_t second = first == app.len ? first : femu_svc_find(app.ptr, first + 1, app.len, ':');
      if (package.len && femu_rc_native_app(app.ptr, app.len, second)) {
        femu_sbuf_puts(&b, ",\"appName\":");
        femu_sbuf_put_json_str(&b, package);
      }
    }
    femu_sbuf_puts(&b, "}");
  }
  return finish(r, &b);
}

static bool history(request_t *r) {
  femu_slice_t page = query(r,"pageSize"), token = query(r,"pageToken"), end = query(r,"endVersionNumber");
  femu_slice_t start_time = query(r,"startTime"), end_time = query(r,"endTime");
  uint64_t value = 0, from = UINT64_MAX, last = 0;
  uint32_t limit;
  char msg[512];
  if (page.ptr && page.len && page.ptr[0] == '-') {
    femu_format_bounded(msg, sizeof(msg), "[VALIDATION_ERROR]: Page size must be non-negative, but was %.*s.", RC_FMT(page));
    return invalid(r, msg);
  }
  bool parsed = page.ptr && femu_svc_parse_u64_strict(page, &value);
  if (!femu_rc_page_limit(page.ptr != NULL, parsed, value, &limit)) return invalid(r, "Invalid page size");
  if (token.len && !femu_svc_parse_u64_strict(token, &from)) {
    femu_format_bounded(msg, sizeof(msg), "[VALIDATION_ERROR]: PageToken [%.*s] is not properly formatted.", RC_FMT(token));
    return invalid(r, msg);
  }
  if (token.len && token.ptr[0] == '0') return invalid(r, "Invalid or expired page token");
  if (end.len > 1 && end.ptr[0] == '-') {
    femu_format_bounded(msg,sizeof(msg),"[VALIDATION_ERROR]: End version number must be at least 0 [%.*s specified].",RC_FMT(end));
    return invalid(r,msg);
  }
  if (end.ptr && !femu_svc_parse_u64_strict(end, &last)) return invalid(r, "Invalid end version number");
  femu_i128_t lo = {0}, hi = {0};
  if (start_time.ptr && femu_parse_rfc3339(start_time, &lo, NULL)) return invalid(r, "Invalid start_time");
  if (end_time.ptr && femu_parse_rfc3339(end_time, &hi, NULL)) return invalid(r, "Invalid end_time");
  if (start_time.ptr && end_time.ptr && femu_i128_cmp(lo,hi) >= 0) {
    femu_format_bounded(msg,sizeof(msg),"[VALIDATION_ERROR]: start_time [%.*s] must be before end_time [%.*s].",RC_FMT(start_time),RC_FMT(end_time));
    return invalid(r,msg);
  }
  femu_i128_t earliest;
  if (end_time.ptr && femu_i128_checked_sub(femu_rc_now(r->srv), femu_i128_from_sec_nanos(91*86400,0), &earliest) &&
      femu_i128_cmp(hi, earliest) < 0) {
    char when[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(earliest,true,when,NULL)) return internal(r);
    femu_format_bounded(msg,sizeof(msg),"[VALIDATION_ERROR]: end_time must be no earlier than %s [%.*s specified].",when,RC_FMT(end_time));
    return invalid(r,msg);
  }
  femu_sbuf_t b = {.arena = r->arena};
  uint64_t next = 0;
  unsigned count = 0;
  for (uint64_t i = r->store->head; femu_rc_visible(r->store->head, i); i--) {
    femu_rc_version_t *v = femu_rc_find(r->store, i);
    bool early = start_time.ptr && femu_i128_cmp(v->time, lo) < 0;
    bool late = end_time.ptr && femu_i128_cmp(v->time, hi) >= 0;
    uint32_t action = femu_rc_history_action(i, from, last, early, late, count, limit);
    if (action == RC_HISTORY_SKIP) continue;
    if (action == RC_HISTORY_NEXT) { next = i; break; }
    femu_sbuf_puts(&b, count++ ? "," : "{\"versions\":[");
    metadata(r, &b, v, true, false, false);
  }
  femu_sbuf_puts(&b, count ? "]" : "{");
  if (next) print(&b, ",\"nextPageToken\":\"%" PRIu64 "\"", next);
  femu_sbuf_puts(&b, "}");
  return finish(r, &b);
}

static int notify(request_t *r, const femu_rc_version_t *v) {
  if (r->server || !r->srv->fn_rt) return 0;
  femu_slice_t events[2];
  const char *project = r->srv->project_id;
  char id[32];
  femu_fn_remote_event_id(project, v->number, id);
  femu_rc_version_t first = *v;
  const uint8_t *stamp = (const uint8_t *)first.timestamp;
  size_t len = strlen(first.timestamp);
  size_t dot = femu_svc_find(stamp, 0U, len, '.');
  if (dot < len) {
    size_t end = femu_svc_find(stamp, dot + 1U, len, 'Z');
    if (end == len) return 503;
    size_t at = femu_rc_trim_stamp(stamp, dot, end);
    strcpy(first.timestamp + at, "Z");
  }
  for (unsigned gen = 0; gen < 2; gen++) {
    femu_sbuf_t b = {.arena = r->arena};
    if (!gen) print(&b, "{\"context\":{\"eventId\":\"%s\",\"timestamp\":\"%s\",\"eventType\":\"google.firebase.remoteconfig.update\",\"resource\":{\"service\":\"firebaseremoteconfig.googleapis.com\",\"name\":\"projects/%s\"}},\"data\":", id,first.timestamp,project);
    else print(&b, "{\"id\":\"%s\",\"time\":\"%s\",\"specversion\":\"1.0\",\"project\":\"%s\",\"source\":\"//firebaseremoteconfig.googleapis.com/projects/%s\",\"type\":\"google.firebase.remoteconfig.remoteConfig.v1.updated\",\"data\":", id,v->timestamp,project,project);
    metadata(r,&b,gen ? v : &first,false,false,gen != 0);
    femu_sbuf_puts(&b, "}");
    if (!femu_sbuf_finish_arena(&b, &events[gen])) return 503;
  }
  return femu_fn_runtime_remote_update(r->srv->fn_rt, events[0], events[1]);
}

static bool stale(request_t *r, femu_slice_t match) {
  uint64_t project = 0, version = 0;
  bool prefix = femu_svc_prefix(match.ptr, match.len, (const uint8_t *)"etag-", 5U);
  size_t dash = prefix ? femu_svc_find(match.ptr, 5U, match.len, '-') : match.len;
  bool numeric = dash < match.len && femu_svc_parse_u64_strict(femu_slice_from_bytes(match.ptr+5,dash-5),&project) &&
                 femu_svc_parse_u64_strict(femu_slice_from_bytes(match.ptr+dash+1,match.len-dash-1),&version);
  uint32_t reason = femu_rc_stale_reason(r->server, numeric, r->project_number, project);
  if (reason == RC_ETAG_GENERIC)
    return error_reply(r,412,"FAILED_PRECONDITION","The Remote Config ETag does not match");
  char message[1024];
  if (reason == RC_ETAG_VERSION) snprintf(message,sizeof(message),"[VERSION_MISMATCH]: Expected version %" PRIu64 ", found %" PRIu64 " for project: ProjectKey{projectNumber=%" PRIu64 ", namespace=firebase}",version,r->store->head,r->project_number);
  else femu_format_bounded(message,sizeof(message),"[VERSION_MISMATCH]: The provided ETag [%.*s] is not of the format \"etag-<project number>-<version number>\".",RC_FMT(match));
  error_reply(r,400,"FAILED_PRECONDITION",message);
  r->out->status = 412;
  r->out->reason = "Precondition Failed";
  return true;
}

/* Client writes remove one whole pair of parentheses. */
static void normalize(femu_rc_version_t *v) {
  rc_json_t *conditions = rc_get(&v->root,"conditions");
  if (!conditions || conditions->kind != FEMU_JSON_ARRAY) return;
  for (size_t i = 0; i < rc_count(conditions); i++) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    rc_json_t *expression = rc_get(c,"expression");
    if (!expression || expression->kind != FEMU_JSON_STRING) continue;
    femu_slice_t text = expression->u.str_val;
    if (!femu_rc_can_unwrap(text.ptr, text.len)) continue;
    femu_slice_t inner = femu_slice_from_bytes(text.ptr + 1, text.len - 2);
    /* The version owns the parser's mutable arena, and has not been published yet. */
    ((femu_json_val_t *)expression)->u.str_val = inner;
  }
}

/* Seed the immutable client history directly. Only REST writes enqueue Functions events. */
static const char *strict_error(femu_server_t *srv, femu_arena_t *arena, bool server, rc_json_t *root,
                                char *msg, size_t size, femu_slice_t *invalid_name);

bool femu_rc_seed(femu_server_t *srv, femu_slice_t raw, char *err, size_t cap) {
  femu_rc_store_t *store = femu_rc_get_store(srv, false);
  femu_rc_version_t *v = calloc(1, sizeof *v);
  const char *error = "Cannot initialize Remote Config";
  char message[4096], field[128] = {0};
  if (!store || store->head || !v || !femu_arena_init(&v->arena, 4096) ||
      !(v->raw = femu_svc_arena_dup(&v->arena, raw)).ptr) goto fail;
  error = "Invalid JSON template";
  if (femu_json_parse(v->raw, &v->arena, &v->root)) goto fail;
  error = femu_rc_validate_fields(v, message, sizeof message, field);
  if (!error) error = femu_rc_validate(v, message, sizeof message);
  if (error) goto fail;
  femu_slice_t name = {0};
  error = strict_error(srv, &srv->scratch_arena, false, &v->root, message, sizeof message, &name);
  if (error) {
    femu_format_bounded(err, cap, "Invalid condition '%.*s': %s", RC_FMT(name), error);
    femu_rc_release(v);
    return false;
  }
  normalize(v);
  error = "Cannot initialize Remote Config history";
  if (!femu_rc_next_version(store->head, false, &v->number)) goto fail;
  v->generation = srv->remote_generation;
  v->time = femu_rc_now(srv);
  if (femu_format_rfc3339(v->time, true, v->timestamp, NULL)) goto fail;
  femu_rc_append(store, v);
  if (femu_rc_copy(srv->remote_initial, srv->remote_config)) return true;
  store->versions[0] = NULL;
  store->head = 0;
fail:
  femu_format_bounded(err, cap, "%s", error);
  femu_rc_release(v);
  return false;
}

/* With no output array, report a server-only call without allocating tokens or matching quoted text. */
static size_t tokenize(femu_slice_t s, token_t *tokens) {
  uint32_t state = 0U;
  size_t count = 0, column = 1;
  for (size_t i = 0; i < s.len;) {
    uint8_t c = s.ptr[i];
    if (FEMU_RC_SPACE(c)) { i++; column++; continue; }
    size_t start = i++;
    bool pair;
    uint8_t kind = femu_rc_token_kind(c, i < s.len ? s.ptr[i] : 0U, &pair);
    token_t t = {.column = column, .kind = (char)kind};
    if (kind == 'w') i = femu_rc_word_end(s.ptr, s.len, i, false);
    else if (kind == '#') i = femu_rc_numeric_end(s.ptr, i, s.len);
    else if (kind == 'q') {
      i += femu_fn_quote_end(s.ptr + i, s.len - i, c);
      if (i == s.len) return SIZE_MAX;
      i++;
    } else if (pair) i++;
    size_t at, length;
    if (!femu_rc_token_span(start, i, kind == 'q', &at, &length)) return SIZE_MAX;
    t.text = femu_slice_from_bytes(s.ptr + at, length);
    if (!tokens) {
      state = femu_dx_rc_step(state, kind == 'w' && rc_eq(t.text, "version"), kind == 's' && c == '(');
      if (state == 2U) return 1U;
      continue;
    }
    column += femu_auth_utf8_chars(s.ptr + start, i - start);
    tokens[count++] = t;
  }
  return count;
}

#define TOK(i,s) ((i) < n && t[i].kind != 'q' && rc_eq(t[i].text,s))
#define PARSE(i,why) do { snprintf(msg,size,"[VALIDATION_ERROR]: at line 1, column %zu. %s",t[i].column,why); return msg; } while (0)
#define ATOM(atom,...) do { \
    char reason[3072]; femu_format_bounded(reason,sizeof(reason),__VA_ARGS__); \
    femu_format_bounded(msg,size,"[VALIDATION_ERROR]: CONDITION_ATOMS_FAIL_VALIDATION Validation error: %s @ %.*s.OR[0].AND[0].%s",reason,RC_FMT(name),atom); \
    return msg; \
  } while (0)
static bool atom(femu_sbuf_t *b, const token_t *t, size_t n) {
  if (TOK(0,"percent")) {
    bool seeded = TOK(1,"(") && n >= 4 && t[2].kind == 'q' && TOK(3,")");
    size_t pos = seeded ? 4 : 1;
    uint64_t low, high;
    if (n < pos+2 || femu_rc_parse_percentage(t[pos+1].text.ptr, t[pos+1].text.len, true, (uint8_t)t[pos+1].kind, &low) != RC_PERCENT_OK) return false;
    uint32_t range = femu_rc_percent_range(n - pos, seeded, TOK(pos,"<="), TOK(pos,">"), TOK(pos,"between"), TOK(pos+2,"and"));
    if (range == RC_RANGE_BAD) return false;
    if (range == RC_RANGE_BETWEEN &&
        (femu_rc_parse_percentage(t[pos+3].text.ptr, t[pos+3].text.len, true, (uint8_t)t[pos+3].kind, &high) != RC_PERCENT_OK ||
         low > high)) return false;
    if (!b) return true;
    femu_sbuf_puts(b,"{\"percent\":{");
    if (seeded) {
      femu_sbuf_puts(b,"\"seed\":");
      femu_sbuf_put_json_str(b,t[2].text);
      femu_sbuf_puts(b,",");
    }
    if (range == RC_RANGE_BETWEEN) {
      print(b,"\"percentOperator\":\"BETWEEN\",\"microPercentRange\":{\"microPercentLowerBound\":%" PRIu64 ",\"microPercentUpperBound\":%" PRIu64 "}",low,high);
    } else {
      print(b,"\"percentOperator\":\"%s\",\"microPercent\":%" PRIu64,range == RC_RANGE_UPPER ? "LESS_OR_EQUAL" : "GREATER_THAN",low);
    }
    femu_sbuf_puts(b,"}}");
    return true;
  }
  bool version = TOK(0,"version") && TOK(1,"(");
  size_t k = version ? 2 : 0;
  if (n < k+8 || !TOK(k,"app") || !TOK(k+1,".") || !TOK(k+2,"customSignal") || !TOK(k+3,"[") ||
      t[k+4].kind != 'q' || !TOK(k+5,"]")) return false;
  femu_sbuf_puts(b,"{\"customSignal\":{\"customSignalKey\":");
  femu_sbuf_put_json_str(b,t[k+4].text);
  femu_sbuf_puts(b,",\"customSignalOperator\":");
  if (!version && TOK(6,".")) {
    if (n < 13 || !(n%2) || !TOK(8,"(") || !TOK(9,"[") || !TOK(n-2,"]") || !TOK(n-1,")")) return false;
    const char *method = TOK(7,"contains") ? "STRING_CONTAINS" : TOK(7,"notContains") ? "STRING_DOES_NOT_CONTAIN" :
                         TOK(7,"matches") ? "STRING_CONTAINS_REGEX" : TOK(7,"exactlyMatches") ? "STRING_EXACTLY_MATCHES" : NULL;
    if (!method) return false;
    string(b,method);
    femu_sbuf_puts(b,",\"targetCustomSignalValues\":[");
    for (size_t i = 10; i < n-2; i+=2) {
      if (t[i].kind != 'q' || (i>10 && !TOK(i-1,",")) || (TOK(7,"matches") && !femu_rc_pattern(t[i].text.ptr, t[i].text.len))) return false;
      if (i>10) femu_sbuf_puts(b,",");
      femu_sbuf_put_json_str(b,t[i].text);
    }
  } else {
    size_t op = version ? 9 : 6;
    if (n != op+2) return false;
    if (version) {
      if (!TOK(8,")") || t[10].kind != 'q' || !femu_rc_version_target(t[10].text.ptr, t[10].text.len)) return false;
    } else {
      if (t[7].kind != '#') return false;
      if (femu_rc_number_end(t[7].text.ptr, t[7].text.len) != t[7].text.len) return false;
    }
    const char *cmp = TOK(op,"<") ? "LESS_THAN" : TOK(op,"<=") ? "LESS_EQUAL" : TOK(op,"==") ? "EQUAL" :
                      TOK(op,"!=") ? "NOT_EQUAL" : TOK(op,">") ? "GREATER_THAN" : TOK(op,">=") ? "GREATER_EQUAL" : NULL;
    if (!cmp) return false;
    print(b,"\"%s_%s\",\"targetCustomSignalValues\":[",version ? "SEMANTIC_VERSION" : "NUMERIC",cmp);
    femu_sbuf_put_json_str(b,t[op+1].text);
  }
  femu_sbuf_puts(b,"]}}");
  return true;
}

static bool chain_valid(femu_sbuf_t *b, const token_t *t, size_t n) {
  /* With no output buffer, validate seeded percentages even in otherwise opaque expressions. */
  if (!b) {
    for (size_t j = 0; j < n; ++j) {
      if (!TOK(j,"percent") || !TOK(j+1,"(")) continue;
      size_t end = j + 2;
      while (end < n && !TOK(end,"&&") && !TOK(end,"||")) ++end;
      while (end - j > 4 && TOK(end-1,")")) --end;
      if (!atom(NULL,t+j,end-j)) return false;
    }
    return true;
  }
  for (size_t start = 0, i = 0; i <= n; i++) {
    if (i < n && !TOK(i,"&&")) continue;
    size_t length, next;
    if (!femu_rc_term(start, i, n, &length, &next)) return false;
    if (start) femu_sbuf_puts(b,",");
    if (!atom(b,t+start,length)) return false;
    start = next;
  }
  return n != 0;
}

static void structured(femu_sbuf_t *b, femu_slice_t expression) {
  size_t slots = femu_rc_array_slots(expression.len, 0U, SIZE_MAX / sizeof(token_t));
  token_t *t = slots ? femu_arena_alloc(b->arena, slots * sizeof(*t)) : NULL;
  if (!t) { b->oom = true; return; }
  size_t n = tokenize(expression,t);
  size_t before = b->len;
  femu_sbuf_puts(b,"{\"orCondition\":{\"conditions\":[{\"andCondition\":{\"conditions\":[");
  if (n == SIZE_MAX || femu_svc_find(expression.ptr, 0U, expression.len, 34U) < expression.len ||
      femu_svc_find(expression.ptr, 0U, expression.len, 92U) < expression.len || !chain_valid(b,t,n)) {
    b->len = before;
    femu_sbuf_puts(b,"{}");
  } else femu_sbuf_puts(b,"]}}]}}");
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
  uint32_t parts = femu_rc_template_parts(n, rc_count(rc_get(&head->root, "parameterGroups")), rc_count(conditions));
  if (parts == RC_TEMPLATE_EMPTY) {
    print(&b,"{\n  \"version\": {\n    \"versionNumber\": \"%" PRIu64 "\",\n    \"isLegacy\": true\n  }\n}\n",head->number);
    if (!femu_sbuf_finish_arena(&b,&r->out->body)) return internal(r);
    return true;
  }
  print(&b,"{\"version\":{\"versionNumber\":\"%" PRIu64 "\",\"isLegacy\":true}",head->number);
  if (parts == RC_TEMPLATE_PARAMETERS || parts == RC_TEMPLATE_BOTH) {
    femu_json_val_t map = {.kind=FEMU_JSON_OBJECT,.u.object_val={rows,n}};
    femu_sbuf_puts(&b,",\"parameters\":");
    parameters(&b,&map,false,true);
  }
  if (rc_count(conditions)) {
    femu_sbuf_puts(&b,",\"conditions\":[");
    for (size_t i=0; i<rc_count(conditions); i++) {
      rc_json_t *c = &conditions->u.array_val.items[i];
      if (i) femu_sbuf_puts(&b,",");
      femu_sbuf_puts(&b,"{\"name\":");
      json(&b,rc_get(c,"name"));
      femu_sbuf_puts(&b,",\"condition\":");
      structured(&b,rc_text(rc_get(c,"expression")));
      femu_sbuf_puts(&b,"}");
    }
    femu_sbuf_puts(&b,"]");
  }
  femu_sbuf_puts(&b,"}");
  return finish(r,&b);
}

/* Check each version/build atom even in a chain with opaque client predicates. */
static const char *strict_version_atoms(femu_arena_t *arena, const token_t *t, size_t n, femu_slice_t name,
                                        char *msg, size_t size) {
  for (size_t i = 0; i < n; ++i) {
    if (!TOK(i,"app") || !TOK(i+1,".") || (!TOK(i+2,"build") && !TOK(i+2,"version"))) continue;
    if (i+3 < n && !TOK(i+3,".")) PARSE(i+3,"Was expecting: '.'");
    if (i+6 < n && TOK(i+5,"(") && !TOK(i+6,"[")) PARSE(i+6,"Was expecting: '['");
    size_t end = i + 5;
    while (end < n && !TOK(end,")")) ++end;
    bool supported = false;
    if (end < n) {
      femu_rc_client_t client = {.arena = arena};
      femu_slice_t atom = femu_slice_from_bytes(t[i].text.ptr, (size_t)(t[end].text.ptr - t[i].text.ptr) + 1);
      (void)femu_rc_evaluate(atom, &client, &supported);
    }
    if (!supported) {
      if (TOK(i+4,"matches")) {
        for (size_t j = i+7; j < end; j += 2) {
          femu_slice_t pattern = t[j].text;
          if (t[j].kind == 'q' && !femu_rc_groups(pattern.ptr, 0U, pattern.len, true))
            ATOM("APP_VERSION","Invalid app version regex target value: %.*s",RC_FMT(pattern));
        }
      }
      ATOM("APP_VERSION","Invalid app version or build condition.");
    }
    i = end;
  }
  return NULL;
}

static const char *strict_error(femu_server_t *srv, femu_arena_t *arena, bool server, rc_json_t *root,
                                char *msg, size_t size, femu_slice_t *invalid_name) {
  if (srv->services.profile.kind != FEMU_PROFILE_STRICT) return NULL;
  rc_json_t *conditions = rc_get(root,"conditions");
  for (size_t i = 0; i < rc_count(conditions); i++) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    femu_slice_t name = rc_text(rc_get(c,"name")), s = rc_text(rc_get(c,"expression"));
    if (invalid_name) *invalid_name = name;
    size_t slots = femu_rc_array_slots(s.len, 0U, SIZE_MAX / sizeof(token_t));
    token_t *t = slots ? femu_arena_alloc(arena, slots * sizeof(*t)) : NULL;
    if (!t) return "Out of memory";
    size_t n = tokenize(s,t);
    if (n == SIZE_MAX || !chain_valid(NULL,t,n)) ATOM("PERCENT","Invalid seeded percent condition.");
    if (server) {
      if (femu_svc_find(s.ptr, 0U, s.len, 34U) < s.len || femu_svc_find(s.ptr, 0U, s.len, 92U) < s.len) continue;
      femu_sbuf_t scratch = {.arena=arena};
      size_t sep = 0;
      while (sep < n && !TOK(sep,"||")) sep++;
      bool disjunction = sep < n && chain_valid(&scratch,t,sep) && chain_valid(&scratch,t+sep+1,n-sep-1);
      bool negation = n >= 4 && TOK(0,"!") && TOK(1,"(") && TOK(n-1,")") && chain_valid(&scratch,t+2,n-3);
      femu_sbuf_free(&scratch);
      uint32_t problem = femu_rc_server_problem(n, disjunction, negation, TOK(0,"true"), TOK(0,"false"));
      if (problem == RC_STRICT_OR) {
        femu_format_bounded(msg,size,"[VALIDATION_ERROR]: Expected exactly one term in OR condition for condition with name [%.*s], found 2",RC_FMT(name));
        return msg;
      }
      if (problem == RC_STRICT_NOT) ATOM("NOT","NOT condition is not allowed here");
      if (problem == RC_STRICT_TRUE) ATOM("ALWAYS_TRUE","ALWAYS_TRUE condition is not allowed here");
      if (problem == RC_STRICT_FALSE) ATOM("ALWAYS_FALSE","ALWAYS_FALSE condition is not allowed here");
      continue;
    }
    const char *version_error = strict_version_atoms(arena, t, n, name, msg, size);
    if (version_error) return version_error;
    int depth = 0;
    size_t ors = 0;
    bool chain = false;
    for (size_t j = 0; j < n; j++) {
      uint32_t logic = femu_rc_logic(depth, TOK(j,"(") || TOK(j,"["), TOK(j,")") || TOK(j,"]"), TOK(j,"||"), TOK(j,"&&"), &depth);
      if (logic == RC_LOGIC_OR) ors++;
      else if (logic == RC_LOGIC_AND) chain = true;
    }
    if (ors) {
      uint64_t threshold;
      if (ors == 1 && n == 7 && TOK(0,"percent") && TOK(3,"||") && TOK(4,"percent") &&
          (TOK(1,"<=") || TOK(1,">")) && (TOK(5,"<=") || TOK(5,">")) && t[2].kind == '#' && t[6].kind == '#' &&
          femu_rc_parse_percentage(t[2].text.ptr, t[2].text.len, false, 0U, &threshold) == RC_PERCENT_OK &&
          femu_rc_parse_percentage(t[6].text.ptr, t[6].text.len, false, 0U, &threshold) == RC_PERCENT_OK) {
        femu_format_bounded(msg,size,"[VALIDATION_ERROR]: Expected exactly one term in OR condition for condition with name [%.*s], found 2",RC_FMT(name));
        return msg;
      }
      continue;
    }
    if (!n || chain) continue;
    if (TOK(0,"!") && TOK(1,"(") && TOK(n-1,")")) ATOM("NOT","NOT condition is not allowed here");
    if (t[0].kind == 'w' && !TOK(0,"app") && !TOK(0,"device") && !TOK(0,"version") && !TOK(0,"true") &&
        !TOK(0,"false") && !TOK(0,"percent") && !TOK(0,"dateTime"))
      return "[VALIDATION_ERROR]: at line 1, column 1. Was expecting one of: '(' '!' 'true' 'false' 'app' 'dateTime' 'device' 'percent' 'version'";
    if (TOK(0,"app") && TOK(1,".")) {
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
        bool whole = femu_text_fit(zone.ptr,zone.len,sizeof(z)) == 0;
        if (whole) snprintf(z,sizeof(z),"%.*s",RC_FMT(zone));
        if (!whole || !femu_tzdb_lookup(z,&bytes,&len))
          ATOM("TIME","Invalid time zone: '%.*s'",RC_FMT(zone));
      }
    }
    if (n == 3 && TOK(0,"percent") && (TOK(1,"<=") || TOK(1,">")) && t[2].kind == '#') {
      uint64_t threshold;
      uint32_t issue = femu_rc_parse_percentage(t[2].text.ptr, t[2].text.len, false, 0U, &threshold);
      if (issue != RC_PERCENT_OK) PARSE(2, femu_rc_percent_message(issue));
    }
    if (n == 5 && TOK(0,"percent") && TOK(1,"between") && t[2].kind == '#' && TOK(3,"and") && t[4].kind == '#') {
      uint64_t low, high;
      if (femu_rc_decimal_micro(t[2].text.ptr, t[2].text.len, &low) && femu_rc_decimal_micro(t[4].text.ptr, t[4].text.len, &high) && low > high)
        ATOM("PERCENT","Invalid micro percent range (%" PRIu64 ", %" PRIu64 "].",low,high);
    }
    bool ids = TOK(0,"app") && TOK(1,".") && TOK(2,"firebaseInstallationId") && TOK(3,"in");
    bool countries = TOK(0,"device") && TOK(1,".") && TOK(2,"country") && TOK(3,"in");
    if (!ids && !countries) continue;
    size_t open = 4, close = n - 1;
    size_t count = femu_rc_list_count(open, close);
    if (!count || !TOK(open,"[") || !TOK(close,"]")) continue;
    bool list = true;
    for (size_t j = open+1; j < close; j++) list &= (j-open)%2 ? t[j].kind == 'q' : TOK(j,",");
    if (!list) continue;
    if (ids && count > 50) ATOM("FIREBASE_INSTALLATION_ID","Too many target firebase installation ids (50 allowed, %zu found)",count);
    char bad[2048] = {0};
    bool found = false;
    for (size_t j = open+1; j < close; j+=2) {
      femu_slice_t value = t[j].text;
      if (countries && !femu_rc_country(value.ptr, value.len))
        ATOM("COUNTRIES","Invalid country code '%.*s'",RC_FMT(value));
      if (ids && !femu_rc_installation_id(value.ptr, value.len)) {
        size_t pos = strlen(bad);
        femu_format_bounded(bad+pos,sizeof(bad)-pos,"%s%.*s",found ? ", " : "",RC_FMT(value));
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
    femu_slice_t version = query(r, "versionNumber");
    femu_json_val_t input = {0};
    if (raw.len && femu_json_parse(raw, r->arena, &input)) return invalid(r, "Invalid rollback request");
    if (version.ptr) {
      if ((raw.len && (input.kind != FEMU_JSON_OBJECT || rc_count(&input))) ||
          !femu_svc_parse_u64_strict(version, &source)) return invalid(r, "Invalid rollback version");
    } else if (raw.len && (input.kind != FEMU_JSON_OBJECT || rc_count(&input))) {
      if (rc_count(&input) != 1) return invalid(r, "Invalid rollback request");
      rc_json_t *num = alias(&input,"versionNumber","version_number");
      uint32_t mode = femu_rc_source(num ? num->kind : RC_MISSING, num && num->kind == FEMU_JSON_INT64 ? num->u.int64_val : 0, &source);
      if (mode == RC_SOURCE_BAD) return invalid(r, "Invalid rollback request");
      if (mode == RC_SOURCE_STRING && !femu_svc_parse_u64_strict(rc_text(num), &source)) return invalid(r,"Invalid rollback version");
    }
    if (!source) return invalid(r, "[VALIDATION_ERROR]: Version to roll back to must be >= 1 [0 specified].");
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
  bool present = !rollback && femu_http1_get_header(r->req, "if-match", &match);
  bool wildcard = present && rc_eq(match, "*");
  bool equal = present && !wildcard && match.len && femu_slice_eq(match, etag(r, r->store->head, false));
  uint32_t precondition = femu_rc_precondition(rollback, present, wildcard, match.len != 0U, equal);
  if (precondition == RC_MATCH_MISSING) {
    femu_rc_release(v);
    return error_reply(r,400,"FAILED_PRECONDITION","[VERSION_MISMATCH]: No If-Match header found in ConditionRequestContext or HTTP headers on UpdateRemoteConfig call");
  }
  if (precondition == RC_MATCH_STALE) {
    femu_rc_release(v);
    return stale(r,match);
  }
  v->forced = precondition == RC_MATCH_FORCE;
  error = femu_rc_validate(v,message,sizeof(message));
  if (!error && !rollback) error = strict_error(r->srv, r->arena, r->server, &v->root, message, sizeof message, NULL);
  if (error) {
    femu_rc_release(v);
    return invalid(r,error);
  }
  if (!r->server) normalize(v);
  v->source = source;
  bool numbered = femu_rc_next_version(r->store->head, validate, &v->number);
  v->time = femu_rc_now(r->srv);
  if (!numbered || femu_format_rfc3339(v->time, true, v->timestamp, NULL)) {
    femu_rc_release(v);
    return internal(r);
  }
  char *frac = strchr(v->timestamp,'.');
  if (frac) {
    size_t len = strlen(frac);
    size_t digits = femu_rc_precision((const uint8_t *)frac, len);
    if (digits != len) strcpy(frac + digits, "Z");
  }
  r->out->tag = etag(r, v->number, validate);
  if (!r->out->tag.len) {
    femu_rc_release(v);
    return internal(r);
  }
  document(r,v,false,validate);
  uint32_t action = femu_rc_publication(validate, r->out->status, false, 0);
  if (action == RC_NOTIFY) {
    int failure = notify(r,v);
    action = femu_rc_publication(validate, r->out->status, true, failure);
  }
  if (action != RC_APPEND) {
    femu_rc_release(v);
    if (action == RC_DISCARD) return true;
    if (action == RC_SATURATED) return error_reply(r,429,"RESOURCE_EXHAUSTED","the functions event queue is at capacity");
    return error_reply(r,503,"UNAVAILABLE","the functions runtime cannot admit events");
  }
  v->generation = r->srv->remote_generation;
  femu_rc_append(r->store,v);
  if (!r->server) femu_server_notify_rc_streams(r->srv);
  return true;
}

static bool split(femu_slice_t *path, femu_slice_t *part) {
  size_t slash;
  size_t next = femu_svc_split_next(path->ptr, 0U, path->len, '/', &slash);
  if (slash == path->len) return false;
  *part = femu_slice_from_bytes(path->ptr, slash);
  path->ptr += next;
  path->len -= next;
  return true;
}

static size_t headers(const femu_http1_req_t *req, const char *name) {
  size_t count = 0;
  for (size_t i = 0; i < req->header_count; i++) {
    femu_slice_t k = req->headers[i].name;
    count += femu_svc_ieq(k.ptr, k.len, (const uint8_t *)name, strlen(name));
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
        !femu_svc_ieq(enc.ptr, enc.len, (const uint8_t *)"identity", 8U)) {
      return invalid(r, "Invalid JSON payload received.");
    }
  }
  uint64_t observed = r->store ? r->store->head : 0U;
  r->out->stream = true;
  r->out->stream_sent = femu_rc_stream_cursor(observed, last_known);
  r->out->body = femu_slice_from_bytes(NULL, 0U);
  return true;
}

static uint64_t rc_project_number(const femu_server_t *srv) {
  uint64_t num = femu_rc_number_for_id((const uint8_t *)srv->project_id, strlen(srv->project_id));
  const femu_profile_t *profile = &srv->services.profile;
  for (size_t i = 0; i < profile->auth_project_number_count; ++i) {
    if (rc_eq(profile->auth_project_numbers[i].project, srv->project_id)) num = profile->auth_project_numbers[i].number;
  }
  return num;
}

bool femu_rc_is_client_preflight(const femu_server_t *srv, const femu_http1_req_t *req) {
  femu_slice_t path = req->path_raw, project;
  if (!femu_svc_prefix(path.ptr, path.len, (const uint8_t *)"/v1/projects/", 13U)) return false;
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
  if (!femu_svc_prefix(path.ptr, path.len, (const uint8_t *)"/v1/projects/", 13U)) return false;
  path.ptr += 13;
  path.len -= 13;
  if (!split(&path,&project)) return false;
  bool post = rc_eq(req->method,"POST"), get = rc_eq(req->method,"GET");
  uint32_t route = femu_rc_client_route(ui, post, rc_eq(path, "namespaces/firebase:fetch"), rc_eq(path, "namespaces/firebase:streamFetchInvalidations"));
  bool client = route != RC_NOT_CLIENT;
  bool explicit_ns = !client && femu_svc_prefix(path.ptr, path.len, (const uint8_t *)"namespaces/", 11U);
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
  uint32_t mode = femu_rc_method(get, rc_eq(req->method,"PUT"), post, admin, list, rollback, defaults, plane);
  /* No RPC has this method: production's front end answers before any credential is read. */
  if (mode == RC_METHOD_BAD && !client && !ui && srv->services.profile.kind == FEMU_PROFILE_STRICT) {
    out->status = 404;
    out->reason = "Not Found";
    out->type = FEMU_GFE_HTML_TYPE;
    out->body = femu_slice_from_cstr(FEMU_GFE_NOT_FOUND_HTML);
    return true;
  }
  uint32_t access = femu_rc_access(ui, get, admin, client, authorized, !ui && !client ? headers(req, "authorization") : 0U);
  if (access == RC_ACCESS_MISSING) {
    out->status = 401;
    out->reason = "Unauthorized";
    out->body = femu_slice_from_cstr("{\"error\":{\"code\":401,\"status\":\"UNAUTHENTICATED\","
        "\"message\":\"Request is missing required authentication credential. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.\","
        "\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"CREDENTIALS_MISSING\",\"domain\":\"googleapis.com\","
        "\"metadata\":{\"method\":\"google.firebase.remoteconfig.v1.RemoteConfigService.GetRemoteConfig\",\"service\":\"firebaseremoteconfig.googleapis.com\"}}]}}");
    return true;
  }
  if (access == RC_ACCESS_DENIED)
    return error_reply(&r,401,"UNAUTHENTICATED","Remote Config administration requires the local control capability");
  r.project_number = rc_project_number(srv);
  char number[32];
  snprintf(number,sizeof(number),"%" PRIu64,r.project_number);
  if (!femu_rc_project_allowed(rc_eq(project, srv->project_id), ui, r.project_number, rc_eq(project, number),
                               client, explicit_ns, admin, get, req->query_raw.len)) {
    out->project_mismatch = true;
    return error_reply(&r,404,"NOT_FOUND","Remote Config project not found");
  }
  uint32_t problem = femu_rc_request_problem(req->body.len, mode == RC_QUERY_VALIDATE, client, ui, !client && !ui ? headers(req, "if-match") : 0U,
                                              r.server, rc_eq(ns, "firebase"));
  if (problem == RC_REQUEST_LARGE)
    return error_reply(&r,413,"RESOURCE_EXHAUSTED",client ? "Request payload exceeds the size limit." : "Remote Config request exceeds the local body bound");
  if (problem == RC_REQUEST_DUPLICATE) return invalid(&r,"Duplicate If-Match header");
  if (problem == RC_REQUEST_NAMESPACE) {
    char message[512];
    femu_format_bounded(message,sizeof(message),"[VALIDATION_ERROR]: template_id field value %.*s unrecognized.",RC_FMT(ns));
    return invalid(&r,message);
  }
  r.store = femu_rc_get_store(srv, r.server);
  if (!r.store) return internal(&r);
  femu_rc_version_t *head = femu_rc_find(r.store,r.store->head);
  rc_json_t *doc = head ? &head->root : NULL;
  if (route == RC_STREAM) return stream_invalidations(&r);
  if (route == RC_FETCH) return fetch(&r,head,femu_slice_from_cstr(srv->project_id));
  if (mode == RC_METHOD_BAD) return error_reply(&r,405,"METHOD_NOT_ALLOWED","Method not allowed");
  if (!allowed(&r, mode))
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
    uint64_t magnitude = 0;
    bool parsed = femu_svc_parse_u64_strict(digits, &magnitude);
    if (!femu_rc_version_request(parsed, negative, magnitude, &n)) {
      if (!femu_rc_integer_alphabet(requested.ptr, requested.len)) {
        char msg[512];
        femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_INVALID, "version_number", "TYPE_INT64", FEMU_GOOGLE_JSON, requested);
        return error_detail(&r,400,"INVALID_ARGUMENT",msg,"version_number");
      }
      return invalid(&r,"Invalid version number");
    }
  }
  femu_rc_version_t *v = n ? femu_rc_find(r.store,n) : head;
  if (head || (r.server && !n)) out->tag = etag(&r,v ? v->number : 0,false);
  if (v) return document(&r,v,true,false);
  out->body = femu_slice_from_cstr("{}\n");
  return true;
}

static femu_slice_t encoding_part(femu_slice_t *rest, uint8_t delimiter) {
  size_t end;
  size_t consumed = femu_svc_split_next(rest->ptr, 0U, rest->len, delimiter, &end);
  size_t start = femu_fs_trim_start(rest->ptr, end);
  end = femu_fs_trim_end(rest->ptr, start, end);
  femu_slice_t part = femu_slice_from_bytes(rest->ptr + start, end - start);
  rest->ptr += consumed;
  rest->len -= consumed;
  return part;
}

bool femu_rc_accepts_gzip(const femu_http1_req_t *req) {
  uint32_t state = RC_GZIP_ABSENT;
  for (size_t i = 0; i < req->header_count; i++) {
    femu_slice_t key = req->headers[i].name, rest = req->headers[i].value;
    if (!femu_svc_ieq(key.ptr, key.len, (const uint8_t *)"accept-encoding", 15U)) continue;
    while (rest.len) {
      femu_slice_t item = encoding_part(&rest,',');
      femu_slice_t coding = encoding_part(&item,';');
      bool named = femu_svc_ieq(coding.ptr, coding.len, (const uint8_t *)"gzip", 4U);
      if (!named && !rc_eq(coding,"*")) continue;
      bool enabled = true;
      while (item.len) {
        femu_slice_t param = encoding_part(&item,';');
        /* The last q parsed by Rust's decimal grammar wins. The splitter trims the end of the parameter. */
        size_t start = femu_rc_quality(param.ptr, param.len);
        if (!start) continue;
        double q = 0.0;
        if (femu_parse_f64(param.ptr + start, param.len - start, &q)) enabled = q > 0;
      }
      state = femu_rc_negotiate(state, named, enabled);
    }
  }
  return femu_rc_gzip_allowed(state);
}

bool femu_rc_wire(femu_arena_t *arena, const femu_http1_req_t *req, femu_rc_reply_t *reply,
                  femu_http_header_t out[5], size_t *count) {
#ifdef FEMU_NO_ZLIB
  (void)arena;
  const bool zlib = false;
#else
  const bool zlib = true;
#endif
  bool compress, tag, expose;
  bool accepted = !reply->client && reply->body.len && femu_rc_accepts_gzip(req);
  size_t expected = femu_rc_wire_plan(reply->client, reply->body.len != 0U, accepted, zlib, reply->tag.len != 0U, &compress, &tag, &expose);
  size_t n = 0;
  if (!reply->client) {
    out[n++] = (femu_http_header_t){femu_slice_from_cstr("Cache-Control"),femu_slice_from_cstr("no-store")};
    out[n++] = (femu_http_header_t){femu_slice_from_cstr("Vary"),femu_slice_from_cstr("accept-encoding")};
  }
#ifndef FEMU_NO_ZLIB
  if (compress) {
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
  }
#endif
  if (tag) out[n++] = (femu_http_header_t){femu_slice_from_cstr("ETag"),reply->tag};
  if (expose) {
    out[n++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Expose-Headers"),femu_slice_from_cstr("etag")};
  }
  *count = n;
  return n == expected;
}
