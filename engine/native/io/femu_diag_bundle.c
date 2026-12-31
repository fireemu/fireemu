#include "femu_triage_rules.h"
#include "femu_diag_bundle.h"
#include "femu_diag_log.h"
#include "femu_diag_redact.h"
#include "femu_functions_runtime.h"
#include "femu_json_text_scan.h"
#include "femu_product_registry.h"
#include "femu_services_internal.h"
#include "femu_ui.h"
#include "femu_ui_selection.h"
#include "femu_version.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define TEXT_READ 8192U            /* The bytes of one text that are looked at, */
#define TEXT_SHOWN 2048U           /* and the most that are shown. */
#define BUNDLE_BYTES (640U * 1024U) /* No entry is started past this: `fireemu exec` reads an answer of at most 1 MiB. */
#define LOG_RECORDS 100U
#define INDEX_ENTRIES 100U

/* The bundle being written, and where: `comma` says that a member or an item came before the next one. */
typedef struct {
  femu_sbuf_t buf;
  bool comma;
  femu_slice_t *secrets;
  size_t secret_count;
} bundle_t;

static void raw(bundle_t *b, const char *text) { (void)femu_sbuf_puts(&b->buf, text); }

static void separate(bundle_t *b) {
  if (b->comma) raw(b, ",");
  b->comma = true;
}

/* `text` as a JSON string, redacted: this is the only way a text enters the bundle. */
static void put_text(bundle_t *b, femu_slice_t text) {
  char out[TEXT_SHOWN + 16U];
  size_t limit = text.len;
  for (size_t i = 0; i < b->secret_count; ++i) {
    femu_slice_t secret = b->secrets[i];
    if (secret.len < 3U && secret.len != text.len) continue;
    for (size_t j = 0; j < limit && j < TEXT_SHOWN; ++j) {
      size_t match = text.len - j < secret.len ? text.len - j : secret.len;
      if (match < secret.len && match < 3U) continue;
      if (text.ptr[j] == secret.ptr[0] && !memcmp(text.ptr + j, secret.ptr, match)) {
        limit = j;
        break;
      }
    }
  }
  bool cut = text.len > TEXT_READ;
  if (cut) text.len = TEXT_READ;
  size_t n = femu_diag_shown(text, false);
  if (limit < n) n = limit;
  const char *tail = n < text.len ? "[REDACTED]" : cut ? "..." : "";
  if (n > TEXT_SHOWN) {
    n = femu_utf8_cut(text.ptr, TEXT_SHOWN);
    tail = "...";
  }
  if (n != 0U) memcpy(out, text.ptr, n);
  if (!femu_utf8_validate((const uint8_t *)out, n)) {
    for (size_t i = 0U; i < n; i++)
      if ((uint8_t)out[i] >= 0x80U) out[i] = '?';
  }
  memcpy(out + n, tail, strlen(tail));
  (void)femu_sbuf_put_json_str(&b->buf, femu_slice_from_bytes((const uint8_t *)out, n + strlen(tail)));
}

static void name(bundle_t *b, const char *key) {
  separate(b);
  raw(b, "\"");
  raw(b, key);
  raw(b, "\":");
}

static void open_with(bundle_t *b, const char *bracket) {
  raw(b, bracket);
  b->comma = false;
}

static void begin(bundle_t *b, const char *key, const char *bracket) {
  if (key != NULL) name(b, key);
  else separate(b);
  open_with(b, bracket);
}

static void end(bundle_t *b, const char *bracket) {
  raw(b, bracket);
  b->comma = true;
}

static void text(bundle_t *b, const char *key, const char *value) {
  name(b, key);
  put_text(b, femu_slice_from_cstr(value));
}

/* The same, left out when empty. */
static void known(bundle_t *b, const char *key, const char *value) {
  if (*value != '\0') text(b, key, value);
}

static void flag(bundle_t *b, const char *key, bool value) {
  name(b, key);
  raw(b, value ? "true" : "false");
}

static void number(bundle_t *b, const char *key, uint64_t value) {
  char digits[24];
  name(b, key);
  snprintf(digits, sizeof digits, "%" PRIu64, value);
  raw(b, digits);
}

static bool room(const bundle_t *b) { return b->buf.len < BUNDLE_BYTES; }

static void warn(bundle_t *b, const char *source, const char *message) {
  begin(b, NULL, "{");
  text(b, "source", source);
  text(b, "message", message);
  end(b, "}");
}

static void warn_count(bundle_t *b, const char *source, uint64_t count, const char *what) {
  if (count == 0U) return;
  char message[200];
  snprintf(message, sizeof message, "%" PRIu64 " %s", count, what);
  warn(b, source, message);
}

/* A JSON value of the daemon's own making whose texts still come from a request. A member whose name is a secret's
 * shows no value. */
static void put_value(bundle_t *b, const femu_json_val_t *value) {
  uint32_t form = femu_diag_value_form(value->kind == FEMU_JSON_STRING, value->kind == FEMU_JSON_ARRAY,
                                       value->kind == FEMU_JSON_OBJECT);
  if (form == 1U) {
    put_text(b, value->u.str_val);
  } else if (form == 2U) {
    open_with(b, "[");
    for (size_t i = 0U; i < value->u.array_val.count; i++) {
      separate(b);
      put_value(b, &value->u.array_val.items[i]);
    }
    end(b, "]");
  } else if (form == 3U) {
    open_with(b, "{");
    for (size_t i = 0U; i < value->u.object_val.count; i++) {
      const femu_json_member_t *member = &value->u.object_val.members[i];
      separate(b);
      put_text(b, member->key);
      raw(b, ":");
      if (femu_diag_shown(member->key, true) < member->key.len) raw(b, "\"[REDACTED]\"");
      else put_value(b, member->value);
    }
    end(b, "}");
  } else {
    femu_slice_t out;
    if (femu_json_write(value, b->buf.arena, &out) == FEMU_JSON_OK) (void)femu_sbuf_put(&b->buf, out.ptr, out.len);
    else raw(b, "null");
  }
}

/* --- The sections --- */

static void service(bundle_t *b, const char *key, bool enabled, const char *host, uint16_t port) {
  begin(b, key, "{");
  flag(b, "enabled", enabled);
  if (enabled) {
    text(b, "host", *host != '\0' ? host : "127.0.0.1");
    number(b, "port", port);
  }
  end(b, "}");
}

static void product(bundle_t *b, const char *key, const femu_server_t *srv, femu_product_id_t id, const char *host) {
  uint16_t port = femu_ui_service_port(srv->product_ops[id] == femu_product_ops(id), srv->bound_product_port[id], 0U);
  service(b, key, port != 0U, host, port);
}

static void services(bundle_t *b, const femu_server_t *srv) {
  const femu_bind_hosts_t *hosts = &srv->bind_hosts;
  uint16_t storage = femu_ui_service_port(!srv->services.storage_disabled, srv->bound_storage_port, srv->bound_firestore_port);
  uint16_t ui = femu_ui_bound_port(srv);
  begin(b, "services", "{");
  service(b, "auth", !srv->auth_disabled, hosts->auth, srv->bound_http_port);
  service(b, "firestore", srv->bound_firestore_port != 0U, hosts->firestore, srv->bound_firestore_port);
  service(b, "storage", storage != 0U, srv->bound_storage_port != 0U ? hosts->storage : hosts->firestore, storage);
  product(b, "database", srv, FEMU_PRODUCT_DATABASE, hosts->database);
  service(b, "functions", srv->fn_rt != NULL, hosts->functions, srv->bound_functions_port);
  product(b, "pubsub", srv, FEMU_PRODUCT_PUBSUB, hosts->pubsub);
  product(b, "tasks", srv, FEMU_PRODUCT_TASKS, hosts->tasks);
  product(b, "eventarc", srv, FEMU_PRODUCT_EVENTARC, hosts->eventarc);
  service(b, "hosting", srv->hosting != NULL, hosts->hosting, srv->bound_hosting_port);
  service(b, "logging", srv->bound_logging_port != 0U, "", srv->bound_logging_port);
  service(b, "ui", ui != 0U, hosts->ui, ui);
  end(b, "}");
}

/* Newest first. The number of denials that are not listed. */
static uint64_t rules_denials(bundle_t *b, const femu_diag_log_t *log) {
  size_t shown = 0U;
  const femu_diag_denial_t *d;
  begin(b, "rulesDenials", "[");
  while (room(b) && (d = femu_diag_log_at(log, shown)) != NULL) {
    char at[FEMU_RFC3339_MAX_BYTES];
    size_t len;
    begin(b, NULL, "{");
    text(b, "service", d->service);
    text(b, "method", d->method);
    text(b, "path", d->path);
    text(b, strcmp(d->service, "storage") ? "database" : "bucket", d->location);
    flag(b, "signedIn", d->signed_in);
    known(b, "uid", d->uid);
    text(b, "reason", d->reason);
    number(b, "count", d->count);
    if (femu_format_rfc3339(femu_i128_from_sec_nanos(d->seconds, d->nanos), true, at, &len) == FEMU_CLOCK_OK) text(b, "time", at);
    end(b, "}");
    shown++;
  }
  end(b, "]");
  return log->total - shown;
}

/* The number of missing indexes that are not listed. */
static uint64_t missing_indexes(bundle_t *b, const femu_missing_report_t *report) {
  uint64_t dropped = 0U;
  size_t shown = 0U;
  begin(b, "missingIndexes", "[");
  for (; report != NULL; report = report->next) {
    femu_json_val_t index;
    uint64_t left = femu_diag_index_left(report->dropped, shown == INDEX_ENTRIES || !room(b));
    dropped += left;
    if (left != 0U) continue;
    shown++;
    begin(b, NULL, "{");
    text(b, "project", report->project);
    text(b, "database", report->database);
    if (femu_json_parse(femu_slice_from_cstr(report->fragment), b->buf.arena, &index) == FEMU_JSON_OK) {
      name(b, "index");
      put_value(b, &index);
    }
    text(b, "message", report->message);
    end(b, "}");
  }
  end(b, "]");
  return dropped;
}

static const femu_fn_log_entry_t *log_at(const femu_fn_outbox_t *box, uint32_t i) {
  return &box->logs[femu_fn_ring_slot_index(box->log_head, i, FEMU_FN_MAX_LOG_RECORDS)];
}

static bool raw_output(const femu_fn_log_entry_t *entry) { return !strcmp(entry->severity, "STDERR"); }

static uint32_t log_list(const femu_fn_log_entry_t *entry) {
  const char *s = entry->severity;
  bool error = !strcasecmp(s, "error") || !strcasecmp(s, "critical") || !strcasecmp(s, "alert") || !strcasecmp(s, "emergency");
  return femu_diag_log_list(error, raw_output(entry), !strcasecmp(s, "warn") || !strcasecmp(s, "warning"));
}

/* The first of the newest LOG_RECORDS records of `list`. */
static uint32_t log_start(const femu_fn_outbox_t *box, uint32_t list) {
  uint32_t i = box->log_count, found = 0U;
  while (i > 0U && found < LOG_RECORDS)
    if (log_list(log_at(box, --i)) == list) found++;
  return i;
}

/* What the raw line `entry` leaves for the next one (femu_diag_carry). Lines long before the first shown one are read for
 * the PEM markers alone, which is all that can reach that far. */
static uint32_t carried(const femu_fn_log_entry_t *entry, uint32_t held, bool near_tail) {
  femu_slice_t line = femu_slice_from_bytes((const uint8_t *)entry->message, entry->message_len);
  bool cut = near_tail && femu_diag_shown(line, false) < line.len;
  return femu_diag_carry(held, cut, femu_diag_markers(line.ptr, line.len));
}

/* The records of one list, oldest first. */
static void function_logs(bundle_t *b, const femu_fn_outbox_t *box, uint32_t list) {
  uint32_t start = log_start(box, list), held = 0U;
  for (uint32_t i = 0U; i < box->log_count && room(b); i++) {
    const femu_fn_log_entry_t *entry = log_at(box, i);
    bool withheld = femu_diag_withheld(raw_output(entry), held);
    if (raw_output(entry)) held = carried(entry, held, i + 1U >= start);
    if (!femu_diag_listing(i, start, log_list(entry), list)) continue;
    begin(b, NULL, "{");
    text(b, "source", raw_output(entry) ? "stderr" : "log");
    known(b, "severity", raw_output(entry) ? "" : entry->severity);
    known(b, "function", entry->function_name);
    known(b, "invocationId", entry->invocation_id);
    name(b, "message");
    if (withheld) raw(b, "\"[REDACTED]\"");
    else put_text(b, femu_slice_from_bytes((const uint8_t *)entry->message, entry->message_len));
    number(b, "timestampMs", entry->timestamp_ms);
    end(b, "}");
  }
}

/* The deliveries that were given up, oldest first. */
static void failed_deliveries(bundle_t *b, const femu_fn_outbox_t *box) {
  for (uint32_t i = 0U; i < box->dead_count && room(b); i++) {
    const femu_fn_event_record_t *event = &box->dead_letters[femu_fn_ring_slot_index(box->dead_head, i, FEMU_FN_MAX_DEAD_LETTERS)];
    if (box->dead_count - i > LOG_RECORDS) continue;
    begin(b, NULL, "{");
    text(b, "source", "delivery");
    text(b, "function", event->function_name);
    known(b, "trigger", event->trigger_type);
    known(b, "invocationId", event->invocation_id);
    known(b, "eventId", event->event_id);
    number(b, "attempt", event->attempt);
    text(b, "message", *event->last_error ? event->last_error : "invocation failed");
    number(b, "timestampMs", event->finished_ms);
    end(b, "}");
  }
}

static void function_errors(bundle_t *b, const femu_fn_runtime_t *rt) {
  begin(b, "functionErrors", "[");
  if (rt != NULL) {
    const char *startup = femu_fn_runtime_startup_error(rt);
    if (startup != NULL) {
      begin(b, NULL, "{");
      text(b, "source", "startup");
      text(b, "message", startup);
      end(b, "}");
    }
    failed_deliveries(b, femu_fn_runtime_outbox(rt, NULL));
    function_logs(b, femu_fn_runtime_outbox(rt, NULL), 1U);
  }
  end(b, "]");
}

static void warnings(bundle_t *b, const femu_server_t *srv, uint64_t denials_left, uint64_t indexes_left, uint64_t missing) {
  const femu_services_t *svc = &srv->services;
  static const char k_unruled[] = "request(s) refused because no Security Rules are loaded";
  begin(b, "warnings", "[");
  warn_count(b, "firestore", svc->unruled_denials.firestore, k_unruled);
  warn_count(b, "storage", svc->unruled_denials.storage, k_unruled);
  warn_count(b, "database", svc->unruled_denials.database, k_unruled);
  warn_count(b, "firestore", missing, "query(ies) refused for a missing composite index");
  warn_count(b, "bundle", denials_left, "older Security Rules denial(s) are not listed");
  warn_count(b, "bundle", indexes_left, "missing index(es) are not listed");
  if (srv->browser_token_warned) warn(b, "control", "a browser request to the control API was refused without its capability");
  if (srv->fn_rt != NULL) function_logs(b, femu_fn_runtime_outbox(srv->fn_rt, NULL), 2U);
  if (!room(b)) warn(b, "bundle", "the bundle reached its size limit, so later entries are missing");
  end(b, "]");
}

static bool bundle_json(const femu_server_t *srv, femu_arena_t *arena, femu_slice_t *out) {
  bundle_t b = {0};
  const femu_fn_env_t *env = NULL;
  if (srv->fn_rt) (void)femu_fn_runtime_outbox(srv->fn_rt, &env);
  if (env && env->count) {
    size_t capacity = 0U;
    for (size_t i = 0; i < env->count; ++i) {
      const femu_fn_env_entry_t *entry = &env->entries[i];
      if (!entry->is_secret || !*entry->value) continue;
      if (capacity > SIZE_MAX / sizeof(femu_slice_t) - 4U) return false;
      capacity += 4U; /* Raw and escaped forms of the whole value and first line. */
      for (const char *part = entry->value; *part; ++part) {
        if (*part != '\n') continue;
        if (capacity > SIZE_MAX / sizeof(femu_slice_t) - 2U) return false;
        capacity += 2U;
      }
    }
    if (capacity) {
      b.secrets = femu_arena_alloc(arena, capacity * sizeof(femu_slice_t));
      if (!b.secrets) return false;
    }
    for (size_t i = 0; i < env->count; ++i) {
      const femu_fn_env_entry_t *entry = &env->entries[i];
      if (!entry->is_secret || !*entry->value) continue;
      femu_slice_t value = femu_slice_from_cstr(entry->value);
      const char *line = strchr(entry->value, '\n') ? entry->value : NULL;
      for (;;) {
        if (value.len) {
          b.secrets[b.secret_count++] = value;
          femu_sbuf_t encoded;
          femu_sbuf_init(&encoded, arena, 64U);
          (void)femu_sbuf_put_json_str(&encoded, value);
          femu_slice_t quoted;
          if (!femu_sbuf_finish_arena(&encoded, &quoted) || quoted.len < 2U) return false;
          femu_slice_t escaped = femu_slice_from_bytes(quoted.ptr + 1U, quoted.len - 2U);
          if (!femu_slice_eq(value, escaped)) b.secrets[b.secret_count++] = escaped;
        }
        if (!line) break;
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        if (len && line[len - 1U] == '\r') --len;
        value = femu_slice_from_bytes((const uint8_t *)line, len);
        line = end ? end + 1 : NULL;
      }
    }
  }
  femu_sbuf_init(&b.buf, arena, 4096U);
  const femu_profile_t *profile = &srv->services.profile;
  begin(&b, NULL, "{");
  number(&b, "schemaVersion", 1U);
  text(&b, "fireemuVersion", FEMU_VERSION);
  text(&b, "profile", profile->kind == FEMU_PROFILE_STRICT ? "strict" : "emulator");
  flag(&b, "productionExact", profile->production_exact);
  text(&b, "edition", profile->firestore_enterprise ? "enterprise" : "standard");
  number(&b, "uptimeMs", femu_diag_elapsed(femu_diag_uptime_clock_ms(), srv->started_ms));
  services(&b, srv);
  uint64_t denials = rules_denials(&b, &srv->services.denials);
  uint64_t indexes = missing_indexes(&b, srv->services.missing_reports);
  function_errors(&b, srv->fn_rt);
  const femu_strict_divergences_t *d = &srv->services.strict_divergences;
  uint64_t missing = femu_triage_total(srv->services.rejected_missing_indexes, d->world_missing_indexes, 0, 0, 0);
  warnings(&b, srv, denials, indexes, missing);
  const uint64_t counts[FEMU_TRIAGE_COUNT] = {
      missing, d->request_limits, d->auth_idp_assertion, d->auth_expired_token, d->assertion_port_write};
  static const struct {
    const char *code, *service, *summary, *reference, *remediation;
  } categories[FEMU_TRIAGE_COUNT] = {
      {"FIRESTORE_MISSING_INDEX", "firestore", "Query requires a composite index.",
       "https://fireemu.github.io/products/firestore/", "Run with --write-missing-indexes and review the generated indexes."},
      {"HTTP_OR_FIRESTORE_LIMIT", "http", "Request or document exceeds a production limit.",
       "https://fireemu.github.io/compatibility/", "Reduce the URI, headers, payload or document size."},
      {"AUTH_IDP_ASSERTION", "auth", "Identity provider assertion was rejected.",
       "https://fireemu.github.io/products/auth/", "Check the issuer, audience, signature and provider configuration."},
      {"AUTH_EXPIRED_TOKEN", "auth", "Auth credential expired or was revoked.",
       "https://fireemu.github.io/products/auth/", "Sign in again or request a fresh verification code."},
      {"FIRESTORE_ASSERTION_READ_ONLY", "firestore", "The assertion endpoint is read-only.",
       "https://fireemu.github.io/products/firestore/", "Use the regular Firestore endpoint for writes, transactions and Explain."},
  };
  begin(&b, "strictDivergences", "[");
  for (uint32_t i = 0; i < FEMU_TRIAGE_COUNT; ++i) {
    if (!femu_triage_category_active(counts[i])) continue;
    begin(&b, NULL, "{");
    text(&b, "code", categories[i].code);
    text(&b, "service", categories[i].service);
    number(&b, "count", counts[i]);
    text(&b, "classification", femu_triage_classification_kind(i) ? "assertion_port_guard" : "intentional_production_parity");
    text(&b, "summary", categories[i].summary);
    text(&b, "observationRef", categories[i].reference);
    text(&b, "remediation", categories[i].remediation);
    end(&b, "}");
  }
  end(&b, "]");
  end(&b, "}\n");
  return femu_sbuf_finish_arena(&b.buf, out);
}

uint64_t femu_diag_uptime_clock_ms(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0U;
  return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

bool femu_diag_bundle_route(femu_server_t *srv, const femu_http1_req_t *req, bool control_token_ok, femu_i128_t now,
                            femu_server_route_reply_t *reply) {
  (void)now;
  if (!femu_slice_eq(req->path_raw, femu_slice_from_cstr(FEMU_DIAG_BUNDLE_PATH))) return false;
  uint32_t refusal = femu_diag_refusal(control_token_ok, femu_slice_eq(req->method, femu_slice_from_cstr("GET")));
  reply->headers[0] = (femu_http_header_t){femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("no-store")};
  reply->header_count = 1U;
  if (refusal == 403U) {
    reply->status = 403U;
    reply->reason = "Forbidden";
    reply->body = femu_slice_from_cstr(
        "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : the diagnostic bundle needs Authorization: Bearer "
        "<control token> on every method\"}}");
  } else if (refusal == 405U) {
    reply->status = 405U;
    reply->reason = "Method Not Allowed";
    reply->body = femu_slice_from_cstr("{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED : this route is read-only\"}}");
  } else if (bundle_json(srv, &srv->scratch_arena, &reply->body)) {
    reply->status = 200U;
    reply->reason = "OK";
  } else {
    reply->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
  }
  return true;
}
