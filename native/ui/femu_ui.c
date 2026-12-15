/* The Emulator UI listener: see femu_ui.h. Reference `crates/fireemu-adapter-ui/src/lib.rs`, `api.rs`, `sse.rs`,
 * `server.rs` and `crates/fireemu/src/ui.rs`. */

#include "femu_ui.h"
#include "femu_hosting.h"
#include "femu_remote_config.h"

#ifdef _WIN32
#define send femu_win_send
#else
#include <arpa/inet.h>
#endif
#include <errno.h>
#ifndef _WIN32
#include <netinet/in.h>
#include <poll.h>
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/socket.h>
#endif
#include <time.h>
#include <unistd.h>
#include <time.h>

#include "femu_appcheck.h"
#include "femu_crypto.h"
#include "femu_event_loop.h"
#include "femu_functions_runtime.h"
#include "femu_json.h"
#include "femu_profile.h"
#include "femu_ps_rest_json.h"
#include "femu_ps_service.h"
#include "femu_rtdb_rest.h"
#include "femu_session_registry.h"
#include "femu_storage_config.h"
#include "femu_ui_assets.h"
#include "femu_ui_console.h"
#include "femu_ui_selection.h"
#include "femu_wire.h"

/* How long a forwarded request may take before the page is answered 504 (the slowest route the fronts reach,
 * `:awaitIdle`, waits far less). */
#define UI_HOLD_MS 300000U
/* The keep-alive comment interval of an event stream (reference `sse::HEARTBEAT`). */
#define UI_HEARTBEAT_MS 15000U
/* What the forwarded request's head may add to the body. */
#define UI_HEAD_ROOM 8192U

typedef enum {
  UI_FWD_JSON = 0,     /* Firestore, Auth, control: the answer's body as JSON */
  UI_FWD_JSON_NO_STORE, /* the same, `Cache-Control: no-store` (privileged diagnostics, App Check secrets) */
  UI_FWD_PS,
  UI_FWD_DISCOVER,
  UI_FWD_DB,
  UI_FWD_INVOKE,
  UI_FWD_STORAGE,      /* the Storage JSON API: the answer's own headers */
  UI_FWD_DOWNLOAD,     /* a Storage download: saved, never rendered */
  UI_FWD_INDEX,        /* `GET /v1/sessions` for the page's configuration */
  UI_FWD_CONFIG,       /* `GET /v1/sessions` for `GET /ui/api/config` */
  UI_FWD_BUCKETS       /* `GET /v1/sessions` for `GET /ui/api/storage/buckets` */
} ui_fwd_kind_t;

typedef struct {
  char *session, *project, *name, *target;
  const char *method;
  bool admin;
  femu_slice_t body;
  char storage[];
} ui_db_t;

static void db_free(ui_db_t *db) {
  if (db) free(db->target);
  free(db);
}

typedef struct {
  bool active;
  int fd;
  femu_conn_ref_t conn;
  ui_fwd_kind_t kind;
  bool keep_alive;
  bool head; /* a HEAD of the page: the head only */
  bool sent;
  ui_db_t *db;
  uint64_t started_ms;
  uint8_t *out;
  size_t out_len, out_pos;
  uint8_t *in;
  size_t in_len, in_cap;
  char nonce[33];
  char project[FEMU_UI_PROJECT_MAX + 1U];
  size_t project_len;
} ui_fwd_t;

typedef struct {
  bool active;
  femu_conn_ref_t conn;
  bool functions;
  femu_fn_ui_cursor_t cursor;
  uint64_t poll_ms;
  uint64_t seen_seq;
  uint64_t seen_incarnation;
  uint64_t beat_ms; /* the last heartbeat (0: none yet) */
} ui_watch_t;

typedef struct {
  ui_fwd_t fwd[FEMU_UI_MAX_FORWARDS];
  ui_watch_t watch[FEMU_UI_MAX_STREAMS];
} ui_ctx_t;

/* --- Growable output --- */

typedef struct {
  char *p;
  size_t len;
  size_t cap;
  bool oom;
} ui_buf_t;

static void buf_put(ui_buf_t *b, const void *bytes, size_t n) {
  if (b->oom || n == 0U) return;
  if (b->len + n + 1U > b->cap) {
    size_t cap = b->cap < 256U ? 256U : b->cap;
    while (cap < b->len + n + 1U) cap *= 2U;
    char *p = (char *)realloc(b->p, cap);
    if (p == NULL) {
      b->oom = true;
      return;
    }
    b->p = p;
    b->cap = cap;
  }
  memcpy(b->p + b->len, bytes, n);
  b->len += n;
  b->p[b->len] = '\0';
}

static void buf_puts(ui_buf_t *b, const char *s) { buf_put(b, s, strlen(s)); }

static void buf_putf(ui_buf_t *b, const char *fmt, ...) {
  char tmp[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= sizeof(tmp)) {
    b->oom = true;
    return;
  }
  buf_put(b, tmp, (size_t)n);
}

/* A JSON string as serde_json writes it: `"` and `\` escaped, the short escapes, other controls as `\u00XX`. */
static void buf_json_str(ui_buf_t *b, femu_slice_t s) {
  static const char k_hex[] = "0123456789abcdef";
  buf_put(b, "\"", 1U);
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    char esc[6];
    switch (c) {
      case '"': buf_put(b, "\\\"", 2U); break;
      case '\\': buf_put(b, "\\\\", 2U); break;
      case '\n': buf_put(b, "\\n", 2U); break;
      case '\r': buf_put(b, "\\r", 2U); break;
      case '\t': buf_put(b, "\\t", 2U); break;
      case '\b': buf_put(b, "\\b", 2U); break;
      case '\f': buf_put(b, "\\f", 2U); break;
      default:
        if (c < 0x20U) {
          esc[0] = '\\';
          esc[1] = 'u';
          esc[2] = '0';
          esc[3] = '0';
          esc[4] = k_hex[c >> 4];
          esc[5] = k_hex[c & 0x0FU];
          buf_put(b, esc, 6U);
        } else {
          buf_put(b, &c, 1U);
        }
    }
  }
  buf_put(b, "\"", 1U);
}

static void buf_free(ui_buf_t *b) {
  free(b->p);
  memset(b, 0, sizeof(*b));
}

/* --- Pure checks --- */

bool femu_ui_has_control_chars(femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] < 0x20U || s.ptr[i] == 0x7FU) return true;
  }
  return false;
}

bool femu_ui_host_is_local(femu_slice_t host) {
  /* `authority_is_loopback` is the authority half of the origin check: `http://<host>` names the same authority,
   * once the characters an origin may end with (`/`) or that would end the authority are refused here. */
  if (host.len == 0U || host.len > 253U + 8U) return false;
  for (size_t i = 0U; i < host.len; i++) {
    uint8_t c = host.ptr[i];
    if (c == '/' || c == '?' || c == '#' || c <= 0x20U || c == 0x7FU) return false;
  }
  uint8_t origin[300];
  memcpy(origin, "http://", 7U);
  memcpy(origin + 7U, host.ptr, host.len);
  return femu_origin_is_loopback(femu_slice_from_bytes(origin, host.len + 7U));
}

static int hex_value(uint8_t c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool femu_ui_forward_path_ok(femu_slice_t path) {
  size_t seg_len = 0U; /* bytes of the current decoded segment */
  bool all_dots = true;
  for (size_t i = 0U; i <= path.len; i++) {
    int ch;
    if (i == path.len) {
      ch = '/';
    } else if (path.ptr[i] == (uint8_t)'%' && i + 2U < path.len && hex_value(path.ptr[i + 1U]) >= 0 &&
               hex_value(path.ptr[i + 2U]) >= 0) {
      ch = hex_value(path.ptr[i + 1U]) * 16 + hex_value(path.ptr[i + 2U]);
      i += 2U;
    } else {
      ch = path.ptr[i];
    }
    if (ch == '/') {
      if (all_dots && (seg_len == 1U || seg_len == 2U)) return false;
      seg_len = 0U;
      all_dots = true;
      continue;
    }
    seg_len++;
    if (ch != '.') all_dots = false;
  }
  return true;
}

/* --- Configuration --- */

void femu_ui_enable(femu_server_config_t *cfg, uint16_t port) {
  femu_server_product_port_t *slot = &cfg->product_ports[FEMU_UI_PRODUCT_SLOT];
  memset(slot, 0, sizeof(*slot));
  slot->enabled = true;
  slot->port = port;
  slot->ops = &femu_ui_ops;
  slot->ready_env = NULL;
}

uint16_t femu_ui_bound_port(const femu_server_t *srv) {
  return srv->product_ops[FEMU_UI_PRODUCT_SLOT] == &femu_ui_ops ? srv->bound_product_port[FEMU_UI_PRODUCT_SLOT] : 0U;
}

/* --- Requests --- */

static bool ieq(femu_slice_t a, const char *b) {
  size_t n = strlen(b);
  if (a.len != n) return false;
  for (size_t i = 0U; i < n; i++) {
    uint8_t x = a.ptr[i], y = (uint8_t)b[i];
    if (x >= 'A' && x <= 'Z') x = (uint8_t)(x + 32U);
    if (x != y) return false;
  }
  return true;
}

/* The first value of header `name` (lower case), and how many there are. */
static size_t req_header(const femu_http1_req_t *req, const char *name, femu_slice_t *out) {
  size_t count = 0U;
  for (size_t i = 0U; i < req->header_count; i++) {
    if (!ieq(req->headers[i].name, name)) continue;
    if (count == 0U) *out = req->headers[i].value;
    count++;
  }
  return count;
}

static bool starts_with(femu_slice_t s, const char *prefix) {
  size_t n = strlen(prefix);
  return s.len >= n && memcmp(s.ptr, prefix, n) == 0;
}

static bool ends_with(femu_slice_t s, const char *suffix) {
  size_t n = strlen(suffix);
  return s.len >= n && memcmp(s.ptr + s.len - n, suffix, n) == 0;
}

static femu_slice_t slice_after(femu_slice_t s, size_t n) { return femu_slice_from_bytes(s.ptr + n, s.len - n); }

static bool method_is(const femu_http1_req_t *req, const char *m) { return femu_slice_eq(req->method, femu_slice_from_cstr(m)); }

/* The first value for a literal parameter name. A bare name has an empty value. */
static bool query_param_raw(femu_slice_t query, const char *name, femu_slice_t *value) {
  size_t nlen = strlen(name);
  size_t at = 0U;
  while (at < query.len) {
    size_t end = at;
    while (end < query.len && query.ptr[end] != (uint8_t)'&') end++;
    femu_slice_t kv = femu_slice_from_bytes(query.ptr + at, end - at);
    size_t eq = 0U;
    while (eq < kv.len && kv.ptr[eq] != (uint8_t)'=') eq++;
    if (kv.len > 0U && eq == nlen && memcmp(kv.ptr, name, nlen) == 0) {
      *value = slice_after(kv, eq < kv.len ? eq + 1U : eq);
      return true;
    }
    at = end + 1U;
  }
  return false;
}

/* The first value percent-decoded into at most `cap - 1` bytes. A plus and a malformed escape stay literal. */
static bool query_param(femu_slice_t query, const char *name, char *out, size_t cap, size_t *out_len) {
  femu_slice_t value;
  if (!query_param_raw(query, name, &value)) return false;
  size_t o = 0U;
  for (size_t i = 0U; i < value.len; i++) {
    uint8_t c = value.ptr[i];
    if (c == '%' && i + 2U < value.len && hex_value(value.ptr[i + 1U]) >= 0 && hex_value(value.ptr[i + 2U]) >= 0) {
      c = (uint8_t)(hex_value(value.ptr[i + 1U]) * 16 + hex_value(value.ptr[i + 2U]));
      i += 2U;
    }
    if (o + 1U >= cap) return false;
    out[o++] = (char)c;
  }
  out[o] = '\0';
  *out_len = o;
  return true;
}

/* --- Answers --- */

/* The reason phrase of an answer this front makes itself (a relayed answer keeps the one its port wrote). */
static const char *reason_of(uint16_t status) {
  switch (status) {
    case 200U: return "OK";
    case 400U: return "Bad Request";
    case 403U: return "Forbidden";
    case 404U: return "Not Found";
    case 405U: return "Method Not Allowed";
    case 409U: return "Conflict";
    case 413U: return "Payload Too Large";
    case 429U: return "Too Many Requests";
    case 500U: return "Internal Server Error";
    case 501U: return "Not Implemented";
    case 502U: return "Bad Gateway";
    case 503U: return "Service Unavailable";
    default: return "Gateway Timeout"; /* 504, the last of them */
  }
}

#define UI_HDR(n, v) {{(const uint8_t *)(n), sizeof(n) - 1U}, {(const uint8_t *)(v), sizeof(v) - 1U}}

static const femu_http_header_t k_nosniff = UI_HDR("x-content-type-options", "nosniff");
static const femu_http_header_t k_no_store = UI_HDR("cache-control", "no-store");
static const char k_json_type[] = "application/json; charset=utf-8";

static void reply_json(femu_server_t *srv, femu_conn_ref_t conn, bool ka, uint16_t status, femu_slice_t body,
                       bool no_store) {
  femu_http_header_t h[2] = {k_nosniff, k_no_store};
  (void)femu_product_reply(srv, conn, status, reason_of(status), k_json_type, h, no_store ? 2U : 1U, body, ka);
}

/* An error in the control API's shape (reference `firebase_minimal`): `{"error":{"code":N,"message":"..."}}`. */
static void reply_error(femu_server_t *srv, femu_conn_ref_t conn, bool ka, uint16_t status, const char *message) {
  ui_buf_t b = {0};
  buf_putf(&b, "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  buf_json_str(&b, femu_slice_from_cstr(message));
  buf_puts(&b, "}}");
  if (b.oom) {
    buf_free(&b);
    static const char fallback[] = "{\"error\":{\"code\":500,\"message\":\"INTERNAL : out of memory\"}}";
    reply_json(srv, conn, ka, 500U, femu_slice_from_cstr(fallback), false);
    return;
  }
  reply_json(srv, conn, ka, status, femu_slice_from_bytes((const uint8_t *)b.p, b.len), false);
  buf_free(&b);
}

static femu_product_verdict_t answered_error(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req,
                                             uint16_t status, const char *message) {
  reply_error(srv, conn, req->keep_alive, status, message);
  return FEMU_PRODUCT_REPLIED;
}

static femu_product_verdict_t answered_json(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req,
                                            uint16_t status, const char *body, bool no_store) {
  reply_json(srv, conn, req->keep_alive, status, femu_slice_from_cstr(body), no_store);
  return FEMU_PRODUCT_REPLIED;
}

/* --- The configuration (`window.__FIREEMU__`, `GET /ui/api/config`) --- */

static void put_addr(ui_buf_t *b, const char *key, const char *bind_host, uint16_t port, bool present) {
  if (present) {
    char host_buf[64];
    const char *host = femu_server_connect_host(bind_host, host_buf);
    buf_putf(b, "\"%s\":\"%s:%u\",", key, host, (unsigned)port);
  } else {
    buf_putf(b, "\"%s\":null,", key);
  }
}

/* The sessions of `GET /v1/sessions` as `[{"name","project"}]` sorted by name; the default session alone when the
 * answer is missing or unreadable. */
static void put_sessions(ui_buf_t *b, const femu_server_t *srv, const femu_json_val_t *sessions) {
  const femu_json_val_t *list = sessions != NULL ? femu_json_object_get(sessions, femu_slice_from_cstr("sessions")) : NULL;
  if (list == NULL || list->kind != FEMU_JSON_ARRAY) {
    buf_puts(b, "[{\"name\":\"default\",\"project\":");
    buf_json_str(b, femu_slice_from_cstr(srv->project_id));
    buf_puts(b, "}]");
    return;
  }
  size_t n = list->u.array_val.count;
  bool done[FEMU_UI_MAX_SESSIONS] = {false};
  if (n > FEMU_UI_MAX_SESSIONS) n = FEMU_UI_MAX_SESSIONS;
  buf_puts(b, "[");
  for (size_t k = 0U; k < n; k++) {
    /* The smallest name not yet written (the registry holds at most FEMU_UI_MAX_SESSIONS). */
    size_t pick = n;
    femu_slice_t best = femu_slice_from_bytes(NULL, 0U);
    for (size_t i = 0U; i < n; i++) {
      if (done[i]) continue;
      const femu_json_val_t *name = femu_json_object_get(&list->u.array_val.items[i], femu_slice_from_cstr("name"));
      femu_slice_t s = name != NULL && name->kind == FEMU_JSON_STRING ? name->u.str_val : femu_slice_from_bytes(NULL, 0U);
      if (pick == n) {
        pick = i;
        best = s;
        continue;
      }
      size_t m = s.len < best.len ? s.len : best.len;
      int c = m > 0U ? memcmp(s.ptr, best.ptr, m) : 0;
      if (c < 0 || (c == 0 && s.len < best.len)) {
        pick = i;
        best = s;
      }
    }
    done[pick] = true;
    const femu_json_val_t *item = &list->u.array_val.items[pick];
    const femu_json_val_t *project = femu_json_object_get(item, femu_slice_from_cstr("project"));
    buf_puts(b, k == 0U ? "{\"name\":" : ",{\"name\":");
    buf_json_str(b, best);
    buf_puts(b, ",\"project\":");
    buf_json_str(b, project != NULL && project->kind == FEMU_JSON_STRING ? project->u.str_val
                                                                       : femu_slice_from_bytes(NULL, 0U));
    buf_puts(b, "}");
  }
  buf_puts(b, "]");
}

static const char *missing_indexes_mode(const femu_profile_t *p) {
  if (p->kind == FEMU_PROFILE_EMULATOR) return "assume";
  return p->missing_indexes == FEMU_MISSING_INDEXES_REFUSE ? "refuse" : "report";
}

static const char *default_bucket_setting(const femu_server_t *srv) {
  switch (femu_storage_settings_default_buckets(srv->services.storage_settings)) {
    case FEMU_STORAGE_DEFAULT_BUCKETS_APPSPOT_COM: return "appspot.com";
    case FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP: return "firebasestorage.app";
    default: return "both";
  }
}

static bool bundled(void) {
  for (size_t i = 0U; i < femu_ui_bundle_file_count; i++) {
    if (strcmp(femu_ui_bundle_files[i].path, "index.html") == 0) return true;
  }
  return false;
}

static uint16_t product_port(const femu_server_t *srv, femu_product_id_t id) {
  return femu_ui_service_port(srv->product_ops[id] == femu_product_ops(id), srv->bound_product_port[id], 0U);
}

static void build_config(ui_buf_t *b, const femu_server_t *srv, const femu_json_val_t *sessions) {
  bool frozen = !srv->clock.following;
  bool functions = srv->fn_rt != NULL;
  bool firestore = srv->bound_firestore_port != 0U;
  uint16_t database_port = product_port(srv, FEMU_PRODUCT_DATABASE);
  uint16_t pubsub_port = product_port(srv, FEMU_PRODUCT_PUBSUB);
  uint16_t storage_port = femu_ui_service_port(!srv->services.storage_disabled, srv->bound_storage_port,
                                               srv->bound_firestore_port);
  buf_putf(b, "{\"appCheckEnabled\":%s,\"authEnabled\":%s,\"clockMode\":\"%s\",\"clockPinned\":%s,\"controlToken\":",
           femu_appcheck_is_served(srv->services.appcheck) ? "true" : "false", srv->auth_disabled ? "false" : "true",
           frozen ? "frozen" : "realtime", srv->clock_start_pinned ? "true" : "false");
  buf_json_str(b, femu_slice_from_cstr(srv->control_token));
  buf_puts(b, ",");
  put_addr(b, "databaseAddr", srv->bind_hosts.database, database_port, database_port != 0U);
  buf_putf(b, "\"databaseEnabled\":%s,\"edition\":\"%s\",", database_port != 0U ? "true" : "false",
           srv->services.profile.firestore_enterprise ? "enterprise" : "standard");
  put_addr(b, "firestoreAddr", srv->bind_hosts.firestore, srv->bound_firestore_port, firestore);
  buf_putf(b, "\"firestoreEnabled\":%s,\"firestoreIndexesFile\":", firestore ? "true" : "false");
  if (srv->firestore_index_file != NULL) buf_json_str(b, femu_slice_from_cstr(srv->firestore_index_file));
  else buf_puts(b, "null");
  buf_putf(b, ",\"firestoreMissingIndexesMode\":\"%s\",", missing_indexes_mode(&srv->services.profile));
  put_addr(b, "functionsAddr", srv->bind_hosts.functions, srv->bound_functions_port, functions);
  buf_putf(b, "\"functionsClockDate\":\"%s\",\"functionsConfigured\":%s,\"functionsSource\":",
           srv->functions_date_virtual ? "virtual" : "real", functions ? "true" : "false");
  if (srv->functions_source) buf_json_str(b, femu_slice_from_cstr(srv->functions_source));
  else buf_puts(b, "null");
  buf_puts(b, ",");
  put_addr(b, "hostingAddr", srv->bind_hosts.hosting, srv->bound_hosting_port, srv->hosting != NULL);
  buf_puts(b, srv->hosting ? "\"hostingServed\":true," : "\"hostingServed\":false,");
  buf_putf(b, "\"hosts\":{\"allowNonLoopbackHosts\":%s,\"allowed\":[",
           srv->host_policy.single_label ? "true" : "false");
  for (size_t hi = 0U; hi < srv->host_policy.count; hi++) {
    if (hi != 0U) buf_puts(b, ",");
    buf_json_str(b, femu_slice_from_cstr(srv->host_policy.entries[hi].value));
  }
  buf_puts(b, "],\"defaultNames\":[\"localhost\"],"
              "\"defaultSuffixes\":[\".localhost\",\".internal\",\".firebaseio.com\",\".firebasedatabase.app\","
              "\".cloudworkstations.dev\",\".test\",\".local\",\".home.arpa\",\".app.github.dev\"]},");
  put_addr(b, "httpAddr", srv->bind_hosts.auth, srv->bound_http_port, true);
  buf_puts(b, "\"project\":");
  buf_json_str(b, femu_slice_from_cstr(srv->project_id));
  buf_puts(b, ",");
  put_addr(b, "pubsubAddr", srv->bind_hosts.pubsub, pubsub_port, pubsub_port != 0U);
  buf_putf(b, "\"pubsubEnabled\":%s,\"remoteConfigEnabled\":true,\"rulesEnforced\":%s,\"sessions\":",
           pubsub_port != 0U ? "true" : "false", srv->services.rules_disabled ? "false" : "true");
  put_sessions(b, srv, sessions);
  buf_puts(b, ",");
  put_addr(b, "storageAddr", srv->bound_storage_port != 0U ? srv->bind_hosts.storage : srv->bind_hosts.firestore,
           storage_port, storage_port != 0U);
  buf_putf(b, "\"storageDefaultBucket\":\"%s\",\"storageEnabled\":%s,", default_bucket_setting(srv),
           storage_port != 0U ? "true" : "false");
  put_addr(b, "uiAddr", srv->bind_hosts.ui, femu_ui_bound_port(srv), true);
  buf_putf(b, "\"uiBundled\":%s,\"version\":", bundled() ? "true" : "false");
  buf_json_str(b, femu_slice_from_cstr(FEMU_VERSION));
  buf_puts(b, "}");
}

/* --- Static files --- */

static bool draw_nonce(char out[33]) {
  static const char k_hex[] = "0123456789abcdef";
  uint8_t raw[16];
  if (!femu_crypto_random_bytes(raw, sizeof(raw))) return false;
  for (size_t i = 0U; i < sizeof(raw); i++) {
    out[2U * i] = k_hex[raw[i] >> 4];
    out[2U * i + 1U] = k_hex[raw[i] & 0x0FU];
  }
  out[32] = '\0';
  return true;
}

/* The page's headers (reference `handle`): the app runs in no other site's frame, loads nothing from elsewhere, and
 * only its bundle and the nonced configuration script run. */
static void reply_static(femu_server_t *srv, femu_conn_ref_t conn, bool ka, const char *content_type,
                         const char *cache_control, const char *nonce, femu_slice_t body) {
  char csp[400];
  int n = snprintf(csp, sizeof(csp),
                   "default-src 'self'; script-src 'self' 'nonce-%s'; style-src 'self' 'unsafe-inline'; connect-src "
                   "'self'; img-src 'self' data: blob:; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; "
                   "form-action 'self'",
                   nonce);
  femu_http_header_t h[5] = {
      {femu_slice_from_cstr("cache-control"), femu_slice_from_cstr(cache_control)},
      k_nosniff,
      UI_HDR("x-frame-options", "DENY"),
      UI_HDR("referrer-policy", "no-referrer"),
      {femu_slice_from_cstr("content-security-policy"), femu_slice_from_bytes((const uint8_t *)csp, (size_t)n)},
  };
  (void)femu_product_reply(srv, conn, 200U, "OK", content_type, h, 5U, body, ka);
}

/* --- Forwarding over loopback --- */

static bool conn_eq(femu_conn_ref_t a, femu_conn_ref_t b) { return a.index == b.index && a.gen == b.gen; }

/* An active forward always holds its connection (`fwd_start` sets it before anything can release it). */
/* Replying can synchronously dispatch a pipelined request into the same slot. */
static ui_fwd_t fwd_detach(femu_server_t *srv, ui_fwd_t *slot) {
  ui_fwd_t saved = *slot;
  femu_event_loop_del(&srv->loop, saved.fd);
  close(saved.fd);
  memset(slot, 0, sizeof(*slot));
  return saved;
}

static void fwd_free(ui_fwd_t *f) {
  db_free(f->db);
  free(f->out);
  free(f->in);
}

static void fwd_release(femu_server_t *srv, ui_fwd_t *slot) {
  ui_fwd_t saved = fwd_detach(srv, slot);
  fwd_free(&saved);
}

/* A forwarded request: `target` is the path (and query) on the destination port; `auth` the whole `Authorization`
 * value; `extra` more header lines (`Name: value\r\n`); `body` sent as it is. */
typedef struct {
  ui_fwd_kind_t kind;
  uint16_t port;              /* destination */
  uint16_t host_port;         /* the `Host` the destination sees */
  const char *dst_bind_host;  /* destination listener bind host */
  const char *hdr_bind_host;  /* listener bind host formatted into `Host` */
  femu_slice_t method;
  femu_slice_t path; /* starts with `/` */
  femu_slice_t query;
  const char *auth;
  const char *extra;
  femu_slice_t body;
} ui_fwd_plan_t;

static uint64_t ui_now_ms(void) {
  struct timespec ts = {0};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static const char k_db_transport[] = "Database transport failed; a write outcome is unknown";

static const char *ui_loopback(const char *bind_host) {
  return strchr(bind_host, ':') ? "::1" : "127.0.0.1";
}

static const char *connect_failure(const femu_server_t *srv, ui_fwd_kind_t kind, int err, char message[512],
                                   const char *fallback) {
  if (kind == UI_FWD_DB || kind == UI_FWD_DISCOVER) return k_db_transport;
  if (kind != UI_FWD_PS) return fallback;
  char host[64];
  snprintf(message, 512U, "BAD_GATEWAY : Pub/Sub transport failed: cannot reach the functions runner at %s:%u: %s (os error %d)",
           femu_server_connect_host(ui_loopback(srv->bind_hosts.pubsub), host), (unsigned)product_port(srv, FEMU_PRODUCT_PUBSUB),
           strerror(err), err);
  return message;
}

static femu_product_verdict_t fwd_start(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                        const femu_http1_req_t *req, const ui_fwd_plan_t *plan, ui_fwd_t **out);
static void fwd_pump(femu_server_t *srv, ui_ctx_t *ctx, ui_fwd_t *f);

static femu_product_verdict_t fwd_start(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                        const femu_http1_req_t *req, const ui_fwd_plan_t *plan, ui_fwd_t **out) {
  ui_fwd_t *f = NULL;
  for (size_t i = 0U; i < FEMU_UI_MAX_FORWARDS; i++) {
    if (!ctx->fwd[i].active) {
      f = &ctx->fwd[i];
      break;
    }
  }
  if (f == NULL) {
    return answered_error(srv, conn, req, 503U, "UNAVAILABLE : too many UI requests are in flight");
  }
  char hdr_host_buf[64], addr_buf[64];
  const char *host_hdr = femu_server_connect_host(plan->hdr_bind_host, hdr_host_buf);
  const char *dst_addr = femu_server_connect_addr(plan->dst_bind_host, addr_buf);
  bool is_v6 = strchr(dst_addr, ':') != NULL;
  ui_buf_t b = {0};
  buf_put(&b, plan->method.ptr, plan->method.len);
  buf_puts(&b, " ");
  buf_put(&b, plan->path.ptr, plan->path.len);
  if (plan->query.len > 0U) {
    buf_puts(&b, "?");
    buf_put(&b, plan->query.ptr, plan->query.len);
  }
  buf_putf(&b, " HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\n", host_hdr, (unsigned)plan->host_port);
  if (plan->auth) {
    buf_puts(&b, "Authorization: ");
    buf_puts(&b, plan->auth);
    buf_puts(&b, "\r\n");
  }
  if (plan->extra != NULL) buf_puts(&b, plan->extra);
  buf_putf(&b, "Content-Length: %zu\r\n\r\n", plan->body.len);
  buf_put(&b, plan->body.ptr, plan->body.len);
  if (b.oom) {
    buf_free(&b);
    return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  }
  int fd = socket(is_v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
  if (fd < 0 || !femu_set_nonblocking_cloexec(fd)) {
    int err = errno;
    char message[512];
    if (fd >= 0) close(fd);
    buf_free(&b);
    return answered_error(srv, conn, req, 502U, connect_failure(srv, plan->kind, err, message,
                          "BAD_GATEWAY : cannot open a loopback connection"));
  }
  union {
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
  } addr = {0};
  socklen_t alen = is_v6 ? (socklen_t)sizeof(addr.v6) : (socklen_t)sizeof(addr.v4);
  if (is_v6) {
    addr.v6.sin6_family = AF_INET6;
    addr.v6.sin6_port = htons(plan->port);
    if (inet_pton(AF_INET6, dst_addr, &addr.v6.sin6_addr) != 1) addr.v6.sin6_addr = in6addr_loopback;
  } else {
    addr.v4.sin_family = AF_INET;
    addr.v4.sin_port = htons(plan->port);
    if (inet_pton(AF_INET, dst_addr, &addr.v4.sin_addr) != 1) addr.v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  }
  if (connect(fd, (const struct sockaddr *)&addr, alen) != 0 && errno != EINPROGRESS) {
    int err = errno;
    char message[512];
    close(fd);
    buf_free(&b);
    return answered_error(srv, conn, req, 502U, connect_failure(srv, plan->kind, err, message,
                          "BAD_GATEWAY : the destination port refused the connection"));
  }
  if (!femu_event_loop_add(&srv->loop, fd, FEMU_EV_READ | FEMU_EV_WRITE, f)) {
    close(fd);
    buf_free(&b);
    return answered_error(srv, conn, req, 503U, "UNAVAILABLE : cannot watch a loopback connection");
  }
  memset(f, 0, sizeof(*f));
  f->active = true;
  f->fd = fd;
  f->conn = conn;
  f->kind = plan->kind;
  f->started_ms = ui_now_ms();
  f->head = ieq(plan->method, "head");
  f->keep_alive = req->keep_alive;
  f->out = (uint8_t *)b.p;
  f->out_len = b.len;
  if (plan->kind != UI_FWD_DB && !femu_product_hold(srv, conn, UI_HOLD_MS)) {
    fwd_release(srv, f);
    return answered_error(srv, conn, req, 500U, "INTERNAL : cannot hold the request");
  }
  *out = f;
  return FEMU_PRODUCT_HELD;
}

/* The parts of an HTTP/1.1 answer read to the end of the connection. */
typedef struct {
  uint16_t status;
  char reason[64]; /* the status line's reason phrase */
  femu_http_header_t headers[FEMU_HTTP1_MAX_HEADERS];
  size_t header_count;
  femu_slice_t content_type;
  femu_slice_t body;
} ui_answer_t;

/* Strict RFC 9112 chunked decoder: returns true only when the terminating 0-chunk and trailers end with CRLF. */
static bool ui_dechunk_strict(const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len) {
  size_t pos = 0U, written = 0U;
  for (;;) {
    size_t line_end = pos;
    while (line_end + 1U < in_len && !(in[line_end] == '\r' && in[line_end + 1U] == '\n')) line_end++;
    if (line_end + 1U >= in_len) return false;
    size_t hex_end = pos;
    while (hex_end < line_end && in[hex_end] != ';' && in[hex_end] != ' ' && in[hex_end] != '\t') hex_end++;
    if (hex_end == pos) return false;
    uint64_t chunk_sz = 0U;
    for (size_t i = pos; i < hex_end; i++) {
      int hv = hex_value(in[i]);
      if (hv < 0) return false;
      if (chunk_sz > (UINT64_MAX >> 4)) return false;
      chunk_sz = (chunk_sz << 4) | (uint64_t)hv;
    }
    pos = line_end + 2U;
    if (chunk_sz == 0U) {
      for (;;) {
        if (pos + 2U > in_len) return false;
        if (in[pos] == '\r' && in[pos + 1U] == '\n') {
          *out_len = written;
          return true;
        }
        size_t te = pos;
        while (te + 1U < in_len && !(in[te] == '\r' && in[te + 1U] == '\n')) te++;
        if (te + 1U >= in_len) return false;
        pos = te + 2U;
      }
    }
    if (chunk_sz > in_len - pos || in_len - pos - (size_t)chunk_sz < 2U) return false;
    if (in[pos + (size_t)chunk_sz] != '\r' || in[pos + (size_t)chunk_sz + 1U] != '\n') return false;
    memmove(out + written, in + pos, (size_t)chunk_sz);
    written += (size_t)chunk_sz;
    pos += (size_t)chunk_sz + 2U;
  }
}

static bool parse_answer(uint8_t *buf, size_t len, ui_answer_t *a, ui_fwd_kind_t kind, bool head) {
  bool invoke = kind == UI_FWD_INVOKE;
  bool runner_framing = invoke || kind == UI_FWD_PS || kind == UI_FWD_DB || kind == UI_FWD_DISCOVER;
  memset(a, 0, sizeof(*a));
  size_t end = 0U;
  while (end + 4U <= len && memcmp(buf + end, "\r\n\r\n", 4U) != 0) end++;
  if (end + 4U > len) return false;
  if (end < 12U || memcmp(buf, "HTTP/1.", 7U) != 0 || buf[8] != ' ') return false;
  unsigned status = 0U;
  for (size_t i = 9U; i < 12U; i++) {
    if (buf[i] < '0' || buf[i] > '9') return false;
    status = status * 10U + (unsigned)(buf[i] - '0');
  }
  /* A final answer: an interim (1xx) one cannot be relayed as the page's answer. */
  if (status < 200U || status > 599U) return false;
  a->status = (uint16_t)status;
  size_t line = 0U;
  while (line < end && !(buf[line] == '\r' && buf[line + 1U] == '\n')) line++;
  /* `HTTP/1.1 NNN Reason`: the reason as written, when it fits and holds only visible characters. */
  if (line > 12U && buf[12] != ' ') return false;
  size_t rlen = line > 13U ? line - 13U : 0U;
  if (rlen >= sizeof(a->reason)) return false;
  for (size_t i = 0U; i < rlen; i++) {
    uint8_t c = buf[13U + i];
    if (c < 0x20U || c == 0x7FU) return false;
    a->reason[i] = (char)c;
  }
  a->reason[rlen] = '\0';
  bool has_length = false, chunked = false;
  uint64_t length = 0U;
  size_t at = line + 2U;
  while (at < end + 2U) {
    size_t eol = at;
    while (eol < end && !(buf[eol] == '\r' && buf[eol + 1U] == '\n')) eol++;
    size_t colon = at;
    while (colon < eol && buf[colon] != ':') colon++;
    if (colon == eol) return false;
    femu_slice_t name = femu_slice_from_bytes(buf + at, colon - at);
    size_t v = colon + 1U, ve = eol;
    while (v < ve && (buf[v] == ' ' || buf[v] == '\t')) v++;
    while (ve > v && (buf[ve - 1U] == ' ' || buf[ve - 1U] == '\t')) ve--;
    femu_slice_t value = femu_slice_from_bytes(buf + v, ve - v);
    if (ieq(name, "transfer-encoding")) {
      if (!runner_framing || !ieq(value, "chunked")) return false;
      chunked = true;
    }
    if (ieq(name, "content-length")) {
      if (value.len == 0U || value.len > 12U) return false;
      length = 0U;
      for (size_t i = 0U; i < value.len; i++) {
        if (value.ptr[i] < '0' || value.ptr[i] > '9') return false;
        length = length * 10U + (uint64_t)(value.ptr[i] - '0');
      }
      has_length = true;
    } else if (!invoke && ieq(name, "content-type")) {
      a->content_type = value;
    } else if (a->header_count < sizeof(a->headers) / sizeof(a->headers[0])) {
      a->headers[a->header_count].name = name;
      a->headers[a->header_count].value = value;
      a->header_count++;
    }
    at = eol + 2U;
  }
  size_t body_at = end + 4U;
  size_t avail = len - body_at;
  if ((invoke && head) || (runner_framing && (status == 204 || status == 304))) avail = 0;
  else if (chunked) {
    if (!ui_dechunk_strict(buf + body_at, avail, buf + body_at, &avail)) return false;
  } else if (has_length) {
    if (length > avail) return false;
    avail = (size_t)length;
  }
  a->body = femu_slice_from_bytes(buf + body_at, avail);
  return true;
}

/* Whether an answer's header travels to the page: framing, connection and CORS headers stay behind (the page is
 * same-origin), and the ones this front sets itself. */
static bool relayed_header(femu_slice_t name, bool download) {
  static const char *const k_dropped[] = {"connection", "keep-alive", "upgrade", "x-content-type-options", "date"};
  for (size_t i = 0U; i < sizeof(k_dropped) / sizeof(k_dropped[0]); i++) {
    if (ieq(name, k_dropped[i])) return false;
  }
  if (name.len >= 15U) {
    femu_slice_t head = femu_slice_from_bytes(name.ptr, 15U);
    if (ieq(head, "access-control-")) return false;
  }
  if (download && ieq(name, "content-disposition")) return false;
  return true;
}

static const femu_json_val_t *parse_sessions(const ui_answer_t *a, femu_arena_t *arena, femu_json_val_t *root) {
  if (a == NULL || a->status != 200U) return NULL;
  if (femu_json_parse(a->body, arena, root) != FEMU_JSON_OK || root->kind != FEMU_JSON_OBJECT) return NULL;
  return root;
}

/* Rust's `{:?}` of a string, for the reference's `no session owns project "..."`. */
static void buf_debug_str(ui_buf_t *b, const char *s, size_t n) {
  buf_puts(b, "\"");
  for (size_t i = 0U; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == '"') {
      buf_puts(b, "\\\"");
    } else if (c == '\\') {
      buf_puts(b, "\\\\");
    } else if (c == '\n') {
      buf_puts(b, "\\n");
    } else if (c == '\r') {
      buf_puts(b, "\\r");
    } else if (c == '\t') {
      buf_puts(b, "\\t");
    } else if (c == 0U) {
      buf_puts(b, "\\0");
    } else if (c < 0x20U || c == 0x7FU) {
      buf_putf(b, "\\u{%x}", (unsigned)c);
    } else {
      buf_put(b, &c, 1U);
    }
  }
  buf_puts(b, "\"");
}

/* `GET storage/buckets` (reference `buckets`): the conventional buckets of the project (the configured default
 * first), then the ones its session declared; 404 when no session owns the project. */
static void finish_buckets(femu_server_t *srv, ui_fwd_t *f, const femu_json_val_t *sessions) {
  const femu_json_val_t *list = sessions != NULL ? femu_json_object_get(sessions, femu_slice_from_cstr("sessions")) : NULL;
  femu_slice_t project = femu_slice_from_bytes((const uint8_t *)f->project, f->project_len);
  const femu_json_val_t *owner = NULL; /* the owning session's entry, when the registry answered */
  bool owned = false;
  if (list != NULL && list->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0U; i < list->u.array_val.count && !owned; i++) {
      const femu_json_val_t *p = femu_json_object_get(&list->u.array_val.items[i], femu_slice_from_cstr("project"));
      if (p != NULL && p->kind == FEMU_JSON_STRING && femu_slice_eq(p->u.str_val, project)) {
        owner = &list->u.array_val.items[i];
        owned = true;
      }
    }
  } else {
    /* No registry answer: the default project still owns its buckets (it declared none). */
    owned = femu_slice_eq(project, femu_slice_from_cstr(srv->project_id));
  }
  ui_buf_t b = {0};
  if (!owned) {
    buf_puts(&b, "NOT_FOUND : no session owns project ");
    buf_debug_str(&b, f->project, f->project_len);
    if (!b.oom) reply_error(srv, f->conn, f->keep_alive, 404U, b.p);
    buf_free(&b);
    return;
  }
  const char *setting = default_bucket_setting(srv);
  static const char *const k_both[] = {"appspot.com", "firebasestorage.app"};
  const char *const *suffixes = k_both;
  size_t suffix_count = 2U;
  if (strcmp(setting, "appspot.com") == 0) {
    suffix_count = 1U;
  } else if (strcmp(setting, "firebasestorage.app") == 0) {
    suffixes = k_both + 1;
    suffix_count = 1U;
  }
  buf_puts(&b, "{\"buckets\":[");
  for (size_t i = 0U; i < suffix_count; i++) {
    buf_puts(&b, i == 0U ? "{\"default\":true,\"name\":" : ",{\"default\":false,\"name\":");
    ui_buf_t name = {0};
    buf_put(&name, f->project, f->project_len);
    buf_puts(&name, ".");
    buf_puts(&name, suffixes[i]);
    buf_json_str(&b, femu_slice_from_bytes((const uint8_t *)name.p, name.len));
    buf_free(&name);
    buf_puts(&b, ",\"project\":");
    buf_json_str(&b, project);
    buf_puts(&b, "}");
  }
  const femu_json_val_t *declared = owner != NULL ? femu_json_object_get(owner, femu_slice_from_cstr("buckets")) : NULL;
  if (declared != NULL && declared->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0U; i < declared->u.array_val.count; i++) {
      const femu_json_val_t *d = &declared->u.array_val.items[i];
      if (d->kind != FEMU_JSON_STRING) continue;
      buf_puts(&b, ",{\"default\":false,\"name\":");
      buf_json_str(&b, d->u.str_val);
      buf_puts(&b, ",\"project\":");
      buf_json_str(&b, project);
      buf_puts(&b, "}");
    }
  }
  buf_puts(&b, "]}");
  if (b.oom) {
    reply_error(srv, f->conn, f->keep_alive, 500U, "INTERNAL : out of memory");
  } else {
    reply_json(srv, f->conn, f->keep_alive, 200U, femu_slice_from_bytes((const uint8_t *)b.p, b.len), false);
  }
  buf_free(&b);
}

static void finish_config(femu_server_t *srv, ui_fwd_t *f, const ui_answer_t *a) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, (a != NULL ? a->body.len * 8U : 0U) + 65536U)) {
    reply_error(srv, f->conn, f->keep_alive, 500U, "INTERNAL : out of memory");
    return;
  }
  femu_json_val_t root;
  const femu_json_val_t *sessions = parse_sessions(a, &arena, &root);
  if (f->kind == UI_FWD_BUCKETS) {
    finish_buckets(srv, f, sessions);
    femu_arena_destroy(&arena);
    return;
  }
  ui_buf_t cfg = {0};
  build_config(&cfg, srv, sessions);
  if (cfg.oom) {
    reply_error(srv, f->conn, f->keep_alive, 500U, "INTERNAL : out of memory");
  } else if (f->kind == UI_FWD_CONFIG) {
    reply_json(srv, f->conn, f->keep_alive, 200U, femu_slice_from_bytes((const uint8_t *)cfg.p, cfg.len), false);
  } else {
    /* The arena grows to the page; the first chunk is only a starting size. */
    femu_slice_t page;
    femu_arena_t pa;
    if (!femu_arena_init(&pa, 65536U)) {
      reply_error(srv, f->conn, f->keep_alive, 500U, "INTERNAL : out of memory");
    } else {
      if (!femu_ui_render_index(femu_ui_bundle_files, femu_ui_bundle_file_count,
                                femu_slice_from_bytes((const uint8_t *)cfg.p, cfg.len), femu_slice_from_cstr(f->nonce),
                                &pa, &page)) {
        reply_error(srv, f->conn, f->keep_alive, 500U, "INTERNAL : out of memory");
      } else {
        reply_static(srv, f->conn, f->keep_alive, "text/html; charset=utf-8", "no-cache", f->nonce,
                     f->head ? femu_slice_from_bytes(NULL, 0U) : page);
      }
      femu_arena_destroy(&pa);
    }
  }
  buf_free(&cfg);
  femu_arena_destroy(&arena);
}

static void finish_relay(femu_server_t *srv, ui_fwd_t *f, const ui_answer_t *a) {
  bool download = f->kind == UI_FWD_DOWNLOAD;
  femu_http_header_t h[40];
  size_t n = 0U;
  const char *content_type = k_json_type;
  char ct[256];
  if (f->kind == UI_FWD_PS || f->kind == UI_FWD_DB) {
    if (f->kind == UI_FWD_DB) {
      content_type = NULL;
      for (size_t i = 0; i < a->header_count && n < 32U; i++)
        if (ieq(a->headers[i].name, "etag")) h[n++] = a->headers[i];
    }
    if (a->content_type.len) {
      content_type = NULL;
      h[n++] = (femu_http_header_t){femu_slice_from_cstr("content-type"), a->content_type};
    }
    h[n++] = k_no_store;
  } else if (f->kind == UI_FWD_STORAGE || download) {
    /* Reference `storage`: the port's own headers (capped at 32 so `h[40]` never overflows). */
    for (size_t i = 0U; i < a->header_count && n < 32U; i++) {
      if (relayed_header(a->headers[i].name, download)) h[n++] = a->headers[i];
    }
    content_type = NULL;
    if (a->content_type.len > 0U && a->content_type.len < sizeof(ct)) {
      memcpy(ct, a->content_type.ptr, a->content_type.len);
      ct[a->content_type.len] = '\0';
      content_type = ct;
    }
    if (download) h[n++] = (femu_http_header_t)UI_HDR("content-disposition", "attachment");
  } else if (f->kind == UI_FWD_JSON_NO_STORE) {
    /* Reference `UiResponse::json` (and `no_store` on the diagnostics routes): the body under the JSON type. */
    h[n++] = k_no_store;
  }
  h[n++] = k_nosniff;
  (void)femu_product_reply(srv, f->conn, a->status, a->reason, content_type, h, n, a->body, f->keep_alive);
}

/* The reply below can close the page's connection at once (`Connection: close`), and `ui_on_close` releases the
 * forwards of a closed connection: the forward leaves the table first so it is released here only. */
static bool ui_header_safe(femu_slice_t key, femu_slice_t value);

static bool ui_hop_header(femu_slice_t name) {
  return ieq(name, "connection") || ieq(name, "keep-alive") || ieq(name, "proxy-authenticate") ||
         ieq(name, "proxy-authorization") || ieq(name, "proxy-connection") || ieq(name, "te") ||
         ieq(name, "trailer") || ieq(name, "transfer-encoding") || ieq(name, "upgrade") || ieq(name, "content-length");
}

static bool ui_token_valid(femu_slice_t tok) {
  if (!tok.len) return false;
  for (size_t i = 0U; i < tok.len; i++) {
    uint8_t c = tok.ptr[i];
    if (!(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') &&
        (!c || !strchr("!#$%&'*+-.^_`|~", c))) return false;
  }
  return true;
}

typedef struct {
  femu_slice_t items[64];
  size_t count;
} ui_conn_tokens_t;

static bool ui_conn_parse_value(femu_slice_t val, ui_conn_tokens_t *out) {
  size_t pos = 0U;
  while (pos < val.len) {
    while (pos < val.len && (val.ptr[pos] == ' ' || val.ptr[pos] == '\t' || val.ptr[pos] == ',')) pos++;
    if (pos >= val.len) break;
    size_t start = pos;
    while (pos < val.len && val.ptr[pos] != ',') pos++;
    size_t end = pos;
    while (end > start && (val.ptr[end - 1U] == ' ' || val.ptr[end - 1U] == '\t')) end--;
    femu_slice_t tok = femu_slice_from_bytes(val.ptr + start, end - start);
    if (!ui_token_valid(tok)) return false;
    if (out->count < 64U) out->items[out->count++] = tok;
    if (pos < val.len && val.ptr[pos] == ',') pos++;
  }
  return true;
}

static bool ui_conn_lists(const ui_conn_tokens_t *toks, femu_slice_t name) {
  for (size_t i = 0U; i < toks->count; i++) {
    if (toks->items[i].len == name.len) {
      bool match = true;
      for (size_t j = 0U; j < name.len; j++) {
        uint8_t a = toks->items[i].ptr[j], b = name.ptr[j];
        if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32U);
        if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32U);
        if (a != b) {
          match = false;
          break;
        }
      }
      if (match) return true;
    }
  }
  return false;
}

static void finish_invoke(femu_server_t *srv, ui_fwd_t *f, const ui_answer_t *a) {
  ui_conn_tokens_t conn_drop = {0};
  for (size_t i = 0U; i < a->header_count; i++) {
    if (ieq(a->headers[i].name, "connection") && !ui_conn_parse_value(a->headers[i].value, &conn_drop)) {
      reply_error(srv, f->conn, f->keep_alive, 502U, "BAD_GATEWAY : invalid Connection header");
      return;
    }
  }
  ui_buf_t out = {0};
  femu_slice_t shown = a->body;
  shown.len = (size_t)femu_ui_inline_bytes(shown.len);
  bool text = femu_utf8_validate(shown.ptr, shown.len);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    reply_error(srv, f->conn, f->keep_alive, 500U, "INTERNAL : out of memory");
    return;
  }
  if (!text && femu_base64_std_encode(shown, &arena, &shown) != FEMU_CRYPTO_OK) out.oom = true;
  buf_puts(&out, "{\"body\":");
  buf_json_str(&out, shown);
  buf_putf(&out, ",\"bodyEncoding\":\"%s\",\"bodyLength\":%zu,\"durationMs\":%llu,\"status\":%u,\"truncated\":%s,\"headers\":[",
           text ? "utf8" : "base64", a->body.len, (unsigned long long)(ui_now_ms() - f->started_ms),
           (unsigned)a->status, a->body.len > 128U * 1024U ? "true" : "false");
  bool comma = false;
  for (size_t i = 0; i < a->header_count; i++) {
    if (ui_hop_header(a->headers[i].name) || ui_conn_lists(&conn_drop, a->headers[i].name)) continue;
    if (!ui_header_safe(a->headers[i].name, a->headers[i].value)) {
      reply_error(srv, f->conn, f->keep_alive, 502U, "BAD_GATEWAY : malformed response header text");
      buf_free(&out);
      femu_arena_destroy(&arena);
      return;
    }
    buf_puts(&out, comma ? ",[" : "[");
    comma = true;
    /* Hyper serializes response field names in lowercase. */
    buf_puts(&out, "\"");
    for (size_t j = 0; j < a->headers[i].name.len; j++) {
      uint8_t c = a->headers[i].name.ptr[j];
      if (c >= 'A' && c <= 'Z') c += 32;
      buf_put(&out, &c, 1U);
    }
    buf_puts(&out, "\"");
    buf_puts(&out, ",");
    buf_json_str(&out, a->headers[i].value);
    buf_puts(&out, "]");
  }
  buf_puts(&out, "]}");
  if (out.oom) reply_error(srv, f->conn, f->keep_alive, 500U, "INTERNAL : out of memory");
  else reply_json(srv, f->conn, f->keep_alive, 200U, femu_slice_from_cstr(out.p), false);
  buf_free(&out);
  femu_arena_destroy(&arena);
}

static void db_continue(femu_server_t *srv, ui_ctx_t *ctx, ui_fwd_t *f, const ui_answer_t *answer);

static const char *console_limit(ui_fwd_kind_t kind) {
  if (kind == UI_FWD_PS) return "BAD_GATEWAY : Pub/Sub response exceeds console limit";
  if (kind == UI_FWD_DB || kind == UI_FWD_DISCOVER) return "Database response exceeds the console limit";
  return NULL;
}

static void fwd_finish(femu_server_t *srv, ui_ctx_t *ctx, ui_fwd_t *f) {
  ui_fwd_t saved = fwd_detach(srv, f);
  f = &saved;
  ui_answer_t a;
  bool parsed = parse_answer(f->in, f->in_len, &a, f->kind, f->head);
  if (f->kind == UI_FWD_INDEX || f->kind == UI_FWD_CONFIG || f->kind == UI_FWD_BUCKETS) {
    finish_config(srv, f, parsed ? &a : NULL);
  } else if (!parsed) {
    const char *message = "BAD_GATEWAY : the destination port did not answer";
    if (f->kind == UI_FWD_DB || f->kind == UI_FWD_DISCOVER) message = k_db_transport;
    if (f->kind == UI_FWD_PS) message = "BAD_GATEWAY : Pub/Sub transport failed: malformed response from the functions runner";
    reply_error(srv, f->conn, f->keep_alive, 502U, message);
  } else if (console_limit(f->kind) && a.body.len > 4U * 1024U * 1024U) {
    reply_error(srv, f->conn, f->keep_alive, 502U, console_limit(f->kind));
  } else if (f->kind == UI_FWD_DISCOVER) {
    db_continue(srv, ctx, f, &a);
  } else if (f->kind == UI_FWD_INVOKE) {
    finish_invoke(srv, f, &a);
  } else {
    finish_relay(srv, f, &a);
  }
  fwd_free(&saved);
}

static void fwd_fail(femu_server_t *srv, ui_fwd_t *f, uint16_t status, const char *message) {
  ui_fwd_t saved = fwd_detach(srv, f);
  f = &saved;
  if (f->kind == UI_FWD_INDEX || f->kind == UI_FWD_CONFIG || f->kind == UI_FWD_BUCKETS) {
    finish_config(srv, f, NULL);
  } else {
    reply_error(srv, f->conn, f->keep_alive, status, message);
  }
  fwd_free(&saved);
}

static void fwd_io_error(femu_server_t *srv, ui_fwd_t *f, int err, bool reading) {
  char message[512];
  if (f->kind == UI_FWD_PS) {
    snprintf(message, sizeof(message), "BAD_GATEWAY : Pub/Sub transport failed: %s%s (os error %d)",
             reading ? "reading the runner's response: " : "", strerror(err), err);
    fwd_fail(srv, f, 502U, message);
  } else if (f->kind == UI_FWD_DB || f->kind == UI_FWD_DISCOVER) {
    fwd_fail(srv, f, 502U, k_db_transport);
  } else {
    fwd_fail(srv, f, 502U, reading ? "BAD_GATEWAY : the destination port closed the connection"
                                   : "BAD_GATEWAY : the request could not be sent");
  }
}

static void fwd_pump(femu_server_t *srv, ui_ctx_t *ctx, ui_fwd_t *f) {
  if (console_limit(f->kind) && ui_now_ms() - f->started_ms >= (f->kind == UI_FWD_PS ? 25000U : 15000U)) {
    fwd_fail(srv, f, 504U, f->kind == UI_FWD_PS ?
                "DEADLINE_EXCEEDED : Pub/Sub request timed out" : "Database response timed out; a write outcome is unknown");
    return;
  }
  if (f->out_pos == 0U) {
    /* SO_ERROR may be zero while connect is pending. Wait for its result before the first write. */
    struct pollfd pending = {f->fd, POLLOUT, 0};
    if (poll(&pending, 1, 0) <= 0) return;
  }
  int soerr = 0;
  socklen_t sl = (socklen_t)sizeof(soerr);
  if (getsockopt(f->fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr != 0) {
    char message[512];
    fwd_fail(srv, f, 502U, connect_failure(srv, f->kind, soerr, message,
                                           "BAD_GATEWAY : the destination port refused the connection"));
    return;
  }
  while (f->out_pos < f->out_len) {
    ssize_t w = send(f->fd, f->out + f->out_pos, f->out_len - f->out_pos, 0);
    if (w > 0) {
      f->out_pos += (size_t)w;
      continue;
    }
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ENOTCONN ||
                  errno == EINPROGRESS)) {
      return;
    }
    fwd_io_error(srv, f, errno, false);
    return;
  }
  if (!f->sent) {
    f->sent = true;
    (void)femu_event_loop_mod(&srv->loop, f->fd, FEMU_EV_READ, f);
  }
  /* The most bytes an answer may have; the buffer holds one more, so a longer answer is seen as such. */
  const size_t limit = f->kind == UI_FWD_INVOKE ? FEMU_FN_MAX_RESPONSE_BYTES
                                                : (size_t)FEMU_UI_MAX_ANSWER_BYTES + UI_HEAD_ROOM;
  for (;;) {
    if (f->in_len == f->in_cap) {
      size_t cap = f->in_cap == 0U ? 65536U : f->in_cap * 2U;
      if (cap > limit + 1U) cap = limit + 1U;
      uint8_t *p = (uint8_t *)realloc(f->in, cap);
      if (p == NULL) {
        if (console_limit(f->kind)) fwd_fail(srv, f, 500U, "INTERNAL : out of memory");
        else fwd_fail(srv, f, 502U, "BAD_GATEWAY : out of memory");
        return;
      }
      f->in = p;
      f->in_cap = cap;
    }
    ssize_t r = recv(f->fd, f->in + f->in_len, f->in_cap - f->in_len, 0);
    if (r > 0) {
      f->in_len += (size_t)r;
      if (f->in_len > limit) {
        const char *limit_error = console_limit(f->kind);
        fwd_fail(srv, f, 502U, limit_error ? limit_error : f->kind == UI_FWD_INVOKE ? "BAD_GATEWAY : function response exceeds 67108864 bytes"
                                                 : "BAD_GATEWAY : the answer is too large to relay");
        return;
      }
      continue;
    }
    if (r == 0) {
      fwd_finish(srv, ctx, f);
      return;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
    if (errno == ECONNRESET && f->in_len > 0U) {
      fwd_finish(srv, ctx, f);
      return;
    }
    fwd_io_error(srv, f, errno, true);
    return;
  }
}

/* --- The fronts --- */

/* `Authorization: Bearer owner`: the owner credential the data port admits from a local process. */
static const char k_owner[] = "Bearer owner";

/* The body of a JSON route (reference `json_body`): at most 256 KiB, well-formed when not empty. An empty body is
 * `{}` for the methods that carry one and stays empty for the others. False after answering. */
static bool json_body(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req, femu_slice_t *out) {
  if (req->body.len > FEMU_UI_MAX_JSON_BODY_BYTES) {
    reply_error(srv, conn, req->keep_alive, 413U, "PAYLOAD_TOO_LARGE");
    return false;
  }
  if (req->body.len == 0U) {
    bool bodyless = method_is(req, "GET") || method_is(req, "HEAD") || method_is(req, "DELETE");
    *out = bodyless ? femu_slice_from_bytes(NULL, 0U) : femu_slice_from_cstr("{}");
    return true;
  }
  char diagnostic[FEMU_SERDE_MESSAGE_SIZE];
  if (!femu_serde_json_check(req->body, diagnostic)) {
    char message[FEMU_SERDE_MESSAGE_SIZE + sizeof("INVALID_JSON_PAYLOAD : ")];
    (void)snprintf(message, sizeof(message), "INVALID_JSON_PAYLOAD : %s", diagnostic);
    reply_error(srv, conn, req->keep_alive, 400U, message);
    return false;
  }
  *out = req->body;
  return true;
}

static femu_product_verdict_t refuse_dot_segment(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req) {
  return answered_error(srv, conn, req, 400U, "INVALID_ARGUMENT : the path holds a dot segment");
}

/* `/` and the rest of `path` as one slice in `scratch`. */
static femu_slice_t rooted(femu_slice_t path, char *scratch, size_t cap) {
  if (path.len + 1U > cap) return femu_slice_from_bytes(NULL, 0U);
  scratch[0] = '/';
  if (path.len > 0U) memcpy(scratch + 1, path.ptr, path.len);
  return femu_slice_from_bytes((const uint8_t *)scratch, path.len + 1U);
}

static char g_target[FEMU_HTTP1_MAX_HEADER_BYTES + 64U];

static femu_product_verdict_t forward_json(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                           const femu_http1_req_t *req, ui_fwd_kind_t kind, uint16_t port,
                                           uint16_t host_port, const char *dst_bind_host, const char *hdr_bind_host,
                                           femu_slice_t path, const char *auth) {
  femu_slice_t body;
  if (!json_body(srv, conn, req, &body)) return FEMU_PRODUCT_REPLIED;
  femu_slice_t target = rooted(path, g_target, sizeof(g_target));
  ui_fwd_plan_t plan = {kind,
                        port,
                        host_port,
                        dst_bind_host,
                        hdr_bind_host,
                        req->method,
                        target,
                        req->query_raw,
                        auth,
                        body.len > 0U ? "Content-Type: application/json\r\n" : NULL,
                        body};
  ui_fwd_t *f = NULL;
  femu_product_verdict_t v = fwd_start(srv, ctx, conn, req, &plan, &f);
  if (f != NULL) fwd_pump(srv, ctx, f);
  return v;
}

static femu_product_verdict_t front_firestore(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                              const femu_http1_req_t *req, femu_slice_t path);
static femu_product_verdict_t front_watch(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                          const femu_http1_req_t *req);

static femu_product_verdict_t front_firestore(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                              const femu_http1_req_t *req, femu_slice_t path) {
  if (femu_slice_eq(path, femu_slice_from_cstr("watch"))) return front_watch(srv, ctx, conn, req);
  if (!femu_ui_forward_path_ok(path)) return refuse_dot_segment(srv, conn, req);
  return forward_json(srv, ctx, conn, req, UI_FWD_JSON, srv->bound_firestore_port, srv->bound_firestore_port,
                      srv->bind_hosts.firestore, srv->bind_hosts.firestore, path, k_owner);
}

static femu_product_verdict_t front_auth_mint_id_token(femu_server_t *srv, femu_conn_ref_t conn,
                                                       const femu_http1_req_t *req, femu_slice_t project) {
  if (!method_is(req, "POST")) return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
  bool known = srv->sessions != NULL ? femu_sessions_has_project(srv->sessions, project)
                                     : femu_slice_eq(project, femu_slice_from_cstr(srv->project_id));
  if (!known) {
    ui_buf_t b = {0};
    buf_puts(&b, "NOT_FOUND : no session owns project ");
    buf_debug_str(&b, (const char *)project.ptr, project.len);
    femu_product_verdict_t v =
        !b.oom ? answered_error(srv, conn, req, 404U, b.p) : answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
    buf_free(&b);
    return v;
  }
  if (req->body.len > FEMU_UI_MAX_JSON_BODY_BYTES) return answered_error(srv, conn, req, 413U, "PAYLOAD_TOO_LARGE");
  femu_slice_t checked;
  if (!json_body(srv, conn, req, &checked)) return FEMU_PRODUCT_REPLIED;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  femu_json_val_t root;
  const femu_json_val_t *juid = NULL;
  if (req->body.len > 0U) {
    femu_json_err_t je = femu_json_parse(req->body, &arena, &root);
    if (je != FEMU_JSON_OK) {
      femu_arena_destroy(&arena);
      if (je == FEMU_JSON_ERR_OOM) return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
      return answered_error(srv, conn, req, 400U, "INVALID_JSON_PAYLOAD : invalid JSON payload");
    }
    if (root.kind == FEMU_JSON_OBJECT) {
      juid = femu_json_object_get(&root, femu_slice_from_cstr("localId"));
    }
  }
  if (juid == NULL || juid->kind != FEMU_JSON_STRING || juid->u.str_val.len == 0U) {
    femu_arena_destroy(&arena);
    return answered_error(srv, conn, req, 400U, "INVALID_ARGUMENT : localId is required");
  }
  const femu_cow_btree_t *store = NULL;
  if (femu_slice_eq(project, femu_slice_from_cstr(srv->project_id))) {
    store = &srv->services.auth_store;
  } else if (srv->sessions != NULL) {
    store = femu_sessions_auth_store(srv->sessions, project);
  }
  if (store == NULL) {
    femu_arena_destroy(&arena);
    return answered_error(srv, conn, req, 404U, "USER_NOT_FOUND");
  }
  struct timespec ts;
  femu_i128_t mono = femu_i128_zero();
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    __int128 ns = (__int128)ts.tv_sec * 1000000000 + (__int128)ts.tv_nsec;
    mono.hi = (int64_t)((unsigned __int128)ns >> 64);
    mono.lo = (uint64_t)(unsigned __int128)ns;
  }
  femu_i128_t now = femu_vclock_sample(&srv->clock, mono);
  femu_slice_t id_tok = femu_slice_from_bytes(NULL, 0U);
  femu_auth_mint_err_t err =
      femu_auth_mint_id_token(&srv->services, store, project, juid->u.str_val, now, &arena, &id_tok);
  if (err != FEMU_AUTH_MINT_OK) {
    femu_arena_destroy(&arena);
    if (err == FEMU_AUTH_MINT_USER_NOT_FOUND) return answered_error(srv, conn, req, 404U, "USER_NOT_FOUND");
    if (err == FEMU_AUTH_MINT_USER_DISABLED) return answered_error(srv, conn, req, 400U, "USER_DISABLED");
    return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  }
  ui_buf_t out = {0};
  buf_puts(&out, "{\"expiresIn\":\"3600\",\"idToken\":");
  buf_json_str(&out, id_tok);
  buf_puts(&out, ",\"localId\":");
  buf_json_str(&out, juid->u.str_val);
  buf_puts(&out, "}");
  femu_arena_destroy(&arena);
  femu_product_verdict_t v =
      !out.oom ? answered_json(srv, conn, req, 200U, out.p, false) : answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  buf_free(&out);
  return v;
}

static femu_product_verdict_t front_auth(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                         const femu_http1_req_t *req, femu_slice_t path) {
  if (!femu_ui_forward_path_ok(path)) return refuse_dot_segment(srv, conn, req);
  if (starts_with(path, "emulator/v1/projects/") && ends_with(path, "/accounts:mintIdToken")) {
    static const size_t k_pref = 21U;
    static const size_t k_suff = 21U;
    if (path.len > k_pref + k_suff) {
      femu_slice_t proj = femu_slice_from_bytes(path.ptr + k_pref, path.len - k_pref - k_suff);
      if (memchr(proj.ptr, '/', proj.len) == NULL) {
        return front_auth_mint_id_token(srv, conn, req, proj);
      }
    }
  }
  if (!starts_with(path, "identitytoolkit.googleapis.com/v1/projects/") && !starts_with(path, "emulator/v1/projects/")) {
    return answered_error(srv, conn, req, 404U,
                          "NOT_FOUND : only project-scoped Identity Toolkit and emulator routes are exposed");
  }
  /* The control listener checks the daemon's token for emulator routes under --require-control-token. */
  if (femu_ui_auth_uses_control(srv->auth_disabled, srv->bound_firestore_port)) {
    char auth[80];
    snprintf(auth, sizeof(auth), "Bearer %s", srv->control_token);
    return forward_json(srv, ctx, conn, req, UI_FWD_JSON, srv->bound_http_port, srv->bound_http_port,
                        srv->bind_hosts.auth, srv->bind_hosts.auth, path, auth);
  }
  /* The data port serves Identity Toolkit too. Action links name the Auth listener. */
  return forward_json(srv, ctx, conn, req, UI_FWD_JSON, srv->bound_firestore_port, srv->bound_http_port,
                      srv->bind_hosts.firestore, srv->bind_hosts.auth, path, k_owner);
}

static femu_product_verdict_t front_storage(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                            const femu_http1_req_t *req, femu_slice_t path) {
  if (femu_slice_eq(path, femu_slice_from_cstr("buckets"))) {
    ui_fwd_plan_t plan = {UI_FWD_BUCKETS,
                          srv->bound_http_port,
                          srv->bound_http_port,
                          srv->bind_hosts.auth,
                          srv->bind_hosts.auth,
                          femu_slice_from_cstr("GET"),
                          femu_slice_from_cstr("/v1/sessions"),
                          femu_slice_from_bytes(NULL, 0U),
                          NULL,
                          NULL,
                          femu_slice_from_bytes(NULL, 0U)};
    char auth[80];
    snprintf(auth, sizeof(auth), "Bearer %s", srv->control_token);
    plan.auth = auth;
    char project[FEMU_UI_PROJECT_MAX + 1U];
    size_t project_len = 0U;
    if (!query_param(req->query_raw, "project", project, sizeof(project), &project_len)) {
      /* Absent: the default project. A value too long for any project names none. */
      femu_slice_t q = req->query_raw;
      for (size_t i = 0U; i + 8U <= q.len; i++) {
        if ((i == 0U || q.ptr[i - 1U] == '&') && memcmp(q.ptr + i, "project=", 8U) == 0) {
          return answered_error(srv, conn, req, 404U, "NOT_FOUND : no session owns the project");
        }
      }
      project_len = strlen(srv->project_id);
      memcpy(project, srv->project_id, project_len + 1U);
    }
    ui_fwd_t *f = NULL;
    femu_product_verdict_t v = fwd_start(srv, ctx, conn, req, &plan, &f);
    if (f != NULL) {
      if (project_len > 0U) memcpy(f->project, project, project_len);
      f->project_len = project_len;
      fwd_pump(srv, ctx, f);
    }
    return v;
  }
  if (!femu_ui_forward_path_ok(path)) return refuse_dot_segment(srv, conn, req);
  bool download = starts_with(path, "download/storage/v1/");
  if (!starts_with(path, "storage/v1/") && !starts_with(path, "upload/storage/v1/") && !download) {
    return answered_error(srv, conn, req, 404U, "NOT_FOUND : only the JSON API is exposed");
  }
  /* The headers the Storage handler reads (reference `storage`), refused when they carry a control character. */
  ui_buf_t extra = {0};
  static const char *const k_forwarded[] = {"content-type", "content-range", "range", "x-upload-content-type"};
  static const char *const k_spelled[] = {"Content-Type", "Content-Range", "Range", "X-Upload-Content-Type"};
  for (size_t i = 0U; i < sizeof(k_forwarded) / sizeof(k_forwarded[0]); i++) {
    femu_slice_t v = {0}; /* Only a matching header supplies a value. */
    if (req_header(req, k_forwarded[i], &v) == 0U) continue;
    if (femu_ui_has_control_chars(v)) {
      buf_free(&extra);
      return answered_error(srv, conn, req, 400U, "INVALID_ARGUMENT : control characters in a header");
    }
    buf_puts(&extra, k_spelled[i]);
    buf_puts(&extra, ": ");
    buf_put(&extra, v.ptr, v.len);
    buf_puts(&extra, "\r\n");
  }
  if (extra.oom) {
    buf_free(&extra);
    return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  }
  femu_slice_t target = rooted(path, g_target, sizeof(g_target));
  uint16_t port = femu_ui_service_port(true, srv->bound_storage_port, srv->bound_firestore_port);
  const char *st_bind_host = srv->bound_storage_port != 0U ? srv->bind_hosts.storage : srv->bind_hosts.firestore;
  ui_fwd_plan_t plan = {download ? UI_FWD_DOWNLOAD : UI_FWD_STORAGE,
                        port,
                        port,
                        st_bind_host,
                        st_bind_host,
                        req->method,
                        target,
                        req->query_raw,
                        k_owner,
                        extra.p,
                        req->body};
  ui_fwd_t *f = NULL;
  femu_product_verdict_t v = fwd_start(srv, ctx, conn, req, &plan, &f);
  buf_free(&extra);
  if (f != NULL) fwd_pump(srv, ctx, f);
  return v;
}

/* Reference `control::is_no_store_path`. */
static bool control_no_store(femu_slice_t path) {
  if (femu_slice_eq(path, femu_slice_from_cstr("v1/firestore/missingIndexes"))) return true;
  if (!starts_with(path, "v1/sessions/")) return false;
  static const char *const k_suffixes[] = {"/appCheck/observations", "/resources", "/resources:assertQuiescent",
                                           "/rules/requests", "/rules/replay", "/rules/diagnostics",
                                           "/rules/diagnostics:clear", "/firestore/missingIndexes",
                                           "/functions/history", "/functions/logs"};
  for (size_t i = 0U; i < sizeof(k_suffixes) / sizeof(k_suffixes[0]); i++) {
    if (ends_with(path, k_suffixes[i])) return true;
  }
  return false;
}

static femu_product_verdict_t front_control(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                            const femu_http1_req_t *req, femu_slice_t path) {
  if (!starts_with(path, "v1/") && !starts_with(path, "health/")) {
    return answered_error(srv, conn, req, 404U, "NOT_FOUND");
  }
  if (!femu_ui_forward_path_ok(path)) return refuse_dot_segment(srv, conn, req);
  char auth[80];
  snprintf(auth, sizeof(auth), "Bearer %s", srv->control_token);
  return forward_json(srv, ctx, conn, req, control_no_store(path) ? UI_FWD_JSON_NO_STORE : UI_FWD_JSON,
                      srv->bound_http_port, srv->bound_http_port, srv->bind_hosts.auth, srv->bind_hosts.auth, path,
                      auth);
}

static const char *mode_name(femu_appcheck_mode_t m) {
  switch (m) {
    case FEMU_APPCHECK_MODE_ENFORCED: return "enforced";
    case FEMU_APPCHECK_MODE_UNENFORCED: return "unenforced";
    default: return "off";
  }
}

static int app_summary_cmp(const void *a, const void *b) {
  const femu_appcheck_app_summary_t *x = a;
  const femu_appcheck_app_summary_t *y = b;
  int project_order = strcmp(x->project_id, y->project_id);
  return project_order != 0 ? project_order : strcmp(x->app_id, y->app_id);
}

static void put_app_summary(ui_buf_t *body, const femu_appcheck_app_summary_t *app) {
  buf_puts(body, "{\"appId\":");
  buf_json_str(body, femu_slice_from_cstr(app->app_id));
  buf_putf(body, ",\"dynamicTokenCount\":%zu,\"enabled\":%s,\"projectId\":",
           app->dynamic_token_count, app->enabled ? "true" : "false");
  buf_json_str(body, femu_slice_from_cstr(app->project_id));
  buf_puts(body, ",\"projectNumber\":");
  buf_json_str(body, femu_slice_from_cstr(app->project_number));
  buf_putf(body, ",\"staticDigestCount\":%zu}", app->static_digest_count);
}

static femu_product_verdict_t app_check_summary(femu_server_t *srv, femu_conn_ref_t conn,
                                                 const femu_http1_req_t *req) {
  const femu_appcheck_t *ac = srv->services.appcheck;
  femu_appcheck_summary_t summary = femu_appcheck_summary(ac);
  femu_slice_t selected = {0};
  bool filtered = query_param_raw(req->query_raw, "project", &selected);
  femu_arena_t decoded = {0};
  /* A percent escape consumes at most three input bytes per decoded byte, and UTF-8 replacement never shrinks. */
  if (filtered && selected.len > 0U && selected.len <= 3U * FEMU_APPCHECK_MAX_PROJECT_ID_BYTES &&
      (!femu_arena_init(&decoded, 1024U) ||
       !femu_rtdb_percent_decode(selected.ptr, selected.len, false, &decoded, &selected))) {
    femu_arena_destroy(&decoded);
    return answered_error(srv, conn, req, 500U, "INTERNAL");
  }
  femu_appcheck_app_summary_t *apps = NULL;
  if (summary.app_count > 0U) {
    apps = calloc(summary.app_count, sizeof(*apps));
    if (apps == NULL) {
      femu_arena_destroy(&decoded);
      return answered_error(srv, conn, req, 500U, "INTERNAL");
    }
  }
  size_t count = 0U;
  for (size_t i = 0U; i < summary.app_count; i++) {
    femu_appcheck_app_summary_t app;
    if (femu_appcheck_app_summary(ac, i, &app) &&
        (!filtered || femu_slice_eq(femu_slice_from_cstr(app.project_id), selected))) {
      apps[count++] = app;
    }
  }
  femu_arena_destroy(&decoded);
  if (count > 1U) qsort(apps, count, sizeof(*apps), app_summary_cmp);
  ui_buf_t body = {0};
  buf_puts(&body, "{\"apps\":[");
  for (size_t i = 0U; i < count; i++) {
    if (i > 0U) buf_puts(&body, ",");
    put_app_summary(&body, &apps[i]);
  }
  free(apps);
  buf_puts(&body, "],\"enabled\":true,\"kid\":");
  if (summary.kid == NULL) buf_puts(&body, "null");
  else buf_json_str(&body, femu_slice_from_cstr(summary.kid));
  buf_putf(&body,
           ",\"modes\":[{\"mode\":\"%s\",\"service\":\"auth\"},{\"mode\":\"%s\",\"service\":\"firestore\"},"
           "{\"mode\":\"%s\",\"service\":\"storage\"}],\"tokenTtlSeconds\":%lld}",
           mode_name(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_AUTH)),
           mode_name(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_FIRESTORE)),
           mode_name(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_STORAGE)), (long long)summary.token_ttl_seconds);
  if (body.oom) {
    buf_free(&body);
    return answered_error(srv, conn, req, 500U, "INTERNAL");
  }
  reply_json(srv, conn, req->keep_alive, 200U, femu_slice_from_bytes((const uint8_t *)body.p, body.len), true);
  buf_free(&body);
  return FEMU_PRODUCT_REPLIED;
}

static femu_product_verdict_t front_app_check(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                              const femu_http1_req_t *req, femu_slice_t path) {
  bool served = femu_appcheck_is_served(srv->services.appcheck);
  if (femu_slice_eq(path, femu_slice_from_cstr("config"))) {
    if (!method_is(req, "GET")) return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
    if (!served) return answered_json(srv, conn, req, 200U, "{\"apps\":[],\"enabled\":false,\"kid\":null,\"modes\":[]}", true);
    return app_check_summary(srv, conn, req);
  }
  if (!starts_with(path, "projects/")) {
    return answered_error(srv, conn, req, 404U,
                          "NOT_FOUND : only the configuration summary and the debug-token routes are exposed");
  }
  if (!served) {
    return answered_error(srv, conn, req, 404U, "NOT_FOUND : App Check is not enabled in this runtime (appCheck.enabled)");
  }
  if (!femu_ui_forward_path_ok(path)) return refuse_dot_segment(srv, conn, req);
  if (req->body.len > FEMU_UI_MAX_JSON_BODY_BYTES) return answered_error(srv, conn, req, 413U, "PAYLOAD_TOO_LARGE");
  static char full[FEMU_HTTP1_MAX_HEADER_BYTES + 64U];
  if (path.len + 13U > sizeof(full)) return answered_error(srv, conn, req, 400U, "INVALID_ARGUMENT : the path is too long");
  memcpy(full, "/emulator/v1/", 13U);
  if (path.len > 0U) memcpy(full + 13U, path.ptr, path.len);
  char auth[80];
  snprintf(auth, sizeof(auth), "Bearer %s", srv->control_token);
  ui_fwd_plan_t plan = {UI_FWD_JSON_NO_STORE,
                        srv->bound_http_port,
                        srv->bound_http_port,
                        srv->bind_hosts.auth,
                        srv->bind_hosts.auth,
                        req->method,
                        femu_slice_from_bytes((const uint8_t *)full, path.len + 13U),
                        req->query_raw,
                        auth,
                        req->body.len > 0U ? "Content-Type: application/json\r\n" : NULL,
                        req->body};
  ui_fwd_t *f = NULL;
  femu_product_verdict_t v = fwd_start(srv, ctx, conn, req, &plan, &f);
  if (f != NULL) fwd_pump(srv, ctx, f);
  return v;
}

static const femu_json_val_t *ui_field(const femu_json_val_t *body, const char *key) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(key));
  return v && v->kind != FEMU_JSON_NULL ? v : NULL;
}

static void ui_debug_string(ui_buf_t *out, femu_slice_t value) {
  femu_ps_buf_t debug;
  femu_ps_buf_init(&debug);
  femu_ps_buf_debug_str(&debug, value.ptr, value.len);
  if (debug.failed) out->oom = true;
  else buf_put(out, debug.ptr, debug.len);
  femu_ps_buf_free(&debug);
}

static bool ui_target_safe(femu_slice_t text, bool query) {
  for (size_t i = 0; i < text.len; i++) {
    uint8_t c = text.ptr[i];
    if (!femu_ui_target_byte(c, query)) return false;
  }
  return true;
}

static bool ui_header_safe(femu_slice_t key, femu_slice_t value) {
  if (!key.len) return false;
  for (size_t i = 0; i < key.len; i++) {
    uint8_t c = key.ptr[i];
    if (!(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') &&
        (!c || !strchr("!#$%&'*+-.^_`|~", c))) return false;
  }
  for (size_t i = 0; i < value.len; i++) {
    uint8_t c = value.ptr[i];
    if (c != '\t' && (c < 32 || c > 126)) return false;
  }
  return true;
}

/* The console ignores padding and ASCII whitespace, including between sextets. */
static bool ui_decode_body(femu_slice_t input, femu_arena_t *arena, femu_slice_t *body, bool *oom) {
  *oom = false;
  uint8_t *raw = femu_arena_alloc(arena, input.len + 1U);
  if (!raw) {
    *oom = true;
    return false;
  }
  const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t len = 0;
  unsigned bits = 0, acc = 0;
  for (size_t i = 0; i < input.len; i++) {
    uint8_t c = input.ptr[i];
    if (c && strchr("= \t\r\n\f", c)) continue;
    const char *p = c ? strchr(alphabet, c) : NULL;
    if (!p) return false;
    acc = (acc << 6) | (unsigned)(p - alphabet);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      raw[len++] = (uint8_t)(acc >> bits);
    }
  }
  *body = femu_slice_from_bytes(raw, len);
  return true;
}

static femu_product_verdict_t ui_action(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                        const femu_http1_req_t *req, femu_slice_t rest, const femu_json_val_t *root,
                                        femu_arena_t *arena) {
  ui_buf_t path = {0}, headers = {0}, message = {0};
  uint16_t status = 400U;
  const char *error = NULL;
  char *answer = NULL;
  femu_product_verdict_t verdict;
#define UI_INVALID(msg) do { error = "INVALID_ARGUMENT : " msg; goto done; } while (0)
  if (femu_slice_eq(rest, femu_slice_from_cstr("functions/alerts"))) {
    const femu_json_val_t *type = ui_field(root, "alertType");
    femu_slice_t text = type && type->kind == FEMU_JSON_STRING ? type->u.str_val : (femu_slice_t){0};
    bool valid = text.len && text.len <= 128U;
    for (size_t i = 0; valid && i < text.len; i++) valid = femu_ui_alert_byte(text.ptr[i]);
    if (!valid) UI_INVALID("alertType is required (an alerttype such as crashlytics.newFatalIssue)");
    const femu_json_val_t *app = ui_field(root, "appId");
    const femu_json_val_t *payload = femu_json_object_get(root, femu_slice_from_cstr("payload"));
    femu_slice_t app_id = app && app->kind == FEMU_JSON_STRING ? app->u.str_val : (femu_slice_t){0};
    femu_slice_t data = femu_slice_from_cstr("{}");
    if (payload && femu_json_write(payload, arena, &data) != FEMU_JSON_OK) goto oom;
    buf_puts(&path, "{\"specversion\":\"1.0\",\"type\":\"" FEMU_FN_ALERT_EVENT "\",\"id\":\"ui-alert\",\"source\":");
    buf_putf(&headers, "//firebasealerts.googleapis.com/projects/%s", srv->project_id);
    if (headers.oom) goto oom;
    buf_json_str(&path, femu_slice_from_cstr(headers.p));
    buf_puts(&path, ",\"alerttype\":");
    buf_json_str(&path, text);
    if (app_id.ptr) {
      buf_puts(&path, ",\"appid\":");
      buf_json_str(&path, app_id);
    }
    buf_puts(&path, ",\"data\":");
    buf_put(&path, data.ptr, data.len);
    buf_puts(&path, "}");
    if (path.oom) goto oom;
    /* Pre-build the response prefix and reserve space for the delivered count before committing the alert batch so
     * an allocation failure can never occur after delivery. */
    buf_puts(&message, "{\"alertType\":");
    buf_json_str(&message, text);
    buf_puts(&message, ",\"delivered\":");
    size_t msg_prefix_len = message.len;
    buf_puts(&message, "4294967295}");
    if (message.oom) goto oom;
    message.len = msg_prefix_len;
    message.p[message.len] = '\0';
    uint32_t delivered;
    if (!femu_fn_ui_alert(srv->fn_rt, text, app_id, femu_slice_from_cstr(path.p), &delivered)) {
      message.len = 0U;
      message.p[0] = '\0';
      status = 429U;
      error = "RESOURCE_EXHAUSTED : Eventarc delivery capacity exceeded";
      goto done;
    }
    int n = snprintf(message.p + msg_prefix_len, message.cap - msg_prefix_len, "%u}", delivered);
    message.len = msg_prefix_len + (size_t)n;
    verdict = answered_json(srv, conn, req, 200U, message.p, true);
    goto cleanup;
  }

  bool task = ends_with(rest, ":enqueue");
  femu_slice_t name = femu_slice_from_bytes(rest.ptr + 10U, rest.len - 10U - (task ? 8U : 7U));
  const femu_fn_def_t *def = femu_fn_ui_lookup(srv->fn_rt, name);
  if (!def) {
    status = 404U;
    buf_puts(&message, "NOT_FOUND : no function named ");
    ui_debug_string(&message, name);
    goto done;
  }
  if (task ? def->kind != FEMU_FN_TRIG_TASKS :
             (def->kind != FEMU_FN_TRIG_HTTPS && def->kind != FEMU_FN_TRIG_CALLABLE)) {
    buf_puts(&message, "INVALID_ARGUMENT : ");
    ui_debug_string(&message, name);
    buf_puts(&message, task ? " is not a task-queue function" : " is not an HTTP or callable function");
    goto done;
  }
  uint16_t port = srv->bound_functions_port;
  const femu_json_val_t *id = ui_field(root, "id");
  const femu_json_val_t *map = femu_json_object_get(root, femu_slice_from_cstr("headers"));
  char method[17] = "POST";
  femu_slice_t query = {0}, body = {0};
  if (task) {
    if (id && id->kind != FEMU_JSON_STRING) UI_INVALID("id must be a string");
    if (map && map->kind == FEMU_JSON_NULL) map = NULL;
  } else {
    if (!port) {
      status = 503U;
      error = "UNAVAILABLE : the Functions port is not bound, so no function can be invoked";
      goto done;
    }
    const femu_json_val_t *m = ui_field(root, "method");
    if (m) {
      if (m->kind != FEMU_JSON_STRING) UI_INVALID("method must be a string");
      femu_slice_t token = m->u.str_val;
      if (!token.len || token.len > 16U) UI_INVALID("method must be an HTTP method token");
      for (size_t i = 0; i < token.len; i++) {
        uint8_t c = token.ptr[i];
        if (c >= 'a' && c <= 'z') c -= 32;
        if (c < 'A' || c > 'Z') UI_INVALID("method must be an HTTP method token");
        method[i] = (char)c;
      }
      method[token.len] = 0;
    }
    const femu_json_val_t *p = ui_field(root, "path"), *q = ui_field(root, "query");
    if (p && p->kind != FEMU_JSON_STRING) UI_INVALID("path must be a string");
    if (p && p->u.str_val.len && p->u.str_val.ptr[0] != '/') UI_INVALID("path must begin with '/'");
    buf_putf(&path, "/%s/%s/%s", srv->project_id, def->region, def->name);
    if (p) buf_put(&path, p->u.str_val.ptr, p->u.str_val.len);
    if (path.oom) goto oom;
    if (!ui_target_safe(femu_slice_from_bytes((uint8_t *)path.p, path.len), false))
      UI_INVALID("path must not contain spaces, control characters, '?' or '#'");
    if (q && q->kind != FEMU_JSON_STRING) UI_INVALID("query must be a string");
    if (q) query = q->u.str_val;
    if (query.len && query.ptr[0] == '?') { query.ptr++; query.len--; }
    if (!ui_target_safe(query, true)) UI_INVALID("query must not contain spaces, control characters or '#'");
  }
  if (map && map->kind != FEMU_JSON_OBJECT) UI_INVALID("headers must be an object of strings");
  bool content_type = false;
  ui_conn_tokens_t req_conn_drop = {0};
  if (!task && map) {
    for (size_t i = 0; i < map->u.object_val.count; i++) {
      const femu_json_member_t *member = &map->u.object_val.members[i];
      if (member->value->kind == FEMU_JSON_STRING && ieq(member->key, "connection")) {
        if (!ui_conn_parse_value(member->value->u.str_val, &req_conn_drop)) {
          status = 502U;
          error = "BAD_GATEWAY : invalid Connection header";
          goto done;
        }
      }
    }
  }
  for (size_t i = 0; map && i < map->u.object_val.count; i++) {
    const femu_json_member_t *member = &map->u.object_val.members[i];
    femu_slice_t key = member->key;
    bool string = member->value->kind == FEMU_JSON_STRING;
    if (!string || !ui_header_safe(key, member->value->u.str_val)) {
      buf_puts(&message, "INVALID_ARGUMENT : header ");
      ui_debug_string(&message, key);
      buf_puts(&message, string ? " is not a valid header" : " must be a string");
      goto done;
    }
    femu_slice_t val = member->value->u.str_val;
    if (task) {
      if (headers.len) buf_puts(&headers, ",");
      buf_json_str(&headers, key);
      buf_puts(&headers, ":");
      buf_json_str(&headers, val);
      content_type |= femu_slice_eq(key, femu_slice_from_cstr("Content-Type"));
    } else if (!ui_hop_header(key) && !ui_conn_lists(&req_conn_drop, key) && !ieq(key, "expect") && !ieq(key, "host") &&
               !ieq(key, "x-fireemu-owner-token")) {
      content_type |= ieq(key, "content-type");
      buf_put(&headers, key.ptr, key.len);
      buf_puts(&headers, ": ");
      buf_put(&headers, val.ptr, val.len);
      buf_puts(&headers, "\r\n");
    }
  }
  if (headers.oom) goto oom;
  if (task) {
    if (id && !femu_fn_task_strict_id_valid(id->u.str_val))
      UI_INVALID("id can contain only letters ([A-Za-z]), numbers ([0-9]), hyphens (-), or underscores (_). The maximum length is 500 characters.");
    const femu_json_val_t *when = ui_field(root, "scheduleTime"), *data = ui_field(root, "data");
    if (when && (when->kind != FEMU_JSON_STRING || !when->u.str_val.len))
      UI_INVALID("scheduleTime must be an RFC 3339 string");
    femu_slice_t json = femu_slice_from_cstr("null"), encoded;
    if (data && femu_json_write(data, arena, &json) != FEMU_JSON_OK) goto oom;
    buf_puts(&path, "{\"data\":");
    buf_put(&path, json.ptr, json.len);
    buf_puts(&path, "}");
    if (path.oom || femu_base64_std_encode(femu_slice_from_cstr(path.p), arena, &encoded) != FEMU_CRYPTO_OK) goto oom;
    buf_free(&path);
    buf_puts(&path, "{\"task\":{\"httpRequest\":{\"url\":\"\",\"body\":");
    buf_json_str(&path, encoded);
    buf_puts(&path, ",\"headers\":{");
    if (!content_type) buf_puts(&path, "\"Content-Type\":\"application/json\"");
    if (!content_type && headers.len) buf_puts(&path, ",");
    buf_put(&path, headers.p, headers.len);
    buf_puts(&path, "}}");
    if (id) {
      buf_putf(&path, ",\"name\":\"projects/%s/locations/%s/queues/%s/tasks/", srv->project_id, def->region, def->name);
      buf_put(&path, id->u.str_val.ptr, id->u.str_val.len);
      buf_puts(&path, "\"");
    }
    if (when) {
      buf_puts(&path, ",\"scheduleTime\":");
      buf_json_str(&path, when->u.str_val);
    }
    buf_puts(&path, "}}");
    if (path.oom) goto oom;
    if (path.len > 100U * 1024U) {
      status = 413U;
      error = "PAYLOAD_TOO_LARGE : the task exceeds the Cloud Tasks request size limit";
      goto done;
    }
    femu_json_val_t request;
    femu_json_parse_opts_t opts = {FEMU_PS_SERDE_MAX_DEPTH + 1U, false};
    if (femu_json_parse_ex(femu_slice_from_cstr(path.p), arena, opts, &request, NULL) != FEMU_JSON_OK) goto oom;
    status = femu_fn_ui_enqueue(srv->fn_rt, def, &request, arena, &answer);
    if (!answer) goto oom;
    if (status == 200U) {
      verdict = answered_json(srv, conn, req, status, answer, false);
      goto cleanup;
    }
    error = answer;
    goto done;
  }
  const femu_json_val_t *plain = ui_field(root, "body"), *b64 = ui_field(root, "bodyBase64");
  if (plain && b64) UI_INVALID("body and bodyBase64 are mutually exclusive");
  if ((plain && plain->kind != FEMU_JSON_STRING) || (b64 && b64->kind != FEMU_JSON_STRING))
    UI_INVALID("body must be a string and bodyBase64 must be a base64 string");
  if (plain) body = plain->u.str_val;
  if (b64) {
    bool b64_oom = false;
    if (!ui_decode_body(b64->u.str_val, arena, &body, &b64_oom)) {
      if (b64_oom) goto oom;
      UI_INVALID("bodyBase64 must be standard base64");
    }
  }
  if (body.len && !content_type) buf_puts(&headers, "content-type: application/json\r\n");
  buf_putf(&headers, "X-Fireemu-Owner-Token: %s\r\n", srv->control_token);
  if (headers.oom) goto oom;
  ui_fwd_plan_t plan = {UI_FWD_INVOKE,
                        port,
                        port,
                        srv->bind_hosts.functions,
                        srv->bind_hosts.functions,
                        femu_slice_from_cstr(method),
                        femu_slice_from_cstr(path.p),
                        query,
                        NULL,
                        headers.p,
                        body};
  ui_fwd_t *f = NULL;
  verdict = fwd_start(srv, ctx, conn, req, &plan, &f);
  if (f) fwd_pump(srv, ctx, f);
  goto cleanup;
done:
  if (!message.oom) {
    verdict = answered_error(srv, conn, req, status, error ? error : message.p);
    goto cleanup;
  }
oom:
  verdict = answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
cleanup:
  free(answer);
  buf_free(&path);
  buf_free(&headers);
  buf_free(&message);
  return verdict;
#undef UI_INVALID
}

static femu_product_verdict_t front_stream(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                           const femu_http1_req_t *req, bool functions);

static femu_product_verdict_t front_functions(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn, const femu_http1_req_t *req,
                                              femu_slice_t rest) {
  static const char k_no_runtime[] = "NOT_FOUND : no functions runtime is configured";
  bool runtime = srv->fn_rt != NULL;
  if (femu_slice_eq(rest, femu_slice_from_cstr("functions"))) {
    if (!runtime) {
      return answered_json(srv, conn, req, 200U,
                           "{\"configured\":false,\"deadLetters\":[],\"functions\":[],\"history\":[]}", false);
    }
    char *body = femu_fn_runtime_ui_inventory(srv->fn_rt);
    if (body == NULL) return answered_error(srv, conn, req, 500U, "INTERNAL : Functions inventory unavailable");
    femu_product_verdict_t verdict = answered_json(srv, conn, req, 200U, body, false);
    free(body);
    return verdict;
  }
  if (femu_slice_eq(rest, femu_slice_from_cstr("functions/logs"))) {
    if (!method_is(req, "GET")) return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
    if (!runtime) return answered_error(srv, conn, req, 404U, k_no_runtime);
    return front_stream(srv, ctx, conn, req, true);
  }
  if (femu_slice_eq(rest, femu_slice_from_cstr("functions/alerts")) && !method_is(req, "POST"))
    return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
  if (!runtime) return answered_error(srv, conn, req, 404U, k_no_runtime);
  if (!method_is(req, "POST")) return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
  if (req->body.len > FEMU_UI_MAX_JSON_BODY_BYTES)
    return answered_error(srv, conn, req, 413U, "PAYLOAD_TOO_LARGE");
  femu_slice_t body = req->body.len ? req->body : femu_slice_from_cstr("{}");
  femu_ps_buf_t why;
  femu_ps_buf_init(&why);
  femu_ps_buf_str(&why, "INVALID_JSON_PAYLOAD : ");
  bool valid = femu_ps_serde_json_check(body, &why);
  if (!valid || why.failed) {
    femu_product_verdict_t refusal = why.failed ? answered_error(srv, conn, req, 500U, "INTERNAL : out of memory")
                                               : answered_error(srv, conn, req, 400U, why.ptr);
    femu_ps_buf_free(&why);
    return refusal;
  }
  femu_ps_buf_free(&why);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  femu_json_val_t root;
  femu_json_parse_opts_t opts = {FEMU_PS_SERDE_MAX_DEPTH + 1U, false};
  femu_product_verdict_t result = femu_json_parse_preserve_number_kinds_ex(body, &arena, opts, &root) == FEMU_JSON_OK
      ? ui_action(srv, ctx, conn, req, rest, &root, &arena)
      : answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  femu_arena_destroy(&arena);
  return result;
}

static bool is_function_action(femu_slice_t rest) {
  return starts_with(rest, "functions/") && (ends_with(rest, ":invoke") || ends_with(rest, ":enqueue"));
}

/* --- The Firestore watch stream --- */

static femu_product_verdict_t front_watch(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                          const femu_http1_req_t *req) {
  return front_stream(srv, ctx, conn, req, false);
}

static femu_product_verdict_t front_stream(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                           const femu_http1_req_t *req, bool functions) {
  if (!method_is(req, "GET")) return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
  ui_watch_t *w = NULL;
  for (size_t i = 0U; i < FEMU_UI_MAX_STREAMS; i++) {
    if (!ctx->watch[i].active) {
      w = &ctx->watch[i];
      break;
    }
  }
  if (w == NULL) {
    return answered_error(srv, conn, req, 429U, "RESOURCE_EXHAUSTED : too many event streams are open; close some first");
  }
  static const femu_http_header_t k_stream[2] = {UI_HDR("cache-control", "no-cache"), UI_HDR("x-accel-buffering", "no")};
  if (functions) {
    memset(w, 0, sizeof(*w));
    size_t blen = 0U, bcap = 0U;
    char *batch = femu_fn_ui_events(srv->fn_rt, &w->cursor, true, &blen, &bcap);
    if (!batch) return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
    uint8_t *owned = (uint8_t *)batch;
    femu_product_initial_result_t r = femu_product_stream_begin_owned_initial(
        srv, conn, 200U, "OK", "text/event-stream", k_stream, 2U, FEMU_PRODUCT_STREAM_CONNECTION_DEFAULT,
        &owned, blen, bcap);
    free(owned);
    if (r == FEMU_PRODUCT_INITIAL_LIMIT) {
      return answered_error(srv, conn, req, 503U, "UNAVAILABLE : stream buffer limit exceeded");
    }
    w->conn = conn;
    w->functions = true;
    w->active = (r == FEMU_PRODUCT_INITIAL_STARTED);
    return FEMU_PRODUCT_STREAMING;
  }
  char project[FEMU_UI_PROJECT_MAX + 1U], database[FEMU_UI_PROJECT_MAX + 1U];
  size_t project_len = 0U, database_len = 0U;
  if (!query_param(req->query_raw, "project", project, sizeof(project), &project_len)) {
    project_len = strlen(srv->project_id);
    memcpy(project, srv->project_id, project_len + 1U);
  }
  bool has_database = query_param(req->query_raw, "database", database, sizeof(database), &database_len);
  ui_buf_t data = {0};
  buf_puts(&data, "{\"database\":");
  if (has_database) {
    buf_json_str(&data, femu_slice_from_bytes((const uint8_t *)database, database_len));
  } else {
    buf_puts(&data, "null");
  }
  buf_puts(&data, ",\"project\":");
  buf_json_str(&data, femu_slice_from_bytes((const uint8_t *)project, project_len));
  buf_puts(&data, "}");
  if (data.oom) {
    buf_free(&data);
    return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  }
  if (!femu_product_stream_begin(srv, conn, 200U, "OK", "text/event-stream", k_stream, 2U) ||
      !femu_product_sse_event(srv, conn, "ready", femu_slice_from_bytes((const uint8_t *)data.p, data.len))) {
    buf_free(&data);
    return FEMU_PRODUCT_STREAMING;
  }
  buf_free(&data);
  memset(w, 0, sizeof(*w));
  w->active = true;
  w->conn = conn;
  w->seen_seq = srv->services.mutation_seq;
  w->seen_incarnation = srv->services.db_incarnation;
  return FEMU_PRODUCT_STREAMING;
}

static void watch_tick(femu_server_t *srv, ui_watch_t *w, uint64_t now_ms) {
  if (w->functions) {
    if (now_ms - w->poll_ms < 250U) return;
    w->poll_ms = now_ms;
    if (!srv->fn_rt) {
      (void)femu_product_stream_end(srv, w->conn);
      w->active = false;
      return;
    }
    femu_fn_ui_cursor_t next = w->cursor;
    size_t blen = 0U, bcap = 0U;
    char *batch = femu_fn_ui_events(srv->fn_rt, &next, false, &blen, &bcap);
    if (batch) {
      uint8_t *owned = (uint8_t *)batch;
      if (femu_product_stream_enqueue_owned(srv, w->conn, &owned, blen, bcap)) {
        w->cursor = next;
        w->beat_ms = now_ms;
      } else {
        femu_product_stream_exhaust(srv, w->conn);
        w->active = false;
      }
      free(owned);
      return;
    }
  } else if (w->seen_incarnation != srv->services.db_incarnation) {
    (void)femu_product_sse_event(srv, w->conn, "reset", femu_slice_from_cstr("{}"));
    (void)femu_product_stream_end(srv, w->conn);
    w->active = false;
    return;
  }
  if (!w->functions && w->seen_seq != srv->services.mutation_seq) {
    w->seen_seq = srv->services.mutation_seq;
    if (!femu_product_sse_event(srv, w->conn, "resync", femu_slice_from_cstr("{}"))) {
      w->active = false;
      return;
    }
  }
  if (w->beat_ms == 0U) {
    w->beat_ms = now_ms;
  } else if (now_ms - w->beat_ms >= UI_HEARTBEAT_MS) {
    w->beat_ms = now_ms;
    if (w->functions) {
      uint8_t *ka = (uint8_t *)strdup(": keep-alive\n\n");
      if (ka != NULL) {
        if (!femu_product_stream_enqueue_owned(srv, w->conn, &ka, 14U, 15U)) {
          free(ka);
          femu_product_stream_exhaust(srv, w->conn);
          w->active = false;
        }
      }
    } else if (!femu_product_stream_chunk(srv, w->conn, femu_slice_from_cstr(": keep-alive\n\n"))) {
      w->active = false;
    }
  }
}

/* --- The router --- */

const char *femu_ui_guard(femu_slice_t token, const femu_http1_req_t *req, uint16_t *status) {
  *status = 403U;
  /* Same-origin pages never preflight; a foreign page gets nothing useful. */
  if (method_is(req, "OPTIONS")) return "FORBIDDEN_ORIGIN";
  /* A page on another site, on any path (the port layer refuses these first; this holds without it). */
  femu_slice_t origin;
  size_t origins = req_header(req, "origin", &origin);
  if (origins > 1U || (origins == 1U && !femu_origin_is_loopback(origin))) return "FORBIDDEN_ORIGIN";
  femu_slice_t host = femu_slice_from_bytes(NULL, 0U);
  size_t hosts = req_header(req, "host", &host);
  if (hosts > 1U) return "FORBIDDEN_HOST";
  /* A request without a Host is not one a browser on this machine sent to this port. */
  if (hosts == 0U || !femu_ui_host_is_local(host)) {
    return "FORBIDDEN_HOST : the UI answers only to localhost / 127.0.0.1 / [::1]";
  }
  if (femu_ui_has_control_chars(req->path_raw) || femu_ui_has_control_chars(req->query_raw)) {
    *status = 400U;
    return "INVALID_ARGUMENT : control characters in the request target";
  }
  if (!starts_with(req->path_raw, "/ui/api/") && !femu_slice_eq(req->path_raw, femu_slice_from_cstr("/ui/api"))) {
    *status = 0U;
    return NULL;
  }
  /* Every API request presents the token in the header, with or without an `Origin`: browsers omit `Origin` on
   * navigations and sub-resource loads. A query parameter is never read (it would land in histories and logs). */
  femu_slice_t authz;
  bool ok = false;
  if (req_header(req, "authorization", &authz) == 1U && starts_with(authz, "Bearer ")) {
    femu_slice_t presented = slice_after(authz, 7U);
    while (presented.len > 0U && (presented.ptr[0] == ' ' || presented.ptr[0] == '\t')) presented = slice_after(presented, 1U);
    while (presented.len > 0U && (presented.ptr[presented.len - 1U] == ' ' || presented.ptr[presented.len - 1U] == '\t')) {
      presented.len--;
    }
    /* Compared in time independent of where the first difference is. */
    if (token.len > 0U && presented.len == token.len) {
      uint8_t diff = 0U;
      for (size_t i = 0U; i < token.len; i++) diff |= (uint8_t)(presented.ptr[i] ^ token.ptr[i]);
      ok = diff == 0U;
    }
  }
  if (!ok) return "CONTROL_TOKEN_REQUIRED : requests to the UI API need Authorization: Bearer <control token>";
  *status = 0U;
  return NULL;
}

static femu_product_verdict_t start_config(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                           const femu_http1_req_t *req, ui_fwd_kind_t kind, const char *nonce) {
  char auth[80];
  snprintf(auth, sizeof(auth), "Bearer %s", srv->control_token);
  ui_fwd_plan_t plan = {kind,
                        srv->bound_http_port,
                        srv->bound_http_port,
                        srv->bind_hosts.auth,
                        srv->bind_hosts.auth,
                        femu_slice_from_cstr("GET"),
                        femu_slice_from_cstr("/v1/sessions"),
                        femu_slice_from_bytes(NULL, 0U),
                        auth,
                        NULL,
                        femu_slice_from_bytes(NULL, 0U)};
  ui_fwd_t *f = NULL;
  femu_product_verdict_t v = fwd_start(srv, ctx, conn, req, &plan, &f);
  if (f != NULL) {
    if (nonce != NULL) memcpy(f->nonce, nonce, 33U);
    f->head = method_is(req, "HEAD");
    fwd_pump(srv, ctx, f);
  }
  return v;
}

/* Query strings are decoded in owned storage. Split before decoding so literal '+' and escaped delimiters survive. */
static char *take_part(char **rest, char sep) {
  char *part = *rest;
  *rest = strchr(part, sep);
  if (*rest != NULL) *(*rest)++ = 0;
  return part;
}

static femu_slice_t decode_part(char *s) {
  char *p = s;
  for (char *r = s; *r; r++) {
    if (*r == '%') {
      *p++ = (char)(hex_value((uint8_t)r[1]) * 16 + hex_value((uint8_t)r[2]));
      r += 2;
    } else *p++ = *r;
  }
  *p = 0;
  return femu_slice_from_bytes((const uint8_t *)s, (size_t)(p - s));
}

static const char *ui_parameters(char *query, const char *const keys[], char **values, bool pubsub) {
  for (char *p = query; *p; p++) {
    if (*p == '%' && (hex_value((uint8_t)p[1]) < 0 || hex_value((uint8_t)p[2]) < 0))
      return pubsub ? "INVALID_ARGUMENT : malformed Pub/Sub query string" : "Malformed query escape";
  }
  const char *unsupported = NULL;
  /* Keep unknown keys too: a repeated key takes precedence over the unsupported-key refusal. */
  char *unknown = query;
  size_t used = 0;
  while (query != NULL) {
    char *value = take_part(&query, '&');
    if (!*value) continue;
    char *key = take_part(&value, '=');
    if (!value) value = key + strlen(key);
    femu_slice_t k = decode_part(key), v = decode_part(value);
    if (!femu_utf8_validate(k.ptr, k.len) || !femu_utf8_validate(v.ptr, v.len))
      return pubsub ? "INVALID_ARGUMENT : invalid UTF-8 in Pub/Sub query" : "Invalid UTF-8 in query";
    if (femu_ui_has_control_chars(k) || femu_ui_has_control_chars(v))
      return pubsub ? "INVALID_ARGUMENT : control character in Pub/Sub query" : "Ambiguous or invalid query";
    size_t i = 0;
    while (keys[i] && strcmp(key, keys[i])) i++;
    if (!keys[i]) {
      if (pubsub) return "INVALID_ARGUMENT : unsupported Pub/Sub query parameter";
      for (size_t j = 0; j < used; j += strlen(unknown + j) + 1U)
        if (!strcmp(unknown + j, key)) return "Ambiguous or invalid query";
      size_t size = strlen(key) + 1U;
      memmove(unknown + used, key, size);
      used += size;
      unsupported = !strcmp(keys[0], "session") ? "Unsupported request parameter" : "Unsupported data query parameter";
    } else if (!pubsub) {
      if (values[i]) return "Ambiguous or invalid query";
      values[i] = value;
    }
  }
  return unsupported;
}

static bool ui_alnum(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static bool ps_id(const char *s) {
  if (!*s || !strcmp(s, ".") || !strcmp(s, "..") || strlen(s) > 255U) return false;
  for (; *s; s++) if (!ui_alnum((uint8_t)*s) && !strchr("-_.~+%", *s)) return false;
  return true;
}

static bool ps_admitted(const femu_http1_req_t *req, char *rest) {
  char *collection = take_part(&rest, '/');
  bool topics = !strcmp(collection, "topics"), subs = !strcmp(collection, "subscriptions");
  if (!topics && !subs && strcmp(collection, "snapshots")) return false;
  if (!rest) return method_is(req, "GET");
  char *op = take_part(&rest, '/');
  char *id = take_part(&op, ':');
  if (!ps_id(id)) return false;
  if (rest) return topics && !op && method_is(req, "GET") &&
                   (!strcmp(rest, "subscriptions") || !strcmp(rest, "snapshots"));
  if (op) return method_is(req, "POST") &&
                 ((topics && !strcmp(op, "publish")) ||
                  (subs && (!strcmp(op, "pull") || !strcmp(op, "acknowledge") ||
                            !strcmp(op, "modifyAckDeadline") || !strcmp(op, "seek"))));
  return method_is(req, "GET") || method_is(req, "PUT") || method_is(req, "DELETE") ||
         ((topics || subs) && method_is(req, "PATCH"));
}

static femu_product_verdict_t front_pubsub(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                           const femu_http1_req_t *req, femu_slice_t path, uint16_t port, char *query) {
  if (!starts_with(path, "v1/projects/"))
    return answered_error(srv, conn, req, 404U, "NOT_FOUND : only /v1/projects/{project}/... Pub/Sub routes are exposed");
  if (path.len >= sizeof(g_target)) return answered_error(srv, conn, req, 413U, "PAYLOAD_TOO_LARGE");
  memcpy(g_target, path.ptr, path.len);
  g_target[path.len] = 0;
  char *rest = g_target + strlen("v1/projects/");
  char *project = take_part(&rest, '/');
  if (!rest || !ps_id(project)) return answered_error(srv, conn, req, 400U, "INVALID_ARGUMENT : invalid Pub/Sub project path");
  if (!(srv->sessions ? femu_sessions_has_project(srv->sessions, femu_slice_from_cstr(project))
                      : !strcmp(project, srv->project_id))) {
    char message[320];
    snprintf(message, sizeof(message), "NOT_FOUND : no session owns project \"%s\"", project);
    return answered_error(srv, conn, req, 404U, message);
  }
  if (!ps_admitted(req, rest)) return answered_error(srv, conn, req, 404U, "NOT_FOUND : unsupported Pub/Sub route or method");
  static const char *const keys[] = {"pageSize", "pageToken", "updateMask", NULL};
  const char *error = ui_parameters(query, keys, NULL, true);
  if (error) return answered_error(srv, conn, req, 400U, error);
  const femu_ps_settings_t *settings = srv->product_settings[FEMU_PRODUCT_PUBSUB];
  ui_buf_t auth = {0};
  if (settings && settings->local_bearer_token && *settings->local_bearer_token) {
    for (const unsigned char *p = (const unsigned char *)settings->local_bearer_token; *p; p++) {
      if (*p != '\t' && (*p < 0x20 || *p > 0x7e))
        return answered_error(srv, conn, req, 502U,
                              "BAD_GATEWAY : Pub/Sub transport failed: refusing to forward the unframable header \"authorization\"");
    }
    buf_puts(&auth, "Bearer ");
    buf_puts(&auth, settings->local_bearer_token);
  }
  if (auth.oom) {
    buf_free(&auth);
    return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  }
  const char *loopback = ui_loopback(srv->bind_hosts.pubsub);
  ui_fwd_plan_t plan = {UI_FWD_PS, port, port, loopback, loopback,
                        req->method, rooted(path, g_target, sizeof(g_target)), req->query_raw, auth.p,
                        req->body.len ? "Content-Type: application/json\r\n" : NULL, req->body};
  ui_fwd_t *f = NULL;
  femu_product_verdict_t result = fwd_start(srv, ctx, conn, req, &plan, &f);
  buf_free(&auth);
  /* Let ui_on_tick handle even an immediate refusal after the handler has returned HELD. */
  return result;
}

static bool db_name(femu_slice_t name) {
  if (!name.len) return false;
  for (size_t i = 0; i < name.len; i++) {
    uint8_t c = name.ptr[i];
    if (!femu_rtdb_namespace_byte_ok(c, i == 0) || (c >= 'A' && c <= 'Z')) return false;
  }
  return true;
}

static bool db_owned(const femu_server_t *srv, femu_slice_t name, const char *project) {
  const char suffix[] = "-default-rtdb";
  if (name.len >= sizeof(suffix) && ends_with(name, suffix)) {
    name.len -= sizeof(suffix) - 1U;
    return femu_slice_eq(name, femu_slice_from_cstr(project));
  }
  return !strcmp(project, srv->project_id);
}

static bool db_session(const femu_server_t *srv, const ui_db_t *db) {
  const char *project = srv->sessions ? femu_sessions_project(srv->sessions, femu_slice_from_cstr(db->session))
                                     : (!strcmp(db->session, "default") ? srv->project_id : NULL);
  return project && !strcmp(project, db->project);
}

static void db_encode(ui_buf_t *out, const char *s, bool path) {
  size_t len = strlen(s);
  for (size_t i = 0; i < len; i++) {
    uint8_t c = (uint8_t)s[i];
    if (path && c == '/' && (!i || i + 1U == len)) continue;
    if (ui_alnum(c) || strchr("-_.~", c) || (path && c == '/')) buf_put(out, &c, 1U);
    else buf_putf(out, "%%%02X", (unsigned)c);
  }
}

static const char *db_prepare(const femu_server_t *srv, const femu_http1_req_t *req, femu_slice_t action,
                              ui_db_t *db, ui_buf_t *target, uint16_t *status) {
  static const char *const keys[] = {"session", "project", "namespace", "path", "query", NULL};
  char *params[5] = {0};
  *status = 400U;
  const char *error = ui_parameters(db->storage, keys, params, false);
  if (error) return error;
  db->session = params[0];
  db->project = params[1];
  db->name = params[2];
  if (!db->session) return "Session is required";
  if (!db->project) return "Project is required";
  *status = 404U;
  if (!db_session(srv, db)) return "The session/project no longer exists";
  bool list = femu_slice_eq(action, femu_slice_from_cstr("instances"));
  bool rules = femu_slice_eq(action, femu_slice_from_cstr("rules"));
  db->admin = !femu_slice_eq(action, femu_slice_from_cstr("request"));
  if (!list && !rules && db->admin && !femu_slice_eq(action, femu_slice_from_cstr("data"))) return "NOT_FOUND";
  bool get = method_is(req, "GET"), del = method_is(req, "DELETE");
  if (!femu_ui_database_method(list, rules, get, method_is(req, "PUT"), del || method_is(req, "PATCH"))) {
    *status = 405U;
    return "METHOD_NOT_ALLOWED";
  }
  *status = 400U;
  if (list) return db->name || params[3] || params[4] || req->body.len ?
                   "Only session/project are allowed for instance listing" : NULL;
  if (!db->name || !db_name(femu_slice_from_cstr(db->name))) return "Invalid database instance";
  if (!db_owned(srv, femu_slice_from_cstr(db->name), db->project)) {
    *status = 404U;
    return "Instance does not belong to the selected project";
  }
  if (rules) {
    if (params[3] || params[4]) return "Rules target is fixed";
    buf_puts(target, "/.settings/rules.json");
  } else {
    const char *path = params[3] ? params[3] : "/";
    if (strpbrk(path, ".#$[]") || strstr(path, "//")) return "Invalid database path";
    for (const unsigned char *p = (const unsigned char *)path; *p; p++)
      if (*p == 0xc2 && p[1] >= 0x80 && p[1] <= 0x9f) return "Invalid database path";
    buf_puts(target, "/");
    db_encode(target, path, true);
    buf_puts(target, ".json");
  }
  buf_puts(target, "?ns=");
  buf_puts(target, db->name);
  if (params[4]) {
    static const char *const inner[] = {"endAt", "equalTo", "format", "limitToFirst", "limitToLast", "orderBy",
                                        "print", "shallow", "startAt", "timeout", "writeSizeLimit", NULL};
    char *values[sizeof(inner) / sizeof(inner[0])] = {0};
    error = ui_parameters(params[4], inner, values, false);
    if (error) return error;
    for (size_t i = 0; inner[i]; i++) {
      if (!values[i]) continue;
      buf_putf(target, "&%s=", inner[i]);
      db_encode(target, values[i], false);
    }
  }
  if ((get || del) && req->body.len) return "This method does not accept a body";
  db->method = get ? "GET" : del ? "DELETE" : method_is(req, "PUT") ? "PUT" : "PATCH";
  return NULL;
}

static int db_compare(const void *a, const void *b) {
  return femu_slice_cmp(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

static const char db_headers[] = "Content-Type: application/json\r\nX-Firebase-ETag: true\r\n";

/* Discovery has finished. The page connection remains held while the second request replaces the first. */
static void db_continue(femu_server_t *srv, ui_ctx_t *ctx, ui_fwd_t *f, const ui_answer_t *answer) {
  ui_db_t *db = f->db;
  femu_arena_t arena = {0};
  femu_json_val_t root;
  ui_buf_t list = {0};
  const char *error = NULL;
  uint16_t status = 502U;
  if (answer->status != 200U) error = "Cannot discover database instances";
  else if (!femu_arena_init(&arena, 4096U)) goto oom;
  else {
    femu_json_err_t e = femu_json_parse(answer->body, &arena, &root);
    if (e == FEMU_JSON_ERR_OOM) goto oom;
    if (e != FEMU_JSON_OK || root.kind != FEMU_JSON_ARRAY) error = "Invalid instance discovery response";
  }
  if (error) goto done;
  size_t count = root.u.array_val.count, n = 0;
  femu_slice_t *names = femu_arena_calloc(&arena, count + 1U, sizeof(*names));
  if (!names) goto oom;
  bool member = false;
  for (size_t i = 0; i < count; i++) {
    const femu_json_val_t *row = &root.u.array_val.items[i];
    const femu_json_val_t *name = femu_json_object_get(row, femu_slice_from_cstr("name"));
    if (!name || name->kind != FEMU_JSON_STRING || !db_name(name->u.str_val)) {
      error = "Invalid discovered instance";
      goto done;
    }
    if (!db_owned(srv, name->u.str_val, db->project)) continue;
    names[n++] = name->u.str_val;
    if (db->name && femu_slice_eq(name->u.str_val, femu_slice_from_cstr(db->name))) member = true;
  }
  status = 404U;
  if (!db_session(srv, db)) error = "The session/project no longer exists";
  else if (!db->name) {
    qsort(names, n, sizeof(*names), db_compare);
    buf_puts(&list, "{\"instances\":[");
    for (size_t i = 0; i < n; i++) {
      if (i && femu_slice_eq(names[i], names[i - 1])) continue;
      if (i) buf_puts(&list, ",");
      buf_puts(&list, "{\"name\":");
      buf_json_str(&list, names[i]);
      buf_puts(&list, ",\"project\":");
      buf_json_str(&list, femu_slice_from_cstr(db->project));
      buf_puts(&list, "}");
    }
    buf_puts(&list, "]}");
    if (list.oom) goto oom;
    reply_json(srv, f->conn, f->keep_alive, 200U, femu_slice_from_cstr(list.p), true);
  } else if (!member) error = "Unknown database instance for this project";
  else {
    uint16_t port = product_port(srv, FEMU_PRODUCT_DATABASE);
    const char *loopback = ui_loopback(srv->bind_hosts.database);
    ui_fwd_plan_t plan = {UI_FWD_DB, port, port, loopback, loopback,
                          femu_slice_from_cstr(db->method), femu_slice_from_cstr(db->target), {0},
                          db->admin ? k_owner : NULL, db_headers, db->body};
    femu_http1_req_t req = {.keep_alive = f->keep_alive};
    ui_fwd_t *next = NULL;
    (void)fwd_start(srv, ctx, f->conn, &req, &plan, &next);
    if (next) fwd_pump(srv, ctx, next);
  }
  goto done;
oom:
  status = 500U;
  error = "INTERNAL : out of memory";
done:
  if (error) reply_error(srv, f->conn, f->keep_alive, status, error);
  buf_free(&list);
  femu_arena_destroy(&arena);
}

static femu_product_verdict_t front_services(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                             const femu_http1_req_t *req, femu_slice_t rest, bool ps) {
  uint16_t port = product_port(srv, ps ? FEMU_PRODUCT_PUBSUB : FEMU_PRODUCT_DATABASE);
  if (!port) return answered_error(srv, conn, req, 503U, ps ?
      "UNAVAILABLE : Pub/Sub is not running (include pubsub in --only)" : "Realtime Database is not enabled");
  if (req->body.len > FEMU_UI_MAX_JSON_BODY_BYTES) return answered_error(srv, conn, req, 413U, "PAYLOAD_TOO_LARGE");
  ui_db_t *db = calloc(1, sizeof(*db) + req->query_raw.len + 1U + (ps ? 0U : req->body.len));
  if (!db) return answered_error(srv, conn, req, 500U, "INTERNAL : out of memory");
  if (req->query_raw.len) memcpy(db->storage, req->query_raw.ptr, req->query_raw.len);
  if (ps) {
    femu_product_verdict_t v = front_pubsub(srv, ctx, conn, req, rest, port, db->storage);
    free(db);
    return v;
  }
  uint16_t status;
  ui_buf_t target = {0};
  const char *error = db_prepare(srv, req, rest, db, &target, &status);
  db->target = target.p;
  char seed[FEMU_UI_PROJECT_MAX + 32U];
  int len = snprintf(seed, sizeof(seed), "%s-default-rtdb", srv->project_id);
  if (target.oom) {
    status = 500U;
    error = "INTERNAL : out of memory";
  } else if (!error && (len < 0 || (size_t)len >= sizeof(seed) || !db_name(femu_slice_from_cstr(seed)))) {
    status = 500U;
    error = "Invalid configured instance";
  }
  if (error) {
    db_free(db);
    return answered_error(srv, conn, req, status, error);
  }
  uint8_t *body = (uint8_t *)db->storage + req->query_raw.len + 1U;
  if (req->body.len) memcpy(body, req->body.ptr, req->body.len);
  db->body = femu_slice_from_bytes(body, req->body.len);
  char inspect[sizeof(seed) + 40U];
  snprintf(inspect, sizeof(inspect), "/.inspect/databases.json?ns=%s", seed);
  const char *loopback = ui_loopback(srv->bind_hosts.database);
  ui_fwd_plan_t plan = {UI_FWD_DISCOVER, port, port, loopback, loopback,
                        femu_slice_from_cstr("GET"), femu_slice_from_cstr(inspect), {0}, k_owner, db_headers, {0}};
  ui_fwd_t *f = NULL;
  femu_product_verdict_t v = fwd_start(srv, ctx, conn, req, &plan, &f);
  /* As for Pub/Sub, leave the first pump to ui_on_tick. */
  if (f) f->db = db;
  else db_free(db);
  return v;
}

static femu_product_verdict_t route_api(femu_server_t *srv, ui_ctx_t *ctx, femu_conn_ref_t conn,
                                        const femu_http1_req_t *req, femu_slice_t rest) {
  if (starts_with(rest, "database/")) return front_services(srv, ctx, conn, req, slice_after(rest, 9U), false);
  if (starts_with(rest, "pubsub/")) return front_services(srv, ctx, conn, req, slice_after(rest, 7U), true);
  if (starts_with(rest, "remoteconfig/")) {
    if (req->body.len > FEMU_UI_MAX_JSON_BODY_BYTES) return answered_error(srv, conn, req, 413U, "PAYLOAD_TOO_LARGE");
    femu_http1_req_t admin = *req;
    admin.path_raw = slice_after(rest, 12U);
    femu_rc_reply_t reply;
    if (!femu_rc_dispatch(srv, &admin, true, true, &reply))
      return answered_error(srv, conn, req, 404U, "NOT_FOUND : unknown Remote Config route");
    if (reply.project_mismatch) {
      char message[160];
      snprintf(message, sizeof(message), "NOT_FOUND : Remote Config templates belong to the default project (%s)", srv->project_id);
      return answered_error(srv, conn, req, 404U, message);
    }
    femu_http_header_t headers[] = {k_nosniff, k_no_store, {femu_slice_from_cstr("etag"), reply.tag}};
    (void)femu_product_reply(srv, conn, reply.status, reply.reason, k_json_type, headers, reply.tag.len ? 3U : 2U,
                             reply.body, req->keep_alive);
    return FEMU_PRODUCT_REPLIED;
  }
  if (starts_with(rest, "firestore/")) return front_firestore(srv, ctx, conn, req, slice_after(rest, 10U));
  if (starts_with(rest, "auth/")) return front_auth(srv, ctx, conn, req, slice_after(rest, 5U));
  if (starts_with(rest, "storage/")) return front_storage(srv, ctx, conn, req, slice_after(rest, 8U));
  if (femu_slice_eq(rest, femu_slice_from_cstr("functions")) ||
      femu_slice_eq(rest, femu_slice_from_cstr("functions/logs")) ||
      femu_slice_eq(rest, femu_slice_from_cstr("functions/alerts")) || is_function_action(rest)) {
    return front_functions(srv, ctx, conn, req, rest);
  }
  if (femu_slice_eq(rest, femu_slice_from_cstr("hosting"))) {
    if (!method_is(req, "GET")) return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
    return answered_json(srv, conn, req, 200U, srv->hosting ? srv->hosting->ui : "{\"served\":false}", false);
  }
  if (starts_with(rest, "appcheck/")) return front_app_check(srv, ctx, conn, req, slice_after(rest, 9U));
  if (starts_with(rest, "control/")) return front_control(srv, ctx, conn, req, slice_after(rest, 8U));
  return answered_error(srv, conn, req, 404U, "NOT_FOUND");
}

static femu_product_verdict_t ui_on_request(femu_server_t *srv, void *vctx, femu_conn_ref_t conn,
                                            const femu_http1_req_t *req) {
  ui_ctx_t *ctx = (ui_ctx_t *)vctx;
  if (ctx == NULL) return answered_error(srv, conn, req, 500U, "INTERNAL");
  uint16_t status = 0U;
  const char *refusal = femu_ui_guard(femu_slice_from_cstr(srv->control_token), req, &status);
  if (refusal != NULL) return answered_error(srv, conn, req, status, refusal);
  femu_slice_t path = req->path_raw;
  bool get_or_head = method_is(req, "GET") || method_is(req, "HEAD");
  if (femu_slice_eq(path, femu_slice_from_cstr("/")) && get_or_head) {
    static const femu_http_header_t k_location[1] = {UI_HDR("location", "/ui/")};
    (void)femu_product_reply(srv, conn, 302U, "Found", NULL, k_location, 1U, femu_slice_from_bytes(NULL, 0U),
                             req->keep_alive);
    return FEMU_PRODUCT_REPLIED;
  }
  if (femu_slice_eq(path, femu_slice_from_cstr("/ui/api/config"))) {
    if (!method_is(req, "GET")) return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
    return start_config(srv, ctx, conn, req, UI_FWD_CONFIG, NULL);
  }
  if (starts_with(path, "/ui/api/")) return route_api(srv, ctx, conn, req, slice_after(path, 8U));
  if (femu_slice_eq(path, femu_slice_from_cstr("/ui")) || starts_with(path, "/ui/")) {
    if (!get_or_head) return answered_error(srv, conn, req, 405U, "METHOD_NOT_ALLOWED");
    /* A nonce authorizes scripts in this response only: fresh entropy per page, never derived from a credential. */
    char nonce[33];
    if (!draw_nonce(nonce)) return answered_error(srv, conn, req, 500U, "INTERNAL : UI script nonce unavailable");
    size_t index = 0U;
    femu_slice_t rel = slice_after(path, 3U);
    femu_ui_asset_kind_t kind = femu_ui_asset_resolve(rel, femu_ui_bundle_files, femu_ui_bundle_file_count, &index);
    if (kind == FEMU_UI_ASSET_INDEX) return start_config(srv, ctx, conn, req, UI_FWD_INDEX, nonce);
    if (kind == FEMU_UI_ASSET_NOT_FOUND) return answered_error(srv, conn, req, 404U, "NOT_FOUND");
    const femu_ui_bundle_file_t *file = &femu_ui_bundle_files[index];
    femu_slice_t name = femu_slice_from_cstr(file->path);
    reply_static(srv, conn, req->keep_alive, femu_ui_content_type(name), femu_ui_cache_control(kind, name), nonce,
                 method_is(req, "HEAD") ? femu_slice_from_bytes(NULL, 0U) : femu_slice_from_bytes(file->bytes, file->len));
    return FEMU_PRODUCT_REPLIED;
  }
  return answered_error(srv, conn, req, 404U, "NOT_FOUND");
}

/* --- The port's lifecycle --- */

static void *ui_create(femu_server_t *srv) {
  (void)srv;
  return calloc(1U, sizeof(ui_ctx_t));
}

/* The server is going away: its event loop is torn down with it, so the descriptors are only closed. */
static void ui_destroy(void *vctx) {
  ui_ctx_t *ctx = (ui_ctx_t *)vctx;
  if (ctx == NULL) return;
  for (size_t i = 0U; i < FEMU_UI_MAX_FORWARDS; i++) {
    ui_fwd_t *f = &ctx->fwd[i];
    if (!f->active) continue;
    close(f->fd);
    db_free(f->db);
    free(f->out);
    free(f->in);
  }
  free(ctx);
}

static void ui_on_tick(femu_server_t *srv, void *vctx, uint64_t now_ms) {
  ui_ctx_t *ctx = (ui_ctx_t *)vctx;
  if (ctx == NULL) return;
  for (size_t i = 0U; i < FEMU_UI_MAX_FORWARDS; i++) {
    if (ctx->fwd[i].active) fwd_pump(srv, ctx, &ctx->fwd[i]);
  }
  for (size_t i = 0U; i < FEMU_UI_MAX_STREAMS; i++) {
    if (ctx->watch[i].active) watch_tick(srv, &ctx->watch[i], now_ms);
  }
}

static void ui_on_hold_expired(femu_server_t *srv, void *vctx, femu_conn_ref_t conn) {
  ui_ctx_t *ctx = (ui_ctx_t *)vctx;
  for (size_t i = 0U; ctx != NULL && i < FEMU_UI_MAX_FORWARDS; i++) {
    ui_fwd_t *f = &ctx->fwd[i];
    if (!f->active || !conn_eq(f->conn, conn)) continue;
    bool ka = f->keep_alive;
    fwd_release(srv, f);
    reply_error(srv, conn, ka, 504U, "DEADLINE_EXCEEDED : the request did not complete in time");
    return;
  }
}

static void ui_on_close(femu_server_t *srv, void *vctx, femu_conn_ref_t conn, void *conn_user) {
  (void)conn_user;
  ui_ctx_t *ctx = (ui_ctx_t *)vctx;
  if (ctx == NULL) return;
  for (size_t i = 0U; i < FEMU_UI_MAX_FORWARDS; i++) {
    if (ctx->fwd[i].active && conn_eq(ctx->fwd[i].conn, conn)) fwd_release(srv, &ctx->fwd[i]);
  }
  for (size_t i = 0U; i < FEMU_UI_MAX_STREAMS; i++) {
    if (ctx->watch[i].active && conn_eq(ctx->watch[i].conn, conn)) ctx->watch[i].active = false;
  }
}

/* An answer at the bound, its head grown by the headers the front adds, still fits what the server queues. */
_Static_assert((size_t)FEMU_UI_MAX_ANSWER_BYTES + UI_HEAD_ROOM + 4096U <= (size_t)FEMU_MAX_STORAGE_OBJ_BYTES + 262144U,
               "the relay bound must stay under the server's write bound");

const femu_product_ops_t femu_ui_ops = {
    .name = "ui",
    /* The largest body is a Storage upload (the data port's own bound); JSON routes check theirs. */
    .max_body_bytes = (size_t)FEMU_MAX_STORAGE_OBJ_BYTES + 65536U,
    .max_retained_initial_bytes = 64U * 1024U * 1024U,
    .stream_keepalive_capacity = 1024U,
    .hold_ms = UI_HOLD_MS,
    .create = ui_create,
    .destroy = ui_destroy,
    .on_request = ui_on_request,
    .on_hold_expired = ui_on_hold_expired,
    .on_close = ui_on_close,
    .on_tick = ui_on_tick,
};
