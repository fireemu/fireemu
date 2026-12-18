/* The `WebChannel` hub of Firestore's `Listen` and `Write` streams (see `femu_fs_webchannel.h`). Reference:
 * `crates/fireemu-adapter-grpc/src/webchannel.rs`; line numbers below are that file's unless named otherwise. */

#include "femu_fs_webchannel_policy.h"
#include "femu_fs_utf16.h"
#include "femu_fs_scalar.h"

#include <stddef.h>

/* The status-code table's index of `code` (an unknown code reads as UNKNOWN, 2). */
static uint32_t code_index(uint32_t code)
  _ensures(return == (code < 17 ? code : 2))
{
  return code < 17U ? code : 2U;
}

/* `char::is_ascii_whitespace` with the vertical tab: what `trim` drops. */
static bool is_trim_space(uint8_t c)
  _ensures(return == (c == 32 || (c >= 9 && c <= 13)))
{
  return c == 32U || (c >= 9U && c <= 13U);
}

/* The UTF-16 code units of UTF-8 `text` (femu_fs_utf16_units). */
uint64_t femu_wc_utf16_units(_array const uint8_t *text, size_t len)
  _requires(len <= text._length && (_specint)len <= 4611686018427387903)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuFsUtf16.units (reveal val_text) $((_specint)len)))
{
  return femu_fs_utf16_units(text, len);
}

/* The decimal digits of `value` (femu_fs_decimal_digits). */
size_t femu_wc_decimal_digits(uint64_t value)
  _ensures(return >= 1 && return <= 20)
  _ensures((_specint)value < (_specint)_inline_pulse(FemuFsScalar.pow10 (SizeT.v $(return))))
  _ensures(return == 1 || (_specint)_inline_pulse(FemuFsScalar.pow10 (SizeT.v $(return) - 1)) <= (_specint)value)
{
  return femu_fs_decimal_digits(value);
}

/* Only these, and the backchannel delivery policy, are registered for PAL translation. */
#ifndef C2PULSE

#include "femu_fs_webchannel.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "femu_crypto.h"
#include "femu_json.h"
#include "femu_serde_json.h"
#include "femu_rtdb_rest.h"
#include "femu_wire.h"

/* 2644: exactly the 400-character prefix production's page was recorded with; nothing is invented past it. */
const char femu_wc_strict_unknown_session_body[] =
    "<!DOCTYPE html>\n<html lang=en>\n  <meta charset=utf-8>\n  <meta name=viewport content=\"initial-scale=1, "
    "minimum-scale=1, width=device-width\">\n  <title>Error 400 (Bad Request)!!1</title>\n  <style>\n    "
    "*{margin:0;padding:0}html,code{font:15px/22px arial,sans-serif}html{background:#fff;color:#222;padding:15px}"
    "body{margin:7% auto 0;max-width:390px;min-height:180px;padding:30px 0 15px}* > body{background";
const char femu_wc_emulator_unknown_session_body[] = "Error: Unknown SID";

static const char k_text_plain[] = "text/plain; charset=utf-8";
static const char k_text_html[] = "text/html; charset=UTF-8";
static const char k_json[] = "application/json; charset=utf-8";

/* --- The codec --- */

bool femu_wc_channel_path(femu_slice_t path, bool *is_listen) {
  static const char k_listen[] = "/google.firestore.v1.Firestore/Listen/channel";
  static const char k_write[] = "/google.firestore.v1.Firestore/Write/channel";
  if (femu_slice_eq(path, femu_slice_from_cstr(k_listen))) {
    *is_listen = true;
    return true;
  }
  if (femu_slice_eq(path, femu_slice_from_cstr(k_write))) {
    *is_listen = false;
    return true;
  }
  return false;
}

/* 1515: every leading byte is one unit, a four-byte scalar's leading byte one more. */


bool femu_wc_parse_u64(femu_slice_t text, uint64_t *out) {
  size_t i = 0U;
  if (text.len > 0U && text.ptr[0] == (uint8_t)'+') i = 1U;
  if (i >= text.len) return false;
  uint64_t value = 0U;
  for (; i < text.len; i++) {
    uint8_t c = text.ptr[i];
    if (c < (uint8_t)'0' || c > (uint8_t)'9') return false;
    uint64_t digit = (uint64_t)(c - (uint8_t)'0');
    if (value > (UINT64_MAX - digit) / 10U) return false;
    value = value * 10U + digit;
  }
  *out = value;
  return true;
}

/* 1526 `chunk`. */
bool femu_wc_frame(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out) {
  size_t units = (size_t)femu_wc_utf16_units(text.ptr, text.len);
  size_t digits = femu_wc_decimal_digits((uint64_t)units);
  if (text.len > SIZE_MAX - digits - 2U) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, digits + 1U + text.len + 1U);
  if (buf == NULL) return false;
  size_t at = digits;
  size_t v = units;
  do {
    buf[--at] = (uint8_t)('0' + (int)(v % 10U));
    v /= 10U;
  } while (v != 0U);
  buf[digits] = (uint8_t)'\n';
  if (text.len > 0U) memcpy(buf + digits + 1U, text.ptr, text.len);
  *out = femu_slice_from_bytes(buf, digits + 1U + text.len);
  return true;
}

/* The next non-empty `&`-separated pair of `form` from `*at`: its raw key and raw value. */
static bool form_next(femu_slice_t form, size_t *at, femu_slice_t *key, femu_slice_t *value) {
  while (*at < form.len) {
    size_t start = *at;
    size_t end = start;
    while (end < form.len && form.ptr[end] != (uint8_t)'&') end++;
    *at = end < form.len ? end + 1U : end;
    if (end == start) continue;
    size_t eq = start;
    while (eq < end && form.ptr[eq] != (uint8_t)'=') eq++;
    *key = femu_slice_from_bytes(form.ptr + start, eq - start);
    *value = eq < end ? femu_slice_from_bytes(form.ptr + eq + 1U, end - eq - 1U) : femu_slice_from_bytes(NULL, 0U);
    return true;
  }
  return false;
}

static bool form_decode(femu_slice_t raw, femu_arena_t *arena, femu_slice_t *out) {
  if (raw.len == 0U) {
    *out = femu_slice_from_bytes(NULL, 0U);
    return true;
  }
  return femu_rtdb_percent_decode(raw.ptr, raw.len, true, arena, out);
}

/* Whether the raw key decodes to `key`: a key holding more than three raw bytes per decoded byte cannot. */
static bool form_key_is(femu_slice_t raw, femu_slice_t key, femu_arena_t *arena, bool *oom) {
  if (raw.len > 3U * key.len || raw.len < key.len) return false;
  femu_slice_t dk;
  if (!form_decode(raw, arena, &dk)) {
    *oom = true;
    return false;
  }
  return femu_slice_eq(dk, key);
}

bool femu_wc_form_get_checked(femu_slice_t form, const char *key, femu_arena_t *arena, bool *present, femu_slice_t *out) {
  femu_slice_t want = femu_slice_from_cstr(key);
  femu_slice_t k, v, found = femu_slice_from_bytes(NULL, 0U);
  bool have = false, oom = false;
  size_t at = 0U;
  while (form_next(form, &at, &k, &v)) {
    if (form_key_is(k, want, arena, &oom)) {
      found = v;
      have = true;
    }
    if (oom) return false;
  }
  *present = have;
  return !have || form_decode(found, arena, out);
}

bool femu_wc_form_get(femu_slice_t form, const char *key, femu_arena_t *arena, femu_slice_t *out) {
  bool present = false;
  return femu_wc_form_get_checked(form, key, arena, &present, out) && present;
}

/* The parts of a forward-channel form the hub reads: `count`, `ofs`, `headers` and `req<n>___data__` for every `n`
 * a count can name (0..999), raw; the last duplicate wins as in `parse_form`. */
typedef struct {
  bool has_count, has_ofs, has_headers;
  femu_slice_t count, ofs, headers;
  femu_slice_t maps[FEMU_WC_MAX_MAPS_PER_REQUEST];
  bool has_map[FEMU_WC_MAX_MAPS_PER_REQUEST];
} wc_form_t;

/* `req<n>___data__` with `n` written as `format!` writes it (no leading zero); `*n` < 1000. */
static bool map_key_index(femu_slice_t key, size_t *n) {
  static const char k_tail[] = "___data__";
  size_t tail = sizeof(k_tail) - 1U;
  if (key.len < 3U + 1U + tail || memcmp(key.ptr, "req", 3U) != 0 ||
      memcmp(key.ptr + key.len - tail, k_tail, tail) != 0) {
    return false;
  }
  femu_slice_t digits = femu_slice_from_bytes(key.ptr + 3U, key.len - 3U - tail);
  if (digits.len > 3U || (digits.len > 1U && digits.ptr[0] == (uint8_t)'0')) return false;
  size_t value = 0U;
  for (size_t i = 0U; i < digits.len; i++) {
    if (digits.ptr[i] < (uint8_t)'0' || digits.ptr[i] > (uint8_t)'9') return false;
    value = value * 10U + (size_t)(digits.ptr[i] - (uint8_t)'0');
  }
  *n = value;
  return true;
}

static bool form_scan(femu_slice_t form, femu_arena_t *arena, wc_form_t *f) {
  memset(f, 0, sizeof(*f));
  femu_slice_t k, v;
  size_t at = 0U;
  while (form_next(form, &at, &k, &v)) {
    /* The longest key read is `req999___data__` (15 bytes): a longer raw key than 45 bytes is none of them. */
    if (k.len > 45U) continue;
    femu_slice_t dk;
    if (!form_decode(k, arena, &dk)) return false;
    size_t n = 0U;
    if (femu_slice_eq(dk, femu_slice_from_cstr("count"))) {
      f->count = v;
      f->has_count = true;
    } else if (femu_slice_eq(dk, femu_slice_from_cstr("ofs"))) {
      f->ofs = v;
      f->has_ofs = true;
    } else if (femu_slice_eq(dk, femu_slice_from_cstr("headers"))) {
      f->headers = v;
      f->has_headers = true;
    } else if (map_key_index(dk, &n)) {
      f->maps[n] = v;
      f->has_map[n] = true;
    }
  }
  return true;
}

/* A `u64` form field as `.and_then(|c| c.parse().ok()).unwrap_or(0)` reads it. */
static uint64_t form_u64(bool has, femu_slice_t raw, femu_arena_t *arena) {
  femu_slice_t dv;
  uint64_t value = 0U;
  if (!has || !form_decode(raw, arena, &dv) || !femu_wc_parse_u64(dv, &value)) return 0U;
  return value;
}

/* --- Errors --- */

typedef struct {
  uint32_t code;
  const char *message;
} wc_status_t;

static const struct {
  uint16_t http;
  const char *reason;
  const char *name;
} k_codes[17] = {
    {200U, "OK", "OK"},
    {499U, "Client Closed Request", "CANCELLED"},
    {500U, "Internal Server Error", "UNKNOWN"},
    {400U, "Bad Request", "INVALID_ARGUMENT"},
    {504U, "Gateway Timeout", "DEADLINE_EXCEEDED"},
    {404U, "Not Found", "NOT_FOUND"},
    {409U, "Conflict", "ALREADY_EXISTS"},
    {403U, "Forbidden", "PERMISSION_DENIED"},
    {429U, "Too Many Requests", "RESOURCE_EXHAUSTED"},
    {400U, "Bad Request", "FAILED_PRECONDITION"},
    {409U, "Conflict", "ABORTED"},
    {400U, "Bad Request", "OUT_OF_RANGE"},
    {501U, "Not Implemented", "UNIMPLEMENTED"},
    {500U, "Internal Server Error", "INTERNAL"},
    {503U, "Service Unavailable", "UNAVAILABLE"},
    {500U, "Internal Server Error", "DATA_LOSS"},
    {401U, "Unauthorized", "UNAUTHENTICATED"},
};


/* `json` escaping of a message: quote, backslash and control characters. */
static bool append_json_string(char *buf, size_t cap, size_t *at, const char *s) {
  for (const uint8_t *p = (const uint8_t *)s; *p != 0U; p++) {
    char tmp[8];
    int n;
    if (*p == (uint8_t)'"' || *p == (uint8_t)'\\') {
      n = snprintf(tmp, sizeof(tmp), "\\%c", (char)*p);
    } else if (*p < 0x20U) {
      n = snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned)*p);
    } else {
      tmp[0] = (char)*p;
      n = 1;
    }
    if (n < 0 || *at + (size_t)n >= cap) return false;
    memcpy(buf + *at, tmp, (size_t)n);
    *at += (size_t)n;
  }
  return true;
}

/* The Google error envelope (`error_response`, `google_rpc`): `{"error":{"code":..,"message":..,"status":..}}`. */
static bool error_envelope(wc_status_t st, femu_arena_t *arena, femu_slice_t *out) {
  uint32_t i = code_index(st.code);
  size_t cap = strlen(st.message) * 6U + 96U;
  char *buf = (char *)femu_arena_alloc(arena, cap);
  if (buf == NULL) return false;
  int n = snprintf(buf, cap, "{\"error\":{\"code\":%u,\"message\":\"", (unsigned)k_codes[i].http);
  if (n < 0) return false;
  size_t at = (size_t)n;
  if (!append_json_string(buf, cap, &at, st.message)) return false;
  n = snprintf(buf + at, cap - at, "\",\"status\":\"%s\"}}", k_codes[i].name);
  if (n < 0 || at + (size_t)n >= cap) return false;
  *out = femu_slice_from_bytes((const uint8_t *)buf, at + (size_t)n);
  return true;
}

/* --- Sessions --- */

typedef struct {
  uint64_t aid;
  uint8_t *text; /* `[<aid>,<payload>]` */
  size_t len;
} wc_array_t;

typedef struct {
  uint64_t id;
  uint8_t *raw; /* the decoded map */
  size_t len;
} wc_map_t;

struct femu_wc_session {
  bool used;
  bool terminated;
  femu_wc_kind_t kind;
  char sid[33];
  size_t sid_len;
  uint8_t origin[FEMU_WC_MAX_ORIGIN_BYTES];
  size_t origin_len;
  char *project;
  size_t project_len;
  char *authorization;
  size_t authorization_len;
  uint64_t last_seen_ms;
  /* The stream: open until it ended (`stream_end`); its state belongs to the stream ops. */
  bool stream_open;
  bool stream_ended;
  uint64_t ended_at_ms;
  uint64_t terminal_aid;
  void *stream_state;
  /* Outbound arrays not yet acknowledged, in id order (contiguous). */
  wc_array_t *out;
  size_t out_count, out_cap;
  size_t retained_bytes;
  uint64_t next_aid, committed_aid, acknowledged_aid;
  /* Forward-channel maps: the next expected id and the buffer of later ones, in id order. */
  uint64_t next_map;
  wc_map_t *maps;
  size_t map_count, map_cap;
  /* The held back channel (`backchannel_owner`): its connection and what it waits for. */
  uint64_t generation;
  bool held;
  bool streaming;
  void *held_conn;
  uint64_t held_conn_gen;
  bool held_keep_alive;
  uint64_t held_cursor;
  uint64_t held_deadline_ms;
};

struct femu_wc_hub {
  bool strict;
  femu_wc_send_fn send;
  void *send_ctx;
  femu_wc_random_fn random;
  void *random_ctx;
  bool has_streams;
  femu_wc_stream_ops_t streams;
  femu_wc_access_fn access;
  void *access_ctx;
  size_t map_byte_limit;
  size_t process_retained;
  femu_wc_session_t *sessions; /* FEMU_WC_MAX_SESSIONS slots */
  size_t count;
};

static bool os_random(void *ctx, uint8_t *out, size_t len) {
  (void)ctx;
  return femu_crypto_random_bytes(out, len);
}

femu_wc_hub_t *femu_wc_hub_create(bool strict, femu_wc_send_fn send, void *send_ctx, femu_wc_random_fn random,
                                  void *random_ctx, const femu_wc_stream_ops_t *streams) {
  femu_wc_hub_t *hub = (femu_wc_hub_t *)calloc(1U, sizeof(*hub));
  if (hub == NULL) return NULL;
  hub->sessions = (femu_wc_session_t *)calloc(FEMU_WC_MAX_SESSIONS, sizeof(femu_wc_session_t));
  if (hub->sessions == NULL) {
    free(hub);
    return NULL;
  }
  hub->strict = strict;
  hub->send = send;
  hub->send_ctx = send_ctx;
  hub->random = random != NULL ? random : os_random;
  hub->random_ctx = random_ctx;
  if (streams != NULL) {
    hub->streams = *streams;
    hub->has_streams = true;
  }
  hub->map_byte_limit = FEMU_WC_MAX_BUFFERED_MAP_BYTES;
  return hub;
}

void femu_wc_set_access_hook(femu_wc_hub_t *hub, femu_wc_access_fn hook, void *ctx) {
  hub->access = hook;
  hub->access_ctx = ctx;
}

void femu_wc_visit_sessions(femu_wc_hub_t *hub, femu_wc_kind_t kind, femu_wc_visit_fn visit, void *ctx) {
  for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS; i++) {
    femu_wc_session_t *s = &hub->sessions[i];
    if (s->used && !s->terminated && s->kind == kind) visit(ctx, hub, s);
  }
}

void femu_wc_hub_set_map_byte_limit(femu_wc_hub_t *hub, size_t limit) { hub->map_byte_limit = limit; }

size_t femu_wc_max_form_bytes(const femu_wc_hub_t *hub) {
  return hub->strict ? FEMU_WC_MAX_FORM_BYTES_STRICT : FEMU_WC_MAX_FORM_BYTES_EMULATOR;
}

size_t femu_wc_session_count(const femu_wc_hub_t *hub) { return hub->count; }

femu_wc_kind_t femu_wc_session_kind(const femu_wc_session_t *s) { return s->kind; }
femu_slice_t femu_wc_session_project(const femu_wc_session_t *s) {
  return femu_slice_from_bytes((const uint8_t *)s->project, s->project_len);
}
femu_slice_t femu_wc_session_authorization(const femu_wc_session_t *s) {
  return femu_slice_from_bytes((const uint8_t *)s->authorization, s->authorization_len);
}
void *femu_wc_session_stream_state(const femu_wc_session_t *s) { return s->stream_state; }
void femu_wc_session_set_stream_state(femu_wc_session_t *s, void *state) { s->stream_state = state; }

static void clear_outbound(femu_wc_hub_t *hub, femu_wc_session_t *s) {
  for (size_t i = 0U; i < s->out_count; i++) free(s->out[i].text);
  hub->process_retained -= s->retained_bytes;
  s->out_count = 0U;
  s->retained_bytes = 0U;
}

static void clear_maps(femu_wc_session_t *s) {
  for (size_t i = 0U; i < s->map_count; i++) free(s->maps[i].raw);
  s->map_count = 0U;
}

/* The stream stops reading (`inbound.take()`): its state is released once. */
static void close_stream(femu_wc_hub_t *hub, femu_wc_session_t *s) {
  if (!s->stream_open) return;
  s->stream_open = false;
  if (hub->has_streams && hub->streams.closed != NULL) hub->streams.closed(hub->streams.ctx, s);
  s->stream_state = NULL;
}

static void send_held(femu_wc_hub_t *hub, femu_wc_session_t *s, const femu_wc_reply_t *reply) {
  if (!s->held) return;
  femu_wc_reply_t part = *reply;
  part.streaming = s->streaming;
  s->held = part.action == FEMU_WC_REPLY_HOLD;
  if (hub->send != NULL) {
    hub->send(hub->send_ctx, s->held_conn, s->held_conn_gen,
              femu_slice_from_bytes(s->origin, s->origin_len), s->held_keep_alive, &part);
  }
  if (!s->held) s->held_conn = NULL;
}

static femu_wc_reply_t text_reply(uint16_t status, const char *reason, const char *body) {
  femu_wc_reply_t r;
  memset(&r, 0, sizeof(r));
  r.action = FEMU_WC_REPLY_FULL;
  r.status = status;
  r.reason = reason;
  r.content_type = k_text_plain;
  r.body = femu_slice_from_cstr(body);
  return r;
}

/* `Session::terminate`: the transport is gone; a held back channel ends (empty), the stream stops. */
static void terminate_session(femu_wc_hub_t *hub, femu_wc_session_t *s) {
  s->terminated = true;
  s->generation++;
  femu_wc_reply_t empty = text_reply(200U, "OK", "");
  send_held(hub, s, &empty);
  close_stream(hub, s);
  clear_outbound(hub, s);
  clear_maps(s);
}

static void free_session(femu_wc_hub_t *hub, femu_wc_session_t *s) {
  if (!s->used) return;
  terminate_session(hub, s);
  free(s->out);
  free(s->maps);
  free(s->project);
  free(s->authorization);
  memset(s, 0, sizeof(*s));
  hub->count--;
}

void femu_wc_hub_destroy(femu_wc_hub_t *hub) {
  if (hub == NULL) return;
  hub->send = NULL; /* held connections close with the server */
  for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS; i++) free_session(hub, &hub->sessions[i]);
  free(hub->sessions);
  free(hub);
}

static bool origin_eq(const femu_wc_session_t *s, femu_slice_t origin) {
  return origin.len == s->origin_len && (origin.len == 0U || memcmp(origin.ptr, s->origin, origin.len) == 0);
}

/* 1671 `Hub::session`: a live session of this kind opened from this origin; touched. */
static femu_wc_session_t *find_session(femu_wc_hub_t *hub, femu_slice_t sid, femu_wc_kind_t kind, femu_slice_t origin,
                                       uint64_t now_ms) {
  if (sid.len == 0U || sid.len > 32U) return NULL;
  for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS; i++) {
    femu_wc_session_t *s = &hub->sessions[i];
    if (!s->used || s->terminated || s->sid_len != sid.len) continue;
    if (!femu_ct_slice_eq(femu_slice_from_bytes((const uint8_t *)s->sid, s->sid_len), sid)) continue;
    if (s->kind != kind || !origin_eq(s, origin)) return NULL;
    s->last_seen_ms = now_ms;
    return s;
  }
  return NULL;
}

static femu_wc_reply_t unknown_session(const femu_wc_hub_t *hub) {
  if (hub->strict) {
    femu_wc_reply_t r = text_reply(400U, "Bad Request", femu_wc_strict_unknown_session_body);
    r.content_type = k_text_html;
    return r;
  }
  return text_reply(400U, "Bad Request", femu_wc_emulator_unknown_session_body);
}

/* 2661 `error_chunk`. */
static femu_wc_reply_t error_chunk(wc_status_t st, femu_arena_t *arena) {
  femu_wc_reply_t r;
  memset(&r, 0, sizeof(r));
  uint32_t i = code_index(st.code);
  r.action = FEMU_WC_REPLY_FULL;
  r.status = k_codes[i].http;
  r.reason = k_codes[i].reason;
  r.content_type = k_json;
  if (!error_envelope(st, arena, &r.body)) return text_reply(500U, "Internal Server Error", "out of memory");
  return r;
}

/* --- Outbound arrays --- */

/* `[<aid>,<payload>]` (955 `push`): refused once the stream ended or past a bound (the array's bytes, the session's
 * and the hub's unacknowledged bytes, the session's array count). */
static bool push_array(femu_wc_hub_t *hub, femu_wc_session_t *s, femu_slice_t payload) {
  if (s->stream_ended || s->terminated || s->next_aid == UINT64_MAX) return false;
  uint64_t aid = s->next_aid + 1U;
  size_t digits = femu_wc_decimal_digits(aid);
  size_t len = 1U + digits + 1U + payload.len + 1U;
  if (len > FEMU_WC_MAX_OUTBOUND_ARRAY_BYTES || s->retained_bytes + len > FEMU_WC_MAX_UNACKNOWLEDGED_BYTES ||
      s->out_count >= FEMU_WC_MAX_QUEUED_ARRAYS ||
      hub->process_retained + len > FEMU_WC_MAX_PROCESS_UNACKNOWLEDGED_BYTES) {
    return false;
  }
  if (s->out_count == s->out_cap) {
    size_t cap = s->out_cap == 0U ? 8U : s->out_cap * 2U;
    wc_array_t *grown = (wc_array_t *)realloc(s->out, cap * sizeof(*grown));
    if (grown == NULL) return false;
    s->out = grown;
    s->out_cap = cap;
  }
  uint8_t *text = (uint8_t *)malloc(len);
  if (text == NULL) return false;
  int n = snprintf((char *)text, digits + 3U, "[%llu,", (unsigned long long)aid);
  if (n < 0 || (size_t)n != digits + 2U) {
    free(text);
    return false;
  }
  if (payload.len > 0U) memcpy(text + digits + 2U, payload.ptr, payload.len);
  text[len - 1U] = (uint8_t)']';
  s->out[s->out_count].aid = aid;
  s->out[s->out_count].text = text;
  s->out[s->out_count].len = len;
  s->out_count++;
  s->retained_bytes += len;
  hub->process_retained += len;
  s->next_aid = aid;
  return true;
}

/* The arrays after `cursor` that fit one batch (1205 `pending_batch_plan_after`): the index of the first and the count. */
static bool pending_batch(const femu_wc_session_t *s, uint64_t cursor, size_t *first, size_t *count, size_t *units) {
  size_t i = 0U;
  while (i < s->out_count && s->out[i].aid <= cursor) i++;
  size_t body_bytes = 2U, body_units = 2U, n = 0U;
  for (size_t j = i; j < s->out_count; j++) {
    size_t sep = n != 0U ? 1U : 0U;
    size_t cand_bytes = body_bytes + sep + s->out[j].len;
    size_t cand_units = body_units + sep + (size_t)femu_wc_utf16_units(s->out[j].text, s->out[j].len);
    if (cand_bytes + femu_wc_decimal_digits((uint64_t)cand_units) + 1U > FEMU_WC_MAX_BACKCHANNEL_BATCH_BYTES) break;
    body_bytes = cand_bytes;
    body_units = cand_units;
    n++;
  }
  if (n == 0U) return false;
  *first = i;
  *count = n;
  *units = body_units;
  return true;
}

/* Frames the batch and commits it (2185 `commit_backchannel_chunk`). */
static bool batch_reply(femu_wc_session_t *s, size_t first, size_t count, femu_arena_t *arena, femu_wc_reply_t *r) {
  size_t body = 2U;
  for (size_t j = first; j < first + count; j++) body += s->out[j].len + (j > first ? 1U : 0U);
  uint8_t *text = (uint8_t *)femu_arena_alloc(arena, body);
  if (text == NULL) return false;
  size_t at = 0U;
  text[at++] = (uint8_t)'[';
  for (size_t j = first; j < first + count; j++) {
    if (j > first) text[at++] = (uint8_t)',';
    memcpy(text + at, s->out[j].text, s->out[j].len);
    at += s->out[j].len;
  }
  text[at++] = (uint8_t)']';
  *r = text_reply(200U, "OK", "");
  if (!femu_wc_frame(femu_slice_from_bytes(text, at), arena, &r->body)) return false;
  uint64_t last = s->out[first + count - 1U].aid;
  if (last > s->committed_aid) s->committed_aid = last;
  return true;
}

static bool noop_reply(uint64_t cursor, femu_arena_t *arena, femu_wc_reply_t *r) {
  char text[64];
  int n = snprintf(text, sizeof(text), "[[%llu,[\"noop\"]]]", (unsigned long long)cursor);
  if (n < 0 || (size_t)n >= sizeof(text)) return false;
  *r = text_reply(200U, "OK", "");
  return femu_wc_frame(femu_slice_from_bytes((const uint8_t *)text, (size_t)n), arena, &r->body);
}

/* 1122 `acknowledge`. The terminal array acknowledged ends the session. */
static bool acknowledge(femu_wc_hub_t *hub, femu_wc_session_t *s, uint64_t aid, wc_status_t *err) {
  if (aid > s->committed_aid) {
    err->code = FEMU_GRPC_INVALID_ARGUMENT;
    err->message = "AID acknowledges an array that was not committed";
    return false;
  }
  size_t drop = 0U;
  while (drop < s->out_count && s->out[drop].aid <= aid) {
    free(s->out[drop].text);
    s->retained_bytes -= s->out[drop].len;
    hub->process_retained -= s->out[drop].len;
    drop++;
  }
  if (drop > 0U) {
    memmove(s->out, s->out + drop, (s->out_count - drop) * sizeof(*s->out));
    s->out_count -= drop;
  }
  if (aid > s->acknowledged_aid) s->acknowledged_aid = aid;
  if (s->stream_ended && s->acknowledged_aid >= s->terminal_aid) terminate_session(hub, s);
  return true;
}

/* Commit each batch before sending it. Only the client can acknowledge it. */
static void serve_held(femu_wc_hub_t *hub, femu_wc_session_t *s) {
  if (!s->held) return;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return;
  femu_wc_reply_t r;
  size_t first = 0U, count = 0U, units = 0U;
  while (s->held && pending_batch(s, s->held_cursor, &first, &count, &units) && batch_reply(s, first, count, &arena, &r)) {
    s->held_cursor = s->out[first + count - 1U].aid;
    if (femu_wc_continue(s->streaming, s->stream_ended, s->acknowledged_aid, s->terminal_aid)) {
      r.action = FEMU_WC_REPLY_HOLD;
      s->held_deadline_ms = s->last_seen_ms + FEMU_WC_KEEPALIVE_MS;
    }
    send_held(hub, s, &r);
  }
  femu_arena_destroy(&arena);
}

/* The stream ended (1353 `end_stream`): its last array stays for delivery until acknowledged or expired. When the
 * client already acknowledged everything, the session ends now; a held back channel is answered with a no-op first
 * (the reference wakes it and its loop does the same). */
static void end_stream(femu_wc_hub_t *hub, femu_wc_session_t *s, uint64_t now_ms) {
  if (!s->stream_ended) {
    s->stream_ended = true;
    s->ended_at_ms = now_ms;
    s->terminal_aid = s->next_aid;
  }
  close_stream(hub, s);
  clear_maps(s);
  if (s->acknowledged_aid < s->terminal_aid) return;
  femu_arena_t arena;
  femu_wc_reply_t r;
  if (s->held && femu_arena_init(&arena, 256U)) {
    if (noop_reply(s->held_cursor, &arena, &r)) send_held(hub, s, &r);
    femu_arena_destroy(&arena);
  }
  terminate_session(hub, s);
}

bool femu_wc_session_push(femu_wc_hub_t *hub, femu_wc_session_t *s, femu_slice_t payload, uint64_t now_ms) {
  if (!push_array(hub, s, payload)) {
    /* The pump stops at an overflow and the stream ends. */
    end_stream(hub, s, now_ms);
    return false;
  }
  s->last_seen_ms = now_ms;
  serve_held(hub, s);
  return true;
}

void femu_wc_session_fail(femu_wc_hub_t *hub, femu_wc_session_t *s, uint32_t grpc_code, const char *message,
                          uint64_t now_ms) {
  femu_arena_t arena;
  if (femu_arena_init(&arena, 256U)) {
    femu_slice_t env;
    wc_status_t st = {grpc_code, message};
    if (error_envelope(st, &arena, &env)) {
      uint8_t *payload = (uint8_t *)femu_arena_alloc(&arena, env.len + 2U);
      if (payload != NULL) {
        payload[0] = (uint8_t)'[';
        memcpy(payload + 1U, env.ptr, env.len);
        payload[env.len + 1U] = (uint8_t)']';
        (void)push_array(hub, s, femu_slice_from_bytes(payload, env.len + 2U));
      }
    }
    femu_arena_destroy(&arena);
  }
  end_stream(hub, s, now_ms);
  serve_held(hub, s);
}

void femu_wc_session_refuse(femu_wc_hub_t *hub, femu_wc_session_t *s, uint32_t code, const char *message,
                            uint64_t now_ms) {
  if (s->terminated) return;
  clear_outbound(hub, s);
  s->next_aid = s->committed_aid;
  s->stream_ended = false;
  femu_wc_session_fail(hub, s, code, message, now_ms);
}

/* --- Forward-channel maps (2410-2552) --- */

static bool map_buffered(const femu_wc_session_t *s, uint64_t id) {
  for (size_t i = 0U; i < s->map_count; i++) {
    if (s->maps[i].id == id) return true;
  }
  return false;
}

static bool map_insert(femu_wc_session_t *s, uint64_t id, uint8_t *raw, size_t len) {
  if (s->map_count == s->map_cap) {
    size_t cap = s->map_cap == 0U ? 8U : s->map_cap * 2U;
    wc_map_t *grown = (wc_map_t *)realloc(s->maps, cap * sizeof(*grown));
    if (grown == NULL) return false;
    s->maps = grown;
    s->map_cap = cap;
  }
  size_t at = s->map_count;
  while (at > 0U && s->maps[at - 1U].id > id) at--;
  memmove(s->maps + at + 1U, s->maps + at, (s->map_count - at) * sizeof(*s->maps));
  s->maps[at].id = id;
  s->maps[at].raw = raw;
  s->maps[at].len = len;
  s->map_count++;
  return true;
}

static void map_remove_id(femu_wc_session_t *s, uint64_t id) {
  for (size_t i = 0U; i < s->map_count; i++) {
    if (s->maps[i].id == id) {
      free(s->maps[i].raw);
      memmove(s->maps + i, s->maps + i + 1U, (s->map_count - i - 1U) * sizeof(*s->maps));
      s->map_count--;
      return;
    }
  }
}

/* A stream with no implementation behind it ends at its first map. */
static bool deliver_one(femu_wc_hub_t *hub, femu_wc_session_t *s, femu_slice_t json, uint64_t now_ms) {
  uint32_t code = FEMU_GRPC_UNIMPLEMENTED;
  const char *message = "WebChannel streams are not available in this build";
  bool ok = false;
  if (hub->has_streams && hub->streams.deliver != NULL) {
    ok = hub->streams.deliver(hub->streams.ctx, hub, s, json, now_ms, &code, &message);
  }
  if (!ok && !s->stream_ended) femu_wc_session_fail(hub, s, code, message, now_ms);
  return ok;
}

/* Delivers the contiguous prefix of the buffer; `false` with `*err` when a map is not JSON (it stays buffered). */
static bool drain_maps(femu_wc_hub_t *hub, femu_wc_session_t *s, uint64_t now_ms, femu_arena_t *reply_arena, wc_status_t *err) {
  while (s->map_count > 0U && s->maps[0].id == s->next_map) {
    if (!s->stream_open || s->stream_ended) {
      clear_maps(s);
      return true;
    }
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 4096U)) {
      err->code = FEMU_GRPC_RESOURCE_EXHAUSTED;
      err->message = "out of memory";
      return false;
    }
    femu_json_val_t root;
    femu_json_parse_opts_t opts = {128U, false};
    femu_json_err_t je = femu_json_parse_ex(femu_slice_from_bytes(s->maps[0].raw, s->maps[0].len), &arena, opts, &root,
                                            NULL);
    femu_arena_destroy(&arena);
    if (je != FEMU_JSON_OK) {
      err->code = FEMU_GRPC_INVALID_ARGUMENT;
      err->message = "invalid message JSON";
      femu_serde_diag_t diag;
      if (!femu_serde_json_validate(femu_slice_from_bytes(s->maps[0].raw, s->maps[0].len), &diag)) {
        static const char prefix[] = "invalid message JSON: ";
        char *text = femu_arena_alloc(reply_arena, sizeof(prefix) + FEMU_SERDE_MESSAGE_SIZE);
        if (text == NULL) {
          err->code = FEMU_GRPC_RESOURCE_EXHAUSTED;
          err->message = "out of memory";
          return false;
        }
        memcpy(text, prefix, sizeof(prefix) - 1U);
        femu_json_render_serde(&diag, text + sizeof(prefix) - 1U, FEMU_SERDE_MESSAGE_SIZE);
        err->message = text;
      }
      return false;
    }
    uint8_t *raw = s->maps[0].raw;
    size_t len = s->maps[0].len;
    memmove(s->maps, s->maps + 1U, (s->map_count - 1U) * sizeof(*s->maps));
    s->map_count--;
    s->next_map++;
    (void)deliver_one(hub, s, femu_slice_from_bytes(raw, len), now_ms);
    free(raw);
  }
  return true;
}

/* 2450 `session_deliver_with_limit`. */
static bool deliver_form(femu_wc_hub_t *hub, femu_wc_session_t *s, const wc_form_t *f, femu_arena_t *arena,
                         uint64_t now_ms, wc_status_t *err) {
  uint64_t count = form_u64(f->has_count, f->count, arena);
  uint64_t ofs = form_u64(f->has_ofs, f->ofs, arena);
  if (count > FEMU_WC_MAX_MAPS_PER_REQUEST) {
    err->code = FEMU_GRPC_INVALID_ARGUMENT;
    err->message = "too many maps in one request";
    return false;
  }
  uint64_t ids[FEMU_WC_MAX_MAPS_PER_REQUEST];
  size_t idx[FEMU_WC_MAX_MAPS_PER_REQUEST];
  size_t incoming = 0U;
  for (uint64_t n = 0U; n < count; n++) {
    uint64_t id = ofs > UINT64_MAX - n ? UINT64_MAX : ofs + n;
    if (!f->has_map[n]) continue;
    bool dup = id < s->next_map || map_buffered(s, id);
    for (size_t j = 0U; !dup && j < incoming; j++) dup = ids[j] == id;
    if (dup) continue;
    if (id - s->next_map > FEMU_WC_MAX_MAPS_PER_REQUEST) {
      err->code = FEMU_GRPC_INVALID_ARGUMENT;
      err->message = "forward channel map id too far ahead";
      return false;
    }
    ids[incoming] = id;
    idx[incoming] = (size_t)n;
    incoming++;
  }
  /* Decode the incoming maps (their decoded length is what is buffered). */
  femu_slice_t decoded[FEMU_WC_MAX_MAPS_PER_REQUEST];
  for (size_t j = 0U; j < incoming; j++) {
    if (!form_decode(f->maps[idx[j]], arena, &decoded[j])) {
      err->code = FEMU_GRPC_RESOURCE_EXHAUSTED;
      err->message = "out of memory";
      return false;
    }
  }
  /* 2410 `admit_buffered_maps`: the bytes left at or after the first gap once the prefix drains. */
  uint64_t gap = s->next_map;
  for (;;) {
    bool present = map_buffered(s, gap);
    for (size_t j = 0U; !present && j < incoming; j++) present = ids[j] == gap;
    if (!present) break;
    gap++;
  }
  size_t left = 0U;
  for (size_t i = 0U; i < s->map_count; i++) {
    if (s->maps[i].id >= gap) left += s->maps[i].len;
  }
  for (size_t j = 0U; j < incoming; j++) {
    if (ids[j] >= gap) left += decoded[j].len;
  }
  if (left > hub->map_byte_limit) {
    err->code = FEMU_GRPC_INVALID_ARGUMENT;
    err->message = "forward channel buffers too many out-of-order map bytes";
    return false;
  }
  for (size_t j = 0U; j < incoming; j++) {
    uint8_t *copy = (uint8_t *)malloc(decoded[j].len + 1U);
    if (copy == NULL || !map_insert(s, ids[j], copy, decoded[j].len)) {
      free(copy);
      err->code = FEMU_GRPC_RESOURCE_EXHAUSTED;
      err->message = "out of memory";
      return false;
    }
    if (decoded[j].len > 0U) memcpy(copy, decoded[j].ptr, decoded[j].len);
  }
  if (!drain_maps(hub, s, now_ms, arena, err)) {
    size_t retained = 0U;
    for (size_t i = 0U; i < s->map_count; i++) retained += s->maps[i].len;
    if (retained > hub->map_byte_limit) {
      for (size_t j = 0U; j < incoming; j++) map_remove_id(s, ids[j]);
      err->code = FEMU_GRPC_INVALID_ARGUMENT;
      err->message = "forward channel buffers too many out-of-order map bytes";
    }
    return false;
  }
  return true;
}

/* --- Requests --- */

static bool query_get(const femu_wc_request_t *req, const char *key, femu_arena_t *arena, femu_slice_t *out) {
  return femu_wc_form_get(req->query, key, arena, out);
}

/* The `SID` parameter, filtered as `.filter(|s| !s.is_empty() && s != "null")`. */
static bool request_sid(const femu_wc_request_t *req, femu_arena_t *arena, femu_slice_t *sid) {
  return query_get(req, "SID", arena, sid) && sid->len > 0U && !femu_slice_eq(*sid, femu_slice_from_cstr("null"));
}

/* Rust's `str::trim` on ASCII: space, tab, LF, VT, FF, CR. */

static femu_slice_t trim(femu_slice_t s) {
  size_t a = 0U, b = s.len;
  while (a < b && is_trim_space(s.ptr[a])) a++;
  while (b > a && is_trim_space(s.ptr[b - 1U])) b--;
  return femu_slice_from_bytes(s.ptr + a, b - a);
}

/* 1560 `parse_header_block`: lines split at `\r\n`, each cut at its first `:`, name and value trimmed; the value of
 * the last `authorization` line (the name compared without case), as 1581 `init_header` reads it. */
static bool header_block_authorization(femu_slice_t block, femu_slice_t *out) {
  bool found = false;
  size_t start = 0U;
  while (start <= block.len) {
    size_t end = start;
    while (end < block.len && !(block.ptr[end] == '\r' && end + 1U < block.len && block.ptr[end + 1U] == '\n')) end++;
    size_t colon = start;
    while (colon < end && block.ptr[colon] != ':') colon++;
    if (colon < end) {
      femu_slice_t name = trim(femu_slice_from_bytes(block.ptr + start, colon - start));
      if (name.len == 13U && strncasecmp((const char *)name.ptr, "authorization", 13U) == 0) {
        *out = trim(femu_slice_from_bytes(block.ptr + colon + 1U, end - colon - 1U));
        found = true;
      }
    }
    start = end + 2U;
  }
  return found;
}

/* `project_of_resource`: `projects/<p>/...` names `<p>`; anything else names nothing. */
static femu_slice_t project_of(femu_slice_t database) {
  static const char k_prefix[] = "projects/";
  size_t n = sizeof(k_prefix) - 1U;
  if (database.len < n || memcmp(database.ptr, k_prefix, n) != 0) return femu_slice_from_bytes(NULL, 0U);
  size_t end = n;
  while (end < database.len && database.ptr[end] != '/') end++;
  return femu_slice_from_bytes(database.ptr + n, end - n);
}

static char *dup_bytes(femu_slice_t s) {
  char *copy = (char *)malloc(s.len + 1U);
  if (copy == NULL) return NULL;
  if (s.len > 0U) memcpy(copy, s.ptr, s.len);
  copy[s.len] = '\0';
  return copy;
}

/* 638 `random_sid` (32 hexadecimal digits of 128 bits) and, for a strict `Listen`, production's width: the 128 bits
 * in unpadded base64url (22 characters). */
static bool draw_sid(femu_wc_hub_t *hub, bool base64, char out[33], size_t *len) {
  uint8_t raw[16];
  if (!hub->random(hub->random_ctx, raw, sizeof(raw))) return false;
  static const char k_hex[] = "0123456789abcdef";
  static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  if (!base64) {
    for (size_t i = 0U; i < 16U; i++) {
      out[2U * i] = k_hex[raw[i] >> 4];
      out[2U * i + 1U] = k_hex[raw[i] & 0xFU];
    }
    *len = 32U;
  } else {
    /* Five whole groups of three bytes make 20 characters; the 16th byte makes the last two. */
    size_t n = 0U;
    for (size_t i = 0U; i < 15U; i += 3U) {
      uint32_t w = ((uint32_t)raw[i] << 16) | ((uint32_t)raw[i + 1U] << 8) | (uint32_t)raw[i + 2U];
      out[n++] = k_b64[(w >> 18) & 63U];
      out[n++] = k_b64[(w >> 12) & 63U];
      out[n++] = k_b64[(w >> 6) & 63U];
      out[n++] = k_b64[w & 63U];
    }
    out[n++] = k_b64[raw[15] >> 2];
    out[n++] = k_b64[(raw[15] & 3U) << 4];
    *len = n;
  }
  out[*len] = '\0';
  /* A collision with a live SID (never with 128 random bits) is refused rather than shared. */
  for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS; i++) {
    const femu_wc_session_t *s = &hub->sessions[i];
    if (s->used && s->sid_len == *len && memcmp(s->sid, out, *len) == 0) return false;
  }
  return true;
}

static void handshake(femu_wc_hub_t *hub, const femu_wc_request_t *req, uint64_t now_ms, femu_arena_t *arena,
                      femu_wc_reply_t *reply) {
  wc_form_t *f = (wc_form_t *)femu_arena_alloc(arena, sizeof(*f));
  if (f == NULL || !form_scan(req->body, arena, f)) {
    *reply = text_reply(500U, "Internal Server Error", "out of memory");
    return;
  }
  /* 1948: init headers travel in the body (`headers=`) and the query (`$httpHeaders`), read in that order, the last
   * `authorization` winning; the HTTP header is the fallback. */
  femu_slice_t authorization = req->authorization;
  femu_slice_t block;
  if (f->has_headers && form_decode(f->headers, arena, &block)) (void)header_block_authorization(block, &authorization);
  if (query_get(req, "$httpHeaders", arena, &block)) (void)header_block_authorization(block, &authorization);
  if (req->origin.len > FEMU_WC_MAX_ORIGIN_BYTES || authorization.len > FEMU_WC_MAX_AUTHORIZATION_BYTES) {
    *reply = text_reply(400U, "Bad Request", "channel request headers too large");
    return;
  }
  femu_slice_t database = femu_slice_from_bytes(NULL, 0U);
  (void)query_get(req, "database", arena, &database);
  femu_slice_t project = project_of(database);

  bool base64 = hub->strict && req->kind == FEMU_WC_LISTEN;
  char sid[33];
  size_t sid_len = 0U;
  if (!draw_sid(hub, base64, sid, &sid_len)) {
    *reply = text_reply(500U, "Internal Server Error", "a WebChannel session id cannot be drawn");
    return;
  }
  if (hub->count >= FEMU_WC_MAX_SESSIONS) {
    *reply = text_reply(503U, "Service Unavailable", "too many channel sessions");
    return;
  }
  femu_wc_session_t *s = NULL;
  for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS && s == NULL; i++) {
    if (!hub->sessions[i].used) s = &hub->sessions[i];
  }
  if (s == NULL) {
    *reply = text_reply(503U, "Service Unavailable", "too many channel sessions");
    return;
  }
  memset(s, 0, sizeof(*s));
  s->project = dup_bytes(project);
  s->authorization = dup_bytes(authorization);
  if (s->project == NULL || s->authorization == NULL) {
    free(s->project);
    free(s->authorization);
    memset(s, 0, sizeof(*s));
    *reply = text_reply(500U, "Internal Server Error", "out of memory");
    return;
  }
  s->used = true;
  hub->count++;
  s->kind = req->kind;
  memcpy(s->sid, sid, sid_len + 1U);
  s->sid_len = sid_len;
  if (req->origin.len > 0U) memcpy(s->origin, req->origin.ptr, req->origin.len);
  s->origin_len = req->origin.len;
  s->project_len = project.len;
  s->authorization_len = authorization.len;
  s->last_seen_ms = now_ms;
  s->stream_open = true;
  /* The first message rides along with the handshake. */
  wc_status_t err = {FEMU_GRPC_PERMISSION_DENIED, "App Check token is invalid."};
  bool admitted = !hub->access || hub->access(hub->access_ctx, s, req, true, arena, &err.code, &err.message);
  if (!admitted) femu_wc_session_fail(hub, s, err.code, err.message, now_ms);
  if (admitted && !deliver_form(hub, s, f, arena, now_ms, &err)) {
    free_session(hub, s);
    *reply = error_chunk(err, arena);
    return;
  }
  char text[96];
  int n = snprintf(text, sizeof(text), "[[0,[\"c\",\"%s\",\"\",8,%d,30000]]]", sid, base64 ? 15 : 12);
  *reply = text_reply(200U, "OK", "");
  uint8_t *sid_copy = (uint8_t *)femu_arena_alloc(arena, sid_len);
  if (n < 0 || sid_copy == NULL ||
      !femu_wc_frame(femu_slice_from_bytes((const uint8_t *)text, (size_t)n), arena, &reply->body)) {
    free_session(hub, s);
    *reply = text_reply(500U, "Internal Server Error", "out of memory");
    return;
  }
  memcpy(sid_copy, sid, sid_len);
  reply->session_id = femu_slice_from_bytes(sid_copy, sid_len);
}

static bool forward_ack(const femu_wc_session_t *s, femu_arena_t *arena, femu_wc_reply_t *reply) {
  char text[64];
  int n = snprintf(text, sizeof(text), "[%d,%llu,0]", s->held ? 1 : 0, (unsigned long long)s->next_aid);
  *reply = text_reply(200U, "OK", "");
  return n > 0 && femu_wc_frame(femu_slice_from_bytes((const uint8_t *)text, (size_t)n), arena, &reply->body);
}

/* 2063 `forward`. */
static void forward(femu_wc_hub_t *hub, femu_wc_session_t *s, const femu_wc_request_t *req, uint64_t now_ms,
                    femu_arena_t *arena, femu_wc_reply_t *reply) {
  femu_slice_t aid_text;
  uint64_t aid = 0U;
  wc_status_t err;
  if (query_get(req, "AID", arena, &aid_text) && femu_wc_parse_u64(aid_text, &aid) && !acknowledge(hub, s, aid, &err)) {
    *reply = error_chunk(err, arena);
    return;
  }
  if (!s->terminated && !s->stream_ended) {
    wc_form_t *f = (wc_form_t *)femu_arena_alloc(arena, sizeof(*f));
    if (f == NULL || !form_scan(req->body, arena, f)) {
      *reply = text_reply(500U, "Internal Server Error", "out of memory");
      return;
    }
    if (!deliver_form(hub, s, f, arena, now_ms, &err)) {
      *reply = error_chunk(err, arena);
      return;
    }
  }
  if (!forward_ack(s, arena, reply)) *reply = text_reply(500U, "Internal Server Error", "out of memory");
}

/* 2092 `backchannel`. */
static void backchannel(femu_wc_hub_t *hub, femu_wc_session_t *s, const femu_wc_request_t *req, uint64_t now_ms,
                        void *conn, uint64_t conn_gen, bool keep_alive, bool admitted, femu_arena_t *arena, femu_wc_reply_t *reply) {
  femu_slice_t text;
  uint64_t requested = 0U;
  if (query_get(req, "AID", arena, &text)) (void)femu_wc_parse_u64(text, &requested);
  uint64_t acked = femu_wc_backchannel_cursor(admitted, requested);
  wc_status_t err;
  if (!acknowledge(hub, s, acked, &err)) {
    *reply = error_chunk(err, arena);
    return;
  }
  if (s->terminated) {
    if (!noop_reply(s->next_aid, arena, reply)) *reply = text_reply(500U, "Internal Server Error", "out of memory");
    return;
  }
  bool long_poll = query_get(req, "CI", arena, &text) && femu_slice_eq(text, femu_slice_from_cstr("1"));
  uint64_t wait = FEMU_WC_LONG_POLL_WAIT_MS;
  uint64_t to = 0U;
  if (query_get(req, "TO", arena, &text) && femu_wc_parse_u64(text, &to)) wait = to;
  if (wait < FEMU_WC_LONG_POLL_MIN_MS) wait = FEMU_WC_LONG_POLL_MIN_MS;
  if (wait > FEMU_WC_LONG_POLL_MAX_MS) wait = FEMU_WC_LONG_POLL_MAX_MS;
  /* A newer back channel replaces the held one, which ends without committing anything. */
  s->generation++;
  femu_wc_reply_t empty = text_reply(200U, "OK", "");
  send_held(hub, s, &empty);
  size_t first = 0U, count = 0U, units = 0U;
  *reply = text_reply(200U, "OK", "");
  if (pending_batch(s, acked, &first, &count, &units)) {
    if (!batch_reply(s, first, count, arena, reply)) {
      *reply = text_reply(500U, "Internal Server Error", "out of memory");
      return;
    }
    acked = s->out[first + count - 1U].aid;
    reply->streaming = !long_poll;
    if (!femu_wc_continue(!long_poll, s->stream_ended, s->acknowledged_aid, s->terminal_aid)) return;
  }
  s->streaming = reply->streaming = !long_poll;
  s->held = true;
  s->held_conn = conn;
  s->held_conn_gen = conn_gen;
  s->held_keep_alive = keep_alive;
  s->held_cursor = acked;
  s->held_deadline_ms = now_ms + (long_poll ? wait : FEMU_WC_KEEPALIVE_MS);
  reply->action = FEMU_WC_REPLY_HOLD;
}

/* Removes the sessions that ended for good (terminated, idle without a back channel, or past their terminal
 * delivery), as `purge_idle` and the terminal expiry do. */
static void purge(femu_wc_hub_t *hub, uint64_t now_ms) {
  for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS; i++) {
    femu_wc_session_t *s = &hub->sessions[i];
    if (!s->used) continue;
    bool idle = now_ms - s->last_seen_ms >= FEMU_WC_SESSION_IDLE_TTL_MS;
    bool keep;
    if (s->terminated) {
      keep = false;
    } else if (s->stream_ended) {
      keep = now_ms - s->ended_at_ms < FEMU_WC_TERMINAL_DELIVERY_TTL_MS;
    } else {
      keep = !idle || s->held;
    }
    if (!keep) free_session(hub, s);
  }
}

void femu_wc_handle(femu_wc_hub_t *hub, const femu_wc_request_t *req, uint64_t now_ms, void *conn, uint64_t conn_gen,
                    bool keep_alive, femu_arena_t *arena, femu_wc_reply_t *reply) {
  purge(hub, now_ms);
  femu_slice_t sid;
  bool has_sid = request_sid(req, arena, &sid);
  femu_slice_t type;
  if (query_get(req, "TYPE", arena, &type) && femu_slice_eq(type, femu_slice_from_cstr("terminate"))) {
    /* Sent as POST, or as a GET image request when the page unloads (1747). */
    if (has_sid) {
      femu_wc_session_t *s = find_session(hub, sid, req->kind, req->origin, now_ms);
      if (s != NULL) {
        free_session(hub, s);
      } else if (hub->strict) {
        *reply = unknown_session(hub);
        return;
      }
    }
    *reply = text_reply(200U, "OK", "");
    return;
  }
  bool post = femu_slice_eq(req->method, femu_slice_from_cstr("POST"));
  bool get = femu_slice_eq(req->method, femu_slice_from_cstr("GET"));
  if (post && !has_sid) {
    handshake(hub, req, now_ms, arena, reply);
    return;
  }
  if (!(post || get) || !has_sid) {
    *reply = text_reply(400U, "Bad Request", "unsupported channel request");
    return;
  }
  femu_wc_session_t *s = find_session(hub, sid, req->kind, req->origin, now_ms);
  if (s == NULL) {
    *reply = unknown_session(hub);
    return;
  }
  wc_status_t err = {FEMU_GRPC_PERMISSION_DENIED, "App Check token is invalid."};
  bool admitted = s->stream_ended || !hub->access || hub->access(hub->access_ctx, s, req, false, arena, &err.code, &err.message);
  if (!admitted) femu_wc_session_refuse(hub, s, err.code, err.message, now_ms);
  if (post) {
    if (admitted) forward(hub, s, req, now_ms, arena, reply);
    else if (!forward_ack(s, arena, reply)) *reply = text_reply(500U, "Internal Server Error", "out of memory");
  } else {
    backchannel(hub, s, req, now_ms, conn, conn_gen, keep_alive, admitted, arena, reply);
  }
  if (s->used && s->terminated) free_session(hub, s);
}

void femu_wc_oversized(femu_wc_hub_t *hub, femu_wc_kind_t kind, femu_slice_t query, femu_slice_t origin,
                       femu_arena_t *arena, femu_wc_reply_t *reply) {
  if (!hub->strict) {
    *reply = text_reply(413U, "Payload Too Large", "");
    reply->content_type = NULL;
    return;
  }
  femu_wc_request_t req;
  memset(&req, 0, sizeof(req));
  req.kind = kind;
  req.query = query;
  req.origin = origin;
  femu_slice_t sid;
  if (request_sid(&req, arena, &sid)) {
    /* Only the session this kind and origin may reach (the reference removes by SID alone). */
    for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS; i++) {
      femu_wc_session_t *s = &hub->sessions[i];
      if (s->used && s->kind == kind && origin_eq(s, origin) && s->sid_len == sid.len &&
          memcmp(s->sid, sid.ptr, sid.len) == 0) {
        free_session(hub, s);
        break;
      }
    }
  }
  *reply = unknown_session(hub);
}

void femu_wc_tick(femu_wc_hub_t *hub, uint64_t now_ms) {
  for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS; i++) {
    femu_wc_session_t *s = &hub->sessions[i];
    if (!s->used || !s->held) continue;
    // tmt:ignore[comparison-boundary,comparison-margin:s->held_cursor < ((unsigned long long)(s->next_aid) + 1ULL)] At equality pending_batch finds no later array and sends nothing.
    if (s->streaming && s->held_cursor < s->next_aid) serve_held(hub, s);
    if (!s->held || now_ms < s->held_deadline_ms) continue;
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 256U)) continue;
    femu_wc_reply_t r;
    /* Silence: a framed keep-alive (a completed request with no bytes would be an error to the client). */
    if (noop_reply(s->held_cursor, &arena, &r)) {
      if (s->streaming) {
        r.action = FEMU_WC_REPLY_HOLD;
        s->held_deadline_ms = now_ms + FEMU_WC_KEEPALIVE_MS;
      }
      send_held(hub, s, &r);
    }
    femu_arena_destroy(&arena);
    s->last_seen_ms = now_ms; /* the response released: `BackchannelBody::release` touches the session */
  }
  purge(hub, now_ms);
}

void femu_wc_conn_closed(femu_wc_hub_t *hub, const void *conn) {
  if (hub == NULL || conn == NULL) return;
  for (size_t i = 0U; i < FEMU_WC_MAX_SESSIONS; i++) {
    femu_wc_session_t *s = &hub->sessions[i];
    if (s->used && s->held && s->held_conn == conn) {
      s->held = false;
      s->held_conn = NULL;
      s->generation++;
    }
  }
}

#endif
