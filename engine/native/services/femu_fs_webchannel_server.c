/* Firestore's WebChannel transport on the data port (`femu_server.h`, `femu_fs_webchannel.h`): the HTTP/1 side of
 * the reference's `serve.rs` `channel_call` and `channel_http_response`. The server routes a channel path here,
 * applies the profile's form bound and bounded rejection drain, and holds a back
 * channel's response until the hub completes it. */

#include "femu_wc_resume_policy.h"
#include "femu_pool_asset_rules.h"
#include "femu_fs_webchannel_scan.h"

/* Only the resume slot policy is registered for PAL translation. */
#ifndef C2PULSE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "femu_appcheck.h"
#include "femu_fs_webchannel.h"
#include "femu_fs_assertion_gate.h"
#include "femu_text_slice.h"
#include "femu_server.h"
#include "femu_fs_webchannel_write.h"
#include "femu_http_drain_policy.h"
#include "femu_wc_dispatch.h"
#include "femu_wc_transfer.h"
#include "femu_wc_listen_checks.h"

_Static_assert(FEMU_GRPC_INVALID_ARGUMENT == 3 && FEMU_GRPC_UNIMPLEMENTED == 12 && FEMU_GRPC_RESOURCE_EXHAUSTED == 8, "Listen status codes");
_Static_assert(FEMU_WC_MAX_FORM_BYTES_STRICT == 16777215U && FEMU_WC_MAX_FORM_BYTES_EMULATOR == 16777216U, "WebChannel request bounds");

#define WC_RESUME_BUDGET 64U

typedef struct {
  size_t slot;
  uint64_t gen;
  uint64_t serial;
} wc_resume_ref_t;

/* Pending resumes belong to live connection slots. The count avoids scanning or waking on an idle reactor. */
typedef struct {
  femu_wc_hub_t *hub;
  femu_server_t *srv;
  size_t pending_discards;
  size_t pending_resumes;
  size_t resume_cursor;
} wc_server_state_t;

static uint64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0U;
  return femu_wc_time_ms((uint64_t)ts.tv_sec, (uint64_t)ts.tv_nsec);
}

/* Select the last Origin and the first occurrence of other request headers. */
static femu_slice_t request_header(const femu_http1_req_t *req, const char *lower, bool last) {
  femu_slice_t found = femu_slice_from_bytes(NULL, 0U);
  size_t length = strlen(lower);
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t name = req->headers[i].name;
    if (!femu_svc_ieq(name.ptr, name.len, (const uint8_t *)lower, length)) continue;
    found = req->headers[i].value;
    if (!last) break;
  }
  return found;
}

static void send_part(femu_server_t *srv, femu_conn_t *c, bool keep_alive, const femu_wc_reply_t *reply) {
  if (reply->body.len) {
    char line[32];
    int n = snprintf(line, sizeof(line), "%zx\r\n", reply->body.len);
    if (!femu_wc_format_ok(n, sizeof(line), false) ||
        !femu_server_send_conn_raw(srv, c, (const uint8_t *)line, (size_t)n, false) ||
        !femu_server_send_conn_raw(srv, c, reply->body.ptr, reply->body.len, false) ||
        !femu_server_send_conn_raw(srv, c, (const uint8_t *)"\r\n", 2U, false)) {
      femu_server_close_conn(srv, c);
      return;
    }
  }
  if (reply->action == FEMU_WC_REPLY_FULL &&
      !femu_server_send_conn_raw(srv, c, (const uint8_t *)"0\r\n\r\n", 5U, !keep_alive))
    femu_server_close_conn(srv, c);
}

/* `channel_http_response`: the reply with the data port's `cors_headers` (the loopback origin or `*`, credentials,
 * the methods, `Vary: origin` with an origin, and the exposed session headers). */
static void send_reply(femu_server_t *srv, femu_conn_t *c, femu_slice_t origin, bool keep_alive,
                       const femu_wc_reply_t *reply) {
  femu_http_header_t h[8];
  size_t n = 0U;
  h[n].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
  h[n++].value = origin.len > 0U ? origin : femu_slice_from_cstr("*");
  h[n].name = femu_slice_from_cstr("Access-Control-Allow-Credentials");
  h[n++].value = femu_slice_from_cstr("true");
  h[n].name = femu_slice_from_cstr("Access-Control-Allow-Methods");
  h[n++].value = femu_slice_from_cstr("GET, POST, PUT, PATCH, DELETE, OPTIONS");
  if (origin.len > 0U) {
    h[n].name = femu_slice_from_cstr("Vary");
    h[n++].value = femu_slice_from_cstr("origin");
  }
  h[n].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
  h[n++].value = femu_slice_from_cstr("x-http-session-id, x-http-initial-response, content-type");
  femu_arena_t arena;
  if (!femu_arena_init(&arena, reply->body.len + 1024U)) {
    femu_server_close_conn(srv, c);
    return;
  }
  if (reply->streaming) {
    const size_t capacity = origin.len + 1024U;
    char *head = femu_arena_alloc(&arena, capacity);
    if (!head) {
      femu_arena_destroy(&arena);
      femu_server_close_conn(srv, c);
      return;
    }
    /* Serialize the same CORS headers for both reply types. Only a full reply may carry a session ID. */
    int size = snprintf(head, capacity, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: %s\r\n", reply->content_type);
    size_t used = femu_wc_header_progress(capacity, 0U, size);
    for (size_t i = 0U; i < n && used < capacity; i++) {
      size = snprintf(head + used, capacity - used, "%.*s: %.*s\r\n", (int)h[i].name.len,
                      (const char *)h[i].name.ptr, (int)h[i].value.len, (const char *)h[i].value.ptr);
      used = femu_wc_header_progress(capacity, used, size);
    }
    if (used <= capacity - 2U) memcpy(head + used, "\r\n", 2U);
    if (used > capacity - 2U ||
        !femu_server_send_conn_raw(srv, c, (uint8_t *)head, used + 2U, false)) {
      femu_server_close_conn(srv, c);
    } else {
      send_part(srv, c, keep_alive, reply);
    }
    femu_arena_destroy(&arena);
    return;
  }
  if (reply->session_id.len > 0U) {
    h[n].name = femu_slice_from_cstr("X-HTTP-Session-Id");
    h[n++].value = reply->session_id;
  }
  femu_slice_t wire;
  if (femu_http1_format_response_head(&arena, reply->status, reply->reason, reply->content_type, h, n, reply->body.len,
                                      keep_alive, &wire)) {
    if (!keep_alive) c->close_after_write = true;
    femu_slice_t wire_body = c->http1_is_head ? femu_slice_from_bytes(NULL, 0U) : reply->body;
    if (femu_server_queue_response(srv, c, wire, wire_body) && c->active) femu_server_flush_conn(srv, c);
  } else {
    femu_server_close_conn(srv, c);
  }
  femu_arena_destroy(&arena);
}

/* The hub completed a held back channel. Defer buffered HTTP input without changing how the reply is written. */
static void on_send(void *ctx, void *conn, uint64_t conn_gen, femu_slice_t origin, bool keep_alive,
                    const femu_wc_reply_t *reply) {
  wc_server_state_t *st = (wc_server_state_t *)ctx;
  femu_conn_t *c = (femu_conn_t *)conn;
  if (c == NULL) return;
  uint32_t action = femu_wc_held_action(c->active, c->paused_webchannel, c->gen, conn_gen, reply->action == FEMU_WC_REPLY_HOLD);
  if (action == FEMU_WC_SEND_IGNORE) return;
  if (action == FEMU_WC_SEND_PART) {
    send_part(st->srv, c, keep_alive, reply);
    return;
  }
  c->paused_webchannel = false;
  uint64_t ticket;
  uint32_t booking = femu_wc_resume_booking(keep_alive, c->close_after_write, c->rlen, c->wc_resume_serial, &ticket);
  if (booking == FEMU_WC_RESUME_CLOSE) keep_alive = false;
  if (booking == FEMU_WC_RESUME_BOOK) {
    c->wc_resume_serial = ticket;
    c->wc_resume_pending = true;
    st->pending_resumes++;
  }
  if (reply->streaming) send_part(st->srv, c, keep_alive, reply);
  else send_reply(st->srv, c, origin, keep_alive, reply);
}

static wc_server_state_t *state_of(femu_server_t *srv) {
  return (wc_server_state_t *)srv->webchannel;
}

static void clear_pending_resume(wc_server_state_t *st, femu_conn_t *c) {
  st->pending_resumes = femu_wc_pending_after(st->pending_resumes, c->wc_resume_pending);
  c->wc_resume_pending = false;
}

bool femu_fs_webchannel_resume_pending(femu_server_t *srv) {
  wc_server_state_t *st = state_of(srv);
  if (st == NULL || st->pending_resumes == 0U) return false;

  /* Capture the eligible batch before dispatch: a resumed request can complete another back channel.
   * Round-robin selection prevents a busy slot from monopolizing the budget. */
  wc_resume_ref_t ready[WC_RESUME_BUDGET];
  size_t count = 0U;
  for (size_t scanned = 0U; scanned < srv->conn_high_water && count < WC_RESUME_BUDGET; scanned++) {
    size_t at = femu_pool_cursor(st->resume_cursor, srv->conn_high_water);
    st->resume_cursor = femu_wc_resume_next_slot(at, srv->conn_high_water);
    const femu_conn_t *c = &srv->conns[at];
    if (femu_wc_can_resume(c->active, c->wc_resume_pending, c->paused_reentrant)) ready[count++] = (wc_resume_ref_t){at, c->gen, c->wc_resume_serial};
  }
  for (size_t i = 0U; i < count && !srv->stop_requested; i++) {
    wc_resume_ref_t ref = ready[i];
    femu_conn_t *c = &srv->conns[ref.slot];
    if (femu_wc_ticket_current(femu_wc_can_resume(c->active, c->wc_resume_pending, c->paused_reentrant), c->gen, ref.gen, c->wc_resume_serial, ref.serial)) {
      clear_pending_resume(st, c);
      femu_server_resume_conn(srv, c);
    }
  }
  return count != 0U;
}

/* The transport owns this state from opening until the last error or termination. */
typedef struct {
  femu_grpc_listen_stream_t *stream;
  femu_grpc_write_stream_t *write;
  femu_grpc_appcheck_context_t check;
  uint8_t *opening_token;
  size_t opening_token_len;
  size_t opening_token_count;
  bool worker_firestore;
  bool assertion_session;
  bool assertion_write_handshaken;
  bool app_bound;
  size_t app_id_len;
  uint8_t app_id[FEMU_APPCHECK_MAX_APP_ID_BYTES];
  char epoch[33];
} wc_listen_t;

static void wc_appcheck_block(femu_slice_t block, femu_slice_t values[2], size_t *count) {
  for (size_t start = 0U; start < block.len && *count < 2U;) {
    size_t end = femu_wc_line_end(block.ptr, start, block.len);
    size_t colon = femu_svc_find(block.ptr, start, end, ':');
    if (colon < end) {
      femu_slice_t name = femu_text_trim(femu_slice_from_bytes(block.ptr + start, colon - start));
      if (ascii_ieq_cstr(name, "x-firebase-appcheck"))
        values[(*count)++] = femu_text_trim(femu_slice_from_bytes(block.ptr + colon + 1U, end - colon - 1U));
    }
    start = end < block.len ? end + 2U : block.len;
  }
}

static bool wc_appcheck_values(const femu_wc_request_t *req, femu_arena_t *arena, femu_slice_t values[2], size_t *count) {
  femu_slice_t block;
  bool present = false;
  if (!femu_wc_form_get_checked(req->body, "headers", arena, &present, &block)) return false;
  if (present) wc_appcheck_block(block, values, count);
  if (!femu_wc_form_get_checked(req->query, "$httpHeaders", arena, &present, &block)) return false;
  if (present) wc_appcheck_block(block, values, count);
  if (req->http) {
    for (size_t i = 0U; i < req->http->header_count && *count < 2U; i++) {
      femu_slice_t name = req->http->headers[i].name;
      static const uint8_t header[] = "x-firebase-appcheck";
      if (femu_svc_ieq(name.ptr, name.len, header, sizeof(header) - 1U))
        values[(*count)++] = req->http->headers[i].value;
    }
  }
  return true;
}

static femu_i128_t wc_now(wc_server_state_t *st) {
  struct timespec source = {0};
  (void)clock_gettime(CLOCK_MONOTONIC, &source);
  return femu_vclock_sample(&st->srv->clock, femu_i128_from_sec_nanos((int64_t)source.tv_sec, (uint32_t)source.tv_nsec));
}

static bool wc_appcheck_admit(wc_server_state_t *st, femu_wc_session_t *s, femu_slice_t project,
                              const char *operation, bool owner_allowed, const femu_slice_t values[2], size_t count,
                              femu_i128_t now, femu_arena_t *arena, femu_appcheck_decision_t *decision, const char **message) {
  bool owner = owner_allowed && femu_slice_eq(femu_wc_session_authorization(s), femu_slice_from_cstr("Bearer owner"));
  femu_appcheck_admit(st->srv->services.appcheck, FEMU_APPCHECK_SVC_FIRESTORE, project, "webchannel",
                      femu_slice_from_cstr(operation), owner ? FEMU_APPCHECK_BYPASS_FIRESTORE_OWNER : FEMU_APPCHECK_BYPASS_NONE,
                      values, count, now, arena, decision);
  uint32_t result = femu_wc_appcheck_result(decision->allowed, decision->category == FEMU_APPCHECK_CRED_MISSING);
  if (result == FEMU_WC_CREDENTIAL_ACCEPT) return true;
  *message = result == FEMU_WC_CREDENTIAL_REQUIRED
      ? "App Check token is required by this project's Cloud Firestore enforcement." : "App Check token is invalid.";
  return false;
}

static bool wc_listen_open(wc_server_state_t *st, femu_wc_session_t *s, const femu_wc_request_t *req,
                           const femu_slice_t values[2], size_t count,
                           femu_i128_t now, femu_arena_t *arena, uint32_t *code, const char **message) {
  femu_appcheck_decision_t decision;
  femu_slice_t project = femu_wc_session_project(s);
  if (!wc_appcheck_admit(st, s, project, "channel.open", true, values, count, now, arena, &decision, message))
    return false;
  wc_listen_t *listen = (wc_listen_t *)calloc(1U, sizeof(*listen));
  if (listen == NULL) {
    *code = FEMU_GRPC_RESOURCE_EXHAUSTED;
    *message = "Out of memory";
    return false;
  }
  listen->worker_firestore = req->worker_firestore;
  listen->assertion_session = req->assertion_session;
  femu_wc_session_set_stream_state(s, listen);
  uint32_t binding = femu_wc_bind_app(decision.mode == FEMU_APPCHECK_MODE_ENFORCED, decision.has_identity,
                                      decision.has_identity ? decision.app_id.len : 0U, sizeof(listen->app_id));
  if (binding != FEMU_WC_BIND_NONE) {
    if (binding == FEMU_WC_BIND_REJECT ||
        !femu_appcheck_project_epoch_text(st->srv->services.appcheck, project, listen->epoch)) {
      *code = FEMU_GRPC_INTERNAL;
      *message = "App Check binding unavailable";
      return false;
    }
    memcpy(listen->app_id, decision.app_id.ptr, decision.app_id.len);
    listen->app_id_len = decision.app_id.len;
    listen->app_bound = true;
  }
  /* Recheck the initial header against the database named in the first Listen map. An empty
   * retained slice represents a malformed singleton if the header was too large to copy. */
  listen->opening_token_count = count;
  if (femu_wc_copy_initial_token(count, count == 1U ? values[0].len : 0U, FEMU_APPCHECK_MAX_TOKEN_BYTES)) {
    listen->opening_token = (uint8_t *)malloc(values[0].len);
    if (!listen->opening_token) {
      *code = FEMU_GRPC_RESOURCE_EXHAUSTED;
      *message = "Out of memory";
      return false;
    }
    memcpy(listen->opening_token, values[0].ptr, values[0].len);
    listen->opening_token_len = values[0].len;
  }
  return true;
}

static bool wc_listen_access(void *ctx, femu_wc_session_t *s, const femu_wc_request_t *req, bool opening,
                             femu_arena_t *arena, uint32_t *code, const char **message) {
  wc_listen_t *listen = (wc_listen_t *)femu_wc_session_stream_state(s);
  uint32_t stage = femu_wc_access_stage(opening, listen != NULL, !opening && listen && listen->app_bound);
  if (stage == FEMU_WC_ACCESS_SKIP) return true;
  femu_slice_t values[2] = {0};
  size_t count = 0U;
  if (!wc_appcheck_values(req, arena, values, &count)) {
    *code = FEMU_GRPC_RESOURCE_EXHAUSTED;
    *message = "Out of memory";
    return false;
  }
  wc_server_state_t *st = (wc_server_state_t *)ctx;
  if (stage == FEMU_WC_ACCESS_OPEN) return wc_listen_open(st, s, req, values, count, wc_now(st), arena, code, message);
  if (count == 0U) return true;
  femu_appcheck_decision_t decision;
  femu_slice_t project = femu_wc_session_project(s);
  if (!wc_appcheck_admit(st, s, project, "channel.replacement", false, values, count, wc_now(st), arena, &decision, message))
    return false;
  char epoch[33];
  femu_slice_t bound = femu_slice_from_bytes(listen->app_id, listen->app_id_len);
  bool same_app = decision.has_identity && femu_slice_eq(bound, decision.app_id);
  bool have_epoch = same_app && femu_appcheck_project_epoch_text(st->srv->services.appcheck, project, epoch);
  return femu_wc_replacement_valid(decision.has_identity, same_app, have_epoch, have_epoch && strcmp(epoch, listen->epoch) == 0);
}

static bool wc_send_listen_frames(femu_wc_hub_t *hub, femu_wc_session_t *s, const uint8_t *framed, size_t len,
                                  bool strict, femu_arena_t *arena, uint64_t now_ms) {
  size_t pos = 0U;
  while (pos < len) {
    femu_slice_t pb, payload;
    size_t consumed = 0U;
    bool parsed = femu_grpc_parse_message(femu_slice_from_bytes(framed + pos, len - pos), &pb, &consumed) == FEMU_WIRE_OK;
    size_t next = femu_wc_frame_next(len, pos, parsed, consumed);
    if (next == 0U || !femu_services_wc_listen_response(pb, strict, arena, &payload)) return false;
    if (!femu_wc_session_push(hub, s, payload, now_ms)) return false;
    pos = next;
  }
  return true;
}

static void wc_listen_apply(wc_server_state_t *st, femu_wc_hub_t *hub, femu_wc_session_t *s, wc_listen_t *listen,
                            femu_slice_t *json, femu_i128_t now, uint64_t now_ms, femu_arena_t *arena) {
  uint8_t *framed = NULL;
  size_t len = 0U;
  uint32_t code = FEMU_GRPC_INTERNAL;
  const char *message = "Internal error";
  if (json) {
    femu_slice_t pb, project;
    const char *request_error;
    code = femu_services_wc_listen_request(*json, arena, &pb, &project, &request_error);
    if (request_error) {
      femu_wc_session_fail(hub, s, code, request_error, now_ms);
      return;
    }
    if (code != FEMU_GRPC_OK) {
      uint32_t error = femu_wc_listen_error(code);
      message = error == FEMU_WC_LISTEN_INVALID ? "Invalid Listen request" :
          error == FEMU_WC_LISTEN_UNSUPPORTED ? "Unsupported Listen request" : "Out of memory";
      goto done;
    }
    if (!listen->stream) {
      const femu_slice_t presented[2] = {femu_slice_from_bytes(listen->opening_token, listen->opening_token_len), {0}};
      femu_appcheck_decision_t decision;
      if (project.len != 0U &&
          !wc_appcheck_admit(st, s, project, "Listen", true, presented, listen->opening_token_count, now, arena, &decision, &message)) {
        code = FEMU_GRPC_PERMISSION_DENIED;
        goto done;
      }
      free(listen->opening_token);
      listen->opening_token = NULL;
      listen->stream = femu_services_listen_stream_create_scoped(&st->srv->services, true, listen->assertion_session, listen->worker_firestore);
      if (!listen->stream) {
        code = FEMU_GRPC_RESOURCE_EXHAUSTED;
        message = "Out of memory";
        goto done;
      }
    }
    code = FEMU_GRPC_INTERNAL;
    (void)femu_services_listen_stream_step(&st->srv->services, listen->stream, femu_wc_session_authorization(s),
                                           pb, now, arena, &code, &message, &framed, &len);
    if (femu_wc_preserve_queue(code, femu_services_listen_id_refused(listen->stream))) {
      /* Listen target limits and invalid IDs follow accepted maps. Access refusals still discard pending data. */
      femu_wc_session_fail(hub, s, code, message, now_ms);
      free(framed);
      return;
    }
  } else {
    (void)femu_services_listen_stream_sync(&st->srv->services, listen->stream, now, arena, &code, &message, &framed, &len);
  }
  if (code == FEMU_GRPC_OK &&
      !wc_send_listen_frames(hub, s, framed, len,
                             st->srv->services.profile.kind == FEMU_PROFILE_STRICT || st->srv->services.profile.enforce_limits,
                             arena, now_ms)) {
    code = FEMU_GRPC_RESOURCE_EXHAUSTED;
    message = "Could not encode Listen response";
  }
done:
  if (code != FEMU_GRPC_OK) femu_wc_session_refuse(hub, s, code, message, now_ms);
  free(framed);
}

static bool wc_listen_deliver(void *ctx, femu_wc_hub_t *hub, femu_wc_session_t *s, femu_slice_t json,
                              uint64_t now_ms, uint32_t *code, const char **message) {
  (void)code;
  (void)message;
  wc_listen_t *listen = (wc_listen_t *)femu_wc_session_stream_state(s);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    femu_wc_session_refuse(hub, s, FEMU_GRPC_RESOURCE_EXHAUSTED, "Out of memory", now_ms);
    return true;
  }
  wc_server_state_t *st = (wc_server_state_t *)ctx;
  bool write = femu_wc_session_kind(s) == FEMU_WC_WRITE;
  uint32_t action = femu_wc_schedule_write(write, write && listen->write != NULL);
  if (action != FEMU_WC_USE_LISTEN) {
    if (listen->assertion_session) {
      if (!listen->assertion_write_handshaken) {
        listen->assertion_write_handshaken = true;
        (void)femu_wc_session_push(hub, s, femu_slice_from_cstr("[{\"streamToken\":\"Cg==\",\"streamId\":\"assertion-ro\"}]"),
                                   now_ms);
      } else {
        FEMU_TRIAGE_COUNT_IF(&st->srv->services, assertion_port_write, true);
        femu_wc_session_fail(hub, s, FEMU_GRPC_FAILED_PRECONDITION, FEMU_FS_ASSERTION_ERROR, now_ms);
      }
      femu_arena_destroy(&arena);
      return true;
    }
    if (action == FEMU_WC_OPEN_WRITE) {
      listen->write = femu_services_write_stream_create(&st->srv->services);
      listen->check.operation = "Write";
      listen->check.value = listen->opening_token;
      listen->opening_token = NULL;
      listen->check.value_len = listen->opening_token_len;
      listen->check.value_count = listen->opening_token_count;
      if (listen->write) femu_services_grpc_stream_bind_appcheck(NULL, listen->write, &listen->check);
    }
    uint8_t *payload = NULL;
    size_t len = 0U;
    uint32_t status = FEMU_GRPC_RESOURCE_EXHAUSTED;
    const char *error = "Out of memory";
    if (listen->write) {
      femu_services_t *svc = &st->srv->services;
      bool previous_worker = svc->worker_firestore;
      svc->worker_firestore = listen->worker_firestore;
      (void)femu_services_wc_write_step(svc, listen->write, femu_wc_session_authorization(s),
                                       json, wc_now(st), &arena, &status, &error, &payload, &len, NULL);
      svc->worker_firestore = previous_worker;
    }
    if (status == FEMU_GRPC_OK)
      (void)femu_wc_session_push(hub, s, femu_slice_from_bytes(payload, len), now_ms);
    else
      femu_wc_session_fail(hub, s, status, error, now_ms);
    free(payload);
  } else {
    wc_listen_apply(st, hub, s, listen, &json, wc_now(st), now_ms, &arena);
  }
  femu_arena_destroy(&arena);
  return true; /* wc_listen_apply emits terminal errors while their arena is still alive. */
}

static void wc_listen_closed(void *ctx, femu_wc_session_t *s) {
  (void)ctx;
  wc_listen_t *listen = (wc_listen_t *)femu_wc_session_stream_state(s);
  if (!listen) return;
  femu_services_listen_stream_destroy(listen->stream);
  femu_services_write_stream_destroy(listen->write);
  free(listen->check.value);
  free(listen->opening_token);
  free(listen);
}

typedef struct {
  wc_server_state_t *state;
  femu_i128_t now;
  uint64_t now_ms;
} wc_sync_ctx_t;

static void wc_sync_listen(void *ctx, femu_wc_hub_t *hub, femu_wc_session_t *s) {
  wc_sync_ctx_t *sync = (wc_sync_ctx_t *)ctx;
  wc_listen_t *listen = (wc_listen_t *)femu_wc_session_stream_state(s);
  if (!listen || !listen->stream) return;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    femu_wc_session_refuse(hub, s, FEMU_GRPC_RESOURCE_EXHAUSTED, "Out of memory", sync->now_ms);
    return;
  }
  wc_listen_apply(sync->state, hub, s, listen, NULL, sync->now, sync->now_ms, &arena);
  femu_arena_destroy(&arena);
}

typedef struct {
  const femu_slice_t *project, *database;
  uint64_t now_ms;
  bool assertion_only;
} wc_abort_ctx_t;

static void wc_abort_listen(void *ctx, femu_wc_hub_t *hub, femu_wc_session_t *s) {
  const wc_abort_ctx_t *scope = ctx;
  wc_listen_t *state = femu_wc_session_stream_state(s);
  if (scope->assertion_only && (!state || !state->assertion_session)) return;
  if (scope->project && (!state || !femu_services_stream_matches_database(state->stream, state->write,
                                                                          *scope->project, *scope->database))) return;
  femu_wc_session_refuse(hub, s, FEMU_GRPC_ABORTED, "the session was reset", scope->now_ms);
}

void femu_fs_webchannel_abort(femu_server_t *srv, const femu_slice_t *project, const femu_slice_t *database,
                              bool assertion_only) {
  wc_server_state_t *st = (wc_server_state_t *)srv->webchannel;
  if (!st) return;
  wc_abort_ctx_t scope = {project, database, monotonic_ms(), assertion_only};
  femu_wc_visit_sessions(st->hub, FEMU_WC_LISTEN, wc_abort_listen, &scope);
  femu_wc_visit_sessions(st->hub, FEMU_WC_WRITE, wc_abort_listen, &scope);
}

static void wc_count_listener(void *ctx, femu_wc_hub_t *hub, femu_wc_session_t *session) {
  (void)hub;
  (void)session;
  ++*(size_t *)ctx;
}

size_t femu_fs_webchannel_listeners(void *webchannel) {
  wc_server_state_t *st = webchannel;
  size_t count = 0U;
  if (st) femu_wc_visit_sessions(st->hub, FEMU_WC_LISTEN, wc_count_listener, &count);
  return count;
}

void femu_fs_webchannel_notify(femu_server_t *srv, femu_i128_t now) {
  wc_server_state_t *st = (wc_server_state_t *)srv->webchannel;
  if (!st) return;
  wc_sync_ctx_t ctx = {st, now, monotonic_ms()};
  femu_wc_visit_sessions(st->hub, FEMU_WC_LISTEN, wc_sync_listen, &ctx);
}

/* The hub, made on first use for the server's profile (production's shapes when Firestore enforces its limits). */
static femu_wc_hub_t *hub_of(femu_server_t *srv) {
  wc_server_state_t *st = state_of(srv);
  if (st != NULL) return st->hub;
  st = (wc_server_state_t *)calloc(1U, sizeof(*st));
  if (st == NULL) return NULL;
  st->srv = srv;
  femu_wc_stream_ops_t streams = {wc_listen_deliver, wc_listen_closed, st};
  st->hub = femu_wc_hub_create(
      srv->services.profile.kind == FEMU_PROFILE_STRICT || srv->services.profile.enforce_limits, on_send, st, NULL, NULL,
      &streams);
  if (st->hub == NULL) {
    free(st);
    return NULL;
  }
  femu_wc_set_access_hook(st->hub, wc_listen_access, st);
  srv->webchannel = st;
  return st->hub;
}

bool femu_fs_webchannel_is_head(const uint8_t *buf, size_t len) {
  size_t start, end;
  if (!femu_wc_head_path(buf, len, &start, &end)) return false;
  bool listen = false;
  return femu_wc_channel_path(femu_slice_from_bytes(buf + start, end - start), &listen);
}

size_t femu_fs_webchannel_max_body(femu_server_t *srv) {
  return femu_wc_bytes_limit(srv->services.profile.kind == FEMU_PROFILE_STRICT, srv->services.profile.enforce_limits);
}

bool femu_fs_webchannel_serve(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool assertion) {
  bool listen = false;
  if (!femu_wc_channel_path(req->path_raw, &listen)) return false;
  femu_wc_hub_t *hub = hub_of(srv);
  femu_slice_t origin = request_header(req, "origin", true);
  femu_wc_reply_t reply;
  memset(&reply, 0, sizeof(reply));
  if (hub == NULL) {
    reply.status = 500U;
    reply.reason = "Internal Server Error";
    reply.content_type = "text/plain; charset=utf-8";
    reply.body = femu_slice_from_cstr("out of memory");
    send_reply(srv, c, origin, req->keep_alive, &reply);
    return true;
  }
  femu_wc_request_t r;
  r.http = req;
  r.worker_firestore = c->worker_firestore;
  r.assertion_session = assertion;
  r.kind = listen ? FEMU_WC_LISTEN : FEMU_WC_WRITE;
  r.method = req->method;
  r.query = req->query_raw;
  r.body = req->body;
  r.origin = origin;
  r.authorization = request_header(req, "authorization", false);
  femu_wc_handle(hub, &r, monotonic_ms(), c, c->gen, req->keep_alive, &srv->scratch_arena, &reply);
  uint32_t action = femu_wc_dispatch_reply(reply.action == FEMU_WC_REPLY_HOLD, reply.streaming);
  if (action != FEMU_WC_REPLY_NOW) c->paused_webchannel = true;
  if (action != FEMU_WC_REPLY_WAIT) send_reply(srv, c, origin, req->keep_alive, &reply);
  return true;
}

/* The reference body timer is independent of the virtual clock. */
#define WC_BODY_READ_DEADLINE_MS 30000U

static femu_slice_t finish_discard(wc_server_state_t *st, femu_conn_t *c) {
  femu_slice_t origin = c->wc_discard_origin;
  c->wc_discard_remaining = 0U;
  if (c->wc_discard_deadline_ms != 0U) st->pending_discards = femu_wc_pending_after(st->pending_discards, true);
  c->wc_discard_deadline_ms = 0U;
  c->wc_discard_query = femu_slice_from_bytes(NULL, 0U);
  c->wc_discard_origin = femu_slice_from_bytes(NULL, 0U);
  c->wc_discard_listen = false;
  c->wc_discard_rest = false;
  c->wc_discard_responded = false;
  c->wc_discard_after = 0U;
  return origin;
}

static void send_rest_discard(femu_server_t *srv, femu_conn_t *c, bool timeout, bool close_after) {
  typedef struct {
    uint16_t code;
    const char *reason;
    const char *body;
  } discard_reply_t;
  static const discard_reply_t replies[2] = {
    {400U, "Bad Request", "{\"error\":{\"code\":400,\"message\":\"Request payload size exceeds the limit: 11534336 bytes.\",\"status\":\"INVALID_ARGUMENT\"}}"},
    {408U, "Request Timeout", "{\"error\":{\"code\":408,\"message\":\"request body was not received within the deadline\",\"status\":\"DEADLINE_EXCEEDED\"}}"},
  };
  const discard_reply_t *reply = &replies[timeout ? 1U : 0U];
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 512U)) { femu_server_close_conn(srv, c); return; }
  femu_slice_t wire;
  femu_slice_t body_slice = femu_slice_from_cstr(reply->body);
  if (femu_http1_format_response_head(&arena, reply->code, reply->reason,
                                      "application/json", NULL, 0U, body_slice.len, false, &wire)) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, !timeout && srv->services.profile.kind == FEMU_PROFILE_STRICT);
    c->close_after_write = (bool)(c->close_after_write | close_after);
    femu_slice_t wire_body = {body_slice.ptr, (size_t)!c->http1_is_head * body_slice.len};
    (void)femu_server_queue_response(srv, c, wire, wire_body);
    femu_server_flush_conn(srv, c);
  } else {
    femu_server_close_conn(srv, c);
  }
  femu_arena_destroy(&arena);
}

void femu_fs_webchannel_discarded(femu_server_t *srv, femu_conn_t *c) {
  wc_server_state_t *st = state_of(srv);
  uint32_t action = femu_wc_discard_action(c->wc_discard_rest, c->wc_discard_responded, false, c->wc_discard_after, c->peer_eof);
  if (action != FEMU_WC_DISCARD_CHANNEL) {
    if (action == FEMU_WC_DISCARD_DRAIN) {
      c->wc_discard_remaining = c->wc_discard_after;
      c->wc_discard_after = 0U;
      c->wc_discard_responded = true;
      send_rest_discard(srv, c, false, false);
    } else {
      (void)finish_discard(st, c);
      if (action == FEMU_WC_DISCARD_CLOSE) (void)femu_server_send_conn_raw(srv, c, NULL, 0U, true);
      else send_rest_discard(srv, c, false, true);
    }
    return;
  }
  femu_wc_kind_t kind = c->wc_discard_listen ? FEMU_WC_LISTEN : FEMU_WC_WRITE;
  /* An indeterminate form gets the channel error but cannot identify a session to end. */
  femu_slice_t query = c->wc_discard_ambiguous || c->wc_discard_remaining ? femu_slice_from_bytes(NULL, 0U) : c->wc_discard_query;
  femu_slice_t origin = finish_discard(st, c);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 256U)) {
    femu_server_close_conn(srv, c);
    return;
  }
  femu_wc_reply_t reply;
  femu_wc_oversized(st->hub, kind, query, origin, &arena, &reply);
  send_reply(srv, c, origin, false, &reply);
  femu_arena_destroy(&arena);
}

static bool start_discard(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool rest, bool commit) {
  bool listen = false;
  uint64_t declared = 0U;
  /* The HTTP/1 parser accepted the framing and found the body above the selected limit. A chunked body does not say how
   * much is left, so nothing more is counted and the refusal goes out at once. */
  bool chunked = request_header(req, "transfer-encoding", false).len > 0U;
  if ((!chunked && !femu_wc_parse_u64(request_header(req, "content-length", false), &declared)) ||
      (!rest && !femu_wc_channel_path(req->path_raw, &listen)) || hub_of(srv) == NULL) {
    femu_server_close_conn(srv, c);
    return false;
  }
  size_t head = femu_wc_body_start(c->rbuf + c->roff, c->rlen);
  uint64_t arrived = (uint64_t)(c->rlen - head);
  uint64_t drain_end = commit ? 32ULL * 1024ULL * 1024ULL + 1U
                              : (uint64_t)FEMU_WC_MAX_FORM_DRAIN_BYTES + 1U;
  uint64_t target = femu_http_drain_take(declared, drain_end);
  uint64_t first = femu_wc_discard_first(rest, commit, target, FEMU_FIRESTORE_MAX_REQUEST_BYTES);
  c->wc_discard_after = femu_wc_discard_after(rest, target, first, arrived);
  c->wc_discard_listen = listen;
  c->wc_discard_rest = rest;
  c->wc_discard_query = req->query_raw;
  const uint8_t *body = c->rbuf + c->roff + head;
  c->wc_discard_key_start = !arrived || body[arrived - 1U] == '&';
  c->wc_discard_ambiguous = chunked || declared > target ||
                            (!rest && !listen && femu_fs_assertion_form(body, arrived, true) < arrived);
  c->wc_discard_origin = request_header(req, "origin", true);
  c->rlen = 0U; /* rbuf's backing bytes remain valid until the drain ends. */
  c->wc_discard_remaining = femu_wc_drain_remaining(first, arrived);
  if (c->wc_discard_remaining == 0U) {
    femu_fs_webchannel_discarded(srv, c);
    if (!c->active || c->wc_discard_remaining == 0U) return false;
  }
  c->wc_discard_deadline_ms = monotonic_ms() + WC_BODY_READ_DEADLINE_MS;
  state_of(srv)->pending_discards++;
  femu_server_sync_conn_events(srv, c);
  return true;
}

bool femu_fs_webchannel_start_discard(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  return start_discard(srv, c, req, false, false);
}

bool femu_fs_http_start_discard(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool commit) {
  return start_discard(srv, c, req, true, commit);
}

int femu_fs_webchannel_poll_timeout(femu_server_t *srv, int timeout_ms) {
  const wc_server_state_t *st = state_of(srv);
  if (st == NULL) return timeout_ms;
  uint32_t work = femu_wc_poll_work(timeout_ms, st->pending_resumes, st->pending_discards);
  if (work == FEMU_WC_POLL_IDLE) return timeout_ms;
  uint64_t now_ms = work == FEMU_WC_POLL_TIMED ? monotonic_ms() : 0U;
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    const femu_conn_t *c = &srv->conns[i];
    if (femu_wc_can_resume(c->active, c->wc_resume_pending, c->paused_reentrant)) return 0;
    if (!c->active || c->wc_discard_remaining == 0U) continue;
    timeout_ms = femu_wc_poll_wait(timeout_ms, c->wc_discard_deadline_ms, now_ms, WC_BODY_READ_DEADLINE_MS);
    if (timeout_ms == 0) return 0;
  }
  return timeout_ms;
}

static void discard_expired(femu_server_t *srv, wc_server_state_t *st, femu_conn_t *c) {
  uint32_t action = femu_wc_discard_action(c->wc_discard_rest, c->wc_discard_responded, true, c->wc_discard_after, c->peer_eof);
  if (action != FEMU_WC_DISCARD_CHANNEL) {
    (void)finish_discard(st, c);
    if (action == FEMU_WC_DISCARD_CLOSE) (void)femu_server_send_conn_raw(srv, c, NULL, 0U, true);
    else send_rest_discard(srv, c, true, true);
    return;
  }
  femu_slice_t origin = finish_discard(st, c);
  femu_wc_reply_t reply = {0};
  reply.status = 408U;
  reply.reason = "Request Timeout";
  reply.content_type = "application/json; charset=utf-8";
  reply.body = femu_slice_from_cstr("{\"error\":{\"code\":408,\"message\":\"request body was not received within "
                                   "the deadline\",\"status\":\"DEADLINE_EXCEEDED\"}}");
  send_reply(srv, c, origin, false, &reply);
}

void femu_fs_webchannel_tick(femu_server_t *srv) {
  wc_server_state_t *st = state_of(srv);
  if (st == NULL) return;
  uint64_t now_ms = monotonic_ms();
  if (st->pending_discards > 0U) {
    for (size_t i = 0U; i < srv->conn_high_water; i++) {
      femu_conn_t *c = &srv->conns[i];
      if (femu_wc_discard_due(c->active, c->wc_discard_remaining, c->wc_discard_deadline_ms, now_ms)) discard_expired(srv, st, c);
    }
  }
  femu_wc_tick(st->hub, now_ms);
}

void femu_fs_webchannel_conn_closed(femu_server_t *srv, femu_conn_t *c) {
  wc_server_state_t *st = state_of(srv);
  if (st == NULL) return;
  clear_pending_resume(st, c);
  if (c->wc_discard_deadline_ms != 0U) (void)finish_discard(st, c);
  if (!c->paused_webchannel) return;
  c->paused_webchannel = false;
  femu_wc_conn_closed(st->hub, c, monotonic_ms());
}

void femu_fs_webchannel_destroy(femu_server_t *srv) {
  wc_server_state_t *st = state_of(srv);
  if (st == NULL) return;
  femu_wc_hub_destroy(st->hub);
  free(st);
  srv->webchannel = NULL;
}

#endif
