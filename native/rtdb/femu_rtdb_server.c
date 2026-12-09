/* The Realtime Database's port (fireemu-adapter-database/src/server.rs, fireemu/src/daemon.rs 395-440 and
 * database_rules.rs `credentials`): the daemon's options, and HTTP in and out around `femu_rtdb_rest_handle`.
 *
 * The port listens on loopback only, so no peer is remote. The Host and Origin guards and the body limit are the
 * product port's (femu_product_port.c). The realtime protocol (`/.ws`, `/.lp`) is answered by the interim refusal
 * until RTDB-7 serves it. */

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_product_port.h"
#include "femu_rtdb_rest.h"

/* The tag the reference mixes into the daemon seed for push ids (`cfg.seed ^ 0x5254_4442`), over its default seed:
 * `daemon.seed` is not carried by this build's configuration yet. */
#define RTDB_DEFAULT_SEED (42ULL ^ 0x52544442ULL)

typedef struct {
  femu_server_t *srv;
  femu_rtdb_db_t *db;
} rtdb_server_t;

femu_rtdb_db_t *femu_rtdb_server_db(void *ctx) { return ctx != NULL ? ((rtdb_server_t *)ctx)->db : NULL; }

/* `project_of_instance`: the project of `<project>-default-rtdb`, else the daemon's. */
static femu_slice_t project_of_instance(const femu_server_t *srv, femu_slice_t ns) {
  static const char k_suffix[] = "-default-rtdb";
  size_t suffix_len = sizeof(k_suffix) - 1U;
  if (ns.len > suffix_len && memcmp(ns.ptr + ns.len - suffix_len, k_suffix, suffix_len) == 0) {
    return femu_slice_from_bytes(ns.ptr, ns.len - suffix_len);
  }
  return femu_slice_from_cstr(srv->project_id);
}

/* `Credentials::id_tokens`: an `auth=` ID token is a user when the daemon's Auth verifies it as a token of the
 * project of the namespace, as Firestore's Rules verify one. Anything else names no one. */
static bool verify_id_token(void *ctx, femu_slice_t token, femu_slice_t ns, int64_t now_ms, femu_arena_t *arena,
                            femu_slice_t *claims) {
  static const char k_bearer[] = "Bearer ";
  rtdb_server_t *server = (rtdb_server_t *)ctx;
  femu_i128_t now;
  femu_cel_auth_t auth;
  bool admin = false;
  if (!femu_i128_from_millis_checked(now_ms, &now)) return false;
  uint8_t *header = (uint8_t *)femu_arena_alloc(arena, sizeof(k_bearer) + token.len);
  if (header == NULL) return false;
  memcpy(header, k_bearer, sizeof(k_bearer) - 1U);
  if (token.len > 0U) memcpy(header + sizeof(k_bearer) - 1U, token.ptr, token.len);
  memset(&auth, 0, sizeof(auth));
  if (!femu_auth_extract_bearer_for_project(&server->srv->services,
                                            femu_slice_from_bytes(header, sizeof(k_bearer) - 1U + token.len),
                                            project_of_instance(server->srv, ns), now, arena, &auth, &admin)) {
    return false;
  }
  /* `auth=owner` is not the owner credential: only an access token is. */
  if (admin || !auth.present) return false;
  return femu_rtdb_jwt_claims_text(token, arena, claims);
}

static void *rtdb_create(femu_server_t *srv) {
  const femu_profile_t *profile = &srv->services.profile;
  bool strict = profile->kind == FEMU_PROFILE_STRICT;
  rtdb_server_t *server = (rtdb_server_t *)calloc(1U, sizeof(*server));
  if (server == NULL) return NULL;
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  /* Strict answers the REST shapes production was recorded answering where the official emulator differs. */
  femu_rtdb_options_init(&options.core, strict);
  options.rules = profile->database_default_access_locked ? FEMU_RTDB_RULES_DENY_ALL : FEMU_RTDB_RULES_ALLOW_ALL;
  options.credentials_strict = profile->token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED;
  options.id_tokens = verify_id_token;
  options.id_tokens_ctx = server;
  /* The owner credential is required under strict or with locked default access; otherwise the emulator profile
   * answers anyone, as the official emulator. */
  options.inspect_needs_owner = strict || profile->database_default_access_locked;
  server->srv = srv;
  server->db = femu_rtdb_db_create(&options, RTDB_DEFAULT_SEED);
  if (server->db == NULL) {
    free(server);
    return NULL;
  }
  return server;
}

static void rtdb_destroy(void *ctx) {
  rtdb_server_t *server = (rtdb_server_t *)ctx;
  if (server == NULL) return;
  femu_rtdb_db_destroy(server->db);
  free(server);
}

static const char *reason_of(uint16_t status) {
  switch (status) {
    case 200U: return "OK";
    case 204U: return "No Content";
    case 304U: return "Not Modified";
    case 400U: return "Bad Request";
    case 401U: return "Unauthorized";
    case 403U: return "Forbidden";
    case 404U: return "Not Found";
    case 405U: return "Method Not Allowed";
    case 412U: return "Precondition Failed";
    case 413U: return "Payload Too Large";
    default: return "Internal Server Error";
  }
}

/* The daemon's clock in milliseconds (`clock_millis`). */
static int64_t now_millis(femu_server_t *srv) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  femu_i128_t now = femu_vclock_sample(&srv->clock, femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec));
  return (int64_t)(femu_i128_to_native(now) / 1000000);
}

static bool path_is(femu_slice_t path, const char *text) {
  size_t len = strlen(text);
  return path.len == len && memcmp(path.ptr, text, len) == 0;
}

static femu_product_verdict_t rtdb_on_request(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                              const femu_http1_req_t *req) {
  rtdb_server_t *server = (rtdb_server_t *)ctx;
  femu_rtdb_response_t response;
  femu_rtdb_header_t headers[FEMU_HTTP1_MAX_HEADERS];
  femu_rtdb_request_t request;
  memset(&response, 0, sizeof(response));
  for (size_t i = 0U; i < req->header_count; i++) {
    headers[i].name = req->headers[i].name;
    headers[i].value = req->headers[i].value;
  }
  request.method = req->method;
  request.target = req->target;
  request.headers = headers;
  request.header_count = req->header_count;
  request.body = req->body;
  if (path_is(req->path_raw, "/.ws") || path_is(req->path_raw, "/.lp")) {
    femu_rtdb_rest_pending(FEMU_RTDB_PENDING_STREAM, &response);
  } else {
    femu_rtdb_rest_handle(server->db, &request, now_millis(srv), false, &response);
  }
  femu_http_header_t out[FEMU_RTDB_RESPONSE_MAX_HEADERS];
  const char *content_type = NULL;
  size_t count = 0U;
  for (size_t i = 0U; i < response.header_count; i++) {
    if (content_type == NULL && strcmp(response.headers[i].name, "Content-Type") == 0) {
      content_type = response.headers[i].value;
      continue;
    }
    out[count].name = femu_slice_from_cstr(response.headers[i].name);
    out[count].value = femu_slice_from_cstr(response.headers[i].value);
    count++;
  }
  (void)femu_product_reply(srv, conn, response.status, reason_of(response.status), content_type, out, count,
                           femu_slice_from_bytes(response.body.bytes, response.body.len), req->keep_alive);
  femu_rtdb_response_free(&response);
  return FEMU_PRODUCT_REPLIED;
}

const femu_product_ops_t femu_rtdb_product_ops = {
    .name = "database",
    /* The reference's `ServerConfig::max_body_bytes` (production's REST limit is 256 MB). */
    .max_body_bytes = FEMU_RTDB_REST_MAX_BODY_BYTES,
    /* An answer may be as large as the largest the handler makes, with its head. */
    .max_pending_bytes = FEMU_RTDB_REST_MAX_RESPONSE_BYTES + 65536U,
    .create = rtdb_create,
    .destroy = rtdb_destroy,
    .on_request = rtdb_on_request,
};
