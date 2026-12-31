/* The Realtime Database's port (fireemu-adapter-database/src/server.rs, fireemu/src/daemon.rs 395-440 and
 * database_rules.rs `credentials`): the daemon's options, and HTTP in and out around `femu_rtdb_rest_handle`.
 *
 * The Host and Origin guards and the body limit are the
 * product port's (femu_product_port.c). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_bearer.h"
#include "femu_auth_view.h"
#include "femu_rtdb_rest_read.h"
#include "femu_config_decide.h"
#include "femu_diagnostic.h"
#include "femu_services_internal.h"
#include "femu_session_scope.h"
#include "femu_crypto.h"
#include "femu_product_port.h"
#include "femu_functions_runtime.h"
#include "femu_rtdb_bytes.h"
#include "femu_rtdb_lp.h"
#include "femu_rtdb_rest.h"
#include "femu_rtdb_rules_store.h"
#include "femu_rtdb_ws.h"
#include "femu_rtdb_sse_query.h"
#include "femu_rtdb_sse_value.h"
#include "femu_rtdb_stream_scan.h"
#include "femu_rtdb_rest_scan.h"
#include "femu_rtdb_server_profile.h"
#include "femu_rtdb_server_stream.h"
#include "femu_rtdb_server_dispatch.h"
#include "femu_world_clone_rules.h"

_Static_assert(FEMU_RTDB_TOKEN_VALID == 0 && FEMU_RTDB_TOKEN_INVALID == 1 && FEMU_RTDB_TOKEN_RESOURCE_FAILURE == 2,
               "Server token outcomes must follow the service adapter");
_Static_assert(FEMU_RTDB_RULES_ALLOW_ALL == 0 && FEMU_RTDB_RULES_DENY_ALL == 1,
               "Server profile decisions must follow the rules mode");
_Static_assert(FEMU_PRODUCT_INITIAL_STARTED == 0 && FEMU_PRODUCT_INITIAL_FAILED == 1 && FEMU_PRODUCT_INITIAL_LIMIT == 2,
               "Initial stream actions must follow the product port");

/* The tag the reference mixes into the daemon seed for push ids (`cfg.seed ^ 0x5254_4442`), over its default seed:
 * `daemon.seed` is not carried by this build's configuration yet. */
#define RTDB_DEFAULT_SEED (42ULL ^ 0x52544442ULL)

typedef struct rtdb_subscription {
  struct rtdb_subscription *next;
  uint64_t resource_id;
  femu_conn_ref_t conn;
  femu_rtdb_path_t path;
  femu_rtdb_format_t format;
  femu_rtdb_sse_query_t *filter;
  bool anonymous;
  bool verified_account, named_account;
  femu_rtdb_access_t access;
  femu_arena_t identity;
  const femu_rtdb_json_t *claims;
  const femu_rtdb_json_t *expiry;
  const femu_rtdb_json_t *auth;
  size_t ns_len;
  uint8_t ns[FEMU_RTDB_NAMESPACE_MAX_BYTES];
} rtdb_subscription_t;

typedef struct rtdb_socket {
  struct rtdb_socket *next;
  femu_server_t *srv;
  femu_conn_ref_t conn;
  femu_rtdb_ws_t *ws;
  bool finishing;
} rtdb_socket_t;

typedef struct {
  femu_server_t *srv;
  rtdb_socket_t *sockets, *closed;
  bool dispatching;
  bool noted_project_mismatch;
  struct lp_session *polls;
  struct lp_reply *ready;
  femu_rtdb_db_t *db;
  rtdb_subscription_t *subscriptions;
  uint64_t subscription_serial;
  /* The rules the daemon's own default instance started with (`femu_rtdb_server_inherit_rules`); NULL without any. */
  uint8_t *startup_rules;
  size_t startup_rules_len;
} rtdb_server_t;

typedef struct {
  rtdb_server_t *server;
  femu_conn_ref_t conn;
  rtdb_subscription_t *prepared;
  int64_t now_ms;
} rtdb_observation_t;

femu_rtdb_db_t *femu_rtdb_server_db(void *ctx) { return ctx != NULL ? ((rtdb_server_t *)ctx)->db : NULL; }

static void rtdb_drain_closed(rtdb_server_t *server);
static int64_t now_millis(femu_server_t *srv);
static void rtdb_recheck_streams(void *ctx, femu_slice_t ns);
static void lp_close_namespace(rtdb_server_t *server, const femu_slice_t *project);

static bool owns_namespace(const void *ctx, const femu_slice_t *project, femu_slice_t ns) {
  const rtdb_server_t *server = ctx;
  femu_slice_t owner = femu_rtdb_namespace_project(ns);
  return port_scope_selected(project != NULL, project && femu_slice_eq(owner, *project),
                             !project && femu_session_is_named(&server->srv->services, owner));
}

/* `<project>-default-rtdb` in `buf`; empty for a name no instance can have. */
static femu_slice_t default_namespace(femu_slice_t project, uint8_t buf[FEMU_RTDB_NAMESPACE_MAX_BYTES]) {
  static const char suffix[] = "-default-rtdb";
  _Static_assert(sizeof(suffix) == 14U, "The namespace suffix occupies thirteen bytes");
  if (!port_delete_suffix(true, project.len, FEMU_RTDB_NAMESPACE_MAX_BYTES)) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, project.ptr, project.len);
  memcpy(buf + project.len, suffix, sizeof(suffix) - 1U);
  return femu_slice_from_bytes(buf, project.len + sizeof(suffix) - 1U);
}

void femu_rtdb_server_reset_scope(void *ctx, femu_slice_t project, bool deleting) {
  rtdb_server_t *server = ctx;
  if (!server || !server->db) return;
  (void)femu_rtdb_server_snapshot_restore(ctx, NULL, project.len ? &project : NULL);
  if (!deleting || !project.len) return;
  /* Rules may exist even if the namespace has never had a tree. A bare namespace that ends in the default suffix belongs
   * to the project before the suffix, not to the project of the same name. */
  if (owns_namespace(server, &project, project)) femu_rtdb_db_remove_namespace(server->db, project, true);
  uint8_t buf[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  if (!port_delete_suffix(deleting, project.len, sizeof(buf))) return;
  femu_rtdb_db_remove_namespace(server->db, default_namespace(project, buf), true);
}

static bool keep_startup_rules(rtdb_server_t *server, femu_slice_t text) {
  uint8_t *copy = (uint8_t *)malloc(text.len + 1U);
  if (copy == NULL) return false;
  if (text.len > 0U) memcpy(copy, text.ptr, text.len);
  free(server->startup_rules);
  server->startup_rules = copy;
  server->startup_rules_len = text.len;
  return true;
}

bool femu_rtdb_server_load_startup_rules(void *ctx, femu_slice_t ns, femu_slice_t text, char **detail, size_t *detail_len) {
  rtdb_server_t *server = ctx;
  *detail = NULL;
  *detail_len = 0U;
  if (server == NULL) return false;
  uint8_t buf[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  femu_slice_t project = femu_slice_from_cstr(server->srv->project_id);
  bool own = port_delete_suffix(true, project.len, sizeof(buf)) && femu_slice_eq(ns, default_namespace(project, buf));
  /* Stage the inheritance copy before publishing a change to live clients. */
  rtdb_server_t staged = {0};
  if (own && !keep_startup_rules(&staged, text)) return false;
  bool dispatching = server->dispatching;
  server->dispatching = true;
  int64_t now_ms = now_millis(server->srv);
  bool loaded = femu_rtdb_db_load_rules(server->db, now_ms, ns, text, detail, detail_len);
  if (loaded) {
    if (own) {
      free(server->startup_rules);
      server->startup_rules = staged.startup_rules;
      server->startup_rules_len = staged.startup_rules_len;
    }
    rtdb_observation_t obs = {.server = server, .now_ms = now_ms};
    rtdb_recheck_streams(&obs, ns);
  } else {
    free(staged.startup_rules);
  }
  server->dispatching = dispatching;
  rtdb_drain_closed(server);
  return loaded;
}

bool femu_rtdb_server_inherit_rules(void *ctx, femu_slice_t project) {
  rtdb_server_t *server = ctx;
  if (!server || !server->startup_rules) return true;
  uint8_t buf[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  return femu_rtdb_db_inherit_rules(server->db, default_namespace(project, buf),
                                    femu_slice_from_bytes(server->startup_rules, server->startup_rules_len));
}

bool femu_rtdb_server_clone_into(void *dst, const void *src) {
  rtdb_server_t *to = dst;
  const rtdb_server_t *from = src;
  uint32_t part = femu_world_part(from != NULL, to != NULL);
  if (part != FEMU_WORLD_PART_SHARED) return part == FEMU_WORLD_PART_NONE;
  if (from->startup_rules != NULL &&
      !keep_startup_rules(to, femu_slice_from_bytes(from->startup_rules, from->startup_rules_len))) return false;
  return femu_rtdb_db_clone_into(to->db, from->db);
}

femu_rtdb_snapshot_t *femu_rtdb_server_snapshot_capture(void *ctx, const femu_slice_t *project) {
  return femu_rtdb_db_snapshot_capture(femu_rtdb_server_db(ctx), project);
}

bool femu_rtdb_server_snapshot_reserve(void *ctx, const femu_rtdb_snapshot_t *snap, const femu_slice_t *project) {
  return femu_rtdb_db_snapshot_reserve(femu_rtdb_server_db(ctx), snap, project);
}

bool femu_rtdb_server_snapshot_restore(void *ctx, const femu_rtdb_snapshot_t *snap, const femu_slice_t *project) {
  rtdb_server_t *server = ctx;
  if (!server || !server->db) return true;
  /* Closing a connection can recycle the request arena that supplied the project. */
  uint8_t key[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  femu_slice_t stable;
  if (project) {
    if (!port_copy_name(project->ptr, project->len, key, sizeof(key))) return false;
    stable = femu_slice_from_bytes(key, project->len);
    project = &stable;
  }
  /* Drain only after traversal because an onDisconnect write can free the next socket. */
  bool dispatching = server->dispatching;
  server->dispatching = true;
  for (rtdb_subscription_t *sub = server->subscriptions, *next; sub != NULL; sub = next) {
    next = sub->next;
    if (owns_namespace(server, project, femu_slice_from_bytes(sub->ns, sub->ns_len)))
      (void)femu_product_close(server->srv, sub->conn);
  }
  for (rtdb_socket_t *s = server->sockets, *next; s != NULL; s = next) {
    next = s->next;
    if (owns_namespace(server, project, femu_rtdb_ws_namespace(s->ws)))
      (void)femu_product_close(server->srv, s->conn);
  }
  lp_close_namespace(server, project);
  server->dispatching = dispatching;
  rtdb_drain_closed(server);
  return femu_rtdb_db_snapshot_restore(server->db, snap, project);
}

void femu_rtdb_visit_resources(const void *ctx, femu_rtdb_root_fn visit, void *context) {
  const rtdb_server_t *server = ctx;
  if (!server) return;
  for (const rtdb_subscription_t *sub = server->subscriptions; sub; sub = sub->next)
    visit(context, femu_slice_from_bytes(sub->ns, sub->ns_len), sub->resource_id, 1, true);
  femu_rtdb_visit_listens(server->db, visit, context);
}

/* `project_of_instance`: the project of `<project>-default-rtdb`, the named session's project a bare namespace is called
 * after (`@firebase/rules-unit-testing` connects to that one), else the daemon's. */
static femu_slice_t project_of_instance(const void *ctx, femu_slice_t ns) {
  const femu_server_t *srv = ((const rtdb_server_t *)ctx)->srv;
  size_t project_len = femu_rtdb_namespace_project_len(ns.ptr, ns.len);
  if (project_len != ns.len || femu_session_is_named(&srv->services, ns)) return femu_slice_from_bytes(ns.ptr, project_len);
  return femu_slice_from_cstr(srv->project_id);
}

/* Whether `token` has the exact shape the SDK's `createMockUserToken` writes (jwt.rs `is_sdk_mock_token`): three
 * segments, a header that decodes to exactly `{"alg":"none","type":"JWT"}`, and an empty signature. */
static bool is_sdk_mock_token(femu_slice_t token, femu_arena_t *arena) {
  static const char k_header[] = "{\"alg\":\"none\",\"type\":\"JWT\"}";
  size_t first, second;
  if (femu_rtdb_rest_token_dots(token.ptr, token.len, &first, &second) != 2U || second + 1U != token.len) return false;
  femu_slice_t header;
  if (femu_base64url_decode(femu_slice_from_bytes(token.ptr, first), arena, &header) != FEMU_CRYPTO_OK) return false;
  return femu_slice_eq(header, femu_slice_from_cstr(k_header));
}

/* The strict profile's reading (database_rules.rs `credentials` with `TokenAcceptance::Verified`, jwt.rs
 * `verify_rules_token_for_project`): the token is verified as an ID token of the project (issuer, audience, expiry
 * without leeway, issue and sign-in times not in the future, the session epoch), then its account (it exists, is
 * not disabled, and the token is not older than a revocation); failing that, while unsigned ID tokens are allowed and
 * the session issues no signed ones, the SDK's exact mock token naming this project's audience and a subject
 * (`mock_fallback`). The accounts are those of the project's own store (`store_for`): a named session's are never looked
 * up among the daemon's. */
static bool verify_id_token_strict(rtdb_server_t *server, femu_slice_t token, femu_slice_t project, femu_i128_t now,
                                   femu_arena_t *arena, femu_rtdb_token_result_t *verification) {
  femu_services_t *svc = &server->srv->services;
  bool signs = femu_bearer_session_signs(svc);
  /* A session signature binds an unregistered instance to its project, so that one may use the daemon's store. */
  if (port_has_accounts(signs, femu_slice_eq(project, svc->project_id), femu_session_is_named(svc, project))) {
    femu_slice_t uid;
    femu_json_val_t claims;
    femu_session_store_scope_t store;
    if (!femu_session_store_enter(svc, project, arena, &store)) return false;
    bool verified = femu_auth_verify_callable_token(svc, project, token, now, arena, &uid, &claims);
    if (verified && verification) *verification = store.active ? FEMU_RTDB_TOKEN_NAMED_ACCOUNT : FEMU_RTDB_TOKEN_ACCOUNT;
    femu_session_store_leave(svc, &store);
    if (verified) return true;
  }
  if (!port_mock_fallback(arena->allocation_failed, svc->profile.auth_allow_unsigned_id_tokens, signs) ||
      !is_sdk_mock_token(token, arena)) {
    return false;
  }
  femu_jwt_verified_t mock;
  if (femu_jwt_decode_and_verify(token, femu_slice_from_bytes(NULL, 0U), true, arena, &mock) != FEMU_CRYPTO_OK ||
      mock.payload.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *aud = femu_json_object_get(&mock.payload, femu_slice_from_cstr("aud"));
  const femu_json_val_t *sub = femu_json_object_get(&mock.payload, femu_slice_from_cstr("sub"));
  return aud != NULL && aud->kind == FEMU_JSON_STRING && femu_slice_eq(aud->u.str_val, project) && sub != NULL &&
         sub->kind == FEMU_JSON_STRING;
}

/* The emulator profile's reading of a token of `project`, as Firestore's Rules read one. */
static femu_rtdb_token_result_t read_emulator_token(rtdb_server_t *server, femu_slice_t token, femu_slice_t project,
                                                    femu_i128_t now, femu_arena_t *arena, femu_slice_t *claims) {
  static const char k_bearer[] = "Bearer ";
  femu_cel_auth_t auth;
  bool admin = false;
  _Static_assert(sizeof(k_bearer) == 8U, "The service adapter reserves the scheme and a spare byte");
  size_t capacity = port_token_capacity(token.len, SIZE_MAX);
  if (!capacity) return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
  uint8_t *header = (uint8_t *)femu_arena_alloc(arena, capacity);
  if (header == NULL) return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
  memcpy(header, k_bearer, sizeof(k_bearer) - 1U);
  if (token.len > 0U) memcpy(header + sizeof(k_bearer) - 1U, token.ptr, token.len);
  memset(&auth, 0, sizeof(auth));
  femu_svc_err_t verified = femu_auth_extract_bearer_for_project_status(
      &server->srv->services, femu_slice_from_bytes(header, sizeof(k_bearer) - 1U + token.len), project,
      now, arena, &auth, &admin);
  /* `auth=owner` is not the owner credential: only an access token is. */
  uint32_t result = port_token_result(verified == FEMU_SVC_ERR_OOM, verified == FEMU_SVC_OK, admin, auth.present);
  if (result != FEMU_RTDB_TOKEN_VALID) return (femu_rtdb_token_result_t)result;
  return femu_rtdb_jwt_claims_text(token, arena, claims);
}

/* The emulator profile's reading of a token of the namespace's own project. An unsigned session takes a bare namespace as
 * the audience. With cross-project tokens allowed a bare namespace also takes the daemon's project. */
static femu_rtdb_token_result_t verify_emulator_token(rtdb_server_t *server, femu_slice_t token, femu_slice_t ns,
                                                      femu_slice_t project, femu_i128_t now, femu_arena_t *arena,
                                                      femu_slice_t *claims) {
  const femu_services_t *svc = &server->srv->services;
  if (!svc->profile.auth_allow_unsigned_id_tokens) {
    bool valid = verify_id_token_strict(server, token, project, now, arena, NULL);
    uint32_t result = port_token_result(arena->allocation_failed, valid, false, true);
    if (result != FEMU_RTDB_TOKEN_VALID) return (femu_rtdb_token_result_t)result;
    return femu_rtdb_jwt_claims_text(token, arena, claims);
  }
  if (femu_bearer_session_signs(svc)) return read_emulator_token(server, token, project, now, arena, claims);
  femu_slice_t audience = femu_rtdb_namespace_project(ns);
  femu_rtdb_token_result_t result = read_emulator_token(server, token, audience, now, arena, claims);
  if (result != FEMU_RTDB_TOKEN_INVALID || !svc->profile.auth_allow_cross_project_id_tokens ||
      audience.len != ns.len || femu_slice_eq(audience, svc->project_id)) return result;
  return read_emulator_token(server, token, svc->project_id, now, arena, claims);
}

/* `Credentials::id_tokens`: an `auth=` ID token is a user when the daemon's Auth accepts it as a token of the
 * project of the namespace: under strict as the reference verifies one (`verify_id_token_strict`), in the emulator
 * profile as Firestore's Rules read one. Only a token that names nobody this way is read as another project's, so
 * allowing those never refuses a token. Anything else names no one. */
static femu_rtdb_token_result_t verify_id_token(void *ctx, femu_slice_t token, femu_slice_t ns, int64_t now_ms, femu_arena_t *arena,
                            femu_slice_t *claims) {
  rtdb_server_t *server = (rtdb_server_t *)ctx;
  femu_i128_t now;
  if (!femu_i128_from_millis_checked(now_ms, &now)) return FEMU_RTDB_TOKEN_INVALID;
  femu_slice_t project = project_of_instance(server, ns);
  femu_services_t *svc = &server->srv->services;
  bool signs = femu_bearer_session_signs(svc);
  bool allow_cross = svc->profile.auth_allow_cross_project_id_tokens;
  bool strict = svc->profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED;
  if (strict) {
    femu_rtdb_token_result_t verification = FEMU_RTDB_TOKEN_VALID;
    if (verify_id_token_strict(server, token, project, now, arena, &verification)) {
      femu_rtdb_token_result_t result = femu_rtdb_jwt_claims_text(token, arena, claims);
      return result == FEMU_RTDB_TOKEN_VALID ? verification : result;
    }
    if (arena->allocation_failed) return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
  } else {
    femu_rtdb_token_result_t local = verify_emulator_token(server, token, ns, project, now, arena, claims);
    if (local != FEMU_RTDB_TOKEN_INVALID || !allow_cross) return local;
  }
  femu_bearer_result_t decoded;
  femu_bearer_verdict_t verdict = signs ? femu_bearer_decode(svc, token, arena, &decoded)
                                        : femu_bearer_decode_unsigned(token, arena, &decoded);
  if (arena->allocation_failed) return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
  if (verdict != FEMU_BEARER_OK) return FEMU_RTDB_TOKEN_INVALID;
  const femu_json_val_t *aud = femu_json_object_get(&decoded.claims, femu_slice_from_cstr("aud"));
  if (!aud || aud->kind != FEMU_JSON_STRING || !aud->u.str_val.len || femu_slice_eq(aud->u.str_val, project)) {
    return FEMU_RTDB_TOKEN_INVALID;
  }
  /* Only a known issuer can distinguish a foreign caller from an invalid credential.
   * A session signature can also bind an unregistered project to the shared store on opt-in. */
  if ((!allow_cross || !signs) && !femu_slice_eq(aud->u.str_val, svc->project_id) &&
      !femu_session_is_named(svc, aud->u.str_val)) {
    /* An unverified audience is diagnostic only. Never mark it as a verified foreign identity. */
    if (strict && !signs && femu_slice_eq(project, svc->project_id) &&
        aud->u.str_val.len < sizeof(server->srv->project_id) &&
        femu_config_auth_project_ok(aud->u.str_val.ptr, aud->u.str_val.len)) {
      if (!server->noted_project_mismatch) {
        server->noted_project_mismatch = true;
        femu_diagnostic_line("note: RTDB token aud '%.*s' differs from --project %s. Check the SDK project or use --project %.*s or --profile emulator.",
                             (int)aud->u.str_val.len, (const char *)aud->u.str_val.ptr, server->srv->project_id,
                             (int)aud->u.str_val.len, (const char *)aud->u.str_val.ptr);
      }
      return FEMU_RTDB_TOKEN_PROJECT_MISMATCH;
    }
    return FEMU_RTDB_TOKEN_INVALID;
  }
  femu_session_store_scope_t store;
  if (!femu_session_store_enter(svc, aud->u.str_val, arena, &store)) return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
  bool named = store.active;
  decoded.cross_project = true;
  femu_bearer_policy_t policy = {aud->u.str_val, femu_services_i128_to_ts(now).seconds, 0, true};
  bool valid = femu_bearer_check_claims(svc, &policy, arena, &decoded) == FEMU_BEARER_OK &&
               femu_bearer_check_account(svc, arena, &decoded) == FEMU_BEARER_OK;
  femu_session_store_leave(svc, &store);
  if (arena->allocation_failed) return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
  if (!valid) return FEMU_RTDB_TOKEN_INVALID;
  if (!allow_cross) return FEMU_RTDB_TOKEN_FOREIGN;
  femu_rtdb_token_result_t result = femu_rtdb_jwt_claims_text(token, arena, claims);
  if (!strict || result != FEMU_RTDB_TOKEN_VALID) return result;
  return named ? FEMU_RTDB_TOKEN_NAMED_ACCOUNT : FEMU_RTDB_TOKEN_ACCOUNT;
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
  options.rules = (femu_rtdb_rules_mode_t)port_profile(strict, profile->database_default_access_locked,
                                                       &options.inspect_needs_owner);
  options.unruled_denials = &srv->services.unruled_denials.database;
  if (strict) options.divergences = &srv->services.strict_divergences;
  options.denials = &srv->services.denials;
  options.credentials_strict = profile->token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED;
  options.owns_namespace = owns_namespace;
  options.scope_ctx = server;
  options.id_tokens = verify_id_token;
  options.id_tokens_ctx = server;
  options.appcheck = srv->services.appcheck;
  options.appcheck_project = project_of_instance;
  /* The owner credential is required under strict or with locked default access; otherwise the emulator profile
   * answers anyone, as the official emulator. */
  server->srv = srv;
  server->db = femu_rtdb_db_create(&options, RTDB_DEFAULT_SEED);
  if (server->db == NULL) {
    free(server);
    return NULL;
  }
  return server;
}

static void lp_destroy(rtdb_server_t *server);

static void rtdb_destroy(void *ctx) {
  rtdb_server_t *server = (rtdb_server_t *)ctx;
  if (server == NULL) return;
  lp_destroy(server);
  femu_rtdb_db_destroy(server->db);
  free(server->startup_rules);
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
    case 503U: return "Service Unavailable";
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

#define path_is(path, text) femu_rtdb_bytes_is((path).ptr, (path).len, FEMU_RTDB_LIT(text))

static bool rtdb_prepare_stream(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *path, femu_rtdb_format_t format,
                                 const femu_rtdb_query_t *query, bool anonymous, femu_rtdb_access_t access,
                                 femu_slice_t claims, femu_rtdb_token_result_t verification) {
  rtdb_observation_t *observation = (rtdb_observation_t *)ctx;
  rtdb_subscription_t *sub = (rtdb_subscription_t *)malloc(sizeof(*sub));
  if (sub == NULL) return false;
  *sub = (rtdb_subscription_t){.conn = observation->conn, .path = *path, .format = format,
                               .anonymous = anonymous, .access = access, .ns_len = ns.len};
  if (!port_copy_name(ns.ptr, ns.len, sub->ns, sizeof(sub->ns))) {
    free(sub);
    return false;
  }
  if (query != NULL) {
    sub->filter = femu_rtdb_sse_query_copy(query);
    if (sub->filter == NULL) {
      free(sub);
      return false;
    }
  }
  /* Rebuild the verified identity in stream-owned memory before the request arena expires. */
  if (access == FEMU_RTDB_ACCESS_USER || access == FEMU_RTDB_ACCESS_ADMIN_AS_USER) {
    bool strict = observation->server->srv->services.profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED;
    bool ok = femu_arena_init_bounded(&sub->identity, 0U, FEMU_RTDB_REST_ARENA_MAX_BYTES);
    if (ok && access == FEMU_RTDB_ACCESS_USER) {
      sub->named_account = verification == FEMU_RTDB_TOKEN_NAMED_ACCOUNT;
      sub->verified_account = sub->named_account || verification == FEMU_RTDB_TOKEN_ACCOUNT;
      bool oom;
      ok = femu_rtdb_auth_from_claims(claims, strict, &sub->identity, &sub->auth, &oom, &sub->claims);
      const femu_rtdb_json_t *exp = ok ? femu_rtdb_json_member(sub->claims, "exp") : NULL;
      /* Preserve emulator admission of tokens already expired when the stream opened. */
      if (exp && exp->kind == FEMU_RTDB_JSON_NUMBER &&
          (exp->number.is_double ? (double)observation->now_ms < exp->number.d * 1000.0
                                 : !rest_stream_expired(observation->now_ms, exp->number.i))) sub->expiry = exp;
    } else if (ok) {
      femu_rtdb_json_read_t read;
      ok = femu_rtdb_json_read(claims.ptr, claims.len, NULL, &sub->identity, &read) == FEMU_RTDB_JSON_READ_OK &&
           read.json->kind == FEMU_RTDB_JSON_OBJECT;
      if (ok) sub->auth = read.json;
    }
    if (!ok) {
      femu_arena_destroy(&sub->identity);
      free(sub->filter);
      free(sub);
      return false;
    }
  }
  observation->prepared = sub;
  return true;
}

static void remove_subscription(rtdb_server_t *server, rtdb_subscription_t *sub) {
  if (sub == NULL) return;
  rtdb_subscription_t **link = &server->subscriptions;
  while (*link != NULL && *link != sub) link = &(*link)->next;
  if (*link == sub) {
    *link = sub->next;
    if (sub->auth != NULL) femu_arena_destroy(&sub->identity);
    free(sub->filter);
    free(sub);
  }
}

static void rtdb_on_stream_exhausted(void *ctx, void *user) {
  remove_subscription((rtdb_server_t *)ctx, (rtdb_subscription_t *)user);
}

static void rtdb_cancel_stream(rtdb_server_t *server, femu_conn_ref_t conn) {
  static const char cancel[] = "event: cancel\ndata: Permission denied\n\n";
  const size_t len = sizeof(cancel) - 1U;
  uint8_t *event = (uint8_t *)malloc(len);
  if (event != NULL) {
    memcpy(event, cancel, len);
    (void)femu_product_stream_enqueue_owned(server->srv, conn, &event, len, len);
    free(event);
  }
  /* A full queue still drains and ends. The cancel, if admitted, is its final frame. */
  femu_product_stream_finish_queued(server->srv, conn);
}

static void rtdb_update_delivery_failed(rtdb_server_t *server, femu_conn_ref_t conn, bool anonymous) {
  if (anonymous) femu_product_stream_finish_queued(server->srv, conn);
  else femu_product_stream_exhaust(server->srv, conn);
}

static void rtdb_recheck_streams(void *ctx, femu_slice_t ns) {
  const rtdb_observation_t *observation = (const rtdb_observation_t *)ctx;
  rtdb_server_t *server = observation->server;
  for (rtdb_subscription_t *sub = server->subscriptions, *next; sub != NULL; sub = next) {
    next = sub->next; /* Closing a stream may release the current subscription. */
    if (sub->access == FEMU_RTDB_ACCESS_OWNER || !femu_rtdb_bytes_is(sub->ns, sub->ns_len, ns.ptr, ns.len)) continue;
    const femu_rtdb_json_t *exp = sub->expiry;
    bool expired = exp && (exp->number.is_double ? (double)observation->now_ms >= exp->number.d * 1000.0
                                                 : rest_stream_expired(observation->now_ms, exp->number.i));
    femu_services_t *svc = &server->srv->services;
    bool active = !expired;
    if (active && sub->verified_account) {
      femu_slice_t project = project_of_instance(server, ns);
      const femu_rtdb_json_t *aud = femu_rtdb_json_member(sub->claims, "aud");
      if (svc->profile.auth_allow_cross_project_id_tokens && aud && aud->kind == FEMU_RTDB_JSON_STRING)
        project = femu_slice_from_bytes(aud->text, aud->text_len);
      const femu_rtdb_json_t *uid = femu_rtdb_json_member(sub->claims, "sub");
      const femu_rtdb_json_t *time = femu_rtdb_json_member(sub->claims, "auth_time");
      const femu_rtdb_json_t *fb = femu_rtdb_json_member(sub->claims, "firebase");
      const femu_rtdb_json_t *tenant = fb && fb->kind == FEMU_RTDB_JSON_OBJECT ? femu_rtdb_json_member(fb, "tenant") : NULL;
      femu_slice_t scope = tenant && tenant->kind == FEMU_RTDB_JSON_STRING
          ? femu_slice_from_bytes(tenant->text, tenant->text_len) : (femu_slice_t){0};
      femu_arena_t arena;
      femu_session_store_scope_t store;
      active = false;
      if (femu_arena_init_bounded(&arena, 0U, FEMU_RTDB_REST_ARENA_MAX_BYTES)) {
        if (time && time->kind == FEMU_RTDB_JSON_NUMBER && !time->number.is_double &&
            (!sub->named_account || femu_session_is_named(svc, project)) &&
            femu_session_store_enter(svc, project, &arena, &store)) {
          active = femu_auth_view_account(svc, scope, femu_slice_from_bytes(uid->text, uid->text_len),
                                          &time->number.i, &arena) == FEMU_AUTH_VIEW_ACCOUNT_ACTIVE;
          femu_session_store_leave(svc, &store);
        }
        femu_arena_destroy(&arena);
      }
    }
    const femu_rtdb_query_t *query = sub->filter != NULL ? &sub->filter->query : NULL;
    if (!active || !femu_rtdb_rest_can_stream(server->db, ns, &sub->path, query, sub->auth, sub->access,
                                              observation->now_ms)) {
      rtdb_cancel_stream(server, sub->conn);
    }
  }
}

static bool rtdb_view_has_child(const femu_rtdb_json_t *view, femu_slice_t child) {
  if (view->kind != FEMU_RTDB_JSON_OBJECT) return false;
  for (size_t i = 0U; i < view->count; i++) {
    const femu_rtdb_member_t *member = &view->members[i];
    if (femu_rtdb_bytes_is(child.ptr, child.len, member->key, member->key_len)) return true;
  }
  return false;
}

/* A single strict descendant write may stay inside a child of both object views. All other filtered changes
 * replace the entire visible window. A NULL changed path represents a batch or a write above the subscription. */
static bool rtdb_stream_filter_change(rtdb_server_t *server, const rtdb_subscription_t *sub,
                                      const femu_rtdb_path_t *changed, const femu_rtdb_tree_t *before,
                                      const femu_rtdb_tree_t *after) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 0U, FEMU_RTDB_REST_ARENA_MAX_BYTES)) return false;
  femu_rtdb_query_result_t old_selection = {0}, new_selection = {0};
  const femu_rtdb_json_t *old_view, *new_view;
  const femu_rtdb_query_t *query = &sub->filter->query;
  bool ok = femu_rtdb_sse_view(before, &sub->path, sub->format, query, &arena, &old_selection, &old_view) &&
            femu_rtdb_sse_view(after, &sub->path, sub->format, query, &arena, &new_selection, &new_view);
  if (ok && !femu_rtdb_sse_equal(old_view, new_view, true)) {
    const uint8_t *key;
    size_t key_len;
    char printed[FEMU_RTDB_PATH_CAP_BYTES + 2U];
    femu_slice_t relative = femu_slice_from_cstr("/");
    const femu_rtdb_json_t *value = new_view;
    if (changed != NULL && femu_rtdb_path_key(changed, femu_rtdb_path_depth(&sub->path), &key, &key_len)) {
      femu_slice_t child = femu_slice_from_bytes(key, key_len);
      bool retained = rtdb_view_has_child(old_view, child);
      int action = port_child_action(retained, retained && rtdb_view_has_child(new_view, child),
                                     femu_rtdb_path_is_priority(changed));
      if (action != 0) {
        relative = femu_slice_from_bytes((const uint8_t *)printed,
                                         femu_rtdb_stream_event_path(&sub->path, changed, printed));
        ok = (action == 2
                  ? femu_rtdb_json_written_priority_at(after, changed, &arena, &value)
                  : femu_rtdb_json_output(after, changed, sub->format, &arena, &value)) == FEMU_RTDB_OK;
      }
    }
    femu_rtdb_text_t event = {0};
    ok = ok && femu_rtdb_sse_event(false, relative, value, &event) &&
         femu_product_stream_enqueue_owned(server->srv, sub->conn, &event.bytes, event.len, event.cap);
    femu_rtdb_text_free(&event);
  }
  femu_rtdb_query_result_destroy(&old_selection);
  femu_rtdb_query_result_destroy(&new_selection);
  femu_arena_destroy(&arena);
  return ok;
}

/* For a containing subscription, pushes count unconditionally and other writes compare the raw value,
 * counting null writes even when already absent. Otherwise compare the subscription's output across this commit. */
static bool rtdb_stream_change(rtdb_server_t *server, const rtdb_subscription_t *sub, const femu_rtdb_path_t *path,
                               const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after, bool inside, bool push) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 0U, FEMU_RTDB_REST_ARENA_MAX_BYTES)) return false;
  const femu_rtdb_json_t *new_view = NULL;
  bool ok = true;
  bool different = inside && push;
  if (!different) {
    const femu_rtdb_json_t *old_view;
    if (inside) {
      ok = femu_rtdb_json_value_at(after, path, &arena, &new_view) == FEMU_RTDB_OK &&
           femu_rtdb_json_value_at(before, path, &arena, &old_view) == FEMU_RTDB_OK;
    } else {
      ok = femu_rtdb_json_output(after, &sub->path, sub->format, &arena, &new_view) == FEMU_RTDB_OK &&
           femu_rtdb_json_output(before, &sub->path, sub->format, &arena, &old_view) == FEMU_RTDB_OK;
    }
    int decision = port_stream_action(ok, inside, ok && inside && new_view->kind == FEMU_RTDB_JSON_NULL);
    if (decision == 1) {
      different = true;
    } else if (decision == 0) {
      femu_rtdb_text_t old_text = {0}, new_text = {0};
      ok = femu_rtdb_json_render(old_view, FEMU_RTDB_JSON_COMPACT, &old_text) &&
           femu_rtdb_json_render(new_view, FEMU_RTDB_JSON_COMPACT, &new_text);
      different = ok && !femu_slice_eq(femu_slice_from_bytes(old_text.bytes, old_text.len),
                                       femu_slice_from_bytes(new_text.bytes, new_text.len));
      femu_rtdb_text_free(&old_text);
      femu_rtdb_text_free(&new_text);
    }
  }
  femu_rtdb_text_t event = {0};
  if (different) {
    char printed[FEMU_RTDB_PATH_CAP_BYTES + 2U];
    femu_slice_t relative = femu_slice_from_cstr("/");
    const femu_rtdb_json_t *value = new_view;
    if (inside) {
      relative = femu_slice_from_bytes((const uint8_t *)printed,
                                       femu_rtdb_stream_event_path(&sub->path, path, printed));
      ok = femu_rtdb_json_output(after, path, sub->format, &arena, &value) == FEMU_RTDB_OK;
    }
    ok = ok && femu_rtdb_sse_event(false, relative, value, &event) &&
         femu_product_stream_enqueue_owned(server->srv, sub->conn, &event.bytes, event.len, event.cap);
  }
  femu_rtdb_text_free(&event);
  femu_arena_destroy(&arena);
  return ok;
}

static void rtdb_observe_set(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *path,
                             const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after, bool push) {
  rtdb_server_t *server = ((rtdb_observation_t *)ctx)->server;
  rtdb_recheck_streams(ctx, ns);
  bool priority = femu_rtdb_path_is_priority(path);
  for (rtdb_subscription_t *sub = server->subscriptions, *next; sub != NULL; sub = next) {
    /* Sending can close this socket and remove its subscription. */
    next = sub->next;
    bool filtered = sub->filter != NULL;
    bool same = (!priority || filtered) && femu_rtdb_bytes_is(sub->ns, sub->ns_len, ns.ptr, ns.len);
    bool inside = same && femu_rtdb_path_contains(&sub->path, path);
    int action = port_set_action(priority, filtered, same, inside,
                                 same && !inside && femu_rtdb_path_contains(path, &sub->path));
    if (action == 0) continue;
    femu_conn_ref_t conn = sub->conn;
    bool anonymous = sub->anonymous;
    bool ok = action == 1 ? rtdb_stream_change(server, sub, path, before, after, inside, push)
                          : rtdb_stream_filter_change(server, sub, action == 2 ? path : NULL, before, after);
    if (!ok) rtdb_update_delivery_failed(server, conn, anonymous);
  }
}

enum {
  PATCH_EFFECT_UNKNOWN,
  PATCH_EFFECT_UNCHANGED,
  PATCH_EFFECT_CHANGED,
  PATCH_EFFECT_OOM
};
_Static_assert(PATCH_EFFECT_UNCHANGED == 1 && PATCH_EFFECT_CHANGED == 2 && PATCH_EFFECT_OOM == 3,
               "The effect cache and stream actions must agree");

static uint8_t patch_effect(const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after, const femu_rtdb_path_t *path) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 0U, FEMU_RTDB_REST_ARENA_MAX_BYTES)) return PATCH_EFFECT_OOM;
  const femu_rtdb_json_t *old_view, *new_view;
  bool loaded = femu_rtdb_json_value_at(after, path, &arena, &new_view) == FEMU_RTDB_OK;
  bool removed = loaded && new_view->kind == FEMU_RTDB_JSON_NULL;
  bool previous = loaded && !removed && femu_rtdb_json_value_at(before, path, &arena, &old_view) == FEMU_RTDB_OK;
  uint8_t effect = port_patch_effect(loaded, removed, previous, previous && femu_rtdb_sse_value_equal(old_view, new_view));
  femu_arena_destroy(&arena);
  return effect;
}

/* Entries reached from the subscription are strict descendants of prefix when projected into a patch object. */
static bool rtdb_stream_patch_entries(rtdb_server_t *server, const rtdb_subscription_t *sub, const femu_rtdb_path_t *base,
                                      const femu_rtdb_path_t *paths, size_t count, const femu_rtdb_tree_t *after,
                                      const uint8_t *effects, size_t member_count) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 0U, FEMU_RTDB_REST_ARENA_MAX_BYTES)) return false;
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)femu_arena_calloc(&arena, member_count, sizeof(*members));
  bool ok = members != NULL;
  bool contain_base = femu_rtdb_path_contains(&sub->path, base);
  const femu_rtdb_path_t *prefix = contain_base ? base : &sub->path;
  size_t skip = femu_rtdb_path_suffix_offset(prefix->len);
  size_t at = 0U;
  for (size_t i = 0U; ok && i < count; i++) {
    const femu_rtdb_path_t *path = &paths[i];
    if (effects[i] != PATCH_EFFECT_CHANGED || !femu_rtdb_path_contains(&sub->path, path)) continue;
    const femu_rtdb_json_t *value;
    femu_rtdb_err_t err = femu_rtdb_path_is_priority(path)
        ? femu_rtdb_json_written_priority_at(after, path, &arena, &value)
        : femu_rtdb_json_output(after, path, sub->format, &arena, &value);
    if (err != FEMU_RTDB_OK) {
      ok = false;
    } else {
      size_t next, suffix;
      ok = port_member_slot(skip, path->len, at, member_count, &next, &suffix);
      if (ok) {
        members[at] = (femu_rtdb_member_t){path->text + skip, suffix, value};
        at = next;
      }
    }
  }
  femu_rtdb_text_t event = {0};
  if (ok) {
    char text[FEMU_RTDB_PATH_CAP_BYTES + 2U];
    femu_slice_t path = femu_slice_from_cstr("/");
    if (contain_base) {
      path = femu_slice_from_bytes((const uint8_t *)text, femu_rtdb_stream_event_path(&sub->path, base, text));
    }
    femu_rtdb_json_t data = {.kind = FEMU_RTDB_JSON_OBJECT, .count = at, .members = members};
    ok = femu_rtdb_sse_event(true, path, &data, &event) &&
         femu_product_stream_enqueue_owned(server->srv, sub->conn, &event.bytes, event.len, event.cap);
  }
  femu_rtdb_text_free(&event);
  femu_arena_destroy(&arena);
  return ok;
}

static bool rtdb_stream_patch(rtdb_server_t *server, const rtdb_subscription_t *sub, const femu_rtdb_path_t *base,
                              const femu_rtdb_path_t *paths, size_t count, const femu_rtdb_tree_t *before,
                              const femu_rtdb_tree_t *after, uint8_t *effects) {
  size_t descendants = 0U;
  for (size_t i = 0U; i < count; i++) {
    const femu_rtdb_path_t *path = &paths[i];
    bool covers_subscription = femu_rtdb_path_contains(path, &sub->path);
    if (!covers_subscription && !femu_rtdb_path_contains(&sub->path, path)) continue;
    if (effects == NULL) return false;
    if (effects[i] == PATCH_EFFECT_UNKNOWN) effects[i] = patch_effect(before, after, path);
    size_t next;
    int action = port_patch_update(effects[i], covers_subscription, descendants, count, &next);
    if (action < 0) return false;
    if (action == 1) return rtdb_stream_change(server, sub, &sub->path, before, after, false, false);
    descendants = next;
  }
  return descendants == 0U || rtdb_stream_patch_entries(server, sub, base, paths, count, after, effects, descendants);
}

static void rtdb_observe_patch(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *base, const femu_rtdb_path_t *paths,
                               size_t count, const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after) {
  rtdb_server_t *server = ((rtdb_observation_t *)ctx)->server;
  rtdb_recheck_streams(ctx, ns);
  uint8_t *effects = NULL;
  bool tried = false;
  for (rtdb_subscription_t *sub = server->subscriptions, *next; sub != NULL; sub = next) {
    next = sub->next;
    bool same = femu_rtdb_bytes_is(sub->ns, sub->ns_len, ns.ptr, ns.len);
    bool above = same && femu_rtdb_path_contains(base, &sub->path);
    int route = port_patch_route(same, above, same && !above && femu_rtdb_path_contains(&sub->path, base),
                                 sub->filter != NULL);
    if (route == 0) continue;
    femu_conn_ref_t conn = sub->conn;
    if (route == 1) {
      for (size_t i = 0U; i < count; i++) {
        if (!femu_rtdb_path_contains(&paths[i], &sub->path) && !femu_rtdb_path_contains(&sub->path, &paths[i])) continue;
        bool anonymous = sub->anonymous;
        if (!rtdb_stream_filter_change(server, sub, NULL, before, after)) {
          rtdb_update_delivery_failed(server, conn, anonymous);
        }
        break;
      }
      continue;
    }
    if (!tried) {
      effects = (uint8_t *)calloc(count, sizeof(*effects));
      tried = true;
    }
    bool anonymous = sub->anonymous;
    if (!rtdb_stream_patch(server, sub, base, paths, count, before, after, effects)) {
      rtdb_update_delivery_failed(server, conn, anonymous);
    }
  }
  free(effects);
}

static femu_rtdb_rest_observer_t rtdb_observer(rtdb_observation_t *obs) {
  uint32_t mode = port_observers(obs->server->subscriptions != NULL, femu_fn_database_enabled(obs->server->srv->fn_rt));
  bool active = mode == 1U || mode == 3U;
  return (femu_rtdb_rest_observer_t){
      .ctx = obs, .prepare_stream = rtdb_prepare_stream,
      .admit = mode >= 2U ? femu_fn_database_publish : NULL,
      .admit_ctx = obs->server->srv->fn_rt,
      .read_permissions_changed = active ? rtdb_recheck_streams : NULL,
      .committed_set = active ? rtdb_observe_set : NULL,
      .committed_patch = active ? rtdb_observe_patch : NULL,
  };
}

static void rtdb_drain_closed(rtdb_server_t *server);
#include "femu_rtdb_lp.inc"

/* A flush can synchronously close any recipient. Finish the current fanout before publishing disconnect writes. */
static void rtdb_drain_closed(rtdb_server_t *server) {
  if (server->dispatching) return;
  server->dispatching = true;
  for (;;) {
    if (lp_dispose_closed(server)) continue;
    /* Finish any subscriber whose outbound notification failed (e.g. OOM during fanout). */
    bool reaped = false;
    for (rtdb_socket_t *s = server->sockets; s != NULL; ) {
      rtdb_socket_t *next = s->next;
      if (port_begin_finish(&s->finishing, !s->finishing && femu_rtdb_ws_failed(s->ws))) {
        femu_product_ws_finish(server->srv, s->conn);
        reaped = true;
      }
      s = next;
    }
    int action = port_drain_action(server->closed != NULL, reaped);
    if (action == 0) break;
    if (action == 1) continue;
    while (server->closed) {
      rtdb_socket_t *socket = server->closed;
      server->closed = socket->next;
      rtdb_observation_t obs = {.server = server, .now_ms = now_millis(server->srv)};
      femu_rtdb_rest_observer_t observer = rtdb_observer(&obs);
      femu_rtdb_ws_disconnect(socket->ws, obs.now_ms, &observer);
      free(socket);
    }
  }
  server->dispatching = false;
  lp_flush(server);
}

static void rtdb_on_close(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, void *user) {
  (void)srv;
  rtdb_server_t *server = ctx;
  for (rtdb_socket_t **link = &server->sockets; *link; link = &(*link)->next) {
    rtdb_socket_t *socket = *link;
    if (!lp_same_connection(socket->conn.index, socket->conn.gen, conn.index, conn.gen)) continue;
    *link = socket->next;
    socket->next = server->closed;
    server->closed = socket;
    rtdb_drain_closed(server);
    return;
  }
  lp_abandon(server, conn);
  remove_subscription(server, user);
}

static bool rtdb_send_frame(void *ctx, femu_slice_t frame) {
  rtdb_socket_t *socket = ctx;
  if (femu_product_ws_send(socket->srv, socket->conn, FEMU_WS_OP_TEXT, frame)) return true;
  (void)femu_product_close(socket->srv, socket->conn);
  return false;
}

static void rtdb_on_message(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, femu_ws_msg_kind_t kind,
                            femu_slice_t payload) {
  if (kind != FEMU_WS_MSG_TEXT) return;
  rtdb_server_t *server = ctx;
  void **user = femu_product_conn_user(srv, conn);
  rtdb_socket_t *socket = user ? *user : NULL;
  if (!socket) return;
  rtdb_observation_t obs = {.server = server, .conn = conn, .now_ms = now_millis(srv)};
  femu_rtdb_rest_observer_t observer = rtdb_observer(&obs);
  server->dispatching = true;
  int code = femu_rtdb_ws_receive(socket->ws, payload, obs.now_ms, &observer);
  uint16_t close;
  int action = port_message_action(code, &close);
  if (action < 0) femu_product_ws_finish(srv, conn);
  else if (action > 0) (void)femu_product_ws_close(srv, conn, close);
  server->dispatching = false;
  rtdb_drain_closed(server);
}

static femu_product_verdict_t rtdb_upgrade(rtdb_server_t *server, femu_conn_ref_t conn, const femu_http1_req_t *req) {
  femu_server_t *srv = server->srv;
  femu_slice_t key, host = {0}, name = {0}, version = {0}, path;
  if (!femu_http1_get_header(req, "sec-websocket-key", &key)) {
    (void)femu_product_ws_accept(srv, conn, req);
    return FEMU_PRODUCT_REPLIED;
  }
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 0, FEMU_RTDB_REST_ARENA_MAX_BYTES)) return FEMU_PRODUCT_REPLIED;
  femu_rtdb_params_t params;
  uint8_t ns[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  size_t len = 0;
  bool parsed = femu_rtdb_escapes_well_formed(req->target.ptr, req->target.len) &&
                femu_rtdb_split_target(req->target, &arena, &path, &params);
  bool has_host = femu_http1_get_header(req, "host", &host);
  bool has_ns = parsed && femu_rtdb_param(&params, "ns", &name);
  bool valid = parsed && femu_rtdb_namespace_route(has_ns, name, has_host, host, femu_slice_from_cstr("fake-server"),
                                                  ns, sizeof(ns), &len);
  bool v5 = valid && femu_rtdb_param(&params, "v", &version) && path_is(version, "5");
  femu_arena_destroy(&arena);
  int action = port_upgrade(valid, valid && femu_product_ws_accept(srv, conn, req), v5);
  if (action < 0) return FEMU_PRODUCT_DECLINED;
  if (action == 0) return FEMU_PRODUCT_REPLIED;
  if (action == 1) {
    const char *shutdown = "{\"t\":\"c\",\"d\":{\"t\":\"s\",\"d\":\"Version error. Please make sure you are using the latest Firebase library\"}}";
    (void)femu_product_ws_send(srv, conn, FEMU_WS_OP_TEXT, femu_slice_from_cstr(shutdown));
    femu_product_ws_finish(srv, conn);
    return FEMU_PRODUCT_UPGRADED;
  }
  rtdb_socket_t *socket = calloc(1, sizeof(*socket));
  if (!socket) {
    (void)femu_product_close(srv, conn);
    return FEMU_PRODUCT_UPGRADED;
  }
  socket->conn = conn;
  socket->srv = srv;
  socket->next = server->sockets;
  server->sockets = socket;
  *femu_product_conn_user(srv, conn) = socket;
  server->dispatching = true;
  socket->ws = femu_rtdb_ws_open(server->db, femu_slice_from_bytes(ns, len), host, now_millis(srv), rtdb_send_frame, socket);
  if (!socket->ws) (void)femu_product_close(srv, conn);
  server->dispatching = false;
  rtdb_drain_closed(server);
  return FEMU_PRODUCT_UPGRADED;
}

static femu_product_verdict_t rtdb_on_request(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                              const femu_http1_req_t *req) {
  rtdb_server_t *server = (rtdb_server_t *)ctx;
  femu_rtdb_response_t response;
  femu_rtdb_header_t headers[FEMU_HTTP1_MAX_HEADERS];
  femu_rtdb_request_t request;
  rtdb_observation_t observation = {.server = server, .conn = conn, .now_ms = now_millis(srv)};
  const femu_rtdb_rest_observer_t observer = rtdb_observer(&observation);
  int route = port_route(req->path_raw.ptr, req->path_raw.len);
  if (route == 1 && femu_product_is_ws_upgrade(req)) {
    femu_product_verdict_t verdict = rtdb_upgrade(server, conn, req);
    if (verdict != FEMU_PRODUCT_DECLINED) return verdict;
  }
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
  bool held = false;
  server->dispatching = true;
  if (route == 2) {
    held = lp_request(server, conn, req, &response);
  } else {
    femu_rtdb_rest_handle_observed(server->db, &request, observation.now_ms, srv->conns[conn.index].remote_peer, &observer, &response);
  }
  server->dispatching = false;
  rtdb_drain_closed(server);
  if (held) return lp_holder(server, conn) ? FEMU_PRODUCT_HELD : FEMU_PRODUCT_REPLIED;
  femu_http_header_t out[FEMU_RTDB_RESPONSE_MAX_HEADERS];
  const char *content_type = NULL;
  size_t count = 0U;
  for (size_t i = 0U; i < response.header_count; i++) {
    size_t next;
    bool content = content_type == NULL && strcmp(response.headers[i].name, "Content-Type") == 0;
    if (port_take_header(content_type != NULL, content, count, i, response.header_count, &next)) {
      content_type = response.headers[i].value;
      continue;
    }
    out[count].name = femu_slice_from_cstr(response.headers[i].name);
    out[count].value = femu_slice_from_cstr(response.headers[i].value);
    count = next;
  }
  if (response.stream) {
    rtdb_subscription_t *sub = observation.prepared;
    void **user = femu_product_conn_user(srv, conn);
    if (sub != NULL) {
      sub->next = server->subscriptions;
      server->subscription_serial = port_subscription_serial(server->subscription_serial);
      sub->resource_id = server->subscription_serial;
      server->subscriptions = sub;
      *user = sub;
    }
    femu_product_stream_connection_t connection = srv->services.profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED
                                                      ? FEMU_PRODUCT_STREAM_CONNECTION_CLOSE
                                                      : FEMU_PRODUCT_STREAM_CONNECTION_IMPLICIT;
    femu_product_initial_result_t result = femu_product_stream_begin_owned_initial(
        srv, conn, response.status, reason_of(response.status), content_type, out, count, connection,
        &response.body.bytes, response.body.len, response.body.cap);
    femu_rtdb_response_free(&response);
    int initial = port_initial(result);
    if (initial == 1) {
      *user = NULL;
      remove_subscription(server, sub);
      const femu_http_header_t headers[] = {
          {femu_slice_from_cstr("Access-Control-Allow-Origin"), femu_slice_from_cstr("*")},
          {femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("no-cache")},
      };
      (void)femu_product_reply(srv, conn, 500U, reason_of(500U), "application/json; charset=utf-8",
                               headers, sizeof(headers) / sizeof(headers[0]),
                               femu_slice_from_cstr("{\n  \"error\" : \"Internal server error: out of memory\"\n}\n"),
                               req->keep_alive);
      return FEMU_PRODUCT_REPLIED;
    }
    if (initial < 0) (void)femu_product_close(srv, conn);
    return FEMU_PRODUCT_STREAMING;
  }
  (void)femu_product_reply(srv, conn, response.status, reason_of(response.status), content_type, out, count,
                           femu_slice_from_bytes(response.body.bytes, response.body.len), req->keep_alive);
  femu_rtdb_response_free(&response);
  return FEMU_PRODUCT_REPLIED;
}

static const uint8_t rtdb_sse_keepalive[] = "event: keep-alive\ndata: null\n\n";

const femu_product_ops_t femu_rtdb_product_ops = {
    .name = "database",
    /* The reference's `ServerConfig::max_body_bytes` (production's REST limit is 256 MB). */
    .max_body_bytes = FEMU_RTDB_REST_MAX_BODY_BYTES,
    /* An answer may be as large as the largest the handler makes, with its head. */
    .max_pending_bytes = FEMU_RTDB_REST_MAX_RESPONSE_BYTES + 65536U,
    /* The SSE renderer starts at 128 bytes, doubles and adds no NUL; a legal singleton fits this power-of-two cap. */
    .max_retained_initial_bytes = FEMU_RTDB_REST_MAX_RESPONSE_BYTES,
    /* ServerConfig::keep_alive and stream_queue in the Rust database adapter. */
    .stream_keepalive = {rtdb_sse_keepalive, sizeof(rtdb_sse_keepalive) - 1U},
    .stream_keepalive_ms = 30000U,
    .stream_keepalive_capacity = 1024U,
    .create = rtdb_create,
    .destroy = rtdb_destroy,
    .on_request = rtdb_on_request,
    .on_tick = lp_tick,
    .on_hold_expired = lp_expire,
    .on_stream_exhausted = rtdb_on_stream_exhausted,
    .on_ws_message = rtdb_on_message,
    .on_close = rtdb_on_close,
};
