#include "femu_eventarc_port.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_arena.h"
#include "femu_clock.h"
#include "femu_eventarc.h"
#include "femu_eventarc_channels.h"
#include "femu_eventarc_strict.h"
#include "femu_functions_runtime.h"
#include "femu_product_registry.h"
#include "femu_server.h"

typedef struct {
  femu_ea_registry_t registry;
  femu_ea_channel_store_t *channels;
  femu_ea_oauth_entry_t *oauth_entries;
  size_t oauth_count;
  bool oauth_configured;
} femu_ea_port_ctx_t;

static _Atomic uint64_t g_ea_req_counter = 0ULL;

static void make_request_id(char out[17]) {
  uint64_t secs = (uint64_t)time(NULL);
  uint64_t cnt = atomic_fetch_add_explicit(&g_ea_req_counter, 1ULL, memory_order_relaxed);
  snprintf(out, 17U, "%010llx%06llx",
           (unsigned long long)(secs & 0xffffffffffULL),
           (unsigned long long)(cnt & 0xffffffULL));
}

static bool req_header(const femu_http1_req_t *req, const char *name, femu_slice_t *out) {
  size_t nlen = strlen(name);
  for (size_t i = 0U; i < req->header_count; i++) {
    if (req->headers[i].name.len != nlen) continue;
    bool eq = true;
    for (size_t j = 0U; j < nlen; j++) {
      char a = (char)req->headers[i].name.ptr[j];
      char b = name[j];
      if (a >= 'A' && a <= 'Z') a = (char)(a + ('a' - 'A'));
      if (b >= 'A' && b <= 'Z') b = (char)(b + ('a' - 'A'));
      if (a != b) {
        eq = false;
        break;
      }
    }
    if (eq) {
      *out = req->headers[i].value;
      return true;
    }
  }
  return false;
}

static const char *http_reason(uint16_t status) {
  switch (status) {
    case 200U: return "OK";
    case 400U: return "Bad Request";
    case 401U: return "Unauthorized";
    case 403U: return "Forbidden";
    case 404U: return "Not Found";
    case 409U: return "Conflict";
    case 413U: return "Payload Too Large";
    case 429U: return "Too Many Requests";
    case 500U: return "Internal Server Error";
    case 501U: return "Not Implemented";
    default: return "Error";
  }
}

static bool extract_bearer(const femu_http1_req_t *req, char *out, size_t cap) {
  femu_slice_t v;
  if (!req_header(req, "authorization", &v)) return false;
  /* Match Rust HeaderValue::to_str(): reject non-visible-ASCII / invalid bytes as absent. */
  for (size_t i = 0U; i < v.len; i++) {
    uint8_t b = v.ptr[i];
    if (b < 0x20U || b > 0x7EU) {
      if (b != '\t') return false;
    }
  }
  if (v.len < 7U) return false;
  static const char k_b[] = "bearer ";
  for (size_t i = 0U; i < 7U; i++) {
    char c = (char)v.ptr[i];
    if (c >= 'A' && c <= 'Z') c = (char)(c + ('a' - 'A'));
    if (c != k_b[i]) return false;
  }
  const uint8_t *p = v.ptr + 7U;
  size_t n = v.len - 7U;
  while (n > 0U && (*p == ' ' || *p == '\t')) { p++; n--; }
  while (n > 0U && (p[n - 1U] == ' ' || p[n - 1U] == '\t')) n--;
  if (n == 0U || n >= cap) return false;
  memcpy(out, p, n);
  out[n] = '\0';
  return true;
}

static bool ea_now_ns(femu_server_t *srv, uint64_t *out_ns) {
  struct timespec ts;
  if (!srv->clock.following) {
    clock_gettime(CLOCK_MONOTONIC, &ts);
    femu_i128_t mono = femu_i128_from_i64((int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec);
    femu_i128_t v = femu_vclock_sample(&srv->clock, mono);
    if (v.hi != 0) return false;
    *out_ns = v.lo;
    return true;
  }
  clock_gettime(CLOCK_REALTIME, &ts);
  if (ts.tv_sec < 0) return false;
  *out_ns = (uint64_t)ts.tv_sec * FEMU_EA_NANOS_PER_SECOND + (uint64_t)ts.tv_nsec;
  return true;
}

static void *ea_port_create(femu_server_t *srv) {
  femu_ea_port_ctx_t *ctx = calloc(1U, sizeof(*ctx));
  if (!ctx) return NULL;
  femu_ea_registry_init(&ctx->registry, FEMU_EA_MAX_REGISTERED_TRIGGERS, FEMU_EA_MAX_REGISTERED_TRIGGER_BYTES);
  ctx->channels = femu_ea_channel_store_create();
  if (!ctx->channels) {
    femu_ea_registry_destroy(&ctx->registry);
    free(ctx);
    return NULL;
  }
  const femu_profile_t *prof = &srv->services.profile;
  if (prof->eventarc_oauth_configured) {
    ctx->oauth_configured = true;
    ctx->oauth_count = prof->eventarc_oauth_count;
    if (ctx->oauth_count > 0U) {
      ctx->oauth_entries = calloc(ctx->oauth_count, sizeof(*ctx->oauth_entries));
      if (!ctx->oauth_entries) {
        femu_ea_channel_store_destroy(ctx->channels);
        femu_ea_registry_destroy(&ctx->registry);
        free(ctx);
        return NULL;
      }
      for (size_t i = 0U; i < ctx->oauth_count; i++) {
        memcpy(ctx->oauth_entries[i].digest, prof->eventarc_oauth_creds[i].digest, 32U);
        ctx->oauth_entries[i].has_cloud_platform = prof->eventarc_oauth_creds[i].has_cloud_platform;
      }
    }
  }
  return ctx;
}

static void ea_port_destroy(void *raw) {
  femu_ea_port_ctx_t *ctx = (femu_ea_port_ctx_t *)raw;
  if (!ctx) return;
  femu_ea_registry_destroy(&ctx->registry);
  femu_ea_channel_store_destroy(ctx->channels);
  free(ctx->oauth_entries);
  free(ctx);
}

void femu_eventarc_sync_manifest(femu_server_t *srv, const femu_fn_registry_t *manifest) {
  if (!srv || !srv->product_ctx[FEMU_PRODUCT_EVENTARC]) return;
  femu_ea_port_ctx_t *ctx = (femu_ea_port_ctx_t *)srv->product_ctx[FEMU_PRODUCT_EVENTARC];
  femu_ea_registry_clear(&ctx->registry);
  if (!manifest) return;

  for (uint32_t i = 0U; i < manifest->count; i++) {
    const femu_fn_def_t *def = &manifest->defs[i];
    if (def->kind != FEMU_FN_TRIG_ALERT && def->kind != FEMU_FN_TRIG_EVENTARC) continue;

    bool is_google = (def->kind == FEMU_FN_TRIG_ALERT) || (strcmp(def->eventarc_channel, FEMU_EA_GOOGLE_CHANNEL) == 0);
    const char *ev_type = def->kind == FEMU_FN_TRIG_ALERT ? FEMU_FN_ALERT_EVENT : def->eventarc_event_type;
    const char *channel = is_google ? FEMU_EA_GOOGLE_CHANNEL : def->eventarc_channel;

    femu_ea_buf_t b;
    femu_ea_buf_init(&b, 256U);
    femu_ea_buf_puts(&b, "{\"eventTrigger\":{\"eventType\":");
    femu_ea_buf_put_json_str(&b, ev_type, strlen(ev_type));
    femu_ea_buf_puts(&b, ",\"eventFilters\":");
    if (def->kind == FEMU_FN_TRIG_ALERT) {
      femu_ea_buf_puts(&b, "{\"alerttype\":");
      femu_ea_buf_put_json_str(&b, def->alert_type, strlen(def->alert_type));
      if (def->alert_has_app) {
        femu_ea_buf_puts(&b, ",\"appid\":");
        femu_ea_buf_put_json_str(&b, def->alert_app, strlen(def->alert_app));
      }
      femu_ea_buf_putc(&b, '}');
    } else if (def->eventarc_filters_json && def->eventarc_filters_json[0] != '\0') {
      femu_ea_buf_puts(&b, def->eventarc_filters_json);
    } else {
      femu_ea_buf_puts(&b, "{}");
    }
    femu_ea_buf_puts(&b, ",\"service\":");
    const char *svc = is_google ? "firebasealerts.googleapis.com" : "eventarc.googleapis.com";
    femu_ea_buf_put_json_str(&b, svc, strlen(svc));
    if (!is_google) {
      femu_ea_buf_puts(&b, ",\"channel\":");
      femu_ea_buf_put_json_str(&b, channel, strlen(channel));
    }
    femu_ea_buf_puts(&b, "}}");

    char trig_name[512];
    if (is_google) {
      snprintf(trig_name, sizeof(trig_name), "%s-%s-0", def->region, def->name);
    } else {
      snprintf(trig_name, sizeof(trig_name), "%s-%s-0-%s", def->region, def->name, channel);
    }

    if (!b.oom) {
      femu_ea_parsed_trigger_t parsed;
      char err[256];
      if (femu_ea_parse_trigger(srv->project_id, trig_name, (const uint8_t *)b.buf, b.len, &parsed, err, sizeof(err))) {
        if (!femu_ea_registry_register_parsed(&ctx->registry, srv->project_id, trig_name, &parsed, def->name, err, sizeof(err))) {
          femu_ea_parsed_trigger_free(&parsed);
        }
      }
    }
    femu_ea_buf_free(&b);
  }
}

static femu_product_verdict_t reply_simple(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req,
                                           uint16_t status, const char *ctype, const char *body, size_t blen,
                                           const char *extra_hdr_name, const char *extra_hdr_val,
                                           bool add_cors, femu_slice_t origin) {
  femu_http_header_t hdrs[4];
  size_t nh = 0U;
  if (extra_hdr_name && extra_hdr_val) {
    hdrs[nh].name = femu_slice_from_cstr(extra_hdr_name);
    hdrs[nh].value = femu_slice_from_cstr(extra_hdr_val);
    nh++;
  }
  if (add_cors && origin.ptr && origin.len > 0U) {
    hdrs[nh].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
    hdrs[nh].value = origin;
    nh++;
    hdrs[nh].name = femu_slice_from_cstr("Vary");
    hdrs[nh].value = femu_slice_from_cstr("Origin");
    nh++;
  }
  (void)femu_product_reply(srv, conn, status, http_reason(status), ctype, nh ? hdrs : NULL, nh,
                           femu_slice_from_bytes((const uint8_t *)body, blen), req->keep_alive);
  return FEMU_PRODUCT_REPLIED;
}

static femu_product_verdict_t reply_strict_outcome(femu_server_t *srv, femu_conn_ref_t conn,
                                                   const femu_http1_req_t *req, const femu_ea_strict_outcome_t *o) {
  return reply_simple(srv, conn, req, o->status, "application/json; charset=UTF-8",
                      o->body ? o->body : "{}\n", o->body ? o->body_len : 3U,
                      o->www_authenticate ? "WWW-Authenticate" : NULL, o->www_authenticate,
                      false, (femu_slice_t){0});
}

static int dispatch_published(femu_server_t *srv, femu_ea_port_ctx_t *ctx, const char *channel,
                              const femu_ea_published_event_t *evs, size_t count, uint32_t *delivered) {
  *delivered = 0U;
  if (!srv->fn_rt || count == 0U) return 0;
  return femu_fn_eventarc_dispatch(srv->fn_rt, &ctx->registry, channel, evs, count, delivered);
}

static femu_product_verdict_t handle_strict(femu_server_t *srv, femu_ea_port_ctx_t *ctx, femu_conn_ref_t conn,
                                            const femu_http1_req_t *req, const femu_ea_strict_route_t *route,
                                            const char *query) {
  char bearer_buf[4096];
  bool has_bearer = extract_bearer(req, bearer_buf, sizeof(bearer_buf));
  char req_id[17];
  make_request_id(req_id);

  femu_ea_strict_ctx_t sctx;
  memset(&sctx, 0, sizeof(sctx));
  sctx.auth_production = srv->services.profile.eventarc_authentication_production;
  sctx.oauth.configured = ctx->oauth_configured;
  sctx.oauth.entries = ctx->oauth_entries;
  sctx.oauth.count = ctx->oauth_count;
  for (size_t i = 0U; i < srv->services.profile.auth_project_number_count; i++) {
    if (femu_slice_eq(srv->services.profile.auth_project_numbers[i].project,
                      femu_slice_from_cstr(srv->project_id))) {
      sctx.has_project_number = true;
      sctx.project_number = srv->services.profile.auth_project_numbers[i].number;
      break;
    }
  }

  uint64_t now_ns = 0ULL;
  if (!ea_now_ns(srv, &now_ns)) {
    femu_ea_strict_outcome_t clk_err;
    femu_ea_strict_failure(400U, "INVALID_ARGUMENT",
                           "The pinned clock is outside the Eventarc channel timestamp range.", &clk_err);
    femu_product_verdict_t v = reply_strict_outcome(srv, conn, req, &clk_err);
    femu_ea_strict_outcome_free(&clk_err);
    return v;
  }

  femu_ea_strict_world_t world = {
      .project = srv->project_id,
      .request_id = req_id,
      .registry = &ctx->registry,
      .channels = ctx->channels,
      .now_ns = now_ns,
  };
  femu_ea_strict_input_t input = {
      .route = route,
      .query = query,
      .bearer = has_bearer ? bearer_buf : NULL,
      .body = req->body.ptr,
      .body_len = req->body.len,
  };

  femu_ea_strict_outcome_t outcome;
  femu_ea_strict_evaluate(&input, &world, &sctx, &outcome);
  if (outcome.kind == FEMU_EA_OUTCOME_ANSWER) {
    femu_product_verdict_t v = reply_strict_outcome(srv, conn, req, &outcome);
    femu_ea_strict_outcome_free(&outcome);
    return v;
  }

  /* Outcome::Deliver */
  femu_ea_published_event_t *pub = outcome.event_count ? calloc(outcome.event_count, sizeof(*pub)) : NULL;
  if (outcome.event_count && !pub) {
    femu_ea_strict_outcome_free(&outcome);
    femu_ea_strict_outcome_t err_o;
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", &err_o);
    femu_product_verdict_t v = reply_strict_outcome(srv, conn, req, &err_o);
    femu_ea_strict_outcome_free(&err_o);
    return v;
  }
  size_t pub_count = 0U;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) {
    free(pub);
    femu_ea_strict_outcome_free(&outcome);
    femu_ea_strict_outcome_t err_o;
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", &err_o);
    femu_product_verdict_t v = reply_strict_outcome(srv, conn, req, &err_o);
    femu_ea_strict_outcome_free(&err_o);
    return v;
  }
  bool convert_oom = false;
  bool convert_err = false;
  for (size_t i = 0U; i < outcome.event_count; i++) {
    femu_json_val_t ev_val;
    femu_json_err_t pst = femu_json_parse_preserve_number_kinds(
        femu_slice_from_cstr(outcome.events_json[i]), &arena, &ev_val);
    if (pst != FEMU_JSON_OK) {
      if (pst == FEMU_JSON_ERR_OOM) convert_oom = true;
      else convert_err = true;
      break;
    }
    char err[256];
    bool oom = false;
    if (femu_ea_convert(&ev_val, true, &pub[pub_count], &oom, err, sizeof(err))) {
      pub_count++;
    } else {
      if (oom) convert_oom = true;
      else convert_err = true;
      break;
    }
  }
  femu_arena_destroy(&arena);
  if (convert_oom || convert_err) {
    for (size_t i = 0U; i < pub_count; i++) femu_ea_published_event_free(&pub[i]);
    free(pub);
    femu_ea_strict_outcome_free(&outcome);
    femu_ea_strict_outcome_t err_o;
    femu_ea_strict_failure(500U, "INTERNAL", convert_oom ? "out of memory" : "failed to convert CloudEvent", &err_o);
    femu_product_verdict_t v = reply_strict_outcome(srv, conn, req, &err_o);
    femu_ea_strict_outcome_free(&err_o);
    return v;
  }

  uint32_t delivered = 0U;
  int rc = dispatch_published(srv, ctx, outcome.channel, pub, pub_count, &delivered);
  for (size_t i = 0U; i < pub_count; i++) femu_ea_published_event_free(&pub[i]);
  free(pub);
  femu_ea_strict_outcome_free(&outcome);

  if (rc == 0) {
    return reply_simple(srv, conn, req, 200U, "application/json; charset=UTF-8", "{}\n", 3U, NULL, NULL,
                        false, (femu_slice_t){0});
  }
  femu_ea_strict_outcome_t err_o;
  if (rc == 1) femu_ea_strict_failure(429U, "RESOURCE_EXHAUSTED", "Eventarc delivery capacity exceeded", &err_o);
  else if (rc == 2) femu_ea_strict_failure(400U, "INVALID_ARGUMENT", "Invalid event", &err_o);
  else femu_ea_strict_failure(500U, "INTERNAL", "Eventarc registry unavailable", &err_o);
  femu_product_verdict_t v = reply_strict_outcome(srv, conn, req, &err_o);
  femu_ea_strict_outcome_free(&err_o);
  return v;
}

static femu_product_verdict_t handle_emulator_publish(femu_server_t *srv, femu_ea_port_ctx_t *ctx,
                                                      femu_conn_ref_t conn, const femu_http1_req_t *req,
                                                      const char *channel, femu_slice_t origin) {
  bool is_google = strcmp(channel, FEMU_EA_GOOGLE_CHANNEL) == 0;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) {
    return reply_simple(srv, conn, req, 500U, "text/plain; charset=utf-8", "Internal Server Error", 21U,
                        NULL, NULL, is_google, origin);
  }
  femu_json_val_t doc;
  femu_json_err_t pst = femu_json_parse_preserve_number_kinds(req->body, &arena, &doc);
  if (pst == FEMU_JSON_ERR_OOM) {
    femu_arena_destroy(&arena);
    return reply_simple(srv, conn, req, 500U, "text/plain; charset=utf-8", "Internal Server Error", 21U,
                        NULL, NULL, is_google, origin);
  }
  if (pst != FEMU_JSON_OK || doc.kind != FEMU_JSON_OBJECT) {
    femu_arena_destroy(&arena);
    return reply_simple(srv, conn, req, 400U, "text/plain; charset=utf-8", "Bad Request", 11U,
                        NULL, NULL, is_google, origin);
  }
  const femu_json_val_t *jevs = femu_json_object_get(&doc, femu_slice_from_cstr("events"));
  if (!jevs || jevs->kind != FEMU_JSON_ARRAY) {
    femu_arena_destroy(&arena);
    return reply_simple(srv, conn, req, 400U, "text/plain; charset=utf-8", "Bad Request", 11U,
                        NULL, NULL, is_google, origin);
  }

  size_t total = jevs->u.array_val.count;
  femu_ea_published_event_t *pub = total ? calloc(total, sizeof(*pub)) : NULL;
  if (total && !pub) {
    femu_arena_destroy(&arena);
    return reply_simple(srv, conn, req, 500U, "text/plain; charset=utf-8", "Internal Server Error", 21U,
                        NULL, NULL, is_google, origin);
  }
  size_t pub_count = 0U;
  bool refused = false;
  bool convert_oom = false;
  for (size_t i = 0U; i < total; i++) {
    const femu_json_val_t *ev = &jevs->u.array_val.items[i];
    if (femu_ea_missing_type(ev)) {
      refused = true;
      break;
    }
    char err[256];
    bool oom = false;
    bool ok = is_google ? femu_ea_accept_verbatim(ev, &pub[pub_count], &oom, err, sizeof(err))
                        : femu_ea_convert(ev, false, &pub[pub_count], &oom, err, sizeof(err));
    if (ok) pub_count++;
    else if (oom) {
      convert_oom = true;
      break;
    }
  }
  if (convert_oom) {
    for (size_t i = 0U; i < pub_count; i++) femu_ea_published_event_free(&pub[i]);
    free(pub);
    femu_arena_destroy(&arena);
    return reply_simple(srv, conn, req, 500U, "text/plain; charset=utf-8", "Internal Server Error", 21U,
                        NULL, NULL, is_google, origin);
  }

  uint32_t delivered = 0U;
  int rc = dispatch_published(srv, ctx, channel, pub, pub_count, &delivered);
  for (size_t i = 0U; i < pub_count; i++) femu_ea_published_event_free(&pub[i]);
  free(pub);
  femu_arena_destroy(&arena);

  if (rc == 0) {
    if (refused) {
      return reply_simple(srv, conn, req, 400U, "text/plain; charset=utf-8", "Bad Request", 11U,
                          NULL, NULL, is_google, origin);
    }
    return reply_simple(srv, conn, req, 200U, "text/plain; charset=utf-8", "OK", 2U,
                        NULL, NULL, is_google, origin);
  }
  if (rc == 1) {
    return reply_simple(srv, conn, req, 429U, "text/plain; charset=utf-8",
                        "Eventarc delivery capacity exceeded", 35U, NULL, NULL, is_google, origin);
  }
  if (rc == 2) {
    return reply_simple(srv, conn, req, 400U, "text/plain; charset=utf-8", "Bad Request", 11U,
                        NULL, NULL, is_google, origin);
  }
  return reply_simple(srv, conn, req, 500U, "text/plain; charset=utf-8",
                      "Eventarc registry unavailable", 29U, NULL, NULL, is_google, origin);
}

static femu_product_verdict_t ea_on_request(femu_server_t *srv, void *raw_ctx, femu_conn_ref_t conn,
                                            const femu_http1_req_t *req) {
  femu_ea_port_ctx_t *ctx = (femu_ea_port_ctx_t *)raw_ctx;
  char method[16];
  size_t mlen = req->method.len < sizeof(method) - 1U ? req->method.len : sizeof(method) - 1U;
  memcpy(method, req->method.ptr, mlen);
  method[mlen] = '\0';

  char path_buf[4096];
  const char *query = NULL;
  const uint8_t *qmark = memchr(req->target.ptr, '?', req->target.len);
  size_t plen = qmark ? (size_t)(qmark - req->target.ptr) : req->target.len;
  if (plen >= sizeof(path_buf)) {
    return reply_simple(srv, conn, req, 404U, "text/plain; charset=utf-8", "Not Found", 9U,
                        NULL, NULL, false, (femu_slice_t){0});
  }
  memcpy(path_buf, req->target.ptr, plen);
  path_buf[plen] = '\0';

  char query_buf[4096];
  char *query_heap = NULL;
  if (qmark) {
    size_t qlen = req->target.len - plen - 1U;
    if (qlen < sizeof(query_buf)) {
      memcpy(query_buf, qmark + 1U, qlen);
      query_buf[qlen] = '\0';
      query = query_buf;
    } else {
      query_heap = malloc(qlen + 1U);
      if (!query_heap) {
        return reply_simple(srv, conn, req, 500U, "text/plain; charset=utf-8", "Internal Server Error", 21U,
                            NULL, NULL, false, (femu_slice_t){0});
      }
      memcpy(query_heap, qmark + 1U, qlen);
      query_heap[qlen] = '\0';
      query = query_heap;
    }
  }

  femu_slice_t origin = {0};
  (void)req_header(req, "origin", &origin);

  if (srv->services.profile.kind == FEMU_PROFILE_STRICT) {
    femu_ea_strict_route_t sroute;
    if (femu_ea_strict_route(method, path_buf, &sroute)) {
      femu_product_verdict_t v = handle_strict(srv, ctx, conn, req, &sroute, query);
      free(query_heap);
      return v;
    }
  }
  free(query_heap);

  femu_ea_route_t eroute;
  if (!femu_ea_route_emulator(path_buf, &eroute)) {
    return reply_simple(srv, conn, req, 404U, "text/plain; charset=utf-8", "Not Found", 9U,
                        NULL, NULL, false, origin);
  }

  if (eroute.kind == FEMU_EA_ROUTE_GET_TRIGGERS && strcmp(method, "GET") == 0) {
    char *json = NULL;
    size_t jlen = 0U;
    if (!femu_ea_registry_as_json(&ctx->registry, &json, &jlen)) {
      return reply_simple(srv, conn, req, 500U, "text/plain; charset=utf-8",
                          "Eventarc registry unavailable", 29U, NULL, NULL, true, origin);
    }
    femu_product_verdict_t v = reply_simple(srv, conn, req, 200U, "application/json", json, jlen,
                                            NULL, NULL, true, origin);
    free(json);
    return v;
  }

  if (eroute.kind == FEMU_EA_ROUTE_PUBLISH && strcmp(method, "POST") == 0) {
    return handle_emulator_publish(srv, ctx, conn, req, eroute.channel, origin);
  }

  if ((eroute.kind == FEMU_EA_ROUTE_REGISTER || eroute.kind == FEMU_EA_ROUTE_REMOVE) &&
      strcmp(method, "POST") == 0) {
    if (req->body.len > FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES) {
      return reply_simple(srv, conn, req, 413U, "text/plain; charset=utf-8", "Payload Too Large", 17U,
                          NULL, NULL, false, origin);
    }
    femu_ea_parsed_trigger_t parsed;
    char err[512];
    bool ok = femu_ea_parse_trigger(eroute.project, eroute.trigger, req->body.ptr, req->body.len,
                                    &parsed, err, sizeof(err));
    if (ok) {
      if (eroute.kind == FEMU_EA_ROUTE_REGISTER) {
        const char *fn = srv->fn_rt ? femu_fn_eventarc_resolve_fn(srv->fn_rt, eroute.project,
                                                                  eroute.trigger, &parsed)
                                    : NULL;
        ok = femu_ea_registry_register_parsed(&ctx->registry, eroute.project, eroute.trigger,
                                              &parsed, fn, err, sizeof(err));
      } else {
        ok = femu_ea_registry_remove_parsed(&ctx->registry, eroute.project, eroute.trigger,
                                            &parsed, err, sizeof(err));
      }
      femu_ea_parsed_trigger_free(&parsed);
    }
    if (ok) {
      return reply_simple(srv, conn, req, 200U, "application/json", "{\"res\":\"OK\"}", 12U,
                          NULL, NULL, false, origin);
    }
    femu_ea_buf_t b;
    femu_ea_buf_init(&b, 128U);
    femu_ea_buf_puts(&b, "{\"error\":");
    femu_ea_buf_put_json_str(&b, err, strlen(err));
    femu_ea_buf_putc(&b, '}');
    uint16_t err_status = (strcmp(err, "out of memory") == 0) ? 500U : 400U;
    femu_product_verdict_t v = reply_simple(srv, conn, req, err_status, "application/json",
                                            b.buf ? b.buf : "{\"error\":\"error\"}",
                                            b.buf ? b.len : 17U, NULL, NULL, false, origin);
    femu_ea_buf_free(&b);
    return v;
  }

  return reply_simple(srv, conn, req, 404U, "text/plain; charset=utf-8", "Not Found", 9U,
                      NULL, NULL, false, origin);
}

const femu_product_ops_t femu_eventarc_product_ops = {
    .name = "eventarc",
    .max_body_bytes = 32U * 1024U * 1024U,
    .create = ea_port_create,
    .destroy = ea_port_destroy,
    .on_request = ea_on_request,
};
