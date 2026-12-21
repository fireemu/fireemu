#include "femu_eventarc_strict.h"
#include "femu_google_json.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_crypto.h"
#include "femu_eventarc_ordered.inc"

#define EVENTARC_SERVICE "eventarc.googleapis.com"
#define PUBLISHING_SERVICE "eventarcpublishing.googleapis.com"
#define MAX_ECHO 1024U
#define DEFAULT_PAGE_SIZE 100U /* femu_ea_page_size of 0 */

_Static_assert(FEMU_EA_STRICT_ROUTE_PUBLISH == 1 && FEMU_EA_STRICT_ROUTE_GET_CHANNEL == 2 &&
                   FEMU_EA_STRICT_ROUTE_LIST_CHANNELS == 3 && FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL == 4 &&
                   FEMU_EA_STRICT_ROUTE_DELETE_CHANNEL == 5 && FEMU_EA_STRICT_ROUTE_GET_OPERATION == 6,
               "femu_ea_strict_channel and femu_ea_strict_collection return these routes");
_Static_assert(FEMU_EA_CRED_MISSING == 0 && FEMU_EA_CRED_MALFORMED == 1 && FEMU_EA_CRED_JWT == 2 &&
                   FEMU_EA_CRED_WELL_FORMED == 3,
               "femu_ea_token_kind returns these kinds");
_Static_assert(FEMU_EA_CHANGE_DONE == 0 && FEMU_EA_CHANGE_CONFLICT == 1 && FEMU_EA_CHANGE_FAILED == 2,
               "femu_ea_change_status reads these changes");
_Static_assert(FEMU_EA_STRICT_MAX_EVENTS == 100U && FEMU_EA_STRICT_MAX_ATTRIBUTES == 100U &&
                   FEMU_EA_STRICT_MAX_ATTR_KEY_BYTES == 256U && FEMU_EA_STRICT_MAX_EVENT_BYTES == 524288U &&
                   sizeof(FEMU_EA_CLOUD_EVENT_TYPE_URL) - 1U == 48U,
               "the limits of the femu_eventarc_rules.h kernels");

/* The last location uses the implicit terminator of the literal. Each entry has exactly one NUL delimiter. */
static const uint8_t k_locations[] =
    "africa-south1\0asia-east1\0asia-east2\0asia-northeast1\0"
    "asia-northeast2\0asia-northeast3\0asia-south1\0asia-south2\0"
    "asia-southeast1\0asia-southeast2\0australia-southeast1\0australia-southeast2\0"
    "europe-central2\0europe-north1\0europe-southwest1\0europe-west1\0"
    "europe-west10\0europe-west12\0europe-west2\0europe-west3\0"
    "europe-west4\0europe-west6\0europe-west8\0europe-west9\0"
    "global\0me-central1\0me-central2\0me-west1\0"
    "northamerica-northeast1\0northamerica-northeast2\0southamerica-east1\0southamerica-west1\0"
    "us-central1\0us-east1\0us-east4\0us-east5\0"
    "us-south1\0us-west1\0us-west2\0us-west3\0"
    "us-west4";

typedef struct {
  const char *service;
  const char *method;
} ea_rpc_t;

static const ea_rpc_t k_rpc[] = {
    [FEMU_EA_STRICT_ROUTE_NONE] = {EVENTARC_SERVICE, ""},
    [FEMU_EA_STRICT_ROUTE_PUBLISH] = {PUBLISHING_SERVICE, "google.cloud.eventarc.publishing.v1.Publisher.PublishEvents"},
    [FEMU_EA_STRICT_ROUTE_GET_CHANNEL] = {EVENTARC_SERVICE, "google.cloud.eventarc.v1.Eventarc.GetChannel"},
    [FEMU_EA_STRICT_ROUTE_LIST_CHANNELS] = {EVENTARC_SERVICE, "google.cloud.eventarc.v1.Eventarc.ListChannels"},
    [FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL] = {EVENTARC_SERVICE, "google.cloud.eventarc.v1.Eventarc.CreateChannel"},
    [FEMU_EA_STRICT_ROUTE_DELETE_CHANNEL] = {EVENTARC_SERVICE, "google.cloud.eventarc.v1.Eventarc.DeleteChannel"},
    [FEMU_EA_STRICT_ROUTE_GET_OPERATION] = {EVENTARC_SERVICE, "google.longrunning.Operations.GetOperation"},
};
_Static_assert(sizeof(k_rpc) / sizeof(k_rpc[0]) == 7U, "femu_ea_rpc_index covers every metadata row");

bool femu_ea_strict_route(const char *method, const char *path, femu_ea_strict_route_t *out) {
  memset(out, 0, sizeof(*out));
  if (!method || !path) return false;
  const uint8_t *p = (const uint8_t *)path;
  size_t len = strlen(path);
  size_t from = femu_ea_match_at(p, len, 0U, EA_LIT("/v1")) ? 3U : 0U;
  size_t sep = femu_ea_resource_end(p, len, from, EA_LIT("/projects/"));
  if (!sep) return false;
  size_t slash = femu_ea_resource_end(p, len, sep, EA_LIT("/locations/"));
  if (!slash || slash == len) return false;
  size_t project = from + sizeof("/projects/") - 1U;
  size_t loc = sep + sizeof("/locations/") - 1U;
  size_t project_len = sep - project;
  size_t location_len = slash - loc;
  if (!femu_ea_text_fits(project_len, sizeof(out->project)) || !femu_ea_text_fits(location_len, sizeof(out->location))) return false;
  memcpy(out->project, p + project, project_len);
  out->project[project_len] = '\0';
  memcpy(out->location, p + loc, location_len);
  out->location[location_len] = '\0';
  const uint8_t *rest = p + slash + 1U;
  size_t n = len - slash - 1U;
  uint32_t verb = femu_ea_method_code((const uint8_t *)method, strlen(method));

  if (femu_ea_match_at(rest, n, 0U, EA_LIT("operations/"))) {
    const uint8_t *op = rest + 11U;
    size_t oplen = n - 11U;
    if (!femu_ea_strict_operation_ok(verb, oplen, femu_ea_has_either(op, oplen, '/', ':'), sizeof(out->operation))) {
      return false;
    }
    out->kind = FEMU_EA_STRICT_ROUTE_GET_OPERATION;
    memcpy(out->operation, op, oplen);
    out->operation[oplen] = '\0';
    return true;
  }
  if (!femu_ea_match_at(rest, n, 0U, EA_LIT("channels"))) return false;
  if (n == 8U) {
    out->kind = (femu_ea_strict_route_kind_t)femu_ea_strict_collection(verb);
    return out->kind != FEMU_EA_STRICT_ROUTE_NONE;
  }
  if (rest[8] != '/') return false;
  const uint8_t *ch = rest + 9U;
  size_t chlen = n - 9U;
  const size_t suffix = sizeof(":publishEvents") - 1U;
  bool publish = chlen > suffix && femu_ea_match_at(ch, chlen, chlen - suffix, EA_LIT(":publishEvents"));
  size_t idlen = publish ? chlen - suffix : chlen;
  uint32_t kind = femu_ea_strict_channel(verb, chlen, publish, idlen, femu_ea_has_either(ch, idlen, '/', ':'),
                                         sizeof(out->channel));
  if (kind == FEMU_EA_STRICT_ROUTE_NONE) return false;
  out->kind = (femu_ea_strict_route_kind_t)kind;
  memcpy(out->channel, ch, idlen);
  out->channel[idlen] = '\0';
  return true;
}

femu_ea_cred_t femu_ea_classify_token(const char *token) {
  if (!token) return FEMU_EA_CRED_MISSING;
  const uint8_t *t = (const uint8_t *)token;
  size_t n = strlen(token);
  size_t lo;
  (void)ea_peek(t, n, 0U, &lo);
  return (femu_ea_cred_t)femu_ea_token_kind(t, lo, femu_ea_trim_ws_end(t, lo, n));
}

void femu_ea_strict_outcome_free(femu_ea_strict_outcome_t *o) {
  if (!o) return;
  free(o->body);
  if (o->events_json) {
    for (size_t i = 0U; i < o->event_count; i++) free(o->events_json[i]);
    free(o->events_json);
  }
  memset(o, 0, sizeof(*o));
}

static void finish_answer(femu_ea_strict_outcome_t *out, uint16_t status, femu_ea_buf_t *b, const char *www_auth) {
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_EA_OUTCOME_ANSWER;
  out->status = status;
  out->www_authenticate = www_auth;
  femu_ea_buf_putc(b, '\n');
  if (!b->oom) {
    out->body = b->buf;
    out->body_len = b->len;
  } else {
    femu_ea_buf_free(b);
  }
}

void femu_ea_strict_failure(uint16_t status, const char *canonical, const char *message,
                            femu_ea_strict_outcome_t *out) {
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 256U);
  femu_ea_buf_printf(&b, "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  femu_ea_buf_put_json_str(&b, message, strlen(message));
  femu_ea_buf_puts(&b, ",\n    \"status\": ");
  femu_ea_buf_put_json_str(&b, canonical, strlen(canonical));
  femu_ea_buf_puts(&b, "\n  }\n}");
  finish_answer(out, status, &b, NULL);
}

static void echo_str(const char *s, size_t len, char out[MAX_ECHO + 8U]) {
  femu_google_buf_t b = {out, MAX_ECHO + 7U, 0};
  (void)femu_google_echo(&b, femu_slice_from_bytes((const uint8_t *)s, len));
  out[b.len] = 0;
}

static void write_bad_request_detail(femu_ea_buf_t *b, const char *const *fields, const char *const *descs,
                                     size_t count) {
  femu_ea_buf_puts(b, "      {\n        \"@type\": \"type.googleapis.com/google.rpc.BadRequest\",\n");
  femu_ea_buf_puts(b, "        \"fieldViolations\": [\n");
  for (size_t i = 0U; i < count; i++) {
    femu_ea_buf_puts(b, "          {\n");
    bool need_comma = false;
    if (fields[i]) {
      femu_ea_buf_puts(b, "            \"field\": ");
      femu_ea_buf_put_json_str(b, fields[i], strlen(fields[i]));
      need_comma = true;
    }
    if (descs[i]) {
      if (need_comma) femu_ea_buf_puts(b, ",\n");
      femu_ea_buf_puts(b, "            \"description\": ");
      femu_ea_buf_put_json_str(b, descs[i], strlen(descs[i]));
    }
    femu_ea_buf_puts(b, "\n          }");
    if (femu_ea_more_follow(i, count)) femu_ea_buf_putc(b, ',');
    femu_ea_buf_putc(b, '\n');
  }
  femu_ea_buf_puts(b, "        ]\n      }");
}

static void error_bad_request(femu_ea_strict_outcome_t *out, uint16_t status, const char *canonical,
                              const char *message, const char *const *fields, const char *const *descs,
                              size_t count) {
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 512U);
  femu_ea_buf_printf(&b, "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  femu_ea_buf_put_json_str(&b, message, strlen(message));
  femu_ea_buf_puts(&b, ",\n    \"status\": ");
  femu_ea_buf_put_json_str(&b, canonical, strlen(canonical));
  femu_ea_buf_puts(&b, ",\n    \"details\": [\n");
  write_bad_request_detail(&b, fields, descs, count);
  femu_ea_buf_puts(&b, "\n    ]\n  }\n}");
  finish_answer(out, status, &b, NULL);
}

static void invalid_argument_one(femu_ea_strict_outcome_t *out, const char *message, const char *field) {
  error_bad_request(out, 400U, "INVALID_ARGUMENT", message, &field, &message, 1U);
}

/* An error about the resource `name`: "Resource '{name}' {state}", with ResourceInfo details. */
static void error_resource(femu_ea_strict_outcome_t *out, uint16_t code, const char *status, const char *state,
                           const char *name) {
  char msg[600];
  snprintf(msg, sizeof(msg), "Resource '%s' %s", name, state);
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 512U);
  femu_ea_buf_printf(&b, "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)code);
  femu_ea_buf_put_json_str(&b, msg, strlen(msg));
  femu_ea_buf_printf(&b, ",\n    \"status\": \"%s\",\n    \"details\": [\n      {\n", status);
  femu_ea_buf_puts(&b, "        \"@type\": \"type.googleapis.com/google.rpc.ResourceInfo\",\n");
  femu_ea_buf_puts(&b, "        \"resourceName\": ");
  femu_ea_buf_put_json_str(&b, name, strlen(name));
  femu_ea_buf_puts(&b, "\n      }\n    ]\n  }\n}");
  finish_answer(out, code, &b, NULL);
}

static void error_unobserved(femu_ea_strict_outcome_t *out, const char *what) {
  char msg[512];
  snprintf(msg, sizeof(msg), "fireemu strict does not serve %s: production has not been observed to answer it.", what);
  femu_ea_strict_failure(501U, "UNIMPLEMENTED", msg, out);
}

static void error_credential_refusal(const femu_ea_strict_route_t *r, femu_ea_cred_t cred,
                                     femu_ea_strict_outcome_t *out) {
  const ea_rpc_t *rpc = &k_rpc[femu_ea_rpc_index((uint32_t)r->kind)];
  static const char k_inv[] =
      "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.";
  static const char k_mis[] =
      "Request is missing required authentication credential. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.";
  if (cred == FEMU_EA_CRED_JWT) {
    femu_ea_strict_failure(401U, "UNAUTHENTICATED", k_inv, out);
    return;
  }
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 512U);
  const char *msg = cred == FEMU_EA_CRED_MISSING ? k_mis : k_inv;
  femu_ea_buf_puts(&b, "{\n  \"error\": {\n    \"code\": 401,\n    \"message\": ");
  femu_ea_buf_put_json_str(&b, msg, strlen(msg));
  femu_ea_buf_puts(&b, ",\n    \"status\": \"UNAUTHENTICATED\",\n    \"details\": [\n      {\n");
  femu_ea_buf_puts(&b, "        \"@type\": \"type.googleapis.com/google.rpc.ErrorInfo\",\n");
  femu_ea_buf_puts(&b, "        \"reason\": \"CREDENTIALS_MISSING\",\n");
  if (cred == FEMU_EA_CRED_MISSING) {
    femu_ea_buf_puts(&b, "        \"domain\": \"googleapis.com\",\n");
    femu_ea_buf_puts(&b, "        \"metadata\": {\n          \"service\": ");
    femu_ea_buf_put_json_str(&b, rpc->service, strlen(rpc->service));
    femu_ea_buf_puts(&b, ",\n          \"method\": ");
    femu_ea_buf_put_json_str(&b, rpc->method, strlen(rpc->method));
    femu_ea_buf_puts(&b, "\n        }\n");
  } else {
    femu_ea_buf_puts(&b, "        \"metadata\": {\n          \"method\": ");
    femu_ea_buf_put_json_str(&b, rpc->method, strlen(rpc->method));
    femu_ea_buf_puts(&b, ",\n          \"service\": ");
    femu_ea_buf_put_json_str(&b, rpc->service, strlen(rpc->service));
    femu_ea_buf_puts(&b, "\n        }\n");
  }
  femu_ea_buf_puts(&b, "      }\n    ]\n  }\n}");
  finish_answer(out, 401U, &b, NULL);
}

static void error_oauth_refusal(const femu_ea_strict_route_t *r, bool insufficient_scope,
                                femu_ea_strict_outcome_t *out) {
  const ea_rpc_t *rpc = &k_rpc[femu_ea_rpc_index((uint32_t)r->kind)];
  static const struct {
    uint16_t code;
    const char *status, *msg, *reason, *www;
  } refusals[2] = {
      {401U, "UNAUTHENTICATED",
       "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.",
       "ACCESS_TOKEN_TYPE_UNSUPPORTED", "Bearer realm=\"https://accounts.google.com/\", error=\"invalid_token\""},
      {403U, "PERMISSION_DENIED", "Request had insufficient authentication scopes.",
       "ACCESS_TOKEN_SCOPE_INSUFFICIENT",
       "Bearer realm=\"https://accounts.google.com/\", error=\"insufficient_scope\", scope=\"https://www.googleapis.com/auth/cloud-platform\""}};
  uint16_t code = refusals[insufficient_scope].code;
  const char *st = refusals[insufficient_scope].status;
  const char *msg = refusals[insufficient_scope].msg;
  const char *reason = refusals[insufficient_scope].reason;
  const char *www = refusals[insufficient_scope].www;
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 512U);
  femu_ea_buf_printf(&b, "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)code);
  femu_ea_buf_put_json_str(&b, msg, strlen(msg));
  femu_ea_buf_puts(&b, ",\n    \"status\": ");
  femu_ea_buf_put_json_str(&b, st, strlen(st));
  femu_ea_buf_puts(&b, ",\n    \"details\": [\n      {\n");
  femu_ea_buf_puts(&b, "        \"@type\": \"type.googleapis.com/google.rpc.ErrorInfo\",\n");
  femu_ea_buf_puts(&b, "        \"reason\": ");
  femu_ea_buf_put_json_str(&b, reason, strlen(reason));
  femu_ea_buf_puts(&b, ",\n        \"metadata\": {\n          \"method\": ");
  femu_ea_buf_put_json_str(&b, rpc->method, strlen(rpc->method));
  femu_ea_buf_puts(&b, ",\n          \"service\": ");
  femu_ea_buf_put_json_str(&b, rpc->service, strlen(rpc->service));
  femu_ea_buf_puts(&b, "\n        }\n      }\n    ]\n  }\n}");
  finish_answer(out, code, &b, www);
}

static void error_consumer_invalid(const femu_ea_strict_route_t *r, femu_ea_strict_outcome_t *out) {
  const ea_rpc_t *rpc = &k_rpc[femu_ea_rpc_index((uint32_t)r->kind)];
  char msg[256], consumer[160];
  snprintf(msg, sizeof(msg), "Permission denied on resource project %s.", r->project);
  snprintf(consumer, sizeof(consumer), "projects/%s", r->project);
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 768U);
  femu_ea_buf_puts(&b, "{\n  \"error\": {\n    \"code\": 403,\n    \"message\": ");
  femu_ea_buf_put_json_str(&b, msg, strlen(msg));
  femu_ea_buf_puts(&b, ",\n    \"status\": \"PERMISSION_DENIED\",\n    \"details\": [\n      {\n");
  femu_ea_buf_puts(&b, "        \"@type\": \"type.googleapis.com/google.rpc.ErrorInfo\",\n");
  femu_ea_buf_puts(&b, "        \"reason\": \"CONSUMER_INVALID\",\n        \"domain\": \"googleapis.com\",\n");
  femu_ea_buf_puts(&b, "        \"metadata\": {\n          \"containerInfo\": ");
  femu_ea_buf_put_json_str(&b, r->project, strlen(r->project));
  femu_ea_buf_puts(&b, ",\n          \"consumer\": ");
  femu_ea_buf_put_json_str(&b, consumer, strlen(consumer));
  femu_ea_buf_puts(&b, ",\n          \"service\": ");
  femu_ea_buf_put_json_str(&b, rpc->service, strlen(rpc->service));
  femu_ea_buf_puts(&b, "\n        }\n      },\n      {\n");
  femu_ea_buf_puts(&b, "        \"@type\": \"type.googleapis.com/google.rpc.LocalizedMessage\",\n");
  femu_ea_buf_puts(&b, "        \"locale\": \"en-US\",\n        \"message\": ");
  femu_ea_buf_put_json_str(&b, msg, strlen(msg));
  femu_ea_buf_puts(&b, "\n      },\n      {\n");
  femu_ea_buf_puts(&b, "        \"@type\": \"type.googleapis.com/google.rpc.Help\",\n        \"links\": [\n          {\n");
  femu_ea_buf_puts(&b, "            \"description\": \"Google developers console\",\n");
  femu_ea_buf_puts(&b, "            \"url\": \"https://console.developers.google.com\"\n          }\n        ]\n      }\n    ]\n  }\n}");
  finish_answer(out, 403U, &b, NULL);
}

static void error_location_not_found(const femu_ea_strict_route_t *r, femu_ea_strict_outcome_t *out) {
  if (r->kind == FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL) {
    char msg[256], consumer[160];
    snprintf(msg, sizeof(msg), "Permission denied on 'locations/%s' (or it may not exist).", r->location);
    snprintf(consumer, sizeof(consumer), "projects/%s", r->project);
    femu_ea_buf_t b;
    femu_ea_buf_init(&b, 640U);
    femu_ea_buf_puts(&b, "{\n  \"error\": {\n    \"code\": 403,\n    \"message\": ");
    femu_ea_buf_put_json_str(&b, msg, strlen(msg));
    femu_ea_buf_puts(&b, ",\n    \"status\": \"PERMISSION_DENIED\",\n    \"details\": [\n      {\n");
    femu_ea_buf_puts(&b, "        \"@type\": \"type.googleapis.com/google.rpc.ErrorInfo\",\n");
    femu_ea_buf_puts(&b, "        \"reason\": \"LOCATION_POLICY_VIOLATED\",\n        \"domain\": \"googleapis.com\",\n");
    femu_ea_buf_puts(&b, "        \"metadata\": {\n          \"location\": ");
    femu_ea_buf_put_json_str(&b, r->location, strlen(r->location));
    femu_ea_buf_puts(&b, ",\n          \"consumer\": ");
    femu_ea_buf_put_json_str(&b, consumer, strlen(consumer));
    femu_ea_buf_puts(&b, ",\n          \"service\": \"eventarc.googleapis.com\"\n        }\n      },\n      {\n");
    femu_ea_buf_puts(&b, "        \"@type\": \"type.googleapis.com/google.rpc.LocalizedMessage\",\n");
    femu_ea_buf_puts(&b, "        \"locale\": \"en-US\",\n        \"message\": ");
    femu_ea_buf_put_json_str(&b, msg, strlen(msg));
    femu_ea_buf_puts(&b, "\n      }\n    ]\n  }\n}");
    finish_answer(out, 403U, &b, NULL);
    return;
  }
  char msg[256];
  snprintf(msg, sizeof(msg), "Location %s is not found or access is unauthorized.", r->location);
  femu_ea_strict_failure(403U, "PERMISSION_DENIED", msg, out);
}

static bool adopt_declared(const femu_ea_strict_world_t *w, const char *name) {
  if (w->registry && femu_ea_registry_declares_channel(w->registry, name)) {
    return femu_ea_channels_declare(w->channels, name, w->now_ns);
  }
  return true;
}

/* --- Wire size & strict publish validation --- */

#include "femu_eventarc_text_impl.h"

/* Kinds as femu_ea_attr_wire and femu_ea_mapped_value_len number them. */
typedef enum {
  EA_ATTR_BOOL = 0,
  EA_ATTR_INT,
  EA_ATTR_TEXT,
  EA_ATTR_STRING,
  EA_ATTR_BYTES,
  EA_ATTR_TIMESTAMP
} ea_attr_kind_t;

typedef struct {
  femu_slice_t name;
  ea_attr_kind_t kind;
  int32_t int_val;
  size_t len_val;
  femu_slice_t str_val;
  int64_t ts_sec;
  uint32_t ts_nsec;
  bool has_mapped_ts;
} ea_parsed_attr_t;

typedef enum {
  EA_DATA_NONE = 0,
  EA_DATA_TEXT,
  EA_DATA_BINARY
} ea_data_kind_t;

typedef struct {
  const femu_json_val_t *json;
  size_t inner_size;
  femu_slice_t id;
  femu_slice_t source;
  femu_slice_t spec_version;
  femu_slice_t event_type;
  ea_parsed_attr_t *attrs;
  size_t attr_count;
  ea_data_kind_t data_kind;
  femu_slice_t text_data;
} ea_source_event_t;

static void error_unknown_name(femu_ea_strict_outcome_t *out, femu_slice_t name, const char *at) {
  char msg[MAX_ECHO + 256U];
  femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_UNKNOWN, at, NULL, FEMU_GOOGLE_BOUNDED, name);
  invalid_argument_one(out, msg, at);
}

static void error_invalid_value(femu_ea_strict_outcome_t *out, const char *path, const char *kind, const char *detail) {
  char msg[MAX_ECHO + 320U];
  femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_INVALID, path, kind, FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(detail));
  invalid_argument_one(out, msg, path);
}

static void error_wrong_type(femu_ea_strict_outcome_t *out, const char *path, const char *kind,
                             const femu_json_val_t *val) {
  /* Rust converts Ordered to Value before quoting a rejected field. Only the error path needs a sorted tree. */
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    return;
  }
  femu_slice_t shown;
  femu_json_val_t sorted;
  femu_json_err_t status = femu_json_write(val, &arena, &shown);
  if (femu_ea_echo_sorted(status == FEMU_JSON_OK, val->kind == FEMU_JSON_OBJECT, val->kind == FEMU_JSON_ARRAY)) {
    status = femu_json_parse_preserve_number_kinds(shown, &arena, &sorted);
    if (status == FEMU_JSON_OK) status = femu_json_write(&sorted, &arena, &shown);
  }
  if (status != FEMU_JSON_OK) {
    femu_arena_destroy(&arena);
    femu_ea_strict_failure(500U, "INTERNAL", "failed to render rejected value", out);
    return;
  }
  char echoed[MAX_ECHO + 8U];
  echo_str((const char *)shown.ptr, shown.len, echoed);
  femu_arena_destroy(&arena);
  error_invalid_value(out, path, kind, echoed);
}

static bool parse_one_attribute(const char *path, const femu_json_val_t *val, ea_parsed_attr_t *out_a,
                                femu_ea_strict_outcome_t *err_out) {
  if (val->kind != FEMU_JSON_OBJECT) {
    invalid_argument_one(err_out, "Invalid JSON payload received.", path);
    return false;
  }
  bool set = false;
  for (size_t i = 0U; i < val->u.object_val.count; i++) {
    femu_slice_t mname = val->u.object_val.members[i].key;
    const femu_json_val_t *mval = val->u.object_val.members[i].value;
    const char *field = NULL;
    if (femu_slice_eq(mname, femu_slice_from_cstr("ceBoolean")) ||
        femu_slice_eq(mname, femu_slice_from_cstr("ce_boolean"))) field = "ce_boolean";
    else if (femu_slice_eq(mname, femu_slice_from_cstr("ceInteger")) ||
             femu_slice_eq(mname, femu_slice_from_cstr("ce_integer"))) field = "ce_integer";
    else if (femu_slice_eq(mname, femu_slice_from_cstr("ceString")) ||
             femu_slice_eq(mname, femu_slice_from_cstr("ce_string"))) field = "ce_string";
    else if (femu_slice_eq(mname, femu_slice_from_cstr("ceBytes")) ||
             femu_slice_eq(mname, femu_slice_from_cstr("ce_bytes"))) field = "ce_bytes";
    else if (femu_slice_eq(mname, femu_slice_from_cstr("ceUri")) ||
             femu_slice_eq(mname, femu_slice_from_cstr("ce_uri"))) field = "ce_uri";
    else if (femu_slice_eq(mname, femu_slice_from_cstr("ceUriRef")) ||
             femu_slice_eq(mname, femu_slice_from_cstr("ce_uri_ref"))) field = "ce_uri_ref";
    else if (femu_slice_eq(mname, femu_slice_from_cstr("ceTimestamp")) ||
             femu_slice_eq(mname, femu_slice_from_cstr("ce_timestamp"))) field = "ce_timestamp";
    else {
      error_unknown_name(err_out, mname, path);
      return false;
    }
    if (set) {
      char msg[256];
      femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_ONEOF, NULL, "attr", FEMU_GOOGLE_LITERAL, mname);
      invalid_argument_one(err_out, msg, NULL);
      return false;
    }
    char at[128];
    femu_google_buf_t child = {at, sizeof(at) - 1, 0};
    (void)femu_google_field(&child, femu_slice_from_cstr(path));
    (void)femu_google_field(&child, femu_slice_from_cstr(field));
    at[child.len] = 0;
    if (strcmp(field, "ce_boolean") == 0) {
      if (mval->kind != FEMU_JSON_BOOL) { error_wrong_type(err_out, at, "TYPE_BOOL", mval); return false; }
      out_a->kind = EA_ATTR_BOOL;
      out_a->int_val = mval->u.bool_val ? 1 : 0;
    } else if (strcmp(field, "ce_integer") == 0) {
      bool is_i64 = mval->kind == FEMU_JSON_INT64;
      bool is_u64 = mval->kind == FEMU_JSON_UINT64;
      if (!femu_ea_int32_value(is_i64, is_i64 ? mval->u.int64_val : 0, is_u64, is_u64 ? mval->u.uint64_val : 0U,
                               &out_a->int_val)) {
        error_wrong_type(err_out, at, "TYPE_INT32", mval);
        return false;
      }
      out_a->kind = EA_ATTR_INT;
    } else if (strcmp(field, "ce_string") == 0) {
      if (mval->kind != FEMU_JSON_STRING) { error_wrong_type(err_out, at, "TYPE_STRING", mval); return false; }
      out_a->kind = EA_ATTR_STRING;
      out_a->str_val = mval->u.str_val;
    } else if (strcmp(field, "ce_uri") == 0 || strcmp(field, "ce_uri_ref") == 0) {
      if (mval->kind != FEMU_JSON_STRING) { error_wrong_type(err_out, at, "TYPE_STRING", mval); return false; }
      out_a->kind = EA_ATTR_TEXT;
      out_a->len_val = mval->u.str_val.len;
      out_a->str_val = mval->u.str_val;
    } else if (strcmp(field, "ce_bytes") == 0) {
      if (mval->kind != FEMU_JSON_STRING) { error_wrong_type(err_out, at, "TYPE_BYTES", mval); return false; }
      size_t blen = 0U;
      if (!femu_ea_base64_len((const char *)mval->u.str_val.ptr, mval->u.str_val.len, &blen)) {
        char echoed[MAX_ECHO + 8U], detail[MAX_ECHO + 64U];
        echo_str((const char *)mval->u.str_val.ptr, mval->u.str_val.len, echoed);
        snprintf(detail, sizeof(detail), "Base64 decoding failed for \"%s\"", echoed);
        error_invalid_value(err_out, at, "TYPE_BYTES", detail);
        return false;
      }
      out_a->kind = EA_ATTR_BYTES;
      out_a->len_val = blen;
      out_a->str_val = mval->u.str_val;
    } else {
      if (mval->kind != FEMU_JSON_STRING) {
        error_wrong_type(err_out, at, "type.googleapis.com/google.protobuf.Timestamp", mval);
        return false;
      }
      int64_t sec = 0;
      uint32_t nsec = 0U;
      if (!femu_ea_parse_rfc3339_ts((const char *)mval->u.str_val.ptr, mval->u.str_val.len, &sec, &nsec)) {
        error_invalid_value(err_out, at, "type.googleapis.com/google.protobuf.Timestamp",
                            "Field 'ceTimestamp', Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset.");
        return false;
      }
      out_a->kind = EA_ATTR_TIMESTAMP;
      out_a->ts_sec = sec;
      out_a->ts_nsec = nsec;
      out_a->str_val = mval->u.str_val;
      /* A parsed timestamp has at least 20 bytes. */
      out_a->has_mapped_ts = femu_ea_mapped_ts(nsec, mval->u.str_val.len, mval->u.str_val.ptr[19]);
    }
    set = true;
  }
  if (!set) {
    invalid_argument_one(err_out, "Invalid JSON payload received.", path);
    return false;
  }
  return true;
}

static bool parse_one_event(size_t index, const femu_json_val_t *ev, femu_arena_t *arena,
                            ea_source_event_t *out_ev, femu_ea_strict_outcome_t *err_out) {
  memset(out_ev, 0, sizeof(*out_ev));
  out_ev->json = ev;
  char at[48];
  femu_google_indexed(at, sizeof(at), "events", index, false, NULL);
  if (ev->kind != FEMU_JSON_OBJECT) {
    invalid_argument_one(err_out, "Invalid JSON payload received.", at);
    return false;
  }
  const femu_json_val_t *jtype = NULL;
  for (size_t i = 0; i < ev->u.object_val.count; i++) {
    if (femu_slice_eq(ev->u.object_val.members[i].key, femu_slice_from_cstr("@type"))) {
      jtype = ev->u.object_val.members[i].value;
      break;
    }
  }
  if (!jtype || jtype->kind != FEMU_JSON_STRING) {
    error_invalid_value(err_out, at, "Any",
                        "Missing @type for any field in google.cloud.eventarc.publishing.v1.PublishEventsRequest");
    return false;
  }
  if (!femu_slice_eq(jtype->u.str_val, femu_slice_from_cstr(FEMU_EA_CLOUD_EVENT_TYPE_URL))) {
    const uint8_t *p = jtype->u.str_val.ptr;
    size_t last = femu_ea_last_segment(p, jtype->u.str_val.len);
    char echoed[MAX_ECHO + 8U], detail[MAX_ECHO + 64U];
    echo_str((const char *)p + last, jtype->u.str_val.len - last, echoed);
    snprintf(detail, sizeof(detail), "Invalid type URL, unknown type: %s", echoed);
    error_invalid_value(err_out, at, "Any", detail);
    return false;
  }

  size_t inner = 0U;
  bool data_set = false;
  for (size_t i = 0U; i < ev->u.object_val.count; i++) {
    femu_slice_t mname = ev->u.object_val.members[i].key;
    const femu_json_val_t *mval = ev->u.object_val.members[i].value;
    if (femu_slice_eq(mname, femu_slice_from_cstr("@type"))) continue;
    if (femu_slice_eq(mname, femu_slice_from_cstr("id")) ||
        femu_slice_eq(mname, femu_slice_from_cstr("source")) ||
        femu_slice_eq(mname, femu_slice_from_cstr("specVersion")) ||
        femu_slice_eq(mname, femu_slice_from_cstr("spec_version")) ||
        femu_slice_eq(mname, femu_slice_from_cstr("type"))) {
      const char *sn = femu_slice_eq(mname, femu_slice_from_cstr("specVersion")) ? "spec_version"
                     : femu_slice_eq(mname, femu_slice_from_cstr("id")) ? "id"
                     : femu_slice_eq(mname, femu_slice_from_cstr("source")) ? "source"
                     : femu_slice_eq(mname, femu_slice_from_cstr("spec_version")) ? "spec_version" : "type";
      if (mval->kind != FEMU_JSON_STRING) {
        error_wrong_type(err_out, sn, "TYPE_STRING", mval);
        return false;
      }
      if (mval->u.str_val.len > 0U) inner += femu_ea_field_len(mval->u.str_val.len);
      if (strcmp(sn, "id") == 0) out_ev->id = mval->u.str_val;
      else if (strcmp(sn, "source") == 0) out_ev->source = mval->u.str_val;
      else if (strcmp(sn, "spec_version") == 0) out_ev->spec_version = mval->u.str_val;
      else out_ev->event_type = mval->u.str_val;
    } else if (femu_slice_eq(mname, femu_slice_from_cstr("attributes"))) {
      if (mval->kind != FEMU_JSON_OBJECT) {
        invalid_argument_one(err_out, "Invalid JSON payload received.", "attributes");
        return false;
      }
      size_t ac = mval->u.object_val.count;
      ea_parsed_attr_t *arr = ac ? femu_arena_alloc(arena, ac * sizeof(*arr)) : NULL;
      if (ac && !arr) {
        femu_ea_strict_failure(500U, "INTERNAL", "out of memory", err_out);
        return false;
      }
      for (size_t a = 0U; a < ac; a++) {
        char apath[64];
        femu_google_indexed(apath, sizeof(apath), "attributes", a, true, NULL);
        memset(&arr[a], 0, sizeof(arr[a]));
        arr[a].name = mval->u.object_val.members[a].key;
        if (!parse_one_attribute(apath, mval->u.object_val.members[a].value, &arr[a], err_out)) return false;
        uint64_t value = femu_ea_attr_wire((uint32_t)arr[a].kind, arr[a].int_val, arr[a].len_val, arr[a].str_val.len,
                                           arr[a].ts_sec, arr[a].ts_nsec);
        inner = femu_ea_sat_add(inner, femu_ea_entry_size(arr[a].name.len, value));
      }
      out_ev->attrs = arr;
      out_ev->attr_count = ac;
    } else if (femu_slice_eq(mname, femu_slice_from_cstr("binaryData")) ||
               femu_slice_eq(mname, femu_slice_from_cstr("binary_data")) ||
               femu_slice_eq(mname, femu_slice_from_cstr("textData")) ||
               femu_slice_eq(mname, femu_slice_from_cstr("text_data")) ||
               femu_slice_eq(mname, femu_slice_from_cstr("protoData")) ||
               femu_slice_eq(mname, femu_slice_from_cstr("proto_data"))) {
      if (data_set) {
        char msg[256];
        femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_ONEOF, NULL, "data", FEMU_GOOGLE_LITERAL, mname);
        invalid_argument_one(err_out, msg, NULL);
        return false;
      }
      data_set = true;
      if (femu_slice_eq(mname, femu_slice_from_cstr("binaryData")) ||
          femu_slice_eq(mname, femu_slice_from_cstr("binary_data"))) {
        if (mval->kind != FEMU_JSON_STRING) { error_wrong_type(err_out, "binary_data", "TYPE_BYTES", mval); return false; }
        size_t blen = 0U;
        if (!femu_ea_base64_len((const char *)mval->u.str_val.ptr, mval->u.str_val.len, &blen)) {
          char echoed[MAX_ECHO + 8U], detail[MAX_ECHO + 64U];
          echo_str((const char *)mval->u.str_val.ptr, mval->u.str_val.len, echoed);
          snprintf(detail, sizeof(detail), "Base64 decoding failed for \"%s\"", echoed);
          error_invalid_value(err_out, "binary_data", "TYPE_BYTES", detail);
          return false;
        }
        inner += femu_ea_field_len(blen);
        out_ev->data_kind = EA_DATA_BINARY;
      } else if (femu_slice_eq(mname, femu_slice_from_cstr("textData")) ||
                 femu_slice_eq(mname, femu_slice_from_cstr("text_data"))) {
        if (mval->kind != FEMU_JSON_STRING) { error_wrong_type(err_out, "text_data", "TYPE_STRING", mval); return false; }
        inner += femu_ea_field_len(mval->u.str_val.len);
        out_ev->data_kind = EA_DATA_TEXT;
        out_ev->text_data = mval->u.str_val;
      } else {
        error_unobserved(err_out, "an event with proto data");
        return false;
      }
    } else {
      error_unknown_name(err_out, mname, NULL);
      return false;
    }
  }
  out_ev->inner_size = inner;
  return true;
}

static bool mapped_request_size(const femu_ea_lookup_t *ch, const ea_source_event_t *evs, size_t n, size_t *out_sz) {
  if (ch->kind != FEMU_EA_LOOKUP_READY || ch->view.pubsub_topic[0] == '\0') return false;
  uint64_t req = femu_ea_field_len(strlen(ch->view.pubsub_topic));
  for (size_t i = 0U; i < n; i++) {
    const ea_source_event_t *e = &evs[i];
    uint64_t msg;
    if (e->data_kind != EA_DATA_TEXT || !femu_ea_mapped_message(e->text_data.len, e->id.len, e->source.len, e->spec_version.len,
                                                               e->event_type.len, &msg)) return false;
    for (size_t a = 0U; a < e->attr_count; a++) {
      const ea_parsed_attr_t *at = &e->attrs[a];
      if (femu_slice_eq(at->name, femu_slice_from_cstr("id")) ||
          femu_slice_eq(at->name, femu_slice_from_cstr("source")) ||
          femu_slice_eq(at->name, femu_slice_from_cstr("specversion")) ||
          femu_slice_eq(at->name, femu_slice_from_cstr("type"))) {
        return false;
      }
      for (size_t prev = 0U; prev < a; prev++) {
        if (femu_slice_eq(e->attrs[prev].name, at->name)) return false;
      }
      uint64_t vlen = 0U;
      if (!femu_ea_mapped_value_len((uint32_t)at->kind, at->str_val.len, at->has_mapped_ts, at->int_val, &vlen)) {
        return false;
      }
      msg = femu_ea_sat_add(msg, femu_ea_entry_size(femu_ea_sat_add(3U, at->name.len), vlen));
    }
    req = femu_ea_sat_add(req, femu_ea_field_len(msg));
  }
  *out_sz = req > SIZE_MAX ? SIZE_MAX : (size_t)req;
  return true;
}

static bool validate_strict_events(const ea_source_event_t *evs, size_t n, femu_arena_t *arena,
                                   femu_ea_strict_outcome_t *out) {
  for (size_t i = 0U; i < n; i++) {
    const ea_source_event_t *e = &evs[i];
    char at[48];
    femu_google_indexed(at, sizeof(at), "events", i, false, NULL);
    const struct { const char *name; femu_slice_t v; } reqs[4] = {
        {"id", e->id}, {"source", e->source}, {"spec_version", e->spec_version}, {"type", e->event_type}};
    uint32_t empty = femu_ea_first_empty(reqs[0].v.len, reqs[1].v.len, reqs[2].v.len, reqs[3].v.len);
    if (empty != 4U) {
      char msg[128];
      snprintf(msg, sizeof(msg), "Attribute '%s' cannot be empty.", reqs[empty].name);
      invalid_argument_one(out, msg, at);
      return false;
    }
    if (!femu_ea_attr_count_ok(e->attr_count)) {
      char msg[256];
      snprintf(msg, sizeof(msg),
               "There are too many attributes in the request. The request contains %zu attributes, but the maximum allowed is %u. Refer to https://cloud.google.com/pubsub/quotas for more information.",
               e->attr_count + 4U, (unsigned)FEMU_EA_STRICT_MAX_ATTRIBUTES);
      femu_ea_strict_failure(400U, "INVALID_ARGUMENT", msg, out);
      return false;
    }
    const ea_parsed_attr_t *time_attr = NULL;
    const ea_parsed_attr_t *ct_attr = NULL;
    for (size_t a = 0U; a < e->attr_count; a++) {
      if (!femu_ea_attr_key_ok(e->attrs[a].name.len)) {
        char msg[512];
        snprintf(msg, sizeof(msg),
                 "The attribute \"ce-%.*s\" in the request has a key that is too large. The size is %zu bytes, but the maximum allowed is %u. Refer to https://cloud.google.com/pubsub/quotas for more information.",
                 (int)(e->attrs[a].name.len > 280U ? 280U : e->attrs[a].name.len),
                 (const char *)e->attrs[a].name.ptr, 3U + e->attrs[a].name.len, (unsigned)FEMU_EA_STRICT_MAX_ATTR_KEY_BYTES);
        femu_ea_strict_failure(400U, "INVALID_ARGUMENT", msg, out);
        return false;
      }
      if (!time_attr && femu_slice_eq(e->attrs[a].name, femu_slice_from_cstr("time"))) time_attr = &e->attrs[a];
      if (!ct_attr && femu_slice_eq(e->attrs[a].name, femu_slice_from_cstr("datacontenttype"))) ct_attr = &e->attrs[a];
    }
    if (time_attr && time_attr->kind != EA_ATTR_TIMESTAMP) {
      invalid_argument_one(out, "The type for the attribute 'time' is not valid.", at);
      return false;
    }
    if (!ct_attr) {
      const char *msg = "The attribute 'datacontenttype' has not been defined in the CloudEvent attributes.";
      const char *f = at;
      error_bad_request(out, 404U, "NOT_FOUND", msg, &f, &msg, 1U);
      return false;
    }
    const char *vfields[2];
    const char *vdescs[2];
    char ct_field[64];
    size_t vcount = 0U;
    if (ct_attr->kind != EA_ATTR_STRING || !femu_slice_eq(ct_attr->str_val, femu_slice_from_cstr("application/json"))) {
      femu_google_indexed(ct_field, sizeof(ct_field), "events", i, false, "datacontenttype");
      vfields[vcount] = ct_field;
      vdescs[vcount] = "CloudEvent attribute `datacontenttype' must have mime-type `application/json'.";
      vcount++;
    }
    if (e->data_kind == EA_DATA_TEXT) {
      femu_json_val_t tmp;
      femu_json_err_t dst = femu_json_parse_preserve_number_kinds(e->text_data, arena, &tmp);
      if (dst == FEMU_JSON_ERR_OOM) {
        femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
        return false;
      }
      if (dst != FEMU_JSON_OK) {
        vfields[vcount] = at;
        vdescs[vcount] = "Provided CloudEvent data is not a valid json object.";
        vcount++;
      }
    } else {
      vfields[vcount] = at;
      vdescs[vcount] = "The provided data needs to be in text format. Please set `text_data` in the CloudEvent.";
      vcount++;
    }
    if (vcount > 0U) {
      error_bad_request(out, 400U, "INVALID_ARGUMENT", vdescs[0], vfields, vdescs, vcount);
      return false;
    }
  }
  for (size_t i = 0U; i < n; i++) {
    for (size_t j = 0U; j < i; j++) {
      if (femu_slice_eq(evs[i].source, evs[j].source) && femu_slice_eq(evs[i].id, evs[j].id)) {
        char at[48];
        femu_google_indexed(at, sizeof(at), "events", i, false, NULL);
        invalid_argument_one(out, "The source + id pair needs to be unique in a batch call", at);
        return false;
      }
    }
  }
  return true;
}

static void handle_publish(const femu_ea_strict_input_t *input, const femu_ea_strict_world_t *world,
                           femu_ea_strict_outcome_t *out) {
  char cname[512];
  int written = snprintf(cname, sizeof(cname), "projects/%s/locations/%s/channels/%s",
                         input->route->project, input->route->location, input->route->channel);
  if (written < 0) {
    femu_ea_strict_failure(500U, "INTERNAL", "Cannot format channel name", out);
    return;
  }

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 16384U)) {
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    return;
  }
  femu_json_val_t doc;
  femu_ea_ordered_diag_t pst = femu_ea_ordered_parse(
      femu_slice_from_bytes(input->body, input->body_len), &arena, &doc);
  uint32_t form = femu_ea_body_form(pst.kind == EA_OOM, pst.kind == EA_OK,
                                    pst.kind == EA_OK && doc.kind == FEMU_JSON_OBJECT);
  if (form == 0U) {
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    femu_arena_destroy(&arena);
    return;
  }
  if (form == 1U) {
    invalid_argument_one(out, "Invalid JSON payload received.", NULL);
    femu_arena_destroy(&arena);
    return;
  }

  /* Repeated events arrays concatenate in wire order. Their total count is bounded by the body length. */
  size_t total = 0;
  for (size_t i = 0; i < doc.u.object_val.count; i++) {
    const femu_json_member_t *m = &doc.u.object_val.members[i];
    if (femu_slice_eq(m->key, femu_slice_from_cstr("events")) && m->value->kind == FEMU_JSON_ARRAY)
      total += m->value->u.array_val.count;
  }
  ea_source_event_t *evs = total ? femu_arena_calloc(&arena, total, sizeof(*evs)) : NULL;
  if (total && !evs) {
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    femu_arena_destroy(&arena);
    return;
  }
  size_t ev_count = 0U;
  for (size_t i = 0U; i < doc.u.object_val.count; i++) {
    femu_slice_t k = doc.u.object_val.members[i].key;
    const femu_json_val_t *v = doc.u.object_val.members[i].value;
    if (femu_slice_eq(k, femu_slice_from_cstr("channel"))) continue;
    if (femu_slice_eq(k, femu_slice_from_cstr("events"))) {
      uint32_t events = femu_ea_events_form(v->kind == FEMU_JSON_NULL, v->kind == FEMU_JSON_ARRAY);
      if (events == 1U) continue;
      if (events == 0U) {
        invalid_argument_one(out, "Invalid JSON payload received.", "events");
        femu_arena_destroy(&arena);
        return;
      }
      size_t ac = v->u.array_val.count;
      for (size_t j = 0U; j < ac; j++) {
        if (!parse_one_event(ev_count + j, &v->u.array_val.items[j], &arena, &evs[ev_count + j], out)) {
          femu_arena_destroy(&arena);
          return;
        }
      }
      ev_count += ac;
    } else {
      error_unknown_name(out, k, NULL);
      femu_arena_destroy(&arena);
      return;
    }
  }

  /* Drop bare empty events (inner_size == 0) */
  size_t kept = 0U;
  for (size_t i = 0U; i < ev_count; i++) {
    if (evs[i].inner_size != 0U) evs[kept++] = evs[i];
  }
  ev_count = kept;

  uint32_t count_check = femu_ea_event_count_check(ev_count);
  if (count_check == 0U) {
    const char *f = "events", *d = "No events provided.";
    error_bad_request(out, 400U, "INVALID_ARGUMENT", d, &f, &d, 1U);
    femu_arena_destroy(&arena);
    return;
  }
  if (count_check == 1U) {
    const char *f = "events", *d = "Too many events.";
    error_bad_request(out, 400U, "OUT_OF_RANGE", d, &f, &d, 1U);
    femu_arena_destroy(&arena);
    return;
  }

  size_t req_sz = femu_ea_field_len((size_t)written);
  size_t large_idx[FEMU_EA_STRICT_MAX_EVENTS];
  size_t large_count = 0U;
  for (size_t i = 0U; i < ev_count; i++) {
    uint64_t asz = femu_ea_any_size(evs[i].inner_size);
    req_sz += femu_ea_field_len(asz);
    if (femu_ea_event_too_large(asz)) large_idx[large_count++] = i;
  }
  if (large_count > 0U) {
    char msg[192];
    snprintf(msg, sizeof(msg), "The event size (%zu bytes) is too large. The maximum size is %u bytes.",
             req_sz, (unsigned)FEMU_EA_STRICT_MAX_EVENT_BYTES);
    char field_bufs[FEMU_EA_STRICT_MAX_EVENTS][24];
    const char *fields[FEMU_EA_STRICT_MAX_EVENTS];
    const char *descs[FEMU_EA_STRICT_MAX_EVENTS];
    for (size_t i = 0U; i < large_count; i++) {
      femu_google_indexed(field_bufs[i], sizeof(field_bufs[i]), "events", large_idx[i], false, NULL);
      fields[i] = field_bufs[i];
      descs[i] = msg;
    }
    error_bad_request(out, 400U, "INVALID_ARGUMENT", msg, fields, descs, large_count);
    femu_arena_destroy(&arena);
    return;
  }

  /* Validate events first. A name wider than the store cannot match its truncated prefix. */
  if ((size_t)written >= sizeof(cname)) {
    femu_ea_strict_failure(404U, "NOT_FOUND", "Associated channel does not exist.", out);
    femu_arena_destroy(&arena);
    return;
  }
  if (!adopt_declared(world, cname)) {
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    femu_arena_destroy(&arena);
    return;
  }
  femu_ea_lookup_t ch = femu_ea_channels_lookup(world->channels, cname, world->now_ns);
  if (ch.kind != FEMU_EA_LOOKUP_READY) {
    femu_ea_strict_failure(404U, "NOT_FOUND", "Associated channel does not exist.", out);
    femu_arena_destroy(&arena);
    return;
  }
  if (!validate_strict_events(evs, ev_count, &arena, out)) {
    femu_arena_destroy(&arena);
    return;
  }
  size_t mapped_sz = 0U;
  if (mapped_request_size(&ch, evs, ev_count, &mapped_sz)) {
    uint32_t size_check = femu_ea_mapped_size_check(mapped_sz);
    if (size_check == 1U) {
      femu_ea_strict_failure(400U, "INVALID_ARGUMENT",
                             "Request payload size exceeds the limit: 10485760 bytes.", out);
      femu_arena_destroy(&arena);
      return;
    }
    if (size_check == 2U) {
      char msg[192];
      snprintf(msg, sizeof(msg),
               "The value for request_size is too large. You passed %zu in the request, but the maximum value is 10000000.",
               mapped_sz);
      femu_ea_strict_failure(400U, "INVALID_ARGUMENT", msg, out);
      femu_arena_destroy(&arena);
      return;
    }
  }

  if (world->registry && femu_ea_registry_declares_channel(world->registry, cname)) {
    memset(out, 0, sizeof(*out));
    out->kind = FEMU_EA_OUTCOME_DELIVER;
    snprintf(out->channel, sizeof(out->channel), "%s", cname);
    out->events_json = calloc(ev_count, sizeof(*out->events_json));
    if (!out->events_json) {
      femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
      femu_arena_destroy(&arena);
      return;
    }
    for (size_t i = 0U; i < ev_count; i++) {
      const ea_source_event_t *ev = &evs[i];
      femu_ea_buf_t b;
      femu_ea_buf_init(&b, 256U);
      femu_ea_buf_puts(&b, "{\"id\":");
      femu_ea_buf_put_json_str(&b, (const char *)ev->id.ptr, ev->id.len);
      femu_ea_buf_puts(&b, ",\"source\":");
      femu_ea_buf_put_json_str(&b, (const char *)ev->source.ptr, ev->source.len);
      femu_ea_buf_puts(&b, ",\"specVersion\":");
      femu_ea_buf_put_json_str(&b, (const char *)ev->spec_version.ptr, ev->spec_version.len);
      femu_ea_buf_puts(&b, ",\"type\":");
      femu_ea_buf_put_json_str(&b, (const char *)ev->event_type.ptr, ev->event_type.len);
      if (ev->data_kind == EA_DATA_TEXT) {
        femu_ea_buf_puts(&b, ",\"textData\":");
        femu_ea_buf_put_json_str(&b, (const char *)ev->text_data.ptr, ev->text_data.len);
      }
      if (ev->attr_count > 0U) {
        femu_ea_buf_puts(&b, ",\"attributes\":{");
        for (size_t a = 0U; a < ev->attr_count; a++) {
          if (a > 0U) femu_ea_buf_putc(&b, ',');
          femu_ea_buf_put_json_str(&b, (const char *)ev->attrs[a].name.ptr, ev->attrs[a].name.len);
          femu_ea_buf_puts(&b, ":{");
          switch (ev->attrs[a].kind) {
            case EA_ATTR_BOOL:
              femu_ea_buf_puts(&b, "\"ceBoolean\":");
              femu_ea_buf_puts(&b, ev->attrs[a].int_val ? "true" : "false");
              break;
            case EA_ATTR_INT:
              femu_ea_buf_printf(&b, "\"ceInteger\":%d", (int)ev->attrs[a].int_val);
              break;
            case EA_ATTR_STRING:
              femu_ea_buf_puts(&b, "\"ceString\":");
              femu_ea_buf_put_json_str(&b, (const char *)ev->attrs[a].str_val.ptr, ev->attrs[a].str_val.len);
              break;
            case EA_ATTR_TEXT:
              femu_ea_buf_puts(&b, "\"ceUri\":");
              femu_ea_buf_put_json_str(&b, (const char *)ev->attrs[a].str_val.ptr, ev->attrs[a].str_val.len);
              break;
            case EA_ATTR_BYTES:
              femu_ea_buf_puts(&b, "\"ceBytes\":");
              femu_ea_buf_put_json_str(&b, (const char *)ev->attrs[a].str_val.ptr, ev->attrs[a].str_val.len);
              break;
            case EA_ATTR_TIMESTAMP:
              femu_ea_buf_puts(&b, "\"ceTimestamp\":");
              femu_ea_buf_put_json_str(&b, (const char *)ev->attrs[a].str_val.ptr, ev->attrs[a].str_val.len);
              break;
          }
          femu_ea_buf_putc(&b, '}');
        }
        femu_ea_buf_putc(&b, '}');
      }
      femu_ea_buf_putc(&b, '}');
      if (b.oom) {
        femu_ea_buf_free(&b);
        femu_ea_strict_outcome_free(out);
        femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
        femu_arena_destroy(&arena);
        return;
      }
      out->events_json[i] = b.buf;
      out->event_count = i + 1U;
    }
    femu_arena_destroy(&arena);
    return;
  }

  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 8U);
  femu_ea_buf_puts(&b, "{}");
  finish_answer(out, 200U, &b, NULL);
  femu_arena_destroy(&arena);
}

static void handle_list_channels(const femu_ea_strict_input_t *input, const femu_ea_strict_world_t *world,
                                 femu_ea_strict_outcome_t *out) {
  const char *loc = input->route->location;
  femu_ea_position_t after_pos;
  bool has_after = false;
  const char *query = input->query ? input->query : "";
  size_t query_len = strlen(query), token_at;
  size_t tok_len = query_param((const uint8_t *)query, query_len, EA_LIT("pageToken"), &token_at);
  if (tok_len > 0U) {
    char tbuf[2048];
    if (!femu_ea_text_fits(tok_len, sizeof(tbuf))) {
      const char *f = "pageToken", *d = "invalid page token";
      error_bad_request(out, 400U, "INVALID_ARGUMENT", "The request was invalid: invalid page token", &f, &d, 1U);
      return;
    }
    memcpy(tbuf, query + token_at, tok_len);
    tbuf[tok_len] = '\0';
    if (!femu_ea_position_parse(tbuf, &after_pos) ||
        after_pos.project_number != femu_ea_project_number(world->project)) {
      const char *f = "pageToken", *d = "invalid page token";
      error_bad_request(out, 400U, "INVALID_ARGUMENT", "The request was invalid: invalid page token", &f, &d, 1U);
      return;
    }
    uint32_t moved = femu_ea_token_location(strcmp(after_pos.location, loc) == 0, strcmp(loc, "-") == 0);
    if (moved != 0U) {
      if (moved == 1U) {
        const char *f = "pageToken", *d = "invalid pagination token";
        error_bad_request(out, 400U, "INVALID_ARGUMENT",
                          "The request was invalid: invalid pagination token", &f, &d, 1U);
      } else {
        const char *id = world->request_id;
        char uuid[40], msg[128];
        snprintf(uuid, sizeof(uuid), "%.8s-%.4s-%.4s-%.4s-%.12s",
                 id, id + 8, id + 12, id, id + 4);
        snprintf(msg, sizeof(msg), "An internal error has occurred (%s)", uuid);
        femu_ea_strict_failure(500U, "INTERNAL", msg, out);
      }
      return;
    }
    has_after = true;
  }

  size_t limit = DEFAULT_PAGE_SIZE;
  size_t size_at;
  size_t ps_len = query_param((const uint8_t *)query, query_len, EA_LIT("pageSize"), &size_at);
  if (ps_len > 0U) {
    char pbuf[64];
    if (!femu_ea_text_fits(ps_len, sizeof(pbuf))) {
      error_unobserved(out, "a page size that is not a number");
      return;
    }
    memcpy(pbuf, query + size_at, ps_len);
    pbuf[ps_len] = '\0';
    char *endp = NULL;
    errno = 0;
    long long v = strtoll(pbuf, &endp, 10);
    if (errno == ERANGE || !endp || *endp != '\0') {
      error_unobserved(out, "a page size that is not a number");
      return;
    }
    uint64_t page = 0U;
    if (!femu_ea_page_size((int64_t)v, &page)) {
      femu_ea_strict_failure(400U, "INVALID_ARGUMENT", "Invalid argument: 'page_size'", out);
      return;
    }
    limit = (size_t)page;
  }

  if (world->registry) {
    char **decls = NULL;
    size_t dcount = 0U;
    if (!femu_ea_registry_declared_channels_in(world->registry, world->project, loc, &decls, &dcount)) {
      femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
      return;
    }
    bool decl_ok = true;
    for (size_t i = 0U; i < dcount; i++) {
      if (decl_ok && !femu_ea_channels_declare(world->channels, decls[i], world->now_ns)) decl_ok = false;
      free(decls[i]);
    }
    free(decls);
    if (!decl_ok) {
      femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
      return;
    }
  }

  femu_ea_listing_t listing = femu_ea_channels_list(world->channels, world->project, loc,
                                                    has_after ? &after_pos : NULL, limit, world->now_ns);
  uint32_t shown = femu_ea_listing_form(listing.oom, listing.unknown_position, listing.count);
  if (shown == 0U) {
    femu_ea_listing_free(&listing);
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    return;
  }
  if (shown == 1U) {
    femu_ea_listing_free(&listing);
    const char *f = "pageToken", *d = "invalid page token";
    error_bad_request(out, 400U, "INVALID_ARGUMENT", "The request was invalid: invalid page token", &f, &d, 1U);
    return;
  }
  if (shown == 2U) {
    femu_ea_listing_free(&listing);
    femu_ea_buf_t b;
    femu_ea_buf_init(&b, 8U);
    femu_ea_buf_puts(&b, "{}");
    finish_answer(out, 200U, &b, NULL);
    return;
  }

  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 512U);
  femu_ea_buf_puts(&b, "{\n  \"channels\": [\n");
  char old_pref[160], new_pref[160];
  snprintf(old_pref, sizeof(old_pref), "projects/%s/", world->project);
  snprintf(new_pref, sizeof(new_pref), "projects/%s/", input->route->project);
  size_t old_len = strlen(old_pref);
  for (size_t i = 0U; i < listing.count; i++) {
    femu_ea_channel_view_t v = listing.items[i];
    if (strcmp(old_pref, new_pref) != 0 && strncmp(v.name, old_pref, old_len) == 0) {
      char tmp[512];
      snprintf(tmp, sizeof(tmp), "%s%s", new_pref, v.name + old_len);
      snprintf(v.name, sizeof(v.name), "%s", tmp);
    }
    femu_ea_buf_puts(&b, "    ");
    femu_ea_channel_view_write_pretty(&b, &v, false, 4);
    if (femu_ea_more_follow(i, listing.count)) femu_ea_buf_putc(&b, ',');
    femu_ea_buf_putc(&b, '\n');
  }
  femu_ea_buf_puts(&b, "  ]");
  if (listing.more) {
    const femu_ea_channel_view_t *last = &listing.items[listing.count - 1U];
    const char *slash = strrchr(last->name, '/');
    femu_ea_position_t npos;
    memset(&npos, 0, sizeof(npos));
    snprintf(npos.location, sizeof(npos.location), "%s", loc);
    npos.project_number = femu_ea_project_number(world->project);
    snprintf(npos.id, sizeof(npos.id), "%s", slash ? slash + 1 : last->name);
    snprintf(npos.uid, sizeof(npos.uid), "%s", last->uid);
    char tok_out[2048];
    if (femu_ea_position_encode(&npos, tok_out, sizeof(tok_out))) {
      femu_ea_buf_puts(&b, ",\n  \"nextPageToken\": ");
      femu_ea_buf_put_json_str(&b, tok_out, strlen(tok_out));
    }
  }
  femu_ea_buf_puts(&b, "\n}");
  femu_ea_listing_free(&listing);
  finish_answer(out, 200U, &b, NULL);
}

static void handle_create_channel(const femu_ea_strict_input_t *input, const femu_ea_strict_world_t *world,
                                  femu_ea_strict_outcome_t *out) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    return;
  }
  femu_json_val_t doc;
  femu_ea_ordered_diag_t pst = femu_ea_ordered_parse(
      femu_slice_from_bytes(input->body, input->body_len), &arena, &doc);
  uint32_t form = femu_ea_body_form(pst.kind == EA_OOM, pst.kind == EA_OK,
                                    pst.kind == EA_OK && doc.kind == FEMU_JSON_OBJECT);
  if (form == 0U) {
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    femu_arena_destroy(&arena);
    return;
  }
  if (form == 1U) {
    invalid_argument_one(out, "Invalid JSON payload received.", NULL);
    femu_arena_destroy(&arena);
    return;
  }
  bool has_name = false;
  for (size_t i = 0; i < doc.u.object_val.count; i++) {
    const femu_json_member_t *m = &doc.u.object_val.members[i];
    if (femu_slice_eq(m->key, femu_slice_from_cstr("name")) && m->value->kind == FEMU_JSON_STRING && m->value->u.str_val.len > 0U) {
      has_name = true;
      break;
    }
  }
  femu_arena_destroy(&arena);
  if (!has_name) {
    femu_ea_buf_t b;
    femu_ea_buf_init(&b, 512U);
    const char *f = "channel.name", *d = NULL;
    femu_ea_buf_puts(&b, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"The request was invalid: channel.name is empty\",\n");
    femu_ea_buf_puts(&b, "    \"status\": \"INVALID_ARGUMENT\",\n    \"details\": [\n");
    write_bad_request_detail(&b, &f, &d, 1U);
    femu_ea_buf_puts(&b, ",\n      {\n        \"@type\": \"type.googleapis.com/google.rpc.RequestInfo\",\n        \"requestId\": ");
    femu_ea_buf_put_json_str(&b, world->request_id, strlen(world->request_id));
    femu_ea_buf_puts(&b, "\n      }\n    ]\n  }\n}");
    finish_answer(out, 400U, &b, NULL);
    return;
  }

  const char *query = input->query ? input->query : "";
  size_t id_at;
  size_t cid_len = query_param((const uint8_t *)query, strlen(query), EA_LIT("channelId"), &id_at);
  if (cid_len == 0U) {
    error_unobserved(out, "a creation without a channelId");
    return;
  }
  const char *cid = query + id_at;
  if (!femu_ea_channel_id_ok((const uint8_t *)cid, cid_len)) {
    char echoed[MAX_ECHO + 8U], msg[MAX_ECHO + 128U];
    echo_str(cid, cid_len, echoed);
    snprintf(msg, sizeof(msg), "The request was invalid: invalid resource id: %s", echoed);
    const char *f = "channel.name", *d = NULL;
    femu_ea_buf_t b;
    femu_ea_buf_init(&b, 768U);
    femu_ea_buf_puts(&b, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": ");
    femu_ea_buf_put_json_str(&b, msg, strlen(msg));
    femu_ea_buf_puts(&b, ",\n    \"status\": \"INVALID_ARGUMENT\",\n    \"details\": [\n");
    for (int rep = 0; rep < 2; rep++) {
      if (rep > 0) femu_ea_buf_puts(&b, ",\n");
      write_bad_request_detail(&b, &f, &d, 1U);
      femu_ea_buf_puts(&b, ",\n      {\n        \"@type\": \"type.googleapis.com/google.rpc.RequestInfo\",\n        \"requestId\": ");
      femu_ea_buf_put_json_str(&b, world->request_id, strlen(world->request_id));
      femu_ea_buf_puts(&b, "\n      }");
    }
    femu_ea_buf_puts(&b, "\n    ]\n  }\n}");
    finish_answer(out, 400U, &b, NULL);
    return;
  }

  char name[512];
  snprintf(name, sizeof(name), "projects/%s/locations/%s/channels/%.*s",
           input->route->project, input->route->location, (int)cid_len, cid);
  if (!adopt_declared(world, name)) {
    femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
    return;
  }
  char op_name[512];
  femu_ea_change_t created = femu_ea_channels_create(world->channels, name, world->now_ns, op_name, sizeof(op_name));
  uint32_t status = femu_ea_change_status((uint32_t)created, true);
  if (status == 500U) {
    /* Memory or the random source failed; the reference cannot answer here at all, so this is not a 409. */
    femu_ea_strict_failure(500U, "INTERNAL", "internal error", out);
    return;
  }
  if (status == 409U) {
    error_resource(out, 409U, "ALREADY_EXISTS", "already exists", name);
    return;
  }
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 512U);
  (void)femu_ea_channels_operation_pretty(world->channels, op_name, world->now_ns, &b);
  finish_answer(out, 200U, &b, NULL);
}

void femu_ea_strict_evaluate(const femu_ea_strict_input_t *input, const femu_ea_strict_world_t *world,
                             const femu_ea_strict_ctx_t *ctx, femu_ea_strict_outcome_t *out) {
  memset(out, 0, sizeof(*out));
  const femu_ea_strict_route_t *r = input->route;

  if (ctx->auth_production) {
    femu_ea_cred_t cred = femu_ea_classify_token(input->bearer);
    bool well_formed = cred == FEMU_EA_CRED_WELL_FORMED;
    bool found = false;
    bool has_scope = false;
    if (well_formed && ctx->oauth.configured) {
      uint8_t digest[32];
      const char *tok = input->bearer ? input->bearer : "";
      femu_sha256(femu_slice_from_cstr(tok), digest);
      for (size_t i = 0U; i < ctx->oauth.count; i++) {
        if (memcmp(ctx->oauth.entries[i].digest, digest, 32U) == 0) {
          found = true;
          has_scope = ctx->oauth.entries[i].has_cloud_platform;
          break;
        }
      }
    }
    uint32_t step = femu_ea_auth_step(true, well_formed, ctx->oauth.configured, found, has_scope);
    if (step == 1U) {
      error_credential_refusal(r, cred, out);
      return;
    }
    if (step != 0U) {
      error_oauth_refusal(r, step == 3U, out);
      return;
    }
  }

  bool read_alias = false;
  if (femu_ea_reads_by_number((uint32_t)r->kind, ctx->has_project_number, ctx->project_number)) {
    char pnum[32];
    snprintf(pnum, sizeof(pnum), "%llu", (unsigned long long)ctx->project_number);
    if (strcmp(r->project, pnum) == 0) read_alias = true;
  }
  if (strcmp(r->project, world->project) != 0 && !read_alias) {
    error_consumer_invalid(r, out);
    return;
  }

  size_t match = femu_ea_delimited(k_locations, sizeof(k_locations), (const uint8_t *)r->location, strlen(r->location), 0U, 0U);
  if (!femu_ea_location_allowed((uint32_t)r->kind, match < sizeof(k_locations), strcmp(r->location, "-") == 0)) {
    error_location_not_found(r, out);
    return;
  }

  switch (r->kind) {
    case FEMU_EA_STRICT_ROUTE_PUBLISH:
      handle_publish(input, world, out);
      return;
    case FEMU_EA_STRICT_ROUTE_GET_CHANNEL: {
      char name[768], canonical[768];
      snprintf(name, sizeof(name), "projects/%s/locations/%s/channels/%s", r->project, r->location, r->channel);
      snprintf(canonical, sizeof(canonical), "projects/%s/locations/%s/channels/%s",
               world->project, r->location, r->channel);
      if (!adopt_declared(world, canonical)) {
        femu_ea_strict_failure(500U, "INTERNAL", "out of memory", out);
        return;
      }
      femu_ea_lookup_t lk = femu_ea_channels_lookup(world->channels, canonical, world->now_ns);
      if (lk.kind == FEMU_EA_LOOKUP_ABSENT) {
        error_resource(out, 404U, "NOT_FOUND", "was not found", name);
        return;
      }
      snprintf(lk.view.name, sizeof(lk.view.name), "%.*s", (int)(sizeof(lk.view.name) - 1U), name);
      femu_ea_buf_t b;
      femu_ea_buf_init(&b, 384U);
      femu_ea_channel_view_write_pretty(&b, &lk.view, false, 0);
      finish_answer(out, 200U, &b, NULL);
      return;
    }
    case FEMU_EA_STRICT_ROUTE_LIST_CHANNELS:
      handle_list_channels(input, world, out);
      return;
    case FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL:
      handle_create_channel(input, world, out);
      return;
    case FEMU_EA_STRICT_ROUTE_DELETE_CHANNEL: {
      char name[768];
      snprintf(name, sizeof(name), "projects/%s/locations/%s/channels/%s", r->project, r->location, r->channel);
      if (world->registry && femu_ea_registry_declares_channel(world->registry, name)) {
        error_unobserved(out, "the deletion of a channel that a loaded function declares");
        return;
      }
      char op_name[512];
      femu_ea_change_t deleted =
          femu_ea_channels_delete(world->channels, name, world->now_ns, op_name, sizeof(op_name));
      uint32_t status = femu_ea_change_status((uint32_t)deleted, false);
      if (status == 500U) {
        femu_ea_strict_failure(500U, "INTERNAL", "internal error", out);
        return;
      }
      if (status == 404U) {
        error_resource(out, 404U, "NOT_FOUND", "was not found", name);
        return;
      }
      femu_ea_buf_t b;
      femu_ea_buf_init(&b, 512U);
      (void)femu_ea_channels_operation_pretty(world->channels, op_name, world->now_ns, &b);
      finish_answer(out, 200U, &b, NULL);
      return;
    }
    case FEMU_EA_STRICT_ROUTE_GET_OPERATION: {
      char name[768];
      snprintf(name, sizeof(name), "projects/%s/locations/%s/operations/%s", r->project, r->location, r->operation);
      femu_ea_buf_t b;
      femu_ea_buf_init(&b, 512U);
      if (!femu_ea_channels_operation_pretty(world->channels, name, world->now_ns, &b)) {
        femu_ea_buf_free(&b);
        error_resource(out, 404U, "NOT_FOUND", "was not found", name);
        return;
      }
      finish_answer(out, 200U, &b, NULL);
      return;
    }
    default:
      femu_ea_strict_failure(404U, "NOT_FOUND", "Not Found", out);
      return;
  }
}
