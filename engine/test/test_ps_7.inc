/* PS-7: Pub/Sub over the network: the REST surface and its authentication (native/pubsub/femu_ps_rest.c,
   femu_ps_rest_json.c, femu_ps_service.c; reference: crates/fireemu-adapter-pubsub/src/rest.rs, rest_json.rs,
   authentication.rs, admission.rs, lib.rs). test/test_main.c includes this file; each suite here is listed in
   FEMU_TEST_SUITES_PS_7 and in test/suites/126-ps-7.suite.

   test/data/pubsub/rest-oracle.json holds the reference's answers to fixed request sequences (recorded by
   tools/pubsub-rest-oracle/record.py on a frozen clock), replayed here byte for byte. */

#include <inttypes.h>

#include "femu_product_registry.h"
#include "femu_ps_grpc.h"
#include "femu_ps_port.h"
#include "femu_ps_rest.h"
#include "femu_ps_rest_json.h"
#include "femu_ps_service.h"
#include "femu_ps_push.h"
#include "femu_ps_pusher.h"
#include "femu_ps_stream.h"
#include "femu_ps_clock_poll.h"
#include "femu_ps_pb_delivery.h"

#define FEMU_TEST_SUITES_PS_7(X)  \
  X(test_ps_schema) \
  X(test_ps_7_rest_oracle)        \
  X(test_ps_7_rest_unsigned)      \
  X(test_ps_7_serde_utf8_column)  \
  X(test_ps_7_grpc_oracle)        \
  X(test_ps_7_authenticate)       \
  X(test_ps_7_token_not_logged)   \
  X(test_ps_7_body_bounds)        \
  X(test_ps_7_query_decoding)     \
  X(test_ps_7_project_boundary)   \
  X(test_ps_7_grpc_project_boundary) \
  X(test_ps_7_auth_pict)          \
  X(test_ps_7_grpc_bounds)        \
  X(test_ps_7_port)               \
  X(test_ps_7_grpc_port)          \
  X(test_ps_7_grpc_port_timing)   \
  X(test_ps_7_pull_wakes)         \
  X(test_ps_7_pull_wakes_many)    \
  X(test_ps_7_admission)          \
  X(test_ps_7_stream_open)        \
  X(test_ps_7_stream_credit)      \
  X(test_ps_7_stream_lease)       \
  X(test_ps_7_stream_half_close)  \
  X(test_ps_7_stream_bounds)      \
  X(test_ps_7_stream_port)        \
  X(test_ps_7_stream_peer_reset)  \
  X(test_ps_7_push_endpoint)      \
  X(test_ps_7_push_request)       \
  X(test_ps_7_push_response)      \
  X(test_ps_7_push_pict)          \
  X(test_ps_7_push_bounds)        \
  X(test_ps_7_stream_encode_bound) \
  X(test_ps_7_push_port)          \
  X(test_ps_7_push_workers)       \
  X(test_ps_7_push_recreate)      \
  X(test_ps_7_stream_recreate)

/* 2026-01-02T03:04:05Z, the clock the recordings were made on. */
#define PS7_CLOCK_SECONDS 1767323045LL
/* The reference daemon's Pub/Sub seed: `daemon.seed` (42) ^ 0x5053_5542 (daemon.rs:396). */
#define PS7_SEED (42ULL ^ 0x50535542ULL)

static femu_ps_reading_t ps7_reading(void) {
  femu_ps_reading_t at = {PS7_CLOCK_SECONDS * 1000000000LL, 1000000000ULL, true};
  return at;
}

static void ps7_service(femu_ps_service_t *svc, bool strict, const char *token) {
  femu_ps_settings_t settings;
  memset(&settings, 0, sizeof(settings));
  settings.strict = strict;
  settings.local_bearer_token = token;
  settings.seed = PS7_SEED;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  CHECK(femu_ps_service_init(svc, &settings, ps7_reading(), &err));
}

static char *ps7_read_file(const char *path, size_t *len) {
  FILE *fp = fopen(path, "rb");
  CHECK(fp != NULL);
  CHECK(fseek(fp, 0, SEEK_END) == 0);
  long size = ftell(fp);
  CHECK(size > 0);
  CHECK(fseek(fp, 0, SEEK_SET) == 0);
  char *text = (char *)malloc((size_t)size);
  CHECK(text != NULL);
  CHECK(fread(text, 1U, (size_t)size, fp) == (size_t)size);
  fclose(fp);
  *len = (size_t)size;
  return text;
}

static femu_slice_t ps7_field(const femu_json_val_t *obj, const char *key) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  CHECK(v != NULL && v->kind == FEMU_JSON_STRING);
  return v->u.str_val;
}

/* Runs one request through the REST handler. `target` is the path with its query. */
static void ps7_call(femu_ps_service_t *svc, const char *method, femu_slice_t target, const femu_http_header_t *headers,
                     size_t header_count, femu_slice_t body, femu_ps_rest_reply_t *reply) {
  femu_ps_rest_request_t request;
  memset(&request, 0, sizeof(request));
  request.method = femu_slice_from_cstr(method);
  size_t q = 0U;
  while (q < target.len && target.ptr[q] != '?') q++;
  request.path = femu_slice_from_bytes(target.ptr, q);
  request.query = q < target.len ? femu_slice_from_bytes(target.ptr + q + 1U, target.len - q - 1U)
                                 : femu_slice_from_bytes(NULL, 0U);
  request.headers = headers;
  request.header_count = header_count;
  request.body = body;
  femu_ps_rest_reply_free(reply);
  femu_ps_rest_reply_init(reply);
  femu_ps_rest_handle(svc, &request, ps7_reading(), reply);
}

static void ps7_print_mismatch(const char *set, femu_slice_t name, long want_status, uint16_t got_status,
                               femu_slice_t want, const femu_ps_buf_t *got) {
  fprintf(stderr, "ps7 %s/%.*s: want %ld, got %u\n--- want\n%.*s\n--- got\n%.*s\n", set, (int)name.len,
          (const char *)name.ptr, want_status, got_status, (int)want.len, (const char *)want.ptr, (int)got->len,
          got->ptr != NULL ? got->ptr : "");
}

/* The answer that replaces a recorded one where the strict profile follows production's front end, or `recorded`. */
static const femu_json_val_t *ps7_expected(const femu_json_val_t *overrides, femu_slice_t set, const femu_json_val_t *recorded,
                                           size_t *used) {
  for (size_t i = 0U; i < overrides->u.array_val.count; i++) {
    const femu_json_val_t *o = &overrides->u.array_val.items[i];
    if (!femu_slice_eq(ps7_field(o, "set"), set) || !femu_slice_eq(ps7_field(o, "name"), ps7_field(recorded, "name"))) continue;
    ++*used;
    return o;
  }
  return recorded;
}

/* Every recorded set: a fresh service with the set's profile and token, the cases in order, the answers compared byte
 * for byte (status, content type and body). */
static FEMU_TEST_NOINLINE void test_ps_7_rest_oracle(void) {
  size_t len;
  char *text = ps7_read_file("test/data/pubsub/rest-oracle.json", &len);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16));
  femu_json_val_t root;
  CHECK(femu_json_parse(femu_slice_from_bytes((const uint8_t *)text, len), &arena, &root) == FEMU_JSON_OK);
  CHECK(root.kind == FEMU_JSON_ARRAY && root.u.array_val.count == 5U);
  size_t overrides_len, overridden = 0U;
  char *overrides_text = ps7_read_file("test/data/pubsub/rest-oracle-strict-overrides.json", &overrides_len);
  femu_json_val_t overrides;
  CHECK(femu_json_parse(femu_slice_from_bytes((const uint8_t *)overrides_text, overrides_len), &arena, &overrides) == FEMU_JSON_OK);
  CHECK(overrides.kind == FEMU_JSON_ARRAY);
  size_t failures = 0U, total = 0U;
  for (size_t s = 0U; s < root.u.array_val.count; s++) {
    const femu_json_val_t *set = &root.u.array_val.items[s];
    femu_slice_t set_name = ps7_field(set, "set");
    char set_text[64];
    CHECK(set_name.len < sizeof(set_text));
    memcpy(set_text, set_name.ptr, set_name.len);
    set_text[set_name.len] = '\0';
    const femu_json_val_t *strict = femu_json_object_get(set, femu_slice_from_cstr("strict"));
    const femu_json_val_t *token = femu_json_object_get(set, femu_slice_from_cstr("token"));
    CHECK(strict != NULL && strict->kind == FEMU_JSON_BOOL && token != NULL);
    char token_text[64] = {0};
    if (token->kind == FEMU_JSON_STRING) {
      CHECK(token->u.str_val.len < sizeof(token_text));
      memcpy(token_text, token->u.str_val.ptr, token->u.str_val.len);
    }
    femu_ps_service_t svc;
    ps7_service(&svc, strict->u.bool_val, token->kind == FEMU_JSON_STRING ? token_text : NULL);
    const femu_json_val_t *cases = femu_json_object_get(set, femu_slice_from_cstr("cases"));
    CHECK(cases != NULL && cases->kind == FEMU_JSON_ARRAY);
    femu_ps_rest_reply_t reply;
    femu_ps_rest_reply_init(&reply);
    for (size_t i = 0U; i < cases->u.array_val.count; i++) {
      const femu_json_val_t *c = &cases->u.array_val.items[i];
      femu_slice_t method = ps7_field(c, "method");
      char method_text[16];
      CHECK(method.len < sizeof(method_text));
      memcpy(method_text, method.ptr, method.len);
      method_text[method.len] = '\0';
      const femu_json_val_t *hv = femu_json_object_get(c, femu_slice_from_cstr("headers"));
      CHECK(hv != NULL && hv->kind == FEMU_JSON_ARRAY && hv->u.array_val.count <= 4U);
      femu_http_header_t headers[4];
      for (size_t h = 0U; h < hv->u.array_val.count; h++) {
        const femu_json_val_t *pair = &hv->u.array_val.items[h];
        CHECK(pair->kind == FEMU_JSON_ARRAY && pair->u.array_val.count == 2U);
        headers[h].name = pair->u.array_val.items[0].u.str_val;
        headers[h].value = pair->u.array_val.items[1].u.str_val;
      }
      ps7_call(&svc, method_text, ps7_field(c, "path"), headers, hv->u.array_val.count, ps7_field(c, "body"),
               &reply);
      const femu_json_val_t *expected = strict->u.bool_val ? ps7_expected(&overrides, set_name, c, &overridden) : c;
      const femu_json_val_t *status = femu_json_object_get(expected, femu_slice_from_cstr("status"));
      CHECK(status != NULL && status->kind == FEMU_JSON_INT64);
      femu_slice_t want = ps7_field(expected, "answer");
      femu_slice_t type = ps7_field(expected, "type");
      total++;
      bool same = status->u.int64_val == reply.status && reply.body.len == want.len &&
                  (want.len == 0U || memcmp(reply.body.ptr, want.ptr, want.len) == 0) && reply.content_type != NULL &&
                  femu_slice_eq(type, femu_slice_from_cstr(reply.content_type));
      if (!same) {
        failures++;
        ps7_print_mismatch(set_text, ps7_field(c, "name"), (long)status->u.int64_val, reply.status, want,
                           &reply.body);
      }
    }
    femu_ps_rest_reply_free(&reply);
    femu_ps_service_destroy(&svc);
  }
  if (failures != 0U) fprintf(stderr, "ps7 oracle: %zu of %zu cases differ\n", failures, total);
  CHECK(failures == 0U);
  CHECK(total == 372U && overridden == overrides.u.array_val.count);
  femu_arena_destroy(&arena);
  free(overrides_text);
  free(text);
}

static FEMU_TEST_NOINLINE void test_ps_7_rest_unsigned(void) {
  static const struct {
    const char *number;
    const char *error;
  } rejected[] = {{"-1", "number must be a non-negative integer"},
                  {"-0", "number must be a non-negative integer"},
                  {"0.0", "number must be a non-negative integer"},
                  {"true", "number must be a non-negative integer"},
                  {"9223372036854775808.0", "number must be a non-negative integer"},
                  {"9.223372036854775808e18", "number must be a non-negative integer"},
                  {"18446744073709551616", "number must be a non-negative integer"}};
  const femu_slice_t topic = femu_slice_from_cstr("/v1/projects/demo-app/topics/orders");
  const femu_slice_t sub = femu_slice_from_cstr("/v1/projects/demo-app/subscriptions/receiver");
  const femu_slice_t publish = femu_slice_from_cstr("/v1/projects/demo-app/topics/orders:publish");
  const femu_slice_t pull = femu_slice_from_cstr("/v1/projects/demo-app/subscriptions/receiver:pull");
  femu_ps_service_t svc;
  for (unsigned strict = 0; strict < 2; ++strict) {
    ps7_service(&svc, strict != 0, NULL);
    femu_ps_rest_reply_t result;
    femu_ps_rest_reply_init(&result);
    ps7_call(&svc, "PUT", topic, NULL, 0U, femu_slice_from_cstr("{}"), &result);
    CHECK(result.status == 200U);
    const char *payload = strict ? "{\"messages\":[{\"attributes\":{\"googclient_probe\":\"x\"}}]}"
                                 : "{\"messages\":[{\"attributes\":{\"googclient_traceparent\":\"x\"}}]}";
    ps7_call(&svc, "POST", publish, NULL, 0U, femu_slice_from_cstr(payload), &result);
    CHECK(result.status == (strict ? 400U : 200U));
    femu_ps_rest_reply_free(&result);
    femu_ps_service_destroy(&svc);
  }
  ps7_service(&svc, false, NULL);
  femu_ps_rest_reply_t reply;
  femu_ps_rest_reply_init(&reply);
  ps7_call(&svc, "PUT", topic, NULL, 0U, femu_slice_from_cstr("{}"), &reply);
  CHECK(reply.status == 200U);
  ps7_call(&svc, "PUT", sub, NULL, 0U,
           femu_slice_from_cstr("{\"topic\":\"projects/demo-app/topics/orders\",\"ackDeadlineSeconds\":18446744073709551615}"), &reply);
  CHECK(reply.status == 400U && strstr(reply.body.ptr, "number is too large") != NULL);
  ps7_call(&svc, "GET", sub, NULL, 0U, femu_slice_from_cstr(""), &reply);
  CHECK(reply.status == 404U);
  ps7_call(&svc, "PUT", sub, NULL, 0U,
           femu_slice_from_cstr("{\"topic\":\"projects/demo-app/topics/orders\",\"ackDeadlineSeconds\":4294967295}"), &reply);
  CHECK(reply.status == 400U && strstr(reply.body.ptr, "ackDeadlineSeconds must be 1..=600") != NULL);
  ps7_call(&svc, "PUT", sub, NULL, 0U,
           femu_slice_from_cstr("{\"topic\":\"projects/demo-app/topics/orders\",\"ackDeadlineSeconds\":4294967296}"), &reply);
  CHECK(reply.status == 400U && strstr(reply.body.ptr, "number is too large") != NULL);
  ps7_call(&svc, "PUT", sub, NULL, 0U,
           femu_slice_from_cstr("{\"topic\":\"projects/demo-app/topics/orders\"}"), &reply);
  CHECK(reply.status == 200U);
  ps7_call(&svc, "POST", publish, NULL, 0U,
           femu_slice_from_cstr("{\"messages\":[{\"data\":\"QQ==\"},{\"data\":\"Qg==\"}]}"), &reply);
  CHECK(reply.status == 200U);
  for (size_t i = 0U; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
    char body[80];
    int length = snprintf(body, sizeof(body), "{\"maxMessages\":%s,\"returnImmediately\":true}", rejected[i].number);
    CHECK(length > 0 && (size_t)length < sizeof(body));
    ps7_call(&svc, "POST", pull, NULL, 0U, femu_slice_from_cstr(body), &reply);
    CHECK(reply.status == 400U && strstr(reply.body.ptr, rejected[i].error) != NULL);
  }
  ps7_call(&svc, "POST", pull, NULL, 0U,
           femu_slice_from_cstr("{\"maxMessages\":0,\"returnImmediately\":true}"), &reply);
  CHECK(reply.status == 200U && strcmp(reply.body.ptr, "{}") == 0);
  ps7_call(&svc, "POST", pull, NULL, 0U,
           femu_slice_from_cstr("{\"maxMessages\":1,\"returnImmediately\":true}"), &reply);
  CHECK(reply.status == 200U && strstr(reply.body.ptr, "QQ==") != NULL && strstr(reply.body.ptr, "Qg==") == NULL);
  char max_body[80];
  int length = snprintf(max_body, sizeof(max_body), "{\"maxMessages\":%" PRIu64 ",\"returnImmediately\":true}",
                        (uint64_t)SIZE_MAX);
  CHECK(length > 0 && (size_t)length < sizeof(max_body));
  ps7_call(&svc, "POST", pull, NULL, 0U, femu_slice_from_cstr(max_body), &reply);
  CHECK(reply.status == 200U && strstr(reply.body.ptr, "Qg==") != NULL && strstr(reply.body.ptr, "QQ==") == NULL);
  femu_ps_rest_reply_free(&reply);
  femu_ps_service_destroy(&svc);
}

/* serde_json 1.0.157 (`read.rs` `as_str`) points an invalid UTF-8 error at the first invalid byte: the column of the
 * closing quote stepped back by the decoded string's length after that byte. Cases from JSONTestSuite and serde_json's
 * own output (test/conformance/compare_json.py checks every JSONTestSuite file). */
static FEMU_TEST_NOINLINE void test_ps_7_serde_utf8_column(void) {
  static const struct {
    const char *text;
    size_t len;
    const char *want;
  } cases[] = {
      {"[\"\xff\"]", 5U, "invalid unicode code point at line 1 column 3"},
      {"[\"\xed\xa0\x80\"]", 7U, "invalid unicode code point at line 1 column 3"},
      {"[\"\xe6\x97\xa5\xd1\x88\xfa\"]", 10U, "invalid unicode code point at line 1 column 8"},
      {"[\"\xf4\xbf\xbf\xbf\"]", 8U, "invalid unicode code point at line 1 column 3"},
      /* valid bytes before the bad one: ab is 2 bytes */
      {"[\"ab\xc0\xaf" "cd\"]", 10U, "invalid unicode code point at line 1 column 5"},
      /* an escape after the bad byte counts with its decoded length (\u00e9 is 2 bytes, \n is 1) */
      {"[\"\xff\\u00e9\\n\"]", 13U, "invalid unicode code point at line 1 column 8"},
      /* an escape before the bad byte does not move it */
      {"[\"\\u00e9\xff\"]", 11U, "invalid unicode code point at line 1 column 9"},
      /* on a later line */
      {"[\n\"x\xff\"]", 7U, "invalid unicode code point at line 2 column 3"},
      /* valid UTF-8 passes */
      {"[\"\xe6\x97\xa5\"]", 7U, NULL},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    femu_ps_buf_t why;
    femu_ps_buf_init(&why);
    bool ok = femu_ps_serde_json_check(femu_slice_from_bytes((const uint8_t *)cases[i].text, cases[i].len), &why);
    if (cases[i].want == NULL) {
      CHECK(ok);
    } else {
      CHECK(!ok);
      CHECK(why.ptr != NULL && why.len == strlen(cases[i].want) && memcmp(why.ptr, cases[i].want, why.len) == 0);
      if (why.ptr == NULL || why.len != strlen(cases[i].want) || memcmp(why.ptr, cases[i].want, why.len) != 0)
        fprintf(stderr, "case %zu: got %.*s\n", i, (int)why.len, why.ptr != NULL ? why.ptr : "");
    }
    femu_ps_buf_free(&why);
  }
}

static uint8_t ps7_hex_digit(uint8_t c) {
  if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
  if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
  CHECK(c >= 'A' && c <= 'F');
  return (uint8_t)(c - 'A' + 10);
}

/* Hex text to bytes (malloc'ed; at least one byte so an empty message has a pointer). */
static uint8_t *ps7_unhex(femu_slice_t text, size_t *len) {
  CHECK(text.len % 2U == 0U);
  uint8_t *out = (uint8_t *)malloc(text.len / 2U + 1U);
  CHECK(out != NULL);
  for (size_t i = 0U; i < text.len / 2U; i++) {
    out[i] = (uint8_t)(ps7_hex_digit(text.ptr[2U * i]) << 4 | ps7_hex_digit(text.ptr[2U * i + 1U]));
  }
  *len = text.len / 2U;
  return out;
}

/* The text a gRPC client shows after percent-decoding `grpc-message` in full: tonic writes `#` as `%23`, which
 * grpc-js's `decodeURI` leaves in place, while strict's middleware restores it (lib.rs:4640) and femu's encoder never
 * escapes it. Both decode to the same text, which is what is compared. */
static size_t ps7_percent_decode(femu_slice_t text, char *out, size_t cap) {
  size_t n = 0U;
  for (size_t i = 0U; i < text.len; i++) {
    CHECK(n + 1U < cap);
    if (text.ptr[i] == '%' && i + 2U < text.len) {
      out[n++] = (char)(ps7_hex_digit(text.ptr[i + 1U]) << 4 | ps7_hex_digit(text.ptr[i + 2U]));
      i += 2U;
    } else {
      out[n++] = (char)text.ptr[i];
    }
  }
  out[n] = '\0';
  return n;
}

/* Every recorded gRPC set (tools/pubsub-grpc-oracle/record.mjs): a fresh service with the set's profile and token, the
 * recorded request bytes in order, and the status, message and response bytes compared. */
static FEMU_TEST_NOINLINE void test_ps_7_grpc_oracle(void) {
  size_t len;
  char *text = ps7_read_file("test/data/pubsub/grpc-oracle.json", &len);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16));
  femu_json_val_t root;
  CHECK(femu_json_parse(femu_slice_from_bytes((const uint8_t *)text, len), &arena, &root) == FEMU_JSON_OK);
  CHECK(root.kind == FEMU_JSON_ARRAY && root.u.array_val.count == 5U);
  size_t failures = 0U, total = 0U;
  static char want_message[4096], got_message[4096];
  for (size_t s = 0U; s < root.u.array_val.count; s++) {
    const femu_json_val_t *set = &root.u.array_val.items[s];
    femu_slice_t set_name = ps7_field(set, "set");
    const femu_json_val_t *strict = femu_json_object_get(set, femu_slice_from_cstr("strict"));
    const femu_json_val_t *token = femu_json_object_get(set, femu_slice_from_cstr("token"));
    CHECK(strict != NULL && strict->kind == FEMU_JSON_BOOL && token != NULL);
    char token_text[64] = {0};
    if (token->kind == FEMU_JSON_STRING) {
      CHECK(token->u.str_val.len < sizeof(token_text));
      memcpy(token_text, token->u.str_val.ptr, token->u.str_val.len);
    }
    femu_ps_service_t svc;
    ps7_service(&svc, strict->u.bool_val, token->kind == FEMU_JSON_STRING ? token_text : NULL);
    const femu_json_val_t *cases = femu_json_object_get(set, femu_slice_from_cstr("cases"));
    CHECK(cases != NULL && cases->kind == FEMU_JSON_ARRAY);
    for (size_t i = 0U; i < cases->u.array_val.count; i++) {
      const femu_json_val_t *c = &cases->u.array_val.items[i];
      const femu_json_val_t *auth = femu_json_object_get(c, femu_slice_from_cstr("authorization"));
      CHECK(auth != NULL && auth->kind == FEMU_JSON_ARRAY && auth->u.array_val.count <= 4U);
      femu_slice_t authorization[4];
      for (size_t a = 0U; a < auth->u.array_val.count; a++) authorization[a] = auth->u.array_val.items[a].u.str_val;
      size_t request_len;
      uint8_t *request = ps7_unhex(ps7_field(c, "sent"), &request_len);
      femu_ps_grpc_reply_t reply;
      femu_ps_grpc_reply_init(&reply);
      /* The old emulator refused this publish. Keep its subsequent pull and seek recordings intact. */
      femu_ps_registry_t *original = NULL;
      if (!svc.strict && femu_slice_eq(ps7_field(c, "name"), femu_slice_from_cstr("publishGoogAttr"))) {
        femu_ps_error_t err;
        femu_ps_error_init(&err);
        original = svc.reg;
        svc.reg = femu_ps_registry_clone(original, true, &err);
        CHECK(svc.reg != NULL);
        femu_ps_error_reset(&err);
      }
      bool handled = femu_ps_grpc_unary(&svc, ps7_field(c, "path"), authorization, auth->u.array_val.count, false,
                                        femu_slice_from_bytes(request, request_len), ps7_reading(), &reply);
      free(request);
      if (original) {
        static const char sixth[] = "\x0a\x11" "22257082039324994";
        CHECK(handled && reply.status == 0U && reply.response.len == sizeof(sixth) - 1U &&
              !memcmp(reply.response.ptr, sixth, sizeof(sixth) - 1U));
        femu_ps_registry_free(svc.reg);
        svc.reg = original;
        femu_ps_grpc_reply_free(&reply);
        total++;
        continue;
      }
      const femu_json_val_t *code = femu_json_object_get(c, femu_slice_from_cstr("code"));
      CHECK(code != NULL && code->kind == FEMU_JSON_INT64);
      const femu_json_val_t *response = femu_json_object_get(c, femu_slice_from_cstr("response"));
      CHECK(response != NULL);
      size_t want_len = 0U;
      uint8_t *want = response->kind == FEMU_JSON_STRING ? ps7_unhex(response->u.str_val, &want_len) : NULL;
      ps7_percent_decode(ps7_field(c, "details"), want_message, sizeof(want_message));
      femu_slice_t got_text = femu_slice_from_bytes((const uint8_t *)reply.message.ptr, reply.message.len);
      ps7_percent_decode(got_text, got_message, sizeof(got_message));
      total++;
      int64_t expected_code = code->u.int64_val;
      /* The recorded emulator predates schema lookup. Production reports the missing reference. */
      if (femu_slice_eq(ps7_field(c, "name"), femu_slice_from_cstr("createTopicSchema"))) {
        expected_code = 5;
        strcpy(want_message, "Resource not found (resource=projects/demo-app/schemas/s).");
      }
      bool same = handled && expected_code == (int64_t)reply.status && strcmp(want_message, got_message) == 0 &&
                  (want == NULL ? reply.status != 0U
                                : reply.status == 0U && reply.response.len == want_len &&
                                      (want_len == 0U || memcmp(reply.response.ptr, want, want_len) == 0));
      if (!same) {
        failures++;
        femu_slice_t name = ps7_field(c, "name");
        fprintf(stderr, "ps7 grpc %.*s/%.*s: want %ld %s, got %u %s (%zu response bytes, want %zu)\n",
                (int)set_name.len, (const char *)set_name.ptr, (int)name.len, (const char *)name.ptr,
                (long)expected_code, want_message, reply.status, got_message, reply.response.len, want_len);
      }
      free(want);
      femu_ps_grpc_reply_free(&reply);
    }
    femu_ps_service_destroy(&svc);
  }
  if (failures != 0U) fprintf(stderr, "ps7 grpc oracle: %zu of %zu cases differ\n", failures, total);
  CHECK(failures == 0U);
  CHECK(total == 311U);
  femu_arena_destroy(&arena);
  free(text);
}

/* authentication.rs `admission`: the emulator accepts everything; strict without a token accepts a request without
 * credentials and refuses any credential; strict with a token wants exactly one `Bearer <token>` header and nothing
 * else (allow and deny paths). */
static FEMU_TEST_NOINLINE void test_ps_7_authenticate(void) {
  femu_ps_service_t emulator, open_strict, strict;
  ps7_service(&emulator, false, "tok");
  ps7_service(&open_strict, true, NULL);
  ps7_service(&strict, true, "tok");
  femu_slice_t right = femu_slice_from_cstr("Bearer tok");
  femu_slice_t wrong = femu_slice_from_cstr("Bearer tok2");
  femu_slice_t shorter = femu_slice_from_cstr("Bearer to");
  femu_slice_t nul = femu_slice_from_bytes((const uint8_t *)"Bearer to\0", 10U);
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t two[2] = {right, right};
  CHECK(femu_ps_authenticate(&emulator, &wrong, 1U, true, femu_slice_from_cstr("key=x")) == FEMU_PS_AUTH_ACCEPTED);
  CHECK(femu_ps_authenticate(&emulator, NULL, 0U, false, none) == FEMU_PS_AUTH_ACCEPTED);
  CHECK(femu_ps_authenticate(&open_strict, NULL, 0U, false, none) == FEMU_PS_AUTH_ACCEPTED);
  CHECK(femu_ps_authenticate(&open_strict, &right, 1U, false, none) == FEMU_PS_AUTH_INVALID);
  CHECK(femu_ps_authenticate(&open_strict, NULL, 0U, false, femu_slice_from_cstr("key=x")) == FEMU_PS_AUTH_INVALID);
  CHECK(femu_ps_authenticate(&strict, NULL, 0U, false, none) == FEMU_PS_AUTH_MISSING);
  CHECK(femu_ps_authenticate(&strict, NULL, 0U, false, femu_slice_from_cstr("pageSize=1")) == FEMU_PS_AUTH_MISSING);
  CHECK(femu_ps_authenticate(&strict, &right, 1U, false, none) == FEMU_PS_AUTH_ACCEPTED);
  CHECK(femu_ps_authenticate(&strict, &right, 1U, false, femu_slice_from_cstr("pageSize=1")) == FEMU_PS_AUTH_ACCEPTED);
  CHECK(femu_ps_authenticate(&strict, &wrong, 1U, false, none) == FEMU_PS_AUTH_INVALID);
  CHECK(femu_ps_authenticate(&strict, &shorter, 1U, false, none) == FEMU_PS_AUTH_INVALID);
  CHECK(femu_ps_authenticate(&strict, &nul, 1U, false, none) == FEMU_PS_AUTH_INVALID);
  CHECK(femu_ps_authenticate(&strict, two, 2U, false, none) == FEMU_PS_AUTH_INVALID);
  CHECK(femu_ps_authenticate(&strict, &right, 1U, true, none) == FEMU_PS_AUTH_INVALID);
  CHECK(femu_ps_authenticate(&strict, &right, 1U, false, femu_slice_from_cstr("access_token=tok")) ==
        FEMU_PS_AUTH_INVALID);
  /* A query parameter spelled with escapes still counts (`decode_query`), and `key` alone counts too. */
  CHECK(femu_ps_authenticate(&strict, &right, 1U, false, femu_slice_from_cstr("%6Bey")) == FEMU_PS_AUTH_INVALID);
  CHECK(femu_ps_authenticate(&strict, &right, 1U, false, femu_slice_from_cstr("keys=1")) == FEMU_PS_AUTH_ACCEPTED);
  femu_ps_service_destroy(&emulator);
  femu_ps_service_destroy(&open_strict);
  femu_ps_service_destroy(&strict);
}

/* No answer ever carries the configured token, whether the credential was right, wrong or a near miss. */
static FEMU_TEST_NOINLINE void test_ps_7_token_not_logged(void) {
  femu_ps_service_t svc;
  ps7_service(&svc, true, "TOPSECRET-value");
  femu_ps_rest_reply_t reply;
  femu_ps_rest_reply_init(&reply);
  static const char *const k_values[] = {"Bearer TOPSECRET-value", "Bearer TOPSECRET-valu", "TOPSECRET-value",
                                         "Bearer TOPSECRET-value "};
  for (size_t i = 0U; i < sizeof(k_values) / sizeof(k_values[0]); i++) {
    femu_http_header_t h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(k_values[i])};
    ps7_call(&svc, "PUT", femu_slice_from_cstr("/v1/projects/demo-app/topics/TOPSECRET-value"), &h, 1U,
             femu_slice_from_cstr("{}"), &reply);
    CHECK(reply.status == (i == 0U ? 200U : 401U)); /* the right token is admitted */
    femu_slice_t body = femu_slice_from_bytes((const uint8_t *)reply.body.ptr, reply.body.len);
    bool found = false;
    for (size_t k = 0U; k + 15U <= body.len; k++) found |= memcmp(body.ptr + k, "TOPSECRET-value", 15U) == 0;
    /* Only the resource name the caller chose may appear, and only on the accepted request. */
    CHECK(i == 0U || !found);
  }
  femu_ps_rest_reply_free(&reply);
  femu_ps_service_destroy(&svc);
}

/* Bodies past the bound, NUL and control characters, and very long input. */
static FEMU_TEST_NOINLINE void test_ps_7_body_bounds(void) {
  femu_ps_service_t emulator, strict;
  ps7_service(&emulator, false, NULL);
  ps7_service(&strict, true, NULL);
  femu_ps_rest_reply_t reply;
  femu_ps_rest_reply_init(&reply);
  size_t big = FEMU_PS_REST_MAX_JSON_BYTES + 1U;
  uint8_t *body = (uint8_t *)malloc(big);
  CHECK(body != NULL);
  memset(body, ' ', big);
  body[0] = '{';
  body[big - 1U] = '}';
  ps7_call(&strict, "PUT", femu_slice_from_cstr("/v1/projects/demo-app/topics/large"), NULL, 0U,
           femu_slice_from_bytes(body, FEMU_PS_MAX_MESSAGE_BYTES + 1U), &reply);
  CHECK(reply.status == 400U);
  CHECK(strstr(reply.body.ptr, "Request payload size exceeds the limit: 10485760 bytes.") != NULL);
  /* Within the strict bound the same body is read. */
  body[FEMU_PS_MAX_MESSAGE_BYTES - 1U] = '}';
  ps7_call(&strict, "PUT", femu_slice_from_cstr("/v1/projects/demo-app/topics/large"), NULL, 0U,
           femu_slice_from_bytes(body, FEMU_PS_MAX_MESSAGE_BYTES), &reply);
  CHECK(reply.status == 200U);
  ps7_call(&emulator, "PUT", femu_slice_from_cstr("/v1/projects/demo-app/topics/large"), NULL, 0U,
           femu_slice_from_bytes(body, big), &reply);
  CHECK(reply.status == 400U);
  CHECK(strstr(reply.body.ptr, "request body is too large") != NULL);
  free(body);
  /* A raw NUL or control byte inside a JSON string is refused by the parser. */
  static const uint8_t k_nul[] = "{\"labels\":{\"a\":\"x\0y\"}}";
  ps7_call(&emulator, "PUT", femu_slice_from_cstr("/v1/projects/demo-app/topics/ctl"), NULL, 0U,
           femu_slice_from_bytes(k_nul, sizeof(k_nul) - 1U), &reply);
  CHECK(reply.status == 400U);
  CHECK(strstr(reply.body.ptr, "control character") != NULL);
  /* An escaped NUL reaches the validators: strict labels refuse it, attribute keys refuse it in both profiles. */
  ps7_call(&strict, "PUT", femu_slice_from_cstr("/v1/projects/demo-app/topics/ctl"), NULL, 0U,
           femu_slice_from_cstr("{\"labels\":{\"a\\u0000\":\"x\"}}"), &reply);
  CHECK(reply.status == 400U);
  CHECK(strstr(reply.body.ptr, "INVALID_ARGUMENT") != NULL);
  /* A path segment with an escaped control byte is a name with `%` in it (paths are not decoded). */
  ps7_call(&emulator, "GET", femu_slice_from_cstr("/v1/projects/demo-app/topics/a%00bc"), NULL, 0U,
           femu_slice_from_bytes(NULL, 0U), &reply);
  CHECK(reply.status == 404U);
  /* A raw control byte in a path segment makes an invalid name. */
  ps7_call(&emulator, "PUT", femu_slice_from_bytes((const uint8_t *)"/v1/projects/demo-app/topics/ab\x01" "c", 33U),
           NULL, 0U, femu_slice_from_bytes(NULL, 0U), &reply);
  CHECK(reply.status == 400U);
  /* A path of thousands of segments is refused without walking them all into a route. */
  size_t deep_len = 30U + 2U * 5000U;
  char *deep = (char *)malloc(deep_len + 1U);
  CHECK(deep != NULL);
  memcpy(deep, "/v1/projects/demo-app/topics/t", 30U);
  for (size_t i = 0U; i < 5000U; i++) memcpy(deep + 30U + 2U * i, "/x", 2U);
  ps7_call(&emulator, "GET", femu_slice_from_bytes((const uint8_t *)deep, deep_len), NULL, 0U,
           femu_slice_from_bytes(NULL, 0U), &reply);
  CHECK(reply.status == 404U);
  CHECK(strstr(reply.body.ptr, "invalid topic resource path") != NULL);
  free(deep);
  /* Deep JSON nesting is refused by the parser's depth bound. */
  char nested[1100];
  memset(nested, '[', 520U);
  memset(nested + 520U, ']', 520U);
  ps7_call(&emulator, "PUT", femu_slice_from_cstr("/v1/projects/demo-app/topics/nest"), NULL, 0U,
           femu_slice_from_bytes((const uint8_t *)nested, 1040U), &reply);
  CHECK(reply.status == 400U);
  femu_ps_rest_reply_free(&reply);
  femu_ps_service_destroy(&emulator);
  femu_ps_service_destroy(&strict);
}

static FEMU_TEST_NOINLINE void test_ps_7_query_decoding(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 256U));
  femu_slice_t out;
  CHECK(femu_ps_decode_query(&arena, femu_slice_from_cstr("a+b%41%e3%81%82"), &out));
  CHECK(femu_slice_eq(out, femu_slice_from_cstr("a bA\xe3\x81\x82")));
  CHECK(!femu_ps_decode_query(&arena, femu_slice_from_cstr("%4"), &out));
  CHECK(!femu_ps_decode_query(&arena, femu_slice_from_cstr("%zz"), &out));
  CHECK(!femu_ps_decode_query(&arena, femu_slice_from_cstr("%ff"), &out));
  CHECK(femu_ps_decode_query(&arena, femu_slice_from_cstr(""), &out) && out.len == 0U);
  femu_arena_destroy(&arena);
}

static void ps7_pb_bytes(uint8_t *out, size_t *n, uint8_t tag, const char *value);

/* One gRPC call on `svc`: the status, and the response bytes copied into `out` (up to `cap`). */
static uint32_t ps7_grpc_call(femu_ps_service_t *svc, const char *method, const uint8_t *msg, size_t len, uint8_t *out,
                         size_t cap, size_t *out_len) {
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  CHECK(femu_ps_grpc_unary(svc, femu_slice_from_cstr(method), &none, 0U, false, femu_slice_from_bytes(msg, len),
                           ps7_reading(), &reply));
  uint32_t status = reply.status;
  if (out_len != NULL) *out_len = 0U;
  if (out != NULL && reply.response.len <= cap) {
    if (reply.response.len > 0U) memcpy(out, reply.response.ptr, reply.response.len);
    if (out_len != NULL) *out_len = reply.response.len;
  }
  femu_ps_grpc_reply_free(&reply);
  return status;
}

static size_t ps7_varint(const uint8_t *p, size_t len, size_t *at) {
  size_t v = 0U;
  for (unsigned shift = 0U; *at < len && shift < 28U; shift += 7U) {
    uint8_t b = p[(*at)++];
    v |= (size_t)(b & 0x7fU) << shift;
    if ((b & 0x80U) == 0U) break;
  }
  return v;
}

/* The ack ids of a PullResponse (`received_messages` = 1, `ack_id` = 1); returns how many. */
static size_t ps7_ack_ids(const uint8_t *resp, size_t len, char ids[][256], size_t cap) {
  size_t n = 0U, at = 0U;
  while (at < len && resp[at] == 0x0aU) {
    at++;
    size_t inner = ps7_varint(resp, len, &at);
    size_t end = at + inner;
    CHECK(end <= len);
    if (at < end && resp[at] == 0x0aU && n < cap) {
      size_t a = at + 1U;
      size_t id_len = ps7_varint(resp, end, &a);
      CHECK(id_len < 256U && a + id_len <= end);
      memcpy(ids[n], resp + a, id_len);
      ids[n][id_len] = '\0';
      n++;
    }
    at = end;
  }
  return n;
}

/* An AcknowledgeRequest or ModifyAckDeadlineRequest: subscription = 1, ack_ids = 4 (Ack: 2), deadline = 3. */
static size_t ps7_ack_request(uint8_t *out, const char *subscription, const char *ack_id, bool modify, int deadline) {
  size_t n = 0U;
  ps7_pb_bytes(out, &n, 0x0aU, subscription);
  size_t id_len = strlen(ack_id);
  out[n++] = modify ? 0x22U : 0x12U;
  out[n++] = (uint8_t)(0x80U | (id_len & 0x7fU));
  out[n++] = (uint8_t)(id_len >> 7U);
  memcpy(out + n, ack_id, id_len);
  n += id_len;
  if (modify) {
    out[n++] = 0x18U;
    out[n++] = (uint8_t)deadline;
  }
  return n;
}

/* Project boundaries over gRPC, in both profiles: an ack id issued for one project's subscription acknowledges
 * nothing on the same-named subscription of another project (the message comes back once nacked), and acknowledges
 * on its own (it does not come back); another project's list is empty and the same leaf under it is NOT_FOUND. */
static FEMU_TEST_NOINLINE void test_ps_7_grpc_project_boundary(void) {
  for (int strict = 0; strict < 2; strict++) {
    femu_ps_service_t svc;
    ps7_service(&svc, strict != 0, NULL);
    static uint8_t msg[1024], resp[4096];
    size_t n = 0U, rlen = 0U;
    const char *topics[2] = {"projects/demo-app/topics/orders", "projects/other-app/topics/orders"};
    const char *subs[2] = {"projects/demo-app/subscriptions/s-1", "projects/other-app/subscriptions/s-1"};
    for (size_t p = 0U; p < 2U; p++) {
      n = 0U;
      ps7_pb_bytes(msg, &n, 0x0aU, topics[p]);
      CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/CreateTopic", msg, n, NULL, 0U, NULL) == 0U);
      n = 0U;
      ps7_pb_bytes(msg, &n, 0x0aU, subs[p]);
      ps7_pb_bytes(msg, &n, 0x12U, topics[p]);
      CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/CreateSubscription", msg, n, NULL, 0U, NULL) == 0U);
    }
    n = 0U;
    ps7_pb_bytes(msg, &n, 0x0aU, topics[0]);
    msg[n++] = 0x12U;
    msg[n++] = 0x03U;
    ps7_pb_bytes(msg, &n, 0x0aU, "x");
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/Publish", msg, n, NULL, 0U, NULL) == 0U);

    uint8_t pull[96];
    size_t pull_len = 0U;
    ps7_pb_bytes(pull, &pull_len, 0x0aU, subs[0]);
    pull[pull_len++] = 0x10U; /* return_immediately */
    pull[pull_len++] = 0x01U;
    pull[pull_len++] = 0x18U; /* max_messages = 1 */
    pull[pull_len++] = 0x01U;
    char ids[2][256];
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/Pull", pull, pull_len, resp, sizeof(resp), &rlen) == 0U);
    CHECK(ps7_ack_ids(resp, rlen, ids, 2U) == 1U);

    /* Deny: the other project's subscription takes the id but acknowledges nothing. */
    n = ps7_ack_request(msg, subs[1], ids[0], false, 0);
    (void)ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/Acknowledge", msg, n, NULL, 0U, NULL);
    n = ps7_ack_request(msg, subs[0], ids[0], true, 0);
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/ModifyAckDeadline", msg, n, NULL, 0U, NULL) == 0U);
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/Pull", pull, pull_len, resp, sizeof(resp), &rlen) == 0U);
    CHECK(ps7_ack_ids(resp, rlen, ids, 2U) == 1U);
    /* The other project's subscription has nothing. */
    uint8_t other_pull[96];
    size_t other_len = 0U;
    ps7_pb_bytes(other_pull, &other_len, 0x0aU, subs[1]);
    memcpy(other_pull + other_len, pull + pull_len - 4U, 4U);
    other_len += 4U;
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/Pull", other_pull, other_len, resp, sizeof(resp), &rlen) == 0U);
    CHECK(rlen == 0U);

    /* Allow: its own subscription acknowledges it for good. */
    n = ps7_ack_request(msg, subs[0], ids[0], false, 0);
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/Acknowledge", msg, n, NULL, 0U, NULL) == 0U);
    n = ps7_ack_request(msg, subs[0], ids[0], true, 0);
    (void)ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/ModifyAckDeadline", msg, n, NULL, 0U, NULL);
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/Pull", pull, pull_len, resp, sizeof(resp), &rlen) == 0U);
    CHECK(rlen == 0U);

    /* Reads stay in their project. */
    n = 0U;
    ps7_pb_bytes(msg, &n, 0x0aU, "projects/third-app");
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/ListTopics", msg, n, resp, sizeof(resp), &rlen) == 0U);
    CHECK(rlen == 0U);
    n = 0U;
    ps7_pb_bytes(msg, &n, 0x0aU, "projects/third-app/topics/orders");
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/GetTopic", msg, n, NULL, 0U, NULL) == 5U);
    n = 0U;
    ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app");
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/ListTopics", msg, n, resp, sizeof(resp), &rlen) == 0U);
    CHECK(rlen > 0U && memmem(resp, rlen, "other-app", 9U) == NULL && memmem(resp, rlen, topics[0], 31U) != NULL);
    femu_ps_service_destroy(&svc);
  }
}

/* A request message of exactly `total` bytes (at least 2^21 + 5): field 1 holding `total - 5` bytes of `fill`. */
static uint8_t *ps7_sized_request(size_t total, char fill) {
  uint8_t *buf = (uint8_t *)malloc(total);
  CHECK(buf != NULL);
  if (buf == NULL) return NULL;
  size_t len = total - 5U;
  buf[0] = 0x0aU;
  buf[1] = (uint8_t)(0x80U | (len & 0x7fU));
  buf[2] = (uint8_t)(0x80U | ((len >> 7U) & 0x7fU));
  buf[3] = (uint8_t)(0x80U | ((len >> 14U) & 0x7fU));
  buf[4] = (uint8_t)(len >> 21U);
  memset(buf + 5, fill, len);
  return buf;
}

/* The status and message of one call with no credential. */
static uint32_t ps7_grpc_status(femu_ps_service_t *svc, const char *method, const uint8_t *msg, size_t len,
                                char *message, size_t cap) {
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  CHECK(femu_ps_grpc_unary(svc, femu_slice_from_cstr(method), &none, 0U, false, femu_slice_from_bytes(msg, len),
                           ps7_reading(), &reply));
  size_t n = reply.message.len < cap - 1U ? reply.message.len : cap - 1U;
  if (n > 0U) memcpy(message, reply.message.ptr, n);
  message[n] = '\0';
  uint32_t status = reply.status;
  femu_ps_grpc_reply_free(&reply);
  return status;
}

/* One Pull (return_immediately, up to two messages) of demo-app's `sub` after `count` messages of `sizes` bytes were
 * published to `topic`, on a fresh emulator service. Returns the status; `*len` is the response's length. */
static uint32_t ps7_big_pull(const size_t *sizes, size_t count, size_t *len, char *message, size_t cap) {
  femu_ps_service_t svc;
  ps7_service(&svc, false, NULL);
  static uint8_t msg[256];
  size_t n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/topics/big");
  CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/CreateTopic", msg, n, NULL, 0U, NULL) == 0U);
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/subscriptions/big-sub");
  ps7_pb_bytes(msg, &n, 0x12U, "projects/demo-app/topics/big");
  CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/CreateSubscription", msg, n, NULL, 0U, NULL) == 0U);
  for (size_t i = 0U; i < count; i++) {
    /* PublishRequest{topic, messages: [{data}]}: the data field is 1 + 4 + size bytes, its message 1 + 4 more. */
    size_t data = sizes[i];
    size_t inner = 1U + 4U + data;
    uint8_t *req = (uint8_t *)malloc(64U + inner);
    CHECK(req != NULL);
    if (req == NULL) break;
    size_t r = 0U;
    ps7_pb_bytes(req, &r, 0x0aU, "projects/demo-app/topics/big");
    req[r++] = 0x12U;
    for (int k = 0; k < 4; k++) req[r++] = (uint8_t)(((inner >> (7U * (unsigned)k)) & 0x7fU) | (k < 3 ? 0x80U : 0U));
    req[r++] = 0x0aU;
    for (int k = 0; k < 4; k++) req[r++] = (uint8_t)(((data >> (7U * (unsigned)k)) & 0x7fU) | (k < 3 ? 0x80U : 0U));
    memset(req + r, 'd', data);
    r += data;
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/Publish", req, r, NULL, 0U, NULL) == 0U);
    free(req);
  }
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/subscriptions/big-sub");
  msg[n++] = 0x10U;
  msg[n++] = 0x01U;
  msg[n++] = 0x18U;
  msg[n++] = 0x02U;
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  CHECK(femu_ps_grpc_unary(&svc, femu_slice_from_cstr("/google.pubsub.v1.Subscriber/Pull"), &none, 0U, false,
                           femu_slice_from_bytes(msg, n), ps7_reading(), &reply));
  *len = reply.response.len;
  size_t m = reply.message.len < cap - 1U ? reply.message.len : cap - 1U;
  if (m > 0U) memcpy(message, reply.message.ptr, m);
  message[m] = '\0';
  uint32_t status = reply.status;
  femu_ps_grpc_reply_free(&reply);
  femu_ps_service_destroy(&svc);
  return status;
}

/* The 10 MiB bounds (tonic's codec, decode.rs:188 and encode.rs:189), allowed exactly at the bound and refused one
 * byte past it: a request is decoded at 10485760 bytes (the strict Publisher at 10485761, lib.rs:2127) and refused
 * with OUT_OF_RANGE one byte more; a response (here a Pull's, whose size the test sets by the second message's data)
 * is sent at 10485760 bytes and split one byte past it. */
static FEMU_TEST_NOINLINE void test_ps_7_grpc_bounds(void) {
  enum { MAX = 10485760 };
  char message[256];
  struct {
    bool strict;
    const char *method;
    size_t limit;
  } const k_cases[] = {
      {false, "/google.pubsub.v1.Publisher/GetTopic", MAX},
      {false, "/google.pubsub.v1.Subscriber/GetSubscription", MAX},
      {true, "/google.pubsub.v1.Publisher/GetTopic", MAX + 1},
      {true, "/google.pubsub.v1.Subscriber/GetSubscription", MAX},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    femu_ps_service_t svc;
    ps7_service(&svc, k_cases[i].strict, NULL);
    uint8_t *at = ps7_sized_request(k_cases[i].limit, 'a');
    uint8_t *past = ps7_sized_request(k_cases[i].limit + 1U, 'a');
    if (at != NULL && past != NULL) {
      /* Decoded: the over-long name is refused by the handler, not the codec. */
      CHECK(ps7_grpc_status(&svc, k_cases[i].method, at, k_cases[i].limit, message, sizeof(message)) == 3U);
      CHECK(ps7_grpc_status(&svc, k_cases[i].method, past, k_cases[i].limit + 1U, message, sizeof(message)) == 11U);
      char want[160];
      snprintf(want, sizeof(want),
               "Error, decoded message length too large: found %zu bytes, the limit is: %zu bytes",
               k_cases[i].limit + 1U, k_cases[i].limit);
      CHECK(strcmp(message, want) == 0);
    }
    free(at);
    free(past);
    femu_ps_service_destroy(&svc);
  }

  /* The response bound, found by measuring one Pull and growing the second message by what is missing. */
  size_t sizes[2] = {5000000U, 5000000U};
  size_t len = 0U;
  CHECK(ps7_big_pull(sizes, 2U, &len, message, sizeof(message)) == 0U);
  CHECK(len > 10000000U && len < (size_t)MAX);
  sizes[1] += (size_t)MAX - len;
  CHECK(ps7_big_pull(sizes, 2U, &len, message, sizeof(message)) == 0U);
  CHECK(len == (size_t)MAX);
  sizes[1] += 1U;
  CHECK(ps7_big_pull(sizes, 2U, &len, message, sizeof(message)) == 0U);
  CHECK(len > sizes[0] && len < sizes[1]);
  /* One message alone is well inside. */
  CHECK(ps7_big_pull(sizes, 1U, &len, message, sizeof(message)) == 0U);
}

/* --- PICT (verification/pict/pubsub-auth.pict) --- */

static int ps7_pick(const char *value, const char *const *names, int count) {
  for (int i = 0; i < count; i++) {
    if (strcmp(value, names[i]) == 0) return i;
  }
  return -1;
}

/* One row: the verdict from the rule in the model's header, then the call. Accepted publisher/subscriber calls
 * succeed; an accepted unknown method is UNIMPLEMENTED (REST: a 4xx other than 401/403) and an accepted undecodable
 * body INTERNAL (REST: 400). */
static void ps7_auth_row(char **f) {
  static const char *const kProfile[] = {"emulator", "strict"};
  static const char *const kToken[] = {"none", "configured"};
  static const char *const kCredential[] = {"absent", "right", "wrong", "lowercase", "bare", "api-key", "repeated"};
  static const char *const kTransport[] = {"rest", "grpc"};
  static const char *const kCall[] = {"publisher", "subscriber", "unknown", "bad-body"};
  int profile = ps7_pick(f[0], kProfile, 2), token = ps7_pick(f[1], kToken, 2);
  int credential = ps7_pick(f[2], kCredential, 7), transport = ps7_pick(f[3], kTransport, 2);
  int call = ps7_pick(f[4], kCall, 4);
  CHECK(profile >= 0 && token >= 0 && credential >= 0 && transport >= 0 && call >= 0);
  if (profile < 0 || token < 0 || credential < 0 || transport < 0 || call < 0) return;
  femu_ps_service_t svc;
  ps7_service(&svc, profile == 1, token == 1 ? "tok" : NULL);
  /* demo-app's topic and subscription, created in the emulator profile's way (no credential needed there). */
  bool was_strict = svc.strict;
  svc.strict = false;
  static uint8_t msg[256];
  size_t n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/topics/orders");
  CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/CreateTopic", msg, n, NULL, 0U, NULL) == 0U);
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/subscriptions/orders-sub");
  ps7_pb_bytes(msg, &n, 0x12U, "projects/demo-app/topics/orders");
  CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/CreateSubscription", msg, n, NULL, 0U, NULL) == 0U);
  svc.strict = was_strict;

  /* authentication.rs: 0 accepted, 1 missing, 2 invalid. */
  int verdict = 0;
  if (profile == 1) {
    if (credential == 0) verdict = token == 1 ? 1 : 0;
    else verdict = (credential == 1 && token == 1) ? 0 : 2;
  }
  femu_slice_t auths[2];
  size_t auth_count = 0U;
  static const char *const kValue[] = {NULL, "Bearer tok", "Bearer nope", "bearer tok", "tok", NULL, "Bearer tok"};
  if (kValue[credential] != NULL) auths[auth_count++] = femu_slice_from_cstr(kValue[credential]);
  if (credential == 6) auths[auth_count++] = femu_slice_from_cstr("Bearer tok");
  bool api_key = credential == 5;

  if (transport == 1) {
    static const char *const kPath[] = {"/google.pubsub.v1.Publisher/GetTopic",
                                        "/google.pubsub.v1.Subscriber/GetSubscription",
                                        "/google.pubsub.v1.Subscriber/Nope", "/google.pubsub.v1.Publisher/GetTopic"};
    n = 0U;
    if (call == 3) {
      msg[n++] = 0x0aU; /* a length running past the end */
      msg[n++] = 0x7fU;
    } else {
      ps7_pb_bytes(msg, &n, 0x0aU,
                   call == 1 ? "projects/demo-app/subscriptions/orders-sub" : "projects/demo-app/topics/orders");
    }
    femu_ps_grpc_reply_t reply;
    femu_ps_grpc_reply_init(&reply);
    CHECK(femu_ps_grpc_unary(&svc, femu_slice_from_cstr(kPath[call]), auths, auth_count, api_key,
                             femu_slice_from_bytes(msg, n), ps7_reading(), &reply));
    static const uint32_t kAccepted[] = {0U, 0U, 12U, 13U};
    uint32_t want = verdict == 1 ? 7U : verdict == 2 ? 16U : kAccepted[call];
    if (reply.status != want) {
      fprintf(stderr, "ps7 auth pict %s/%s/%s/%s/%s: want %u, got %u\n", f[0], f[1], f[2], f[3], f[4], want,
              reply.status);
    }
    CHECK(reply.status == want);
    femu_ps_grpc_reply_free(&reply);
  } else {
    femu_http_header_t headers[3];
    size_t header_count = 0U;
    for (size_t i = 0U; i < auth_count; i++) {
      headers[header_count].name = femu_slice_from_cstr("authorization");
      headers[header_count++].value = auths[i];
    }
    if (api_key) {
      headers[header_count].name = femu_slice_from_cstr("x-goog-api-key");
      headers[header_count++].value = femu_slice_from_cstr("k");
    }
    static const char *const kMethod[] = {"GET", "GET", "POST", "PUT"};
    static const char *const kTarget[] = {"/v1/projects/demo-app/topics/orders",
                                          "/v1/projects/demo-app/subscriptions/orders-sub",
                                          "/v1/projects/demo-app/topics/orders:nope", "/v1/projects/demo-app/topics/t-2"};
    femu_ps_rest_reply_t reply;
    femu_ps_rest_reply_init(&reply);
    ps7_call(&svc, kMethod[call], femu_slice_from_cstr(kTarget[call]), headers, header_count,
             femu_slice_from_cstr(call == 3 ? "{" : call == 2 ? "{}" : ""), &reply);
    bool ok;
    if (verdict == 1) ok = reply.status == 403U;
    else if (verdict == 2) ok = reply.status == 401U;
    else if (call <= 1) ok = reply.status == 200U;
    else if (call == 3) ok = reply.status == 400U;
    else ok = reply.status >= 400U && reply.status < 500U && reply.status != 401U && reply.status != 403U;
    if (!ok) fprintf(stderr, "ps7 auth pict %s/%s/%s/%s/%s: got %u\n", f[0], f[1], f[2], f[3], f[4], reply.status);
    CHECK(ok);
    femu_ps_rest_reply_free(&reply);
  }
  femu_ps_service_destroy(&svc);
}

static FEMU_TEST_NOINLINE void test_ps_7_auth_pict(void) {
  static const char *const kFiles[2] = {"verification/pict/pubsub-auth.tsv", "verification/pict/pubsub-auth.seed.tsv"};
  for (size_t file = 0U; file < 2U; file++) {
    FILE *fp = fopen(kFiles[file], "r");
    CHECK(fp != NULL);
    if (fp == NULL) continue;
    char line[256];
    size_t rows = 0U;
    bool header = true;
    while (fgets(line, sizeof(line), fp) != NULL) {
      line[strcspn(line, "\r\n")] = '\0';
      if (header) {
        header = false;
        continue;
      }
      if (line[0] == '\0') continue;
      char *fields[6];
      CHECK(ps2_split_tabs(line, fields, 6U) == 5U);
      ps7_auth_row(fields);
      rows++;
    }
    fclose(fp);
    CHECK(rows >= (file == 0U ? 25U : 12U));
  }
}

/* Project boundaries: a resource of one project is reached only through its own project's path. The same leaf under
 * another project names a different (missing) resource for read, update, delete, publish and pull, and a body that
 * names another project's resource cannot redirect a route (the emulator refuses the mismatch; strict keeps the
 * route's name, rest.rs `topic_from_json` route precedence). A subscription may still name a topic of another
 * project, as production allows (tests/rest.rs:1083). */
static FEMU_TEST_NOINLINE void test_ps_7_project_boundary(void) {
  for (int profile = 0; profile < 2; profile++) {
    femu_ps_service_t svc;
    ps7_service(&svc, profile == 1, NULL);
    femu_ps_rest_reply_t reply;
    femu_ps_rest_reply_init(&reply);
    femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
#define PS7_DO(method, path, body) \
  ps7_call(&svc, method, femu_slice_from_cstr(path), NULL, 0U, femu_slice_from_cstr(body), &reply)
    /* W5A-02/04, W5B-05, DOC-B04/D06, production observations of 2026-12-30. */
#define PS7_TOPIC "/v1/projects/demo-a/topics/history"
#define PS7_SUB "/v1/projects/demo-a/subscriptions/history"
    /* Batch 24: Terraform sends explicit nulls and masks for absent sinks. */
    PS7_DO("PUT", PS7_TOPIC, "{\"labels\":null,\"messageRetentionDuration\":null}");
    CHECK(reply.status == 200U);
    PS7_DO("GET", PS7_TOPIC ":getIamPolicy?alt=json&prettyPrint=false&%24alt=json", "");
    CHECK(reply.status == 200U && strstr(reply.body.ptr, "etag"));
    if (!profile) {
      PS7_DO("GET", PS7_TOPIC ":getIamPolicy?key=local&access_token=local", "");
      CHECK(reply.status == 200U);
    }
    PS7_DO("POST", PS7_TOPIC ":setIamPolicy?alt=json", "{\"policy\":{\"etag\":\"AAAB\"}}");
    CHECK(reply.status == 200U);
    PS7_DO("GET", PS7_TOPIC ":getIamPolicy?fields=etag&quotaUser=u&userIp=local&oauth_token=x", "");
    CHECK(reply.status == 200U);
    PS7_DO("GET", PS7_TOPIC ":getIamPolicy?alt=json&options.requestedPolicyVersion=2", "");
    CHECK(reply.status == 400U);
    PS7_DO("GET", PS7_TOPIC ":getIamPolicy?alt=json&bogus=1", "");
    CHECK(reply.status == 400U);
#define PS7_IAC "{\"topic\":\"projects/demo-a/topics/history\","
    PS7_DO("PUT", PS7_SUB, PS7_IAC "\"deadLetterPolicy\":123}");
    CHECK(reply.status == 400U);
    PS7_DO("PUT", PS7_SUB, PS7_IAC "\"enableExactlyOnceDelivery\":true}");
    CHECK(reply.status == 501U);
    PS7_DO("PUT", PS7_SUB, PS7_IAC "\"bigqueryConfig\":{\"table\":\"t\"}}");
    CHECK(reply.status == 501U);
    PS7_DO("PUT", PS7_SUB, PS7_IAC "\"deadLetterPolicy\":null,\"retryPolicy\":null,\"expirationPolicy\":null,\"filter\":null,"
           "\"labels\":null,\"ackDeadlineSeconds\":null,\"messageRetentionDuration\":null,\"pushConfig\":null,"
           "\"enableMessageOrdering\":null,\"retainAckedMessages\":null,\"enableExactlyOnceDelivery\":false,"
           "\"bigqueryConfig\":null,\"cloudStorageConfig\":null,\"bigtableConfig\":null,\"tags\":{}}");
    CHECK(reply.status == 200U);
    for (unsigned wrapped = 0; wrapped < 2U; wrapped++) {
      PS7_DO("GET", PS7_SUB, "");
      CHECK(reply.status == 200U && strstr(reply.body.ptr, "\"ACTIVE\""));
      const char *end = strrchr(reply.body.ptr, '}');
      CHECK(end != NULL);
      char patch[2048];
      int n = snprintf(patch, sizeof(patch), "%s%.*s,\"labels\":{\"env\":\"edited\"}}%s",
                       wrapped ? "{\"subscription\":" : "", (int)(end - reply.body.ptr), reply.body.ptr, wrapped ? "}" : "");
      CHECK(n > 0 && (size_t)n < sizeof(patch));
      PS7_DO("PATCH", PS7_SUB "?updateMask=labels", patch);
      CHECK(reply.status == 200U && strstr(reply.body.ptr, "\"edited\""));
      PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{}");
      CHECK(reply.status == 200U);
    }
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"topicMessageRetentionDuration\":\"600s\",\"messageTransforms\":[{}]}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=state,analyticsHubSubscriptionInfo",
           "{\"state\":\"STATE_UNSPECIFIED\",\"analyticsHubSubscriptionInfo\":{}}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=state", "{\"state\":\"ACTIVE\"}");
    CHECK(reply.status == 501U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=tags,detached,enableExactlyOnceDelivery",
           "{\"tags\":{},\"detached\":false,\"enableExactlyOnceDelivery\":false}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=tags", "{\"tags\":{\"k\":\"v\"}}");
    CHECK(reply.status == 501U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=enableExactlyOnceDelivery", "{\"enableExactlyOnceDelivery\":true}");
    CHECK(reply.status == 501U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=bigqueryConfig", "{\"name\":\"wrong\",\"bigqueryConfig\":{\"table\":\"t\"}}");
    CHECK(reply.status == 400U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=bigqueryConfig,unknown", "{\"bigqueryConfig\":{\"table\":\"t\"}}");
    CHECK(reply.status == 400U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"tags\":{\"k\":\"v\"}}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"enableExactlyOnceDelivery\":true}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"tags\":null,\"detached\":false,\"messageTransforms\":[]}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=bigqueryConfig", "{\"bigqueryConfig\":[]}");
    CHECK(reply.status == 501U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=messageTransforms", "{\"messageTransforms\":{}}");
    CHECK(reply.status == 501U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"enableExactlyOnceDelivery\":0}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"tags\":false}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"labels\":{},\"bigtableConfig\":{\"table\":\"t\"}}");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"enableExactlyOnceDelivery\":{}}");
    CHECK(reply.status == 200U);
    /* Unselected, unknown metadata is not a declared subscription sink. */
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels", "{\"labels\":{},\"otherMetadata\":123}");
    CHECK(reply.status == 200U);
#undef PS7_IAC
    static const struct { const char *path, *body; unsigned status; } sinks[] = {
      {PS7_SUB "?updateMask=labels,bigqueryConfig", "{\"subscription\":{\"labels\":{\"env\":\"test\"}}}", 200U},
      {PS7_SUB "?updateMask=labels,bigqueryConfig", "{\"subscription\":{\"labels\":{\"env\":\"bad\"},\"bigqueryConfig\":{\"x\":1}}}", 501U},
      {PS7_SUB "?updateMask=labels,cloud_storage_config", "{\"subscription\":{\"labels\":{\"env\":\"test\"}}}", 200U},
      {PS7_SUB "?updateMask=labels,bigquery_config", "{\"subscription\":{\"labels\":{\"env\":\"test\"},\"bigquery_config\":null}}", 200U},
      {PS7_SUB "?updateMask=labels,message_transforms", "{\"subscription\":{\"labels\":{\"env\":\"bad\"},\"message_transforms\":[{}]}}", 501U},
      {PS7_SUB "?updateMask=labels,bigqueryConfig", "{\"subscription\":{\"labels\":{\"env\":\"test\"},\"bigqueryConfig\":{}}}", 200U},
      {PS7_SUB "?updateMask=labels,messageTransforms", "{\"subscription\":{\"labels\":{\"env\":\"test\"}}}", 200U},
      {PS7_SUB "?updateMask=labels,cloudStorageConfig", "{\"subscription\":{\"labels\":{\"env\":\"test\"},\"cloudStorageConfig\":null}}", 200U},
      {PS7_SUB "?updateMask=labels,bigtable_config", "{\"subscription\":{\"labels\":{\"env\":\"test\"},\"bigtable_config\":null}}", 200U},
      {PS7_SUB "?updateMask=labels,bigtableConfig", "{\"subscription\":{\"labels\":{\"env\":\"bad\"},\"bigtableConfig\":{\"x\":1}}}", 501U},
      {PS7_SUB "?updateMask=labels,cloud_storage_config", "{\"subscription\":{\"labels\":{\"env\":\"test\"},\"cloud_storage_config\":{}}}", 200U},
      {PS7_SUB "?updateMask=labels,bigtableConfig", "{\"subscription\":{\"labels\":{\"env\":\"test\"}}}", 200U},
      {PS7_SUB "?updateMask=labels,message_transforms", "{\"subscription\":{\"labels\":{\"env\":\"test\"},\"message_transforms\":null}}", 200U},
      {PS7_SUB "?updateMask=labels,messageTransforms", "{\"subscription\":{\"labels\":{\"env\":\"test\"},\"messageTransforms\":[]}}", 200U},
      {PS7_SUB "?updateMask=labels,bigtableConfig", "{\"subscription\":{\"labels\":{\"env\":\"test\"},\"bigtableConfig\":{}}}", 200U},
      {PS7_SUB "?updateMask=labels,cloud_storage_config", "{\"subscription\":{\"labels\":{\"env\":\"bad\"},\"cloud_storage_config\":{\"x\":1}}}", 501U},
    };
    for (size_t i = 0; i < sizeof(sinks) / sizeof(sinks[0]); i++) {
      PS7_DO("PATCH", sinks[i].path, sinks[i].body);
      CHECK(reply.status == sinks[i].status);
      PS7_DO("GET", PS7_SUB, "");
      CHECK(reply.status == 200U && strstr(reply.body.ptr, "\"test\""));
    }
    PS7_DO("PATCH", PS7_SUB "?updateMask=messageRetentionDuration", "{\"messageRetentionDuration\":123}");
    CHECK(reply.status == 400U && strstr(reply.body.ptr, "duration must be a string"));
    PS7_DO("PATCH", PS7_SUB "?updateMask=expirationPolicy", "{\"expirationPolicy\":123}");
    CHECK(reply.status == 400U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=retryPolicy", "{\"retryPolicy\":{\"minimumBackoff\":123}}");
    CHECK(reply.status == 400U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=deadLetterPolicy",
           "{\"deadLetterPolicy\":{\"deadLetterTopic\":\"projects/demo-a/topics/history\",\"maxDeliveryAttempts\":false}}");
    CHECK(reply.status == 400U && strstr(reply.body.ptr, "number must be a non-negative integer"));
    PS7_DO("PATCH", PS7_SUB "?updateMask=retryPolicy,expirationPolicy,deadLetterPolicy,messageRetentionDuration",
           "{\"messageRetentionDuration\":\"3600s\",\"expirationPolicy\":{\"ttl\":\"86400s\"},"
           "\"retryPolicy\":{\"minimumBackoff\":\"15s\",\"maximumBackoff\":\"60s\"},"
           "\"deadLetterPolicy\":{\"deadLetterTopic\":\"projects/demo-a/topics/history\",\"maxDeliveryAttempts\":7}}");
    CHECK(reply.status == 200U && strstr(reply.body.ptr, "3600s") && strstr(reply.body.ptr, "86400s") &&
          strstr(reply.body.ptr, "15s") && strstr(reply.body.ptr, "60s") && strstr(reply.body.ptr, "maxDeliveryAttempts"));
    PS7_DO("PATCH", PS7_SUB "?updateMask=expirationPolicy,retryPolicy,deadLetterPolicy",
           "{\"expirationPolicy\":{\"ttl\":null},\"retryPolicy\":{\"minimumBackoff\":null,\"maximumBackoff\":null},"
           "\"deadLetterPolicy\":{\"deadLetterTopic\":\"projects/demo-a/topics/history\",\"maxDeliveryAttempts\":null}}");
    CHECK(reply.status == 200U && !strstr(reply.body.ptr, "86400s") && !strstr(reply.body.ptr, "15s"));
    PS7_DO("PATCH", PS7_SUB "?updateMask=labels,retryPolicy,expirationPolicy,deadLetterPolicy,messageRetentionDuration",
           "{\"labels\":null,\"retryPolicy\":null,\"expirationPolicy\":null,\"deadLetterPolicy\":null,\"messageRetentionDuration\":null}");
    CHECK(reply.status == 200U && !strstr(reply.body.ptr, "\"env\"") && !strstr(reply.body.ptr, "retryPolicy") &&
          !strstr(reply.body.ptr, "deadLetterPolicy") && !strstr(reply.body.ptr, "3600s"));
    PS7_DO("DELETE", PS7_SUB, "");
    CHECK(reply.status == 200U);
    PS7_DO("PATCH", PS7_TOPIC "?updateMask=labels%2CmessageRetentionDuration",
           "{\"labels\":{\"env\":\"dev\"},\"messageRetentionDuration\":\"86400s\"}");
    CHECK(reply.status == 200U && strstr(reply.body.ptr, "dev") && strstr(reply.body.ptr, "86400s"));
    PS7_DO("PATCH", PS7_TOPIC, "{\"topic\":{\"messageRetentionDuration\":\"599s\"},\"updateMask\":\"messageRetentionDuration\"}");
    CHECK(reply.status == 400U && strstr(reply.body.ptr, "INVALID_ARGUMENT"));
    PS7_DO("GET", PS7_TOPIC, "");
    CHECK(reply.status == 200U && strstr(reply.body.ptr, "86400s"));
    PS7_DO("PATCH", PS7_TOPIC "?updateMask=messageRetentionDuration",
           "{\"topic\":{\"messageRetentionDuration\":\"600s\"},\"updateMask\":\"messageRetentionDuration\"}");
    CHECK(reply.status == 400U);
    PS7_DO("PATCH", PS7_TOPIC, "{\"messageRetentionDuration\":\"600s\",\"update_mask\":\"messageRetentionDuration\"}");
    CHECK(reply.status == 200U && strstr(reply.body.ptr, "600s") && strstr(reply.body.ptr, "dev"));
    PS7_DO("POST", PS7_TOPIC ":publish", "{\"messages\":[{\"data\":\"QQ==\",\"attributes\":{\"a\":\"1\"}},{\"data\":\"Qg==\"}]}");
    CHECK(reply.status == 200U);
    for (int filtered = 0; filtered < 2; filtered++) {
      PS7_DO("PUT", PS7_SUB, filtered ? "{\"topic\":\"projects/demo-a/topics/history\",\"filter\":\"attributes:a\"}"
                                     : "{\"topic\":\"projects/demo-a/topics/history\"}");
      CHECK(reply.status == 200U);
      PS7_DO("PATCH", PS7_SUB "?updateMask=ackDeadlineSeconds,labels", "{\"ackDeadlineSeconds\":30,\"labels\":{\"env\":\"dev\"}}");
      CHECK(reply.status == 200U && strstr(reply.body.ptr, "dev") && strstr(reply.body.ptr, "30"));
      for (int repeat = 0; repeat < 2; repeat++) {
        PS7_DO("POST", PS7_SUB ":seek", "{\"time\":\"2026-01-02T03:04:04Z\"}");
        CHECK(reply.status == 200U);
        PS7_DO("POST", PS7_SUB ":pull", "{\"maxMessages\":10,\"returnImmediately\":true}");
        CHECK(reply.status == 200U && strstr(reply.body.ptr, "QQ=="));
        CHECK((strstr(reply.body.ptr, "Qg==") == NULL) == filtered);
        CHECK(!strstr(strstr(reply.body.ptr, "QQ==") + 4, "QQ=="));
      }
      PS7_DO("DELETE", PS7_SUB, "");
      CHECK(reply.status == 200U);
    }
    PS7_DO("PATCH", PS7_TOPIC, "{\"topic\":{},\"updateMask\":\"messageRetentionDuration\"}");
    CHECK(reply.status == 200U && !strstr(reply.body.ptr, "messageRetentionDuration"));
#define PS7_PUSH "{\"topic\":\"projects/demo-a/topics/history\",\"pushConfig\":{\"pushEndpoint\":\"https://example.com/push\","
    PS7_DO("PUT", PS7_SUB, PS7_PUSH "\"noWrapper\":{},\"pubsubWrapper\":{}}}");
    CHECK(reply.status == 400U && strstr(reply.body.ptr, "INVALID_ARGUMENT"));
    PS7_DO("PUT", PS7_SUB, PS7_PUSH "\"pubsubWrapper\":{}}}");
    CHECK(reply.status == 200U && strstr(reply.body.ptr, "pubsubWrapper"));
    PS7_DO("PATCH", PS7_SUB "?update_mask=pushConfig", PS7_PUSH "\"pubsub_wrapper\":null,\"no_wrapper\":{\"write_metadata\":true}}}");
    CHECK(reply.status == 200U && strstr(reply.body.ptr, "noWrapper"));
    PS7_DO("PATCH", PS7_SUB "?updateMask=pushConfig&update_mask=pushConfig", "{}");
    CHECK(reply.status == 400U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=pushConfig", "{\"update_mask\":\"labels\",\"pushConfig\":{}}");
    CHECK(reply.status == 400U);
    PS7_DO("PATCH", PS7_SUB "?updateMask=pushConfig", "{\"pushConfig\":{\"noWrapper\":{}}}");
    CHECK(reply.status == 400U);
    for (int metadata = 0; metadata < 2; metadata++) {
      PS7_DO("PATCH", PS7_SUB "?updateMask=pushConfig", metadata ? PS7_PUSH "\"noWrapper\":{\"writeMetadata\":true}}}"
                                                               : PS7_PUSH "\"noWrapper\":{\"writeMetadata\":false}}}");
      CHECK(reply.status == 200U);
      PS7_DO("GET", PS7_SUB, "");
      CHECK(reply.status == 200U && strstr(reply.body.ptr, "noWrapper") && !strstr(reply.body.ptr, "pubsubWrapper"));
      CHECK(strstr(reply.body.ptr, metadata ? "true" : "false"));
      PS7_DO("PATCH", PS7_SUB "?updateMask=pushConfig", PS7_PUSH "\"pubsubWrapper\":{},\"noWrapper\":{}}}");
      CHECK(reply.status == 400U && strstr(reply.body.ptr, "INVALID_ARGUMENT"));
    }
    PS7_DO("DELETE", PS7_SUB, "");
    PS7_DO("DELETE", PS7_TOPIC, "");
#undef PS7_PUSH
#undef PS7_SUB
#undef PS7_TOPIC
    PS7_DO("PUT", "/v1/projects/demo-a/topics/owned", "{}");
    CHECK(reply.status == 200U);
    /* A nonempty list needs a names array. Refusing its allocation must report the transport's own error. */
    FILE *cases = fopen("verification/pict/pubsub-list-oom.tsv", "r");
    CHECK(cases != NULL);
    char row[96];
    CHECK(fgets(row, sizeof(row), cases) != NULL);
    size_t rows = 0U;
    while (fgets(row, sizeof(row), cases) != NULL) {
      char mode[16], transport[8], allocation[16];
      CHECK(sscanf(row, "%15s %7s %15s", mode, transport, allocation) == 3);
      CHECK(strcmp(mode, "Strict") == 0 || strcmp(mode, "Emulator") == 0);
      if ((strcmp(mode, "Strict") == 0) != (profile == 1)) continue;
      bool denied = strcmp(allocation, "Denied") == 0;
      CHECK(denied || strcmp(allocation, "Granted") == 0);
      femu_ps_registry_debug_fail_at(denied ? 1U : 0U);
      if (strcmp(transport, "REST") == 0) {
        PS7_DO("GET", "/v1/projects/demo-a/topics", "");
        CHECK(reply.status == (denied ? 500U : 200U));
        CHECK(strstr(reply.body.ptr, denied ? "out of memory" : "projects/demo-a/topics/owned") != NULL);
        if (denied) CHECK(strstr(reply.body.ptr, "INTERNAL") != NULL);
      } else {
        CHECK(strcmp(transport, "gRPC") == 0);
        uint8_t msg[64];
        size_t n = 0U;
        ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-a");
        char message[64];
        uint32_t status = ps7_grpc_status(&svc, "/google.pubsub.v1.Publisher/ListTopics", msg, n, message, sizeof(message));
        CHECK(status == (denied ? FEMU_PS_GRPC_RESOURCE_EXHAUSTED : FEMU_PS_GRPC_OK));
        CHECK(strcmp(message, denied ? "out of memory" : "") == 0);
      }
      CHECK(femu_ps_registry_debug_allocs() >= 1U);
      femu_ps_registry_debug_fail_at(0U);
      CHECK(femu_ps_registry_topic_count(svc.reg) == 1U);
      rows++;
    }
    CHECK(!ferror(cases) && rows == 4U);
    fclose(cases);
    if (profile == 0) {
      /* Updating just enforceInTransit retains the two original regions in order, even after the request arena dies. */
      PS7_DO("PUT", "/v1/projects/demo-a/topics/regions",
             "{\"messageStoragePolicy\":{\"allowedPersistenceRegions\":[\"us-east1\",\"europe-west1\"]}}");
      CHECK(reply.status == 200U);
      PS7_DO("PATCH", "/v1/projects/demo-a/topics/regions",
             "{\"topic\":{\"messageStoragePolicy\":{\"enforceInTransit\":true}},\"updateMask\":\"messageStoragePolicy.enforceInTransit\"}");
      CHECK(reply.status == 200U);
      femu_ps_topic_t got;
      femu_ps_error_t err;
      CHECK(femu_ps_registry_get_topic(svc.reg, ps2_s("projects/demo-a/topics/regions"), &got, &err));
      CHECK(got.has_storage_policy && got.enforce_in_transit && got.region_count == 2U);
      CHECK(ps2_slice_is(got.allowed_persistence_regions[0], "us-east1"));
      CHECK(ps2_slice_is(got.allowed_persistence_regions[1], "europe-west1"));
    }
    PS7_DO("PUT", "/v1/projects/demo-a/subscriptions/owned-sub", "{\"topic\":\"projects/demo-a/topics/owned\"}");
    CHECK(reply.status == 200U);
    PS7_DO("POST", "/v1/projects/demo-a/topics/owned:publish", "{\"messages\":[{\"data\":\"eA==\"}]}");
    CHECK(reply.status == 200U);
    /* Allowed: the owner's own paths. */
    PS7_DO("GET", "/v1/projects/demo-a/topics/owned", "");
    CHECK(reply.status == 200U);
    PS7_DO("GET", "/v1/projects/demo-a/subscriptions/owned-sub", "");
    CHECK(reply.status == 200U);
    /* Denied: the same leaves under another project. */
    PS7_DO("GET", "/v1/projects/demo-b/topics/owned", "");
    CHECK(reply.status == 404U);
    PS7_DO("GET", "/v1/projects/demo-b/subscriptions/owned-sub", "");
    CHECK(reply.status == 404U);
    PS7_DO("PATCH", "/v1/projects/demo-b/topics/owned", "{\"topic\":{\"labels\":{\"a\":\"b\"}},\"updateMask\":\"labels\"}");
    CHECK(reply.status == 404U);
    PS7_DO("PATCH", "/v1/projects/demo-b/subscriptions/owned-sub",
           "{\"subscription\":{\"ackDeadlineSeconds\":30},\"updateMask\":\"ackDeadlineSeconds\"}");
    CHECK(reply.status == 404U);
    PS7_DO("POST", "/v1/projects/demo-b/topics/owned:publish", "{\"messages\":[{\"data\":\"eA==\"}]}");
    CHECK(reply.status == 404U);
    PS7_DO("POST", "/v1/projects/demo-b/subscriptions/owned-sub:pull", "{\"maxMessages\":1,\"returnImmediately\":true}");
    CHECK(reply.status == 404U);
    PS7_DO("DELETE", "/v1/projects/demo-b/subscriptions/owned-sub", "");
    CHECK(reply.status == 404U);
    PS7_DO("DELETE", "/v1/projects/demo-b/topics/owned", "");
    CHECK(reply.status == 404U);
    PS7_DO("GET", "/v1/projects/demo-b/topics", "");
    CHECK(reply.status == 200U && reply.body.len <= 3U); /* `{}` (strict adds a newline) */
    PS7_DO("GET", "/v1/projects/demo-b/subscriptions", "");
    CHECK(reply.status == 200U && reply.body.len <= 3U);
    /* A body naming another project's topic cannot redirect a PATCH of this one. */
    PS7_DO("PATCH", "/v1/projects/demo-b/topics/other",
           "{\"topic\":{\"name\":\"projects/demo-a/topics/owned\"},\"updateMask\":\"labels\"}");
    CHECK(reply.status == 400U);
    CHECK(strstr(reply.body.ptr, "topic.name must match the request path") != NULL);
    /* A create whose body names another project's resource. */
    PS7_DO("PUT", "/v1/projects/demo-b/topics/owned", "{\"name\":\"projects/demo-a/topics/owned\"}");
    if (profile == 1) {
      CHECK(reply.status == 200U);
      CHECK(strstr(reply.body.ptr, "projects/demo-b/topics/owned") != NULL);
    } else {
      CHECK(reply.status == 400U);
    }
    /* The owner's resources are untouched, and its message is still there. */
    PS7_DO("POST", "/v1/projects/demo-a/subscriptions/owned-sub:pull", "{\"maxMessages\":5,\"returnImmediately\":true}");
    CHECK(reply.status == 200U && strstr(reply.body.ptr, "eA==") != NULL);
#undef PS7_DO
    (void)none;
    femu_ps_rest_reply_free(&reply);
    femu_ps_service_destroy(&svc);
  }
}

/* --- The port --- */

static uint64_t g_ps7_now;
static uint64_t ps7_clock(void) { return g_ps7_now; }

static void ps7_port_start(femu_server_t *srv, const femu_ps_settings_t *settings) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(PS7_CLOCK_SECONDS, 0U);
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled = true;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].port = 0U;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops = &femu_ps_product_ops;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].settings = settings;
  CHECK(femu_server_init(srv, &cfg));
  CHECK(srv->bound_product_port[FEMU_PRODUCT_PUBSUB] != 0U);
  CHECK(femu_ps_port_service(srv) != NULL);
}

static int ps7_connect(femu_server_t *srv) {
  int fd = m7_connect_loopback(srv->bound_product_port[FEMU_PRODUCT_PUBSUB]);
  for (int i = 0; i < 5; i++) (void)femu_server_step(srv, 1);
  return fd;
}

/* One request with a JSON body; reads until the answer's body has arrived (`needle`). */
static size_t ps7_http(femu_server_t *srv, int fd, const char *method, const char *path, const char *body,
                       uint8_t *buf, size_t cap, const char *needle) {
  char req[1024];
  int n = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: %zu\r\n\r\n%s", method,
                   path, strlen(body), body);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  m7_send_all(srv, fd, req, (size_t)n);
  if (needle == NULL) return 0U;
  bool closed = false;
  return si_read_until(srv, fd, buf, cap, 0U, needle, &closed);
}

/* The settings reach the service; a strict unary Pull without `returnImmediately` waits: it is answered once a
 * message arrives, with the last empty answer after 20 s, and a client that leaves stops it
 * (lib.rs `pull_unary`). The emulator profile answers at once. */
static FEMU_TEST_NOINLINE void test_ps_7_port(void) {
  g_ps7_now = 5000U;
  femu_product_port_set_clock(ps7_clock);
  femu_ps_settings_t settings;
  memset(&settings, 0, sizeof(settings));
  settings.strict = true;
  settings.seed = PS7_SEED;
  femu_server_t srv;
  ps7_port_start(&srv, &settings);
  CHECK(femu_ps_port_service(&srv)->strict);
  static uint8_t buf[8192];
  int fd = ps7_connect(&srv);
  size_t n = ps7_http(&srv, fd, "PUT", "/v1/projects/demo-app/topics/orders", "{}", buf, sizeof(buf), "}\n");
  CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL && n > 0U);
  CHECK(strstr((const char *)buf, "application/json; charset=UTF-8") != NULL);
  ps7_http(&srv, fd, "PUT", "/v1/projects/demo-app/subscriptions/orders-sub",
           "{\"topic\":\"projects/demo-app/topics/orders\"}", buf, sizeof(buf), "}\n");
  CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL);

  /* A waiting Pull: nothing comes back while the subscription is empty. */
  int waiter = ps7_connect(&srv);
  ps7_http(&srv, waiter, "POST", "/v1/projects/demo-app/subscriptions/orders-sub:pull", "{\"maxMessages\":1}", NULL, 0U,
           NULL);
  bool closed = false;
  for (int i = 0; i < 4; i++) {
    g_ps7_now += 25U;
    CHECK(si_quiet(&srv, waiter, 5, &closed) == 0U && !closed);
  }
  ps7_http(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", "{\"messages\":[{\"data\":\"eA==\"}]}", buf,
           sizeof(buf), "}\n");
  CHECK(strstr((const char *)buf, "messageIds") != NULL);
  g_ps7_now += 25U;
  n = si_read_until(&srv, waiter, buf, sizeof(buf), 0U, "}\n}\n", &closed);
  CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL && strstr((const char *)buf, "\"data\": \"eA==\"") != NULL);

  /* Nothing arrives: the last empty answer after 20 s, not before. */
  ps7_http(&srv, waiter, "POST", "/v1/projects/demo-app/subscriptions/orders-sub:pull", "{\"maxMessages\":1}", NULL, 0U,
           NULL);
  CHECK(si_quiet(&srv, waiter, 5, &closed) == 0U && !closed);
  g_ps7_now += 19990U;
  CHECK(si_quiet(&srv, waiter, 5, &closed) == 0U && !closed);
  g_ps7_now += 10U;
  n = si_read_until(&srv, waiter, buf, sizeof(buf), 0U, "\r\n\r\n{}\n", &closed);
  CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL && !closed);

  /* `returnImmediately` answers at once. */
  ps7_http(&srv, waiter, "POST", "/v1/projects/demo-app/subscriptions/orders-sub:pull",
           "{\"maxMessages\":1,\"returnImmediately\":true}", buf, sizeof(buf), "\r\n\r\n{}\n");
  CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL);

  /* A waiting Pull whose subscription is deleted ends with the error. */
  ps7_http(&srv, waiter, "POST", "/v1/projects/demo-app/subscriptions/orders-sub:pull", "{\"maxMessages\":1}", NULL, 0U,
           NULL);
  CHECK(si_quiet(&srv, waiter, 5, &closed) == 0U);
  ps7_http(&srv, fd, "DELETE", "/v1/projects/demo-app/subscriptions/orders-sub", "", buf, sizeof(buf), "}\n");
  g_ps7_now += 25U;
  si_read_until(&srv, waiter, buf, sizeof(buf), 0U, "}\n}\n", &closed);
  CHECK(strstr((const char *)buf, "HTTP/1.1 404") != NULL && strstr((const char *)buf, "NOT_FOUND") != NULL);

  /* A client that leaves while waiting: the held Pull is dropped, and a message published later stays available. */
  ps7_http(&srv, fd, "PUT", "/v1/projects/demo-app/subscriptions/orders-sub",
           "{\"topic\":\"projects/demo-app/topics/orders\"}", buf, sizeof(buf), "}\n");
  ps7_http(&srv, waiter, "POST", "/v1/projects/demo-app/subscriptions/orders-sub:pull", "{\"maxMessages\":1}", NULL, 0U,
           NULL);
  CHECK(si_quiet(&srv, waiter, 5, &closed) == 0U);
  close(waiter);
  for (int i = 0; i < 10; i++) (void)femu_server_step(&srv, 1);
  ps7_http(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", "{\"messages\":[{\"data\":\"eQ==\"}]}", buf,
           sizeof(buf), "}\n");
  g_ps7_now += 100U;
  for (int i = 0; i < 10; i++) (void)femu_server_step(&srv, 1);
  ps7_http(&srv, fd, "POST", "/v1/projects/demo-app/subscriptions/orders-sub:pull",
           "{\"maxMessages\":1,\"returnImmediately\":true}", buf, sizeof(buf), "}\n}\n");
  CHECK(strstr((const char *)buf, "\"data\": \"eQ==\"") != NULL);

  /* A miss can mask a later creation only on this connection, during the negative TTL, and without a prior hit. */
  femu_ps_registry_t *reg = femu_ps_port_service(&srv)->reg;
  femu_ps_error_t err;
  srv.services.profile.kind = FEMU_PROFILE_STRICT;
  FILE *cases = fopen("verification/pict/pubsub-negative-cache.tsv", "r");
  CHECK(cases != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), cases) != NULL);
  size_t rows = 0U;
  while (fgets(row, sizeof(row), cases) != NULL) {
    char enabled[8], prior[8], conn[16], age[16];
    CHECK(sscanf(row, "%7s %7s %15s %15s", enabled, prior, conn, age) == 4);
    bool cache = strcmp(enabled, "On") == 0;
    bool seen = strcmp(prior, "Seen") == 0;
    bool same = strcmp(conn, "Same") == 0;
    bool other = strcmp(conn, "Other") == 0;
    bool expired = strcmp(age, "Expired") == 0;
    bool last = strcmp(age, "Last") == 0;
    CHECK((cache || strcmp(enabled, "Off") == 0) && (seen || strcmp(prior, "Miss") == 0));
    CHECK((same || other || strcmp(conn, "Reopened") == 0) && (expired || last || strcmp(age, "Fresh") == 0));
    srv.services.profile.pubsub_rest_negative_cache = cache;
    char name[96], path[112];
    snprintf(name, sizeof(name), "projects/demo-app/subscriptions/cached-%zu", ++rows);
    snprintf(path, sizeof(path), "/v1/%s", name);
    if (seen) {
      CHECK(ps3_create_sub(reg, name, "projects/demo-app/topics/orders", &err));
      ps7_http(&srv, fd, "GET", path, "", buf, sizeof(buf), "}\n");
      CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL);
      CHECK(femu_ps_registry_delete_subscription(reg, ps2_s(name), &err));
    }
    ps7_http(&srv, fd, "GET", path, "", buf, sizeof(buf), "}\n");
    CHECK(strstr((const char *)buf, "HTTP/1.1 404") != NULL && strstr((const char *)buf, "NOT_FOUND") != NULL);
    CHECK(ps3_create_sub(reg, name, "projects/demo-app/topics/orders", &err));
    if (last || expired) {
      femu_i128_t delta = {0, expired ? 10350000000ULL : 10349999999ULL};
      CHECK(femu_vclock_advance(&srv.clock, delta, (femu_i128_t){0, 0U}) == FEMU_CLOCK_OK);
    }
    if (!same && !other) {
      close(fd);
      for (int i = 0; i < 5; i++) (void)femu_server_step(&srv, 1);
      fd = ps7_connect(&srv);
    }
    int reader = other ? ps7_connect(&srv) : fd;
    ps7_http(&srv, reader, "GET", path, "", buf, sizeof(buf), "}\n");
    bool masked = cache && !seen && same && !expired;
    CHECK(strstr((const char *)buf, masked ? "HTTP/1.1 404" : "HTTP/1.1 200") != NULL);
    CHECK(strstr((const char *)buf, masked ? "NOT_FOUND" : name) != NULL);
    if (other) close(reader);
  }
  CHECK(!ferror(cases) && rows >= 8U);
  fclose(cases);
  CHECK(femu_ps_registry_subscription_count(reg) == 1U + rows && femu_ps_registry_topic_count(reg) == 1U);
  femu_ps_port_invalidate_delivery(&srv);
  femu_ps_port_reset_scope(&srv, NULL);
  CHECK(femu_ps_registry_subscription_count(reg) == 0U && femu_ps_registry_topic_count(reg) == 0U);
  close(fd);
  femu_server_destroy(&srv);

  /* Without settings the port takes the server's profile (emulator here), and a Pull answers at once. */
  ps7_port_start(&srv, NULL);
  CHECK(!femu_ps_port_service(&srv)->strict);
  fd = ps7_connect(&srv);
  ps7_http(&srv, fd, "PUT", "/v1/projects/demo-app/topics/orders", "{}", buf, sizeof(buf), "\"}");
  ps7_http(&srv, fd, "PUT", "/v1/projects/demo-app/subscriptions/orders-sub",
           "{\"topic\":\"projects/demo-app/topics/orders\"}", buf, sizeof(buf), "\"ACTIVE\"");
  n = ps7_http(&srv, fd, "POST", "/v1/projects/demo-app/subscriptions/orders-sub:pull", "{}", buf, sizeof(buf),
               "\r\n\r\n{}");
  CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL && n > 0U);
  close(fd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

/* A protobuf length-delimited field (`tag` is the whole key byte) appended at `out + *n`. */
static void ps7_pb_bytes(uint8_t *out, size_t *n, uint8_t tag, const char *value) {
  size_t len = strlen(value);
  CHECK(len < 128U);
  out[(*n)++] = tag;
  out[(*n)++] = (uint8_t)len;
  memcpy(out + *n, value, len);
  *n += len;
}

/* One gRPC call on stream `sid`: HEADERS (with `auth` when given) and, unless `msg` is NULL, one DATA frame with
 * the message, ending the stream. */
static void ps7_grpc_send(femu_server_t *srv, int fd, uint32_t sid, const char *path, const char *auth,
                          const uint8_t *msg, size_t len) {
  static uint8_t out[16384];
  /* HEADERS: POST, http, :path, content-type and authorization (literal, indexed names), long values allowed. */
  static uint8_t hb[12288];
  size_t hn = 0U;
  hb[hn++] = 0x83U;
  hb[hn++] = 0x86U;
  hn += ms_hp_lit(hb + hn, 4U, (const uint8_t *)path, strlen(path));
  hn += ms_hp_lit(hb + hn, 31U, (const uint8_t *)"application/grpc", 16U);
  if (auth != NULL) {
    CHECK(strlen(auth) < 9000U);
    hn += ms_hp_lit(hb + hn, 23U, (const uint8_t *)auth, strlen(auth));
  }
  femu_h2_write_frame_header(out, (uint32_t)hn, FEMU_H2_FRAME_HEADERS,
                             (uint8_t)(FEMU_H2_FLAG_END_HEADERS | (msg == NULL ? FEMU_H2_FLAG_END_STREAM : 0U)), sid);
  memcpy(out + 9U, hb, hn);
  size_t op = 9U + hn;
  if (msg != NULL) {
    CHECK(op + 14U + len <= sizeof(out));
    femu_h2_write_frame_header(out + op, (uint32_t)(5U + len), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, sid);
    femu_grpc_write_frame_header(out + op + 9U, 0U, (uint32_t)len);
    if (len > 0U) memcpy(out + op + 14U, msg, len);
    op += 14U + len;
  }
  m7_send_all(srv, fd, (const char *)out, op);
}

/* Whether stream `sid` has ended in `rx`, with its status and message count. */
static bool ps7_grpc_ended(const fws_rx_t *rx, uint32_t sid, int *status, size_t *messages, size_t *first_len) {
  static uint8_t concat[16384];
  size_t offs[8][2];
  bool ended = false;
  *messages = fws_msgs(rx, sid, concat, sizeof(concat), offs, 8U, &ended, status);
  if (first_len != NULL) *first_len = *messages > 0U ? offs[0][1] : 0U;
  return ended;
}

/* Turns the reactor a few times without waiting on the wall clock. */
static void ps7_spin(femu_server_t *srv, int fd, fws_rx_t *rx) {
  for (int i = 0; i < 20; i++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, rx->raw + rx->len, sizeof(rx->raw) - rx->len);
    if (r > 0) rx->len += (size_t)r;
  }
}

/* gRPC over the port: unary methods answer at once; Pull runs as a stream so a strict one waits (the last empty answer after 20 s, lib.rs `pull_unary`); authentication refuses before the request is read; a status
 * message longer than 128 bytes arrives whole; a client that resets a waiting Pull leaves the message to others. */
static FEMU_TEST_NOINLINE void test_ps_7_grpc_port(void) {
  g_ps7_now = 5000U;
  femu_product_port_set_clock(ps7_clock);
  femu_ps_settings_t settings;
  memset(&settings, 0, sizeof(settings));
  settings.strict = true;
  settings.local_bearer_token = "tok";
  settings.seed = PS7_SEED;
  femu_server_t srv;
  ps7_port_start(&srv, &settings);
  static fws_rx_t rx;
  memset(&rx, 0, sizeof(rx));
  int fd = m7_connect_loopback(srv.bound_product_port[FEMU_PRODUCT_PUBSUB]);
  uint8_t preface[64];
  size_t pn = si_h2_preface(preface);
  m7_send_all(&srv, fd, (const char *)preface, pn);
  uint8_t msg[256];
  size_t n = 0U;
  int status = -1;
  size_t count = 0U, first = 0U;
  const char *auth = "Bearer tok";

  /* Unary: refused without the token, then served with it. */
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/topics/orders");
  ps7_grpc_send(&srv, fd, 1U, "/google.pubsub.v1.Publisher/CreateTopic", NULL, msg, n);
  fws_pump(&srv, fd, &rx, 1U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 1U, &status, &count, NULL) && status == 7 && count == 0U);
  ps7_grpc_send(&srv, fd, 3U, "/google.pubsub.v1.Publisher/CreateTopic", auth, msg, n);
  fws_pump(&srv, fd, &rx, 3U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 3U, &status, &count, &first) && status == 0 && count == 1U && first == n);
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/subscriptions/orders-sub");
  ps7_pb_bytes(msg, &n, 0x12U, "projects/demo-app/topics/orders");
  ps7_grpc_send(&srv, fd, 5U, "/google.pubsub.v1.Subscriber/CreateSubscription", auth, msg, n);
  fws_pump(&srv, fd, &rx, 5U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 5U, &status, &count, NULL) && status == 0 && count == 1U);

  /* A waiting Pull: nothing while the subscription is empty, the message once it is published. */
  uint8_t pull[128];
  size_t pull_len = 0U;
  ps7_pb_bytes(pull, &pull_len, 0x0aU, "projects/demo-app/subscriptions/orders-sub");
  pull[pull_len++] = 0x18U; /* max_messages = 1 */
  pull[pull_len++] = 0x01U;
  ps7_grpc_send(&srv, fd, 7U, "/google.pubsub.v1.Subscriber/Pull", auth, pull, pull_len);
  for (int i = 0; i < 4; i++) {
    ps7_spin(&srv, fd, &rx);
    g_ps7_now += 25U;
  }
  ps7_spin(&srv, fd, &rx);
  CHECK(!ps7_grpc_ended(&rx, 7U, &status, &count, NULL) && count == 0U);
  uint8_t publish[128];
  size_t publish_len = 0U;
  ps7_pb_bytes(publish, &publish_len, 0x0aU, "projects/demo-app/topics/orders");
  publish[publish_len++] = 0x12U; /* messages[0] = {data: "x"} */
  publish[publish_len++] = 0x03U;
  ps7_pb_bytes(publish, &publish_len, 0x0aU, "x");
  ps7_grpc_send(&srv, fd, 9U, "/google.pubsub.v1.Publisher/Publish", auth, publish, publish_len);
  fws_pump(&srv, fd, &rx, 9U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 9U, &status, &count, NULL) && status == 0);
  g_ps7_now += 25U;
  fws_pump(&srv, fd, &rx, 7U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 7U, &status, &count, &first) && status == 0 && count == 1U && first > 0U);

  /* Nothing to deliver: the empty answer after 20 s, not before. */
  ps7_grpc_send(&srv, fd, 11U, "/google.pubsub.v1.Subscriber/Pull", auth, pull, pull_len);
  ps7_spin(&srv, fd, &rx);
  g_ps7_now += 19990U;
  ps7_spin(&srv, fd, &rx);
  CHECK(!ps7_grpc_ended(&rx, 11U, &status, &count, NULL));
  g_ps7_now += 10U;
  fws_pump(&srv, fd, &rx, 11U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 11U, &status, &count, &first) && status == 0 && count == 1U && first == 0U);

  /* Refusals: a wrong token at the open, no request message, and a long status message arriving whole. */
  ps7_grpc_send(&srv, fd, 13U, "/google.pubsub.v1.Subscriber/Pull", "Bearer nope", pull, pull_len);
  fws_pump(&srv, fd, &rx, 13U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 13U, &status, &count, NULL) && status == 16);
  ps7_grpc_send(&srv, fd, 15U, "/google.pubsub.v1.Subscriber/Pull", auth, NULL, 0U);
  fws_pump(&srv, fd, &rx, 15U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 15U, &status, &count, NULL) && status == 13);
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/subscriptions/s");
  ps7_grpc_send(&srv, fd, 17U, "/google.pubsub.v1.Subscriber/Pull", auth, msg, n);
  fws_pump(&srv, fd, &rx, 17U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 17U, &status, &count, NULL) && status == 3);
  CHECK(memmem(rx.raw, rx.len, "resource_names for more information.", 36U) != NULL);

  /* A waiting Pull the client resets: the message published afterwards is still there for the next Pull. */
  ps7_grpc_send(&srv, fd, 19U, "/google.pubsub.v1.Subscriber/Pull", auth, pull, pull_len);
  ps7_spin(&srv, fd, &rx);
  uint8_t rst[16];
  size_t rn = si_h2_rst(rst, 19U, 8U);
  m7_send_all(&srv, fd, (const char *)rst, rn);
  ps7_spin(&srv, fd, &rx);
  ps7_grpc_send(&srv, fd, 21U, "/google.pubsub.v1.Publisher/Publish", auth, publish, publish_len);
  fws_pump(&srv, fd, &rx, 21U, 0U, 2000);
  g_ps7_now += 100U;
  ps7_spin(&srv, fd, &rx);
  pull[pull_len++] = 0x10U; /* return_immediately */
  pull[pull_len++] = 0x01U;
  ps7_grpc_send(&srv, fd, 23U, "/google.pubsub.v1.Subscriber/Pull", auth, pull, pull_len);
  fws_pump(&srv, fd, &rx, 23U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 23U, &status, &count, &first) && status == 0 && count == 1U && first > 0U);

  /* Check the trailers at the HTTP/2 boundary, including HPACK's extended string length. */
  static const char *const bad[] = {
      "\012\021projects/demo-app\032\011\020\002\032\005\"int\"\042\002{}(\001",
      "\012\021projects/demo-app\032\020\020\001\032\014message M {}\042\002\020\001(\002"};
  for (unsigned i = 0; i < 2; i++) {
    uint32_t sid = 25 + 2 * i;
    size_t start = rx.len;
    ps7_grpc_send(&srv, fd, sid, "/google.pubsub.v1.SchemaService/ValidateMessage", auth,
                  (const uint8_t *)bad[i], strlen(bad[i]));
    fws_pump(&srv, fd, &rx, sid, 0, 2000);
    CHECK(ps7_grpc_ended(&rx, sid, &status, &count, NULL) && status == 3);
    const char header[] = "grpc-status-details-bin";
    const uint8_t *value = memmem(rx.raw + start, rx.len - start, header, sizeof header - 1);
    CHECK(value && value + sizeof header <= rx.raw + rx.len);
    size_t at = (size_t)(value - rx.raw) + sizeof header - 1;
    size_t size = rx.raw[at++];
    if (size == 127) size += ps7_varint(rx.raw, rx.len, &at);
    CHECK(size <= rx.len - at);
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 2048));
    femu_ps_buf_t error;
    femu_ps_buf_init(&error);
    femu_slice_t raw;
    CHECK(femu_ps_base64_std_decode(&arena, femu_slice_from_bytes(rx.raw + at, size), &raw, &error));
    const char *reason = i ? "INVALID_BINARY_PROTO_MESSAGE" : "INVALID_JSON_AVRO_MESSAGE";
    CHECK(memmem(raw.ptr, raw.len, reason, strlen(reason)));
    if (i) CHECK(memmem(raw.ptr, raw.len, "UNKNOWN_FIELD", 13));
    femu_ps_buf_free(&error);
    femu_arena_destroy(&arena);
  }
  /* A missing 800-byte field alone exceeds the binary metadata budget after encoding. */
  char field[801], definition[960];
  memset(field, 'a', 800);
  field[800] = 0;
  snprintf(definition, sizeof definition, "{\"type\":\"record\",\"name\":\"M\",\"fields\":[{\"name\":\"%s\",\"type\":\"int\"}]}", field);
  uint8_t request[1100];
  n = 0;
  ps7_pb_bytes(request, &n, 10, "projects/demo-app");
  size_t len = strlen(definition);
  request[n++] = 26;
  request[n++] = (uint8_t)((len + 5) | 128);
  request[n++] = (uint8_t)((len + 5) >> 7);
  request[n++] = 16;
  request[n++] = 2;
  request[n++] = 26;
  request[n++] = (uint8_t)(len | 128);
  request[n++] = (uint8_t)(len >> 7);
  memcpy(request + n, definition, len);
  n += len;
  ps7_pb_bytes(request, &n, 34, "{}");
  request[n++] = 40;
  request[n++] = 1;
  size_t before = rx.len;
  ps7_grpc_send(&srv, fd, 29, "/google.pubsub.v1.SchemaService/ValidateMessage", auth, request, n);
  fws_pump(&srv, fd, &rx, 29, 0, 2000);
  CHECK(ps7_grpc_ended(&rx, 29, &status, &count, NULL) && status == 3);
  CHECK(memmem(rx.raw + before, rx.len - before, field, 800));
  CHECK(!memmem(rx.raw + before, rx.len - before, "grpc-status-details-bin", 23));
  ps7_grpc_send(&srv, fd, 31, "/google.pubsub.v1.Publisher/Publish", auth, publish, publish_len);
  fws_pump(&srv, fd, &rx, 31, 0, 2000);
  CHECK(ps7_grpc_ended(&rx, 31, &status, &count, NULL) && status == 0);
  close(fd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

/* A Pull, up to `max` messages, of demo-app's orders-sub. */
static size_t ps7_pull_msg(uint8_t *out, uint8_t max) {
  size_t n = 0U;
  ps7_pb_bytes(out, &n, 0x0aU, "projects/demo-app/subscriptions/orders-sub");
  out[n++] = 0x18U;
  out[n++] = max;
  return n;
}

/* The timing of waiting gRPC Pulls at their bounds (lib.rs `pull_unary`): a message published while a Pull waits is
 * delivered at once, without a poll to wait for; two Pulls reaching their 20 s deadline on the same
 * tick both end on that tick, and not at 19 999 ms. The credential at its bounds: a one-byte `authorization` is a
 * (wrong) credential, not a missing one; the server keeps up to 8191 bytes of it (`auth_hdr[8192]` holds a
 * terminator; that one is checked and refused as wrong) and refuses 8192 with INVALID_ARGUMENT "Header too long"
 * (femu_server.c; the reference reads any length). */
static FEMU_TEST_NOINLINE void test_ps_7_grpc_port_timing(void) {
  g_ps7_now = 5000U;
  femu_product_port_set_clock(ps7_clock);
  femu_ps_settings_t settings;
  memset(&settings, 0, sizeof(settings));
  settings.strict = true;
  settings.local_bearer_token = "tok";
  settings.seed = PS7_SEED;
  femu_server_t srv;
  ps7_port_start(&srv, &settings);
  static fws_rx_t rx;
  memset(&rx, 0, sizeof(rx));
  int fd = m7_connect_loopback(srv.bound_product_port[FEMU_PRODUCT_PUBSUB]);
  uint8_t preface[64];
  size_t pn = si_h2_preface(preface);
  m7_send_all(&srv, fd, (const char *)preface, pn);
  uint8_t msg[256];
  size_t n = 0U;
  int status = -1;
  size_t count = 0U, first = 0U;
  const char *auth = "Bearer tok";
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/topics/orders");
  ps7_grpc_send(&srv, fd, 1U, "/google.pubsub.v1.Publisher/CreateTopic", auth, msg, n);
  fws_pump(&srv, fd, &rx, 1U, 0U, 2000);
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/subscriptions/orders-sub");
  ps7_pb_bytes(msg, &n, 0x12U, "projects/demo-app/topics/orders");
  ps7_grpc_send(&srv, fd, 3U, "/google.pubsub.v1.Subscriber/CreateSubscription", auth, msg, n);
  fws_pump(&srv, fd, &rx, 3U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 3U, &status, &count, NULL) && status == 0);

  /* A message ends the wait, with no time passing. */
  uint8_t pull[96];
  size_t pull_len = ps7_pull_msg(pull, 1U);
  ps7_grpc_send(&srv, fd, 5U, "/google.pubsub.v1.Subscriber/Pull", auth, pull, pull_len);
  ps7_spin(&srv, fd, &rx);
  uint8_t publish[128];
  size_t publish_len = 0U;
  ps7_pb_bytes(publish, &publish_len, 0x0aU, "projects/demo-app/topics/orders");
  publish[publish_len++] = 0x12U;
  publish[publish_len++] = 0x03U;
  ps7_pb_bytes(publish, &publish_len, 0x0aU, "x");
  ps7_grpc_send(&srv, fd, 7U, "/google.pubsub.v1.Publisher/Publish", auth, publish, publish_len);
  fws_pump(&srv, fd, &rx, 7U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 7U, &status, &count, NULL) && status == 0);
  fws_pump(&srv, fd, &rx, 5U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 5U, &status, &count, &first) && status == 0 && count == 1U && first > 0U);

  /* Two Pulls with one deadline. */
  ps7_grpc_send(&srv, fd, 9U, "/google.pubsub.v1.Subscriber/Pull", auth, pull, pull_len);
  ps7_grpc_send(&srv, fd, 11U, "/google.pubsub.v1.Subscriber/Pull", auth, pull, pull_len);
  ps7_spin(&srv, fd, &rx);
  g_ps7_now += 19999U;
  ps7_spin(&srv, fd, &rx);
  CHECK(!ps7_grpc_ended(&rx, 9U, &status, &count, NULL));
  CHECK(!ps7_grpc_ended(&rx, 11U, &status, &count, NULL));
  CHECK(femu_ps_port_waiting_pulls(&srv) == 2U);
  g_ps7_now += 1U;
  /* One turn of the reactor (one tick) settles both; the answers may take more turns to be written out. */
  (void)femu_server_step(&srv, 1);
  CHECK(femu_ps_port_waiting_pulls(&srv) == 0U);
  fws_pump(&srv, fd, &rx, 11U, 0U, 2000);
  fws_pump(&srv, fd, &rx, 9U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 9U, &status, &count, &first) && status == 0 && count == 1U && first == 0U);
  CHECK(ps7_grpc_ended(&rx, 11U, &status, &count, &first) && status == 0 && count == 1U && first == 0U);

  /* Credentials at their bounds. */
  ps7_grpc_send(&srv, fd, 13U, "/google.pubsub.v1.Subscriber/Pull", "x", pull, pull_len);
  fws_pump(&srv, fd, &rx, 13U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 13U, &status, &count, NULL) && status == 16);
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/topics/orders");
  ps7_grpc_send(&srv, fd, 15U, "/google.pubsub.v1.Publisher/GetTopic", "x", msg, n);
  fws_pump(&srv, fd, &rx, 15U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 15U, &status, &count, NULL) && status == 16);
  static char long_auth[8200];
  memcpy(long_auth, "Bearer ", 7U);
  memset(long_auth + 7, 'a', 8184U);
  long_auth[8191] = '\0';
  ps7_grpc_send(&srv, fd, 17U, "/google.pubsub.v1.Subscriber/Pull", long_auth, pull, pull_len);
  fws_pump(&srv, fd, &rx, 17U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 17U, &status, &count, NULL) && status == 16);
  long_auth[8191] = 'a';
  long_auth[8192] = '\0';
  ps7_grpc_send(&srv, fd, 19U, "/google.pubsub.v1.Subscriber/Pull", long_auth, pull, pull_len);
  fws_pump(&srv, fd, &rx, 19U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 19U, &status, &count, NULL) && status == 3);
  close(fd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

size_t femu_ps_port_debug_pull_runs(void);

/* Publishes one message past the port, as another product does, or through it. */
static void ps7_publish_direct(femu_server_t *srv, const char *topic) {
  femu_ps_service_t *svc = femu_ps_port_service(srv);
  uint8_t msg[256], out[256];
  size_t n = 0U, out_len = 0U;
  char name[128];
  snprintf(name, sizeof(name), "projects/demo-app/topics/%s", topic);
  ps7_pb_bytes(msg, &n, 0x0aU, name);
  msg[n++] = 0x12U;
  msg[n++] = 0x03U;
  ps7_pb_bytes(msg, &n, 0x0aU, "x");
  CHECK(ps7_grpc_call(svc, "/google.pubsub.v1.Publisher/Publish", msg, n, out, sizeof(out), &out_len) == 0U);
}

#define PS7_SUBS "/v1/projects/demo-app/subscriptions/"

static void ps7_orders(femu_server_t *srv, int fd, uint8_t *buf, size_t cap) {
  ps7_http(srv, fd, "PUT", "/v1/projects/demo-app/topics/orders", "{}", buf, cap, "}\n");
  ps7_http(srv, fd, "PUT", PS7_SUBS "orders-sub", "{\"topic\":\"projects/demo-app/topics/orders\"}", buf, cap, "}\n");
  CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL);
}

/* A waiting Pull runs when there is a reason: a message published through the port or past it, a lease given back, a
 * lease that lapses with the virtual clock or with time. In between, turns of the reactor and 25 ms steps run nothing
 * until the recheck after a second. */
static FEMU_TEST_NOINLINE void test_ps_7_pull_wakes(void) {
  static const char pull[] = "{\"maxMessages\":1}", now_or_never[] = "{\"maxMessages\":1,\"returnImmediately\":true}";
  for (int reason = 0; reason < 5; reason++) {
    /* The last lease runs on time, and so do the turns. */
    g_ps7_now = 5000U;
    femu_product_port_set_clock(reason < 4 ? ps7_clock : NULL);
    femu_ps_settings_t settings;
    memset(&settings, 0, sizeof(settings));
    settings.strict = true;
    settings.seed = PS7_SEED;
    femu_server_t srv;
    ps7_port_start(&srv, &settings);
    static uint8_t buf[8192];
    char ack[256] = "";
    int fd = ps7_connect(&srv), waiter = ps7_connect(&srv);
    ps7_orders(&srv, fd, buf, sizeof(buf));
    if (reason >= 2) {
      /* The only message is on lease. */
      ps7_publish_direct(&srv, "orders");
      ps7_http(&srv, fd, "POST", PS7_SUBS "orders-sub:pull", now_or_never, buf, sizeof(buf), "}\n}\n");
      const char *id = strstr((const char *)buf, "\"ackId\": \"");
      CHECK(id != NULL);
      if (id == NULL) return;
      snprintf(ack, sizeof(ack), "{\"ackIds\":[\"%.*s\"],\"ackDeadlineSeconds\":%d}", (int)strcspn(id + 10, "\""), id + 10,
               reason == 2 ? 0 : reason == 3 ? 1 : 3);
      if (reason == 4) {
        ps7_http(&srv, fd, "POST", PS7_SUBS "orders-sub:modifyAckDeadline", ack, buf, sizeof(buf), "{}\n");
        CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL);
      }
    }
    size_t before = femu_ps_port_debug_pull_runs();
    ps7_http(&srv, waiter, "POST", PS7_SUBS "orders-sub:pull", pull, NULL, 0U, NULL);
    bool closed = false;
    /* On time, a slow machine may reach the end of the lease here already. */
    if (reason < 4) {
      CHECK(si_quiet(&srv, waiter, 5, &closed) == 0U && !closed);
      CHECK(femu_ps_port_debug_pull_runs() - before == 1U);
      for (int i = 0; i < 39; i++) {
        g_ps7_now += 25U;
        (void)femu_server_step(&srv, 0);
      }
      CHECK(si_quiet(&srv, waiter, 5, &closed) == 0U && !closed);
      CHECK(femu_ps_port_debug_pull_runs() - before == 1U);
      g_ps7_now += 25U;
      (void)femu_server_step(&srv, 0);
      CHECK(femu_ps_port_debug_pull_runs() - before == 2U);
      before = femu_ps_port_debug_pull_runs() - 1U;
    }
    if (reason == 3) {
      /* The lease now ends in a second. Some of it has passed at the next run, so it ends before the recheck. */
      ps7_http(&srv, fd, "POST", PS7_SUBS "orders-sub:modifyAckDeadline", ack, buf, sizeof(buf), "{}\n");
      (void)nanosleep(&(struct timespec){.tv_nsec = 5000000L}, NULL);
      ps7_http(&srv, fd, "GET", "/v1/projects/demo-app/topics/orders", "", buf, sizeof(buf), "}\n");
      (void)femu_server_step(&srv, 0);
      before = femu_ps_port_debug_pull_runs();
      g_ps7_now += 999U;
      (void)femu_server_step(&srv, 0);
      /* A slow machine may have seen the end of it already. */
      CHECK(femu_ps_port_debug_pull_runs() - before == 1U || recv(waiter, buf, 1U, MSG_PEEK | MSG_DONTWAIT) > 0);
      before = femu_ps_port_debug_pull_runs() - 1U;
    }
    char rfc[FEMU_RFC3339_MAX_BYTES];
    switch (reason) {
      case 0:
        ps7_http(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", "{\"messages\":[{\"data\":\"eA==\"}]}", buf,
                 sizeof(buf), "}\n");
        break;
      case 1: ps7_publish_direct(&srv, "orders"); break;
      case 2: ps7_http(&srv, fd, "POST", PS7_SUBS "orders-sub:modifyAckDeadline", ack, buf, sizeof(buf), "{}\n"); break;
      case 3: CHECK(femu_server_advance_clock(&srv, femu_i128_from_sec_nanos(10, 0U), rfc) == FEMU_CLOCK_OK); break;
      default: { /* About three seconds, with a recheck in each and no other run. */
        struct timespec from, to;
        (void)clock_gettime(CLOCK_MONOTONIC, &from);
        do {
          (void)femu_server_step(&srv, 10);
          (void)clock_gettime(CLOCK_MONOTONIC, &to);
        } while (to.tv_sec - from.tv_sec < 20 &&
                 recv(waiter, buf, 1U, MSG_PEEK | MSG_DONTWAIT) <= 0);
        break;
      }
    }
    memset(buf, 0, sizeof(buf));
    (void)si_read_until(&srv, waiter, buf, sizeof(buf), 0U, "}\n}\n", &closed);
    if (strstr((const char *)buf, "ackId") == NULL) fprintf(stderr, "waiting Pull, reason %d: %s\n", reason, (const char *)buf);
    CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL && strstr((const char *)buf, "ackId") != NULL);
    /* One run found it. Polling every 25 ms would take a hundred for the last. */
    CHECK(femu_ps_port_debug_pull_runs() - before <= (reason < 4 ? 2U : 8U));
    close(fd);
    close(waiter);
    femu_server_destroy(&srv);
    femu_product_port_set_clock(NULL);
  }
}

/* Many waiting Pulls: a stream of unrelated requests does not run them all every time, yet none of them misses its
 * message. */
static FEMU_TEST_NOINLINE void test_ps_7_pull_wakes_many(void) {
  enum { WAITERS = 24, REQUESTS = 60 };
  g_ps7_now = 5000U;
  femu_product_port_set_clock(ps7_clock);
  femu_ps_settings_t settings;
  memset(&settings, 0, sizeof(settings));
  settings.strict = true;
  settings.seed = PS7_SEED;
  femu_server_t srv;
  ps7_port_start(&srv, &settings);
  static uint8_t buf[8192];
  int fd = ps7_connect(&srv), waiters[WAITERS];
  ps7_orders(&srv, fd, buf, sizeof(buf));
  bool closed = false;
  for (int i = 0; i < WAITERS; i++) {
    waiters[i] = ps7_connect(&srv);
    ps7_http(&srv, waiters[i], "POST", PS7_SUBS "orders-sub:pull", "{\"maxMessages\":1}", NULL, 0U, NULL);
    CHECK(si_quiet(&srv, waiters[i], 1, &closed) == 0U && !closed);
  }
  g_ps7_now += 25U;
  (void)femu_server_step(&srv, 1);
  size_t before = femu_ps_port_debug_pull_runs();
  for (int i = 0; i < REQUESTS; i++) {
    ps7_http(&srv, fd, "GET", "/v1/projects/demo-app/topics/orders", "", buf, sizeof(buf), "}\n");
  }
  /* The time stands still, so all of these are one change, and it waits for its turn. */
  CHECK(femu_ps_port_debug_pull_runs() - before <= WAITERS);
  for (int i = 0; i < WAITERS; i++) ps7_publish_direct(&srv, "orders");
  g_ps7_now += 25U;
  for (int i = 0; i < WAITERS; i++) {
    memset(buf, 0, sizeof(buf));
    (void)si_read_until(&srv, waiters[i], buf, sizeof(buf), 0U, "}\n}\n", &closed);
    CHECK(strstr((const char *)buf, "HTTP/1.1 200") != NULL && strstr((const char *)buf, "ackId") != NULL);
    close(waiters[i]);
  }
  close(fd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

/* admission.rs: the strict bounds and their messages. */
static FEMU_TEST_NOINLINE void test_ps_7_admission(void) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  size_t max;
  CHECK(!femu_ps_admit_max_messages(0, &max, &err));
  CHECK(strcmp(femu_ps_error_message(&err),
               "You have passed an invalid argument to the service (argument=max_messages).") == 0);
  femu_ps_error_reset(&err);
  CHECK(femu_ps_admit_max_messages(1, &max, &err) && max == 1U);
  uint32_t deadline;
  CHECK(femu_ps_admit_ack_deadline(0, &deadline, &err) && deadline == 0U);
  CHECK(femu_ps_admit_ack_deadline(600, &deadline, &err) && deadline == 600U);
  CHECK(!femu_ps_admit_ack_deadline(601, &deadline, &err));
  femu_ps_error_reset(&err);
  CHECK(!femu_ps_admit_ack_deadline(-1, &deadline, &err));
  femu_ps_error_reset(&err);
  CHECK(femu_ps_admit_message_count(1U, &err) && femu_ps_admit_message_count(1000U, &err));
  CHECK(!femu_ps_admit_message_count(1001U, &err));
  CHECK(strcmp(femu_ps_error_message(&err),
               "The value for message_count is too large. You passed 1001 in the request, but the maximum value is "
               "1000.") == 0);
  femu_ps_error_reset(&err);
  CHECK(femu_ps_admit_publish_request_size(10000000ULL, &err));
  CHECK(!femu_ps_admit_publish_request_size(10000001ULL, &err));
  femu_ps_error_reset(&err);
  CHECK(!femu_ps_admit_publish_request_size(10485761ULL, &err));
  CHECK(strcmp(femu_ps_error_message(&err), "Request payload size exceeds the limit: 10485760 bytes.") == 0);
  femu_ps_error_reset(&err);
  CHECK(femu_ps_admit_publish_request_size(10485760ULL, &err) == false);
  femu_ps_error_reset(&err);
}

/* --- StreamingPull (femu_ps_stream.c) --- */

static void ps7_put_varint(uint8_t *out, size_t *n, uint64_t v) {
  while (v >= 0x80U) {
    out[(*n)++] = (uint8_t)(v | 0x80U);
    v >>= 7U;
  }
  out[(*n)++] = (uint8_t)v;
}

/* A StreamingPullRequest opener: subscription = 1, stream_ack_deadline_seconds = 5 (left out when 0),
 * max_outstanding_messages = 7 (left out when 0). */
static size_t ps7_stream_opener(uint8_t *out, const char *subscription, int64_t deadline, int64_t max_outstanding) {
  size_t n = 0U;
  ps7_pb_bytes(out, &n, 0x0aU, subscription);
  if (deadline != 0) {
    out[n++] = 0x28U;
    ps7_put_varint(out, &n, (uint64_t)deadline);
  }
  if (max_outstanding != 0) {
    out[n++] = 0x38U;
    ps7_put_varint(out, &n, (uint64_t)max_outstanding);
  }
  return n;
}

/* A follow-up frame: `ack` in ack_ids = 2 when given; `modify` in modify_deadline_ack_ids = 4 when given, and
 * `seconds` in modify_deadline_seconds = 3 (unpacked) when `with_seconds`; `deadline` in stream_ack_deadline_seconds
 * when not 0. */
static size_t ps7_stream_frame(uint8_t *out, const char *ack, const char *modify, bool with_seconds, int64_t seconds,
                               int64_t deadline) {
  size_t n = 0U;
  if (ack != NULL) {
    size_t len = strlen(ack);
    out[n++] = 0x12U;
    ps7_put_varint(out, &n, len);
    memcpy(out + n, ack, len);
    n += len;
  }
  if (modify != NULL) {
    size_t len = strlen(modify);
    out[n++] = 0x22U;
    ps7_put_varint(out, &n, len);
    memcpy(out + n, modify, len);
    n += len;
  }
  if (with_seconds) {
    out[n++] = 0x18U;
    ps7_put_varint(out, &n, (uint64_t)seconds);
  }
  if (deadline != 0) {
    out[n++] = 0x28U;
    ps7_put_varint(out, &n, (uint64_t)deadline);
  }
  return n;
}

/* The reading `ms` milliseconds of wall time after `ps7_reading()` (the logical clock stands still, so leases run on
 * wall time). */
static femu_ps_reading_t ps7_after(uint64_t ms) {
  femu_ps_reading_t at = ps7_reading();
  at.wall_nanos += ms * 1000000ULL;
  return at;
}

static uint32_t ps7_stream_receive(femu_ps_stream_t *stream, const uint8_t *msg, size_t len, femu_ps_reading_t at,
                                   bool *open, char *message, size_t cap) {
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  *open = femu_ps_stream_receive(stream, femu_slice_from_bytes(msg, len), at, &reply);
  uint32_t status = reply.status;
  if (message != NULL) {
    snprintf(message, cap, "%.*s", (int)reply.message.len, reply.message.ptr != NULL ? reply.message.ptr : "");
  }
  femu_ps_grpc_reply_free(&reply);
  return status;
}

/* One delivery attempt: how many messages it delivered (their ack ids copied into `ids` when given), or -1 when the
 * stream ended (`*status`). The whole response goes to `resp` when given. */
static int ps7_stream_deliver(femu_ps_stream_t *stream, size_t queued, femu_ps_reading_t at, char ids[][256],
                              size_t cap, uint32_t *status, uint8_t *resp, size_t *resp_len) {
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  bool ok = femu_ps_stream_deliver(stream, queued, at, &reply);
  *status = reply.status;
  int count = -1;
  if (ok) {
    static char scratch[128][256];
    count = (int)ps7_ack_ids((const uint8_t *)reply.response.ptr, reply.response.len, ids != NULL ? ids : scratch,
                             ids != NULL ? cap : 128U);
    if (resp != NULL) {
      if (reply.response.len > 0U) memcpy(resp, reply.response.ptr, reply.response.len);
      *resp_len = reply.response.len;
    }
  }
  femu_ps_grpc_reply_free(&reply);
  return count;
}

/* A topic `orders` and its subscription `orders-sub` in demo-app (`ordering` enables message ordering), and `count`
 * messages of `size` bytes each, published one by one. */
static void ps7_stream_setup(femu_ps_service_t *svc, bool ordering, size_t count, size_t size) {
  uint8_t msg[256];
  size_t n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/topics/orders");
  CHECK(ps7_grpc_call(svc, "/google.pubsub.v1.Publisher/CreateTopic", msg, n, NULL, 0U, NULL) == 0U);
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/subscriptions/orders-sub");
  ps7_pb_bytes(msg, &n, 0x12U, "projects/demo-app/topics/orders");
  if (ordering) {
    msg[n++] = 0x50U; /* enable_message_ordering = 10 */
    msg[n++] = 0x01U;
  }
  CHECK(ps7_grpc_call(svc, "/google.pubsub.v1.Subscriber/CreateSubscription", msg, n, NULL, 0U, NULL) == 0U);
  uint8_t *data = (uint8_t *)malloc(size > 0U ? size : 1U);
  CHECK(data != NULL);
  memset(data, 'd', size);
  for (size_t i = 0U; i < count; i++) {
    femu_ps_message_t m;
    memset(&m, 0, sizeof(m));
    m.data = femu_slice_from_bytes(data, size);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(femu_ps_service_publish(svc, femu_slice_from_cstr("projects/demo-app/topics/orders"), &m, 1U, ps7_reading(),
                                  NULL, &err));
  }
  free(data);
}

#define PS7_SUB "projects/demo-app/subscriptions/orders-sub"

/* A stream on orders-sub opened with `deadline` and `max_outstanding`, which must be accepted. */
static femu_ps_stream_t *ps7_stream_opened(femu_ps_service_t *svc, int64_t deadline, int64_t max_outstanding) {
  femu_ps_stream_t *stream = femu_ps_stream_new(svc);
  CHECK(stream != NULL);
  uint8_t msg[128];
  size_t n = ps7_stream_opener(msg, PS7_SUB, deadline, max_outstanding);
  bool open = false;
  CHECK(ps7_stream_receive(stream, msg, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
  CHECK(femu_ps_stream_opened(stream));
  return stream;
}

/* The opener (subscriber.rs:552-589) in both profiles: no request at all, a malformed or missing subscription, and
 * strict's refusal of an opener without a stream ack deadline (which leases nothing: a unary Pull still gets the
 * message); the emulator reports a missing subscription from the first delivery. Strict responses carry the
 * subscription properties (also when both are false), the emulator reports them for ordered subscriptions. */
static FEMU_TEST_NOINLINE void test_ps_7_stream_open(void) {
  CHECK(!femu_ps_keepalive_due(1, 0, 0, 1));
  for (int64_t v = 0; v <= 2; v++) {
    for (uint64_t ms = 4999; ms <= 5001; ms++) {
      for (size_t q = 0; q <= 1; q++) {
        CHECK(femu_ps_keepalive_due(v, q, 17 + ms * 1000000ULL, 17) == (v != 0 && q == 0 && ms >= 5000));
      }
    }
  }
  for (int64_t version = -1; version <= 2; version++) {
    femu_ps_service_t empty;
    ps7_service(&empty, true, NULL);
    ps7_stream_setup(&empty, false, 0U, 1U);
    femu_ps_stream_t *idle = femu_ps_stream_new(&empty);
    uint8_t opener[256];
    size_t len = ps7_stream_opener(opener, PS7_SUB, 30, 1);
    opener[len++] = 0x50U;
    ps7_put_varint(opener, &len, (uint64_t)version);
    bool accepted = false;
    CHECK(ps7_stream_receive(idle, opener, len, ps7_reading(), &accepted, NULL, 0U) == 0U && accepted);
    CHECK(ps7_stream_receive(idle, NULL, 0U, ps7_after(4900), &accepted, NULL, 0U) == 0U && accepted);
    const uint64_t ticks[] = {4999, 5000, 5000, 5001, 9999, 10000};
    for (size_t i = 0; i < 6; i++) {
      femu_ps_grpc_reply_t r;
      femu_ps_grpc_reply_init(&r);
      femu_ps_reading_t at = ps7_after(ticks[i]);
      if (i == 0) at.logical = INT64_MAX;
      CHECK(femu_ps_stream_deliver(idle, i == 1 ? 1U : 0U, at, &r));
      CHECK(r.keepalive == (version > 0 && (i == 2 || i == 5)));
      CHECK(r.response.len == 0U && !r.may_wait);
      femu_ps_grpc_reply_free(&r);
    }
    femu_ps_stream_free(idle);
    femu_ps_service_destroy(&empty);
  }
  /* A delivery wins at the deadline. Heartbeats continue while credit is exhausted. */
  for (int64_t limit = 0; limit <= 1; limit++) {
    femu_ps_service_t svc;
    ps7_service(&svc, true, NULL);
    ps7_stream_setup(&svc, false, 1U, 1U);
    femu_ps_stream_t *stream = femu_ps_stream_new(&svc);
    uint8_t msg[256];
    size_t n = ps7_stream_opener(msg, PS7_SUB, 30, limit);
    msg[n++] = 0x50U;
    msg[n++] = 1U;
    bool open = false;
    CHECK(ps7_stream_receive(stream, msg, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
    const uint64_t times[] = {5000, 9999, 10000, 10001};
    for (size_t i = 0; i < 4; i++) {
      femu_ps_grpc_reply_t r;
      femu_ps_grpc_reply_init(&r);
      CHECK(femu_ps_stream_deliver(stream, 0U, ps7_after(times[i]), &r));
      CHECK((r.response.len > 0U) == (i == 0) && r.keepalive == (i == 2));
      femu_ps_grpc_reply_free(&r);
    }
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }
  for (int strict = 0; strict < 2; strict++) {
    femu_ps_service_t svc;
    ps7_service(&svc, strict != 0, NULL);
    ps7_stream_setup(&svc, false, 1U, 1U);
    uint8_t msg[256];
    static uint8_t resp[1024];
    size_t rlen = 0U;
    char message[256];
    bool open = false;
    uint32_t status = 0U;

    femu_ps_stream_t *stream = femu_ps_stream_new(&svc);
    CHECK(stream != NULL && !femu_ps_stream_opened(stream));
    femu_ps_grpc_reply_t reply;
    femu_ps_grpc_reply_init(&reply);
    CHECK(!femu_ps_stream_half_close(stream, &reply) && reply.status == 3U);
    CHECK(reply.message.len == 37U && memcmp(reply.message.ptr, "streaming pull opened with no request", 37U) == 0);
    femu_ps_grpc_reply_free(&reply);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 0 && status == 0U);
    femu_ps_stream_free(stream);

    /* An empty opener (no subscription) and a malformed name. */
    stream = femu_ps_stream_new(&svc);
    CHECK(ps7_stream_receive(stream, msg, 0U, ps7_reading(), &open, NULL, 0U) == 3U && !open);
    femu_ps_stream_free(stream);
    stream = femu_ps_stream_new(&svc);
    size_t n = ps7_stream_opener(msg, "malformed", 10, 0);
    CHECK(ps7_stream_receive(stream, msg, n, ps7_reading(), &open, NULL, 0U) == 3U && !open);
    femu_ps_stream_free(stream);

    stream = femu_ps_stream_new(&svc);
    n = ps7_stream_opener(msg, "projects/demo-app/subscriptions/missing", 10, 0);
    status = ps7_stream_receive(stream, msg, n, ps7_reading(), &open, NULL, 0U);
    if (strict != 0) {
      CHECK(status == 5U && !open);
    } else {
      CHECK(status == 0U && open);
      CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == -1 && status == 5U);
    }
    femu_ps_stream_free(stream);

    /* No stream ack deadline. */
    stream = femu_ps_stream_new(&svc);
    n = ps7_stream_opener(msg, PS7_SUB, 0, 1);
    status = ps7_stream_receive(stream, msg, n, ps7_reading(), &open, message, sizeof(message));
    if (strict != 0) {
      CHECK(status == 13U && !open && strcmp(message, FEMU_PS_PB_STREAM_NO_DEADLINE_MESSAGE) == 0);
      size_t pn = 0U;
      ps7_pb_bytes(msg, &pn, 0x0aU, PS7_SUB);
      msg[pn++] = 0x18U;
      msg[pn++] = 0x01U;
      CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/Pull", msg, pn, resp, sizeof(resp), &rlen) == 0U);
      char ids[1][256];
      CHECK(ps7_ack_ids(resp, rlen, ids, 1U) == 1U);
    } else {
      CHECK(status == 0U && open);
      CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, resp, &rlen) == 1);
      /* No subscription properties: the response is the one received message. */
      size_t at = 1U;
      size_t inner = ps7_varint(resp, rlen, &at);
      CHECK(resp[0] == 0x0aU && at + inner == rlen);
    }
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }

  /* Both profiles encode ordering as field 2. Strict also sends an empty submessage when off. */
  static const struct { bool strict, ordering; } cases[] = {{true, false}, {true, true}, {false, true}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    femu_ps_service_t svc;
    ps7_service(&svc, cases[i].strict, NULL);
    ps7_stream_setup(&svc, cases[i].ordering, 1U, 1U);
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, 10, 0);
    static uint8_t resp[1024];
    size_t rlen = 0U;
    uint32_t status = 0U;
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, resp, &rlen) == 1);
    if (cases[i].ordering) {
      CHECK(rlen > 4U && resp[rlen - 4U] == 0x22U && resp[rlen - 3U] == 0x02U && resp[rlen - 2U] == 0x10U &&
            resp[rlen - 1U] == 0x01U);
    } else {
      CHECK(rlen > 2U && resp[rlen - 2U] == 0x22U && resp[rlen - 1U] == 0x00U);
    }
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }
}

/* The strict message credit (`stream_pull_max`, subscriber.rs:194) and the frames that release it
 * (`apply_stream_request`): `max_outstanding_messages` holds back deliveries until an ack, a nack (deadline 0) or a
 * lapsed lease frees a slot; the emulator ignores the credit. At most 100 messages per response either way. */
static FEMU_TEST_NOINLINE void test_ps_7_stream_credit(void) {
  for (int strict = 0; strict < 2; strict++) {
    femu_ps_service_t svc;
    ps7_service(&svc, strict != 0, NULL);
    ps7_stream_setup(&svc, false, 3U, 1U);
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, 10, 1);
    char ids[4][256];
    uint32_t status = 0U;
    uint8_t frame[512];
    bool open = false;
    if (strict == 0) {
      CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), ids, 4U, &status, NULL, NULL) == 3);
      femu_ps_stream_free(stream);
      femu_ps_service_destroy(&svc);
      continue;
    }
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), ids, 4U, &status, NULL, NULL) == 1);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 0);
    /* An ack frees the slot. */
    size_t n = ps7_stream_frame(frame, ids[0], NULL, false, 0, 0);
    CHECK(ps7_stream_receive(stream, frame, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), ids, 4U, &status, NULL, NULL) == 1);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 0);
    /* A nack (deadline 0) frees it and makes the message available again. */
    n = ps7_stream_frame(frame, NULL, ids[0], true, 0, 0);
    CHECK(ps7_stream_receive(stream, frame, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), ids, 4U, &status, NULL, NULL) == 1);
    /* A lapsed lease frees it: not at 9.999 s, at 10 s. */
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(9999U), NULL, 0U, &status, NULL, NULL) == 0);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(10000U), NULL, 0U, &status, NULL, NULL) == 1);
    femu_ps_stream_free(stream);

    /* The credit is the stream's own (another stream's lease does not count): with three messages available, a
     * credit of 2 takes two, and an ack of one lets exactly one more through. */
    femu_ps_message_t more;
    memset(&more, 0, sizeof(more));
    more.data = femu_slice_from_cstr("m");
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    for (int k = 0; k < 2; k++) {
      CHECK(femu_ps_service_publish(&svc, femu_slice_from_cstr("projects/demo-app/topics/orders"), &more, 1U,
                                    ps7_reading(), NULL, &err));
    }
    stream = ps7_stream_opened(&svc, 600, 2);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(10000U), ids, 4U, &status, NULL, NULL) == 2);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(10000U), NULL, 0U, &status, NULL, NULL) == 0);
    n = ps7_stream_frame(frame, ids[1], NULL, false, 0, 0);
    CHECK(ps7_stream_receive(stream, frame, n, ps7_after(10000U), &open, NULL, 0U) == 0U && open);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(10000U), NULL, 0U, &status, NULL, NULL) == 1);
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }

  /* The batch bound: 150 messages come as 100 and 50; a credit of 120 as 100 and 20; one of 100 as 100 and none; one
   * of 101 as 100 and 1; one of 99 as 99 and none. */
  const int64_t limits[6] = {0, 150, 120, 100, 101, 99};
  const int seconds[6] = {100, 100, 100, 100, 100, 99};
  const int rest[6] = {50, 50, 20, 0, 1, 0};
  for (int i = 0; i < 6; i++) {
    femu_ps_service_t svc;
    ps7_service(&svc, true, NULL);
    ps7_stream_setup(&svc, false, 150U, 1U);
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, 60, limits[i]);
    uint32_t status = 0U;
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == seconds[i]);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == rest[i]);
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }
}

/* The stream's lease length (`stream_lease_seconds`, subscriber.rs:210): a positive opener deadline is clamped to
 * 10..=600 s, a negative one leaves the subscription's 10 s; a later frame's deadline applies to later deliveries
 * only. Strict frames must pair each modified id with an admitted deadline; the emulator takes what pairs up. */
static FEMU_TEST_NOINLINE void test_ps_7_stream_lease(void) {
  /* {opener deadline, ms when still leased, ms when lapsed} */
  const int64_t rows[5][3] = {{5, 9999, 10000}, {10, 9999, 10000}, {11, 10999, 11000}, {700, 599999, 600000},
                              {-1, 9999, 10000}};
  for (int i = 0; i < 5; i++) {
    femu_ps_service_t svc;
    ps7_service(&svc, true, NULL);
    ps7_stream_setup(&svc, false, 1U, 1U);
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, rows[i][0], 0);
    uint32_t status = 0U;
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 1);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after((uint64_t)rows[i][1]), NULL, 0U, &status, NULL, NULL) == 0);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after((uint64_t)rows[i][2]), NULL, 0U, &status, NULL, NULL) == 1);
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }

  /* A later frame's deadline: the first lease keeps 30 s, the next one gets 60 s. */
  {
    femu_ps_service_t svc;
    ps7_service(&svc, true, NULL);
    ps7_stream_setup(&svc, false, 1U, 1U);
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, 30, 0);
    uint32_t status = 0U;
    uint8_t frame[64];
    bool open = false;
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 1);
    size_t n = ps7_stream_frame(frame, NULL, NULL, false, 0, 60);
    CHECK(ps7_stream_receive(stream, frame, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(29999U), NULL, 0U, &status, NULL, NULL) == 0);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(30000U), NULL, 0U, &status, NULL, NULL) == 1);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(89999U), NULL, 0U, &status, NULL, NULL) == 0);
    /* A frame without a deadline leaves the stream's 60 s (not the subscription's 10 s). */
    n = ps7_stream_frame(frame, NULL, NULL, false, 0, 0);
    CHECK(ps7_stream_receive(stream, frame, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(90000U), NULL, 0U, &status, NULL, NULL) == 1);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(149999U), NULL, 0U, &status, NULL, NULL) == 0);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(150000U), NULL, 0U, &status, NULL, NULL) == 1);
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }

  /* Frame admission: a modified id without its deadline, and deadlines 600 (taken) and 601 (refused). */
  for (int strict = 0; strict < 2; strict++) {
    femu_ps_service_t svc;
    ps7_service(&svc, strict != 0, NULL);
    ps7_stream_setup(&svc, false, 1U, 1U);
    char ids[1][256];
    uint32_t status = 0U;
    uint8_t frame[512];
    char message[256];
    bool open = false;
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, 10, 0);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), ids, 1U, &status, NULL, NULL) == 1);
    size_t n = ps7_stream_frame(frame, NULL, ids[0], false, 0, 0);
    status = ps7_stream_receive(stream, frame, n, ps7_reading(), &open, message, sizeof(message));
    if (strict != 0) {
      CHECK(status == 3U && !open);
      CHECK(strcmp(message, "Invalid arguments provided: the number of ack ids to modify must be equal to the number "
                            "of ack deadlines.") == 0);
    } else {
      CHECK(status == 0U && open);
    }
    femu_ps_stream_free(stream);
    stream = ps7_stream_opened(&svc, 10, 0);
    n = ps7_stream_frame(frame, NULL, ids[0], true, 600, 0);
    CHECK(ps7_stream_receive(stream, frame, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
    /* The 600 s deadline holds the message past the stream's 10 s lease. */
    CHECK(ps7_stream_deliver(stream, 0U, ps7_after(599999U), NULL, 0U, &status, NULL, NULL) == 0);
    n = ps7_stream_frame(frame, NULL, ids[0], true, 601, 0);
    status = ps7_stream_receive(stream, frame, n, ps7_reading(), &open, NULL, 0U);
    CHECK(strict != 0 ? (status == 3U && !open) : (status == 0U && open));
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }
}

/* Half-closing (subscriber.rs:644): a strict client that closes its side before anything arrived still gets its
 * delivery; after a delivery, and always in the emulator, the stream ends OK. A frame on an unknown subscription is
 * not the stream's failure (`let _ = apply_stream_frame`). */
static FEMU_TEST_NOINLINE void test_ps_7_stream_half_close(void) {
  for (int strict = 0; strict < 2; strict++) {
    femu_ps_service_t svc;
    ps7_service(&svc, strict != 0, NULL);
    ps7_stream_setup(&svc, false, 0U, 1U);
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, 10, 0);
    femu_ps_grpc_reply_t reply;
    femu_ps_grpc_reply_init(&reply);
    bool goes_on = femu_ps_stream_half_close(stream, &reply);
    CHECK(reply.status == 0U && goes_on == (strict != 0));
    femu_ps_grpc_reply_free(&reply);
    if (strict == 0) {
      /* The emulator opens on a missing subscription; an ack frame for it does not end the stream. */
      femu_ps_stream_t *missing = femu_ps_stream_new(&svc);
      uint8_t msg[128];
      size_t n = ps7_stream_opener(msg, "projects/demo-app/subscriptions/missing", 10, 0);
      bool open = false;
      CHECK(ps7_stream_receive(missing, msg, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
      n = ps7_stream_frame(msg, "x", "y", true, 5, 0);
      CHECK(ps7_stream_receive(missing, msg, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
      femu_ps_stream_free(missing);
    } else {
      femu_ps_message_t m;
      memset(&m, 0, sizeof(m));
      m.data = femu_slice_from_cstr("x");
      femu_ps_error_t err;
      femu_ps_error_init(&err);
      CHECK(femu_ps_service_publish(&svc, femu_slice_from_cstr("projects/demo-app/topics/orders"), &m, 1U,
                                    ps7_reading(), NULL, &err));
      uint32_t status = 0U;
      CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 1);
      femu_ps_grpc_reply_init(&reply);
      CHECK(!femu_ps_stream_half_close(stream, &reply) && reply.status == 0U);
      femu_ps_grpc_reply_free(&reply);
    }
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }
}

/* The stream's bounds: the output budget (`OutputBudget::try_reserve`: a batch is refused, leasing nothing, when
 * bytes are queued and it would not fit beside them within 16 MiB), its size bound (convert.rs:129), tonic's 10 MiB
 * decoding bound (the opener's failure is the call's status, a later one ends the stream OK) and encoding bound (the
 * oversized batch is split before leasing), and a subscription deleted under an open stream. */
static FEMU_TEST_NOINLINE void test_ps_7_stream_bounds(void) {
  /* The size bound. */
  femu_ps_attr_t attr = {femu_slice_from_cstr("ab"), femu_slice_from_cstr("cde")};
  femu_ps_stored_t stored;
  memset(&stored, 0, sizeof(stored));
  stored.message_id = femu_slice_from_cstr("12");
  stored.message.data = femu_slice_from_cstr("xyz");
  stored.message.attrs = &attr;
  stored.message.attr_count = 1U;
  stored.message.ordering_key = femu_slice_from_cstr("k");
  femu_ps_stored_t *pair[2] = {&stored, &stored};
  CHECK(femu_ps_stream_size_bound(pair, 0U) == 32U);
  CHECK(femu_ps_stream_size_bound(pair, 1U) == 32U + 3U + (2U + 3U + 16U) + 1U + 2U + 512U);
  CHECK(femu_ps_stream_size_bound(pair, 2U) == 32U + 2U * (3U + 21U + 1U + 2U + 512U));

  /* The budget at its edge. */
  {
    femu_ps_service_t svc;
    ps7_service(&svc, false, NULL);
    ps7_stream_setup(&svc, false, 0U, 1U);
    femu_ps_message_t m[2];
    memset(m, 0, sizeof(m));
    m[0].data = femu_slice_from_cstr("a");
    m[1].data = femu_slice_from_cstr("b");
    femu_ps_published_t published;
    femu_ps_published_init(&published);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(femu_ps_service_publish(&svc, femu_slice_from_cstr("projects/demo-app/topics/orders"), m, 2U, ps7_reading(),
                                  &published, &err));
    size_t bound = femu_ps_stream_size_bound(published.messages, published.count);
    femu_ps_published_free(&published);
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, 10, 0);
    uint32_t status = 0U;
    size_t room = FEMU_PS_STREAM_OUTPUT_BUDGET - bound;
    CHECK(ps7_stream_deliver(stream, room + 1U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 0);
    CHECK(ps7_stream_deliver(stream, SIZE_MAX, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 0);
    CHECK(ps7_stream_deliver(stream, room, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 2);
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }

  /* Decoding: 10 MiB passes (and its name is refused), one byte more is OUT_OF_RANGE; malformed bytes are INTERNAL.
   * After the opener, either ends the stream OK. */
  {
    femu_ps_service_t svc;
    ps7_service(&svc, true, NULL);
    ps7_stream_setup(&svc, false, 0U, 1U);
    char message[256];
    bool open = true;
    uint8_t *big = ps7_sized_request(FEMU_PS_GRPC_MAX_MESSAGE_BYTES + 1U, 'x');
    femu_ps_stream_t *stream = femu_ps_stream_new(&svc);
    CHECK(ps7_stream_receive(stream, big, FEMU_PS_GRPC_MAX_MESSAGE_BYTES + 1U, ps7_reading(), &open, message,
                             sizeof(message)) == 11U && !open);
    CHECK(strcmp(message, "Error, decoded message length too large: found 10485761 bytes, the limit is: 10485760 "
                          "bytes") == 0);
    femu_ps_stream_free(stream);
    free(big);
    big = ps7_sized_request(FEMU_PS_GRPC_MAX_MESSAGE_BYTES, 'x');
    stream = femu_ps_stream_new(&svc);
    CHECK(ps7_stream_receive(stream, big, FEMU_PS_GRPC_MAX_MESSAGE_BYTES, ps7_reading(), &open, NULL, 0U) == 3U);
    femu_ps_stream_free(stream);
    const uint8_t truncated[2] = {0x0aU, 0x05U};
    stream = femu_ps_stream_new(&svc);
    CHECK(ps7_stream_receive(stream, truncated, 2U, ps7_reading(), &open, NULL, 0U) == 13U && !open);
    femu_ps_stream_free(stream);
    stream = ps7_stream_opened(&svc, 10, 0);
    CHECK(ps7_stream_receive(stream, truncated, 2U, ps7_reading(), &open, NULL, 0U) == 0U && !open);
    femu_ps_stream_free(stream);
    stream = ps7_stream_opened(&svc, 10, 0);
    CHECK(ps7_stream_receive(stream, big, FEMU_PS_GRPC_MAX_MESSAGE_BYTES, ps7_reading(), &open, NULL, 0U) == 0U &&
          open);
    free(big);
    big = ps7_sized_request(FEMU_PS_GRPC_MAX_MESSAGE_BYTES + 1U, 'x');
    CHECK(ps7_stream_receive(stream, big, FEMU_PS_GRPC_MAX_MESSAGE_BYTES + 1U, ps7_reading(), &open, NULL, 0U) == 0U &&
          !open);
    free(big);
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }

  unsigned pulls[12][3];
  FILE *batch = fopen("verification/pict/pubsub-batch.tsv", "r");
  char header[64];
  CHECK(batch != NULL && fgets(header, sizeof(header), batch) != NULL);
  for (size_t i = 0; i < 12U; i++)
    CHECK(fscanf(batch, "%u%u%u", &pulls[i][0], &pulls[i][1], &pulls[i][2]) == 3);
  CHECK(fscanf(batch, "%63s", header) == EOF);
  fclose(batch);
  for (size_t i = 0; i < 2U * sizeof(pulls) / sizeof(pulls[0]); i++) {
    bool strict = i >= sizeof(pulls) / sizeof(pulls[0]);
    size_t row = i % (sizeof(pulls) / sizeof(pulls[0]));
    unsigned count = pulls[row][0], max = pulls[row][1];
    femu_ps_service_t svc;
    ps7_service(&svc, strict, NULL);
    ps7_stream_setup(&svc, false, count, count == 1U ? 10000000U : 1024000U);
    femu_ps_stream_t *stream = pulls[row][2] ? ps7_stream_opened(&svc, 10, max) : NULL;
    for (unsigned left = count; left > 0;) {
      uint8_t msg[512];
      size_t n = 0;
      ps7_pb_bytes(msg, &n, 0x0aU, PS7_SUB);
      msg[n++] = 0x18U;
      ps7_put_varint(msg, &n, max);
      femu_ps_grpc_reply_t reply;
      femu_ps_grpc_reply_init(&reply);
      femu_slice_t none = {0};
      CHECK(stream ? femu_ps_stream_deliver(stream, 0U, ps7_reading(), &reply)
                   : femu_ps_grpc_unary(&svc, femu_slice_from_cstr("/google.pubsub.v1.Subscriber/Pull"), &none,
                                        0U, false, femu_slice_from_bytes(msg, n), ps7_reading(), &reply));
      CHECK(reply.status == 0U && reply.response.len <= FEMU_PS_GRPC_MAX_MESSAGE_BYTES);
      char ids[12][256];
      size_t got = ps7_ack_ids((const uint8_t *)reply.response.ptr, reply.response.len, ids, 12U);
      unsigned want = (stream && !strict) || left < max ? left : max;
      CHECK(got == (want > 10U ? 10U : want));
      femu_ps_grpc_reply_free(&reply);
      left -= (unsigned)got;
      for (size_t k = 0; stream && k < got; k++) {
        bool open = false;
        n = ps7_stream_frame(msg, ids[k], NULL, false, 0, 0);
        CHECK(ps7_stream_receive(stream, msg, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
      }
    }
    if (stream) femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }

  /* A subscription deleted under the stream ends it NOT_FOUND, with or without credit. */
  for (int limit = 0; limit < 2; limit++) {
    femu_ps_service_t svc;
    ps7_service(&svc, true, NULL);
    ps7_stream_setup(&svc, false, 1U, 1U);
    femu_ps_stream_t *stream = ps7_stream_opened(&svc, 10, limit);
    uint32_t status = 0U;
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == 1);
    uint8_t msg[128];
    size_t n = 0U;
    ps7_pb_bytes(msg, &n, 0x0aU, PS7_SUB);
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Subscriber/DeleteSubscription", msg, n, NULL, 0U, NULL) == 0U);
    CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, &status, NULL, NULL) == -1 && status == 5U);
    femu_ps_stream_free(stream);
    femu_ps_service_destroy(&svc);
  }
}

/* Opens stream `sid` (HEADERS without END_STREAM), with `auth` when given. */
static void ps7_grpc_open(femu_server_t *srv, int fd, uint32_t sid, const char *path, const char *auth) {
  uint8_t out[512];
  uint8_t hb[400];
  size_t hn = 0U;
  hb[hn++] = 0x83U;
  hb[hn++] = 0x86U;
  hn += ms_hp_lit(hb + hn, 4U, (const uint8_t *)path, strlen(path));
  hn += ms_hp_lit(hb + hn, 31U, (const uint8_t *)"application/grpc", 16U);
  if (auth != NULL) hn += ms_hp_lit(hb + hn, 23U, (const uint8_t *)auth, strlen(auth));
  femu_h2_write_frame_header(out, (uint32_t)hn, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, sid);
  memcpy(out + 9U, hb, hn);
  m7_send_all(srv, fd, (const char *)out, 9U + hn);
}

/* One message on stream `sid` (none when `msg` is NULL), ending the client's side when `end`. */
static void ps7_grpc_data(femu_server_t *srv, int fd, uint32_t sid, const uint8_t *msg, size_t len, bool end) {
  uint8_t out[512];
  CHECK(len <= sizeof(out) - 14U);
  size_t body = msg != NULL ? 5U + len : 0U;
  femu_h2_write_frame_header(out, (uint32_t)body, FEMU_H2_FRAME_DATA, end ? FEMU_H2_FLAG_END_STREAM : 0U, sid);
  if (msg != NULL) {
    femu_grpc_write_frame_header(out + 9U, 0U, (uint32_t)len);
    if (len > 0U && len <= sizeof(out) - 14U) memcpy(out + 14U, msg, len);
  }
  m7_send_all(srv, fd, (const char *)out, 9U + body);
}

/* Control helpers defined in test_infra_s3.inc. */
static const char *s3_bearer(const femu_server_t *srv, char out[128]);
static const char *s3_ctl(femu_server_t *srv, const char *method, const char *path, const char *headers, const char *body,
                          char *resp, size_t cap);

/* StreamingPull over the port: authentication before the opener; a publication reaches an open stream on the same
 * turn of the reactor, and one made behind the port's back (no request through it) by the 25 ms poll, not at 24 ms;
 * a strict stream half-closed before its first delivery stays open for it, and one half-closed after a delivery ends
 * OK, as an emulator one does at once; strict's opener without a deadline ends INTERNAL; a client that resets its
 * stream frees it. */
static FEMU_TEST_NOINLINE void test_ps_7_stream_port(void) {
  for (int strict = 0; strict < 2; strict++) {
    g_ps7_now = 5000U;
    femu_product_port_set_clock(ps7_clock);
    femu_ps_settings_t settings;
    memset(&settings, 0, sizeof(settings));
    settings.strict = strict != 0;
    settings.local_bearer_token = "tok";
    settings.seed = PS7_SEED;
    femu_server_t srv;
    ps7_port_start(&srv, &settings);
    static fws_rx_t rx;
    memset(&rx, 0, sizeof(rx));
    int fd = m7_connect_loopback(srv.bound_product_port[FEMU_PRODUCT_PUBSUB]);
    uint8_t preface[64];
    size_t pn = si_h2_preface(preface);
    m7_send_all(&srv, fd, (const char *)preface, pn);
    uint8_t msg[256];
    size_t n = 0U;
    int status = -1;
    size_t count = 0U;
    const char *auth = "Bearer tok";
    const char *path = "/google.pubsub.v1.Subscriber/StreamingPull";
    ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/topics/orders");
    ps7_grpc_send(&srv, fd, 1U, "/google.pubsub.v1.Publisher/CreateTopic", auth, msg, n);
    fws_pump(&srv, fd, &rx, 1U, 0U, 2000);
    n = 0U;
    ps7_pb_bytes(msg, &n, 0x0aU, PS7_SUB);
    ps7_pb_bytes(msg, &n, 0x12U, "projects/demo-app/topics/orders");
    ps7_grpc_send(&srv, fd, 3U, "/google.pubsub.v1.Subscriber/CreateSubscription", auth, msg, n);
    fws_pump(&srv, fd, &rx, 3U, 0U, 2000);
    CHECK(ps7_grpc_ended(&rx, 3U, &status, &count, NULL) && status == 0);
    uint8_t opener[128];
    size_t opener_len = ps7_stream_opener(opener, PS7_SUB, 10, 0);
    uint8_t publish[128];
    size_t publish_len = 0U;
    ps7_pb_bytes(publish, &publish_len, 0x0aU, "projects/demo-app/topics/orders");
    publish[publish_len++] = 0x12U;
    publish[publish_len++] = 0x03U;
    ps7_pb_bytes(publish, &publish_len, 0x0aU, "x");

    /* Authentication (strict only enforces it). */
    ps7_grpc_open(&srv, fd, 5U, path, NULL);
    ps7_grpc_data(&srv, fd, 5U, opener, opener_len, false);
    ps7_grpc_open(&srv, fd, 7U, path, "Bearer nope");
    ps7_grpc_data(&srv, fd, 7U, opener, opener_len, false);
    ps7_spin(&srv, fd, &rx);
    if (strict != 0) {
      CHECK(ps7_grpc_ended(&rx, 5U, &status, &count, NULL) && status == 7 && count == 0U);
      CHECK(ps7_grpc_ended(&rx, 7U, &status, &count, NULL) && status == 16 && count == 0U);
    } else {
      CHECK(!ps7_grpc_ended(&rx, 5U, &status, &count, NULL) && !ps7_grpc_ended(&rx, 7U, &status, &count, NULL));
      uint8_t rst[16];
      size_t rn = si_h2_rst(rst, 5U, 8U);
      m7_send_all(&srv, fd, (const char *)rst, rn);
      rn = si_h2_rst(rst, 7U, 8U);
      m7_send_all(&srv, fd, (const char *)rst, rn);
      ps7_spin(&srv, fd, &rx);
    }

    /* A publication through the port reaches the open stream at once. */
    ps7_grpc_open(&srv, fd, 9U, path, auth);
    opener[opener_len] = 0x50U;
    opener[opener_len + 1U] = 1U;
    ps7_grpc_data(&srv, fd, 9U, opener, opener_len + 2U, false);
    ps7_grpc_data(&srv, fd, 9U, opener, 0U, false);
    char bearer[128], idle_response[4096];
    s3_ctl(&srv, "POST", "/v1/sessions/default:awaitIdle", s3_bearer(&srv, bearer), "{}", idle_response,
           sizeof(idle_response));
    CHECK(strstr(idle_response, "HTTP/1.1 200 ") == idle_response && strstr(idle_response, "\"idle\":true") != NULL);
    ps7_spin(&srv, fd, &rx);
    CHECK(!ps7_grpc_ended(&rx, 9U, &status, &count, NULL) && count == 0U);
    ps7_grpc_send(&srv, fd, 11U, "/google.pubsub.v1.Publisher/Publish", auth, publish, publish_len);
    fws_pump(&srv, fd, &rx, 9U, 1U, 2000);
    CHECK(!ps7_grpc_ended(&rx, 9U, &status, &count, NULL) && count == 1U);

    /* One published behind the port's back waits for the poll. */
    femu_ps_message_t m;
    memset(&m, 0, sizeof(m));
    m.data = femu_slice_from_cstr("y");
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    g_ps7_now += 25U;
    ps7_spin(&srv, fd, &rx);
    CHECK(femu_ps_service_publish(femu_ps_port_service(&srv), femu_slice_from_cstr("projects/demo-app/topics/orders"),
                                  &m, 1U, ps7_reading(), NULL, &err));
    ps7_grpc_data(&srv, fd, 9U, opener, 0U, false);
    g_ps7_now += 24U;
    ps7_spin(&srv, fd, &rx);
    CHECK(!ps7_grpc_ended(&rx, 9U, &status, &count, NULL) && count == 1U);
    g_ps7_now += 1U;
    fws_pump(&srv, fd, &rx, 9U, 2U, 2000);
    CHECK(!ps7_grpc_ended(&rx, 9U, &status, &count, NULL) && count == 2U);

    /* Half-close after deliveries: the stream ends OK. */
    ps7_grpc_data(&srv, fd, 9U, NULL, 0U, true);
    fws_pump(&srv, fd, &rx, 9U, 0U, 2000);
    CHECK(ps7_grpc_ended(&rx, 9U, &status, &count, NULL) && status == 0 && count == 2U);

    /* Half-close before any delivery: strict keeps the stream for it, the emulator ends it. */
    ps7_grpc_open(&srv, fd, 13U, path, auth);
    ps7_grpc_data(&srv, fd, 13U, opener, opener_len, true);
    ps7_spin(&srv, fd, &rx);
    if (strict != 0) {
      CHECK(!ps7_grpc_ended(&rx, 13U, &status, &count, NULL));
      ps7_grpc_send(&srv, fd, 15U, "/google.pubsub.v1.Publisher/Publish", auth, publish, publish_len);
      fws_pump(&srv, fd, &rx, 13U, 1U, 2000);
      CHECK(!ps7_grpc_ended(&rx, 13U, &status, &count, NULL) && count == 1U);
      /* The client resets it; the state goes with it (test-leaks). */
      uint8_t rst[16];
      size_t rn = si_h2_rst(rst, 13U, 8U);
      m7_send_all(&srv, fd, (const char *)rst, rn);
      ps7_spin(&srv, fd, &rx);
      /* No stream ack deadline. */
      ps7_grpc_open(&srv, fd, 17U, path, auth);
      n = ps7_stream_opener(msg, PS7_SUB, 0, 0);
      ps7_grpc_data(&srv, fd, 17U, msg, n, false);
      fws_pump(&srv, fd, &rx, 17U, 0U, 2000);
      CHECK(ps7_grpc_ended(&rx, 17U, &status, &count, NULL) && status == 13 && count == 0U);
    } else {
      CHECK(ps7_grpc_ended(&rx, 13U, &status, &count, NULL) && status == 0 && count == 0U);
    }
    /* A stream closed with no request at all. */
    ps7_grpc_open(&srv, fd, 19U, path, auth);
    ps7_grpc_data(&srv, fd, 19U, NULL, 0U, true);
    fws_pump(&srv, fd, &rx, 19U, 0U, 2000);
    CHECK(ps7_grpc_ended(&rx, 19U, &status, &count, NULL) && status == 3);

    /* Reset must notify a waiting stream immediately, with the next periodic poll still 25 ms away. */
    ps7_grpc_open(&srv, fd, 21U, path, auth);
    ps7_grpc_data(&srv, fd, 21U, opener, opener_len, false);
    g_ps7_now += 25U;
    ps7_spin(&srv, fd, &rx);
    CHECK(!ps7_grpc_ended(&rx, 21U, &status, &count, NULL) && count == 0U);
    femu_slice_t owner = femu_slice_from_cstr("demo-app");
    femu_ps_port_reset_scope(&srv, &owner);
    fws_pump(&srv, fd, &rx, 21U, 0U, 2000);
    CHECK(ps7_grpc_ended(&rx, 21U, &status, &count, NULL) && status == 5 && count == 0U);
    close(fd);
    femu_server_destroy(&srv);
    femu_product_port_set_clock(NULL);
  }
}

/* A subscriber that vanishes with messages waiting: the port's poll delivers, its write finds the connection reset, and
 * the stream's state is freed inside that send. The delivery loop must stop there. */
static FEMU_TEST_NOINLINE void test_ps_7_stream_peer_reset(void) {
  g_ps7_now = 5000U;
  femu_product_port_set_clock(ps7_clock);
  femu_ps_settings_t settings;
  memset(&settings, 0, sizeof(settings));
  settings.seed = PS7_SEED;
  femu_server_t srv;
  ps7_port_start(&srv, &settings);
  static fws_rx_t rx;
  memset(&rx, 0, sizeof(rx));
  int fd = m7_connect_loopback(srv.bound_product_port[FEMU_PRODUCT_PUBSUB]);
  uint8_t msg[256];
  size_t n = si_h2_preface(msg);
  m7_send_all(&srv, fd, (const char *)msg, n);
  int status = -1;
  size_t count = 0U;
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, "projects/demo-app/topics/orders");
  ps7_grpc_send(&srv, fd, 1U, "/google.pubsub.v1.Publisher/CreateTopic", NULL, msg, n);
  n = 0U;
  ps7_pb_bytes(msg, &n, 0x0aU, PS7_SUB);
  ps7_pb_bytes(msg, &n, 0x12U, "projects/demo-app/topics/orders");
  ps7_grpc_send(&srv, fd, 3U, "/google.pubsub.v1.Subscriber/CreateSubscription", NULL, msg, n);
  fws_pump(&srv, fd, &rx, 3U, 0U, 2000);
  CHECK(ps7_grpc_ended(&rx, 3U, &status, &count, NULL) && status == 0);
  ps7_grpc_open(&srv, fd, 5U, "/google.pubsub.v1.Subscriber/StreamingPull", NULL);
  n = ps7_stream_opener(msg, PS7_SUB, 10, 0);
  ps7_grpc_data(&srv, fd, 5U, msg, n, false);
  ps7_spin(&srv, fd, &rx);
  CHECK(!ps7_grpc_ended(&rx, 5U, &status, &count, NULL) && count == 0U);

  uint32_t index = 0U;
  while (index < srv.max_conns && (!srv.conns[index].active || srv.conns[index].product_port == 0U)) index++;
  CHECK(index < srv.max_conns);
  si_peer_reset(&srv, index, fd);
  femu_ps_message_t m;
  memset(&m, 0, sizeof(m));
  m.data = femu_slice_from_cstr("unseen");
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  CHECK(femu_ps_service_publish(femu_ps_port_service(&srv), femu_slice_from_cstr("projects/demo-app/topics/orders"), &m,
                                1U, ps7_reading(), NULL, &err));
  g_ps7_now += 25U;
  femu_product_port_tick(&srv);
  CHECK(!srv.conns[index].active && femu_product_port_conn_count(&srv, FEMU_PRODUCT_PUBSUB) == 0U);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

/* --- Push (femu_ps_push.c, femu_ps_pusher.c) --- */

/* `parse_endpoint` (push.rs:85): plain http to 127.0.0.1, localhost or [::1] only, with the reference's reasons. */
static FEMU_TEST_NOINLINE void test_ps_7_push_endpoint(void) {
  struct {
    const char *value;
    const char *host; /* NULL: refused with `why` */
    unsigned port;
    const char *authority;
    const char *path;
    const char *why;
  } rows[] = {
      {"http://127.0.0.1:8080/push", "127.0.0.1", 8080U, "127.0.0.1:8080", "/push", NULL},
      {"http://localhost/x?y=1", "localhost", 80U, "localhost", "/x?y=1", NULL},
      {"http://[::1]:9/a/b", "::1", 9U, "[::1]:9", "/a/b", NULL},
      {"http://[::1]/", "::1", 80U, "[::1]", "/", NULL},
      {"http://[::1]", "::1", 80U, "[::1]", "/", NULL},
      {"http://127.0.0.1:+80/", "127.0.0.1", 80U, "127.0.0.1:+80", "/", NULL},
      {"http://127.0.0.1:65535", "127.0.0.1", 65535U, "127.0.0.1:65535", "/", NULL},
      {"http://127.0.0.1:0/", "127.0.0.1", 0U, "127.0.0.1:0", "/", NULL},
      {"https://127.0.0.1/", NULL, 0U, NULL, NULL, "push endpoint must use http://"},
      {"HTTP://127.0.0.1/", NULL, 0U, NULL, NULL, "push endpoint must use http://"},
      {"http:/", NULL, 0U, NULL, NULL, "push endpoint must use http://"},
      {"http://", NULL, 0U, NULL, NULL, "push endpoint is malformed"},
      {"http://127.0.0.1/a b", NULL, 0U, NULL, NULL, "push endpoint is malformed"},
      {"http://127.0.0.1/a\tb", NULL, 0U, NULL, NULL, "push endpoint is malformed"},
      {"http://127.0.0.1/\r\nX: y", NULL, 0U, NULL, NULL, "push endpoint is malformed"},
      {"http://user:pw@127.0.0.1/", NULL, 0U, NULL, NULL, "push endpoint is malformed"},
      {"http://127.0.0.1/#frag", NULL, 0U, NULL, NULL, "push endpoint is malformed"},
      {"http:///path", NULL, 0U, NULL, NULL, "push endpoint is malformed"},
      {"http://[::1/", NULL, 0U, NULL, NULL, "push endpoint has an invalid IPv6 host"},
      {"http://[::1]x/", NULL, 0U, NULL, NULL, "push endpoint has an invalid port"},
      {"http://[::1]:65536/", NULL, 0U, NULL, NULL, "push endpoint has an invalid port"},
      {"http://127.0.0.1:/", NULL, 0U, NULL, NULL, "push endpoint has an invalid port"},
      {"http://127.0.0.1:65536/", NULL, 0U, NULL, NULL, "push endpoint has an invalid port"},
      {"http://127.0.0.1:-1/", NULL, 0U, NULL, NULL, "push endpoint has an invalid port"},
      {"http://::1/", NULL, 0U, NULL, NULL, "IPv6 push endpoints must use brackets"},
      {"http://example.com/", NULL, 0U, NULL, NULL, "push endpoint must resolve to loopback"},
      {"http://127.0.0.2/", NULL, 0U, NULL, NULL, "push endpoint must resolve to loopback"},
      {"http://LOCALHOST/", NULL, 0U, NULL, NULL, "push endpoint must resolve to loopback"},
      {"http://169.254.169.254/latest", NULL, 0U, NULL, NULL, "push endpoint must resolve to loopback"},
      {"http://[::ffff:127.0.0.1]/", NULL, 0U, NULL, NULL, "push endpoint must resolve to loopback"},
  };
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    femu_ps_push_endpoint_t endpoint;
    const char *why = NULL;
    bool ok = femu_ps_push_endpoint_parse(femu_slice_from_cstr(rows[i].value), &endpoint, &why);
    if (rows[i].host == NULL) {
      if (ok || why == NULL || strcmp(why, rows[i].why) != 0) fprintf(stderr, "ps7 endpoint %s: %s\n", rows[i].value, why ? why : "(null)");
      CHECK(!ok && why != NULL && strcmp(why, rows[i].why) == 0);
      continue;
    }
    CHECK(ok);
    CHECK(femu_slice_eq(endpoint.host, femu_slice_from_cstr(rows[i].host)) && endpoint.port == rows[i].port);
    CHECK(femu_slice_eq(endpoint.authority, femu_slice_from_cstr(rows[i].authority)));
    CHECK(femu_slice_eq(endpoint.path, femu_slice_from_cstr(rows[i].path)));
  }
}

/* The acknowledgement policy (`PushAckPolicy`), the backoff (`push_backoff_after`), the body (`push_body`) and the
 * request (`deliver_async`), which carries no credential. */
static FEMU_TEST_NOINLINE void test_ps_7_push_request(void) {
  for (unsigned status = 0U; status < 1000U; status++) {
    bool strict_ack = status == 102U || status == 200U || status == 201U || status == 202U || status == 204U;
    CHECK(femu_ps_push_is_ack(true, (uint16_t)status) == strict_ack);
    CHECK(femu_ps_push_is_ack(false, (uint16_t)status) == (status >= 200U && status <= 299U));
  }
  CHECK(femu_ps_push_backoff_nanos(0U) == 0);
  CHECK(femu_ps_push_backoff_nanos(1U) == 100000000LL);
  CHECK(femu_ps_push_backoff_nanos(2U) == 200000000LL);
  CHECK(femu_ps_push_backoff_nanos(10U) == 51200000000LL);
  CHECK(femu_ps_push_backoff_nanos(11U) == 60000000000LL);
  CHECK(femu_ps_push_backoff_nanos(21U) == 60000000000LL);
  CHECK(femu_ps_push_backoff_nanos(22U) == 60000000000LL);
  CHECK(femu_ps_push_backoff_nanos(UINT32_MAX) == 60000000000LL);

  femu_ps_attr_t attrs[2] = {{femu_slice_from_cstr("a"), femu_slice_from_cstr("x\"y\\z")},
                             {femu_slice_from_cstr("b\n"), femu_slice_from_cstr("\x01\x7f\xc2\x85\xc2\xa0\xe3\x81\x82\r\t")}};
  femu_ps_stored_t stored;
  memset(&stored, 0, sizeof(stored));
  stored.message_id = femu_slice_from_cstr("7");
  stored.publish_nanos = PS7_CLOCK_SECONDS * 1000000000LL + 5;
  stored.message.data = femu_slice_from_cstr("hi");
  stored.message.attrs = attrs;
  stored.message.attr_count = 2U;
  stored.message.ordering_key = femu_slice_from_cstr("k\"");
  femu_ps_buf_t body;
  femu_ps_buf_init(&body);
  femu_ps_push_body(&body, femu_slice_from_cstr(PS7_SUB), &stored, 3U, true);
  const char *want =
      "{\"message\":{\"data\":\"aGk=\",\"messageId\":\"7\",\"publishTime\":\"2026-01-02T03:04:05.000000005Z\","
      "\"attributes\":{\"a\":\"x\\\"y\\\\z\",\"b\\n\":\"\\u0001\\u007f\\u0085\xc2\xa0\xe3\x81\x82\\r\\t\"},"
      "\"orderingKey\":\"k\\\"\"},\"subscription\":\"projects/demo-app/subscriptions/orders-sub\",\"deliveryAttempt\":3}";
  if (body.len != strlen(want) || memcmp(body.ptr, want, body.len) != 0) {
    fprintf(stderr, "ps7 push body: %.*s\n", (int)body.len, body.ptr);
  }
  CHECK(body.len == strlen(want) && memcmp(body.ptr, want, body.len) == 0);
  femu_ps_buf_free(&body);

  /* No ordering key, no attempt, whole seconds, and the base64 padding of 0, 1 and 3 bytes. */
  const char *data[3] = {"", "f", "foo"};
  const char *b64[3] = {"", "Zg==", "Zm9v"};
  for (int i = 0; i < 3; i++) {
    memset(&stored, 0, sizeof(stored));
    stored.message_id = femu_slice_from_cstr("8");
    stored.publish_nanos = PS7_CLOCK_SECONDS * 1000000000LL;
    stored.message.data = femu_slice_from_cstr(data[i]);
    femu_ps_buf_init(&body);
    femu_ps_push_body(&body, femu_slice_from_cstr(PS7_SUB), &stored, 1U, false);
    char expect[512];
    snprintf(expect, sizeof(expect),
             "{\"message\":{\"data\":\"%s\",\"messageId\":\"8\",\"publishTime\":\"2026-01-02T03:04:05Z\","
             "\"attributes\":{}},\"subscription\":\"projects/demo-app/subscriptions/orders-sub\"}",
             b64[i]);
    CHECK(body.len == strlen(expect) && memcmp(body.ptr, expect, body.len) == 0);
    femu_ps_buf_free(&body);
  }

  femu_ps_push_endpoint_t endpoint;
  const char *why = NULL;
  CHECK(femu_ps_push_endpoint_parse(femu_slice_from_cstr("http://localhost:8085/hook?x=1"), &endpoint, &why));
  femu_ps_buf_t request;
  femu_ps_buf_init(&request);
  femu_ps_attr_t headers[] = {{ps2_s("color"), ps2_s("blue")}, {ps2_s("bad\rkey"), ps2_s("bad")},
                               {ps2_s("bad"), ps2_s("a\nInjected: yes")}, {ps2_s("nul"), femu_slice_from_bytes((const uint8_t *)"x\0y", 3)},
                               {ps2_s("Content-Length"), ps2_s("123")},
                               {ps2_s("TE"), ps2_s("forbidden")},
                               {ps2_s("Trailer"), ps2_s("forbidden")},
                               {ps2_s("Keep-Alive"), ps2_s("forbidden")},
                               {ps2_s("Proxy-Authenticate"), ps2_s("forbidden")},
                               {ps2_s("X-Forwarded-For"), ps2_s("forbidden")},
                               {ps2_s("X-Forwarded-Proto"), ps2_s("forbidden")},
                               {ps2_s("X-FireEmu-Test"), ps2_s("forbidden")}};
  stored.message.attrs = headers;
  stored.message.attr_count = sizeof(headers) / sizeof(headers[0]);
  stored.message.ordering_key = ps2_s("orders");
  stored.message.data = femu_slice_from_bytes((const uint8_t *)"a\0b", 3);
  for (uint32_t mode = 2; mode <= 3; mode++) {
    femu_ps_push_request(&request, &endpoint, stored.message.data, mode, ps2_s(PS7_SUB), &stored);
    CHECK(!request.failed && request.len >= 7 && !memcmp(request.ptr + request.len - 7, "\r\n\r\na\0b", 7));
    CHECK(strstr(request.ptr, "Content-Type: application/octet-stream\r\nContent-Length: 3\r\n"));
    CHECK((strstr(request.ptr, "x-goog-pubsub-subscription-name: " PS7_SUB "\r\n") != NULL) == (mode == 3));
    CHECK((strstr(request.ptr, "color: blue\r\n") != NULL) == (mode == 3));
    if (mode == 3) {
      CHECK(strstr(request.ptr, "x-goog-pubsub-message-id: 8\r\n"));
      CHECK(strstr(request.ptr, "x-goog-pubsub-publish-time: 2026-01-02T03:04:05Z\r\n"));
      CHECK(strstr(request.ptr, "x-goog-pubsub-ordering-key: orders\r\n"));
      CHECK(!strstr(request.ptr, "bad") && !strstr(request.ptr, "nul:") && !strstr(request.ptr, "Injected"));
      CHECK(!strstr(request.ptr, "Content-Length: 123"));
      CHECK(!strstr(request.ptr, "forbidden"));
    }
    femu_ps_buf_free(&request);
    femu_ps_buf_init(&request);
  }
  femu_ps_push_request(&request, &endpoint, femu_slice_from_cstr("{}"), 1U, ps2_s(PS7_SUB), &stored);
  const char *want_request = "POST /hook?x=1 HTTP/1.1\r\nHost: localhost:8085\r\nContent-Type: application/json\r\n"
                             "Content-Length: 2\r\nConnection: close\r\n\r\n{}";
  CHECK(request.len == strlen(want_request) && memcmp(request.ptr, want_request, request.len) == 0);
  femu_ps_buf_free(&request);
}

/* `read_http_response_status` (push.rs:385) over what has arrived: framing by Content-Length, chunks or the close,
 * 204/304 without a body, informational responses (at most 8, and 102 alone at the close), the status line, and the
 * 256 KiB Content-Length bound. */
static FEMU_TEST_NOINLINE void test_ps_7_push_response(void) {
  struct {
    const char *bytes;
    bool eof;
    femu_ps_push_response_t want;
    unsigned status;
    const char *why;
  } rows[] = {
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false, FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no", false, FEMU_PS_PUSH_RESPONSE_MORE, 0U, NULL},
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint closed before completing response body"},
      {"HTTP/1.1 200 OK\r\ncontent-length:  +2 \r\n\r\nok", false, FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok", false, FEMU_PS_PUSH_RESPONSE_DONE, 200U,
       NULL},
      {"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nok", false, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint returned conflicting Content-Length headers"},
      {"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint returned an invalid Content-Length"},
      {"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_MORE, 0U, NULL},
      {"HTTP/1.1 200 OK\r\nContent-Length: 262145\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint response is too large"},
      {"HTTP/1.1 204 No Content\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_DONE, 204U, NULL},
      {"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_DONE, 304U, NULL},
      {"HTTP/1.1 200 OK\r\n\r\nabc", false, FEMU_PS_PUSH_RESPONSE_MORE, 0U, NULL},
      {"HTTP/1.1 200 OK\r\n\r\nabc", true, FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.0 404 Not Found\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_DONE, 404U, NULL},
      {"HTTP/1.1 200\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.1 078 OK\r\nContent-Length: 0\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_DONE, 78U, NULL},
      {"HTTP/1.1 999 X\r\nContent-Length: 0\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_DONE, 999U, NULL},
      {"HTTP/1.1 200x\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U, "push endpoint returned an invalid status"},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", false,
       FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n+3;x=y\r\nabc\r\n0\r\nX: y\r\n\r\n", false,
       FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", false, FEMU_PS_PUSH_RESPONSE_MORE, 0U, NULL},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint closed before completing chunked response"},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint closed before terminating chunked response"},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXY", false, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint returned malformed chunk framing"},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", false, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint returned invalid chunk size"},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n \xc2\xa0" "3 \r\nabc\r\n0\r\n\r\n", false,
       FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false,
       FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.1 102 Processing\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_DONE, 102U, NULL},
      {"HTTP/1.1 102 Processing\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_MORE, 0U, NULL},
      {"HTTP/1.1 100 Continue\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint closed after an informational response"},
      {"HTTP/2 200\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U, "push endpoint returned an invalid HTTP status line"},
      {"HTTP/1.1 20 OK\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U, "push endpoint returned an invalid status"},
      {"HTTP/1.1 2000\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U, "push endpoint returned an invalid status"},
      {"HTTP/1.1 200 \xff\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint returned a non-UTF-8 status line"},
      {"HTTP/1.1 200 OK\r\nX: \xe9\r\nContent-Length: 0\r\n\r\n", false, FEMU_PS_PUSH_RESPONSE_DONE, 200U, NULL},
      {"HTTP/1.1 200 OK\r\nBroken\r\n\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U,
       "push endpoint returned a malformed HTTP header"},
      {"HTTP/1.1 200 OK\r\n", false, FEMU_PS_PUSH_RESPONSE_MORE, 0U, NULL},
      {"HTTP/1.1 200 OK\r\n", true, FEMU_PS_PUSH_RESPONSE_ERROR, 0U, "push endpoint returned an incomplete HTTP response"},
  };
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    uint16_t status = 0U;
    const char *why = NULL;
    femu_ps_push_response_t got = femu_ps_push_response_read((const uint8_t *)rows[i].bytes, strlen(rows[i].bytes),
                                                             rows[i].eof, &status, &why);
    if (got != rows[i].want) fprintf(stderr, "ps7 push response row %zu: got %d (%s)\n", i, (int)got, why);
    CHECK(got == rows[i].want);
    if (got == FEMU_PS_PUSH_RESPONSE_DONE) CHECK(status == rows[i].status);
    if (got == FEMU_PS_PUSH_RESPONSE_ERROR) CHECK(why != NULL && strcmp(why, rows[i].why) == 0);
  }
  /* Eight informational responses before the final one are read; a ninth is one too many. */
  for (int informational = 8; informational <= 9; informational++) {
    char bytes[1024] = "";
    for (int k = 0; k < informational; k++) strcat(bytes, "HTTP/1.1 100 Continue\r\n\r\n");
    strcat(bytes, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    uint16_t status = 0U;
    const char *why = NULL;
    femu_ps_push_response_t got =
        femu_ps_push_response_read((const uint8_t *)bytes, strlen(bytes), false, &status, &why);
    if (informational == 8) {
      CHECK(got == FEMU_PS_PUSH_RESPONSE_DONE && status == 200U);
    } else {
      CHECK(got == FEMU_PS_PUSH_RESPONSE_ERROR && strcmp(why, "push endpoint sent too many informational responses") == 0);
    }
  }
  /* A Content-Length body of exactly 256 KiB completes. */
  static uint8_t big[300000];
  const char *head = "HTTP/1.1 200 OK\r\nContent-Length: 262144\r\n\r\n";
  size_t head_len = strlen(head);
  memcpy(big, head, head_len);
  memset(big + head_len, 'b', 262144U);
  uint16_t status = 0U;
  const char *why = NULL;
  CHECK(femu_ps_push_response_read(big, head_len + 262143U, false, &status, &why) == FEMU_PS_PUSH_RESPONSE_MORE);
  CHECK(femu_ps_push_response_read(big, head_len + 262144U, false, &status, &why) == FEMU_PS_PUSH_RESPONSE_DONE &&
        status == 200U);
}

/* One row of verification/pict/pubsub-push-response.pict: the answer is built from the row, the verdict follows the
 * rule in the model's header. */
static void ps7_push_pict_row(char **f) {
  static const char *const kProfile[] = {"emulator", "strict"};
  static const char *const kFraming[] = {"length", "chunked", "close"};
  static const char *const kArrival[] = {"whole", "bytewise"};
  int profile = ps7_pick(f[0], kProfile, 2), framing = ps7_pick(f[3], kFraming, 3), arrival = ps7_pick(f[4], kArrival, 2);
  unsigned status = (unsigned)strtoul(f[1], NULL, 10);
  int informational = atoi(f[2]);
  CHECK(profile >= 0 && framing >= 0 && arrival >= 0 && status > 0U && informational >= 0 && informational <= 9);
  if (profile < 0 || framing < 0 || arrival < 0 || informational < 0 || informational > 9) return;
  char answer[1024] = "";
  for (int i = 0; i < informational; i++) strcat(answer, "HTTP/1.1 100 Continue\r\n\r\n");
  bool needs_close = status == 102U || (framing == 2 && status != 204U && status != 304U);
  char line[64];
  snprintf(line, sizeof(line), "HTTP/1.1 %s Reason\r\n", f[1]);
  strcat(answer, line);
  if (status != 102U) {
    if (framing == 0) strcat(answer, "Content-Length: 2\r\n\r\n");
    if (framing == 1) strcat(answer, "Transfer-Encoding: chunked\r\n\r\n");
    if (framing == 2) strcat(answer, "X-Framing: close\r\n\r\n");
    if (status != 204U && status != 304U) strcat(answer, framing == 1 ? "2\r\nok\r\n0\r\n\r\n" : "ok");
  } else {
    strcat(answer, "\r\n");
  }
  size_t len = strlen(answer);
  uint16_t got = 0U;
  const char *why = NULL;
  if (informational == 9) {
    CHECK(femu_ps_push_response_read((const uint8_t *)answer, len, true, &got, &why) == FEMU_PS_PUSH_RESPONSE_ERROR &&
          strcmp(why, "push endpoint sent too many informational responses") == 0);
    return;
  }
  if (arrival == 1) {
    for (size_t n = 0U; n < len; n++) {
      femu_ps_push_response_t r = femu_ps_push_response_read((const uint8_t *)answer, n, false, &got, &why);
      if (r != FEMU_PS_PUSH_RESPONSE_MORE) fprintf(stderr, "ps7 push pict prefix %zu of %s: %d\n", n, answer, (int)r);
      CHECK(r == FEMU_PS_PUSH_RESPONSE_MORE);
    }
  }
  femu_ps_push_response_t whole = femu_ps_push_response_read((const uint8_t *)answer, len, false, &got, &why);
  CHECK(whole == (needs_close ? FEMU_PS_PUSH_RESPONSE_MORE : FEMU_PS_PUSH_RESPONSE_DONE));
  if (needs_close) whole = femu_ps_push_response_read((const uint8_t *)answer, len, true, &got, &why);
  bool ok = whole == FEMU_PS_PUSH_RESPONSE_DONE && got == status;
  if (!ok) fprintf(stderr, "ps7 push pict %s/%s/%s/%s/%s: %d %u\n", f[0], f[1], f[2], f[3], f[4], (int)whole, got);
  CHECK(ok);
  bool ack = profile == 1 ? (status == 102U || status == 200U || status == 201U || status == 202U || status == 204U)
                          : (status >= 200U && status <= 299U);
  CHECK(femu_ps_push_is_ack(profile == 1, got) == ack);
}

static FEMU_TEST_NOINLINE void test_ps_7_push_pict(void) {
  static const char *const kFiles[2] = {"verification/pict/pubsub-push-response.tsv",
                                        "verification/pict/pubsub-push-response.seed.tsv"};
  for (size_t file = 0U; file < 2U; file++) {
    FILE *fp = fopen(kFiles[file], "r");
    CHECK(fp != NULL);
    if (fp == NULL) continue;
    char line[256];
    size_t rows = 0U;
    bool header = true;
    while (fgets(line, sizeof(line), fp) != NULL) {
      line[strcspn(line, "\r\n")] = '\0';
      if (header) {
        header = false;
        continue;
      }
      if (line[0] == '\0') continue;
      char *fields[6];
      CHECK(ps2_split_tabs(line, fields, 6U) == 5U);
      ps7_push_pict_row(fields);
      rows++;
    }
    fclose(fp);
    CHECK(rows >= (file == 0U ? 50U : 12U));
  }
}

/* One answer read whole: `want` is DONE with `status`, or ERROR with `why`, or MORE (when `why` and `status` are 0). */
static void ps7_push_read(const char *answer, bool eof, femu_ps_push_response_t want, unsigned status, const char *why) {
  uint16_t got = 0U;
  const char *reason = NULL;
  femu_ps_push_response_t r = femu_ps_push_response_read((const uint8_t *)answer, strlen(answer), eof, &got, &reason);
  bool ok = r == want && (want != FEMU_PS_PUSH_RESPONSE_DONE || got == status) &&
            (want != FEMU_PS_PUSH_RESPONSE_ERROR || (reason != NULL && strcmp(reason, why) == 0));
  if (!ok) fprintf(stderr, "ps7 push read [%s]: %d %u %s\n", answer, (int)r, got, reason != NULL ? reason : "-");
  CHECK(ok);
}

/* The response reader at the edges of its small parsers (push.rs): Rust's unsigned parsing for Content-Length
 * (decimal) and chunk sizes (hex, with `+`), `str::trim`'s Unicode whitespace around a chunk size and the
 * Transfer-Encoding tokens, ASCII case folding of header names (a name one letter off is another header), the status
 * line's shape and its three digits, the informational range 100..=199, and the chunk size's overflow edge. The body
 * escapes the control characters at their edges and writes the publish time on both sides of the epoch. */
static FEMU_TEST_NOINLINE void test_ps_7_push_bounds(void) {
  const femu_ps_push_response_t DONE = FEMU_PS_PUSH_RESPONSE_DONE, MORE = FEMU_PS_PUSH_RESPONSE_MORE,
                                ERR = FEMU_PS_PUSH_RESPONSE_ERROR;
  char answer[512];
  /* Content-Length digits: 0..9 only (the bytes beside them and letters are refused). */
  static const char *const kBadLength[] = {"/", ":", "1/", "1:", "a", "z", "A", "Z", "`", "{", "@", "[", "+", "-1", ""};
  for (size_t i = 0U; i < sizeof(kBadLength) / sizeof(kBadLength[0]); i++) {
    snprintf(answer, sizeof(answer), "HTTP/1.1 200 OK\r\nContent-Length: %s\r\n\r\n", kBadLength[i]);
    ps7_push_read(answer, true, ERR, 0U, "push endpoint returned an invalid Content-Length");
  }
  ps7_push_read("HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n", false, DONE, 200U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nContent-Length: 09\r\n\r\n012345678", false, DONE, 200U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nContent-Length:\t2\t\r\n\r\nok", false, DONE, 200U, NULL);
  /* Chunk sizes in hex: a..f and A..F are digits, g/G and the bytes beside the ranges are not. */
  static const char *const kGoodChunk[] = {"a", "f", "A", "F", "+a", "0a", "9"};
  static const unsigned kGoodChunkSize[] = {10U, 15U, 10U, 15U, 10U, 10U, 9U};
  for (size_t i = 0U; i < sizeof(kGoodChunk) / sizeof(kGoodChunk[0]); i++) {
    char body[32];
    memset(body, 'b', kGoodChunkSize[i]);
    body[kGoodChunkSize[i]] = '\0';
    snprintf(answer, sizeof(answer), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%s\r\n%s\r\n0\r\n\r\n",
             kGoodChunk[i], body);
    ps7_push_read(answer, false, DONE, 200U, NULL);
  }
  static const char *const kBadChunk[] = {"g", "G", "z", "Z", "`", "{", "@", "[", "/", ":", "+", "", "\xe3\x80\x80"};
  for (size_t i = 0U; i < sizeof(kBadChunk) / sizeof(kBadChunk[0]); i++) {
    snprintf(answer, sizeof(answer), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%s\r\nxx\r\n0\r\n\r\n",
             kBadChunk[i]);
    ps7_push_read(answer, false, ERR, 0U, "push endpoint returned invalid chunk size");
  }
  /* The overflow edge: 2^64-3 is a size to wait for, 2^64-2 and up are too large. */
  ps7_push_read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffd\r\nxx", false, MORE, 0U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffe\r\nxx", false, ERR, 0U,
                "push endpoint response is too large");
  ps7_push_read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\nxx", false, ERR, 0U,
                "push endpoint returned invalid chunk size");
  /* Unicode whitespace (`char::is_whitespace`) around a chunk size is trimmed, on either side. */
  static const char *const kSpace[] = {" ", "\t", "\x0b", "\x0c", "\xc2\x85", "\xc2\xa0", "\xe1\x9a\x80",
                                       "\xe2\x80\x80", "\xe2\x80\x85", "\xe2\x80\x8a", "\xe2\x80\xa8", "\xe2\x80\xa9",
                                       "\xe2\x80\xaf", "\xe2\x81\x9f", "\xe3\x80\x80"};
  for (size_t i = 0U; i < sizeof(kSpace) / sizeof(kSpace[0]); i++) {
    snprintf(answer, sizeof(answer), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%s%s2%s%s\r\nok\r\n0\r\n\r\n",
             kSpace[i], kSpace[i], kSpace[i], kSpace[i]);
    ps7_push_read(answer, false, DONE, 200U, NULL);
  }
  /* A carriage return before the line's CRLF is whitespace too (U+000D). */
  ps7_push_read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\r\nok\r\n0\r\n\r\n", false, DONE, 200U, NULL);
  /* Characters next to them are not whitespace. */
  static const char *const kNotSpace[] = {"\x08", "\x0e", "\x1f", "\xc2\x84", "\xc2\x86", "\xc2\xa1", "\xe1\x9a\x81",
                                          "\xe1\x9b\x80", "\xe2\x80\x8b", "\xe2\x80\xa7", "\xe2\x80\xaa", "\xe2\x80\xb0",
                                          "\xe2\x81\x9e", "\xe2\x81\xa0", "\xe2\x82\x80", "\xe3\x80\x81", "\xe3\x81\x80",
                                          "\xe4\x80\x80"};
  for (size_t i = 0U; i < sizeof(kNotSpace) / sizeof(kNotSpace[0]); i++) {
    for (int side = 0; side < 2; side++) {
      snprintf(answer, sizeof(answer), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%s2%s\r\nok\r\n0\r\n\r\n",
               side == 0 ? kNotSpace[i] : "", side == 1 ? kNotSpace[i] : "");
      ps7_push_read(answer, false, ERR, 0U, "push endpoint returned invalid chunk size");
    }
  }
  /* Transfer-Encoding tokens are trimmed the same way; header names fold ASCII case only. */
  ps7_push_read("HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: gzip,\xe3\x80\x80" "CHUNKED\xc2\xa0\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                false, DONE, 200U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked,\r\n\r\n2\r\nok\r\n0\r\n\r\n", false, DONE, 200U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunke\r\n\r\nabc", false, MORE, 0U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nTransfer-Encodinh: chunked\r\n\r\nabc", false, MORE, 0U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nContent-Lengti: 1\r\n\r\nabc", false, MORE, 0U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nContent-Lengti: 1\r\n\r\nabc", true, DONE, 200U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nCONTENT-LENGTH: 1\r\n\r\na", false, DONE, 200U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\n Content-Length \t: 1\r\n\r\na", false, DONE, 200U, NULL);
  /* A last header line of one byte is still a header (malformed without its colon). */
  ps7_push_read("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX\r\n\r\n", false, ERR, 0U,
                "push endpoint returned a malformed HTTP header");
  /* The status line. */
  ps7_push_read("HTTP/1.1\r\n\r\n", true, ERR, 0U, "push endpoint returned an invalid HTTP status line");
  ps7_push_read("HTTP/1.1 \r\n\r\n", true, ERR, 0U, "push endpoint returned an invalid status");
  static const char *const kBadStatus[] = {"20", "/00", ":00", "2/0", "2:0", "20/", "20:", "20 "};
  for (size_t i = 0U; i < sizeof(kBadStatus) / sizeof(kBadStatus[0]); i++) {
    snprintf(answer, sizeof(answer), "HTTP/1.1 %s\r\nContent-Length: 0\r\n\r\n", kBadStatus[i]);
    ps7_push_read(answer, true, ERR, 0U, "push endpoint returned an invalid status");
  }
  ps7_push_read("HTTP/1.0 099 Low\r\nContent-Length: 0\r\n\r\n", false, DONE, 99U, NULL);
  ps7_push_read("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n", false, DONE, 201U, NULL);
  ps7_push_read("HTTP/1.1 199 Hint\r\n\r\nHTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n", false, DONE, 202U, NULL);
  ps7_push_read("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 500 Late\r\n\r\n", false, DONE, 200U, NULL);

  /* The body: U+001F and U+0080..U+009F escaped, a space and U+00A0..U+00BF not; a one-letter ordering key; the
   * publish time on both sides of the epoch. */
  femu_ps_attr_t attr = {femu_slice_from_cstr("k"), femu_slice_from_cstr("\x1f \xc2\x80\xc2\x9f\xc2\xa0\xc2\xbf~")};
  const int64_t nanos[3] = {-1, 0, 1};
  const char *const times[3] = {"1969-12-31T23:59:59.999999999Z", "1970-01-01T00:00:00Z",
                                "1970-01-01T00:00:00.000000001Z"};
  for (int i = 0; i < 3; i++) {
    femu_ps_stored_t stored;
    memset(&stored, 0, sizeof(stored));
    stored.message_id = femu_slice_from_cstr("9");
    stored.publish_nanos = nanos[i];
    stored.message.attrs = &attr;
    stored.message.attr_count = 1U;
    stored.message.ordering_key = femu_slice_from_cstr("o");
    femu_ps_buf_t body;
    femu_ps_buf_init(&body);
    femu_ps_push_body(&body, femu_slice_from_cstr("s"), &stored, 1U, false);
    char want[256];
    snprintf(want, sizeof(want),
             "{\"message\":{\"data\":\"\",\"messageId\":\"9\",\"publishTime\":\"%s\",\"attributes\":{\"k\":"
             "\"\\u001f \\u0080\\u009f\xc2\xa0\xc2\xbf~\"},\"orderingKey\":\"o\"},\"subscription\":\"s\"}",
             times[i]);
    if (body.len != strlen(want) || memcmp(body.ptr, want, body.len) != 0) {
      fprintf(stderr, "ps7 push body: %.*s\n", (int)body.len, body.ptr);
    }
    CHECK(body.len == strlen(want) && memcmp(body.ptr, want, body.len) == 0);
    femu_ps_buf_free(&body);
  }
}

/* StreamingPull includes an exact fit and defers the second message one byte past the limit. */
static int ps7_stream_sized(size_t data_size, uint8_t *resp, size_t *resp_len, uint32_t *status) {
  femu_ps_service_t svc;
  ps7_service(&svc, false, NULL);
  /* Two messages (one may not pass 10 MB): 5 000 000 bytes and `data_size - 5 000 000`. */
  ps7_stream_setup(&svc, false, 1U, 5000000U);
  uint8_t *data = (uint8_t *)malloc(data_size - 5000000U);
  CHECK(data != NULL);
  memset(data, 'e', data_size - 5000000U);
  femu_ps_message_t m;
  memset(&m, 0, sizeof(m));
  m.data = femu_slice_from_bytes(data, data_size - 5000000U);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  CHECK(femu_ps_service_publish(&svc, femu_slice_from_cstr("projects/demo-app/topics/orders"), &m, 1U, ps7_reading(),
                                NULL, &err));
  femu_ps_error_reset(&err);
  free(data);
  femu_ps_stream_t *stream = ps7_stream_opened(&svc, 10, 0);
  *resp_len = 0U;
  int count = ps7_stream_deliver(stream, 0U, ps7_reading(), NULL, 0U, status, resp, resp_len);
  femu_ps_stream_free(stream);
  femu_ps_service_destroy(&svc);
  return count;
}

static FEMU_TEST_NOINLINE void test_ps_7_stream_encode_bound(void) {
  uint8_t *resp = (uint8_t *)malloc(FEMU_PS_GRPC_MAX_MESSAGE_BYTES + 4096U);
  CHECK(resp != NULL);
  if (resp == NULL) return;
  size_t len = 0U;
  uint32_t status = 0U;
  size_t probe = FEMU_PS_GRPC_MAX_MESSAGE_BYTES - 4096U;
  CHECK(ps7_stream_sized(probe, resp, &len, &status) == 2 && len > 0U && len < FEMU_PS_GRPC_MAX_MESSAGE_BYTES);
  size_t exact = probe + (FEMU_PS_GRPC_MAX_MESSAGE_BYTES - len);
  CHECK(ps7_stream_sized(exact, resp, &len, &status) == 2 && len == FEMU_PS_GRPC_MAX_MESSAGE_BYTES);
  CHECK(ps7_stream_sized(exact + 1U, resp, &len, &status) == 1 && status == 0U);
  free(resp);
}
/* One REST request with a JSON body and, when given, an `Authorization` value; reads the whole answer (its head
 * and its Content-Length body), which must be 200. */
static void ps7_rest(femu_server_t *srv, int fd, const char *method, const char *path, const char *auth,
                     const char *body) {
  char req[2048];
  int n = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: localhost\r\n%s%s%sContent-Length: %zu\r\n\r\n%s",
                   method, path, auth != NULL ? "Authorization: " : "", auth != NULL ? auth : "",
                   auth != NULL ? "\r\n" : "", strlen(body), body);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  m7_send_all(srv, fd, req, (size_t)n);
  static char buf[8192];
  size_t len = 0U;
  bool complete = false;
  for (int spin = 0; spin < 3000 && !complete; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, buf + len, sizeof(buf) - 1U - len);
    if (r > 0) len += (size_t)r;
    buf[len] = '\0';
    const char *end = strstr(buf, "\r\n\r\n");
    const char *cl = strstr(buf, "Content-Length: ");
    complete = end != NULL && cl != NULL && len >= (size_t)(end + 4 - buf) + (size_t)strtoul(cl + 16, NULL, 10);
  }
  CHECK(complete && strncmp(buf, "HTTP/1.1 200", 12U) == 0);
}

/* Turns the reactor until the push listener `lfd` has a connection and one whole request (its head and its
 * Content-Length body) has come in, into `req`. Returns the connection, or -1 when none came within `steps` turns. */
static int ps7_push_accept(femu_server_t *srv, int lfd, char *req, size_t cap, size_t *len, int steps) {
  int fd = -1;
  for (int i = 0; i < steps && fd < 0; i++) {
    (void)femu_server_step(srv, 1);
    fd = accept(lfd, NULL, NULL);
  }
  *len = 0U;
  if (fd < 0) return -1;
  CHECK(femu_set_nonblocking_cloexec(fd));
  for (int i = 0; i < 2000; i++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = recv(fd, req + *len, cap - 1U - *len, 0);
    if (r > 0) *len += (size_t)r;
    req[*len] = '\0';
    const char *end = strstr(req, "\r\n\r\n");
    const char *cl = strstr(req, "Content-Length: ");
    if (end != NULL && cl != NULL && *len >= (size_t)(end + 4 - req) + (size_t)strtoul(cl + 16, NULL, 10)) break;
  }
  return fd;
}

/* Sends `len` bytes of `bytes` to the pusher (turning the reactor while the socket is full), then closes when
 * `close_after`; turns the reactor a little more so the answer is read. */
static void ps7_push_answer(femu_server_t *srv, int fd, const char *bytes, size_t len, bool close_after) {
  size_t sent = 0U;
  for (int i = 0; i < 100000 && sent < len; i++) {
    ssize_t w = send(fd, bytes + sent, len - sent, 0);
    if (w > 0) sent += (size_t)w;
    (void)femu_server_step(srv, 1);
  }
  CHECK(sent == len);
  if (close_after) close(fd);
  for (int i = 0; i < 20; i++) (void)femu_server_step(srv, 1);
}

/* Whether the pusher closed `fd` (a read sees the end of the stream). */
static bool ps7_push_closed(femu_server_t *srv, int fd) {
  for (int i = 0; i < 200; i++) {
    char sink[256];
    ssize_t r = recv(fd, sink, sizeof(sink), 0);
    if (r == 0) return true;
    (void)femu_server_step(srv, 1);
  }
  return false;
}

/* Moves the server's (pinned) virtual clock forward by `ns`. */
static void ps7_advance_logical_ns(femu_server_t *srv, uint64_t ns) {
  femu_i128_t delta = {0, ns};
  femu_i128_t source = {0, 0U};
  CHECK(femu_vclock_advance(&srv->clock, delta, source) == FEMU_CLOCK_OK);
}

static void ps7_advance_logical(femu_server_t *srv, uint64_t ms) { ps7_advance_logical_ns(srv, ms * 1000000ULL); }

/* Push over the network (lib.rs `deliver_push_messages`, push.rs `deliver`) in both profiles: a publication reaches
 * the loopback endpoint as a POST with only Host, Content-Type, Content-Length and Connection (the client's bearer
 * token, which strict requires, goes nowhere); an acknowledging answer acknowledges, anything else nacks and holds the
 * subscription back 100 ms on the logical clock (strict refuses 203, the emulator takes any 2xx); the ack deadline
 * bounds the wait for an answer (not at 9 999 ms, at 10 000 ms); an answer is read up to 256 KiB in all (one byte
 * more fails); a refused connection fails; an endpoint the delivery rule refuses is never contacted; a subscription
 * deleted while its request is in flight is left alone. */
static FEMU_TEST_NOINLINE void test_ps_7_push_port(void) {
  for (int strict = 0; strict < 2; strict++) {
    g_ps7_now = 5000U;
    femu_product_port_set_clock(ps7_clock);
    femu_ps_settings_t settings;
    memset(&settings, 0, sizeof(settings));
    settings.strict = strict != 0;
    settings.local_bearer_token = strict != 0 ? "secret-token-ps7" : NULL;
    settings.seed = PS7_SEED;
    femu_server_t srv;
    ps7_port_start(&srv, &settings);
    femu_ps_pusher_t *pusher = femu_ps_port_pusher(&srv);
    CHECK(pusher != NULL);
    uint16_t push_port = 0U;
    int lfd = femu_tcp_listen_loopback(0U, &push_port);
    CHECK(lfd >= 0);
    int fd = ps7_connect(&srv);
    const char *auth = strict != 0 ? "Bearer secret-token-ps7" : NULL;
    char body[512];
    ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/topics/orders", auth, "{}");
    ps7_rest(&srv, fd, "GET", "/v1/projects/demo-app/topics/orders:getIamPolicy?alt=json", auth, "");
    ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/subscriptions/iac", auth,
             "{\"topic\":\"projects/demo-app/topics/orders\",\"deadLetterPolicy\":null,\"retryPolicy\":null,"
             "\"expirationPolicy\":null,\"filter\":null,\"labels\":null}");
    ps7_rest(&srv, fd, "PATCH", "/v1/projects/demo-app/subscriptions/iac?updateMask=labels,bigqueryConfig", auth,
             "{\"subscription\":{\"labels\":{\"env\":\"test\"}}}");
    ps7_rest(&srv, fd, "DELETE", "/v1/projects/demo-app/subscriptions/iac", auth, "");
    snprintf(body, sizeof(body),
             "{\"topic\":\"projects/demo-app/topics/orders\",\"pushConfig\":{\"pushEndpoint\":\"http://127.0.0.1:%u/hook"
             "\"}}",
             (unsigned)push_port);
    ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/subscriptions/push-sub", auth, body);
    femu_slice_t sub = femu_slice_from_cstr("projects/demo-app/subscriptions/push-sub");
    const char *publish = "{\"messages\":[{\"data\":\"eA==\",\"attributes\":{\"k\":\"v\"}}]}";

    /* Delivered and acknowledged; no credential reaches the endpoint. */
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", auth, publish);
    static char req[16384];
    size_t req_len = 0U;
    int conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0);
    char host[64];
    snprintf(host, sizeof(host), "Host: 127.0.0.1:%u\r\n", (unsigned)push_port);
    CHECK(strncmp(req, "POST /hook HTTP/1.1\r\n", 21U) == 0 && strstr(req, host) != NULL);
    CHECK(strstr(req, "Content-Type: application/json\r\n") != NULL && strstr(req, "Connection: close\r\n") != NULL);
    const char *head_end = strstr(req, "\r\n\r\n");
    CHECK(head_end != NULL);
    size_t lines = 0U;
    for (const char *p = req; p < head_end; p++) lines += (p[0] == '\r' && p[1] == '\n') ? 1U : 0U;
    CHECK(lines == 4U); /* the request line and exactly three more headers before the blank line */
    CHECK(strcasestr(req, "authorization") == NULL && strstr(req, "secret-token") == NULL);
    CHECK(strstr(req, "\"data\":\"eA==\"") != NULL && strstr(req, "\"attributes\":{\"k\":\"v\"}") != NULL);
    CHECK(strstr(req, "\"subscription\":\"projects/demo-app/subscriptions/push-sub\"}") != NULL);
    const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    ps7_push_answer(&srv, conn, ok, strlen(ok), false);
    CHECK(ps7_push_closed(&srv, conn));
    close(conn);
    int64_t resume = 0;
    uint32_t failures = 0U;
    CHECK(femu_ps_pusher_active(pusher) == 0U && !femu_ps_pusher_backoff(pusher, sub, &resume, &failures));
    g_ps7_now += 25U;
    CHECK(ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 50) < 0); /* acknowledged: not sent again */

    /* 203: strict nacks and backs off; the emulator acknowledges. */
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", auth,
             "{\"messages\":[{\"data\":\"eA==\"},{\"data\":\"eQ==\"}]}");
    conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0);
    const char *non_auth = "HTTP/1.1 203 Non-Authoritative Information\r\nContent-Length: 0\r\n\r\n";
    ps7_push_answer(&srv, conn, non_auth, strlen(non_auth), true);
    conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0 && strstr(req, "\"data\":\"eQ==\"") != NULL);
    ps7_push_answer(&srv, conn, ok, strlen(ok), true);
    femu_ps_reading_t now = {0, 0U, true};
    now.logical = PS7_CLOCK_SECONDS * 1000000000LL;
    if (strict != 0) {
      CHECK(femu_ps_pusher_backoff(pusher, sub, &resume, &failures) && failures == 1U);
      CHECK(resume == now.logical + 100000000LL);
      /* Held back while the logical clock stands still, however often it is looked at. */
      g_ps7_now += 25U;
      CHECK(ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 50) < 0);
      ps7_advance_logical_ns(&srv, 99999999U); /* one nanosecond short */
      g_ps7_now += 25U;
      CHECK(ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 50) < 0);
      ps7_advance_logical_ns(&srv, 1U);
      g_ps7_now += 25U;
      conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
      CHECK(conn >= 0 && strstr(req, "\"data\":\"eA==\"") != NULL);
      /* A second failure doubles the wait; a success clears it. */
      ps7_push_answer(&srv, conn, non_auth, strlen(non_auth), true);
      CHECK(femu_ps_pusher_backoff(pusher, sub, &resume, &failures) && failures == 2U);
      CHECK(resume == now.logical + 100000000LL + 200000000LL);
      ps7_advance_logical(&srv, 200U);
      g_ps7_now += 25U;
      conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
      CHECK(conn >= 0);
      ps7_push_answer(&srv, conn, ok, strlen(ok), true);
    }
    CHECK(!femu_ps_pusher_backoff(pusher, sub, &resume, &failures));
    g_ps7_now += 25U;
    CHECK(ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 50) < 0);

    /* The ack deadline (10 s) bounds the answer. */
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", auth, publish);
    conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0);
    g_ps7_now += 9999U;
    for (int i = 0; i < 20; i++) (void)femu_server_step(&srv, 1);
    CHECK(femu_ps_pusher_active(pusher) == 1U && !femu_ps_pusher_backoff(pusher, sub, &resume, &failures));
    g_ps7_now += 1U;
    CHECK(ps7_push_closed(&srv, conn));
    close(conn);
    CHECK(femu_ps_pusher_active(pusher) == 0U);
    CHECK(femu_ps_pusher_backoff(pusher, sub, &resume, &failures) && failures == 1U);
    ps7_advance_logical(&srv, 100U);
    g_ps7_now += 25U;
    conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0);
    ps7_push_answer(&srv, conn, ok, strlen(ok), true);
    CHECK(!femu_ps_pusher_backoff(pusher, sub, &resume, &failures));

    /* The answer's size: 256 KiB in all is read (closed-delimited), one byte more fails. */
    static char large[262145];
    const char *large_head = "HTTP/1.1 200 OK\r\n\r\n";
    memset(large, 'z', sizeof(large));
    memcpy(large, large_head, strlen(large_head));
    for (int over = 0; over < 2; over++) {
      ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", auth, publish);
      conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
      CHECK(conn >= 0);
      ps7_push_answer(&srv, conn, large, 262144U + (size_t)over, true);
      for (int i = 0; i < 50; i++) (void)femu_server_step(&srv, 1);
      CHECK(femu_ps_pusher_active(pusher) == 0U);
      CHECK(femu_ps_pusher_backoff(pusher, sub, &resume, &failures) == (over == 1));
      if (over == 1) {
        ps7_advance_logical(&srv, 100U);
        g_ps7_now += 25U;
        conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
        CHECK(conn >= 0);
        ps7_push_answer(&srv, conn, ok, strlen(ok), true);
      }
    }

    /* An update that stops pushing while a request is in flight keeps the incarnation: the answer still
     * acknowledges, and nothing is left to pull. */
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", auth, publish);
    conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0);
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/subscriptions/push-sub:modifyPushConfig", auth,
             "{\"pushConfig\":{}}");
    ps7_push_answer(&srv, conn, ok, strlen(ok), true);
    CHECK(femu_ps_pusher_active(pusher) == 0U && !femu_ps_pusher_backoff(pusher, sub, &resume, &failures));
    femu_ps_pull_result_t pulled;
    femu_ps_pull_result_init(&pulled);
    bool report = false;
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(femu_ps_service_pull(femu_ps_port_service(&srv), sub, 10U, false, ps7_reading(), &pulled, &report, &err));
    CHECK(pulled.received_count == 0U);
    femu_ps_pull_result_free(&pulled);
    femu_ps_error_reset(&err);
    char restore[160];
    snprintf(restore, sizeof(restore), "{\"pushConfig\":{\"pushEndpoint\":\"http://127.0.0.1:%u/hook\"}}",
             (unsigned)push_port);
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/subscriptions/push-sub:modifyPushConfig", auth, restore);

    /* A subscription deleted while its request is in flight: the request is dropped at once, nothing is recorded. */
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", auth, publish);
    conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0);
    ps7_rest(&srv, fd, "DELETE", "/v1/projects/demo-app/subscriptions/push-sub", auth, "");
    CHECK(ps7_push_closed(&srv, conn));
    close(conn);
    CHECK(femu_ps_pusher_active(pusher) == 0U && !femu_ps_pusher_backoff(pusher, sub, &resume, &failures));

    /* Different ordering keys share a batch. Only the refused key exhausts its five attempts. */
    ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/topics/dead", auth, "{}");
    ps7_rest(&srv, fd, "PUT", PS7_SUBS "dead-sub", auth, "{\"topic\":\"projects/demo-app/topics/dead\"}");
    char ordered[512];
    snprintf(ordered, sizeof(ordered),
             "{\"topic\":\"projects/demo-app/topics/orders\",\"enableMessageOrdering\":true,"
             "\"deadLetterPolicy\":{\"deadLetterTopic\":\"projects/demo-app/topics/dead\",\"maxDeliveryAttempts\":5},"
             "\"pushConfig\":{\"pushEndpoint\":\"http://127.0.0.1:%u/hook\"}}", (unsigned)push_port);
    ps7_rest(&srv, fd, "PUT", PS7_SUBS "ordered-sub", auth, ordered);
    for (int k = 0; k < 2; k++) {
      femu_ps_message_t item = {0};
      item.data = femu_slice_from_cstr(k == 0 ? "x" : "y");
      item.ordering_key = femu_slice_from_cstr(k == 0 ? "bad" : "good");
      CHECK(femu_ps_service_publish(femu_ps_port_service(&srv), femu_slice_from_cstr("projects/demo-app/topics/orders"),
                                    &item, 1U, ps7_reading(), NULL, &err));
    }
    const char *fail = "HTTP/1.1 500 Refused\r\nContent-Length: 0\r\n\r\n";
    for (int attempt = 0; attempt < 5; attempt++) {
      g_ps7_now += 25U;
      conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
      CHECK(conn >= 0 && strstr(req, "\"data\":\"eA==\"") != NULL);
      if (attempt == 0) {
        g_ps7_now += 10000U;
        ps7_advance_logical(&srv, 10000U);
        CHECK(ps7_push_closed(&srv, conn));
        close(conn);
      } else {
        ps7_push_answer(&srv, conn, fail, strlen(fail), true);
      }
      if (attempt == 0) {
        conn = ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 2000);
        CHECK(conn >= 0 && strstr(req, "\"data\":\"eQ==\"") != NULL);
        ps7_push_answer(&srv, conn, ok, strlen(ok), true);
      }
      ps7_advance_logical(&srv, 2000U);
    }
    g_ps7_now += 25U;
    CHECK(ps7_push_accept(&srv, lfd, req, sizeof(req), &req_len, 50) < 0);
    femu_ps_pull_result_init(&pulled);
    femu_ps_reading_t forwarded = ps7_reading();
    forwarded.logical = (int64_t)femu_vclock_sample(&srv.clock, (femu_i128_t){0}).lo;
    CHECK(femu_ps_service_pull(femu_ps_port_service(&srv), femu_slice_from_cstr("projects/demo-app/subscriptions/dead-sub"),
                               10U, false, forwarded, &pulled, &report, &err));
    CHECK(pulled.received_count == 1U);
    femu_ps_pull_result_free(&pulled);
    femu_ps_error_reset(&err);
    ps7_rest(&srv, fd, "DELETE", PS7_SUBS "ordered-sub", auth, "");

    /* A refused connection fails at once. */
    close(lfd);
    ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/subscriptions/push-sub", auth, body);
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", auth, publish);
    for (int i = 0; i < 200 && !femu_ps_pusher_backoff(pusher, sub, &resume, &failures); i++) {
      (void)femu_server_step(&srv, 1);
    }
    CHECK(femu_ps_pusher_backoff(pusher, sub, &resume, &failures) && failures == 1U);

    if (strict != 0) {
      /* Strict admits an https endpoint anywhere; the delivery rule never contacts it. */
      ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/subscriptions/remote-sub", auth,
               "{\"topic\":\"projects/demo-app/topics/orders\",\"pushConfig\":{\"pushEndpoint\":"
               "\"https://example.com/push\"}}");
      ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", auth, publish);
      for (int i = 0; i < 50; i++) (void)femu_server_step(&srv, 1);
      CHECK(femu_ps_pusher_active(pusher) == 0U);
      CHECK(!femu_ps_pusher_backoff(pusher, femu_slice_from_cstr("projects/demo-app/subscriptions/remote-sub"), &resume,
                                    &failures));
    }
    close(fd);
    femu_server_destroy(&srv);
    femu_product_port_set_clock(NULL);
  }
}

/* The delivery state of `name`, as an address (0 when there is no such subscription). */
static uintptr_t ps7_sub_state_address(femu_server_t *srv, const char *name) {
  femu_ps_sub_ref_t ref;
  if (!femu_ps_registry_sub_ref(femu_ps_port_service(srv)->reg, femu_slice_from_cstr(name), &ref)) return 0U;
  return (uintptr_t)(const void *)ref.state;
}

/* A subscription deleted and created again (under its own name or another) while a worker holds a batch of the old
 * one, with the allocator handing the new subscription the old one's delivery state address (ABA): the old worker
 * owns nothing any more (`is_current_push_generation` compares a generation that only grows), so its request is
 * dropped, the rest of its batch never reaches the new subscription's endpoint, and it acknowledges nothing there. */
static FEMU_TEST_NOINLINE void test_ps_7_push_recreate(void) {
  for (int variant = 0; variant < 2; variant++) {
    g_ps7_now = 5000U;
    femu_product_port_set_clock(ps7_clock);
    femu_ps_settings_t settings;
    memset(&settings, 0, sizeof(settings));
    settings.seed = PS7_SEED;
    femu_server_t srv;
    ps7_port_start(&srv, &settings);
    femu_ps_pusher_t *pusher = femu_ps_port_pusher(&srv);
    femu_ps_registry_t *reg = femu_ps_port_service(&srv)->reg;
    uint16_t port_a = 0U, port_b = 0U;
    int lfd_a = femu_tcp_listen_loopback(0U, &port_a);
    int lfd_b = femu_tcp_listen_loopback(0U, &port_b);
    CHECK(lfd_a >= 0 && lfd_b >= 0);
    int fd = ps7_connect(&srv);
    char body[256];
    ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/topics/orders", NULL, "{}");
    snprintf(body, sizeof(body),
             "{\"topic\":\"projects/demo-app/topics/orders\",\"pushConfig\":{\"pushEndpoint\":\"http://127.0.0.1:%u/a\"}}",
             (unsigned)port_a);
    ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/subscriptions/push-sub", NULL, body);
    /* One batch of two: "old-1" goes out first, "old-2" waits behind it in the worker. */
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", NULL,
             "{\"messages\":[{\"data\":\"b2xkLTE=\"},{\"data\":\"b2xkLTI=\"}]}");
    static char req[16384];
    size_t req_len = 0U;
    int conn = ps7_push_accept(&srv, lfd_a, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0 && strstr(req, "\"data\":\"b2xkLTE=\"") != NULL);
    CHECK(femu_ps_pusher_active(pusher) == 1U);

    /* Between two turns of the reactor: delete, then create again with the endpoint B; the new delivery state sits
     * where the old one did (the test hook makes the allocator hand the freed block back). */
    static const char *const kNames[2] = {"projects/demo-app/subscriptions/push-sub",
                                          "projects/demo-app/subscriptions/push-sub-2"};
    static char endpoint_b[64];
    snprintf(endpoint_b, sizeof(endpoint_b), "http://127.0.0.1:%u/b", (unsigned)port_b);
    uintptr_t old_state = ps7_sub_state_address(&srv, kNames[0]);
    CHECK(old_state != 0U);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    femu_ps_sub_debug_recycle(true);
    CHECK(femu_ps_registry_delete_subscription(reg, femu_slice_from_cstr(kNames[0]), &err));
    femu_ps_subscription_config_t c = ps3_config(kNames[variant], "projects/demo-app/topics/orders");
    c.push_endpoint = femu_slice_from_cstr(endpoint_b);
    CHECK(femu_ps_registry_create_subscription(reg, &c, &err));
    femu_ps_sub_debug_recycle(false);
    femu_ps_error_reset(&err);
    CHECK(ps7_sub_state_address(&srv, kNames[variant]) == old_state);

    /* The old request is dropped at once; nothing of the old batch reaches B. */
    bool closed = ps7_push_closed(&srv, conn);
    CHECK(closed);
    if (!closed) {
      const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
      ps7_push_answer(&srv, conn, ok, strlen(ok), true);
    } else {
      close(conn);
    }
    for (int i = 0; i < 50; i++) (void)femu_server_step(&srv, 1);
    CHECK(femu_ps_pusher_active(pusher) == 0U);
    g_ps7_now += 25U;
    int stray = ps7_push_accept(&srv, lfd_b, req, sizeof(req), &req_len, 50);
    CHECK(stray < 0);
    if (stray >= 0) close(stray);

    /* The new subscription delivers its own messages, from the start. */
    ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", NULL,
             "{\"messages\":[{\"data\":\"bmV3\"}]}");
    conn = ps7_push_accept(&srv, lfd_b, req, sizeof(req), &req_len, 2000);
    CHECK(conn >= 0 && strstr(req, "\"data\":\"bmV3\"") != NULL && strstr(req, "b2xk") == NULL);
    char want_sub[96];
    snprintf(want_sub, sizeof(want_sub), "\"subscription\":\"%s\"}", kNames[variant]);
    CHECK(strstr(req, want_sub) != NULL);
    if (conn >= 0) {
      const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
      ps7_push_answer(&srv, conn, ok, strlen(ok), true);
    }
    /* Acknowledged there, so nothing is left; and A heard nothing more. */
    femu_ps_pull_result_t pulled;
    femu_ps_pull_result_init(&pulled);
    bool report = false;
    femu_ps_error_init(&err);
    CHECK(femu_ps_service_pull(femu_ps_port_service(&srv), femu_slice_from_cstr(kNames[variant]), 10U, false,
                               ps7_reading(), &pulled, &report, &err));
    CHECK(pulled.received_count == 0U);
    femu_ps_pull_result_free(&pulled);
    femu_ps_error_reset(&err);
    g_ps7_now += 25U;
    CHECK(ps7_push_accept(&srv, lfd_a, req, sizeof(req), &req_len, 50) < 0);
    close(fd);
    close(lfd_a);
    close(lfd_b);
    femu_server_destroy(&srv);
    femu_product_port_set_clock(NULL);
  }
}

/* StreamingPull holds the subscription's name only, as the reference does (subscriber.rs:611, every step looks the
 * name up again), and each ack id is the broker's own, never given out twice: when the subscription is deleted and
 * created again under the same name (its delivery state at the same address), the stream goes on with the new one,
 * and acknowledging an ack id of the old one acknowledges nothing there. The generation grows with every creation,
 * keeps through an update and through a reset. */
static FEMU_TEST_NOINLINE void test_ps_7_stream_recreate(void) {
  femu_ps_service_t svc;
  ps7_service(&svc, false, NULL);
  ps7_stream_setup(&svc, false, 1U, 4U);
  femu_ps_stream_t *stream = ps7_stream_opened(&svc, 60, 1);
  char ids[4][256];
  uint32_t status = 0U;
  CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), ids, 4U, &status, NULL, NULL) == 1);
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(svc.reg, femu_slice_from_cstr(PS7_SUB), &ref));
  const void *old_state = (const void *)ref.state;
  uint64_t old_generation = ref.generation;
  CHECK(old_generation >= 1U);

  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_sub_debug_recycle(true);
  CHECK(femu_ps_registry_delete_subscription(svc.reg, femu_slice_from_cstr(PS7_SUB), &err));
  femu_ps_subscription_config_t c = ps3_config(PS7_SUB, "projects/demo-app/topics/orders");
  CHECK(femu_ps_registry_create_subscription(svc.reg, &c, &err));
  femu_ps_sub_debug_recycle(false);
  CHECK(femu_ps_registry_sub_ref(svc.reg, femu_slice_from_cstr(PS7_SUB), &ref));
  CHECK((const void *)ref.state == old_state && ref.generation == old_generation + 1U);
  femu_ps_message_t m;
  memset(&m, 0, sizeof(m));
  m.data = femu_slice_from_cstr("n");
  CHECK(femu_ps_service_publish(&svc, femu_slice_from_cstr("projects/demo-app/topics/orders"), &m, 1U, ps7_reading(),
                                NULL, &err));

  /* The old lease is nothing to the new subscription, so the credit of one is free for its message. */
  CHECK(ps7_stream_deliver(stream, 0U, ps7_reading(), ids + 1, 3U, &status, NULL, NULL) == 1);
  CHECK(strcmp(ids[0], ids[1]) != 0);
  /* Acknowledging the old id leaves the new lease alone: it lapses at 60 s and the message comes again. */
  uint8_t frame[512];
  size_t n = ps7_stream_frame(frame, ids[0], NULL, false, 0, 0);
  bool open = false;
  CHECK(ps7_stream_receive(stream, frame, n, ps7_reading(), &open, NULL, 0U) == 0U && open);
  CHECK(ps7_stream_deliver(stream, 0U, ps7_after(59999U), NULL, 0U, &status, NULL, NULL) == 0);
  CHECK(ps7_stream_deliver(stream, 0U, ps7_after(60000U), ids + 2, 2U, &status, NULL, NULL) == 1);
  CHECK(strcmp(ids[1], ids[2]) != 0);
  femu_ps_stream_free(stream);

  /* An update keeps the generation; a reset does not start it again. */
  CHECK(femu_ps_registry_update_ack_deadline(svc.reg, femu_slice_from_cstr(PS7_SUB), 20U, &err));
  CHECK(femu_ps_registry_sub_ref(svc.reg, femu_slice_from_cstr(PS7_SUB), &ref) && ref.generation == old_generation + 1U);
  femu_ps_registry_clear(svc.reg);
  femu_ps_topic_t topic;
  memset(&topic, 0, sizeof(topic));
  topic.name = femu_slice_from_cstr("projects/demo-app/topics/orders");
  topic.kms_key_name = femu_slice_from_cstr("");
  CHECK(femu_ps_registry_create_topic(svc.reg, &topic, &err));
  CHECK(femu_ps_registry_create_subscription(svc.reg, &c, &err));
  CHECK(femu_ps_registry_sub_ref(svc.reg, femu_slice_from_cstr(PS7_SUB), &ref) && ref.generation == old_generation + 2U);
  femu_ps_error_reset(&err);
  femu_ps_service_destroy(&svc);
}

static int ps7_push_worker_accept(femu_server_t *srv, int lfd, unsigned sub) {
  char req[1024];
  size_t len = 0U;
  int conn = ps7_push_accept(srv, lfd, req, sizeof(req), &len, 2000);
  CHECK(conn >= 0);
  const char *head = "POST / HTTP/1.1\r\n";
  CHECK(strncmp(req, head, strlen(head)) == 0);
  const char *cl = strstr(req, "\r\nContent-Length: ");
  const char *end = strstr(req, "\r\n\r\n");
  CHECK(cl != NULL && end != NULL && cl < end);
  const char *body = end + 4;
  CHECK(len - (size_t)(body - req) == strtoul(cl + strlen("\r\nContent-Length: "), NULL, 10));
  char want_sub[96];
  snprintf(want_sub, sizeof(want_sub), "\"subscription\":\"projects/demo-app/subscriptions/s-%03u\"}", sub);
  CHECK(strstr(body, "\"data\":\"eA==\"") != NULL && strstr(body, want_sub) != NULL);
  return conn;
}

/* At the reference's MAX_PUSH_WORKERS, a 257th eligible subscription waits for one of the 256 live requests to finish. */
static FEMU_TEST_NOINLINE void test_ps_7_push_workers(void) {
  enum { workers = 256 };
  g_ps7_now = 5000U;
  femu_product_port_set_clock(ps7_clock);
  femu_server_t srv;
  ps7_port_start(&srv, NULL);
  femu_ps_pusher_t *pusher = femu_ps_port_pusher(&srv);
  uint16_t push_port = 0U, waiting_port = 0U;
  int lfd = femu_tcp_listen_loopback(0U, &push_port);
  int waiting_lfd = femu_tcp_listen_loopback(0U, &waiting_port);
  CHECK(lfd >= 0 && waiting_lfd >= 0);
  int fd = ps7_connect(&srv);
  ps7_rest(&srv, fd, "PUT", "/v1/projects/demo-app/topics/orders", NULL, "{}");
  char body[128], path[128];
  for (unsigned i = 0; i <= workers; i++) {
    snprintf(path, sizeof(path), "/v1/projects/demo-app/subscriptions/s-%03u", i);
    ps7_rest(&srv, fd, "PUT", path, NULL, "{\"topic\":\"projects/demo-app/topics/orders\"}");
  }
  ps7_rest(&srv, fd, "POST", "/v1/projects/demo-app/topics/orders:publish", NULL, "{\"messages\":[{\"data\":\"eA==\"}]}");
  /* Enable push one subscription at a time so the listener never has to queue a burst of connections. */
  snprintf(body, sizeof(body), "{\"pushConfig\":{\"pushEndpoint\":\"http://127.0.0.1:%u/\"}}", (unsigned)push_port);
  int conns[workers];
  for (unsigned i = 0; i < workers; i++) {
    snprintf(path, sizeof(path), "/v1/projects/demo-app/subscriptions/s-%03u:modifyPushConfig", i);
    ps7_rest(&srv, fd, "POST", path, NULL, body);
    conns[i] = ps7_push_worker_accept(&srv, lfd, i);
    CHECK(femu_ps_pusher_active(pusher) == i + 1U);
  }

  /* The last subscription already has the publication. Its own listener observes only its requests. */
  snprintf(body, sizeof(body), "{\"pushConfig\":{\"pushEndpoint\":\"http://127.0.0.1:%u/\"}}", (unsigned)waiting_port);
  snprintf(path, sizeof(path), "/v1/projects/demo-app/subscriptions/s-%03u:modifyPushConfig", (unsigned)workers);
  ps7_rest(&srv, fd, "POST", path, NULL, body);
  /* Trigger four further scans within the original requests' 10-second deadline. */
  for (int round = 0; round < 4; round++) {
    g_ps7_now += 25U;
    (void)femu_server_step(&srv, 1);
    CHECK(accept(waiting_lfd, NULL, NULL) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    CHECK(femu_ps_pusher_active(pusher) == workers);
  }
  /* A live connection has no unread bytes after its complete request. */
  char byte;
  for (unsigned i = 0; i < workers; i++) {
    CHECK(recv(conns[i], &byte, 1U, MSG_PEEK) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
  }

  const char *ok = "HTTP/1.1 204 No Content\r\n\r\n";
  ps7_push_answer(&srv, conns[0], ok, strlen(ok), false);
  CHECK(ps7_push_closed(&srv, conns[0]));
  int last = ps7_push_worker_accept(&srv, waiting_lfd, workers);
  CHECK(femu_ps_pusher_active(pusher) == workers);
  close(last);
  for (unsigned i = 0; i < workers; i++) close(conns[i]);
  close(waiting_lfd);
  close(lfd);
  close(fd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

static bool ps7_schema_project(void *ctx, femu_slice_t project) {
  return femu_slice_eq(project, femu_slice_from_cstr(ctx ? ctx : "demo-app"));
}

#include "femu_ps_schema_rules.h"
static FEMU_TEST_NOINLINE void test_ps_schema(void) {
  CHECK(femu_ps_schema_details_fit(768) && !femu_ps_schema_details_fit(769));
  {
    for (unsigned i = 0; i < 300; i++)
      for (int b = 0; b < 2; b++) {
        CHECK(femu_ps_schema_reserved(i, 4, 8) == (i > 3 && i < 9));
        CHECK(femu_ps_schema_id_size(i, b) == (!b && i > 2 && i < 256));
        if (i < 256)
          CHECK(femu_ps_schema_id_byte(i, b) ==
                (i && strchr(b ? "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                               : "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~%+",
                             i)));
        for (unsigned j = 0; j < 8; j++)
          CHECK(femu_ps_schema_wire(i, j, b) == (i == j || (j == 2 && b)));
        CHECK(femu_ps_schema_zigzag(i) == ((i & 1) ? ~(int64_t)(i >> 1) : (int64_t)(i >> 1)));
      }
    CHECK(femu_ps_schema_local((const uint8_t *)".Item", 5) == 1);
    CHECK(femu_ps_schema_local((const uint8_t *)"Item", 4) == 0);
    CHECK(femu_ps_schema_local((const uint8_t *)"a.b.Item", 8) == 4);
    CHECK(femu_ps_schema_zigzag(UINT64_MAX) == INT64_MIN);
    int64_t v[] = {
        INT64_MIN,       INT32_MIN - 1LL, INT32_MIN,  INT32_MIN + 1LL,  -1,       0, 1, INT32_MAX - 1, INT32_MAX,
        INT32_MAX + 1LL, UINT32_MAX - 1,  UINT32_MAX, UINT32_MAX + 1LL, INT64_MAX};
    for (unsigned i = 0; i < sizeof(v) / sizeof(*v); i++) {
      CHECK(femu_ps_schema_int(v[i], 0, 0));
      CHECK(femu_ps_schema_int(v[i], 1, 0) == ((int32_t)v[i] == v[i]));
      CHECK(femu_ps_schema_int(v[i], 0, 1) == (v[i] >= 0));
      CHECK(femu_ps_schema_int(v[i], 1, 1) == ((uint32_t)v[i] == v[i]));
    }
  }
  femu_ps_service_t svc;
  ps7_service(&svc, false, NULL);
  femu_ps_rest_reply_t r;
  femu_ps_rest_reply_init(&r);
#define SC_CALL(method, path, payload, code)                                                                           \
  do {                                                                                                                 \
    ps7_call(&svc, method, femu_slice_from_cstr("/v1/projects/demo-app/" path), NULL, 0,                               \
             femu_slice_from_cstr(payload), &r);                                                                       \
    if (r.status != code)                                                                                              \
      fprintf(stderr, "%s %s: %u %.*s\n", method, path, (unsigned)r.status, (int)r.body.len, r.body.ptr);              \
    CHECK(r.status == code);                                                                                           \
  } while (0)
#define SC_HAS(str) (r.body.len && memmem(r.body.ptr, r.body.len, str, sizeof(str) - 1) != NULL)
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\""
          "syntax=\\\"proto3\\\";message M{reserved 4 to 8; int32 x=5;}"
          "\"},\"encoding\":\"JSON\",\"message\":\"e30=\"}", 400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\""
          "syntax=\\\"proto3\\\";message M{int32 old_name=1; reserved \\\"old_name\\\";}"
          "\"},\"encoding\":\"JSON\",\"message\":\"e30=\"}", 400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\""
          "syntax=\\\"proto3\\\";message M{reserved 4; int32 x=4;}"
          "\"},\"encoding\":\"JSON\",\"message\":\"e30=\"}", 400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\""
          "message M{optional int32 id=1 [deprecated=true,default=5,json_name=\\\"user\\\"];}"
          "\"},\"encoding\":\"JSON\",\"message\":\"eyJ1c2VyIjo3fQ==\"}", 200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\""
          "syntax=\\\"proto3\\\";message A{message Item{string x=1;}} message B{message Item{int32 x=1;} enum E{option allow_alias=true; ZERO=0; NIL=0;} A.Item a=1; Item b=2; E e=3;}"
          "\"},\"encoding\":\"JSON\",\"message\":\"eyJhIjp7IngiOiJ4In0sImIiOnsieCI6MX0sImUiOiJOSUwifQ==\"}", 200);
  SC_CALL("POST", "schemas?schemaId=UnionFixed",
          "{\"type\":\"AVRO\",\"definition\":\""
          "{\\\"type\\\":\\\"record\\\",\\\"namespace\\\":\\\"a.b\\\",\\\"name\\\":\\\"R\\\",\\\"fields\\\":[{\\\"name\\\":\\\"id\\\",\\\"type\\\":[\\\"null\\\",{\\\"type\\\":\\\"fixed\\\",\\\"name\\\":\\\"ID\\\",\\\"size\\\":2}],\\\"default\\\":5},{\\\"name\\\":\\\"other\\\",\\\"type\\\":\\\"a.b.ID\\\"}]}" "\"}", 200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"name\":\"projects/demo-app/schemas/UnionFixed\",\"encoding\":\"JSON\","
          "\"message\":\"eyJpZCI6eyJhLmIuSUQiOiJhYiJ9LCJvdGhlciI6ImNkIn0=\"}", 200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"name\":\"projects/demo-app/schemas/UnionFixed\",\"encoding\":\"JSON\","
          "\"message\":\"eyJpZCI6eyJJRCI6ImFiIn0sIm90aGVyIjoiY2QifQ==\"}", 200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"name\":\"projects/demo-app/schemas/UnionFixed\",\"encoding\":\"JSON\","
          "\"message\":\"eyJpZCI6eyJJRCI6ImEifSwib3RoZXIiOiJjZCJ9\"}", 400);
  SC_CALL("DELETE", "schemas/UnionFixed", "", 200);
  SC_CALL("POST", "schemas?schemaId=Fixed",
          "{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"fixed\\\",\\\"name\\\":\\\"a.b.ID\\\",\\\"size\\\":2}\"}", 200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"name\":\"projects/demo-app/schemas/Fixed\",\"encoding\":\"BINARY\",\"message\":\"YWI=\"}", 200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"name\":\"projects/demo-app/schemas/Fixed\",\"encoding\":\"BINARY\",\"message\":\"YQ==\"}", 400);
  SC_CALL("DELETE", "schemas/Fixed", "", 200);
  const char *invalid[] = {
      "enum E{reserved 4; X=4;}", "enum E{X=5; reserved 4 to 6;}", "enum E{reserved -2; X=-2;}",
      "enum E{reserved 0; X=0;}", "enum E{reserved -3 to 1; X=-1;}", "enum E{reserved 1 to max; X=2147483647;}",
      "enum E{reserved \\\"X\\\"; X=2;}", "enum E{reserved 4, \\\"old_name\\\"; X=2;}",
      "message M{reserved 4, \\\"old_name\\\";}", "message M{optional int32 x=1; optional int32 y=2 [json_name=\\\"x\\\"];}"};
  for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++) {
    char payload[512];
    snprintf(payload, sizeof payload, "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"%s message Payload {}\"}}", invalid[i]);
    SC_CALL("POST", "schemas:validate", payload, 400);
  }
  SC_CALL("POST", "schemas?schemaId=Floats",
          "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"message M{optional float x=1; optional double y=2; enum E{reserved -2147483648 to -1, 2 to max; X=0;}}\"}", 200);
  SC_CALL("PUT", "topics/Floats", "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Floats\",\"encoding\":\"JSON\"}}", 200);
  /* Both fields carry the same quoted NaN, Infinity, -Infinity or 1.25. */
  const char *numbers[] = {"eyJ4IjoiTmFOIiwieSI6Ik5hTiJ9", "eyJ4IjoiSW5maW5pdHkiLCJ5IjoiSW5maW5pdHkifQ==", "eyJ4IjoiLUluZmluaXR5IiwieSI6Ii1JbmZpbml0eSJ9", "eyJ4IjoiMS4yNSIsInkiOiIxLjI1In0="};
  for (size_t i = 0; i < sizeof numbers / sizeof *numbers; i++) {
    char payload[256];
    snprintf(payload, sizeof payload, "{\"name\":\"projects/demo-app/schemas/Floats\",\"encoding\":\"JSON\",\"message\":\"%s\"}", numbers[i]);
    SC_CALL("POST", "schemas:validateMessage", payload, 200);
    snprintf(payload, sizeof payload, "{\"messages\":[{\"data\":\"%s\"}]}", numbers[i]);
    SC_CALL("POST", "topics/Floats:publish", payload, 200);
  }
  SC_CALL("POST", "schemas:validateMessage",
          "{\"name\":\"projects/demo-app/schemas/Floats\",\"encoding\":\"JSON\",\"message\":\"eyJ4IjoiMS4yNXgifQ==\"}", 400);
  SC_CALL("DELETE", "topics/Floats", "", 200);
  SC_CALL("DELETE", "schemas/Floats", "", 200);
  /* Delete, clear, restore absent, restore replaced, restore unchanged. */
  for (int clear = 0; clear < 5; clear++) {
    femu_ps_scope_snapshot_t *saved = clear == 2 ? femu_ps_registry_capture_scope(svc.reg, ps7_schema_project, "proj-b", NULL) : NULL;
#define CROSS(method, path, body, expected) do { \
    ps7_call(&svc, method, ps2_s("/v1/projects/" path), NULL, 0, ps2_s(body), &r); \
    CHECK(r.status == expected); \
  } while (0)
    CROSS("POST", "proj-b/schemas?schemaId=Msg", "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"message M {}\"}", 200);
    if (clear >= 3) saved = femu_ps_registry_capture_scope(svc.reg, ps7_schema_project, "proj-b", NULL);
    if (clear == 3) {
      CROSS("DELETE", "proj-b/schemas/Msg", "", 200);
      CROSS("POST", "proj-b/schemas?schemaId=Msg", "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"message M {}\"}", 200);
    }
    CROSS("PUT", "proj-a/topics/cross", "{\"schemaSettings\":{\"schema\":\"projects/proj-b/schemas/Msg\",\"encoding\":\"JSON\"}}", 200);
    CROSS("POST", "proj-a/topics/cross:publish", "{\"messages\":[{\"data\":\"e30=\"}]}", 200);
    CROSS("POST", "proj-a/topics/cross:publish", "{\"messages\":[{\"data\":\"eA==\"}]}", 400);
    if (clear >= 2) {
      CHECK(saved);
      femu_ps_scope_restore_t *plan = femu_ps_registry_prepare_scope_restore(svc.reg, saved, ps7_schema_project, "proj-b", NULL);
      CHECK(plan);
      femu_ps_scope_restore_commit(plan);
      femu_ps_scope_snapshot_free(saved);
      if (clear == 2)
        CROSS("POST", "proj-b/schemas?schemaId=Msg", "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"message M {}\"}", 200);
      CROSS("GET", "proj-a/topics/cross", "", 200);
      CHECK(SC_HAS("_deleted-schema_") == (clear != 4));
      CROSS("POST", "proj-a/topics/cross:publish", "{\"messages\":[{\"data\":\"e30=\"}]}", (clear == 4 ? 200 : 404));
      CROSS("DELETE", "proj-b/schemas/Msg", "", 200);
    } else if (clear) femu_ps_registry_clear_project(svc.reg, ps2_s("proj-b"));
    else CROSS("DELETE", "proj-b/schemas/Msg", "", 200);
    CROSS("GET", "proj-a/topics/cross", "", 200);
    CHECK(SC_HAS("_deleted-schema_"));
    CROSS("POST", "proj-a/topics/cross:publish", "{\"messages\":[{\"data\":\"e30=\"}]}", 404);
    CROSS("DELETE", "proj-a/topics/cross", "", 200);
#undef CROSS
  }
  SC_CALL("POST", "schemas?schemaId=Avro", "{\"type\":\"AVRO\",\"definition\":\"bad\"}", 400);
  SC_CALL("POST", "schemas?schemaId=Avro",
          "{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"Person\\\",\\\"fields\\\":"
          "[{\\\"name\\\":\\\"age\\\",\\\"type\\\":\\\"int\\\"}]}\"}",
          200);
  CHECK(SC_HAS("revisionId"));
  SC_CALL("POST", "schemas?schemaId=Avro",
          "{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"Person\\\",\\\"fields\\\":"
          "[{\\\"name\\\":\\\"age\\\",\\\"type\\\":\\\"int\\\"}]}\"}",
          409);
  CHECK(SC_HAS("Resource already exists"));
  SC_CALL("GET", "schemas/Avro", "", 200);
  CHECK(SC_HAS("definition"));
  SC_CALL("GET", "schemas", "", 200);
  CHECK(!SC_HAS("definition"));
  SC_CALL("GET", "schemas/Avro?view=SCHEMA_VIEW_UNSPECIFIED", "", 200);
  CHECK(SC_HAS("definition"));
  SC_CALL("GET", "schemas/Avro?view=BASIC", "", 200);
  CHECK(!SC_HAS("definition"));
  SC_CALL("GET", "schemas/Avro?view=FULL", "", 200);
  CHECK(SC_HAS("definition"));
  SC_CALL("POST", "schemas?schemaId=Proto", "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"bad\"}", 400);
  SC_CALL(
      "POST", "schemas?schemaId=Proto",
      "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax = \\\"proto3\\\"; message Person { int32 age = 1; }\"}",
      200);
  CHECK(SC_HAS("revisionId"));
  SC_CALL(
      "POST", "schemas?schemaId=Proto",
      "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax = \\\"proto3\\\"; message Person { int32 age = 1; }\"}",
      409);
  CHECK(SC_HAS("Resource already exists"));
  SC_CALL("GET", "schemas/Proto", "", 200);
  CHECK(SC_HAS("definition"));
  SC_CALL("GET", "schemas", "", 200);
  CHECK(!SC_HAS("definition"));
  SC_CALL("GET", "schemas/Proto?view=FULL", "", 200);
  CHECK(SC_HAS("definition"));
  SC_CALL("GET", "schemas?pageSize=1&view=FULL", "", 200);
  CHECK(SC_HAS("nextPageToken") && SC_HAS("schemas/Avro") && !SC_HAS("schemas/Proto"));
  const char *token = memmem(r.body.ptr, r.body.len, "\"nextPageToken\":\"", 17);
  CHECK(token != NULL);
  token += 17;
  const char *end = memchr(token, '"', (size_t)(r.body.ptr + r.body.len - token));
  CHECK(end && end > token && end - token < 64);
  char target[128];
  snprintf(target, sizeof(target), "/v1/projects/demo-app/schemas?pageToken=%.*s", (int)(end - token), token);
  ps7_call(&svc, "GET", femu_slice_from_cstr(target), NULL, 0, femu_slice_from_cstr(""), &r);
  CHECK(r.status == 200 && SC_HAS("schemas/Proto") && !SC_HAS("schemas/Avro") && !SC_HAS("definition"));
  SC_CALL("POST", "schemas:validate",
          "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"Person\\\","
          "\\\"fields\\\":[{\\\"name\\\":\\\"age\\\",\\\"type\\\":\\\"int\\\"}]}\"}}",
          200);
  SC_CALL("POST", "schemas:validate", "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{}\"}}", 400);
  CHECK(SC_HAS("Empty string provided"));
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"Person\\\","
          "\\\"fields\\\":[{\\\"name\\\":\\\"age\\\",\\\"type\\\":\\\"int\\\"}]}\"},\"message\":\"e30=\",\"encoding\":"
          "\"JSON\"}",
          400);
  CHECK(SC_HAS("Field was not found in JSON object: age."));
  SC_CALL("POST", "schemas:validateMessage",
          "{\"name\":\"projects/demo-app/schemas/Avro\",\"message\":\"eyJhZ2UiOjN9\",\"encoding\":\"JSON\"}", 200);
  SC_CALL("PUT", "topics/missing",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/missing\",\"encoding\":\"JSON\"}}", 404);
  CHECK(SC_HAS("Resource not found (resource=projects/demo-app/schemas/missing)."));
  SC_CALL("PUT", "topics/AvroJSON",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Avro\",\"encoding\":\"JSON\"}}", 200);
  SC_CALL("GET", "topics/AvroJSON", "", 200);
  CHECK(SC_HAS("schemaSettings"));
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"eyJhZ2UiOjJ9\"}]}", 200);
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"e30=\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("PUT", "topics/ProtoJSON",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Proto\",\"encoding\":\"JSON\"}}", 200);
  SC_CALL("GET", "topics/ProtoJSON", "", 200);
  CHECK(SC_HAS("schemaSettings"));
  SC_CALL("POST", "topics/ProtoJSON:publish", "{\"messages\":[{\"data\":\"eyJhZ2UiOjJ9\"}]}", 200);
  SC_CALL("POST", "topics/ProtoJSON:publish", "{\"messages\":[{\"data\":\"e30=\"}]}", 200);
  SC_CALL("PUT", "topics/AvroBinary",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Avro\",\"encoding\":\"BINARY\"}}", 200);
  SC_CALL("GET", "topics/AvroBinary", "", 200);
  CHECK(SC_HAS("schemaSettings"));
  SC_CALL("POST", "topics/AvroBinary:publish", "{\"messages\":[{\"data\":\"gA==\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("PUT", "topics/ProtoBinary",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Proto\",\"encoding\":\"BINARY\"}}", 200);
  SC_CALL("GET", "topics/ProtoBinary", "", 200);
  CHECK(SC_HAS("schemaSettings"));
  SC_CALL("POST", "topics/ProtoBinary:publish", "{\"messages\":[{\"data\":\"gA==\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"YmFk\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"eyJhZ2UiOnRydWV9\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"eyJ1bmtub3duIjozfQ==\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("POST", "topics/AvroBinary:publish", "{\"messages\":[{\"data\":\"BA==\"}]}", 200);
  SC_CALL("POST", "topics/ProtoJSON:publish", "{\"messages\":[{\"data\":\"YmFk\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("POST", "topics/ProtoJSON:publish", "{\"messages\":[{\"data\":\"eyJhZ2UiOnRydWV9\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("POST", "topics/ProtoJSON:publish", "{\"messages\":[{\"data\":\"eyJ1bmtub3duIjozfQ==\"}]}", 400);
  CHECK(SC_HAS("Invalid data in message: Message failed schema validation."));
  SC_CALL("POST", "topics/ProtoBinary:publish", "{\"messages\":[{\"data\":\"CAI=\"}]}", 200);
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"eyJhZ2UiOjEsImV4dHJhIjoyfQ==\"}]}", 400);
  CHECK(SC_HAS("INVALID_JSON_AVRO_MESSAGE"));
  SC_CALL("POST", "schemas:validateMessage",
          "{\"name\":\"projects/demo-app/schemas/Proto\",\"encoding\":\"BINARY\",\"message\":\"CAEQAg==\"}", 400);
  CHECK(SC_HAS("INVALID_BINARY_PROTO_MESSAGE") && SC_HAS("UNKNOWN_FIELD") && SC_HAS("\"tag_position\":\"2\"") &&
        SC_HAS("\"position\":\"3\""));
  SC_CALL("POST", "schemas?schemaId=Complex",
          "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax=\\\"proto3\\\"; option java_package=\\\"x\\\"; "
          "message Address {int32 x=1;} message Person {reserved 4 to 8; oneof choice {Address a=1; uint32 b=2;} "
          "map<int32,bytes> m=3;}\"}",
          200);
  const struct {
    const char *json;
    unsigned status;
  } proto_cases[] = {{"{\"a\":{\"x\":\"1\"},\"m\":{\"1\":\"YQ==\"},\"b\":null}", 200},
                     {"{\"m\":{\"1\":\"!\"}}", 400},
                     {"{\"a\":{},\"b\":1}", 400},
                     {"{\"a\":{\"x\":\"2147483648\"}}", 400},
                     {"{\"m\":{\"bad\":\"YQ==\"}}", 400},
                     {"{\"b\":\"4294967295\"}", 200},
                     {"{\"b\":\"4294967296\"}", 400},
                     {"{\"a\":{\"x\":\"-2147483648\"}}", 200},
                     {"{\"a\":{\"x\":\"-2147483649\"}}", 400}};
  for (size_t i = 0; i < sizeof proto_cases / sizeof *proto_cases; i++) {
    char encoded[128], body[256];
    size_t len =
        femu_ps_base64_nopad((const uint8_t *)proto_cases[i].json, strlen(proto_cases[i].json), false, encoded);
    while (len % 4)
      encoded[len++] = '=';
    snprintf(body, sizeof body,
             "{\"name\":\"projects/demo-app/schemas/Complex\",\"encoding\":\"JSON\",\"message\":\"%.*s\"}", (int)len,
             encoded);
    SC_CALL("POST", "schemas:validateMessage", body, proto_cases[i].status);
  }
  SC_CALL("DELETE", "schemas/Complex", "", 200);
  SC_CALL("PUT", "subscriptions/atomic", "{\"topic\":\"projects/demo-app/topics/AvroJSON\"}", 200);
  SC_CALL("POST", "topics/AvroJSON:publish",
          "{\"messages\":[{\"data\":\"eyJhZ2UiOjJ9\"},{\"data\":\"e30=\"},{\"data\":\"eyJhZ2UiOjJ9\"}]}", 400);
  CHECK(SC_HAS("revisionInfo") && SC_HAS("Field was not found in JSON object: age."));
  SC_CALL("POST", "subscriptions/atomic:pull", "{\"maxMessages\":1,\"returnImmediately\":true}", 200);
  CHECK(!SC_HAS("ackId"));
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"eyJhZ2UiOjJ9\"}]}", 200);
  SC_CALL("POST", "subscriptions/atomic:pull", "{\"maxMessages\":1,\"returnImmediately\":true}", 200);
  CHECK(SC_HAS("\"googclient_schemaencoding\":\"JSON\"") && SC_HAS("\"googclient_schemaname\":\"projects/demo-app/schemas/Avro\"") &&
        SC_HAS("googclient_schemarevisionid"));
  femu_ps_scope_snapshot_t *snapshot = femu_ps_registry_capture_scope(svc.reg, ps7_schema_project, NULL, NULL);
  CHECK(snapshot);
  femu_ps_registry_clear_project(svc.reg, femu_slice_from_cstr("demo-app"));
  SC_CALL("GET", "schemas/Avro", "", 404);
  femu_ps_scope_restore_t *restore =
      femu_ps_registry_prepare_scope_restore(svc.reg, snapshot, ps7_schema_project, NULL, NULL);
  CHECK(restore);
  femu_ps_scope_restore_commit(restore);
  femu_ps_scope_snapshot_free(snapshot);
  SC_CALL("GET", "schemas/Avro", "", 200);
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"e30=\"}]}", 400);
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/absent\",\"encoding\":\"JSON\"}}", 404);
  SC_CALL("GET", "topics/AvroJSON", "", 200);
  CHECK(SC_HAS("schemas/Avro"));
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Proto\",\"encoding\":\"JSON\"}}", 200);
  CHECK(SC_HAS("schemas/Proto"));
  SC_CALL("PUT", "topics/forged", "{\"schemaSettings\":{\"schema\":\"_deleted-schema_\"}}", 400);
  SC_CALL("PUT", "topics/empty", "{\"schemaSettings\":{\"encoding\":\"JSON\"}}", 400);
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Proto\",\"lastRevisionId\":\"missing\"}}", 400);
  SC_CALL("PUT", "topics/wrong",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Proto\",\"firstRevisionId\":\"missing\"}}", 400);
  SC_CALL("GET", "schemas/Proto", "", 200);
  const char *rev = memmem(r.body.ptr, r.body.len, "\"revisionId\":\"", 14);
  CHECK(rev && r.body.ptr + r.body.len - rev >= 22);
  char patch[256];
  snprintf(patch, sizeof patch,
           "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/"
           "Proto\",\"encoding\":\"JSON\",\"firstRevisionId\":\"%.8s\",\"lastRevisionId\":\"%.8s\"}}",
           rev + 14, rev + 14);
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings.schema",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/Avro\"}}", 200);
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings.encoding", "{\"schemaSettings\":{\"encoding\":\"BINARY\"}}", 200);
  CHECK(SC_HAS("BINARY") && SC_HAS("schemas/Avro"));
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings.schema", patch, 200);
  CHECK(SC_HAS("BINARY") && SC_HAS("schemas/Proto") && !SC_HAS("firstRevisionId"));
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings.firstRevisionId", patch, 200);
  CHECK(SC_HAS("firstRevisionId") && !SC_HAS("lastRevisionId"));
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings.lastRevisionId", patch, 200);
  CHECK(SC_HAS("firstRevisionId") && SC_HAS("lastRevisionId") && SC_HAS("BINARY"));
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings.firstRevisionId", "{\"schemaSettings\":{\"firstRevisionId\":\"bogus\"}}", 400);
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings", patch, 200);
  SC_CALL("GET", "topics/AvroJSON", "", 200);
  CHECK(SC_HAS("firstRevisionId") && SC_HAS("lastRevisionId"));
  SC_CALL("POST", "topics/AvroJSON:publish", "{\"messages\":[{\"data\":\"e30=\"}]}", 200);
  SC_CALL("PATCH", "topics/AvroJSON?updateMask=schemaSettings", "{}", 200);
  CHECK(!SC_HAS("schemaSettings"));
  SC_CALL("DELETE", "schemas/Avro", "", 200);
  SC_CALL("GET", "topics/AvroBinary", "", 200);
  CHECK(SC_HAS("_deleted-schema_"));
  SC_CALL("POST", "topics/AvroBinary:publish", "{\"messages\":[{\"data\":\"BA==\"}]}", 404);
  CHECK(SC_HAS("The schema associated with the topic has been deleted."));
  SC_CALL("DELETE", "schemas/Avro", "", 404);
  SC_CALL("GET", "schemas/Avro", "", 404);
  SC_CALL("POST", "schemas?schemaId=Avro", "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"message Replacement {}\"}", 200);
  SC_CALL("POST", "topics/AvroBinary:publish", "{\"messages\":[{\"data\":\"BA==\"}]}", 404);
  SC_CALL("DELETE", "schemas/Avro", "", 200);
  SC_CALL("DELETE", "schemas/Proto", "", 200);
  SC_CALL("POST", "schemas?schemaId=Zulu", "{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"message Z {}\"}", 200);
  ps7_call(&svc, "GET", femu_slice_from_cstr(target), NULL, 0, femu_slice_from_cstr(""), &r);
  CHECK(r.status == 200 && SC_HAS("schemas/Zulu"));
  SC_CALL("DELETE", "schemas/Zulu", "", 200);
  SC_CALL("DELETE", "schemas/Proto", "", 404);
  SC_CALL("GET", "schemas/Proto", "", 404);
  uint8_t response[512];
  size_t length;
#define SC_RPC(method, bytes, status)                                                                                  \
  CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1." method, (const uint8_t *)bytes, sizeof(bytes) - 1, response,          \
                      sizeof response, &length) == status)
  SC_RPC("SchemaService/ValidateSchema",
         "\012\021projects/demo-app\022:\020\001\0326syntax=\042proto3\042; message Msg { string user_name = 1; }", 0);
  SC_RPC("SchemaService/CreateSchema",
         "\012\021projects/demo-app\022:\020\001\0326syntax=\042proto3\042; message Msg { string user_name = 1; "
         "}\032\004Grpc",
         0);
  CHECK(length && memmem(response, length, "user_name", 9));
  SC_CALL("GET", "schemas/Grpc", "", 200);
  SC_RPC("SchemaService/GetSchema", "\012\036projects/demo-app/schemas/Grpc", 0);
  CHECK(length && memmem(response, length, "user_name", 9));
  SC_RPC("SchemaService/ListSchemas", "\012\021projects/demo-app", 0);
  CHECK(length && !memmem(response, length, "user_name", 9));
  SC_RPC("SchemaService/ListSchemas", "\012\021projects/demo-app\020\002", 0);
  CHECK(length && memmem(response, length, "user_name", 9));
  SC_RPC("SchemaService/ValidateMessage",
         "\012\021projects/demo-app\022\036projects/demo-app/schemas/Grpc\042\002{}(\001", 0);
  SC_RPC("Publisher/CreateTopic",
         "\012\036projects/demo-app/topics/grpc2\062\042\012\036projects/demo-app/schemas/Grpc\020\001", 0);
  CHECK(memmem(response, length, "\062\042\012\036projects/demo-app/schemas/Grpc", 34));
  SC_RPC("Publisher/Publish", "\012\036projects/demo-app/topics/grpc2\022\022\012\020{\042userName\042:\042a\042}", 0);
  SC_RPC("Publisher/Publish", "\012\036projects/demo-app/topics/grpc2\022\004\012\002{}\022\013\012\011{\042bad\042:1}",
         3);
  SC_CALL("POST", "schemas?schemaId=BadJson", "{\"type\":\"AVRO\",\"definition\":\"\\\"int\\\"\"}", 200);
  SC_CALL("PATCH", "topics/grpc2?updateMask=schemaSettings.schema",
          "{\"schemaSettings\":{\"schema\":\"projects/demo-app/schemas/BadJson\"}}", 200);
  SC_CALL("GET", "schemas/Grpc", "", 200);
  rev = memmem(r.body.ptr, r.body.len, "\"revisionId\":\"", 14);
  CHECK(rev && r.body.ptr + r.body.len - rev >= 22);
  const char *paths[] = {"schema_settings.encoding", "schema_settings.schema",
                         "schema_settings.first_revision_id", "schema_settings.last_revision_id"};
  for (unsigned i = 0; i < 4; i++) {
    uint8_t request[160] = {10, 0};
    size_t n = 2;
    ps7_pb_bytes(request, &n, 10, "projects/demo-app/topics/grpc2");
    request[n++] = 50;
    size_t start = n++;
    if (!i) {
      request[n++] = 16;
      request[n++] = 2;
    } else if (i == 1) ps7_pb_bytes(request, &n, 10, "projects/demo-app/schemas/Grpc");
    else {
      request[n++] = i == 2 ? 26 : 34;
      request[n++] = 8;
      memcpy(request + n, rev + 14, 8);
      n += 8;
    }
    request[start] = (uint8_t)(n - start - 1);
    request[1] = (uint8_t)(n - 2);
    request[n++] = 18;
    request[n++] = (uint8_t)(strlen(paths[i]) + 2);
    ps7_pb_bytes(request, &n, 10, paths[i]);
    CHECK(ps7_grpc_call(&svc, "/google.pubsub.v1.Publisher/UpdateTopic", request, n, response,
                        sizeof response, &length) == 0);
    if (!i) CHECK(memmem(response, length, "schemas/BadJson\020\002", 17));
    else CHECK(memmem(response, length, "schemas/Grpc\020\002", 14));
    if (i >= 2) CHECK(memmem(response, length, rev + 14, 8));
    if (i == 3) CHECK(memmem(response, length, "\042\010", 2));
  }

  for (unsigned i = 0; i < 3; i++) {
    const char *wire[] = {"\012\021projects/demo-app\022\041projects/demo-app/schemas/BadJson\042\002{}(\001",
                          "\012\021projects/demo-app\022\036projects/demo-app/schemas/Grpc\042\002\020\001(\002",
                          "\012\036projects/demo-app/topics/grpc2\022\004\012\002\020\001"};
    femu_ps_grpc_reply_t reply;
    femu_ps_grpc_reply_init(&reply);
    CHECK(femu_ps_grpc_unary(&svc, ps2_s(i == 2 ? "/google.pubsub.v1.Publisher/Publish" :
                         "/google.pubsub.v1.SchemaService/ValidateMessage"), NULL, 0, false, ps2_s(wire[i]),
                         ps7_reading(), &reply));
    CHECK(reply.status == 3 && reply.details.len);
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 2048));
    femu_slice_t raw;
    CHECK(femu_ps_base64_std_decode(&arena, femu_slice_from_bytes((uint8_t *)reply.details.ptr, reply.details.len),
                                    &raw, &reply.message));
    CHECK(raw.len > 3 && raw.ptr[0] == 8 && raw.ptr[1] == 3 && raw.ptr[2] == 18);
    size_t at = 3;
    size_t bytes = ps7_varint(raw.ptr, raw.len, &at);
    CHECK(bytes == reply.message.len && at + bytes < raw.len && !memcmp(raw.ptr + at, reply.message.ptr, bytes));
    at += bytes;
    CHECK(raw.ptr[at++] == 26);
    bytes = ps7_varint(raw.ptr, raw.len, &at);
    CHECK(at + bytes == raw.len);
    const char *expected[] = {"type.googleapis.com/google.rpc.ErrorInfo", NULL,
                              i ? "INVALID_BINARY_PROTO_MESSAGE" : "INVALID_JSON_AVRO_MESSAGE", "pubsub.googleapis.com"};
    for (unsigned j = 0; j < 4; j++) {
      CHECK(at < raw.len && raw.ptr[at++] == (j % 2 ? 18 : 10));
      bytes = ps7_varint(raw.ptr, raw.len, &at);
      CHECK(at + bytes <= raw.len);
      if (j == 1) { CHECK(at + bytes == raw.len); continue; }
      CHECK(bytes == strlen(expected[j]) && !memcmp(raw.ptr + at, expected[j], bytes));
      at += bytes;
    }
    if (i) CHECK(memmem(raw.ptr + at, raw.len - at, "\012\012error_type\022\015UNKNOWN_FIELD", 27));
    if (i == 2) CHECK(memmem(raw.ptr + at, raw.len - at, "revisionInfo", 12));
    femu_arena_destroy(&arena);
    femu_ps_grpc_reply_free(&reply);
  }
  SC_CALL("DELETE", "schemas/BadJson", "", 200);
  SC_RPC("SchemaService/DeleteSchema", "\012\036projects/demo-app/schemas/Grpc", 0);
  SC_RPC("SchemaService/GetSchema", "\012\036projects/demo-app/schemas/Grpc", 5);
#undef SC_RPC
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax=\\\"proto3\\\";message M { enum E { A=0; "
          "B=1; } message N {optional string user_name=1;} repeated N users=1; E value=2; "
          "}\"},\"encoding\":\"JSON\",\"message\":"
          "\"eyJ1c2VycyI6IFt7InVzZXJOYW1lIjogImFiYyJ9LCB7InVzZXJfbmFtZSI6ICJkIn1dLCAidmFsdWUiOiAiQSJ9\"}",
          200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax=\\\"proto3\\\";message M { enum E { A=0; "
          "B=1; } message N {optional string user_name=1;} repeated N users=1; E value=2; "
          "}\"},\"encoding\":\"JSON\",\"message\":\"eyJ1c2VycyI6IFt7InVzZXJOYW1lIjogMn1dfQ==\"}",
          400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax=\\\"proto3\\\";message M { enum E { A=0; "
          "B=1; } message N {optional string user_name=1;} repeated N users=1; E value=2; "
          "}\"},\"encoding\":\"BINARY\",\"message\":\"CgMKAXg=\"}",
          200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax=\\\"proto3\\\";message M { enum E { A=0; "
          "B=1; } message N {optional string user_name=1;} repeated N users=1; E value=2; "
          "}\"},\"encoding\":\"BINARY\",\"message\":\"CgMKAng=\"}",
          400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax=\\\"proto3\\\";message M { enum E { A=0; "
          "B=1; } message N {optional string user_name=1;} repeated N users=1; E value=2; "
          "}\"},\"encoding\":\"BINARY\",\"message\":\"CAE=\"}",
          400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax=\\\"proto2\\\";message M {required int32 "
          "a=1; optional string b=2;}\"},\"encoding\":\"JSON\",\"message\":\"e30=\"}",
          400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"PROTOCOL_BUFFER\",\"definition\":\"syntax=\\\"proto2\\\";message M {required int32 "
          "a=1; optional string b=2;}\"},\"encoding\":\"JSON\",\"message\":\"eyJhIjogMX0=\"}",
          200);
  SC_CALL(
      "POST", "schemas:validateMessage",
      "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"R\\\","
      "\\\"fields\\\":[{\\\"name\\\":\\\"s\\\",\\\"type\\\":[\\\"null\\\",\\\"string\\\"]},{\\\"name\\\":\\\"a\\\","
      "\\\"type\\\":{\\\"type\\\":\\\"array\\\",\\\"items\\\":\\\"int\\\"}},{\\\"name\\\":\\\"m\\\",\\\"type\\\":{"
      "\\\"type\\\":\\\"map\\\",\\\"values\\\":\\\"boolean\\\"}},{\\\"name\\\":\\\"v\\\",\\\"type\\\":{\\\"type\\\":"
      "\\\"enum\\\",\\\"name\\\":\\\"E\\\",\\\"symbols\\\":[\\\"X\\\",\\\"Y\\\"]},\\\"default\\\":\\\"X\\\"}]}\"},"
      "\"encoding\":\"JSON\",\"message\":\"eyJzIjogbnVsbCwgImEiOiBbMSwgMl0sICJtIjogeyJhIjogdHJ1ZX19\"}",
      400);
  SC_CALL(
      "POST", "schemas:validateMessage",
      "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"R\\\","
      "\\\"fields\\\":[{\\\"name\\\":\\\"s\\\",\\\"type\\\":[\\\"null\\\",\\\"string\\\"]},{\\\"name\\\":\\\"a\\\","
      "\\\"type\\\":{\\\"type\\\":\\\"array\\\",\\\"items\\\":\\\"int\\\"}},{\\\"name\\\":\\\"m\\\",\\\"type\\\":{"
      "\\\"type\\\":\\\"map\\\",\\\"values\\\":\\\"boolean\\\"}},{\\\"name\\\":\\\"v\\\",\\\"type\\\":{\\\"type\\\":"
      "\\\"enum\\\",\\\"name\\\":\\\"E\\\",\\\"symbols\\\":[\\\"X\\\",\\\"Y\\\"]},\\\"default\\\":\\\"X\\\"}]}\"},"
      "\"encoding\":\"JSON\",\"message\":\"eyJzIjogIm9rIiwgImEiOiBbMV0sICJtIjoge30sICJ2IjogIloifQ==\"}",
      400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"R\\\","
          "\\\"fields\\\":[{\\\"name\\\":\\\"s\\\",\\\"type\\\":[\\\"null\\\",\\\"string\\\"]},{\\\"name\\\":\\\"a\\\","
          "\\\"type\\\":{\\\"type\\\":\\\"array\\\",\\\"items\\\":\\\"int\\\"}},{\\\"name\\\":\\\"m\\\",\\\"type\\\":{"
          "\\\"type\\\":\\\"map\\\",\\\"values\\\":\\\"boolean\\\"}},{\\\"name\\\":\\\"v\\\",\\\"type\\\":{"
          "\\\"type\\\":\\\"enum\\\",\\\"name\\\":\\\"E\\\",\\\"symbols\\\":[\\\"X\\\",\\\"Y\\\"]},\\\"default\\\":"
          "\\\"X\\\"}]}\"},\"encoding\":\"BINARY\",\"message\":\"AgJ4AgQAAAA=\"}",
          200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"R\\\","
          "\\\"fields\\\":[{\\\"name\\\":\\\"s\\\",\\\"type\\\":[\\\"null\\\",\\\"string\\\"]},{\\\"name\\\":\\\"a\\\","
          "\\\"type\\\":{\\\"type\\\":\\\"array\\\",\\\"items\\\":\\\"int\\\"}},{\\\"name\\\":\\\"m\\\",\\\"type\\\":{"
          "\\\"type\\\":\\\"map\\\",\\\"values\\\":\\\"boolean\\\"}},{\\\"name\\\":\\\"v\\\",\\\"type\\\":{"
          "\\\"type\\\":\\\"enum\\\",\\\"name\\\":\\\"E\\\",\\\"symbols\\\":[\\\"X\\\",\\\"Y\\\"]},\\\"default\\\":"
          "\\\"X\\\"}]}\"},\"encoding\":\"BINARY\",\"message\":\"AgR4\"}",
          400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"R\\\","
          "\\\"fields\\\":[{\\\"name\\\":\\\"s\\\",\\\"type\\\":[\\\"null\\\",\\\"string\\\"]},{\\\"name\\\":\\\"a\\\","
          "\\\"type\\\":{\\\"type\\\":\\\"array\\\",\\\"items\\\":\\\"int\\\"}},{\\\"name\\\":\\\"m\\\",\\\"type\\\":{"
          "\\\"type\\\":\\\"map\\\",\\\"values\\\":\\\"boolean\\\"}},{\\\"name\\\":\\\"v\\\",\\\"type\\\":{"
          "\\\"type\\\":\\\"enum\\\",\\\"name\\\":\\\"E\\\",\\\"symbols\\\":[\\\"X\\\",\\\"Y\\\"]},\\\"default\\\":"
          "\\\"X\\\"}]}\"},\"encoding\":\"BINARY\",\"message\":\"AAAAAAA=\"}",
          400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"Root\\\","
          "\\\"fields\\\":[{\\\"name\\\":\\\"nested\\\",\\\"type\\\":[\\\"null\\\",{\\\"type\\\":\\\"record\\\","
          "\\\"name\\\":\\\"Child\\\",\\\"fields\\\":[{\\\"name\\\":\\\"id\\\",\\\"type\\\":\\\"long\\\"}]}]}]}\"},"
          "\"encoding\":\"JSON\",\"message\":\"eyJuZXN0ZWQiOiB7IkNoaWxkIjogeyJpZCI6IDF9fX0=\"}",
          200);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"Root\\\","
          "\\\"fields\\\":[{\\\"name\\\":\\\"nested\\\",\\\"type\\\":[\\\"null\\\",{\\\"type\\\":\\\"record\\\","
          "\\\"name\\\":\\\"Child\\\",\\\"fields\\\":[{\\\"name\\\":\\\"id\\\",\\\"type\\\":\\\"long\\\"}]}]}]}\"},"
          "\"encoding\":\"JSON\",\"message\":\"eyJuZXN0ZWQiOiB7IkNoaWxkIjogeyJpZCI6ICJiYWQifX19\"}",
          400);
  SC_CALL("POST", "schemas:validateMessage",
          "{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"Example\\\","
          "\\\"fields\\\":[{\\\"name\\\":\\\"s\\\",\\\"type\\\":\\\"string\\\",\\\"default\\\":12}]}\"},\"encoding\":"
          "\"JSON\",\"message\":\"e30=\"}",
          400);
  SC_CALL("POST","schemas:validateMessage","{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"R\\\",\\\"fields\\\":[{\\\"name\\\":\\\"age\\\",\\\"type\\\":[\\\"null\\\",\\\"int\\\"]}]}\"},\"encoding\":\"JSON\",\"message\":\"eyJhZ2UiOiA1fQ==\"}",400);
  CHECK(SC_HAS("type number_unsigned does not match schema which expected object."));
  SC_CALL("POST","schemas:validateMessage","{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"R\\\",\\\"fields\\\":[{\\\"name\\\":\\\"age\\\",\\\"type\\\":[\\\"null\\\",\\\"int\\\"]}]}\"},\"encoding\":\"JSON\",\"message\":\"eyJhZ2UiOiB7ImludCI6IDV9fQ==\"}",200);
  SC_CALL("POST","schemas:validateMessage","{\"schema\":{\"type\":\"AVRO\",\"definition\":\"{\\\"type\\\":\\\"record\\\",\\\"name\\\":\\\"R\\\",\\\"fields\\\":[{\\\"name\\\":\\\"age\\\",\\\"type\\\":[\\\"null\\\",\\\"int\\\"]}]}\"},\"encoding\":\"JSON\",\"message\":\"eyJhZ2UiOiBudWxsfQ==\"}",200);
#undef SC_CALL
#undef SC_HAS
  femu_ps_rest_reply_free(&r);
  femu_ps_service_destroy(&svc);
}
