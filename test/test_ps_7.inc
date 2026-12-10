/* PS-7: Pub/Sub over the network: the REST surface and its authentication (native/pubsub/femu_ps_rest.c,
   femu_ps_rest_json.c, femu_ps_service.c; reference: crates/fireemu-adapter-pubsub/src/rest.rs, rest_json.rs,
   authentication.rs, admission.rs, lib.rs). test/test_main.c includes this file; each suite here is listed in
   FEMU_TEST_SUITES_PS_7 and in test/suites/126-ps-7.suite.

   test/data/pubsub/rest-oracle.json holds the reference's answers to fixed request sequences (recorded by
   tools/pubsub-rest-oracle/record.py on a frozen clock), replayed here byte for byte. */

#include "femu_product_registry.h"
#include "femu_ps_grpc.h"
#include "femu_ps_port.h"
#include "femu_ps_rest.h"
#include "femu_ps_rest_json.h"
#include "femu_ps_service.h"

#define FEMU_TEST_SUITES_PS_7(X)  \
  X(test_ps_7_rest_oracle)        \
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
  X(test_ps_7_admission)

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
      const femu_json_val_t *status = femu_json_object_get(c, femu_slice_from_cstr("status"));
      CHECK(status != NULL && status->kind == FEMU_JSON_INT64);
      femu_slice_t want = ps7_field(c, "answer");
      femu_slice_t type = ps7_field(c, "type");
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
  CHECK(total == 372U);
  femu_arena_destroy(&arena);
  free(text);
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
      bool handled = femu_ps_grpc_unary(&svc, ps7_field(c, "path"), authorization, auth->u.array_val.count, false,
                                        femu_slice_from_bytes(request, request_len), ps7_reading(), &reply);
      free(request);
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
      bool same = handled && code->u.int64_val == (int64_t)reply.status && strcmp(want_message, got_message) == 0 &&
                  (want == NULL ? reply.status != 0U
                                : reply.status == 0U && reply.response.len == want_len &&
                                      (want_len == 0U || memcmp(reply.response.ptr, want, want_len) == 0));
      if (!same) {
        failures++;
        femu_slice_t name = ps7_field(c, "name");
        fprintf(stderr, "ps7 grpc %.*s/%.*s: want %ld %s, got %u %s (%zu response bytes, want %zu)\n",
                (int)set_name.len, (const char *)set_name.ptr, (int)name.len, (const char *)name.ptr,
                (long)code->u.int64_val, want_message, reply.status, got_message, reply.response.len, want_len);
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
 * is sent at 10485760 bytes and refused one byte more, the whole call failing. */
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
  CHECK(ps7_big_pull(sizes, 2U, &len, message, sizeof(message)) == 11U);
  CHECK(len == 0U);
  CHECK(strcmp(message, "Error, encoded message length too large: found 10485761 bytes, the limit is: 10485760 bytes") ==
        0);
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
    PS7_DO("PUT", "/v1/projects/demo-a/topics/owned", "{}");
    CHECK(reply.status == 200U);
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
 * message arrives (polled every 25 ms), with the last empty answer after 20 s, and a client that leaves stops it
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

/* gRPC over the port: unary methods answer at once; Pull runs as a stream so a strict one waits (polled every 25 ms,
 * the last empty answer after 20 s, lib.rs `pull_unary`); authentication refuses before the request is read; a status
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
 * delivered by the poll 25 ms after the last one, not at 24 ms; two Pulls reaching their 20 s deadline on the same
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

  /* The poll cadence. */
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
  g_ps7_now += 24U;
  ps7_spin(&srv, fd, &rx);
  CHECK(!ps7_grpc_ended(&rx, 5U, &status, &count, NULL));
  g_ps7_now += 1U;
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
