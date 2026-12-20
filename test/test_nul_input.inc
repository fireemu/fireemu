/* A U+0000, or another control character, in a value from outside: the value is refused or kept whole, and never counts as
 * the name that ends at the NUL. Each case has the plain name beside it. */
#include <stdarg.h>

#include "femu_diagnostic.h"
#include "femu_firebase_json.h"
#include "femu_format.h"
#include "femu_functions.h"
#include "femu_remote_config.h"

static femu_slice_t ni_format(femu_arena_t *arena, bool visible, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  femu_slice_t out = femu_format(arena, visible, fmt, args);
  va_end(args);
  CHECK(out.ptr != NULL ? out.ptr[out.len] == 0U : out.len == 0U);
  return out;
}

static bool ni_is(femu_slice_t got, const char *want, size_t len) {
  return got.ptr != NULL && got.len == len && memcmp(got.ptr, want, len) == 0;
}
#define NI_IS(got, text) ni_is(got, text, sizeof(text) - 1U)

static FEMU_TEST_NOINLINE void test_nul_format(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  /* `v\0x` is not `v`, in a key and in a message. */
  CHECK(NI_IS(ni_format(&arena, false, "obj/%.*s/", 1, "v\0x"), "obj/v/"));
  CHECK(NI_IS(ni_format(&arena, false, "obj/%.*s/", 3, "v\0x"), "obj/v\0x/"));
  CHECK(NI_IS(ni_format(&arena, true, "obj/%.*s/", 3, "v\0x"), "obj/v\\0x/"));
  CHECK(NI_IS(ni_format(&arena, true, "%.*s", 2, "\0\0"), "\\0\\0"));
  CHECK(NI_IS(ni_format(&arena, false, "%.*s|%.*s", 0, "a", 0, (const char *)NULL), "|"));
  /* Every directive, against the C library. */
  char want[512];
  int n = snprintf(want, sizeof(want), "%%%s %d %u %zu %ld %lu %lld %llu %.*s.", "s", -7, 4000000000U, (size_t)-1, -8L,
                   9UL, -9223372036854775807LL, 18446744073709551615ULL, 2, "abc");
  CHECK(ni_is(ni_format(&arena, true, "%%%s %d %u %zu %ld %lu %lld %llu %.*s.", "s", -7, 4000000000U, (size_t)-1, -8L, 9UL,
                        -9223372036854775807LL, 18446744073709551615ULL, 2, "abc"),
              want, (size_t)n));
  /* A directive it does not know is refused, also after one it knows: the C library would cut a `%.*s` at a NUL. */
  CHECK(ni_format(&arena, false, "%s %04x %.*s", "a", 255, 1, "bc").ptr == NULL);
  CHECK(ni_format(&arena, true, "%d %5d", 1, 2).ptr == NULL);
  CHECK(ni_format(&arena, true, "100%%%").ptr == NULL);
  CHECK(strcmp(femu_visible_text(&arena, femu_slice_from_bytes((const uint8_t *)"a\0b\0", 4U)), "a\\0b\\0") == 0);
  CHECK(strcmp(femu_visible_text(&arena, femu_slice_from_bytes((const uint8_t *)"ab", 2U)), "ab") == 0);
  CHECK(strcmp(femu_visible_text(&arena, femu_slice_from_bytes(NULL, 0U)), "") == 0);
  femu_arena_destroy(&arena);
}

static void ni_manifest(const char *fields, const char *trigger, const char *refusal) {
  char doc[1024], error[256] = "";
  snprintf(doc, sizeof(doc), "{\"functions\":[{%s,\"trigger\":{%s}}]}", fields, trigger);
  femu_fn_registry_t reg;
  femu_fn_registry_init(&reg);
  bool ok = femu_fn_registry_load_manifest_json(&reg, doc, strlen(doc), "demo.appspot.com", 0, error, sizeof(error));
  if (ok != (refusal == NULL) || (refusal != NULL && strstr(error, refusal) == NULL)) {
    fprintf(stderr, "manifest %s: got %d \"%s\"\n", doc, ok, error);
  }
  CHECK(ok == (refusal == NULL));
  CHECK(refusal == NULL || strstr(error, refusal) != NULL);
  femu_fn_registry_destroy(&reg);
}

#define NI_PUBSUB "\"type\":\"pubsub\",\"topic\":\"t\""
#define NI_FS "\"type\":\"firestore\",\"eventType\":\"google.cloud.firestore.document.v1.written\""

static FEMU_TEST_NOINLINE void test_nul_functions_manifest(void) {
  ni_manifest("\"name\":\"a-B_9\"", NI_PUBSUB, NULL);
  static const char *const k_names[] = {"a\\u0000b", "", "a b", "a\\nb", "a/b", "a.b", "\\u00e9"};
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    char fields[64];
    snprintf(fields, sizeof(fields), "\"name\":\"%s\"", k_names[i]);
    ni_manifest(fields, NI_PUBSUB, "invalid function name");
  }
  ni_manifest("\"name\":\"f\",\"entryPoint\":\"g.f\\u0000x\"", NI_PUBSUB, "entryPoint contains a NUL");
  ni_manifest("\"name\":\"f\",\"region\":\"us-central1\\u0000x\"", NI_PUBSUB, "region contains a NUL");
  ni_manifest("\"name\":\"f\"", "\"type\":\"pubsub\\u0000x\",\"topic\":\"t\"", "type contains a NUL");
  ni_manifest("\"name\":\"f\"", "\"type\":\"pubsub\",\"topic\":\"t\\u0000x\"", "topic contains a NUL");
  ni_manifest("\"name\":\"f\"", NI_FS ",\"document\":\"a/{b}\"", NULL);
  ni_manifest("\"name\":\"f\"", NI_FS ",\"document\":\"a/b\\u0000x\"", "document contains a NUL");
  ni_manifest("\"name\":\"f\"", NI_FS ",\"document\":\"a/{b}\",\"database\":\"(default)\\u0000x\"", "database contains a NUL");
  ni_manifest("\"name\":\"f\"", NI_FS ",\"document\":\"a/{b}\",\"namespace\":\"n\\u0000x\"", "namespace contains a NUL");
  ni_manifest("\"name\":\"f\"",
              "\"type\":\"firestore\",\"eventType\":\"google.cloud.firestore.document.v1.written\\u0000x\",\"document\":\"a/{b}\"",
              "eventType contains a NUL");
  ni_manifest("\"name\":\"f\"",
              "\"type\":\"storage\",\"eventType\":\"google.cloud.storage.object.v1.finalized\",\"bucket\":\"b\\u0000x\"",
              "bucket contains a NUL");
  ni_manifest("\"name\":\"f\"", "\"type\":\"schedule\",\"schedule\":\"every 5 minutes\\u0000x\"", "schedule contains a NUL");
  ni_manifest("\"name\":\"f\"", "\"type\":\"schedule\",\"schedule\":\"every 5 minutes\",\"timeZone\":\"UTC\\u0000x\"",
              "timeZone contains a NUL");
  ni_manifest("\"name\":\"f\"",
              "\"type\":\"eventarc\",\"eventType\":\"google.firebase.firebasealerts.alerts.v1.published\",\"channel\":\"google\","
              "\"filters\":{\"alerttype\":\"a\\u0000x\"}",
              "invalid Firebase alert trigger");
  /* A text its buffer cannot hold is refused too: two databases of 64 bytes with one beginning are not one. */
  char database[65], trigger[512];
  memset(database, 'd', sizeof(database) - 1U);
  database[64] = '\0';
  snprintf(trigger, sizeof(trigger), NI_FS ",\"document\":\"a/{b}\",\"database\":\"%s\"", database);
  ni_manifest("\"name\":\"f\"", trigger, "database is longer than 63 bytes");
  snprintf(trigger, sizeof(trigger), NI_FS ",\"document\":\"a/{b}\",\"database\":\"%s\"", database + 1);
  ni_manifest("\"name\":\"f\"", trigger, NULL);
}

static FEMU_TEST_NOINLINE void test_nul_auth(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4U * 1024U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  al_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = &svc;
  c.arena = &arena;
  c.now = femu_i128_from_sec_nanos(1700004000LL, 0U);
  static const char *const k_phones[] = {"+15555550100\\nFORGED", "+15555550100\\u0000x", "+1 555 555 0100", "abc", "+123",
                                         "+1234567890123456"};
  CHECK(al_req(&c, false, "POST", "/v1/accounts:sendVerificationCode", "{\"phoneNumber\":\"+15555550100\"}") == 200U);
  for (size_t i = 0U; i < sizeof(k_phones) / sizeof(k_phones[0]); i++) {
    CHECK(al_req(&c, false, "POST", "/v1/accounts:sendVerificationCode", mf_fmt("{\"phoneNumber\":\"%s\"}", k_phones[i])) == 400U);
    CHECK(al_has(&c, "\"INVALID_PHONE_NUMBER\""));
  }
  static const char kSend[] = "/v1/accounts:sendOobCode";
  CHECK(al_req(&c, false, "POST", kSend, "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"z@example.com\",\"continueUrl\":\"http://localhost/\"}") == 200U);
  static const char *const k_emails[] = {"z@example.com\\nFORGED", "z@example.com\\u0000x", "z\\u007f@example.com"};
  for (size_t i = 0U; i < sizeof(k_emails) / sizeof(k_emails[0]); i++) {
    CHECK(al_req(&c, false, "POST", kSend,
                 mf_fmt("{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"%s\",\"continueUrl\":\"http://localhost/\"}", k_emails[i])) == 400U);
    CHECK(al_has(&c, "\"INVALID_EMAIL\""));
  }
  CHECK(al_req(&c, true, "POST", "/v1/projects/demo-p1/accounts", "{\"localId\":\"u1\",\"email\":\"u1@example.com\"}") == 200U);
  CHECK(al_req(&c, true, "POST", kSend, "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"email\":\"u1@example.com\",\"newEmail\":\"n@example.com\\nFORGED\"}") == 400U);
  CHECK(al_req(&c, true, "POST", "/v1/projects/demo-p1/accounts:update", "{\"localId\":\"u1\",\"photoUrl\":\"http://x/a\"}") == 200U);
  CHECK(al_req(&c, true, "POST", "/v1/projects/demo-p1/accounts:update", "{\"localId\":\"u1\",\"photoUrl\":\"http://x/a\\u0000b\"}") == 400U);
  CHECK(al_has(&c, "photoUrl must not contain control characters"));
  CHECK(al_req(&c, true, "POST", "/v1/projects/demo-p1/accounts:lookup", "{\"localId\":[\"u1\"]}") == 200U);
  CHECK(al_has(&c, "\"http://x/a\""));
  /* A bool sent as text: `true\0` is no spelling of it. */
  static const char kConfig[] = "/v2/projects/p1/config";
  CHECK(al_req(&c, true, "PATCH", kConfig, "{\"signIn\":{\"email\":{\"enabled\":\"True\"}}}") == 200U);
  CHECK(al_req(&c, true, "PATCH", kConfig, "{\"signIn\":{\"email\":{\"enabled\":\"true\\u0000\"}}}") == 400U);
  CHECK(al_req(&c, true, "PATCH", kConfig, "{\"signIn\":{\"email\":{\"enabled\":\"\\u0000\"}}}") == 400U);
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_nul_storage_names(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/bucket1/o", "uploadType=media&name=f", "Bearer owner", "text/plain", "x") == 200U);
  static const char *const k_roots[] = {"/storage/v1/b/bucket1/o/f", "/v0/b/bucket1/o/f", "/download/storage/v1/b/bucket1/o/f"};
  for (size_t i = 0U; i < sizeof(k_roots) / sizeof(k_roots[0]); i++) {
    char path[128];
    CHECK(sp_text(&w, "GET", k_roots[i], "", "Bearer owner", NULL, "") == 200U);
    static const char *const k_tails[] = {"%00", "%00x", "%0D", "%0Dx"};
    for (size_t k = 0U; k < sizeof(k_tails) / sizeof(k_tails[0]); k++) {
      snprintf(path, sizeof(path), "%s%s", k_roots[i], k_tails[k]);
      CHECK(sp_text(&w, "GET", path, "", "Bearer owner", NULL, "") == 400U);
      CHECK(sp_body_has(&w, "invalid object name: name contains a control character"));
      if (i < 2U) CHECK(sp_text(&w, "DELETE", path, "", "Bearer owner", NULL, "") == 400U);
    }
    /* Another control character is part of a name: there is no such object. */
    snprintf(path, sizeof(path), "%s%%01", k_roots[i]);
    CHECK(sp_text(&w, "GET", path, "", "Bearer owner", NULL, "") == 404U);
    /* Production answers a read of a name with a line feed as not found. */
    snprintf(path, sizeof(path), "%s%%0A", k_roots[i]);
    CHECK(sp_text(&w, "GET", path, "", "Bearer owner", NULL, "") == 404U);
  }
  /* A line feed or a length that reads as not found does not hide another fault: the bucket is judged, then the NUL. */
  char long_name[1100];
  memset(long_name, 'a', 1030U);
  long_name[1030] = '\0';
  static const char *const k_bucket_roots[] = {"/storage/v1/b/bucket1%00x/o/f", "/download/storage/v1/b/bucket1%00x/o/f",
                                               "/v0/b/bucket1%00x/o/f"};
  static const char *const k_object_roots[] = {"/storage/v1/b/bucket1/o/f", "/download/storage/v1/b/bucket1/o/f",
                                               "/v0/b/bucket1/o/f"};
  for (size_t i = 0U; i < 3U; i++) {
    const char *const tails[] = {"", "%0A", long_name};
    for (size_t k = 0U; k < 3U; k++) {
      char path[1200];
      snprintf(path, sizeof(path), "%s%s", k_bucket_roots[i], tails[k]);
      CHECK(sp_text(&w, "GET", path, "", "Bearer owner", NULL, "") == 400U);
      CHECK(sp_body_has(&w, "invalid bucket name"));
      snprintf(path, sizeof(path), "%s%%00%s", k_object_roots[i], tails[k]);
      CHECK(sp_text(&w, "GET", path, "", "Bearer owner", NULL, "") == 400U);
      snprintf(path, sizeof(path), "%s%%0D%s", k_object_roots[i], tails[k]);
      CHECK(sp_text(&w, "GET", path, "", "Bearer owner", NULL, "") == 400U);
    }
  }
  CHECK(sp_text(&w, "GET", k_roots[0], "", "Bearer owner", NULL, "") == 200U);
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_nul_firestore_texts(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  femu_slice_t rb;
  /* The ids become names of exported objects: `items\0z` and `items` were one file. */
  static const char *const k_bodies[] = {
      "{\"outputUriPrefix\":\"gs://p1.appspot.com/e\",\"collectionIds\":[\"items\\u0000z\"]}",
      "{\"outputUriPrefix\":\"gs://p1.appspot.com/e\",\"namespaceIds\":[\"n\\u0000z\"]}",
      "{\"outputUriPrefix\":\"gs://p1.appspot.com/e\\u0000z\",\"collectionIds\":[\"items\"]}"};
  for (size_t i = 0U; i < sizeof(k_bodies) / sizeof(k_bodies[0]); i++) {
    CHECK(sf2_admin(&c, "POST", SF2_DBS "/(default):exportDocuments", NULL, "owner", k_bodies[i], &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT",
                       "output_uri_prefix, collection_ids and namespace_ids must not contain control characters"));
  }
  /* A message keeps what follows the NUL. */
  CHECK(sf2_admin(&c, "POST", SF2_DBS "/(default)/collectionGroups/g/indexes", NULL, "owner",
                  "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"`a\\u0000b\",\"order\":\"ASCENDING\"}]}", &rb) == 400U);
  CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Invalid field path: `a\\0b"));
  CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/(default)/collectionGroups/g/fields/f", "updateMask=ttlConfig", "owner",
                  "{\"ttlConfig\":{\"k\\u0000x\":1}}", &rb) == 400U);
  CHECK(strstr((const char *)rb.ptr, "k\\\\0x") != NULL);
  sf_close(&c);
}

/* A NUL is refused wherever a setting has text: the Pub/Sub token `secret\0tail` let in
 * `Bearer secret`. A setting with one value refuses any other. */
static FEMU_TEST_NOINLINE void test_nul_config_constants(void) {
  static const struct { const char *config, *error; } k_rows[] = {
      {"{\"schemaVersion\":1,\"firestore\":{\"pipeline\":{\"unknownStagePolicy\":\"reject\",\"writeStagePolicy\":\"reject-unimplemented\"}},"
       "\"storage\":{\"mode\":\"native\",\"objectNameNormalization\":\"preserve\"}}", NULL},
      {"{\"schemaVersion\":1,\"firestore\":{\"pipeline\":{\"unknownStagePolicy\":\"reject\\u0000x\"}}}",
       "firestore.pipeline.unknownStagePolicy must be one of \"reject\""},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":\"secret\"}}}", NULL},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":\"secret\\u0000tail\"}}}",
       "pubsub.authentication.localBearerToken must not contain U+0000"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":\"\\u0000abc\"}}}",
       "pubsub.authentication.localBearerToken must not contain U+0000"},
      {"{\"schemaVersion\":1,\"daemon\":{\"firestorePort\":8080.0}}",
       "daemon.firestorePort must be an integer, found 8080.0 (write 8080)"},
      {"{\"schemaVersion\":1,\"firestore\":{\"rules\":\"r\\u0000x\"}}", "firestore.rules must not contain U+0000"},
      {"{\"schemaVersion\":1,\"functions\":{\"source\":\"f\\u0000\"}}", "functions.source must be a path without control characters"},
      {"{\"schemaVersion\":1,\"firestore\":{\"pipeline\":{\"writeStagePolicy\":\"allow\"}}}",
       "firestore.pipeline.writeStagePolicy must be one of \"reject-unimplemented\""},
      {"{\"schemaVersion\":1,\"storage\":{\"mode\":\"native\\u0000\"}}", "storage.mode must be one of \"native\""},
      {"{\"schemaVersion\":1,\"storage\":{\"mode\":\"other\"}}", "storage.mode must be one of \"native\""},
      {"{\"schemaVersion\":1,\"storage\":{\"mode\":3}}", "storage.mode must be a string (one of \"native\"), found an integer"},
      {"{\"schemaVersion\":1,\"storage\":{\"objectNameNormalization\":\"preserve\\nx\"}}",
       "storage.objectNameNormalization must be one of \"preserve\""},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    femu_config_t cfg;
    char error[256] = "";
    bool ok = femu_config_parse(femu_slice_from_cstr(k_rows[i].config), false, "t.json", &cfg, NULL, NULL, error, sizeof(error));
    CHECK(ok == (k_rows[i].error == NULL));
    if (ok) femu_config_destroy(&cfg);
    else if (strcmp(error, k_rows[i].error) != 0) fprintf(stderr, "%s: got \"%s\"\n", k_rows[i].config, error);
    CHECK(ok || strcmp(error, k_rows[i].error) == 0);
  }
  /* A path longer than the buffer is cut, never overrun; the depth limit of the parser bounds the walk. */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_json_val_t root;
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"a\":[1,{\"bcd\":\"x\\u0000\"}],\"e\":\"ok\"}"), &arena, &root) == FEMU_JSON_OK);
  char path[16];
  CHECK(femu_config_nul_at(&root, path, sizeof(path), 0U) && strcmp(path, "a[1].bcd") == 0);
  memset(path, '#', sizeof(path));
  CHECK(femu_config_nul_at(&root, path, 6U, 0U) && strcmp(path, "a[1].") == 0 && path[6] == '#');
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"a\":[1,{\"bcd\":\"x\"}],\"e\":\"\"}"), &arena, &root) == FEMU_JSON_OK);
  CHECK(!femu_config_nul_at(&root, path, sizeof(path), 0U));
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"a\":{\"k\\u0000x\":1}}"), &arena, &root) == FEMU_JSON_OK);
  CHECK(femu_config_nul_at(&root, path, sizeof(path), 0U) && strcmp(path, "a.k\\0x") == 0);
  femu_json_val_t rows;
  char why[128];
  CHECK(femu_config_file_text_indexes(femu_slice_from_cstr("{\"indexes\":[{\"collectionGroup\":\"g\\u0000x\"}]}"), femu_slice_from_cstr("p"),
                                      "(default)", true, &arena, &rows, why) != NULL);
  const femu_json_val_t *list;
  CHECK(femu_config_text_indexes(femu_slice_from_cstr("{\"schemaVersion\":1,\"indexes\":[{\"k\\u0000\":1}]}"), &arena, &list) != NULL);
  femu_arena_destroy(&arena);
}

/* `UTC\0x` was accepted as UTC, and the refusals lost what follows a NUL. */
static FEMU_TEST_NOINLINE void test_nul_remote_config(void) {
  femu_server_t *srv = calloc(1U, sizeof(*srv));
  CHECK(srv != NULL && femu_arena_init(&srv->scratch_arena, 4096U));
  strcpy(srv->project_id, "p");
  femu_vclock_init_frozen(&srv->clock, femu_i128_zero(), true);
  srv->services.profile.kind = FEMU_PROFILE_STRICT;
  static const struct { const char *template, *error; } k_rows[] = {
      {"{\"conditions\":[{\"name\":\"c\",\"expression\":\"dateTime < dateTime('2026-01-01T00:00:00', 'UTC')\"}]}", NULL},
      {"{\"conditions\":[{\"name\":\"c\",\"expression\":\"dateTime < dateTime('2026-01-01T00:00:00', 'UTC\\u0000x')\"}]}",
       "Invalid time zone: 'UTC\\\\0x' @ c.OR[0]"},
      {"{\"conditions\":[{\"name\":\"c\",\"expression\":\"dateTime < dateTime('2026-01-01T00:00:00', 'Nowhere')\"}]}",
       "Invalid time zone: 'Nowhere' @ c.OR[0]"},
      {"{\"conditions\":[{\"name\":\"c\",\"expression\":\"device.country in ['J\\u0000P']\"}]}", "Invalid country code 'J\\\\0P' @ c"},
      {"{\"parameters\":{\"a\\u0000b\":{\"defaultValue\":{\"value\":\"x\"}}}}", "INVALID_KEY Invalid parameter key: [a\\\\0b]"}};
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    femu_http1_req_t req = {.method = femu_slice_from_cstr("PUT"), .path_raw = femu_slice_from_cstr("/v1/projects/p/remoteConfig"),
                            .query_raw = femu_slice_from_cstr("validateOnly=true"), .body = femu_slice_from_cstr(k_rows[i].template),
                            .header_count = 1U};
    req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("if-match"), femu_slice_from_cstr("*")};
    femu_rc_reply_t reply;
    CHECK(femu_rc_dispatch(srv, &req, true, false, &reply));
    CHECK(reply.status == (k_rows[i].error == NULL ? 200 : 400));
    CHECK(k_rows[i].error == NULL || strstr((const char *)reply.body.ptr, k_rows[i].error) != NULL);
  }
  femu_rc_destroy(srv);
  femu_arena_destroy(&srv->scratch_arena);
  free(srv);
}

/* A fault plan with a code is kept whole in its message; without one it is refused, so no empty text is copied. */
static FEMU_TEST_NOINLINE void test_nul_fault_code(void) {
  femu_server_t *srv = calloc(1U, sizeof(*srv));
  CHECK(srv != NULL && femu_arena_init(&srv->scratch_arena, 65536U));
  strcpy(srv->project_id, "demo-test");
  femu_services_t *svc = &srv->services;
  svc->fault_server = srv;
  svc->project_id = femu_slice_from_cstr(srv->project_id);
  femu_http1_req_t req = {.method = femu_slice_from_cstr("PUT"), .path_raw = femu_slice_from_cstr("/v1/sessions/default/faultPlan"),
                          .body = femu_slice_from_cstr("{\"rules\":[{\"match\":{\"operation\":\"storage.read\"},"
                                                       "\"action\":{\"type\":\"returnError\",\"code\":\"\"}}]}")};
  femu_server_route_reply_t reply = {0};
  CHECK(femu_control_sessions_route(srv, &req, true, (femu_i128_t){0}, &reply) && reply.status == 400);
  si_fault_request(srv, "PUT", "{\"rules\":[{\"match\":{\"operation\":\"storage.read\"},"
                               "\"action\":{\"type\":\"returnError\",\"code\":\"429\\u0000x\"}}]}");
  femu_fault_t fault = femu_fault_decide(svc, svc->project_id, "storage.read", NULL, NULL);
  CHECK(fault.http != 429 && fault.message != NULL && strstr(fault.message, "storage.read returns 429\\0x") != NULL);
  femu_arena_destroy(&srv->scratch_arena);
  free(srv);
}

static FEMU_TEST_NOINLINE void test_nul_firebase_json(void) {
  static femu_firebase_json_t fb;
  char error[512];
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":{\"rules\":\"r.json\"}}"), "firebase.json", "/w", &fb, NULL, NULL,
                                 error, sizeof(error)));
  static const char *const k_bad[] = {"{\"database\":{\"rules\":\"r.json\\tx\"}}",
                                      "{\"database\":[{\"instance\":\"i\",\"rules\":\"r.json\\nx\"}]}"};
  for (size_t i = 0U; i < 2U; i++) {
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(k_bad[i]), "firebase.json", "/w", &fb, NULL, NULL, error, sizeof(error)));
    CHECK(strstr(error, "must be a path without control characters") != NULL);
  }
  static const char *const k_runtimes[] = {"nodejs22\\tx", "nodejs22\\nFORGED"};
  for (size_t i = 0U; i < 2U; i++) {
    char doc[96];
    snprintf(doc, sizeof(doc), "{\"functions\":{\"source\":\"f\",\"runtime\":\"%s\"}}", k_runtimes[i]);
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/w", &fb, NULL, NULL, error, sizeof(error)));
    CHECK(strstr(error, "functions.runtime must be a runtime name") != NULL);
  }
  static const char *const k_nul[][2] = {{"{\"hosting\":{\"public\":\"p\\u0000x\"}}", "hosting.public must not contain U+0000"},
                                         {"{\"database\":{\"rules\":\"r.json\\u0000x\"}}", "database.rules must be a path without control characters"},
                                         {"{\"functions\":[{\"source\":\"f\",\"ignore\":[\"a\\u0000\"]}]}",
                                          "functions[0].ignore[0] must not contain U+0000"}};
  for (size_t i = 0U; i < sizeof(k_nul) / sizeof(k_nul[0]); i++) {
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(k_nul[i][0]), "firebase.json", "/w", &fb, NULL, NULL, error, sizeof(error)));
    CHECK(strstr(error, k_nul[i][1]) != NULL);
  }
}

/* A quoted value cannot start a line of its own in the daemon's output. */
static FEMU_TEST_NOINLINE void test_nul_diagnostic_line(void) {
  FILE *out = tmpfile();
  CHECK(out != NULL);
  femu_diagnostic_text(out, "a\r\nb\x1b[31m\x7f");
  femu_diagnostic_bytes(out, "\0\x1f ~\xe3", 5U);
  char got[64] = "";
  rewind(out);
  size_t n = fread(got, 1U, sizeof(got) - 1U, out);
  fclose(out);
  static const char k_want[] = "a\\x0d\\x0ab\\x1b[31m\\x7f\\x00\\x1f ~\xe3";
  CHECK(n == strlen(k_want) && strcmp(got, k_want) == 0);
  /* The whole line reaches stderr, also what follows a NUL. */
  out = tmpfile();
  CHECK(out != NULL);
  fflush(stderr);
  int saved = dup(2);
  CHECK(saved >= 0 && dup2(fileno(out), 2) == 2);
  femu_diagnostic_line("%s: %.*s|%zu", "p\n", 3, "a\0b", (size_t)7);
  fflush(stderr);
  CHECK(dup2(saved, 2) == 2 && close(saved) == 0);
  rewind(out);
  n = fread(got, 1U, sizeof(got) - 1U, out);
  got[n] = '\0';
  fclose(out);
  CHECK(strcmp(got, "p\\x0a: a\\x00b|7\n") == 0);
}
