/* Mutation-testing regressions for femu_storage.c and femu_appcheck.c.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_STORAGE_APPCHECK and in
   test/suites/56-mut-storage-appcheck.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_STORAGE_APPCHECK(X) \
  X(test_mut_storage_default_capture)            \
  X(test_mut_storage_appcheck_boundaries)        \
  X(test_mut_appcheck_config_bounds)             \
  X(test_mut_appcheck_observations)              \
  X(test_mut_appcheck_observed_table)            \
  X(test_mut_appcheck_gates)                     \
  X(test_mut_appcheck_routes_and_tokens)         \
  X(test_mut_storage_rules_resource)             \
  X(test_mut_storage_principal)                  \
  X(test_mut_storage_range)                      \
  X(test_mut_storage_names_and_links)            \
  X(test_mut_storage_fb_list)                    \
  X(test_mut_storage_upload_bounds)              \
  X(test_mut_storage_metadata)                   \
  X(test_mut_storage_metadata_many_keys)         \
  X(test_mut_storage_gcs_metadata_pict)          \
  X(test_mut_storage_gcs_patch_admission_pict)   \
  X(test_mut_storage_gcs_unsigned_metadata_pict) \
  X(test_mut_storage_gcs_negative_zero_pict)      \
  X(test_mut_storage_resumable)                  \
  X(test_mut_storage_records_and_paging)         \
  X(test_mut_storage_events)                     \
  X(test_mut_storage_tokens_and_routes)          \
  X(test_mut_storage_resumable_chunks)           \
  X(test_mut_storage_serve_bounds)               \
  X(test_mut_storage_documents)                  \
  X(test_mut_storage_media_disposition)          \
  X(test_mut_storage_fb_session_states)          \
  X(test_mut_storage_prod_errors)                \
  X(test_mut_storage_large_bounds)               \
  X(test_mut_storage_claims_and_records)

static FEMU_TEST_NOINLINE void test_mut_storage_appcheck_boundaries(void) {
}

#include "femu_session_scope.h"

typedef struct {
  femu_btree_attachment_t attachment;
  size_t references;
} capture_attachment_t;

static void capture_retain(femu_btree_attachment_t *attachment) {
  ((capture_attachment_t *)attachment)->references++;
}

static void capture_release(femu_btree_attachment_t *attachment) {
  capture_attachment_t *owner = (capture_attachment_t *)attachment;
  CHECK(owner->references > 0U);
  owner->references--;
}

static void check_storage_capture_across_leaves(void) {
  femu_services_t svc;
  CHECK(femu_services_init(&svc, NULL));
  femu_session_registry_t *registry = femu_sessions_create("demo-main", true);
  CHECK(registry != NULL);
  svc.profile.auth_sessions = registry;
  femu_session_request_t request = {.has_project = true, .project = femu_slice_from_cstr("demo-other")};
  CHECK(femu_sessions_add(registry, &request, NULL, 0U) == 200U);
  femu_cow_btree_t *live = &svc.storage_store;
  capture_attachment_t data = {{capture_retain, capture_release, 31U}, 0U};
  const femu_slice_t value = femu_slice_from_cstr("payload");
  const size_t count = 4U * FEMU_BTREE_MAX_KEYS;
  for (size_t i = 0U; i < count; ++i) {
    char key[80];
    int n = snprintf(key, sizeof(key), "obj/%s.appspot.com/item-%03zu", i % 2U ? "demo-main" : "demo-other", i);
    CHECK(n > 0 && (size_t)n < sizeof(key));
    CHECK(femu_btree_upsert_attached(live, femu_slice_from_cstr(key), value, &data.attachment, NULL) == FEMU_STORE_OK);
  }
  const femu_btree_node_t *root = live->root;
  const uint64_t version = live->commit_version;
  femu_cow_btree_t view;
  CHECK(femu_session_scope_stage_default(&svc, FEMU_SESSION_TREE_STORAGE, live, &view));
  CHECK(view.entry_count == count / 2U && view.commit_version == version);
  CHECK(live->root == root && live->entry_count == count && live->commit_version == version);
  CHECK(data.references == count);
  femu_services_destroy(&svc);
  CHECK(data.references == count / 2U);
  for (size_t i = 0U; i < count; ++i) {
    char key[80];
    int n = snprintf(key, sizeof(key), "obj/%s.appspot.com/item-%03zu", i % 2U ? "demo-main" : "demo-other", i);
    CHECK(n > 0 && (size_t)n < sizeof(key));
    femu_slice_t payload;
    femu_btree_attachment_t *attachment = NULL;
    bool found = femu_btree_get_attached(&view, femu_slice_from_cstr(key), &payload, &attachment);
    CHECK(found == (i % 2U != 0U));
    if (found) CHECK(attachment == &data.attachment && femu_slice_eq(payload, value));
  }
  femu_btree_destroy(&view);
  CHECK(data.references == 0U);
  femu_sessions_destroy(registry);
}

/* A filtered checkpoint retains the original revision and the default entries, even on overwrite. */
static FEMU_TEST_NOINLINE void test_mut_storage_default_capture(void) {
  check_storage_capture_across_leaves();
  femu_services_t svc;
  CHECK(femu_services_init(&svc, NULL));
  femu_cow_btree_t *live = &svc.storage_store;
  const femu_slice_t name = femu_slice_from_cstr("default-capture");
  const femu_slice_t local = femu_slice_from_cstr("bkt/demo-main.appspot.com");
  const femu_slice_t other = femu_slice_from_cstr("obj/demo-other.firebasestorage.app/items/a");
  const femu_slice_t value = femu_slice_from_cstr("live");
  CHECK(femu_btree_upsert(live, local, value, NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(live, other, value, NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_checkpoint_view(live, name, NULL) == FEMU_STORE_ERR_INVALID_INPUT);
  CHECK(femu_btree_checkpoint_view(live, femu_slice_from_cstr("bad/name"), live) == FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME);
  CHECK(femu_services_checkpoint(&svc, name) == FEMU_STORE_OK);
  CHECK(live->snapshots[0].root == live->root && live->snapshots[0].entry_count == 2U);

  femu_session_registry_t *registry = femu_sessions_create("demo-main", true);
  CHECK(registry != NULL);
  svc.profile.auth_sessions = registry;
  CHECK(femu_services_checkpoint(&svc, name) == FEMU_STORE_OK);
  CHECK(live->snapshots[0].root == live->root);
  femu_session_request_t request = {.has_project = true, .project = femu_slice_from_cstr("demo-other")};
  CHECK(femu_sessions_add(registry, &request, NULL, 0U) == 200U);
  const uint64_t version = live->commit_version;
  const uint64_t epoch = live->epoch;
  const femu_btree_node_t *root = live->root;
  for (size_t i = 0U; i < 2U; ++i) {
    CHECK(femu_services_checkpoint(&svc, name) == FEMU_STORE_OK);
    CHECK(live->root == root && live->commit_version == version && live->epoch == epoch);
    CHECK(live->entry_count == 2U && femu_btree_get(live, other, NULL));
    CHECK(live->snapshots[0].valid && !live->snapshots[1].valid);
    CHECK(live->snapshots[0].entry_count == 1U && live->snapshots[0].commit_version == version);
  }
  CHECK(femu_sessions_remove(registry, request.project) == 200U);
  CHECK(femu_services_restore(&svc, name, NULL) == FEMU_STORE_OK);
  CHECK(live->entry_count == 1U && !femu_btree_get(live, other, NULL));
  femu_slice_t restored;
  CHECK(femu_btree_get(live, local, &restored) && femu_slice_eq(restored, value));
  femu_services_destroy(&svc);
  femu_sessions_destroy(registry);
}

/* --- App Check --- */

/* Every product enforced, one registered app. */
static const char k_mac_enforced[] =
    "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"projectId\":\"demo-ac\",\"projectNumber\":\"1234567890\",\"appId\":\"" AC_APP
    "\",\"debugTokenSha256\":[\"" AC_DIGEST "\"]}],"
    "\"services\":{\"auth\":\"enforced\",\"firestore\":\"enforced\",\"storage\":\"enforced\"}}}";

#define MAC_ONE_APP(pid, num, app) \
  "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"projectId\":\"" pid "\",\"projectNumber\":\"" num "\",\"appId\":\"" app "\"}]}}"
#define MAC_ONE_DIGEST(hex)                                                                                       \
  "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"a\"," \
  "\"debugTokenSha256\":[\"" hex "\"]}]}}"

static bool mac_configure(femu_appcheck_t *ac, const char *json, char *err, size_t err_cap) {
  err[0] = '\0';
  return femu_appcheck_configure(ac, femu_slice_from_cstr(json), err, err_cap);
}

static size_t mac_count(femu_slice_t body, const char *needle) {
  size_t n = strlen(needle), hits = 0U;
  for (size_t i = 0U; i + n <= body.len; i++) {
    if (memcmp(body.ptr + i, needle, n) == 0) hits++;
  }
  return hits;
}

/* A request built field by field, so a test can place bytes just past a slice or a header past the count. */
static void mac_req(femu_http1_req_t *req, const char *method, femu_slice_t path) {
  memset(req, 0, sizeof(*req));
  req->method = femu_slice_from_cstr(method);
  req->path_raw = path;
  req->target = path;
}

static void mac_hdr(femu_http1_req_t *req, const char *name, femu_slice_t value) {
  CHECK(req->header_count < FEMU_HTTP1_MAX_HEADERS);
  req->headers[req->header_count].name = femu_slice_from_cstr(name);
  req->headers[req->header_count].value = value;
  req->header_count++;
}

static femu_slice_t mac_obs(femu_appcheck_t *ac, femu_arena_t *arena, const char *project) {
  femu_slice_t obs;
  CHECK(femu_appcheck_observations_json(ac, femu_slice_from_cstr("s"), femu_slice_from_cstr(project), arena, &obs));
  return obs;
}

static femu_appcheck_decision_t mac_admit(femu_appcheck_t *ac,
                                          femu_arena_t *arena,
                                          femu_appcheck_service_t service,
                                          const char *project,
                                          const char *operation,
                                          femu_appcheck_bypass_t bypass,
                                          const femu_slice_t *values,
                                          size_t count,
                                          femu_i128_t now) {
  femu_appcheck_decision_t d;
  femu_appcheck_admit(ac, service, femu_slice_from_cstr(project), "http", femu_slice_from_cstr(operation), bypass, values,
                      count, now, arena, &d);
  return d;
}

static femu_i128_t mac_now(void) { return femu_i128_from_sec_nanos(AC_NOW_S, 0U); }

#include "femu_appcheck_runtime_id.h"

static bool mac_inspect_config_ids(const femu_appcheck_t *view, void *context) {
  femu_appcheck_app_summary_t app;
  CHECK(femu_appcheck_app_summary(view, 0U, &app));
  CHECK(app.project_id_len == 3U && memcmp(app.project_id, "p\0q", 3U) == 0);
  CHECK(app.app_id_len == 3U && memcmp(app.app_id, "a\0b", 3U) == 0);
  *(bool *)context = true;
  return true;
}

static FEMU_TEST_NOINLINE void test_mut_appcheck_config_bounds(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16U));
  femu_appcheck_t *ac = femu_appcheck_create();
  CHECK(ac != NULL);
  char err[256];
  femu_slice_t body;

  /* Both CLI paths diagnose malformed app rows while loading the file, before creating the registry. */
  {
    static const struct { const char *apps; const char *message; } cases[] = {
        {"null", "appCheck.apps must be an array"},
        {"[null]", "appCheck.apps[0] must be an object"},
        {"[{\"extra\":0}]", "unknown config key appCheck.apps[0].extra"},
        {"[{\"enabled\":0}]", "appCheck.apps[0].enabled must be a boolean"},
        {"[{}]", "appCheck.apps[0].projectId is required and must be a string"},
        {"[{\"projectId\":1}]", "appCheck.apps[0].projectId is required and must be a string"},
        {"[{\"projectId\":\"p\",\"projectNumber\":1}]", "appCheck.apps[0].projectNumber is required and must be a string"},
        {"[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":null}]", "appCheck.apps[0].appId is required and must be a string"},
        {"[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"a\"},{}]", "appCheck.apps[1].projectId is required and must be a string"},
        {"[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"a\",\"enabled\":false}]", NULL},
        {"[]", NULL},
    };
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); ++i) {
      char text[256];
      int n = snprintf(text, sizeof(text), "{\"schemaVersion\":1,\"appCheck\":{\"apps\":%s}}", cases[i].apps);
      CHECK(n > 0 && (size_t)n < sizeof(text));
      femu_config_t cfg;
      bool ok = femu_config_parse(femu_slice_from_cstr(text), false, "config.json", &cfg, NULL, NULL, err, sizeof(err));
      CHECK(ok == (cases[i].message == NULL));
      if (ok) femu_config_destroy(&cfg);
      else CHECK(strcmp(err, cases[i].message) == 0);
    }
  }

  /* A full array is still checked row by row. One extra row takes precedence over missing fields. */
  {
    char text[4096];
    for (size_t count = 1024U; count <= 1025U; ++count) {
      size_t n = (size_t)snprintf(text, sizeof(text), "{\"schemaVersion\":1,\"appCheck\":{\"apps\":[");
      for (size_t i = 0U; i < count; ++i) {
        CHECK(n + 4U < sizeof(text));
        if (i > 0U) text[n++] = ',';
        text[n++] = '{';
        text[n++] = '}';
      }
      memcpy(text + n, "]}}", 4U);
      femu_config_t cfg;
      CHECK(!femu_config_parse(femu_slice_from_cstr(text), false, "config.json", &cfg, NULL, NULL, err, sizeof(err)));
      CHECK(strcmp(err, count == 1024U ? "appCheck.apps[0].projectId is required and must be a string"
                                       : "appCheck.apps: at most 1024 apps may be configured") == 0);
    }
  }

  /* The read-only view retains the full byte range even when a live registry would reject it. */
  {
    femu_json_val_t doc;
    const char *input = MAC_ONE_APP("p\\u0000q", "1", "a\\u0000b");
    CHECK(femu_json_parse(femu_slice_from_cstr(input), &arena, &doc) == FEMU_JSON_OK);
    const femu_json_val_t *section = femu_json_object_get(&doc, femu_slice_from_cstr("appCheck"));
    bool visited = false;
    CHECK(section && femu_appcheck_inspect_config(section, FEMU_APPCHECK_TARGET_ALL, false,
                                                 mac_inspect_config_ids, &visited, err, sizeof(err)));
    CHECK(visited && !mac_configure(ac, input, err, sizeof(err)));
    uint8_t bytes[4] = {1U, 0x7FU, 0xC2U, 0x85U};
    for (size_t i = 0U; i < sizeof(bytes); i++) {
      uint8_t saved = bytes[i];
      bytes[i] = 0U;
      CHECK(femu_appcheck_id_zero(bytes, sizeof(bytes)) == i);
      CHECK(femu_appcheck_id_zero(bytes, i) == i);
      bytes[i] = saved;
    }
    CHECK(femu_appcheck_id_zero(bytes, sizeof(bytes)) == sizeof(bytes));
  }

  /* Configured IDs preserve all nonzero UTF-8 bytes, including C0 and C1 controls. */
  static const char *const k_accepted[] = {
      MAC_ONE_APP("p\\u001f", "1", "a"),
      MAC_ONE_APP("p", "1", "a\\u0080"),
      MAC_ONE_APP("p", "1", "a\\u009f"),
      MAC_ONE_APP("p", "1", "a\\u0080b"),
      MAC_ONE_APP("p q", "1", "a"),
      MAC_ONE_APP("ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp", "1", "a"),
      MAC_ONE_APP("p", "1", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
      MAC_ONE_APP("p", "1", "a\\u00a0"),
      MAC_ONE_APP("p", "12345678901234567890123456789012", "a"), /* 32 digits: the longest number */
      /* The project number inside a standard app ID: only digits make one, and only an exact match is bound. */
      MAC_ONE_APP("p", "1", "1:2a:web:x"),
      MAC_ONE_APP("p", "1", "1:1/:web:x"),
      MAC_ONE_APP("p", "10", "1:10:web:x"),
      "{\"appCheck\":{\"enabled\":true,\"debugTokens\":\"registered\",\"storageServerRequests\":\"loopback\"}}",
      "{\"appCheck\":{\"enabled\":true,\"storageServerRequests\":\"capability\"}}",
      "{\"appCheck\":{\"enabled\":true,\"tokenTtlSeconds\":1800}}",
      "{\"appCheck\":{\"enabled\":true,\"tokenTtlSeconds\":604800}}",
  };
  for (size_t i = 0U; i < sizeof(k_accepted) / sizeof(k_accepted[0]); i++) {
    if (!mac_configure(ac, k_accepted[i], err, sizeof(err))) {
      fprintf(stderr, "refused: %s (%s)\n", k_accepted[i], err);
      CHECK(false);
    }
    CHECK(femu_appcheck_is_served(ac));
  }
  static const char *const k_refused[] = {
      "{\"enabled\":true,\"services\":{\"rtdb\":\"off\"}}",
      "{\"enabled\":true,\"services\":{\"database\":true}}",
      "{\"enabled\":true,\"services\":{\"database\":\"unenforced\"}}",
      "{\"enabled\":false,\"services\":{\"database\":\"metrics\"}}",
      "{\"enabled\":false,\"services\":{\"firestore\":\"enforced\"}}",
      "{\"enabled\":false,\"services\":{\"storage\":\"enforced\"}}",
      MAC_ONE_APP("\\u0000p", "1", "a"),
      MAC_ONE_APP("p\\u0000", "1", "a"),
      MAC_ONE_APP("p", "1", "\\u0000a"),
      MAC_ONE_APP("p", "1", "a\\u0000"),
      MAC_ONE_APP("p", "1", "a\\u0000b"),
      MAC_ONE_APP("p", "123456789012345678901234567890123", "a"), /* 33 digits */
      MAC_ONE_APP("pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp", "1", "a"),
      MAC_ONE_APP("p", "1/", "a"),
      MAC_ONE_APP("p", "1:", "a"),
      MAC_ONE_APP("p", "1", "1:2:web:"),
      MAC_ONE_APP("p", "1", "1:10:web:x"),
      MAC_ONE_APP("p", "1", "1:19:web:x"),
      MAC_ONE_DIGEST("/5f74b7cc5a65141f960e5bceb0291194480025a6579fe21b0d051979d47ce57"),
      MAC_ONE_DIGEST(":5f74b7cc5a65141f960e5bceb0291194480025a6579fe21b0d051979d47ce57"),
      MAC_ONE_DIGEST("`5f74b7cc5a65141f960e5bceb0291194480025a6579fe21b0d051979d47ce57"),
      MAC_ONE_DIGEST("g5f74b7cc5a65141f960e5bceb0291194480025a6579fe21b0d051979d47ce57"),
  };
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    CHECK(femu_appcheck_configure(ac, femu_slice_from_cstr("{\"appCheck\":{\"enabled\":false}}"), err, sizeof(err)));
    if (mac_configure(ac, k_refused[i], err, sizeof(err))) {
      fprintf(stderr, "accepted: %s\n", k_refused[i]);
      CHECK(false);
    }
    CHECK(!femu_appcheck_is_served(ac));
  }

  CHECK(!mac_configure(ac, "{\"enabled\":true,\"services\":{\"database\":\"invalid\"}}", err, sizeof(err)));
  CHECK(strstr(err, "database mode") != NULL);
  CHECK(mac_configure(ac, "{\"enabled\":true,\"services\":{\"storage\":\"enforced\",\"firestore\":\"metrics\"}}", err, sizeof(err)) == false);
  CHECK(mac_configure(ac, "{\"enabled\":true,\"services\":{\"storage\":\"enforced\",\"firestore\":\"unenforced\"}}", err, sizeof(err)));
  femu_appcheck_select(ac, FEMU_APPCHECK_TARGET_STORAGE, false);
  CHECK(femu_appcheck_is_served(ac) && femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_STORAGE) == FEMU_APPCHECK_MODE_ENFORCED);
  femu_appcheck_select(ac, FEMU_APPCHECK_TARGET_FIRESTORE, false);
  CHECK(femu_appcheck_is_served(ac) && femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_FIRESTORE) == FEMU_APPCHECK_MODE_UNENFORCED);
  femu_appcheck_select(ac, FEMU_APPCHECK_TARGET_ALL, false);

  /* The bare section with a single member. */
  CHECK(mac_configure(ac, "{\"enabled\":true}", err, sizeof(err)) && femu_appcheck_is_served(ac));
  /* A one-byte error buffer receives the terminator only. */
  {
    char tiny[2] = {'x', 'y'};
    CHECK(!femu_appcheck_configure(ac, femu_slice_from_cstr("not json"), tiny, 1U));
    CHECK(tiny[0] == '\0' && tiny[1] == 'y');
  }
  /* The refusal names the conflict. */
  CHECK(!mac_configure(ac,
                       "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"a\"},"
                       "{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"a\"}]}}",
                       err, sizeof(err)));
  CHECK(strstr(err, "duplicate app") != NULL);

  /* The TTL bounds are inclusive and reach the exchange. */
  {
    char cfg[512];
    static const int64_t k_ttl[] = {1800, 604800};
    for (size_t i = 0U; i < 2U; i++) {
      snprintf(cfg, sizeof(cfg),
               "{\"appCheck\":{\"enabled\":true,\"tokenTtlSeconds\":%lld,\"apps\":[{\"projectId\":\"demo-ac\","
               "\"projectNumber\":\"1234567890\",\"appId\":\"" AC_APP "\",\"debugTokenSha256\":[\"" AC_DIGEST "\"]}]}}",
               (long long)k_ttl[i]);
      CHECK(mac_configure(ac, cfg, err, sizeof(err)));
      CHECK(ac_http(ac, &arena, false, "POST", "/v1/projects/demo-ac/apps/" AC_APP ":exchangeDebugToken",
                    "{\"debugToken\":\"" AC_SECRET "\"}", &body) == 200U);
      char want[32];
      snprintf(want, sizeof(want), "\"ttl\":\"%llds\"", (long long)k_ttl[i]);
      CHECK(ac_body_has(body, want));
    }
  }

  /* 128 digests are allowed and every slot is compared, the last one included; 129 are refused by the
   * configuration's own check. */
  {
    size_t cap = 200U * 72U + 512U;
    char *cfg = (char *)malloc(cap);
    CHECK(cfg != NULL);
    for (size_t total = 128U; total <= 129U; total++) {
      size_t n = (size_t)snprintf(cfg, cap,
                                  "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"projectId\":\"demo-ac\",\"projectNumber\":"
                                  "\"1234567890\",\"appId\":\"" AC_APP "\",\"debugTokenSha256\":[");
      for (size_t i = 0U; i + 1U < total; i++) n += (size_t)snprintf(cfg + n, cap - n, "\"%064zx\",", i + 1U);
      n += (size_t)snprintf(cfg + n, cap - n, "\"" AC_DIGEST "\"]}]}}");
      CHECK(n < cap);
      if (total == 128U) {
        CHECK(mac_configure(ac, cfg, err, sizeof(err)));
        CHECK(ac_http(ac, &arena, false, "POST", "/v1/projects/demo-ac/apps/" AC_APP ":exchangeDebugToken",
                      "{\"debugToken\":\"" AC_SECRET "\"}", &body) == 200U);
        /* The management route counts the configured digests against the same bound. */
        CHECK(ac_http(ac, &arena, true, "POST", "/emulator/v1/projects/demo-ac/apps/" AC_APP "/debugTokens",
                      "{\"generate\":true}", &body) == 429U);
      } else {
        CHECK(!mac_configure(ac, cfg, err, sizeof(err)));
        CHECK(strstr(err, "too many debugTokenSha256 entries") != NULL);
      }
    }
    free(cfg);
  }

  /* 1024 apps are allowed, 1025 are refused. */
  {
    size_t cap = 1026U * 64U + 256U;
    char *cfg = (char *)malloc(cap);
    CHECK(cfg != NULL);
    for (size_t total = 1024U; total <= 1025U; total++) {
      size_t n = (size_t)snprintf(cfg, cap, "{\"appCheck\":{\"enabled\":true,\"apps\":[");
      for (size_t i = 0U; i < total; i++) {
        n += (size_t)snprintf(cfg + n, cap - n, "%s{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"a%zu\"}",
                              i > 0U ? "," : "", i);
      }
      n += (size_t)snprintf(cfg + n, cap - n, "]}}");
      CHECK(n < cap);
      if (total == 1024U) {
        CHECK(mac_configure(ac, cfg, err, sizeof(err)));
      } else {
        CHECK(!mac_configure(ac, cfg, err, sizeof(err)));
        CHECK(strstr(err, "too many apps") != NULL);
      }
    }
    free(cfg);
  }

  /* Each project draws its own epoch. */
  {
    CHECK(mac_configure(ac,
                        "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"a\"},"
                        "{\"projectId\":\"q\",\"projectNumber\":\"2\",\"appId\":\"b\"}]}}",
                        err, sizeof(err)));
    char ep[33], eq[33];
    CHECK(femu_appcheck_project_epoch_text(ac, femu_slice_from_cstr("p"), ep));
    CHECK(femu_appcheck_project_epoch_text(ac, femu_slice_from_cstr("q"), eq));
    CHECK(strcmp(ep, eq) != 0);
  }

  femu_appcheck_destroy(ac);
  femu_arena_destroy(&arena);
}

#include "femu_rtdb_rest.h"
#include "femu_appcheck_labels.h"
#include "femu_authcfg_ac_selection.h"
#include "femu_storage_routes.h"
#include "femu_storage_store_plan.h"
#include "femu_fs_admin_catalog_decide.h"
static FEMU_TEST_NOINLINE void test_mut_appcheck_observations(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20U));
  femu_appcheck_t *ac = femu_appcheck_create();
  char err[256];
  CHECK(ac != NULL && mac_configure(ac, k_mac_enforced, err, sizeof(err)));
  femu_appcheck_decision_t d;
  femu_slice_t obs;

  const unsigned ordered[] = {FEMU_APPCHECK_SVC_EXCHANGE, FEMU_APPCHECK_SVC_AUTH, FEMU_APPCHECK_SVC_DATABASE,
                              FEMU_APPCHECK_SVC_FIRESTORE, FEMU_APPCHECK_SVC_FUNCTIONS, FEMU_APPCHECK_SVC_STORAGE, FEMU_APPCHECK_SVC_COUNT};
  for (unsigned i = 0; i < sizeof(ordered) / sizeof(ordered[0]); ++i) {
    CHECK(femu_authcfg_ac_service_rank((uint8_t)ordered[i]) == i);
    CHECK(femu_authcfg_ac_selected_mode(true, FEMU_APPCHECK_TARGET_ALL, ordered[i], 2) == (i == 6 ? 0 : 2));
  }
  for (unsigned mask = 0; mask < 64; ++mask) {
    femu_authcfg_ac_modes_t active = femu_authcfg_ac_modes(true, mask & 1U, mask & 2U, mask & 4U, mask & 32U);
    CHECK(active.valid && active.active == (mask & 39U));
    femu_authcfg_ac_modes_t disabled = femu_authcfg_ac_modes(false, mask & 1U, mask & 2U, mask & 4U, mask & 32U);
    CHECK(disabled.valid == ((mask & 39U) == 0U) && disabled.active == 0U);
    CHECK(femu_authcfg_ac_selected_mode(true, UINT32_MAX, 6, 2) == 0U);
    CHECK(femu_authcfg_ac_selected_mode(true, mask, 5, 2) == ((mask & 32U) ? 2 : 0));
    CHECK(femu_authcfg_ac_selected_mode(false, mask, 5, 2) == 0);
  }
  femu_product_selection_t selection;
  CHECK(femu_product_selection_parse("database", &selection, NULL, 0U));
  CHECK(selection.appcheck_targets == FEMU_APPCHECK_TARGET_DATABASE);
  CHECK(femu_product_selection_parse("pubsub", &selection, NULL, 0U));
  CHECK(selection.appcheck_targets == 0U);
  for (unsigned state = 0; state <= 2; ++state) {
    for (unsigned other = 0; other <= 2; ++other) {
      CHECK(femu_storage_hold(state, other) == (state == 2 ? 1U : other == 2 ? 2U : 0U));
    }
    CHECK(femu_storage_initial_hold(state, true) == (state ? state : 2U));
    CHECK(femu_storage_initial_hold(state, false) == state);
    CHECK(femu_storage_patch_hold(state, false, false, false) == state);
    CHECK(femu_storage_patch_hold(state, true, false, false) == 3U);
    CHECK(femu_storage_patch_hold(state, true, true, false) == 1U);
    CHECK(femu_storage_patch_hold(state, true, true, true) == 2U);
    CHECK(femu_fs_pitr_unsupported(true, (int)state - 1) == (state == 2));
    CHECK(!femu_fs_pitr_unsupported(false, (int)state - 1));
  }
  CHECK(femu_storage_bucket_field(true, true, false, false, false, false, true, false, false) == 3U);
  for (unsigned mask = 0; mask < 128; ++mask)
    CHECK(femu_storage_bucket_class(mask & 1, mask & 2, mask & 4, mask & 8, mask & 16, mask & 32, mask & 64) == (mask != 0));
  for (unsigned mask = 0; mask < 8; ++mask)
    for (unsigned fields = 0; fields <= 2; ++fields)
      CHECK(femu_storage_lifecycle_rule(fields, mask & 1, mask & 2, mask & 4) == (fields == 1 && mask == 7));
  for (unsigned profile = 0; profile < 4; ++profile) {
    for (unsigned method = 0; method <= 6; ++method) {
      const unsigned resource[] = {0, 2, 2, 2, 0, 0, 0};
      CHECK(femu_storage_bucket_request(profile & 1U, profile & 2U, method, 2) == (profile ? resource[method] : 0U));
      CHECK(femu_storage_bucket_request(profile & 1U, profile & 2U, method, 3) == 0U);
    }
  }
  const char *modes[] = {"off", "metrics", "enforced"};
  for (unsigned m = 0; m < 3; ++m) {
    femu_appcheck_t *gate = femu_appcheck_create();
    char cfg[128];
    snprintf(cfg, sizeof(cfg), "{\"enabled\":true,\"services\":{\"database\":\"%s\"}}", modes[m]);
    CHECK(gate && mac_configure(gate, cfg, err, sizeof(err)));
    femu_appcheck_select(gate, FEMU_APPCHECK_TARGET_DATABASE, false);
    CHECK(femu_appcheck_is_served(gate) == (m != 0));
    CHECK((unsigned)femu_appcheck_selected_mode(gate, FEMU_APPCHECK_SVC_DATABASE) == m);
    femu_rtdb_rest_options_t options;
    femu_rtdb_rest_options_init(&options);
    options.rules = FEMU_RTDB_RULES_ALLOW_ALL;
    options.appcheck = gate;
    options.default_namespace = "demo-ac-default-rtdb";
    femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 1U);
    CHECK(db != NULL);
    femu_rtdb_request_t preflight = {.method = femu_slice_from_cstr("OPTIONS"), .target = femu_slice_from_cstr("/.json")};
    femu_rtdb_response_t response = {0};
    femu_rtdb_rest_handle(db, &preflight, AC_NOW_S * 1000LL, false, &response);
    const char *headers = femu_rtdb_response_header(&response, "Access-Control-Allow-Headers");
    CHECK(response.status == 200U && (m == 0 ? headers == NULL : headers && strstr(headers, "X-Firebase-AppCheck")));
    femu_rtdb_response_free(&response);
    femu_slice_t token;
    CHECK(femu_appcheck_mint_test_token(gate, femu_slice_from_cstr("demo-ac"), femu_slice_from_cstr("app"), AC_NOW_S,
                                         AC_NOW_S + 60, &arena, &token));
    char query[4096];
    CHECK(token.len < sizeof(query) - 16U);
    snprintf(query, sizeof(query), "/.json?ac=%.*s", (int)token.len, (const char *)token.ptr);
    femu_slice_t foreign;
    CHECK(femu_appcheck_mint_test_token(gate, femu_slice_from_cstr("other"), femu_slice_from_cstr("app"), AC_NOW_S,
                                         AC_NOW_S + 60, &arena, &foreign));
    for (unsigned stream = 0; stream < 2; ++stream) {
      for (unsigned k = 0; k < 8; ++k) {
        femu_rtdb_header_t h[] = {{femu_slice_from_cstr("Accept"), femu_slice_from_cstr(stream ? "text/event-stream" : "application/json")},
                                  {femu_slice_from_cstr("X-Firebase-AppCheck"), k == 1 ? femu_slice_from_cstr("bad") : token}};
        if (k == 7) h[1].value = foreign;
        if (k == 4) h[1] = (femu_rtdb_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
        femu_rtdb_request_t req = {.method = femu_slice_from_cstr("GET"), .target = femu_slice_from_cstr(k == 6 ? query : k == 3 ? "/.json?access_token=owner" : "/.json"),
                                   .headers = h, .header_count = k == 0 || k == 3 || k == 6 ? 1U : 2U};
        femu_rtdb_response_t res = {0};
        femu_rtdb_rest_handle(db, &req, (AC_NOW_S + (k == 5 ? 120 : 0)) * 1000LL, false, &res);
        CHECK(res.status == (m == 2 && (k < 2 || k == 5 || k == 7) ? 401U : 200U));
        femu_rtdb_response_free(&res);
      }
    }
    /* Multiple credentials are ambiguous even when they contain the same valid token. */
    femu_rtdb_header_t credential = {femu_slice_from_cstr("X-Firebase-AppCheck"), token};
    const femu_rtdb_header_t duplicates[] = {credential, credential, credential};
    for (size_t n = 1U; n <= 3U; ++n) {
      femu_rtdb_request_t duplicate = {.method = femu_slice_from_cstr("GET"),
                                       .target = femu_slice_from_cstr(n == 2U ? "/.json" : query),
                                       .headers = duplicates, .header_count = n};
      femu_rtdb_response_t denied = {0};
      femu_rtdb_rest_handle(db, &duplicate, AC_NOW_S * 1000LL, false, &denied);
      CHECK(denied.status == (m == 2 ? 401U : 200U));
      femu_rtdb_response_free(&denied);
    }
    obs = mac_obs(gate, &arena, "demo-ac");
    CHECK(ac_body_has(obs, "\"service\":\"database\"") == (m != 0));
    CHECK(mac_count(obs, "\"operation\":\"SSE\"") == (m == 0 ? 0U : 6U));
    CHECK(ac_body_has(obs, "\"operation\":\"GET\"") == (m != 0));
    CHECK(ac_body_has(obs, "\"mode\":\"metrics\"") == (m == 1));
    if (m == 2) {
      for (unsigned i = 0; i < 2; ++i) {
        credential.value = i ? token : foreign;
        femu_rtdb_request_t req = {.method = femu_slice_from_cstr("GET"),
                                   .target = femu_slice_from_cstr("/.json?ns=other-default-rtdb"),
                                   .headers = &credential, .header_count = 1U};
        femu_rtdb_response_t res = {0};
        femu_rtdb_rest_handle(db, &req, AC_NOW_S * 1000LL, false, &res);
        CHECK(res.status == (i ? 401U : 200U));
        femu_rtdb_response_free(&res);
      }
      CHECK(mac_count(mac_obs(gate, &arena, "other"), "\"operation\":\"GET\"") == 2U);
    }
    femu_rtdb_db_destroy(db);
    femu_appcheck_destroy(gate);
  }
  /* Instants: before the epoch, the epoch itself, the first days of year 0, the months around the year's
   * turn, and unformattable dates on either side of the RFC 3339 year range. */
  static const struct {
    int64_t s;
    uint32_t ns;
    const char *at;
  } k_at[] = {
      {-1LL, 5U, "1969-12-31T23:59:59.000000005Z"},
      {0LL, 0U, "1970-01-01T00:00:00Z"},
      {-62162035200LL, 0U, "0000-03-01T00:00:00Z"},
      {-62162121600LL, 0U, "0000-02-29T00:00:00Z"},
      {1767139200LL, 0U, "2025-12-31T00:00:00Z"},
      {1706659200LL, 0U, "2024-01-31T00:00:00Z"},
      {1709164800LL, 0U, "2024-02-29T00:00:00Z"},
      {1709251200LL, 0U, "2024-03-01T00:00:00Z"},
      {-62185708800LL, 0U, ""}, /* -0001-06-01 */
      {253402300800LL, 0U, ""}, /* 10000-01-01 */
  };
  for (size_t i = 0U; i < sizeof(k_at) / sizeof(k_at[0]); i++) {
    d = mac_admit(ac, &arena, FEMU_APPCHECK_SVC_AUTH, "obs-at", "t", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U,
                  femu_i128_from_sec_nanos(k_at[i].s, k_at[i].ns));
    CHECK(!d.allowed);
  }
  obs = mac_obs(ac, &arena, "obs-at");
  femu_json_val_t parsed;
  CHECK(femu_json_parse(obs, &arena, &parsed) == FEMU_JSON_OK);
  const femu_json_val_t *rows = femu_json_object_get(&parsed, femu_slice_from_cstr("observations"));
  CHECK(rows != NULL && rows->kind == FEMU_JSON_ARRAY && rows->u.array_val.count == sizeof(k_at) / sizeof(k_at[0]));
  for (size_t i = 0U; i < rows->u.array_val.count; i++) {
    const femu_json_val_t *at = femu_json_object_get(&rows->u.array_val.items[i], femu_slice_from_cstr("at"));
    CHECK(at != NULL && at->kind == FEMU_JSON_STRING && femu_slice_eq(at->u.str_val, femu_slice_from_cstr(k_at[i].at)));
  }

  /* Operation labels: letters, digits and `._-:` are kept, every other byte (the neighbours of each range
   * included) becomes `_`, and the label stops at 96 bytes. */
  {
    char op[160];
    (void)mac_admit(ac, &arena, FEMU_APPCHECK_SVC_AUTH, "obs-op", "`az{@AZ[/09;!._-:", FEMU_APPCHECK_BYPASS_NONE, NULL,
                    0U, mac_now());
    memset(op, 'o', 96U);
    op[96] = '\0';
    (void)mac_admit(ac, &arena, FEMU_APPCHECK_SVC_AUTH, "obs-op", op, FEMU_APPCHECK_BYPASS_NONE, NULL, 0U, mac_now());
    memset(op, 'q', 150U);
    op[150] = '\0';
    (void)mac_admit(ac, &arena, FEMU_APPCHECK_SVC_AUTH, "obs-op", op, FEMU_APPCHECK_BYPASS_NONE, NULL, 0U, mac_now());
    obs = mac_obs(ac, &arena, "obs-op");
    CHECK(ac_body_has(obs, "\"operation\":\"_az__AZ__09__._-:\""));
    char want[160];
    memcpy(want, "\"operation\":\"", 13U);
    memset(want + 13U, 'o', 96U);
    memcpy(want + 109U, "\",", 3U);
    CHECK(ac_body_has(obs, want));
    memset(want + 13U, 'q', 96U);
    CHECK(ac_body_has(obs, want));
    /* One byte under the cap: the label is the operation alone, never the byte after it. */
    memset(op, 'p', 95U);
    op[95] = '\0';
    (void)mac_admit(ac, &arena, FEMU_APPCHECK_SVC_AUTH, "obs-op", op, FEMU_APPCHECK_BYPASS_NONE, NULL, 0U, mac_now());
    obs = mac_obs(ac, &arena, "obs-op");
    memset(want + 13U, 'p', 95U);
    memcpy(want + 108U, "\",", 3U);
    CHECK(ac_body_has(obs, want));
  }

  /* One counter is listed alone. */
  (void)mac_admit(ac, &arena, FEMU_APPCHECK_SVC_AUTH, "obs-one", "signUp", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U, mac_now());
  obs = mac_obs(ac, &arena, "obs-one");
  CHECK(ac_body_has(obs, "\"counters\":[{\"service\":\"auth\",\"appId\":\"unknown\",\"function\":null,\"category\":"
                         "\"missing\",\"outcome\":\"denied\",\"count\":1}],\"observations\":"));

  /* Two counters that differ only in adjacent categories, recorded already in order, stay in order. */
  (void)mac_admit(ac, &arena, FEMU_APPCHECK_SVC_AUTH, "obs-cat", "signUp", FEMU_APPCHECK_BYPASS_CONTROL_API, NULL, 0U,
                  mac_now());
  (void)mac_admit(ac, &arena, FEMU_APPCHECK_SVC_AUTH, "obs-cat", "signUp", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U, mac_now());
  obs = mac_obs(ac, &arena, "obs-cat");
  CHECK(ac_body_has(obs, "\"counters\":[{\"service\":\"auth\",\"appId\":\"unknown\",\"function\":null,\"category\":"
                         "\"bypass\",\"outcome\":\"admitted\",\"count\":1},{\"service\":\"auth\",\"appId\":\"unknown\","
                         "\"function\":null,\"category\":\"missing\",\"outcome\":\"denied\",\"count\":1}]"));

  /* Counters sort by service, app, callable, category; recorded in another order. */
  {
    femu_appcheck_t *ord = femu_appcheck_create();
    CHECK(ord != NULL && mac_configure(ord, k_mac_enforced, err, sizeof(err)));
    femu_slice_t token = ac_exchange(ord, &arena, "demo-ac", AC_APP);
    femu_slice_t bad = femu_slice_from_cstr("x");
    (void)mac_admit(ord, &arena, FEMU_APPCHECK_SVC_STORAGE, "demo-ac", "GET", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U, mac_now());
    (void)mac_admit(ord, &arena, FEMU_APPCHECK_SVC_STORAGE, "demo-ac", "GET", FEMU_APPCHECK_BYPASS_NONE, &token, 1U,
                    mac_now());
    (void)mac_admit(ord, &arena, FEMU_APPCHECK_SVC_FUNCTIONS, "demo-ac", "fb", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U,
                    mac_now());
    (void)mac_admit(ord, &arena, FEMU_APPCHECK_SVC_FUNCTIONS, "demo-ac", "fa", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U,
                    mac_now());
    (void)mac_admit(ord, &arena, FEMU_APPCHECK_SVC_FIRESTORE, "demo-ac", "get", FEMU_APPCHECK_BYPASS_NONE, &bad, 1U,
                    mac_now());
    (void)mac_admit(ord, &arena, FEMU_APPCHECK_SVC_FIRESTORE, "demo-ac", "get", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U,
                    mac_now());
    (void)mac_admit(ord, &arena, FEMU_APPCHECK_SVC_FIRESTORE, "demo-ac", "get", FEMU_APPCHECK_BYPASS_FIRESTORE_OWNER, NULL,
                    0U, mac_now());
    (void)mac_admit(ord, &arena, FEMU_APPCHECK_SVC_AUTH, "demo-ac", "signUp", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U,
                    mac_now());
    obs = mac_obs(ord, &arena, "demo-ac");
#define MAC_CTR(svc, app, fn, cat, out) \
  "{\"service\":\"" svc "\",\"appId\":\"" app "\",\"function\":" fn ",\"category\":\"" cat "\",\"outcome\":\"" out "\",\"count\":1}"
    CHECK(ac_body_has(obs, "\"counters\":[" MAC_CTR("app-check", AC_APP, "null", "valid", "admitted") "," MAC_CTR(
                               "auth", "unknown", "null", "missing", "denied") "," MAC_CTR("firestore", "unknown", "null",
                                                                                         "bypass", "admitted") ","
                               MAC_CTR("firestore", "unknown", "null", "missing", "denied") "," MAC_CTR(
                                   "firestore", "unknown", "null", "invalid", "denied") "," MAC_CTR("functions", "unknown",
                                                                                                    "\"fa\"", "missing",
                                                                                                    "admitted") ","
                                   MAC_CTR("functions", "unknown", "\"fb\"", "missing", "admitted") "," MAC_CTR(
                                       "storage", AC_APP, "null", "valid", "admitted") "," MAC_CTR("storage", "unknown",
                                                                                                    "null", "missing",
                                                                                                    "denied") "]"));
#undef MAC_CTR
    /* gRPC observations name their transport. */
    uint32_t gst = 0U;
    const char *gmsg = NULL;
    CHECK(!femu_appcheck_gate_firestore_grpc(ord, femu_slice_from_cstr("demo-ac"), false, "RunQuery", NULL, 0U, mac_now(),
                                             &arena, &gst, &gmsg));
    CHECK(gst == 7U);
    obs = mac_obs(ord, &arena, "demo-ac");
    CHECK(ac_body_has(obs, "\"transport\":\"grpc\",\"operation\":\"RunQuery\""));

    /* A verified app ID of one byte and of 256 bytes is its own label. */
    char long_app[FEMU_APPCHECK_MAX_APP_ID_BYTES + 1U];
    memset(long_app, 'L', FEMU_APPCHECK_MAX_APP_ID_BYTES);
    long_app[FEMU_APPCHECK_MAX_APP_ID_BYTES] = '\0';
    static const char *k_apps[2] = {"x", NULL};
    k_apps[1] = long_app;
    for (size_t i = 0U; i < 2U; i++) {
      femu_slice_t minted;
      CHECK(femu_appcheck_mint_test_token(ord, femu_slice_from_cstr("demo-ac"), femu_slice_from_cstr(k_apps[i]), AC_NOW_S,
                                          AC_NOW_S + 60, &arena, &minted));
      d = mac_admit(ord, &arena, FEMU_APPCHECK_SVC_STORAGE, "demo-ac", "GET", FEMU_APPCHECK_BYPASS_NONE, &minted, 1U,
                    mac_now());
      CHECK(d.allowed && d.has_identity);
      obs = mac_obs(ord, &arena, "demo-ac");
      char want[300];
      snprintf(want, sizeof(want), "\"appId\":\"%s\",\"at\"", k_apps[i]);
      CHECK(ac_body_has(obs, want));
    }
    femu_appcheck_destroy(ord);
  }

  /* The counter table holds 1024 keys; a callable beyond them has no key to fold into and is dropped. */
  {
    femu_arena_reset_state(&arena);
    char op[16];
    for (size_t i = 0U; i <= FEMU_APPCHECK_MAX_COUNTER_KEYS_PER_PROJECT; i++) {
      snprintf(op, sizeof(op), "f%04zu", i);
      (void)mac_admit(ac, &arena, FEMU_APPCHECK_SVC_FUNCTIONS, "obs-fn", op, FEMU_APPCHECK_BYPASS_NONE, NULL, 0U,
                      mac_now());
    }
    obs = mac_obs(ac, &arena, "obs-fn");
    CHECK(mac_count(obs, "\"outcome\":") == FEMU_APPCHECK_MAX_COUNTER_KEYS_PER_PROJECT);
    CHECK(ac_body_has(obs, "\"function\":\"f1023\"") && !ac_body_has(obs, "\"function\":\"f1024\"") &&
          !ac_body_has(obs, "\"function\":null"));
  }

  femu_appcheck_destroy(ac);
  femu_arena_destroy(&arena);
}

static void mac_touch(femu_appcheck_t *ac, femu_arena_t *arena, const char *project) {
  (void)mac_admit(ac, arena, FEMU_APPCHECK_SVC_FUNCTIONS, project, "f", FEMU_APPCHECK_BYPASS_NONE, NULL, 0U, mac_now());
}

static bool mac_observed(femu_appcheck_t *ac, femu_arena_t *arena, const char *project) {
  return !ac_body_has(mac_obs(ac, arena, project), "\"observations\":[]");
}

static FEMU_TEST_NOINLINE void test_mut_appcheck_observed_table(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16U));
  char name[32];

  /* 256 projects fit; the 257th displaces the least recently used. */
  {
    femu_appcheck_t *ac = femu_appcheck_create();
    CHECK(ac != NULL);
    for (size_t i = 0U; i < FEMU_APPCHECK_MAX_OBSERVED_PROJECTS; i++) {
      snprintf(name, sizeof(name), "t-%zu", i);
      mac_touch(ac, &arena, name);
    }
    CHECK(mac_observed(ac, &arena, "t-0") && mac_observed(ac, &arena, "t-255"));
    mac_touch(ac, &arena, "t-256");
    CHECK(!mac_observed(ac, &arena, "t-0") && mac_observed(ac, &arena, "t-1") && mac_observed(ac, &arena, "t-256"));
    femu_appcheck_destroy(ac);
  }
  /* The least recently used ring is in the last slot. */
  {
    femu_appcheck_t *ac = femu_appcheck_create();
    CHECK(ac != NULL);
    for (size_t i = 0U; i < FEMU_APPCHECK_MAX_OBSERVED_PROJECTS; i++) {
      snprintf(name, sizeof(name), "t-%zu", i);
      mac_touch(ac, &arena, name);
    }
    for (size_t i = 0U; i + 1U < FEMU_APPCHECK_MAX_OBSERVED_PROJECTS; i++) {
      snprintf(name, sizeof(name), "t-%zu", i);
      mac_touch(ac, &arena, name);
    }
    mac_touch(ac, &arena, "t-new");
    CHECK(!mac_observed(ac, &arena, "t-255") && mac_observed(ac, &arena, "t-0") && mac_observed(ac, &arena, "t-new"));
    femu_appcheck_destroy(ac);
  }
  /* The least recently used ring follows a slot whose last use is exactly one tick later. */
  {
    femu_appcheck_t *ac = femu_appcheck_create();
    CHECK(ac != NULL);
    for (size_t i = 0U; i < FEMU_APPCHECK_MAX_OBSERVED_PROJECTS; i++) {
      snprintf(name, sizeof(name), "t-%zu", i);
      mac_touch(ac, &arena, name);
    }
    mac_touch(ac, &arena, "t-1");
    mac_touch(ac, &arena, "t-0");
    for (size_t i = 2U; i < FEMU_APPCHECK_MAX_OBSERVED_PROJECTS; i++) {
      snprintf(name, sizeof(name), "t-%zu", i);
      mac_touch(ac, &arena, name);
    }
    mac_touch(ac, &arena, "t-new");
    CHECK(!mac_observed(ac, &arena, "t-1") && mac_observed(ac, &arena, "t-0") && mac_observed(ac, &arena, "t-new"));
    femu_appcheck_destroy(ac);
  }
  /* A project ID of 63 bytes opens a ring; one of 64 bytes opens none. A ring under a 64-byte name would
   * fill its name field without a terminator, so the name would run into the next field (the use tick, 1
   * for the first record): the lookup below would then find it. */
  {
    femu_appcheck_t *ac = femu_appcheck_create();
    CHECK(ac != NULL);
    char long_name[80];
    memset(long_name, 'p', 64U);
    long_name[64] = '\0';
    mac_touch(ac, &arena, long_name);
    long_name[64] = '\x01';
    long_name[65] = '\0';
    CHECK(!mac_observed(ac, &arena, long_name));
    long_name[63] = '\0';
    mac_touch(ac, &arena, long_name);
    CHECK(mac_observed(ac, &arena, long_name));
    femu_appcheck_destroy(ac);
  }
  femu_arena_destroy(&arena);
}

/* A request through the Auth gate; `true` when it may proceed. */
static bool mac_gate_auth(femu_appcheck_t *ac, femu_arena_t *arena, const char *path, bool admin, femu_slice_t *body) {
  femu_http1_req_t req;
  mac_req(&req, "POST", femu_slice_from_cstr(path));
  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  CHECK(femu_rest_split_and_decode_path(req.path_raw, arena, &rp) == FEMU_WIRE_OK);
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  *body = femu_slice_from_cstr("");
  bool ok = femu_appcheck_gate_auth_http1(ac, &req, &rp, femu_slice_from_cstr("demo-def"), admin, mac_now(), arena, &st,
                                          &rsn, &ct, body);
  if (!ok) CHECK(st == 403U && strcmp(rsn, "Forbidden") == 0 && strcmp(ct, "application/json") == 0);
  return ok;
}

static bool mac_gate_storage(femu_appcheck_t *ac,
                             femu_arena_t *arena,
                             const femu_http1_req_t *req,
                             bool json_api,
                             femu_slice_t *body) {
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  *body = femu_slice_from_cstr("");
  bool ok = femu_appcheck_gate_storage_http1(ac, req, femu_slice_from_cstr("demo-ac"), json_api, false, mac_now(), arena,
                                             &st, &rsn, &ct, body);
  if (!ok) CHECK(st == 403U);
  return ok;
}

static bool mac_gate_firestore(femu_appcheck_t *ac,
                               femu_arena_t *arena,
                               const femu_http1_req_t *req,
                               const char *custom,
                               femu_slice_t *body) {
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  *body = femu_slice_from_cstr("");
  return femu_appcheck_gate_firestore_http1(ac, req, femu_slice_from_cstr("demo-ac"), femu_slice_from_cstr(custom), false,
                                            mac_now(), arena, &st, &rsn, &ct, body);
}

/* The last observation of `project`, from its operation on. */
static bool mac_last_obs_has(femu_appcheck_t *ac, femu_arena_t *arena, const char *project, const char *needle) {
  femu_slice_t obs = mac_obs(ac, arena, project);
  size_t last = 0U;
  for (size_t i = 0U; i + 12U <= obs.len; i++) {
    if (memcmp(obs.ptr + i, "\"operation\":", 12U) == 0) last = i;
  }
  return ac_body_has(femu_slice_from_bytes(obs.ptr + last, obs.len - last), needle);
}

#define MAC_DENY(msg, extra) "{\"error\":{\"code\":403,\"message\":\"" msg "\"" extra "}}"
#define MAC_ERRORS(msg) ",\"errors\":[{\"message\":\"" msg "\",\"domain\":\"global\",\"reason\":\"forbidden\"}]"
#define MAC_INVALID "App Check token is invalid."

static FEMU_TEST_NOINLINE void test_mut_appcheck_gates(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 18U));
  femu_appcheck_t *ac = femu_appcheck_create();
  char err[256];
  CHECK(ac != NULL && mac_configure(ac, k_mac_enforced, err, sizeof(err)));
  femu_slice_t token = ac_exchange(ac, &arena, "demo-ac", AC_APP);
  femu_slice_t body;
  femu_http1_req_t req;

  /* Auth: which paths are Auth routes, which project and operation they name, and who may bypass. */
#define MAC_AUTH_REQUIRED "App Check token is required by this project's Firebase Authentication enforcement."
  CHECK(!mac_gate_auth(ac, &arena, "/emulator/v1/projects/demo-ac/accounts", false, &body));
  CHECK(ac_body_is(body, MAC_DENY(MAC_AUTH_REQUIRED, ",\"status\":\"PERMISSION_DENIED\",\"reason\":\"APP_CHECK_REQUIRED\"" MAC_ERRORS(MAC_AUTH_REQUIRED))));
  CHECK(mac_last_obs_has(ac, &arena, "demo-ac", "\"operation\":\"accounts\",\"mode\":\"enforced\",\"category\":\"missing\""));
  CHECK(mac_gate_auth(ac, &arena, "/emulator/v1/projects/demo-ac/accounts", true, &body));
  CHECK(mac_last_obs_has(ac, &arena, "demo-ac", "\"category\":\"bypass\""));
  CHECK(mac_gate_auth(ac, &arena, "/emulator/v1/projects/demo-ac", false, &body));
  CHECK(!mac_gate_auth(ac, &arena, "/v1/projects/demo-q:queryAccounts", false, &body));
  CHECK(mac_last_obs_has(ac, &arena, "demo-q", "\"operation\":\"queryAccounts\""));
  CHECK(mac_gate_auth(ac, &arena, "/v1/projects/demo-q:queryAccounts", true, &body));
  CHECK(mac_gate_auth(ac, &arena, "/v1/projects:queryAccounts", false, &body));
  CHECK(!mac_gate_auth(ac, &arena, "/v1/projects/demo-r/accounts", false, &body));
  CHECK(mac_last_obs_has(ac, &arena, "demo-r", "\"operation\":\"accounts\""));
  CHECK(!mac_gate_auth(ac, &arena, "/v1/accounts:x", false, &body));
  CHECK(mac_last_obs_has(ac, &arena, "demo-def", "\"operation\":\"x\""));
  CHECK(!mac_gate_auth(ac, &arena, "/identitytoolkit.googleapis.com/v1/accounts:signUp", false, &body));
  CHECK(mac_last_obs_has(ac, &arena, "demo-def", "\"operation\":\"signUp\""));
  CHECK(!mac_gate_auth(ac, &arena, "/v1/token", false, &body));
  CHECK(mac_last_obs_has(ac, &arena, "demo-def", "\"operation\":\"token\""));
  CHECK(mac_gate_auth(ac, &arena, "/v1/other", false, &body));
  /* Segments past the count are never read: each of these paths is not an Auth route by its counted segments,
   * whatever the array holds after them. */
  {
    static const struct {
      size_t count;
      const char *segs[4];
    } k_past[] = {
        {0U, {"identitytoolkit.googleapis.com", "v1", "accounts", NULL}},
        {1U, {"v1", "accounts", NULL, NULL}},
        {3U, {"v1", "projects", "demo-past", "accounts"}},
    };
    for (size_t i = 0U; i < sizeof(k_past) / sizeof(k_past[0]); i++) {
      femu_http1_req_t past_req;
      mac_req(&past_req, "POST", femu_slice_from_cstr("/past"));
      femu_rest_path_t rp;
      memset(&rp, 0, sizeof(rp));
      rp.segment_count = k_past[i].count;
      for (size_t k = 0U; k < 4U; k++) {
        if (k_past[i].segs[k] != NULL) rp.segments[k] = femu_slice_from_cstr(k_past[i].segs[k]);
      }
      rp.custom_method = femu_slice_from_cstr(i == 0U ? "signUp" : "");
      uint16_t st = 0U;
      const char *rsn = NULL, *ct = NULL;
      CHECK(femu_appcheck_gate_auth_http1(ac, &past_req, &rp, femu_slice_from_cstr("demo-def"), false, mac_now(), &arena,
                                          &st, &rsn, &ct, &body));
    }
  }

  /* Firestore uses a normalized REST operation unless routing supplies a custom method, however short.
   * The header name is matched case-insensitively and in full, wherever it is among the headers. */
#define MAC_FS_REQUIRED "App Check token is required by this project's Cloud Firestore enforcement."
  mac_req(&req, "GET", femu_slice_from_cstr("/v1/projects/demo-ac/databases/(default)/documents/a/b"));
  CHECK(!mac_gate_firestore(ac, &arena, &req, "", &body));
  CHECK(ac_body_is(body, MAC_DENY(MAC_FS_REQUIRED, ",\"status\":\"PERMISSION_DENIED\"")));
  CHECK(mac_last_obs_has(ac, &arena, "demo-ac", "\"operation\":\"get\""));
  CHECK(!mac_gate_firestore(ac, &arena, &req, "x", &body));
  CHECK(mac_last_obs_has(ac, &arena, "demo-ac", "\"operation\":\"x\""));
  CHECK(!mac_gate_firestore(ac, &arena, &req, "runQuery", &body));
  CHECK(mac_last_obs_has(ac, &arena, "demo-ac", "\"operation\":\"runQuery\""));
  mac_hdr(&req, "x-firebase-appchecz", token);
  CHECK(!mac_gate_firestore(ac, &arena, &req, "", &body));
  CHECK(ac_body_is(body, MAC_DENY(MAC_FS_REQUIRED, ",\"status\":\"PERMISSION_DENIED\"")));
  mac_hdr(&req, "X-FireBase-AppCheck", token); /* the last header */
  CHECK(mac_gate_firestore(ac, &arena, &req, "", &body));
  /* Nothing past the count is read. */
  req.headers[req.header_count].name = femu_slice_from_cstr("x-firebase-appcheck");
  req.headers[req.header_count].value = femu_slice_from_cstr("junk");
  CHECK(mac_gate_firestore(ac, &arena, &req, "", &body));
  mac_req(&req, "GET", femu_slice_from_cstr("/x"));
  mac_hdr(&req, "x-firebase-appcheck", femu_slice_from_cstr("junk"));
  CHECK(!mac_gate_firestore(ac, &arena, &req, "", &body));
  CHECK(ac_body_is(body, MAC_DENY(MAC_INVALID, ",\"status\":\"PERMISSION_DENIED\"")));

  /* Storage: the Firebase shape and the JSON API shape, for a missing and an invalid credential. */
#define MAC_ST_REQUIRED "App Check token is required by this project's Cloud Storage enforcement."
  mac_req(&req, "GET", femu_slice_from_cstr("/v0/b/b/o/x"));
  CHECK(!mac_gate_storage(ac, &arena, &req, false, &body));
  CHECK(ac_body_is(body, MAC_DENY(MAC_ST_REQUIRED, ",\"status\":\"PERMISSION_DENIED\",\"reason\":\"APP_CHECK_REQUIRED\"")));
  mac_hdr(&req, "Host", femu_slice_from_cstr("evil.example"));
  CHECK(!mac_gate_storage(ac, &arena, &req, true, &body));
  CHECK(ac_body_is(body, MAC_DENY(MAC_ST_REQUIRED, ",\"reason\":\"APP_CHECK_REQUIRED\"" MAC_ERRORS(MAC_ST_REQUIRED))));
  mac_hdr(&req, "X-Firebase-AppCheck", femu_slice_from_cstr("junk"));
  CHECK(!mac_gate_storage(ac, &arena, &req, false, &body));
  CHECK(ac_body_is(body, MAC_DENY(MAC_INVALID, ",\"status\":\"PERMISSION_DENIED\",\"reason\":\"APP_CHECK_INVALID\"")));
  CHECK(!mac_gate_storage(ac, &arena, &req, true, &body));
  CHECK(ac_body_is(body, MAC_DENY(MAC_INVALID, ",\"reason\":\"APP_CHECK_INVALID\"" MAC_ERRORS(MAC_INVALID))));

  /* Server-side JSON API shape under `loopback`: one loopback Host (a port allowed), and no non-empty browser
   * header, no second browser header and no `Firebase` credential. */
  {
    static const char k_host_at[] = "localhost@x";
    struct {
      const char *name;
      const char *value;
      const char *name2;
      const char *value2;
      bool server_side;
    } k_shapes[] = {
        {NULL, NULL, NULL, NULL, true},
        {"Origin", "", NULL, NULL, true},
        {"Origin", "", "origin", "", false},
        {"Origin", "x", NULL, NULL, false},
        {"Cookie", "a=b", NULL, NULL, false},
        {"Referer", "", NULL, NULL, true},
        {"AuthoriZation", "Firebase abc", NULL, NULL, false},
        {"Authorization", "Bearer owner", NULL, NULL, true},
        {"Authorization", "Bearer owner", "authorization", "Bearer owner", false},
        {"Authorization", " \tFirebase abc", NULL, NULL, false},
        {"Authorization", "Firebase", NULL, NULL, false},
        {"Authorization", "Firebase\tabc", NULL, NULL, false},
        {"Authorization", "   ", NULL, NULL, true},
    };
    for (size_t i = 0U; i < sizeof(k_shapes) / sizeof(k_shapes[0]); i++) {
      mac_req(&req, "GET", femu_slice_from_cstr("/storage/v1/b/b/o"));
      if (k_shapes[i].name != NULL) mac_hdr(&req, k_shapes[i].name, femu_slice_from_cstr(k_shapes[i].value));
      if (k_shapes[i].name2 != NULL) mac_hdr(&req, k_shapes[i].name2, femu_slice_from_cstr(k_shapes[i].value2));
      mac_hdr(&req, "Host", femu_slice_from_cstr("localhost:9199"));
      if (mac_gate_storage(ac, &arena, &req, true, &body) != k_shapes[i].server_side) {
        fprintf(stderr, "shape %zu\n", i);
        CHECK(false);
      }
    }
    /* A host followed in memory by `@` is still the host alone; a second Host past the count is not read. */
    mac_req(&req, "GET", femu_slice_from_cstr("/storage/v1/b/b/o"));
    mac_hdr(&req, "Host", femu_slice_from_bytes((const uint8_t *)k_host_at, 9U));
    req.headers[1].name = femu_slice_from_cstr("host");
    req.headers[1].value = femu_slice_from_cstr("localhost");
    CHECK(mac_gate_storage(ac, &arena, &req, true, &body));
    CHECK(mac_last_obs_has(ac, &arena, "demo-ac", "\"category\":\"bypass\""));
    /* A `Firebase` scheme that ends the value is still the scheme, and the byte after the value is not part
     * of it. */
    static const char k_fb_x[] = "Firebasex";
    mac_req(&req, "GET", femu_slice_from_cstr("/storage/v1/b/b/o"));
    mac_hdr(&req, "Authorization", femu_slice_from_bytes((const uint8_t *)k_fb_x, 8U));
    mac_hdr(&req, "Host", femu_slice_from_cstr("localhost"));
    CHECK(!mac_gate_storage(ac, &arena, &req, true, &body));

    /* Loopback authorities (reference `loopback::authority_is_loopback`): `localhost`, 127.0.0.0/8 and `[::1]`, each
     * with an optional port read as a `u16`. */
    static const struct {
      const char *host;
      bool loopback;
    } k_hosts[] = {
        {"[::1]", true},       {"[::1]:9199", true},  {"[::1]x", false},      {"[::2]", false},
        {"[::1", false},       {"[::1x", false},      {"[", false},           {"localhost:0", true},
        {"localhost:9", true}, {"LocalHost", true},   {"127.0.0.1:80", true}, {"localhost:/", false},
        {"localhost::", false}, {"localhost:8x", false}, {"localhost:", false}, {"127.0.0.2", true},
        {"127.255.0.9:65535", true}, {"128.0.0.1", false}, {"localhost:65536", false}, {"localhost:+80", true},
        {"127.0.0.01", false}, {"127.0.0", false}, {"127.0.0.1.1", false}, {"[0:0:0:0:0:0:0:1]", true},
        {"[::0:1]:80", true}, {"[::1]:", false}, {"[::1]:x", false}, {"[::ffff:127.0.0.1]", false},
        {"[1::]", false}, {"[::1::]", false}, {"[0:0:0:0:0:0:0:0:1]", false}, {"", false}, {"user@localhost", false},
        {"[::]", false}, {"[::00001]", false}, {"[0::1]", true}, {"[::1:]", false}, {"[:1]", false},
        /* Mutation survivors: the octet bound, the IPv4 tail's position, the group count with and without `::`,
         * the last group checked, a four-digit group. */
        {"127.0.0.255", true}, {"127.0.0.256", false}, {"127.256.0.1", false},
        {"[0:0:0:0:0:0:0.0.0.1]", true}, {"[0:0:0:0:0:0:0:0.0.0.1]", false}, {"[::0.0.0.1]", true},
        {"[0::0:0:0:0:0:1]", true}, {"[0:0:0:0::0:0:0:1]", false}, {"[0:0:0:0:0:0:1:1]", false},
        {"[::0001]", true}, {"[1:0:0:0:0:0:0:1]", false},
    };
    for (size_t i = 0U; i < sizeof(k_hosts) / sizeof(k_hosts[0]); i++) {
      mac_req(&req, "GET", femu_slice_from_cstr("/storage/v1/b/b/o"));
      mac_hdr(&req, "Host", femu_slice_from_cstr(k_hosts[i].host));
      if (mac_gate_storage(ac, &arena, &req, true, &body) != k_hosts[i].loopback) {
        fprintf(stderr, "host %s\n", k_hosts[i].host);
        CHECK(false);
      }
    }
  }
  /* Under `capability` the server-side shape bypasses only an unenforced mode, where it is still classified. */
  {
    femu_appcheck_t *cap = femu_appcheck_create();
    CHECK(cap != NULL);
    CHECK(mac_configure(cap, "{\"appCheck\":{\"enabled\":true,\"storageServerRequests\":\"capability\",\"services\":{\"storage\":\"enforced\"}}}",
                        err, sizeof(err)));
    mac_req(&req, "GET", femu_slice_from_cstr("/storage/v1/b/b/o"));
    mac_hdr(&req, "Host", femu_slice_from_cstr("localhost"));
    CHECK(!mac_gate_storage(cap, &arena, &req, true, &body));
    CHECK(mac_configure(cap, "{\"appCheck\":{\"enabled\":true,\"storageServerRequests\":\"capability\",\"services\":{\"storage\":\"unenforced\"}}}",
                        err, sizeof(err)));
    CHECK(mac_gate_storage(cap, &arena, &req, true, &body));
    CHECK(mac_last_obs_has(cap, &arena, "demo-ac", "\"category\":\"bypass\""));
    femu_appcheck_destroy(cap);
  }

  /* Header values: `!` and `~` are visible ASCII and reach the verifier, DEL does not. */
  {
    char buf[2048];
    CHECK(token.len + 2U < sizeof(buf));
    memcpy(buf, token.ptr, token.len);
    static const struct {
      char c;
      femu_appcheck_failure_t failure;
    } k_tail[] = {{'!', FEMU_APPCHECK_FAIL_BAD_SIGNATURE},
                  {'~', FEMU_APPCHECK_FAIL_BAD_SIGNATURE},
                  {'\x7f', FEMU_APPCHECK_FAIL_MALFORMED},
                  {'.', FEMU_APPCHECK_FAIL_MALFORMED}};
    for (size_t i = 0U; i < sizeof(k_tail) / sizeof(k_tail[0]); i++) {
      buf[token.len] = k_tail[i].c;
      femu_slice_t v = femu_slice_from_bytes((const uint8_t *)buf, token.len + 1U);
      femu_appcheck_decision_t d =
          mac_admit(ac, &arena, FEMU_APPCHECK_SVC_STORAGE, "demo-ac", "GET", FEMU_APPCHECK_BYPASS_NONE, &v, 1U, mac_now());
      CHECK(!d.allowed && d.failure == k_tail[i].failure);
    }
    /* The framing scan stops at the token's end, whatever follows it in memory. */
    buf[token.len] = '.';
    CHECK(ac_verify(ac, &arena, femu_slice_from_bytes((const uint8_t *)buf, token.len), "demo-ac", AC_NOW_S) ==
          FEMU_APPCHECK_FAIL_NONE);
  }

  /* A token valid for one second. */
  {
    char epoch[33];
    CHECK(femu_appcheck_project_epoch_text(ac, femu_slice_from_cstr("demo-ac"), epoch));
    femu_slice_t brief = ac_forge(ac, &arena, "https://firebaseappcheck.googleapis.com/1234567890",
                                  "[\"projects/1234567890\",\"projects/demo-ac\"]", AC_APP, epoch, AC_NOW_S, AC_NOW_S + 1);
    CHECK(ac_verify(ac, &arena, brief, "demo-ac", AC_NOW_S) == FEMU_APPCHECK_FAIL_NONE);

    /* A token of exactly the largest size verifies, as a header value too. */
    femu_slice_t seg[3];
    ac_split(token, seg);
    size_t target = FEMU_APPCHECK_MAX_TOKEN_BYTES - 2U - seg[0].len - seg[2].len; /* encoded payload length */
    CHECK(target % 4U != 1U);
    size_t raw_len = (target / 4U) * 3U + (target % 4U == 0U ? 0U : target % 4U - 1U);
    static char payload[FEMU_APPCHECK_MAX_TOKEN_BYTES];
    int pn = snprintf(payload, sizeof(payload),
                      "{\"aud\":[\"projects/1234567890\",\"projects/demo-ac\"],\"exp\":%lld,\"fireemu_epoch\":\"%s\","
                      "\"iat\":%lld,\"iss\":\"https://firebaseappcheck.googleapis.com/1234567890\",\"jti\":\"t\","
                      "\"sub\":\"" AC_APP "\",\"pad\":\"",
                      (long long)(AC_NOW_S + 60), epoch, (long long)AC_NOW_S);
    CHECK(pn > 0 && (size_t)pn + 2U < raw_len);
    memset(payload + pn, 'z', raw_len - (size_t)pn - 2U);
    memcpy(payload + raw_len - 2U, "\"}", 2U);
    femu_slice_t big;
    CHECK(femu_appcheck_sign_payload(ac, femu_slice_from_bytes((const uint8_t *)payload, raw_len), &arena, &big));
    CHECK(big.len == FEMU_APPCHECK_MAX_TOKEN_BYTES);
    CHECK(ac_verify(ac, &arena, big, "demo-ac", AC_NOW_S) == FEMU_APPCHECK_FAIL_NONE);
    femu_appcheck_decision_t d =
        mac_admit(ac, &arena, FEMU_APPCHECK_SVC_STORAGE, "demo-ac", "GET", FEMU_APPCHECK_BYPASS_NONE, &big, 1U, mac_now());
    CHECK(d.allowed && d.has_identity);
  }

  femu_appcheck_destroy(ac);
  femu_arena_destroy(&arena);
}

/* One App Check route; the path is a slice, so a test can place bytes just past it. */
static uint16_t mac_route(femu_appcheck_t *ac,
                          femu_arena_t *arena,
                          bool control,
                          const char *method,
                          femu_slice_t path,
                          const char *body,
                          femu_slice_t *out_body) {
  femu_http1_req_t req;
  mac_req(&req, method, path);
  req.body = femu_slice_from_cstr(body != NULL ? body : "");
  uint16_t st = 0U;
  const char *rsn = NULL;
  *out_body = femu_slice_from_cstr("");
  if (!femu_appcheck_handle_http1(ac, &req, control, femu_slice_from_cstr("demo-ac"), mac_now(), arena, &st, &rsn,
                                  out_body)) {
    return 0U;
  }
  return st;
}

#define MAC_TOKENS "/emulator/v1/projects/demo-ac/apps/" AC_APP "/debugTokens"
#define MAC_EXCHANGE "/v1/projects/demo-ac/apps/" AC_APP ":exchangeDebugToken"
#define MAC_SECRET_A "aaaaaaaa-0000-4000-8000-00000000000a"
#define MAC_SECRET_B "bbbbbbbb-0000-4000-8000-00000000000b"

static FEMU_TEST_NOINLINE void test_mut_appcheck_routes_and_tokens(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16U));
  femu_appcheck_t *ac = femu_appcheck_create();
  char err[256];
  CHECK(ac != NULL && mac_configure(ac, k_ac_config, err, sizeof(err)));
  femu_slice_t body;

  /* Route shapes. */
  CHECK(femu_appcheck_is_route(femu_slice_from_cstr("/v1/projects/p/apps/x:exchangeDebugToken")));
  CHECK(!femu_appcheck_is_route(femu_slice_from_cstr("/v1/projects/p/apps/nocolon")));
  CHECK(!femu_appcheck_is_route(femu_slice_from_cstr("/emulator/v1/projects/p/apps/a/debugTokens/dbg-1/")));
  {
    static const char k_slash_after[] = "/v1/projects/p/apps/x:exchangeDebugToken/";
    CHECK(femu_appcheck_is_route(femu_slice_from_bytes((const uint8_t *)k_slash_after, sizeof(k_slash_after) - 2U)));
  }

  /* Path segments are percent-decoded with upper- and lower-case hexadecimal digits; anything else is no
   * escape. */
  CHECK(mac_route(ac, &arena, true, "GET",
                  femu_slice_from_cstr("/emulator/v1/projects/12345678%39%30/apps/1%3a1234567890%3Aweb:c%6fnf%6Frmance/debugTokens"),
                  NULL, &body) == 200U);
  static const char *const k_bad_escapes[] = {
      "/emulator/v1/projects/demo-ac/apps/1%3:1234567890:web:conformance/debugTokens",
      "/emulator/v1/projects/12345678%3`0/apps/" AC_APP "/debugTokens",
      "/emulator/v1/projects/12345678%3@0/apps/" AC_APP "/debugTokens",
      "/emulator/v1/projects/123456789%2G/apps/" AC_APP "/debugTokens",
      "/emulator/v1/projects/123456789%3g/apps/" AC_APP "/debugTokens",
  };
  for (size_t i = 0U; i < sizeof(k_bad_escapes) / sizeof(k_bad_escapes[0]); i++) {
    CHECK(mac_route(ac, &arena, true, "GET", femu_slice_from_cstr(k_bad_escapes[i]), NULL, &body) == 404U);
  }

  /* A supplied debug token is a canonical UUIDv4: the neighbours of each digit range are refused. */
  static const char *const k_bad_tokens[] = {
      "{\"debugToken\":\"@eadbeef-0000-4000-8000-000000000001\"}",
      "{\"debugToken\":\"Geadbeef-0000-4000-8000-000000000001\"}",
      "{\"debugToken\":\"/eadbeef-0000-4000-8000-000000000001\"}",
      "{\"debugToken\":\":eadbeef-0000-4000-8000-000000000001\"}",
      "{\"debugToken\":\"`eadbeef-0000-4000-8000-000000000001\"}",
      "{\"debugToken\":\"geadbeef-0000-4000-8000-000000000001\"}",
  };
  for (size_t i = 0U; i < sizeof(k_bad_tokens) / sizeof(k_bad_tokens[0]); i++) {
    CHECK(ac_http(ac, &arena, true, "POST", MAC_TOKENS, k_bad_tokens[i], &body) == 400U);
  }

  /* Two registered tokens: listed as a JSON array of two, then the last one deleted stops working although
   * its bytes stay behind in the table, and deleting it again finds nothing. */
  CHECK(ac_http(ac, &arena, true, "POST", MAC_TOKENS, "{\"debugToken\":\"" MAC_SECRET_A "\"}", &body) == 200U);
  CHECK(ac_body_has(body, "\"tokenId\":\"dbg-1\""));
  CHECK(ac_http(ac, &arena, true, "POST", MAC_TOKENS, "{\"debugToken\":\"" MAC_SECRET_B "\"}", &body) == 200U);
  CHECK(ac_body_has(body, "\"tokenId\":\"dbg-2\""));
  CHECK(ac_http(ac, &arena, true, "GET", MAC_TOKENS, NULL, &body) == 200U);
  {
    femu_json_val_t doc;
    CHECK(femu_json_parse(body, &arena, &doc) == FEMU_JSON_OK && doc.kind == FEMU_JSON_OBJECT);
    const femu_json_val_t *list = femu_json_object_get(&doc, femu_slice_from_cstr("debugTokens"));
    CHECK(list != NULL && list->kind == FEMU_JSON_ARRAY && list->u.array_val.count == 2U);
  }
  CHECK(ac_http(ac, &arena, false, "POST", MAC_EXCHANGE, "{\"debugToken\":\"" MAC_SECRET_B "\"}", &body) == 200U);
  {
    /* A trailing escape that the path does not finish is malformed even if a digit follows in memory. */
    static const char k_cut[] = MAC_TOKENS "/dbg-%32";
    CHECK(mac_route(ac, &arena, true, "DELETE", femu_slice_from_bytes((const uint8_t *)k_cut, sizeof(k_cut) - 2U), NULL,
                    &body) == 404U);
    CHECK(ac_body_has(body, "no such App Check app"));
  }
  CHECK(ac_http(ac, &arena, true, "DELETE", MAC_TOKENS "/dbg-%32", NULL, &body) == 200U);
  CHECK(ac_body_is(body, "{\"deleted\":true,\"tokenId\":\"dbg-2\"}"));
  CHECK(ac_http(ac, &arena, false, "POST", MAC_EXCHANGE, "{\"debugToken\":\"" MAC_SECRET_B "\"}", &body) == 403U);
  CHECK(ac_http(ac, &arena, false, "POST", MAC_EXCHANGE, "{\"debugToken\":\"" MAC_SECRET_A "\"}", &body) == 200U);
  CHECK(ac_http(ac, &arena, true, "DELETE", MAC_TOKENS "/dbg-2", NULL, &body) == 404U);
  CHECK(ac_body_has(body, "no such debug token"));
  CHECK(ac_http(ac, &arena, true, "GET", MAC_TOKENS, NULL, &body) == 200U);
  CHECK(mac_count(body, "\"tokenId\"") == 1U && ac_body_has(body, "\"tokenId\":\"dbg-1\""));
  /* The variant nibble is one of `89ab`: `a` and `b` are accepted, `7` and `c` are not. */
  static const struct {
    const char *body;
    uint16_t status;
  } k_variants[] = {
      {"{\"debugToken\":\"cccccccc-0000-4000-a000-00000000000c\"}", 200U},
      {"{\"debugToken\":\"dddddddd-0000-4000-B000-00000000000d\"}", 200U},
      {"{\"debugToken\":\"eeeeeeee-0000-4000-7000-00000000000e\"}", 400U},
      {"{\"debugToken\":\"ffffffff-0000-4000-c000-00000000000f\"}", 400U},
  };
  for (size_t i = 0U; i < sizeof(k_variants) / sizeof(k_variants[0]); i++) {
    CHECK(ac_http(ac, &arena, true, "POST", MAC_TOKENS, k_variants[i].body, &body) == k_variants[i].status);
  }

  /* The protobuf spellings may repeat the JSON ones when they agree. */
  CHECK(ac_http(ac, &arena, false, "POST", MAC_EXCHANGE,
                "{\"debugToken\":\"" AC_SECRET "\",\"debug_token\":\"" AC_SECRET "\",\"limitedUse\":false,\"limited_use\":false}",
                &body) == 200U);
  /* The two spellings agree when their values are equal as serde_json values (`Value: PartialEq`), not when they
   * serialize alike: an equal pair falls through to the type check, an unequal one is refused as conflicting.
   * serde_json keeps integers and floats apart (`1` is not `1.0`), compares floats by value (`0.0` is `-0.0`),
   * compares strings after unescaping and objects by key regardless of order (the last duplicate wins), and
   * compares arrays in order. */
  static const struct {
    const char *json_value;
    const char *proto_value;
    bool equal;
  } k_spellings[] = {
      {"0.0", "-0.0", true},
      {"1.5", "1.50", true},
      {"1e2", "100.0", true},
      {"1", "1.0", false},
      {"1", "2", false},
      {"\"a\"", "\"\\u0061\"", true},
      {"\"a\"", "\"b\"", false},
      {"{\"a\":1,\"b\":[true,null]}", "{\"b\":[true,null],\"a\":1}", true},
      {"{\"a\":1,\"a\":2}", "{\"a\":2}", true},
      {"{\"a\":1}", "{\"a\":1,\"b\":1}", false},
      {"[1,2]", "[2,1]", false},
      {"[1,2]", "[1,2,3]", false},
      {"null", "null", true},
      {"null", "false", false},
  };
  for (size_t i = 0U; i < sizeof(k_spellings) / sizeof(k_spellings[0]); i++) {
    char exchange[512];
    (void)snprintf(exchange, sizeof(exchange), "{\"debugToken\":\"" AC_SECRET "\",\"limitedUse\":%s,\"limited_use\":%s}",
                   k_spellings[i].json_value, k_spellings[i].proto_value);
    femu_arena_reset_state(&arena);
    CHECK(ac_http(ac, &arena, false, "POST", MAC_EXCHANGE, exchange, &body) == 400U);
    CHECK(ac_body_has(body, k_spellings[i].equal ? "limitedUse must be a boolean"
                                                 : "conflicting limitedUse and limited_use"));
  }
  femu_arena_reset_state(&arena);
  /* The token spellings agree after unescaping too: the exchange goes through. */
  femu_arena_reset_state(&arena);
  CHECK(ac_http(ac, &arena, false, "POST", MAC_EXCHANGE,
                "{\"debugToken\":\"" AC_SECRET "\",\"debug_token\":\"\\u0064eadbeef-0000-4000-8000-000000000001\"}",
                &body) == 200U);

  /* A failed exchange is observed under the project it named. */
  femu_arena_reset_state(&arena);
  CHECK(ac_http(ac, &arena, false, "POST", MAC_EXCHANGE, "{\"debugToken\":\"00000000-0000-4000-8000-000000000000\"}",
                &body) == 403U);
  CHECK(mac_last_obs_has(ac, &arena, "demo-ac",
                         "\"operation\":\"exchangeDebugToken\",\"mode\":\"off\",\"category\":\"invalid\",\"reason\":"
                         "\"APP_CHECK_UNKNOWN_APP\",\"appId\":\"unknown\""));

  /* The test mint: twice for a configured app, and a synthetic project number for an unconfigured project
   * (the first eight bytes of SHA-256 of its ID). */
  {
    femu_slice_t minted;
    for (size_t i = 0U; i < 2U; i++) {
      CHECK(femu_appcheck_mint_test_token(ac, femu_slice_from_cstr("demo-ac"), femu_slice_from_cstr(AC_APP), AC_NOW_S,
                                          AC_NOW_S + 60, &arena, &minted));
      CHECK(ac_verify(ac, &arena, minted, "demo-ac", AC_NOW_S) == FEMU_APPCHECK_FAIL_NONE);
    }
    CHECK(femu_appcheck_mint_test_token(ac, femu_slice_from_cstr("demo-mint"), femu_slice_from_cstr("m"), AC_NOW_S,
                                        AC_NOW_S + 60, &arena, &minted));
    femu_slice_t seg[3], raw;
    ac_split(minted, seg);
    CHECK(femu_base64url_decode(seg[1], &arena, &raw) == FEMU_CRYPTO_OK);
    CHECK(ac_body_has(raw, "\"iss\":\"https://firebaseappcheck.googleapis.com/2196062341761944867\""));
  }

  /* `debugTokens: "any"`: the same standard app exchanges more than once. */
  {
    femu_appcheck_t *open = femu_appcheck_create();
    CHECK(open != NULL && mac_configure(open, "{\"appCheck\":{\"enabled\":true,\"debugTokens\":\"any\"}}", err, sizeof(err)));
    for (size_t i = 0U; i < 2U; i++) {
      CHECK(ac_http(open, &arena, false, "POST", "/v1/projects/demo-ac/apps/1:1234567890:web:fresh:exchangeDebugToken",
                    "{\"debugToken\":\"" AC_SECRET "\"}", &body) == 200U);
    }
    femu_appcheck_destroy(open);
  }

  femu_appcheck_destroy(ac);
  femu_arena_destroy(&arena);
}

/* --- Storage --- */

/* Loads rules that let every read through `read_cond` and every write through. */
static void mst_rules(sp_world_t *w, const char *read_cond) {
  char src[4096];
  int n = snprintf(src, sizeof(src),
                   "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
                   "    match /{all=**} { allow read: if %s; allow write: if true; }\n  }\n}\n",
                   read_cond);
  CHECK(n > 0 && (size_t)n < sizeof(src));
  CHECK(femu_services_set_storage_rules(w->svc, femu_slice_from_bytes((const uint8_t *)src, (size_t)n), NULL, NULL) ==
        FEMU_CEL_OK);
}

/* One request on the Storage port with the project as a slice, so a test can place bytes just past it. */
static uint16_t mst_call(sp_world_t *w, femu_slice_t project, const char *method, const char *path, const char *query,
                         const femu_http_header_t *hdrs, size_t hdr_cnt, femu_slice_t body) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query != NULL ? query : "");
  for (size_t i = 0U; i < hdr_cnt; i++) req.headers[i] = hdrs[i];
  req.header_count = hdr_cnt;
  req.body = body;
  const char *rsn = NULL;
  w->status = 0U;
  w->ct = NULL;
  w->xhc = 0U;
  CHECK(femu_test_storage_serve(w->svc, &req, project, femu_i128_from_sec_nanos(1700002000LL, 0U), w->arena, &w->status,
                                 &rsn, &w->ct, w->xh, 16U, &w->xhc, &w->body, true));
  return w->status;
}

/* An anonymous or credentialed Firebase-dialect metadata read of `path` under `read_cond`. */
static uint16_t mst_read(sp_world_t *w, const char *read_cond, const char *path, femu_slice_t authorization) {
  mst_rules(w, read_cond);
  femu_http_header_t h = {femu_slice_from_cstr("Authorization"), authorization};
  return sp_call(w, "GET", path, "", &h, authorization.ptr != NULL ? 1U : 0U, femu_slice_from_cstr(""));
}

static bool mst_field(const sp_world_t *w, const char *key, char *out, size_t cap) {
  static char body[16384];
  if (w->body.len >= sizeof(body)) return false;
  memcpy(body, w->body.ptr, w->body.len);
  body[w->body.len] = '\0';
  return m6_json_extract_string_field(body, key, out, cap);
}

static size_t mst_b64_len(size_t n) { return (n * 4U + 2U) / 3U; }

/* An unsigned (`alg: none`) token of exactly `target` bytes: `claims_head` (an open JSON object) gets a padding
 * claim, and the header is chosen so that the encoded length can land on the target. */
static const char *mst_sized_token(femu_arena_t *arena, const char *claims_head, size_t target) {
  static const char *const k_headers[] = {"{\"alg\":\"none\",\"typ\":\"JWT\"}", "{\"alg\":\"none\"}",
                                          "{\"alg\":\"none\",\"typ\":\"JW\"}"};
  size_t head = strlen(claims_head);
  for (size_t h = 0U; h < sizeof(k_headers) / sizeof(k_headers[0]); h++) {
    size_t hl = mst_b64_len(strlen(k_headers[h]));
    for (size_t k = 0U; hl + 2U + mst_b64_len(head + 8U + k) <= target; k++) {
      if (hl + 2U + mst_b64_len(head + 8U + k) != target) continue;
      char *claims = (char *)femu_arena_alloc(arena, head + 9U + k);
      CHECK(claims != NULL);
      memcpy(claims, claims_head, head);
      memcpy(claims + head, ",\"p\":\"", 6U);
      memset(claims + head + 6U, 'q', k);
      memcpy(claims + head + 6U + k, "\"}", 3U);
      const char *tok = it_unsigned(arena, k_headers[h], claims);
      CHECK(strlen(tok) == target);
      return tok;
    }
  }
  CHECK(false);
  return "";
}

/* Claims nested so that the innermost value sits at `depth` (the payload itself is depth 0). */
static const char *mst_nested(char *buf, size_t cap, size_t depth) {
  size_t n = 0U;
  for (size_t i = 1U; i < depth; i++) n += (size_t)snprintf(buf + n, cap - n, "{\"n\":");
  n += (size_t)snprintf(buf + n, cap - n, "1");
  for (size_t i = 1U; i < depth; i++) n += (size_t)snprintf(buf + n, cap - n, "}");
  CHECK(n < cap);
  return buf;
}

/* `resource` as the rules see it: each field, the decimal checksum, the custom metadata without the download
 * tokens, and null for the unset optional headers. Each check is paired with one the rules must refuse. */
static FEMU_TEST_NOINLINE void test_mut_storage_rules_resource(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  femu_slice_t anon = {NULL, 0U};

  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=r%2Fx.txt", NULL, "text/plain",
                "hello") == 200U);
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/r%2Fx.txt", "", NULL, "application/json",
                "{\"cacheControl\":\"x\",\"metadata\":{\"a\":\"1\",\"b\":\"2\"}}") == 200U);
  char gen[32], crc_b64[16];
  CHECK(mst_field(&w, "generation", gen, sizeof(gen)) && mst_field(&w, "crc32c", crc_b64, sizeof(crc_b64)));
  femu_slice_t raw;
  CHECK(femu_base64_std_decode(femu_slice_from_cstr(crc_b64), &arena, &raw) == FEMU_CRYPTO_OK && raw.len == 4U);
  uint32_t crc = ((uint32_t)raw.ptr[0] << 24U) | ((uint32_t)raw.ptr[1] << 16U) | ((uint32_t)raw.ptr[2] << 8U) |
                 (uint32_t)raw.ptr[3];
  CHECK(crc != 0U);
  char gen_ok[96], gen_bad[96], crc_ok[96], crc_bad[96];
  snprintf(gen_ok, sizeof(gen_ok), "resource.generation == %s", gen);
  snprintf(gen_bad, sizeof(gen_bad), "resource.generation == %s + 1", gen);
  snprintf(crc_ok, sizeof(crc_ok), "resource.crc32c == '%u'", (unsigned)crc);
  snprintf(crc_bad, sizeof(crc_bad), "resource.crc32c == '%u'", (unsigned)(crc + 1U));
  const struct {
    const char *cond;
    uint16_t status;
  } k_checks[] = {
      {"resource.name == 'r/x.txt'", 200U},
      {"resource.name == 'r/x.tx'", 403U},
      {"resource.bucket == 'b1'", 200U},
      {"resource.bucket == 'b2'", 403U},
      {"resource.size == 5", 200U},
      {"resource.size == 6", 403U},
      {"resource.metageneration == 3", 200U}, /* Upload, patch, and the first read minted a download token */
      {"resource.metageneration == 2", 403U},
      {gen_ok, 200U},
      {gen_bad, 403U},
      {crc_ok, 200U},
      {crc_bad, 403U},
      {"resource.crc32c == '0'", 403U},
      {"resource.metadata.size() == 2", 200U},
      {"resource.metadata.size() == 1", 403U},
      {"resource.metadata.a == '1' && resource.metadata.b == '2'", 200U},
      {"resource.metadata.b == '1'", 403U},
      {"resource.cacheControl == 'x'", 200U},
      {"resource.cacheControl == null", 403U},
      {"resource.contentLanguage == null", 200U},
      {"resource.contentLanguage == ''", 403U},
      {"resource.contentType == 'text/plain'", 200U},
      {"resource != null", 200U},
      {"resource == null", 403U},
  };
  for (size_t i = 0U; i < sizeof(k_checks) / sizeof(k_checks[0]); i++) {
    uint16_t st = mst_read(&w, k_checks[i].cond, "/v0/b/b1/o/r%2Fx.txt", anon);
    if (st != k_checks[i].status) {
      fprintf(stderr, "resource check %zu (%s): %u\n", i, k_checks[i].cond, st);
      CHECK(false);
    }
  }

  /* One custom entry is a map of one; the Firebase dialect's download tokens are never part of the map. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=r%2Fone.txt", NULL, "text/plain", "1") ==
        200U);
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/r%2Fone.txt", "", NULL, "application/json",
                "{\"metadata\":{\"k\":\"v\"}}") == 200U);
  CHECK(mst_read(&w, "resource.metadata.size() == 1 && resource.metadata.k == 'v'", "/v0/b/b1/o/r%2Fone.txt", anon) ==
        200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=r%2Ffb.txt", "Bearer owner", "text/plain", "fb") == 200U);
  CHECK(mst_read(&w, "resource.metadata.size() == 0", "/v0/b/b1/o/r%2Ffb.txt", anon) == 200U);
  CHECK(mst_read(&w, "!('firebaseStorageDownloadTokens' in resource.metadata)", "/v0/b/b1/o/r%2Ffb.txt", anon) == 200U);

  /* A read of an object that does not exist sees a null `resource`. */
  CHECK(mst_read(&w, "resource == null", "/v0/b/b1/o/r%2Fnone.txt", anon) == 404U);
  CHECK(mst_read(&w, "resource != null", "/v0/b/b1/o/r%2Fnone.txt", anon) == 403U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* The caller from `Authorization`: the scheme words at their exact lengths, the 8192-byte token cap on both
 * paths, the Auth emulator's path for the emulator's own project and the decoded unsigned token for any other,
 * which converts claims to at most 16 levels. */
static FEMU_TEST_NOINLINE void test_mut_storage_principal(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  svc.project_id = femu_slice_from_cstr("p1");
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=r%2Fx.txt", "Bearer owner", "text/plain", "x") == 200U);
  static const char kPath[] = "/v0/b/b1/o/r%2Fx.txt";
  static const char kAnon[] = "request.auth == null";
  static const char kUser[] = "request.auth != null && request.auth.uid == 'u1'";

  /* The scheme words alone (an empty token) are an anonymous caller; one byte short is no scheme. */
  CHECK(mst_read(&w, kAnon, kPath, femu_slice_from_cstr("Bearer ")) == 200U);
  CHECK(mst_read(&w, kAnon, kPath, femu_slice_from_cstr("Firebase ")) == 200U);
  static const char kBearerOwner[] = "Bearer owner";
  static const char kFirebaseX[] = "Firebase x";
  CHECK(mst_read(&w, kAnon, kPath, femu_slice_from_bytes((const uint8_t *)kBearerOwner, 6U)) == 401U);
  CHECK(mst_read(&w, kAnon, kPath, femu_slice_from_bytes((const uint8_t *)kFirebaseX, 8U)) == 401U);
  CHECK(mst_read(&w, kAnon, kPath, femu_slice_from_cstr("Basic x")) == 401U);

  /* Claims reach the rules whole, the last one included. */
  static char bearer[8400];
  static const char kNone[] = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
  snprintf(bearer, sizeof(bearer), "Bearer %s",
           it_unsigned(&arena, kNone, "{\"aud\":\"other\",\"sub\":\"u1\",\"n\":1,\"z\":\"last\"}"));
  CHECK(mst_read(&w, "request.auth.token.n == 1 && request.auth.token.z == 'last'", kPath, femu_slice_from_cstr(bearer)) ==
        200U);
  CHECK(mst_read(&w, "request.auth.token.z == 'first'", kPath, femu_slice_from_cstr(bearer)) == 403U);

  /* Nesting: 16 levels convert, 17 are a malformed token on the decoded path. The emulator's own project
   * (`aud` p1) goes through the Auth emulator's reading instead, which has no such limit. */
  char nest[256], claims[512];
  snprintf(claims, sizeof(claims), "{\"aud\":\"other\",\"sub\":\"u1\",\"n\":%s}", mst_nested(nest, sizeof(nest), 16U));
  snprintf(bearer, sizeof(bearer), "Bearer %s", it_unsigned(&arena, kNone, claims));
  CHECK(mst_read(&w, kUser, kPath, femu_slice_from_cstr(bearer)) == 200U);
  snprintf(claims, sizeof(claims), "{\"aud\":\"other\",\"sub\":\"u1\",\"n\":%s}", mst_nested(nest, sizeof(nest), 17U));
  snprintf(bearer, sizeof(bearer), "Bearer %s", it_unsigned(&arena, kNone, claims));
  CHECK(mst_read(&w, kUser, kPath, femu_slice_from_cstr(bearer)) == 401U);
  snprintf(claims, sizeof(claims), "{\"aud\":\"p1\",\"sub\":\"u1\",\"n\":%s}", mst_nested(nest, sizeof(nest), 17U));
  snprintf(bearer, sizeof(bearer), "Bearer %s", it_unsigned(&arena, kNone, claims));
  CHECK(mst_read(&w, kUser, kPath, femu_slice_from_cstr(bearer)) == 200U);

  /* The 8192-byte cap: at the cap both paths read the token, one byte over it is anonymous. */
  snprintf(claims, sizeof(claims), "{\"aud\":\"p1\",\"sub\":\"u1\",\"n\":%s", mst_nested(nest, sizeof(nest), 17U));
  snprintf(bearer, sizeof(bearer), "Bearer %s", mst_sized_token(&arena, claims, 8192U));
  CHECK(mst_read(&w, kUser, kPath, femu_slice_from_cstr(bearer)) == 200U);
  snprintf(bearer, sizeof(bearer), "Bearer %s", mst_sized_token(&arena, "{\"aud\":\"other\",\"sub\":\"u1\"", 8192U));
  CHECK(mst_read(&w, kUser, kPath, femu_slice_from_cstr(bearer)) == 200U);
  snprintf(bearer, sizeof(bearer), "Bearer %s", mst_sized_token(&arena, "{\"aud\":\"other\",\"sub\":\"u1\"", 8193U));
  CHECK(mst_read(&w, kUser, kPath, femu_slice_from_cstr(bearer)) == 403U);
  CHECK(mst_read(&w, kAnon, kPath, femu_slice_from_cstr(bearer)) == 200U);
  snprintf(bearer, sizeof(bearer), "Bearer %s", mst_sized_token(&arena, "{\"aud\":\"p1\",\"sub\":\"u1\"", 8193U));
  CHECK(mst_read(&w, kAnon, kPath, femu_slice_from_cstr(bearer)) == 200U);

  /* With no ruleset, a project whose ID starts with `demo-` is open, whatever follows the ID in memory. */
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);
  CHECK(mst_call(&w, femu_slice_from_cstr("demo-"), "GET", kPath, "", NULL, 0U, femu_slice_from_cstr("")) == 200U);
  static const char kDemoX[] = "demo-x";
  CHECK(mst_call(&w, femu_slice_from_bytes((const uint8_t *)kDemoX, 4U), "GET", kPath, "", NULL, 0U,
                 femu_slice_from_cstr("")) == 403U);
  CHECK(mst_call(&w, femu_slice_from_cstr("demo"), "GET", kPath, "", NULL, 0U, femu_slice_from_cstr("")) == 403U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* `Range: bytes=...` on a ten-byte object: the first and the last byte, the end clamped to the object, suffix
 * ranges at, under and over the length, empty and inverted ranges, overflowing numbers and several ranges (served
 * whole). */
static FEMU_TEST_NOINLINE void test_mut_storage_range(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=ten.bin", NULL, "text/plain",
                "0123456789") == 200U);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=empty.bin", NULL, "text/plain", "") ==
        200U);
  static const struct {
    const char *range;
    const char *content_range; /* NULL: the whole object with 200 */
    const char *body;
  } k_ranges[] = {
      {"bytes=0-0", "bytes 0-0/10", "0"},
      {"bytes=9-9", "bytes 9-9/10", "9"},
      {"bytes=9-", "bytes 9-9/10", "9"},
      {"bytes=8-", "bytes 8-9/10", "89"},
      {"bytes=0-9", "bytes 0-9/10", "0123456789"},
      {"bytes=0-10", "bytes 0-9/10", "0123456789"},
      {"bytes=8-100", "bytes 8-9/10", "89"},
      {"bytes=5-5", "bytes 5-5/10", "5"},
      {"bytes=5-6", "bytes 5-6/10", "56"},
      {"bytes=-1", "bytes 9-9/10", "9"},
      {"bytes=-9", "bytes 1-9/10", "123456789"},
      {"bytes=-10", "bytes 0-9/10", "0123456789"},
      {"bytes=-11", "bytes 0-9/10", "0123456789"},
      {"bytes= 2 - 3 ", "bytes 2-3/10", "23"},
      {"bytes=0-18446744073709551615", "bytes 0-9/10", "0123456789"},
      {"bytes=-18446744073709551615", "bytes 0-9/10", "0123456789"},
      {"bytes=10-", NULL, NULL},
      {"bytes=10-10", NULL, NULL},
      {"bytes=18446744073709551615-", NULL, NULL},
      {"bytes=99999999999999999999-", NULL, NULL},
      {"bytes=5-4", NULL, NULL},
      {"bytes=-0", NULL, NULL},
      {"bytes=-", NULL, NULL},
      {"bytes=12", NULL, NULL},
      {"bytes=5", NULL, NULL},
      {"bytes=", NULL, NULL},
      {"bytes", NULL, NULL},
      {"Bytes=0-1", NULL, NULL},
      {"bytes=0-1,4-5", NULL, NULL},
      {"bytes=x-1", NULL, NULL},
      {"bytes=1-x", NULL, NULL},
  };
  char hv[64];
  for (size_t i = 0U; i < sizeof(k_ranges) / sizeof(k_ranges[0]); i++) {
    femu_http_header_t h = {femu_slice_from_cstr("Range"), femu_slice_from_cstr(k_ranges[i].range)};
    uint16_t st = sp_call(&w, "GET", "/storage/v1/b/b1/o/ten.bin", "alt=media", &h, 1U, femu_slice_from_cstr(""));
    bool ok;
    if (k_ranges[i].content_range != NULL) {
      ok = st == 206U && sp_header(&w, "content-range", hv, sizeof(hv)) != NULL &&
           strcmp(hv, k_ranges[i].content_range) == 0 && femu_slice_eq(w.body, femu_slice_from_cstr(k_ranges[i].body));
    } else {
      ok = st == 200U && sp_header(&w, "content-range", hv, sizeof(hv)) == NULL &&
           femu_slice_eq(w.body, femu_slice_from_cstr("0123456789"));
    }
    if (!ok) {
      fprintf(stderr, "range %s: %u\n", k_ranges[i].range, st);
      CHECK(false);
    }
  }
  /* An empty object has no satisfiable range. */
  femu_http_header_t h0 = {femu_slice_from_cstr("Range"), femu_slice_from_cstr("bytes=0-0")};
  CHECK(sp_call(&w, "GET", "/storage/v1/b/b1/o/empty.bin", "alt=media", &h0, 1U, femu_slice_from_cstr("")) == 200U);
  CHECK(w.body.len == 0U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Download headers and links: the RFC 5987 file name keeps letters, digits and `-_.!~|`^` (the neighbours of each
 * range are escaped), and the links name the request's Host when it is usable. */
static FEMU_TEST_NOINLINE void test_mut_storage_names_and_links(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  char hv[512];
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=r%2Faz%7B%40AZ%5B09%3A%60%5E~%7C-_.!%20",
                NULL, "text/plain", "n") == 200U);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/r%2Faz%7B%40AZ%5B09%3A%60%5E~%7C-_.!%20", "alt=media", NULL, NULL, NULL) ==
        200U);
  CHECK(sp_header(&w, "content-disposition", hv, sizeof(hv)) != NULL);
  if (strcmp(hv, "attachment; filename*=az%7B%40AZ%5B09%3A`^~|-_.!%20") != 0) {
    fprintf(stderr, "disposition %s\n", hv);
    CHECK(false);
  }

  /* Links: a one-byte Host and a 255-byte Host are used, an empty or a 256-byte one is not. */
  static char host[300];
  memset(host, 'h', 256U);
  host[256] = '\0';
  const struct {
    const char *host;
    size_t len;
    const char *origin;
  } k_hosts[] = {
      {"h", 1U, "http://h"},
      {host, 255U, NULL},
      {host, 256U, "http://127.0.0.1"},
      {"", 0U, "http://127.0.0.1"},
  };
  for (size_t i = 0U; i < sizeof(k_hosts) / sizeof(k_hosts[0]); i++) {
    femu_http_header_t h = {femu_slice_from_cstr("Host"), femu_slice_from_bytes((const uint8_t *)k_hosts[i].host,
                                                                                k_hosts[i].len)};
    CHECK(sp_call(&w, "GET", "/storage/v1/b/b1/o/r%2Faz%7B%40AZ%5B09%3A%60%5E~%7C-_.!%20", "", &h, 1U,
                  femu_slice_from_cstr("")) == 200U);
    char want_self[400], want_media[400];
    if (k_hosts[i].origin != NULL) {
      snprintf(want_self, sizeof(want_self), "\"selfLink\":\"%s/storage/v1/b/b1/o/", k_hosts[i].origin);
      snprintf(want_media, sizeof(want_media), "\"mediaLink\":\"%s/download/storage/v1/b/b1/o/", k_hosts[i].origin);
    } else {
      snprintf(want_self, sizeof(want_self), "\"selfLink\":\"http://%.*s/storage/v1/b/b1/o/", (int)k_hosts[i].len,
               k_hosts[i].host);
      snprintf(want_media, sizeof(want_media), "\"mediaLink\":\"http://%.*s/download/storage/v1/b/b1/o/",
               (int)k_hosts[i].len, k_hosts[i].host);
    }
    if (!sp_body_has(&w, want_self) || !sp_body_has(&w, want_media)) {
      fprintf(stderr, "host %zu\n", i);
      CHECK(false);
    }
  }

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Firebase listing: the prefix shapes, the rules path of the prefix (without its slash), the page token (Base64
 * of the last entry served, or the raw entry when it does not decode), page sizes 0 and 1, and the last entry. */
static FEMU_TEST_NOINLINE void test_mut_storage_fb_list(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  static const char *const k_names[] = {"l%2Fa", "l%2Fb", "l%2Fc", "l%2Fd%2Fx", "e%2Fonly"};
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", mf_fmt("uploadType=media&name=%s", k_names[i]), NULL,
                  "text/plain", "x") == 200U);
  }
  CHECK(femu_services_set_storage_rules(&svc,
                                        femu_slice_from_cstr("rules_version = '2';\nservice firebase.storage {\n"
                                                             "  match /b/{bucket}/o {\n"
                                                             "    match /{f} { allow list: if true; }\n"
                                                             "    match /l/{f} { allow list: if true; }\n"
                                                             "    match /e/{f} { allow list: if true; }\n"
                                                             "    match /z/{f} { allow list: if true; }\n"
                                                             "  }\n}\n"),
                                        NULL, NULL) == FEMU_CEL_OK);
  static const struct {
    const char *query;
    uint16_t status;
    const char *body;
  } k_lists[] = {
      {"prefix=l%2F&delimiter=%2F", 200U,
       "{\"prefixes\":[\"l/d/\"],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"},{\"name\":\"l/b\",\"bucket\":\"b1\"},"
       "{\"name\":\"l/c\",\"bucket\":\"b1\"}]}"},
      {"delimiter=%2F", 200U, "{\"prefixes\":[\"e/\",\"l/\"],\"items\":[]}"},
      {"prefix=l%2F&delimiter=%2F&maxResults=1", 200U,
       "{\"prefixes\":[],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"}],\"nextPageToken\":\"bC9h\"}"},
      {"prefix=l%2F&delimiter=%2F&maxResults=%2B1", 200U,
       "{\"prefixes\":[],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"}],\"nextPageToken\":\"bC9h\"}"},
      {"prefix=l%2F&delimiter=%2F&maxResults=3&%6DaxResults=%2B1&pageToken=bC9h&pageToken=", 200U,
       "{\"prefixes\":[],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"}],\"nextPageToken\":\"bC9h\"}"},
      {"x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&prefix=l%2F&delimiter=%2F&maxResults=%2B1", 200U,
       "{\"prefixes\":[],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"}],\"nextPageToken\":\"bC9h\"}"},
      {"prefix=l%2F&delimiter=%2F&pageToken=bC9h", 200U,
       "{\"prefixes\":[\"l/d/\"],\"items\":[{\"name\":\"l/b\",\"bucket\":\"b1\"},{\"name\":\"l/c\",\"bucket\":\"b1\"}]}"},
      {"prefix=l%2F&delimiter=%2F&pageToken=bC9kLw%3D%3D", 200U, "{\"prefixes\":[],\"items\":[]}"},
      {"prefix=l%2F&delimiter=%2F&pageToken=z", 200U,
       "{\"prefixes\":[\"l/d/\"],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"},{\"name\":\"l/b\",\"bucket\":\"b1\"},"
       "{\"name\":\"l/c\",\"bucket\":\"b1\"}]}"},
      {"prefix=l%2F&delimiter=%2F&pageToken=", 200U,
       "{\"prefixes\":[\"l/d/\"],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"},{\"name\":\"l/b\",\"bucket\":\"b1\"},"
       "{\"name\":\"l/c\",\"bucket\":\"b1\"}]}"},
      {"prefix=l%2F&delimiter=%2F&maxResults=0", 200U, "{\"prefixes\":[\"l/d/\"],\"items\":[],\"nextPageToken\":\"l/a\"}"},
      {"prefix=l%2F&delimiter=%2F&maxResults=%2B0&pageToken=l%2Fb", 200U, "{\"prefixes\":[\"l/d/\"],\"items\":[],\"nextPageToken\":\"l/b\"}"},
      {"prefix=l%2F&delimiter=%2F&maxResults=0&pageToken=l%2Fd%2F", 200U, "{\"prefixes\":[\"l/d/\"],\"items\":[],\"nextPageToken\":\"l/a\"}"},
      {"prefix=e%2F&delimiter=%2F&maxResults=0", 200U, "{\"prefixes\":[],\"items\":[],\"nextPageToken\":\"e/only\"}"},
      {"prefix=z%2F&delimiter=%2F&maxResults=0", 200U, "{\"prefixes\":[],\"items\":[]}"},
      {"prefix=l%2F&delimiter=%2F&maxResults=3", 200U,
       "{\"prefixes\":[],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"},{\"name\":\"l/b\",\"bucket\":\"b1\"},"
       "{\"name\":\"l/c\",\"bucket\":\"b1\"}],\"nextPageToken\":\"bC9j\"}"},
      {"prefix=l%2F&delimiter=%2F&maxResults=4", 200U,
       "{\"prefixes\":[\"l/d/\"],\"items\":[{\"name\":\"l/a\",\"bucket\":\"b1\"},{\"name\":\"l/b\",\"bucket\":\"b1\"},"
       "{\"name\":\"l/c\",\"bucket\":\"b1\"}]}"},
  };
  for (size_t i = 0U; i < sizeof(k_lists) / sizeof(k_lists[0]); i++) {
    uint16_t st = sp_text(&w, "GET", "/v0/b/b1/o", k_lists[i].query, NULL, NULL, NULL);
    if (st != k_lists[i].status || !femu_slice_eq(w.body, femu_slice_from_cstr(k_lists[i].body))) {
      fprintf(stderr, "list %s: %u %.*s\n", k_lists[i].query, st, (int)w.body.len, (const char *)w.body.ptr);
      CHECK(false);
    }
  }
  /* Exercise non-slash delimiters independently of the list rule shape. */
  static const struct {
    const char *query;
    const char *body;
  } k_owner_lists[] = {
      {"prefix=l%2F&maxResults=0&pageToken=l%2Fd%2Fx", "{\"prefixes\":[],\"items\":[],\"nextPageToken\":\"l/d/x\"}"},
      {"prefix=l%2F&maxResults=0&pageToken=z", "{\"prefixes\":[],\"items\":[],\"nextPageToken\":\"l/a\"}"},
      {"prefix=l%2F&delimiter=a&maxResults=0", "{\"prefixes\":[\"l/a\"],\"items\":[],\"nextPageToken\":\"l/b\"}"},
      {"prefix=e%2F&delimiter=o&maxResults=0", "{\"prefixes\":[\"e/o\"],\"items\":[]}"},
      {"prefix=l%2F&pageToken=eg", "{\"prefixes\":[],\"items\":[]}"},
  };
  for (size_t i = 0U; i < sizeof(k_owner_lists) / sizeof(k_owner_lists[0]); i++) {
    CHECK(sp_text(&w, "GET", "/v0/b/b1/o", k_owner_lists[i].query, "Bearer owner", NULL, NULL) == 200U);
    CHECK(femu_slice_eq(w.body, femu_slice_from_cstr(k_owner_lists[i].body)));
  }
  /* A failed UTF-8 decode keeps the original escapes but still replaces raw plus signs with spaces. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=%25FF%20%2Fa", NULL, "text/plain", "x") == 200U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o", "prefix=%FF+/", "Bearer owner", NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "%FF /a"));
  /* Prefix shapes: one byte without the slash, and the slash alone (an empty segment). */
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o", "prefix=a&delimiter=%2F", NULL, NULL, NULL) == 400U);
  CHECK(sp_body_has(&w, "The prefix parameter is required to be empty or ends with a single / character."));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o", "prefix=%2F&delimiter=%2F", NULL, NULL, NULL) == 400U);
  CHECK(sp_body_has(&w, "The path may not end with '/' or contain two consecutive '/'s"));

  /* The JSON API folds at a delimiter that ends the name. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=l%2Fx", NULL, "text/plain", "x") == 200U);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o", "prefix=l%2F&delimiter=x", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"prefixes\":[\"l/d/x\",\"l/x\"]") && !sp_body_has(&w, "\"name\":\"l/x\""));

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* A media upload on the JSON API with one header; the status. */
static uint16_t mst_media(sp_world_t *w, const char *bucket, const char *query, const char *header, femu_slice_t value) {
  femu_http_header_t h = {femu_slice_from_cstr(header), value};
  return sp_call(w, "POST", mf_fmt("/upload/storage/v1/b/%s/o", bucket), query, &h, header != NULL ? 1U : 0U,
                 femu_slice_from_cstr("m"));
}

/* Names and header values at their bounds: bucket names (length 222, the character class and its neighbours, the
 * last character), object names (control characters and space, the reserved prefix, length 1024 on reads), and
 * Content-Type values (one byte, 255 and 256 bytes, a control character) on each upload path. */
static FEMU_TEST_NOINLINE void test_mut_storage_upload_bounds(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  femu_slice_t none = {NULL, 0U};

  /* Bucket names. */
  static char long_bucket[300];
  memset(long_bucket, 'b', 223U);
  long_bucket[222] = '\0';
  CHECK(mst_media(&w, long_bucket, "uploadType=media&name=x", NULL, none) == 200U);
  long_bucket[222] = 'b';
  long_bucket[223] = '\0';
  CHECK(mst_media(&w, long_bucket, "uploadType=media&name=x", NULL, none) == 400U);
  CHECK(sp_body_has(&w, "invalid bucket name: name is too long"));
  static const struct {
    const char *bucket;
    bool ok;
  } k_buckets[] = {
      {"az09-_.", true}, {"z", true},  {"0", true},  {"9", true},  {"a", true},  {"%60", false}, {"%7B", false},
      {"%3A", false},    {"%2F", false}, {"A", false}, {"a%7B", false}, {"a%3A", false},
  };
  for (size_t i = 0U; i < sizeof(k_buckets) / sizeof(k_buckets[0]); i++) {
    uint16_t st = mst_media(&w, k_buckets[i].bucket, "uploadType=media&name=x", NULL, none);
    if ((st == 200U) != k_buckets[i].ok) {
      fprintf(stderr, "bucket %s: %u\n", k_buckets[i].bucket, st);
      CHECK(false);
    }
  }

  /* Object names. */
  static const struct {
    const char *query;
    uint16_t status;
    const char *needle;
  } k_names[] = {
      {"uploadType=media&name=a", 200U, "\"name\":\"a\""},
      {"uploadType=media&name=%2Fa", 200U, "\"name\":\"a\""},
      {"uploadType=media&name=a%20b", 200U, "\"name\":\"a b\""},
      {"uploadType=media&name=", 400U, NULL},
      {"uploadType=media&name=%2F", 200U, "\"name\":\"/\""}, /* A lone slash is a name; only a longer one loses its leading slash */
      {"uploadType=media&name=ab%01", 200U, "\"name\":\"ab\\u0001\""},
      {"uploadType=media&name=a%0fb", 200U, "\"name\":\"a\\u000fb\""},
      {"uploadType=media&name=a%1Fb", 200U, "\"name\":\"a\\u001fb\""},
      {"uploadType=media&name=a%7Fb", 200U, "\"name\":\"a\x7f""b\""},
      {"uploadType=media&name=a%00b", 400U, "name contains a control character"},
      {"uploadType=media&name=a%0Ab", 400U, "name contains a control character"},
      {"uploadType=media&name=a%0Db", 400U, "name contains a control character"},
      {"uploadType=media&name=.well-known%2Facme-challenge%2F", 400U, "reserved .well-known/acme-challenge/ prefix"},
      {"uploadType=media&name=.well-known%2Facme-challenge", 200U, NULL},
  };
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    uint16_t st = mst_media(&w, "b1", k_names[i].query, NULL, none);
    if (st != k_names[i].status || (k_names[i].needle != NULL && !sp_body_has(&w, k_names[i].needle))) {
      fprintf(stderr, "name %s: %u %.*s\n", k_names[i].query, st, (int)w.body.len, (const char *)w.body.ptr);
      CHECK(false);
    }
  }
  /* No name at all is the plain 400 of the official emulator, not a name refusal. */
  CHECK(mst_media(&w, "b1", "uploadType=media&name=", NULL, none) == 400U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Bad Request")));

  /* Content-Type on a JSON API media upload. */
  static char ct[300];
  memset(ct, 'c', 256U);
  ct[256] = '\0';
  memcpy(ct, "t/", 2U);
  CHECK(mst_media(&w, "b1", "uploadType=media&name=ct1", "Content-Type", femu_slice_from_cstr("x")) == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"x\""));
  CHECK(mst_media(&w, "b1", "uploadType=media&name=ct255", "Content-Type", femu_slice_from_bytes((const uint8_t *)ct, 255U)) ==
        200U);
  CHECK(sp_body_has(&w, mf_fmt("\"contentType\":\"%.255s\"", ct)));
  CHECK(mst_media(&w, "b1", "uploadType=media&name=ct256", "Content-Type", femu_slice_from_bytes((const uint8_t *)ct, 256U)) ==
        200U);
  CHECK(!sp_body_has(&w, "\"contentType\":\"t/cc"));
  CHECK(mst_media(&w, "b1", "uploadType=media&name=ctctl", "Content-Type", femu_slice_from_cstr("a\x1f" "b")) == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"application/octet-stream\""));

  /* Content-Type on a Firebase upload. */
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=f1", "Bearer owner", "x", "m") == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"x\""));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=f0", "Bearer owner", "", "m") == 200U);
  CHECK(!sp_body_has(&w, "\"contentType\":\"\""));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=f255", "Bearer owner", mf_fmt("%.255s", ct), "m") == 200U);
  CHECK(sp_body_has(&w, mf_fmt("\"contentType\":\"%.255s\"", ct)));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=f256", "Bearer owner", ct, "m") == 200U);
  CHECK(!sp_body_has(&w, "\"contentType\":\"t/cc"));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=a", "Bearer owner", "text/plain", "m") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=", "Bearer owner", "text/plain", "m") == 400U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Bad Request")));

  /* GCS metadata PATCH and GET preserve empty, one-byte and long content types. */
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/a", "", NULL, "application/json", "{\"contentType\":\"y\"}") == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"y\""));
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/a", "", NULL, "application/json", "{\"contentType\":\"\"}") == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"\""));
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/a", "", NULL, "application/json",
                mf_fmt("{\"contentType\":\"%.255s\"}", ct)) == 200U);
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/a", "", NULL, "application/json",
                mf_fmt("{\"contentType\":\"%s\"}", ct)) == 200U);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/a", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, mf_fmt("\"contentType\":\"%s\"", ct)));

  /* Reads of names no object can have are absent objects before the rules are asked. */
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(kStDenyAllRules), NULL, NULL) == FEMU_CEL_OK);
  static char long_name[1100];
  memset(long_name, 'n', 1025U);
  long_name[1024] = '\0';
  CHECK(sp_text(&w, "GET", mf_fmt("/v0/b/b1/o/%s", long_name), "", NULL, NULL, NULL) == 403U);
  long_name[1024] = 'n';
  long_name[1025] = '\0';
  CHECK(sp_text(&w, "GET", mf_fmt("/v0/b/b1/o/%s", long_name), "", NULL, NULL, NULL) == 404U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/a%0Ab", "", NULL, NULL, NULL) == 404U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/ab%0A", "", NULL, NULL, NULL) == 404U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/ab", "", NULL, NULL, NULL) == 403U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static bool mst_gcs_field_is(const femu_json_val_t *obj, const char *name, const char *want) {
  const femu_json_val_t *field = femu_json_object_get(obj, femu_slice_from_cstr(name));
  if (want == NULL) return field == NULL;
  return field != NULL && field->kind == FEMU_JSON_STRING && femu_slice_eq(field->u.str_val, femu_slice_from_cstr(want));
}

static void mst_gcs_metadata_row(const char *profile, const char *content, const char *cache, const char *metadata) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  femu_profile_set(&svc.profile, strcmp(profile, "Strict") == 0 ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
  svc.project_id = femu_slice_from_cstr(w.project);
  const char *path = "/storage/v1/b/demo-p1.appspot.com/o/meta";
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/demo-p1.appspot.com/o", "uploadType=media&name=meta",
                "Bearer owner", "text/plain", "x") == 200U);
  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", "application/json",
                "{\"contentType\":\"text/plain\",\"cacheControl\":\"no-cache\",\"metadata\":{\"old\":\"saved\"}}") == 200U);

  char long_type[258] = "text/";
  size_t bytes = (size_t)strtoul(strncmp(content, "Bytes", 5U) == 0 ? content + 5 : "0", NULL, 10);
  CHECK(bytes == 0U || (bytes >= 255U && bytes <= 257U));
  if (bytes != 0U) memset(long_type + 5U, 'a', bytes - 5U);
  const char *ct = "text/plain", *cc = "no-cache";
  char doc[512] = "{";
  size_t used = 1U;
  if (strcmp(content, "Absent") != 0) {
    if (strcmp(content, "Null") == 0) {
      ct = "application/octet-stream";
      used += (size_t)snprintf(doc + used, sizeof(doc) - used, "\"contentType\":null,");
    } else {
      ct = bytes != 0U ? long_type : strcmp(content, "One") == 0 ? "x" : "";
      used += (size_t)snprintf(doc + used, sizeof(doc) - used, "\"contentType\":\"%s\",", ct);
    }
  }
  if (strcmp(cache, "Absent") != 0) {
    cc = strcmp(cache, "Null") == 0 ? NULL : strcmp(cache, "Text") == 0 ? "max-age=17" : "";
    used += (size_t)snprintf(doc + used, sizeof(doc) - used, "\"cacheControl\":%s,",
                             cc != NULL ? mf_fmt("\"%s\"", cc) : "null");
  }
  bool clear = strcmp(metadata, "Null") == 0, merge = strcmp(metadata, "Object") == 0;
  if (strcmp(metadata, "Absent") != 0) {
    const char *value = clear ? "null" : merge ? "{\"new\":\"added\"}" : strcmp(metadata, "Array") == 0 ? "[\"ignored\"]" : "false";
    used += (size_t)snprintf(doc + used, sizeof(doc) - used, "\"metadata\":%s,", value);
  }
  CHECK(used < sizeof(doc) - 1U);
  if (used > 1U) used--;
  doc[used++] = '}';
  doc[used] = '\0';

  static const char reset[] = "{\"contentType\":null,\"cacheControl\":null,\"metadata\":null}";
  for (size_t i = 0U; i < 6U; i++) {
    bool write = i % 2U == 0U;
    bool resetting = i >= 4U;
    uint16_t status = sp_text(&w, write ? "PATCH" : "GET", path, "", "Bearer owner", "application/json",
                             !write ? NULL : i == 0U ? doc : resetting ? reset : "{}");
    femu_json_val_t reply;
    bool parsed = femu_json_parse(w.body, &arena, &reply) == FEMU_JSON_OK && reply.kind == FEMU_JSON_OBJECT;
    bool type_matches = parsed && mst_gcs_field_is(&reply, "contentType", resetting ? "application/octet-stream" : ct);
    bool cache_matches = parsed && mst_gcs_field_is(&reply, "cacheControl", resetting ? NULL : cc);
    if (status != 200U || !type_matches || !cache_matches) {
      fprintf(stderr, "GCS metadata %s %s %s %s turn %zu returned %u: %.*s\n",
              profile, content, cache, metadata, i, status, (int)w.body.len, (const char *)w.body.ptr);
    }
    CHECK(status == 200U && type_matches && cache_matches);
    const femu_json_val_t *custom = femu_json_object_get(&reply, femu_slice_from_cstr("metadata"));
    if (clear || resetting) {
      CHECK(custom == NULL);
    } else {
      CHECK(custom != NULL && custom->kind == FEMU_JSON_OBJECT && custom->u.object_val.count == (merge ? 2U : 1U));
      CHECK(mst_gcs_field_is(custom, "old", "saved") && mst_gcs_field_is(custom, "new", merge ? "added" : NULL));
    }
    CHECK(mst_gcs_field_is(&reply, "metageneration", mf_fmt("%zu", 3U + i / 2U)));
  }
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_mut_storage_gcs_metadata_pict(void) {
  FILE *table = fopen("verification/pict/storage-gcs-object-metadata.tsv", "r");
  CHECK(table != NULL);
  char line[160];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tContentType\tCacheControl\tMetadata\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], content[16], cache[16], metadata[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", profile, content, cache, metadata) == 4);
    mst_gcs_metadata_row(profile, content, cache, metadata);
    rows++;
  }
  CHECK(feof(table) && rows >= 36U);
  CHECK(fclose(table) == 0);
}

static void mst_gcs_patch_admission_row(const char *profile, const char *body, const char *guard) {
  femu_arena_t arena;
  femu_cow_btree_t store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &store);
  bool strict = strcmp(profile, "Strict") == 0;
  femu_profile_set(&svc.profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
  svc.project_id = femu_slice_from_cstr(w.project);
  const char *path = "/storage/v1/b/demo-p1.appspot.com/o/admission";
  const char *json = "application/json";
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/demo-p1.appspot.com/o", "uploadType=media&name=admission",
                "Bearer owner", "text/plain", "x") == 200U);
  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", json,
                "{\"contentType\":\"text/plain\",\"cacheControl\":\"no-cache\",\"metadata\":{\"old\":\"saved\"}}") == 200U);

  const char *request = "", *parse_error = NULL;
  char value[8193], payload[8290];
  size_t budget = 0U, added = 0U;
  if (strcmp(body, "Space") == 0) {
    request = " \t ";
    parse_error = "metadata JSON: EOF while parsing a value at line 1 column 3";
  } else if (strcmp(body, "LastNewline") == 0) {
    request = " \t\r\n";
    parse_error = "metadata JSON: EOF while parsing a value at line 2 column 0";
  } else if (strcmp(body, "Multiline") == 0) {
    request = " \r\n\t ";
    parse_error = "metadata JSON: EOF while parsing a value at line 2 column 2";
  } else if (strcmp(body, "PaddedObject") == 0) {
    request = " \t { } \r\n";
  } else if (strcmp(body, "Empty") != 0) {
    budget = strcmp(body, "Below") == 0 ? 8191U : strcmp(body, "Exact") == 0 ? 8192U : 8193U;
    added = budget - (strlen("old") + strlen("saved") + strlen("k"));
    memset(value, 'x', added);
    value[added] = '\0';
    int n = snprintf(payload, sizeof(payload), "{\"cacheControl\":\"max-age=17\",\"metadata\":{\"k\":\"%s\"}}", value);
    CHECK(n > 0 && (size_t)n < sizeof(payload));
    request = payload;
  }
  bool stale = strcmp(guard, "Stale") == 0;
  const char *query = stale ? "ifMetagenerationMatch=1"
                            : strcmp(guard, "Current") == 0 ? "ifMetagenerationMatch=2" : "";
  uint16_t expected = parse_error != NULL ? 400U : strict && stale ? 412U : budget > 8192U ? 400U : 200U;
  uint16_t status = sp_text(&w, "PATCH", path, query, "Bearer owner", json, request);
  if (status != expected) {
    fprintf(stderr, "GCS metadata PATCH admission %s %s %s returned %u, expected %u\n",
            profile, body, guard, status, expected);
  }
  CHECK(status == expected);
  if (status >= 400U) {
    femu_json_val_t reply;
    CHECK(femu_json_parse(w.body, &arena, &reply) == FEMU_JSON_OK);
    const femu_json_val_t *error = femu_json_object_get(&reply, femu_slice_from_cstr("error"));
    const char *message = parse_error != NULL ? parse_error : status == 412U
        ? "At least one of the pre-conditions you specified did not hold." : "custom metadata too large";
    CHECK(error != NULL && mst_gcs_field_is(error, "message", message));
    const femu_json_val_t *details = femu_json_object_get(error, femu_slice_from_cstr("errors"));
    CHECK(details != NULL && details->kind == FEMU_JSON_ARRAY && details->u.array_val.count == 1U);
    CHECK(mst_gcs_field_is(&details->u.array_val.items[0], "reason", status == 412U ? "conditionNotMet" : "invalid"));
  }

  CHECK(sp_text(&w, "GET", path, "", "Bearer owner", NULL, NULL) == 200U);
  femu_json_val_t available;
  CHECK(femu_json_parse(w.body, &arena, &available) == FEMU_JSON_OK);
  bool extended = status == 200U && added > 0U;
  CHECK(mst_gcs_field_is(&available, "metageneration", status == 200U ? "3" : "2"));
  CHECK(mst_gcs_field_is(&available, "contentType", "text/plain") && mst_gcs_field_is(&available, "size", "1"));
  CHECK(mst_gcs_field_is(&available, "cacheControl", extended ? "max-age=17" : "no-cache"));
  const femu_json_val_t *custom = femu_json_object_get(&available, femu_slice_from_cstr("metadata"));
  CHECK(custom != NULL && custom->kind == FEMU_JSON_OBJECT && custom->u.object_val.count == (extended ? 2U : 1U));
  CHECK(mst_gcs_field_is(custom, "old", "saved") && mst_gcs_field_is(custom, "k", extended ? value : NULL));

  femu_services_destroy(&svc);
  femu_btree_destroy(&store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_mut_storage_gcs_patch_admission_pict(void) {
  FILE *table = fopen("verification/pict/storage-gcs-patch-admission.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tBody\tGuard\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], body[16], guard[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, body, guard) == 3);
    mst_gcs_patch_admission_row(profile, body, guard);
    rows++;
  }
  CHECK(feof(table) && rows >= 26U);
  CHECK(fclose(table) == 0);
}

static void mst_gcs_numeric_metadata_row(const char *profile, const char *number, const char *shape) {
  static const struct {
    const char *name;
    const char *input;
    const char *output;
  } numbers[] = {
      {"Zero", "0", "0"},
      {"NegativeZero", "-0", "-0.0"},
      {"NegativeFixed", "-0.0", "-0.0"},
      {"NegativeExponent", "-0e0", "-0.0"},
      {"NegativeUpperExp", "-0E+10", "-0.0"},
      {"PositiveFixed", "0.0", "0.0"},
      {"PositiveExponent", "0e-5", "0.0"},
      {"NegativeOne", "-1", "-1"},
      {"QuotedNegativeZero", "\"-0\"", "\"-0\""},
      {"SignedPrecise", "9007199254740993", "9007199254740993"},
      {"SignedMin", "-9223372036854775808", "-9223372036854775808"},
      {"SignedMax", "9223372036854775807", "9223372036854775807"},
      {"FirstU64", "9223372036854775808", "9223372036854775808"},
      {"U64PlusOne", "9223372036854775809", "9223372036854775809"},
      {"U64Mid", "12345678901234567890", "12345678901234567890"},
      {"U64Max", "18446744073709551615", "18446744073709551615"},
      {"Overflow", "18446744073709551616", "1.8446744073709552e+19"},
      {"NegativeOverflow", "-9223372036854775809", "-9.223372036854776e+18"},
      {"Fraction", "9223372036854775809.0", "9.223372036854776e+18"},
      {"Exponent", "9223372036854775809e0", "9.223372036854776e+18"},
      {"Quoted", "\"9223372036854775809\"", "\"9223372036854775809\""},
  };
  size_t n = 0U;
  while (n < sizeof(numbers) / sizeof(numbers[0]) && strcmp(numbers[n].name, number) != 0) n++;
  CHECK(n < sizeof(numbers) / sizeof(numbers[0]));
  const char *input = numbers[n].input, *output = numbers[n].output;
  char raw[128], expected[128];
  if (strcmp(shape, "Scalar") == 0) {
    (void)snprintf(raw, sizeof(raw), "%s", input);
    if (input[0] == '"') {
      (void)snprintf(expected, sizeof(expected), "%.*s", (int)(strlen(input) - 2U), input + 1);
    } else {
      (void)snprintf(expected, sizeof(expected), "%s", output);
    }
  } else if (strcmp(shape, "Array") == 0) {
    (void)snprintf(raw, sizeof(raw), "[1,%s]", input);
    (void)snprintf(expected, sizeof(expected), "[1,%s]", output);
  } else if (strcmp(shape, "Object") == 0) {
    (void)snprintf(raw, sizeof(raw), "{\"z\":0,\"a\":%s}", input);
    (void)snprintf(expected, sizeof(expected), "{\"a\":%s,\"z\":0}", output);
  } else {
    CHECK(strcmp(shape, "Duplicate") == 0);
    (void)snprintf(raw, sizeof(raw), "{\"q\":null,\"\\u0071\":%s}", input);
    (void)snprintf(expected, sizeof(expected), "{\"q\":%s}", output);
  }
  femu_arena_t arena;
  femu_cow_btree_t store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &store);
  femu_profile_set(&svc.profile, strcmp(profile, "Strict") == 0 ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
  svc.project_id = femu_slice_from_cstr(w.project);
  const char *path = "/storage/v1/b/demo-p1.appspot.com/o/wide";
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/demo-p1.appspot.com/o", "uploadType=media&name=wide",
                "Bearer owner", "text/plain", "x") == 200U);
  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", "application/json",
                mf_fmt("{\"contentType\":9223372036854775809,\"metadata\":{\"probe\":%s}}", raw)) == 200U);
  for (unsigned readback = 0U; readback < 2U; readback++) {
    if (readback != 0U) CHECK(sp_text(&w, "GET", path, "", "Bearer owner", NULL, NULL) == 200U);
    femu_json_val_t reply;
    CHECK(femu_json_parse(w.body, &arena, &reply) == FEMU_JSON_OK);
    const femu_json_val_t *metadata = femu_json_object_get(&reply, femu_slice_from_cstr("metadata"));
    if (metadata == NULL || !mst_gcs_field_is(metadata, "probe", expected)) {
      fprintf(stderr, "GCS numeric metadata %s %s %s expected %s (readback=%u)\n",
              profile, number, shape, expected, readback);
    }
    CHECK(metadata != NULL && mst_gcs_field_is(metadata, "probe", expected));
    CHECK(mst_gcs_field_is(&reply, "metageneration", "2"));
    CHECK(mst_gcs_field_is(&reply, "contentType", "application/octet-stream"));
  }
  femu_services_destroy(&svc);
  femu_btree_destroy(&store);
  femu_arena_destroy(&arena);
}

static void mst_run_gcs_numeric_metadata_pict(const char *path, size_t minimum_rows) {
  FILE *table = fopen(path, "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tValue\tShape\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], number[20], shape[16];
    CHECK(sscanf(line, "%15s %19s %15s", profile, number, shape) == 3);
    mst_gcs_numeric_metadata_row(profile, number, shape);
    rows++;
  }
  CHECK(feof(table) && rows >= minimum_rows);
  CHECK(fclose(table) == 0);
}

static FEMU_TEST_NOINLINE void test_mut_storage_gcs_unsigned_metadata_pict(void) {
  mst_run_gcs_numeric_metadata_pict("verification/pict/storage-gcs-unsigned-metadata.tsv", 54U);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_json_val_t common;
  femu_slice_t input = femu_slice_from_cstr("9223372036854775809"), text;
  CHECK(femu_json_parse(input, &arena, &common) == FEMU_JSON_OK && common.kind == FEMU_JSON_DOUBLE);
  CHECK(femu_json_write(&common, &arena, &text) == FEMU_JSON_OK &&
        femu_slice_eq(text, femu_slice_from_cstr("9.223372036854776e+18")));
  CHECK(femu_json_parse_preserve_number_kinds(input, &arena, &common) == FEMU_JSON_OK &&
        common.kind == FEMU_JSON_UINT64 && common.u.uint64_val == UINT64_C(9223372036854775809));
  input = femu_slice_from_cstr("9223372036854775807");
  CHECK(femu_json_parse_preserve_number_kinds(input, &arena, &common) == FEMU_JSON_OK &&
        common.kind == FEMU_JSON_INT64 && common.u.int64_val == INT64_MAX);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_mut_storage_gcs_negative_zero_pict(void) {
  mst_run_gcs_numeric_metadata_pict("verification/pict/storage-gcs-negative-zero.tsv", 41U);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_json_val_t value;
  femu_slice_t bare = femu_slice_from_cstr("-0");
  CHECK(femu_json_parse(bare, &arena, &value) == FEMU_JSON_OK &&
        value.kind == FEMU_JSON_INT64 && value.u.int64_val == 0);
  CHECK(femu_json_parse_preserve_number_kinds(bare, &arena, &value) == FEMU_JSON_OK &&
        value.kind == FEMU_JSON_DOUBLE && value.u.double_val == 0.0 && signbit(value.u.double_val));
  const char *floating_zeros[] = {"-0.0", "-0e0", "-0E+10"};
  for (size_t i = 0U; i < sizeof(floating_zeros) / sizeof(floating_zeros[0]); i++) {
    CHECK(femu_json_parse(femu_slice_from_cstr(floating_zeros[i]), &arena, &value) == FEMU_JSON_OK &&
          value.kind == FEMU_JSON_DOUBLE && value.u.double_val == 0.0 && signbit(value.u.double_val));
  }
  femu_arena_destroy(&arena);
}

/* The token list a metadata document leaves on an object, as the JSON API shows it. */
static bool mst_tokens_after(sp_world_t *w, const char *name, const char *tokens_json, const char *want) {
  if (sp_text(w, "PUT", mf_fmt("/storage/v1/b/b1/o/%s", name), "", NULL, "application/json",
              mf_fmt("{\"metadata\":{\"firebaseStorageDownloadTokens\":%s}}", tokens_json)) != 200U) {
    return false;
  }
  if (want == NULL) return !sp_body_has(w, "firebaseStorageDownloadTokens");
  return sp_body_has(w, mf_fmt("\"firebaseStorageDownloadTokens\":\"%s\"", want));
}

/* Object metadata: the download-token list (empty and over-long entries dropped, duplicates collapsed, at most
 * 32 of at most 128 bytes, joined by commas), one-byte optional fields in each dialect's document, and the header
 * fields a Firebase patch answers with. */
static FEMU_TEST_NOINLINE void test_mut_storage_metadata(void) {
  FILE *rows = fopen("verification/pict/storage-token-update.tsv", "r");
  char line[128], profile[16], update[16], size[16];
  CHECK(rows && fgets(line, sizeof(line), rows));
  size_t cases = 0;
  while (fgets(line, sizeof(line), rows)) {
    CHECK(sscanf(line, "%15s %15s %15s", profile, update, size) == 3);
    femu_arena_t a;
    femu_cow_btree_t tree;
    femu_services_t service;
    sp_world_t world;
    sp_world_init(&world, &service, &a, &tree);
    femu_profile_set(&service.profile, !strcmp(profile, "strict") ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    service.project_id = femu_slice_from_cstr(world.project);
    mst_rules(&world, "false");
    const char *path = "/v0/b/demo-p1.appspot.com/o/t";
    ss_wide_t media;
    char old[128], query[160];
    CHECK(sp_text(&world, "POST", "/v0/b/demo-p1.appspot.com/o", "name=t", "Bearer owner", "text/plain", "t") == 200U);
    femu_json_val_t reply;
    CHECK(femu_json_parse(world.body, &a, &reply) == FEMU_JSON_OK);
    const femu_json_val_t *initial = femu_json_object_get(&reply, femu_slice_from_cstr("downloadTokens"));
    CHECK(initial && initial->kind == FEMU_JSON_STRING && initial->u.str_val.len > 0 && initial->u.str_val.len < sizeof(old));
    snprintf(old, sizeof(old), "%.*s", (int)initial->u.str_val.len, (const char *)initial->u.str_val.ptr);
    snprintf(query, sizeof(query), "alt=media&token=%s", old);
    CHECK(ss_wide(&world, &media, path, query, NULL, NULL) == 200U);
    bool omit = !strcmp(update, "omit"), replace = !strcmp(update, "replace");
    char body[1024] = "{\"metadata\":{";
    for (int i = 0; i < (!strcmp(size, "large") ? 17 : 1); i++)
      snprintf(body + strlen(body), sizeof(body) - strlen(body), "\"k%d\":\"v\",", i);
    snprintf(body + strlen(body), sizeof(body) - strlen(body), "\"%s\":%s}}",
             omit ? "other" : "firebaseStorageDownloadTokens",
             replace ? "\"tok-new-1,,tok-new-1\"" : !strcmp(update, "null") ? "null" : "\"\"");
    CHECK(sp_text(&world, "PATCH", "/storage/v1/b/demo-p1.appspot.com/o/t", "", "Bearer owner", "application/json", body) == 200U);
    CHECK(femu_json_parse(world.body, &a, &reply) == FEMU_JSON_OK);
    const femu_json_val_t *meta = femu_json_object_get(&reply, femu_slice_from_cstr("metadata"));
    CHECK(meta && mst_gcs_field_is(meta, "firebaseStorageDownloadTokens", replace ? "tok-new-1" : omit ? old : NULL));
    CHECK(ss_wide(&world, &media, path, query, NULL, NULL) == (omit ? 200U : 403U));
    CHECK(ss_wide(&world, &media, path, "alt=media&token=tok-new-1", NULL, NULL) == (replace ? 200U : 403U));
    if (omit) {
      CHECK(sp_text(&world, "PATCH", "/storage/v1/b/demo-p1.appspot.com/o/t", "", "Bearer owner", "application/json",
                    "{\"metadata\":null}") == 200U);
      CHECK(femu_json_parse(world.body, &a, &reply) == FEMU_JSON_OK);
      meta = femu_json_object_get(&reply, femu_slice_from_cstr("metadata"));
      CHECK(!meta || mst_gcs_field_is(meta, "firebaseStorageDownloadTokens", NULL));
      CHECK(ss_wide(&world, &media, path, query, NULL, NULL) == 403U);

      /* The Firestore listener has its own Storage dispatcher and metadata format. */
      femu_i128_t now = femu_i128_from_sec_nanos(1700002000LL, 0U);
      const char *shared = "/v0/b/bkt/o/shared";
      CHECK(m6_dispatch_req(&service, &a, now, "POST", "/v0/b/bkt/o", "name=shared", &kFixtureOwner, 1U,
                            femu_slice_from_cstr("t"), world.xh, &world.xhc, &world.body) == 200U);
      CHECK(femu_json_parse(world.body, &a, &reply) == FEMU_JSON_OK);
      initial = femu_json_object_get(&reply, femu_slice_from_cstr("downloadTokens"));
      CHECK(initial && initial->kind == FEMU_JSON_STRING && initial->u.str_val.len > 0 && initial->u.str_val.len < sizeof(old));
      snprintf(query, sizeof(query), "alt=media&token=%.*s", (int)initial->u.str_val.len, (const char *)initial->u.str_val.ptr);
      CHECK(m6_dispatch_req(&service, &a, now, "GET", shared, query, NULL, 0U, (femu_slice_t){0},
                            world.xh, &world.xhc, &world.body) == 200U);
      CHECK(m6_dispatch_req(&service, &a, now, "PATCH", "/storage/v1/b/bkt/o/shared", "", &kFixtureOwner, 1U,
                            femu_slice_from_cstr("{\"metadata\":null}"), world.xh, &world.xhc, &world.body) == 200U);
      CHECK(!sp_body_has(&world, "firebaseStorageDownloadTokens"));
      CHECK(m6_dispatch_req(&service, &a, now, "GET", shared, query, NULL, 0U, (femu_slice_t){0},
                            world.xh, &world.xhc, &world.body) == 403U);
    }
    femu_services_destroy(&service);
    femu_btree_destroy(&tree);
    femu_arena_destroy(&a);
    cases++;
  }
  CHECK(fclose(rows) == 0 && cases == 16U);
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=t", NULL, "text/plain", "t") == 200U);

  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/t", "", NULL, "application/json", "{\n\"x\":}") == 400U);
  CHECK(sp_body_has(&w, "metadata JSON: expected value at line 2 column 5"));
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=t", NULL, "application/json", "[1,]") == 400U);
  CHECK(sp_body_has(&w, "\"message\":\"metadata JSON: trailing comma at line 1 column 4\""));
  static char long_tokens[8192], want[8192];
  CHECK(mst_tokens_after(&w, "t", "\"a,b\"", "a,b"));
  CHECK(mst_tokens_after(&w, "t", "\"t\"", "t"));
  CHECK(mst_tokens_after(&w, "t", "\"a,,b,\"", "a,b"));
  CHECK(mst_tokens_after(&w, "t", "\"a,a,b,a\"", "a,b"));
  CHECK(mst_tokens_after(&w, "t", "\"\"", NULL));
  CHECK(mst_tokens_after(&w, "t", "\",\"", NULL));
  /* 128 bytes are kept, 129 are not. */
  memset(long_tokens, 0, sizeof(long_tokens));
  long_tokens[0] = '"';
  memset(long_tokens + 1, 'k', 128U);
  long_tokens[129] = ',';
  memset(long_tokens + 130, 'm', 129U);
  long_tokens[259] = '"';
  memset(want, 0, sizeof(want));
  memset(want, 'k', 128U);
  CHECK(mst_tokens_after(&w, "t", long_tokens, want));
  /* 33 tokens keep the first 32. */
  {
    size_t n = 0U, wn = 0U;
    n += (size_t)snprintf(long_tokens + n, sizeof(long_tokens) - n, "\"");
    for (int i = 0; i < 33; i++) {
      n += (size_t)snprintf(long_tokens + n, sizeof(long_tokens) - n, "%sx%02d", i > 0 ? "," : "", i);
      if (i < 32) wn += (size_t)snprintf(want + wn, sizeof(want) - wn, "%sx%02d", i > 0 ? "," : "", i);
    }
    (void)snprintf(long_tokens + n, sizeof(long_tokens) - n, "\"");
    CHECK(mst_tokens_after(&w, "t", long_tokens, want));
    CHECK(!sp_body_has(&w, "x32"));
  }

  /* Custom metadata: a null removes a key, whatever its position, and the others keep their order. */
  CHECK(sp_text(&w, "PUT", "/storage/v1/b/b1/o/t", "", NULL, "application/json",
                "{\"metadata\":{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\"}}") == 200U);
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/t", "", NULL, "application/json", "{\"metadata\":{\"c\":null}}") == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"a\":\"1\",\"b\":\"2\"}"));
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/t", "", NULL, "application/json", "{\"metadata\":{\"a\":null}}") == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"b\":\"2\"}"));
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/t", "", NULL, "application/json", "{\"metadata\":{\"b\":null}}") == 200U);
  CHECK(!sp_body_has(&w, "\"metadata\""));
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/t", "", NULL, "application/json", "{\"metadata\":{\"n\":1}}") == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"n\":\"1\"}"));
  /* A non-string value is coerced with `serde_json::Value::to_string` (the official emulator's `JSON.stringify`):
   * floats in their shortest round-trip form, a whole float keeping its `.0`, objects and arrays compact. */
  {
    static const struct {
      const char *value;
      const char *stored;
    } k_coerced[] = {
        {"1.9", "1.9"},
        {"1.0", "1.0"},
        {"-0.0", "-0.0"},
        {"1e16", "1e+16"},
        {"0.00001", "0.00001"},
        {"1e-7", "1e-7"},
        {"true", "true"},
        {"[1, 2.5]", "[1,2.5]"},
    };
    for (size_t i = 0U; i < sizeof(k_coerced) / sizeof(k_coerced[0]); i++) {
      char doc[128], want[128];
      (void)snprintf(doc, sizeof(doc), "{\"metadata\":{\"n\":%s}}", k_coerced[i].value);
      CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/t", "", NULL, "application/json", doc) == 200U);
      (void)snprintf(want, sizeof(want), "\"metadata\":{\"n\":\"%s\"}", k_coerced[i].stored);
      CHECK(sp_body_has(&w, want));
    }
  }

  /* Custom metadata is limited to 8 KiB of keys, values and tokens. */
  {
    static char doc[9000];
    memset(long_tokens, 'v', 8192U);
    snprintf(doc, sizeof(doc), "{\"metadata\":{\"k\":\"%.8191s\"}}", long_tokens);
    CHECK(sp_text(&w, "PUT", "/storage/v1/b/b1/o/t", "", NULL, "application/json", doc) == 200U);
    snprintf(doc, sizeof(doc), "{\"metadata\":{\"k\":\"%.8192s\"}}", long_tokens);
    CHECK(sp_text(&w, "PUT", "/storage/v1/b/b1/o/t", "", NULL, "application/json", doc) == 400U);
    CHECK(sp_body_has(&w, "custom metadata exceeds 8 KiB"));
  }

  /* One-byte optional fields appear in both documents; a Firebase patch answers with the header fields it set, and
   * with none once they are cleared. */
  CHECK(sp_text(&w, "PUT", "/storage/v1/b/b1/o/t", "", NULL, "application/json", "{}") == 200U);
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/t", "", "Bearer owner", "application/json",
                "{\"contentDisposition\":\"d\",\"contentEncoding\":\"e\",\"cacheControl\":\"c\",\"contentLanguage\":\"l\"}") ==
        200U);
  CHECK(sp_body_has(&w, "\"contentEncoding\":\"e\"") && sp_body_has(&w, "\"cacheControl\":\"c\"") &&
        sp_body_has(&w, "\"contentDisposition\":\"d\"") && sp_body_has(&w, "\"contentLanguage\":\"l\""));
  char hv[64];
  CHECK(sp_header(&w, "content-disposition", hv, sizeof(hv)) != NULL && strcmp(hv, "d") == 0);
  CHECK(sp_header(&w, "content-encoding", hv, sizeof(hv)) != NULL && strcmp(hv, "e") == 0);
  CHECK(sp_header(&w, "cache-control", hv, sizeof(hv)) != NULL && strcmp(hv, "c") == 0);
  CHECK(sp_header(&w, "content-language", hv, sizeof(hv)) != NULL && strcmp(hv, "l") == 0);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/t", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"contentEncoding\":\"e\"") && sp_body_has(&w, "\"cacheControl\":\"c\"") &&
        sp_body_has(&w, "\"contentDisposition\":\"d\"") && sp_body_has(&w, "\"contentLanguage\":\"l\""));
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/t", "", "Bearer owner", "application/json",
                "{\"contentDisposition\":\"\",\"contentEncoding\":\"\",\"cacheControl\":\"\",\"contentLanguage\":\"\"}") == 200U);
  CHECK(sp_body_has(&w, "\"contentEncoding\":\"identity\"") && !sp_body_has(&w, "\"cacheControl\"") &&
        !sp_body_has(&w, "\"contentLanguage\""));
  CHECK(sp_header(&w, "content-disposition", hv, sizeof(hv)) == NULL && sp_header(&w, "content-encoding", hv, sizeof(hv)) == NULL &&
        sp_header(&w, "cache-control", hv, sizeof(hv)) == NULL && sp_header(&w, "content-language", hv, sizeof(hv)) == NULL);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Starts a Firebase resumable upload of `name`; the upload ID, or "" when the start was refused. */
static const char *mst_fb_start(sp_world_t *w, const char *name, const char *ct_header, femu_slice_t ct, const char *body) {
  femu_http_header_t h[4] = {{femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
                             {femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("resumable")},
                             {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("start")},
                             {femu_slice_from_cstr(ct_header != NULL ? ct_header : "X-Unused"), ct}};
  static char id[128];
  id[0] = '\0';
  if (sp_call(w, "POST", "/v0/b/b1/o", mf_fmt("name=%s", name), h, 4U, femu_slice_from_cstr(body)) != 200U) return id;
  CHECK(sp_header(w, "x-gupload-uploadid", id, sizeof(id)) != NULL);
  return id;
}

static uint16_t mst_fb_command(sp_world_t *w, const char *name, const char *id, const char *command, const char *body) {
  femu_http_header_t h[3] = {{femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
                             {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr(command)},
                             {femu_slice_from_cstr("X-Goog-Upload-Offset"), femu_slice_from_cstr("0")}};
  return sp_call(w, "POST", "/v0/b/b1/o", mf_fmt("name=%s&upload_id=%s", name, id), h, 3U,
                 femu_slice_from_cstr(body != NULL ? body : ""));
}

/* Resumable uploads in both dialects: the metadata document's contentType wins over the content-type header, a
 * header value is bounded to 255 bytes, a finished session answers its query and a repeated finalize, and the plain
 * statuses carry their reason phrases. */
static FEMU_TEST_NOINLINE void test_mut_storage_resumable(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  char hv[64], id[128];

  /* Firebase dialect. */
  snprintf(id, sizeof(id), "%s",
           mst_fb_start(&w, "fr", "X-Goog-Upload-Header-Content-Type", femu_slice_from_cstr("text/b"),
                        "{\"contentType\":\"text/a\"}"));
  CHECK(id[0] != '\0');
  CHECK(mst_fb_command(&w, "fr", id, "query", NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("OK")));
  CHECK(strcmp(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)), "active") == 0);
  CHECK(mst_fb_command(&w, "fr", id, "upload, finalize", "abc") == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"text/a\""));
  CHECK(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)) != NULL && strcmp(hv, "final") == 0);
  CHECK(mst_fb_command(&w, "fr", id, "finalize", NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("OK")));
  CHECK(strcmp(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)), "final") == 0);
  CHECK(mst_fb_command(&w, "fr", id, "query", NULL) == 200U);
  CHECK(strcmp(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)), "final") == 0);
  CHECK(mst_fb_command(&w, "fr", id, "cancel", NULL) == 400U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Upload has already been finalized.")));
  CHECK(mst_fb_command(&w, "fr", "nope", "query", NULL) == 404U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Not Found")));

  static char ct[300];
  memset(ct, 'c', 256U);
  memcpy(ct, "t/", 2U);
  const struct {
    size_t len;
    bool kept;
  } k_cts[] = {{255U, true}, {256U, false}};
  for (size_t i = 0U; i < 2U; i++) {
    snprintf(id, sizeof(id), "%s",
             mst_fb_start(&w, "fc", "X-Goog-Upload-Header-Content-Type",
                          femu_slice_from_bytes((const uint8_t *)ct, k_cts[i].len), ""));
    CHECK(id[0] != '\0');
    CHECK(mst_fb_command(&w, "fc", id, "upload, finalize", "abc") == 200U);
    CHECK(sp_body_has(&w, mf_fmt("\"contentType\":\"%.255s\"", ct)) == k_cts[i].kept);
  }

  /* JSON API dialect. */
  {
    femu_http_header_t h = {femu_slice_from_cstr("X-Upload-Content-Type"), femu_slice_from_cstr("text/b")};
    CHECK(sp_call(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=gr", &h, 1U,
                  femu_slice_from_cstr("{\"contentType\":\"text/a\"}")) == 200U);
    char location[512];
    CHECK(sp_header(&w, "location", location, sizeof(location)) != NULL);
    const char *query = strchr(location, '?');
    CHECK(query != NULL);
    femu_http_header_t cr = {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 0-*/*")};
    CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b1/o", query + 1, &cr, 1U, femu_slice_from_cstr("abc")) == 200U);
    CHECK(sp_body_has(&w, "\"contentType\":\"text/a\""));
    CHECK(sp_call(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=gh", &h, 1U,
                  femu_slice_from_cstr("{}")) == 200U);
    CHECK(sp_header(&w, "location", location, sizeof(location)) != NULL);
    query = strchr(location, '?');
    CHECK(query != NULL);
    CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b1/o", query + 1, &cr, 1U, femu_slice_from_cstr("abc")) == 200U);
    CHECK(sp_body_has(&w, "\"contentType\":\"text/b\""));
  }
  /* A missing ID is a bad request. Present IDs, including the empty string, are looked up. */
  CHECK(sp_text(&w, "DELETE", "/upload/storage/v1/b/b1/o", "", NULL, NULL, NULL) == 400U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Bad Request")));
  CHECK(sp_text(&w, "DELETE", "/upload/storage/v1/b/b1/o", "upload_id=", NULL, NULL, NULL) == 404U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Not Found")));
  CHECK(sp_text(&w, "DELETE", "/upload/storage/v1/b/b1/o", "upload_id=x", NULL, NULL, NULL) == 404U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Not Found")));

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Stores an object record as an earlier version of the emulator (or an import) left it. */
static void mst_put_record(femu_services_t *svc, const char *name, const char *json) {
  char key[256];
  int n = snprintf(key, sizeof(key), "obj/b1/%s", name);
  CHECK(n > 0 && (size_t)n < sizeof(key));
  CHECK(femu_btree_upsert(&svc->storage_store, femu_slice_from_bytes((const uint8_t *)key, (size_t)n),
                          femu_slice_from_cstr(json), NULL) == FEMU_STORE_OK);
}

/* Records written before a field existed, or with values a live upload never produces: the MD5 derived from the
 * bytes only when none was recorded, the default content type for an empty one, object times cut to milliseconds
 * (or the epoch when unreadable), and counters past INT64_MAX clamped for the rules. Then JSON API paging. */
static FEMU_TEST_NOINLINE void test_mut_storage_records_and_paging(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  mst_put_record(&svc, "legacy",
                 "{\"name\":\"legacy\",\"bucket\":\"b1\",\"generation\":\"9223372036854775808\","
                 "\"metageneration\":\"9223372036854775808\",\"size\":\"9223372036854775808\",\"dataB64\":\"aGk=\","
                 "\"contentType\":\"\",\"timeCreated\":\"2024-01-02T03:04:05Z\",\"updated\":\"bad\"}");
  mst_put_record(&svc, "recorded",
                 "{\"name\":\"recorded\",\"bucket\":\"b1\",\"generation\":\"1\",\"metageneration\":\"1\",\"size\":\"2\","
                 "\"dataB64\":\"aGk=\",\"md5Hash\":\"AAAA\",\"contentType\":\"x\","
                 "\"timeCreated\":\"2024-01-02T03:04:05.123456Z\",\"updated\":\"\"}");
  mst_put_record(&svc, "short",
                 "{\"name\":\"short\",\"bucket\":\"b1\",\"generation\":\"1\",\"metageneration\":\"1\",\"size\":\"0\","
                 "\"timeCreated\":\"2024-01-02T03:04:05.5Z\",\"updated\":\"2024-01-02T03:04:05.5Z\"}");

  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/legacy", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"md5Hash\":\"SfaKXIST7CwL9ImCHCH8Ow==\""));
  CHECK(sp_body_has(&w, "\"contentType\":\"application/octet-stream\""));
  CHECK(sp_body_has(&w, "\"timeCreated\":\"2024-01-02T03:04:05.000Z\""));
  CHECK(sp_body_has(&w, "\"updated\":\"1970-01-01T00:00:00.000Z\""));
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/recorded", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"md5Hash\":\"AAAA\""));
  CHECK(sp_body_has(&w, "\"contentType\":\"x\""));
  CHECK(sp_body_has(&w, "\"timeCreated\":\"2024-01-02T03:04:05.123Z\""));
  CHECK(sp_body_has(&w, "\"updated\":\"1970-01-01T00:00:00.000Z\""));
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/short", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"timeCreated\":\"2024-01-02T03:04:05.500Z\""));

  /* Counters at 2^63 reach the rules as INT64_MAX. */
  femu_slice_t anon = {NULL, 0U};
  CHECK(mst_read(&w,
                 "resource.generation == 9223372036854775807 && resource.metageneration == 9223372036854775807 && "
                 "resource.size == 9223372036854775807",
                 "/v0/b/b1/o/legacy", anon) == 200U);
  CHECK(mst_read(&w, "resource.generation < 0", "/v0/b/b1/o/legacy", anon) == 403U);
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);

  /* JSON API paging: a current token names the first entry of the next page. An unknown token restarts. */
  static const char *const k_names[] = {"p%2Fa", "p%2Fb", "p%2Fc"};
  for (size_t i = 0U; i < 3U; i++) {
    CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", mf_fmt("uploadType=media&name=%s", k_names[i]), NULL,
                  "text/plain", "x") == 200U);
  }
  static const struct {
    const char *query;
    const char *names;  /* The item names in order, comma-separated */
    const char *token;  /* NULL: none */
  } k_pages[] = {
      {"prefix=p%2F", "p/a,p/b,p/c", NULL},
      {"prefix=p%2F&maxResults=1", "p/a", "p/b"},
      {"prefix=p%2F&maxResults=%2B1", "p/a", "p/b"},
      {"prefix=q%2F&prefix=p%2F&maxResults=2&maxResults=%2B1", "p/a", "p/b"},
      {"prefix=p%2F&pageToken=p%2Fc&pageToken=p%2Fb", "p/b,p/c", NULL},
      {"prefix=p%2F&maxResults=2", "p/a,p/b", "p/c"},
      {"prefix=p%2F&maxResults=3", "p/a,p/b,p/c", NULL},
      {"prefix=p%2F&pageToken=p%2Fb", "p/b,p/c", NULL},
      {"prefix=p%2F&pageToken=p%2Fb&maxResults=1", "p/b", "p/c"},
      {"prefix=p%2F&pageToken=p%2Fbb", "p/a,p/b,p/c", NULL},
  };
  for (size_t i = 0U; i < sizeof(k_pages) / sizeof(k_pages[0]); i++) {
    CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o", k_pages[i].query, NULL, NULL, NULL) == 200U);
    femu_json_val_t doc;
    bool ok = femu_json_parse(w.body, &arena, &doc) == FEMU_JSON_OK && doc.kind == FEMU_JSON_OBJECT;
    const femu_json_val_t *items = ok ? femu_json_object_get(&doc, femu_slice_from_cstr("items")) : NULL;
    const femu_json_val_t *token = ok ? femu_json_object_get(&doc, femu_slice_from_cstr("nextPageToken")) : NULL;
    char got[256] = "";
    size_t n = 0U;
    for (size_t k = 0U; items != NULL && k < items->u.array_val.count; k++) {
      const femu_json_val_t *nm = femu_json_object_get(&items->u.array_val.items[k], femu_slice_from_cstr("name"));
      if (nm == NULL) continue;
      n += (size_t)snprintf(got + n, sizeof(got) - n, "%s%.*s", k > 0U ? "," : "", (int)nm->u.str_val.len,
                            (const char *)nm->u.str_val.ptr);
    }
    ok = ok && strcmp(got, k_pages[i].names) == 0 &&
         (k_pages[i].token == NULL ? token == NULL
                                   : token != NULL && femu_slice_eq(token->u.str_val, femu_slice_from_cstr(k_pages[i].token)));
    if (!ok) {
      fprintf(stderr, "page %s: %s\n", k_pages[i].query, got);
      CHECK(false);
    }
  }

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

typedef struct {
  int staged[3];
  int commits;
  int aborts;
  char last_name[64];
  bool last_json_has_name;
} mst_events_t;

static bool mst_on_event(void *ctx, uint8_t kind, femu_slice_t bucket, femu_slice_t name, femu_slice_t json,
                         femu_i128_t created, bool has_deleted, femu_i128_t deleted, femu_i128_t admitted, bool gcs_upload) {
  (void)bucket;
  (void)created;
  (void)has_deleted;
  (void)deleted;
  (void)admitted;
  (void)gcs_upload;
  mst_events_t *ev = (mst_events_t *)ctx;
  CHECK(kind < 3U);
  if (kind < 3U) ev->staged[kind]++;
  snprintf(ev->last_name, sizeof(ev->last_name), "%.*s", (int)name.len, (const char *)name.ptr);
  char want[96];
  snprintf(want, sizeof(want), "\"name\":\"%.*s\"", (int)name.len, (const char *)name.ptr);
  size_t n = strlen(want);
  ev->last_json_has_name = false;
  for (size_t i = 0U; i + n <= json.len; i++) {
    if (memcmp(json.ptr + i, want, n) == 0) ev->last_json_has_name = true;
  }
  return true;
}

static void mst_on_commit(void *ctx) { ((mst_events_t *)ctx)->commits++; }
static void mst_on_abort(void *ctx) { ((mst_events_t *)ctx)->aborts++; }

/* A patch and the first download token each announce a metadata update. Neither consumes a generation. */
static FEMU_TEST_NOINLINE void test_mut_storage_events(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  mst_events_t ev;
  memset(&ev, 0, sizeof(ev));
  svc.trigger_ctx = &ev;
  svc.on_st_stage_event = mst_on_event;
  svc.on_trigger_batch_commit = mst_on_commit;
  svc.on_trigger_batch_abort = mst_on_abort;

  char gen_a[32], gen_b[32], gen_c[32];
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=a", NULL, "text/plain", "a") == 200U);
  CHECK(mst_field(&w, "generation", gen_a, sizeof(gen_a)));
  CHECK(ev.staged[0] == 1 && ev.commits == 1 && ev.aborts == 0 && strcmp(ev.last_name, "a") == 0 && ev.last_json_has_name);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=b", NULL, "text/plain", "b") == 200U);
  CHECK(mst_field(&w, "generation", gen_b, sizeof(gen_b)));
  CHECK(ev.staged[0] == 2 && ev.commits == 2);
  /* A metadata patch of the older object stages a metadata event and leaves the next generation alone. */
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/a", "", NULL, "application/json", "{\"metadata\":{\"k\":\"v\"}}") ==
        200U);
  CHECK(ev.staged[0] == 2 && ev.staged[2] == 1 && ev.commits == 3);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=c", NULL, "text/plain", "c") == 200U);
  CHECK(mst_field(&w, "generation", gen_c, sizeof(gen_c)));
  CHECK(strtoull(gen_b, NULL, 10) == strtoull(gen_a, NULL, 10) + 1ULL);
  CHECK(strtoull(gen_c, NULL, 10) == strtoull(gen_b, NULL, 10) + 1ULL);
  CHECK(ev.staged[0] == 3 && ev.commits == 4);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/c", "alt=media", "Bearer owner", NULL, NULL) == 200U);
  CHECK(ev.staged[2] == 1 && ev.commits == 4);
  for (unsigned i = 0; i < 2; i++) {
    CHECK(sp_text(&w, "GET", "/v0/b/b1/o/c", "", "Bearer owner", NULL, NULL) == 200U);
    CHECK(sp_body_has(&w, "\"downloadTokens\":\""));
    CHECK(ev.staged[0] == 3 && ev.staged[1] == 0 && ev.staged[2] == 2 && ev.commits == 5 && ev.aborts == 0);
  }
  CHECK(sp_text(&w, "DELETE", "/storage/v1/b/b1/o/c", "", NULL, NULL, NULL) == 204U);
  CHECK(ev.staged[1] == 1 && ev.commits == 6 && ev.aborts == 0);

  svc.on_st_stage_event = NULL;
  svc.on_trigger_batch_commit = NULL;
  svc.on_trigger_batch_abort = NULL;
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* The number of download tokens in the last Firebase document, 0 when it names none. */
static size_t mst_token_count(sp_world_t *w) {
  char tokens[8192];
  if (!mst_field(w, "downloadTokens", tokens, sizeof(tokens)) || tokens[0] == '\0') return 0U;
  size_t n = 1U;
  for (const char *p = tokens; *p != '\0'; p++) n += *p == ',' ? 1U : 0U;
  return n;
}

/* Firebase token commands (a 32-token cap on minting, removal of the first, last and only token), a patch whose
 * rules compare the stored and the patched custom metadata, JSON API generation reads and copies, the bucket list
 * built from stored keys, and the rules routes' reason phrases and body bound. */
static FEMU_TEST_NOINLINE void test_mut_storage_tokens_and_routes(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  static char tokens[1024];

  /* Minting stops at 32 tokens and never starts a list with a comma. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=t0", NULL, "text/plain", "t") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/t0", "create_token=true", "Bearer owner", NULL, NULL) == 200U);
  CHECK(mst_token_count(&w) == 1U && !sp_body_has(&w, "\"downloadTokens\":\","));
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=tk", NULL, "text/plain", "t") == 200U);
  {
    size_t n = 0U;
    for (int i = 0; i < 31; i++) n += (size_t)snprintf(tokens + n, sizeof(tokens) - n, "%sx%02d", i > 0 ? "," : "", i);
  }
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/tk", "", NULL, "application/json",
                mf_fmt("{\"metadata\":{\"firebaseStorageDownloadTokens\":\"%s\"}}", tokens)) == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/tk", "create_token=true", "Bearer owner", NULL, NULL) == 200U);
  CHECK(mst_token_count(&w) == 32U && sp_body_has(&w, "\"downloadTokens\":\"x00,"));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/tk", "create_token=true", "Bearer owner", NULL, NULL) == 200U);
  CHECK(mst_token_count(&w) == 32U && sp_body_has(&w, "\"downloadTokens\":\"x00,"));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/tk", "create_token=false", "Bearer owner", NULL, NULL) == 400U);

  /* Removal keeps the others in order; removing the only token mints a new one. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=tk", NULL, "text/plain", "t") == 200U);
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/tk", "", NULL, "application/json",
                "{\"metadata\":{\"firebaseStorageDownloadTokens\":\"a,b,c\"}}") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/tk", "delete_token=a", "Bearer owner", NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"downloadTokens\":\"b,c\""));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/tk", "delete_token=c", "Bearer owner", NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"downloadTokens\":\"b\""));
  char gen_before[32], gen_after[32];
  CHECK(mst_field(&w, "metageneration", gen_before, sizeof(gen_before)));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/tk", "delete_token=b", "Bearer owner", NULL, NULL) == 200U);
  CHECK(mst_token_count(&w) == 1U && !sp_body_has(&w, "\"downloadTokens\":\"b\""));
  CHECK(mst_field(&w, "metageneration", gen_after, sizeof(gen_after)));
  CHECK(strtoull(gen_after, NULL, 10) == strtoull(gen_before, NULL, 10) + 2ULL);

  /* A Firebase patch: the rules see the stored metadata as resource and the patched one as request.resource. */
  {
    static const char k_rules[] =
        "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
        "    match /{all=**} { allow read: if true;\n"
        "      allow update: if resource.metadata.k == 'old' && request.resource.metadata.k == 'new'; }\n  }\n}\n";
    CHECK(sp_text(&w, "PUT", "/storage/v1/b/b1/o/tk", "", NULL, "application/json", "{\"metadata\":{\"k\":\"old\"}}") ==
          200U);
    CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(k_rules), NULL, NULL) == FEMU_CEL_OK);
    CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/tk", "", NULL, "application/json", "{\"metadata\":{\"k\":\"other\"}}") ==
          403U);
    CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/tk", "", NULL, "application/json", "{\"metadata\":{\"k\":\"new\"}}") == 200U);
    CHECK(sp_body_has(&w, "\"metadata\":{\"k\":\"new\"}"));
    CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/tk", "", NULL, "application/json", "{\"metadata\":{\"k\":\"new\"}}") == 403U);
    CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);
  }

  /* An absent generation reads the live object. A supplied generation must be an unsigned integer. */
  char gen[32];
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/tk", "", NULL, NULL, NULL) == 200U);
  CHECK(mst_field(&w, "generation", gen, sizeof(gen)));
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/tk", "generation=", NULL, NULL, NULL) == 400U);
  CHECK(sp_body_has(&w, "invalid generation"));
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/tk", "generation=invalid", NULL, NULL, NULL) == 400U);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/tk", mf_fmt("generation=%s", gen), NULL, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/tk", mf_fmt("generation=%%2B%s", gen), NULL, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/tk", strcmp(gen, "9") == 0 ? "generation=8" : "generation=9", NULL, NULL,
                NULL) == 404U);

  /* An explicit metadata field never carries forward source tokens. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=cs", NULL, "text/plain", "s") == 200U);
  CHECK(sp_text(&w, "PUT", "/storage/v1/b/b1/o/cs", "", NULL, "application/json",
                "{\"metadata\":{\"k\":\"v\",\"firebaseStorageDownloadTokens\":\"tok\"}}") == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"k\":\"v\",\"firebaseStorageDownloadTokens\":\"tok\"}"));
  CHECK(sp_text(&w, "POST", "/storage/v1/b/b1/o/cs/copyTo/b/b1/o/c1", "", NULL, "application/json",
                "{\"metadata\":{}}") == 200U);
  CHECK(!sp_body_has(&w, "firebaseStorageDownloadTokens") && !sp_body_has(&w, "\"k\":\"v\""));
  CHECK(sp_text(&w, "POST", "/storage/v1/b/b1/o/cs/copyTo/b/b1/o/c2", "", NULL, "application/json",
                "{\"metadata\":{\"n\":\"1\"}}") == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"n\":\"1\"}"));
  CHECK(sp_text(&w, "POST", "/storage/v1/b/b1/o/cs/copyTo/b/b1/o/c3", "", NULL, "application/json",
                "{\"metadata\":[\"n\"]}") == 200U);
  CHECK(!sp_body_has(&w, "firebaseStorageDownloadTokens") && !sp_body_has(&w, "\"k\":\"v\""));

  /* The bucket list names each bucket of the stored keys once, up to the first slash or the end of the key. */
  CHECK(femu_btree_upsert(&svc.storage_store, femu_slice_from_cstr("obj/xy"), femu_slice_from_cstr("{}"), NULL) ==
        FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&svc.storage_store, femu_slice_from_cstr("obj/z"), femu_slice_from_cstr("{}"), NULL) ==
        FEMU_STORE_OK);
  CHECK(sp_text(&w, "GET", "/b", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"name\":\"b1\"") && sp_body_has(&w, "\"name\":\"xy\"") && sp_body_has(&w, "\"name\":\"z\""));
  CHECK(!sp_body_has(&w, "\"name\":\"\""));

  /* The rules routes: reason phrases, and a body of at most 1 MiB. */
  {
    uint16_t st = 0U;
    const char *reason = NULL, *ct = NULL;
    femu_slice_t body;
    static const struct {
      const char *method;
      const char *body;
      uint16_t status;
      const char *reason;
    } k_routes[] = {{"GET", "", 200U, "OK"}, {"PUT", "{}", 400U, "Bad Request"}, {"PATCH", "", 404U, "Not Found"}};
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(femu_storage_handle_rules_route(&svc, femu_slice_from_cstr(k_routes[i].method),
                                            femu_slice_from_cstr(k_routes[i].body), &arena, &st, &reason, &ct, &body));
      CHECK(st == k_routes[i].status && reason != NULL && strcmp(reason, k_routes[i].reason) == 0);
    }
    static char big[1024U * 1024U + 2U];
    memset(big, ' ', sizeof(big) - 1U);
    big[sizeof(big) - 1U] = '\0';
    big[1024U * 1024U] = '\0';
    CHECK(sp_text(&w, "PUT", "/internal/setRules", "", NULL, "application/json", big) == 400U);
    big[1024U * 1024U] = ' ';
    CHECK(sp_text(&w, "PUT", "/internal/setRules", "", NULL, "application/json", big) == 413U);
  }

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* One JSON API resumable PUT with a Content-Range header. */
static uint16_t mst_gcs_put(sp_world_t *w, const char *query, const char *range, const char *body) {
  femu_http_header_t h = {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr(range)};
  return sp_call(w, "PUT", "/upload/storage/v1/b/b1/o", query, &h, 1U, femu_slice_from_cstr(body));
}

/* JSON API resumable chunks: the received range a 308 reports (none before the first byte), a chunk must start at the
 * received offset and end at or after it, and a finished session answers a probe with the stored object rather than
 * committing it again. */
static FEMU_TEST_NOINLINE void test_mut_storage_resumable_chunks(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  char location[512], hv[64], gen[32], gen_probe[32];
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=rc", NULL, "application/json",
                "{}") == 200U);
  CHECK(sp_header(&w, "location", location, sizeof(location)) != NULL);
  const char *q = strchr(location, '?');
  CHECK(q != NULL);
  q = q != NULL ? q + 1 : "";
  static char query[512];
  snprintf(query, sizeof(query), "%s", q);

  CHECK(mst_gcs_put(&w, query, "bytes */*", "") == 308U);
  CHECK(sp_header(&w, "range", hv, sizeof(hv)) == NULL);
  CHECK(mst_gcs_put(&w, query, "bytes 0-0/*", "a") == 308U);
  CHECK(sp_header(&w, "range", hv, sizeof(hv)) != NULL && strcmp(hv, "bytes=0-0") == 0);
  CHECK(mst_gcs_put(&w, query, "bytes 1-1/*", "b") == 308U);
  CHECK(sp_header(&w, "range", hv, sizeof(hv)) != NULL && strcmp(hv, "bytes=0-1") == 0);
  CHECK(mst_gcs_put(&w, query, "bytes 2-1/*", "") == 400U);
  CHECK(sp_body_has(&w, "invalid Content-Range"));
  CHECK(mst_gcs_put(&w, query, "bytes 1-1/*", "B") == 308U);
  CHECK(sp_header(&w, "range", hv, sizeof(hv)) != NULL && strcmp(hv, "bytes=0-1") == 0);
  CHECK(mst_gcs_put(&w, query, "bytes 2-2/3", "c") == 200U);
  CHECK(sp_body_has(&w, "\"size\":\"3\""));
  CHECK(mst_field(&w, "generation", gen, sizeof(gen)));
  CHECK(mst_gcs_put(&w, query, "bytes */3", "") == 200U);
  CHECK(mst_field(&w, "generation", gen_probe, sizeof(gen_probe)));
  CHECK(strcmp(gen, gen_probe) == 0);
  CHECK(mst_gcs_put(&w, query, "bytes 3-3/4", "d") == 400U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* One request served straight through the Storage entry point; slots past the request's header count may hold leftovers
 * the server must not read. */
typedef struct {
  femu_http_header_t out[16];
  size_t count;
  femu_slice_t body;
  uint16_t status;
} mst_served_t;

static void mst_serve(sp_world_t *w, femu_http1_req_t *req, mst_served_t *r) {
  const char *reason = NULL, *ct = NULL;
  for (size_t i = 0U; i < 16U; i++) r->out[i] = (femu_http_header_t){femu_slice_from_cstr("sentinel"), femu_slice_from_cstr("")};
  r->count = 0U;
  r->status = 0U;
  CHECK(femu_test_storage_serve(w->svc, req, femu_slice_from_cstr(w->project), femu_i128_from_sec_nanos(1700002000LL, 0U),
                                 w->arena, &r->status, &reason, &ct, r->out, 16U, &r->count, &r->body, true));
}

static bool mst_slice_has(femu_slice_t s, const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0U; i + n <= s.len; i++) {
    if (memcmp(s.ptr + i, needle, n) == 0) return true;
  }
  return false;
}

static bool mst_served_names(const mst_served_t *r, const char *const *names, size_t n) {
  if (r->count != n) return false;
  for (size_t i = 0U; i < n; i++) {
    if (!femu_slice_eq(r->out[i].name, femu_slice_from_cstr(names[i]))) return false;
  }
  for (size_t i = n; i < 16U; i++) {
    if (!femu_slice_eq(r->out[i].name, femu_slice_from_cstr("sentinel"))) return false;
  }
  return true;
}

/* An answer's own headers come before its CORS headers, and request header slots past the count are never read. Then
 * routing by segment count: the
 * XML-style read of a path longer than the route table, a two-segment read, and a Firebase path with a sixth segment. */
static FEMU_TEST_NOINLINE void test_mut_storage_serve_bounds(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  mst_served_t r;
  femu_http1_req_t req;

  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("POST");
  req.path_raw = femu_slice_from_cstr("/v0/b/b1/o");
  req.query_raw = femu_slice_from_cstr("name=r");
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  req.headers[1] = (femu_http_header_t){femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("resumable")};
  req.headers[2] = (femu_http_header_t){femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("start")};
  req.headers[3] = (femu_http_header_t){femu_slice_from_cstr("Origin"), femu_slice_from_cstr("http://localhost")};
  req.header_count = 4U;
  static const char *const k_all[] = {"x-goog-upload-chunk-granularity", "x-goog-upload-control-url", "x-goog-upload-status",
                                      "x-gupload-uploadid", "x-goog-upload-url", "access-control-allow-origin",
                                      "access-control-expose-headers", "vary"};
  mst_serve(&w, &req, &r);
  CHECK(r.status == 200U && mst_served_names(&r, k_all, 8U));

  /* Leftovers past the header count: a second Origin and a Host. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=x", NULL, "text/plain", "x") == 200U);
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("GET");
  req.path_raw = femu_slice_from_cstr("/storage/v1/b/b1/o/x");
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Origin"), femu_slice_from_cstr("http://localhost")};
  req.headers[1] = (femu_http_header_t){femu_slice_from_cstr("Origin"), femu_slice_from_cstr("http://localhost")};
  req.header_count = 1U;
  mst_serve(&w, &req, &r);
  CHECK(r.status == 200U);
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr("leftover")};
  req.header_count = 0U;
  mst_serve(&w, &req, &r);
  CHECK(r.status == 200U && mst_slice_has(r.body, "\"selfLink\":\"http://127.0.0.1/"));

  /* Routing by segment count. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=a%2Fb%2Fc%2Fd%2Fe%2Ff%2Fg%2Fh%2Fi%2Fj%2Fk%2Fl",
                NULL, "text/plain", "deep") == 200U);
  CHECK(sp_text(&w, "GET", "/b1/a/b/c/d/e/f/g/h/i/j/k/l", "", NULL, NULL, NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("deep")));
  CHECK(sp_text(&w, "GET", "/b1/x", "", NULL, NULL, NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("x")));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/x/y", "", "Bearer owner", NULL, NULL) != 200U);
  CHECK(!sp_body_has(&w, "\"items\""));

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Metadata documents up to 64 KiB, upload names from the query or the document, and the Firebase multipart refusal
 * that echoes at most 200 bytes of the content type. */
static FEMU_TEST_NOINLINE void test_mut_storage_documents(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  static char doc[65540];

  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=d", NULL, "text/plain", "d") == 200U);
  /* `{` + spaces + `}`: exactly 64 KiB parses, one byte more does not. */
  memset(doc, ' ', sizeof(doc));
  doc[0] = '{';
  doc[65535] = '}';
  doc[65536] = '\0';
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/d", "", NULL, "application/json", doc) == 200U);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=r64", NULL, "application/json",
                doc) == 200U);
  doc[65535] = ' ';
  doc[65536] = '}';
  doc[65537] = '\0';
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/d", "", NULL, "application/json", doc) == 400U);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=r65", NULL, "application/json",
                doc) == 400U);

  /* The JSON API takes the name from the document when the query has none, and only a non-empty one. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable", NULL, "application/json",
                "{\"name\":\"\"}") == 400U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Bad Request")));
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=", NULL, "application/json",
                "{\"name\":\"q\"}") == 200U);
  char location[512];
  CHECK(sp_header(&w, "location", location, sizeof(location)) != NULL);
  {
    const char *q = strchr(location, '?');
    CHECK(q != NULL);
    femu_http_header_t cr = {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 0-0/1")};
    CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b1/o", q != NULL ? q + 1 : "", &cr, 1U, femu_slice_from_cstr("q")) ==
          200U);
    CHECK(sp_body_has(&w, "\"name\":\"q\""));
  }

  /* The Firebase dialect needs a non-empty name. */
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=", "Bearer owner", "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=f", "Bearer owner", "text/plain", "x") == 200U);
  CHECK(sp_body_has(&w, "\"name\":\"f\""));

  /* A multipart upload without a boundary: the refusal echoes the first 200 bytes of the content type. */
  {
    static char ct[260], want[260];
    memset(ct, 'c', 201U);
    ct[201] = '\0';
    femu_http_header_t h[3] = {{femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
                               {femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("multipart")},
                               {femu_slice_from_cstr("Content-Type"), femu_slice_from_bytes((const uint8_t *)ct, 200U)}};
    snprintf(want, sizeof(want), "Bad content type. %.200s", ct);
    CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=m", h, 3U, femu_slice_from_cstr("x")) == 400U);
    CHECK(femu_slice_eq(w.body, femu_slice_from_cstr(want)));
    h[2].value = femu_slice_from_bytes((const uint8_t *)ct, 201U);
    CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=m", h, 3U, femu_slice_from_cstr("x")) == 400U);
    CHECK(femu_slice_eq(w.body, femu_slice_from_cstr(want)));
  }

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* The Content-Disposition of a media download: the stored value up to its own `; filename*=` (found even at the very
 * end), or `attachment`, then the RFC 5987 base name of the object. */
static FEMU_TEST_NOINLINE void test_mut_storage_media_disposition(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  static const struct {
    const char *name;     /* Percent-encoded for the query */
    const char *stored;   /* NULL: none */
    const char *want;
  } k_rows[] = {
      {"ab", NULL, "attachment; filename*=ab"},
      {"d%2Fab", NULL, "attachment; filename*=ab"},
      {"ab", "i", "i; filename*=ab"},
      {"ab", "x; filename*=", "x; filename*=ab"},
      {"ab", "x; filename*=old", "x; filename*=ab"},
      {"ab", "; filename*=", "; filename*=ab"},
      {"ab", "x; filename*", "x; filename*; filename*=ab"},
  };
  char hv[128];
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", mf_fmt("uploadType=media&name=%s", k_rows[i].name), NULL,
                  "text/plain", "m") == 200U);
    if (k_rows[i].stored != NULL) {
      CHECK(sp_text(&w, "PATCH", mf_fmt("/storage/v1/b/b1/o/%s", k_rows[i].name), "", NULL, "application/json",
                    mf_fmt("{\"contentDisposition\":\"%s\"}", k_rows[i].stored)) == 200U);
    }
    CHECK(sp_text(&w, "GET", mf_fmt("/storage/v1/b/b1/o/%s", k_rows[i].name), "alt=media", NULL, NULL, NULL) == 200U);
    bool ok = sp_header(&w, "content-disposition", hv, sizeof(hv)) != NULL && strcmp(hv, k_rows[i].want) == 0;
    if (!ok) {
      fprintf(stderr, "disposition row %zu: %s\n", i, hv);
      CHECK(false);
    }
  }
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Firebase resumable session states: a cancelled session reports `cancelled`, a non-string contentType in the
 * document leaves the header's, and a finalize the rules refuse answers 403 with a single `final` status and stays
 * refused. */
static FEMU_TEST_NOINLINE void test_mut_storage_fb_session_states(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  char id[128], hv[64];

  snprintf(id, sizeof(id), "%s", mst_fb_start(&w, "sc", NULL, femu_slice_from_cstr(""), ""));
  CHECK(id[0] != '\0');
  CHECK(mst_fb_command(&w, "sc", id, "cancel", NULL) == 200U);
  CHECK(mst_fb_command(&w, "sc", id, "query", NULL) == 200U);
  CHECK(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)) != NULL && strcmp(hv, "cancelled") == 0);
  CHECK(mst_fb_command(&w, "sc", id, "upload, finalize", "x") == 400U);

  snprintf(id, sizeof(id), "%s",
           mst_fb_start(&w, "sn", "X-Goog-Upload-Header-Content-Type", femu_slice_from_cstr("text/b"),
                        "{\"contentType\":5}"));
  CHECK(id[0] != '\0');
  CHECK(mst_fb_command(&w, "sn", id, "upload, finalize", "x") == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"text/b\""));

  static const char k_deny[] =
      "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
      "    match /{all=**} { allow read: if true; allow write: if request.auth == null; }\n  }\n}\n";
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(k_deny), NULL, NULL) == FEMU_CEL_OK);
  {
    femu_http_header_t h[3] = {{femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("resumable")},
                               {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("start")},
                               {femu_slice_from_cstr("Authorization"),
                                femu_slice_from_cstr("Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSIsImF1ZCI6Im90aGVyIn0.")}};
    CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=sd", h, 3U, femu_slice_from_cstr("")) == 200U);
    CHECK(sp_header(&w, "x-gupload-uploadid", id, sizeof(id)) != NULL);
    femu_http_header_t f[3] = {{femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("upload, finalize")},
                               {femu_slice_from_cstr("X-Goog-Upload-Offset"), femu_slice_from_cstr("0")}, h[2]};
    CHECK(sp_call(&w, "POST", "/v0/b/b1/o", mf_fmt("name=sd&upload_id=%s", id), f, 3U, femu_slice_from_cstr("x")) ==
          403U);
    {
      size_t statuses = 0U;
      for (size_t i = 0U; i < w.xhc; i++) {
        statuses += femu_slice_eq(w.xh[i].name, femu_slice_from_cstr("x-goog-upload-status")) ? 1U : 0U;
      }
      CHECK(statuses == 1U);
      CHECK(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)) != NULL && strcmp(hv, "final") == 0);
    }
    f[0].value = femu_slice_from_cstr("finalize");
    CHECK(sp_call(&w, "POST", "/v0/b/b1/o", mf_fmt("name=sd&upload_id=%s", id), f, 3U, femu_slice_from_cstr("")) ==
          403U);
    CHECK(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)) != NULL && strcmp(hv, "final") == 0);
  }
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/sd", "", NULL, NULL, NULL) == 404U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Production-shaped JSON API errors carry no location fields, one-byte page tokens, request.path for reads and lists
 * under the rules, and the reserved ACME prefix refused even as the whole name. */
static FEMU_TEST_NOINLINE void test_mut_storage_prod_errors(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  char location[512];

  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=pe", NULL, "application/json", "{}") ==
        200U);
  CHECK(sp_header(&w, "location", location, sizeof(location)) != NULL);
  const char *q = strchr(location, '?');
  CHECK(q != NULL);
  CHECK(sp_text(&w, "DELETE", "/upload/storage/v1/b/b1/o", q != NULL ? q + 1 : "", NULL, NULL, NULL) == 499U);
  CHECK(sp_body_has(&w, "\"reason\": \"clientClosedRequest\"\n      }\n    ]\n  }\n}\n"));
  CHECK(!sp_body_has(&w, "location"));
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=pe", NULL, "application/json", "{") ==
        400U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr(
      "{\"error\":{\"code\":400,\"errors\":[{\"domain\":\"global\",\"message\":\"metadata JSON: EOF while parsing an object at line 1 column 1\",\"reason\":\"invalid\"}],\"message\":\"metadata JSON: EOF while parsing an object at line 1 column 1\"}}")));
  CHECK(!sp_body_has(&w, "location"));

  /* A one-byte token naming an entry resumes there. A token past every entry restarts. */
  static const char *const k_short[] = {"a", "b", "c"};
  for (size_t i = 0U; i < 3U; i++) {
    CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b2/o", mf_fmt("uploadType=media&name=%s", k_short[i]), NULL,
                  "text/plain", "x") == 200U);
  }
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b2/o", "pageToken=b", NULL, NULL, NULL) == 200U);
  CHECK(!sp_body_has(&w, "\"name\":\"a\"") && sp_body_has(&w, "\"name\":\"b\"") && sp_body_has(&w, "\"name\":\"c\""));
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b2/o", "pageToken=z", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"name\":\"a\"") && sp_body_has(&w, "\"name\":\"b\"") && sp_body_has(&w, "\"name\":\"c\""));
  CHECK(!sp_body_has(&w, "\"nextPageToken\""));

  /* Removing a token from an object without any mints one; removing an absent one keeps a one-byte token. */
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b2/o", "uploadType=media&name=nt", NULL, "text/plain", "x") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b2/o/nt", "delete_token=x", "Bearer owner", NULL, NULL) == 200U);
  CHECK(mst_token_count(&w) == 1U);
  CHECK(sp_text(&w, "PUT", "/storage/v1/b/b2/o/c", "", NULL, "application/json",
                "{\"metadata\":{\"firebaseStorageDownloadTokens\":\"t\"}}") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b2/o/c", "delete_token=u", "Bearer owner", NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"downloadTokens\":\"t\""));

  /* A one-byte X-Upload-Content-Type is the resumable object's type. */
  {
    femu_http_header_t h = {femu_slice_from_cstr("X-Upload-Content-Type"), femu_slice_from_cstr("x")};
    CHECK(sp_call(&w, "POST", "/upload/storage/v1/b/b2/o", "uploadType=resumable&name=ct1", &h, 1U,
                  femu_slice_from_cstr("")) == 200U);
    CHECK(sp_header(&w, "location", location, sizeof(location)) != NULL);
    q = strchr(location, '?');
    CHECK(q != NULL);
    femu_http_header_t cr = {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 0-0/1")};
    CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b2/o", q != NULL ? q + 1 : "", &cr, 1U, femu_slice_from_cstr("x")) ==
          200U);
    CHECK(sp_body_has(&w, "\"contentType\":\"x\""));
  }

  /* request.path under the rules: concrete for a read and for a list without a delimiter, undetermined for a list
   * with another delimiter. */
  {
    static const char k_path_rules[] =
        "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
        "    match /{all=**} { allow read: if request.path != null; }\n  }\n}\n";
    CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(k_path_rules), NULL, NULL) == FEMU_CEL_OK);
    CHECK(sp_text(&w, "GET", "/v0/b/b2/o/a", "", NULL, NULL, NULL) == 200U);
    CHECK(sp_text(&w, "GET", "/v0/b/b2/o", "", NULL, NULL, NULL) == 200U);
    CHECK(sp_text(&w, "GET", "/v0/b/b2/o", "delimiter=x", NULL, NULL, NULL) == 403U);
    CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);
  }

  /* `.well-known/acme-challenge/` is 27 bytes: refused alone and as a prefix; one byte short is a plain name. */
  static const struct {
    const char *name;
    uint16_t status;
  } k_names[] = {{".well-known%2Facme-challenge%2F", 400U},
                 {".well-known%2Facme-challenge%2Fx", 400U},
                 {".well-known%2Facme-challenge", 200U},
                 {".well-known%2Facme-challengex", 200U}};
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    uint16_t st = sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", mf_fmt("uploadType=media&name=%s", k_names[i].name),
                          NULL, "text/plain", "x");
    if (st != k_names[i].status) {
      fprintf(stderr, "acme row %zu: %u\n", i, (unsigned)st);
      CHECK(false);
    }
  }

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Size bounds that need large inputs: under a 16 MiB limit an object of exactly 16 MiB is stored in either dialect and
 * one byte more is refused, the default limit takes that byte, and a JSON API page holds at most 1000 entries even when more are asked for. */
static FEMU_TEST_NOINLINE void test_mut_storage_large_bounds(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  const size_t k_max = 16U * 1024U * 1024U;
  uint8_t *big = (uint8_t *)malloc(k_max + 1U);
  CHECK(big != NULL);
  if (big != NULL) {
    memset(big, 'b', k_max + 1U);
    svc.profile.storage_max_object_bytes = k_max;
    femu_http_header_t ct = {femu_slice_from_cstr("Content-Type"), femu_slice_from_cstr("text/plain")};
    CHECK(sp_call(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=g16", &ct, 1U,
                  femu_slice_from_bytes(big, k_max)) == 200U);
    CHECK(sp_body_has(&w, "\"size\":\"16777216\""));
    CHECK(sp_call(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=g17", &ct, 1U,
                  femu_slice_from_bytes(big, k_max + 1U)) == 413U);
    femu_http_header_t fh[2] = {{femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")}, ct};
    CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=f16", fh, 2U, femu_slice_from_bytes(big, k_max)) == 200U);
    CHECK(sp_body_has(&w, "\"size\":\"16777216\""));
    CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=f17", fh, 2U, femu_slice_from_bytes(big, k_max + 1U)) == 413U);
    svc.profile.storage_max_object_bytes = 0U;
    CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=f17", fh, 2U, femu_slice_from_bytes(big, k_max + 1U)) == 200U);
    CHECK(sp_body_has(&w, "\"size\":\"16777217\""));
    CHECK(sp_text(&w, "DELETE", "/storage/v1/b/b1/o/f17", "", NULL, NULL, NULL) == 204U);
    free(big);
  }
  CHECK(sp_text(&w, "DELETE", "/storage/v1/b/b1/o/g16", "", NULL, NULL, NULL) == 204U);
  CHECK(sp_text(&w, "DELETE", "/storage/v1/b/b1/o/f16", "", NULL, NULL, NULL) == 204U);

  /* 1001 objects: asking for 1001 still pages at 1000. */
  for (int i = 0; i < 1001; i++) {
    CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b3/o", mf_fmt("uploadType=media&name=n%04d", i), NULL, "text/plain",
                  "") == 200U);
  }
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b3/o", "maxResults=1001", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"nextPageToken\":\"n1000\""));
  CHECK(sp_body_has(&w, "\"name\":\"n0999\"") && !sp_body_has(&w, "\"name\":\"n1000\""));

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Array claims of a decoded token reach the rules element by element, and a stored record whose bytes do not decode
 * (with no recorded digest to fall back on) is answered as a server error. */
static FEMU_TEST_NOINLINE void test_mut_storage_claims_and_records(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=ar", NULL, "text/plain", "a") == 200U);

  const char *two = mf_fmt("Bearer %s", it_unsigned(&arena, "{\"alg\":\"none\"}",
                                                    "{\"sub\":\"u1\",\"aud\":\"other\",\"r\":[\"a\",\"b\"]}"));
  const char *one = mf_fmt("Bearer %s", it_unsigned(&arena, "{\"alg\":\"none\"}",
                                                    "{\"sub\":\"u1\",\"aud\":\"other\",\"r\":[\"a\"]}"));
  static const struct {
    bool two;
    const char *cond;
    uint16_t status;
  } k_rows[] = {
      {true, "request.auth.token.r.size() == 2 && request.auth.token.r[0] == 'a' && request.auth.token.r[1] == 'b'", 200U},
      {true, "'b' in request.auth.token.r", 200U},
      {true, "request.auth.token.r[1] == 'a'", 403U},
      {false, "request.auth.token.r.size() == 1 && request.auth.token.r[0] == 'a'", 200U},
      {false, "'b' in request.auth.token.r", 403U},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    const char *auth = k_rows[i].two ? two : one;
    uint16_t st = mst_read(&w, k_rows[i].cond, "/v0/b/b1/o/ar", femu_slice_from_cstr(auth));
    if (st != k_rows[i].status) {
      fprintf(stderr, "claims row %zu: %u\n", i, (unsigned)st);
      CHECK(false);
    }
  }
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);

  mst_put_record(&svc, "bad64",
                 "{\"name\":\"bad64\",\"bucket\":\"b1\",\"generation\":\"1\",\"metageneration\":\"1\",\"size\":\"1\","
                 "\"dataB64\":\"A\"}");
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/bad64", "", NULL, NULL, NULL) == 500U);
  mst_put_record(&svc, "ok64",
                 "{\"name\":\"ok64\",\"bucket\":\"b1\",\"generation\":\"1\",\"metageneration\":\"1\",\"size\":\"1\","
                 "\"dataB64\":\"A\",\"md5Hash\":\"m\"}");
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/ok64", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"md5Hash\":\"m\""));

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static double mst_cpu_seconds(void) {
  struct timespec at;
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &at);
  return (double)at.tv_sec + (double)at.tv_nsec / 1e9;
}

static double mst_patch_many_keys_seconds(unsigned keys) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  const char *path = "/storage/v1/b/demo-p1.appspot.com/o/scale";
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/demo-p1.appspot.com/o", "uploadType=media&name=scale",
                "Bearer owner", "text/plain", "x") == 200U);
  size_t cap = (size_t)keys * 16U + 128U;
  char *body = (char *)malloc(cap);
  CHECK(body != NULL);
  size_t len = (size_t)snprintf(body, cap, "{\"metadata\":{");
  for (unsigned i = 0U; i < keys; i++) {
    int n = snprintf(body + len, cap - len, "%s\"k%u\":null", i == 0U ? "" : ",", i);
    CHECK(n > 0 && (size_t)n < cap - len);
    len += (size_t)n;
  }
  int tail = snprintf(body + len, cap - len, ",\"keep\":\"ok\"}}");
  CHECK(tail > 0 && (size_t)tail < cap - len);
  len += (size_t)tail;
  CHECK(len <= FEMU_MAX_STORAGE_META_JSON_BYTES);

  double start = mst_cpu_seconds();
  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", "application/json", body) == 200U);
  double elapsed = mst_cpu_seconds() - start;
  CHECK(sp_body_has(&w, "\"metadata\":{\"keep\":\"ok\"}"));

  free(body);
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
  return elapsed;
}

static FEMU_TEST_NOINLINE void test_mut_storage_metadata_many_keys(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  const char *path = "/storage/v1/b/demo-p1.appspot.com/o/ordered";
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/demo-p1.appspot.com/o", "uploadType=media&name=ordered",
                "Bearer owner", "text/plain", "x") == 200U);

  /* Seed > 16 initial keys so se_apply_patch takes the hash-table path. */
  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", "application/json",
                "{\"metadata\":{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\",\"d\":\"4\",\"e\":\"5\",\"f\":\"6\","
                "\"g\":\"7\",\"h\":\"8\",\"i\":\"9\",\"j\":\"10\",\"k\":\"11\",\"l\":\"12\","
                "\"m\":\"13\",\"n\":\"14\",\"o\":\"15\",\"p\":\"16\",\"q\":\"17\",\"r\":\"18\"}}") == 200U);

  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", "application/json",
                "{\"metadata\":{\"a\":\"10\",\"b\":null,\"c\":\"30\",\"d\":null,\"e\":\"51\","
                "\"f\":null,\"g\":null,\"h\":null,\"i\":null,\"j\":null,\"k\":null,\"l\":null,"
                "\"m\":null,\"n\":null,\"o\":null,\"p\":null,\"q\":null,\"r\":null}}") == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"a\":\"10\",\"c\":\"30\",\"e\":\"51\"}"));

  /* Re-inserting deleted keys appends them at the end while preserving existing positions. */
  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", "application/json",
                "{\"metadata\":{\"b\":\"200\",\"d\":\"41\",\"z\":\"99\",\"k0\":null,\"k1\":null,"
                "\"k2\":null,\"k3\":null,\"k4\":null,\"k5\":null,\"k6\":null,\"k7\":null,"
                "\"k8\":null,\"k9\":null,\"k10\":null,\"k11\":null,\"k12\":null,\"k13\":null,"
                "\"k14\":null,\"k15\":null,\"k16\":null}}") == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"a\":\"10\",\"c\":\"30\",\"e\":\"51\",\"b\":\"200\",\"d\":\"41\",\"z\":\"99\"}"));

  /* Control character check over > 16 keys: overridden earlier duplicate is allowed, smallest bad key wins. */
  char ctrl_ok[4096], ctrl_bad[4096];
  size_t ok_len = (size_t)snprintf(ctrl_ok, sizeof(ctrl_ok), "{\"metadata\":{\"dup\":\"bad\\tval\"");
  size_t bad_len = (size_t)snprintf(ctrl_bad, sizeof(ctrl_bad), "{\"metadata\":{\"zbad\":\"ok\\t\"");
  for (unsigned i = 0U; i < 40U; i++) {
    ok_len += (size_t)snprintf(ctrl_ok + ok_len, sizeof(ctrl_ok) - ok_len, ",\"k%u\":\"v\",\"k%u\":null", i, i);
    bad_len += (size_t)snprintf(ctrl_bad + bad_len, sizeof(ctrl_bad) - bad_len, ",\"k%u\":\"v\",\"k%u\":null", i, i);
  }
  ok_len += (size_t)snprintf(ctrl_ok + ok_len, sizeof(ctrl_ok) - ok_len, ",\"dup\":\"clean\"}}");
  bad_len += (size_t)snprintf(ctrl_bad + bad_len, sizeof(ctrl_bad) - bad_len, ",\"abad\":\"ok\\t\"}}");
  CHECK(ok_len < sizeof(ctrl_ok) && bad_len < sizeof(ctrl_bad));
  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", "application/json", ctrl_ok) == 200U);
  CHECK(sp_body_has(&w, "\"dup\":\"clean\""));
  CHECK(sp_text(&w, "PATCH", path, "", "Bearer owner", "application/json", ctrl_bad) == 400U);
  CHECK(sp_body_has(&w, "metadata.abad contains a control character"));

  /* Stored metadata reload over > 16 keys preserves first-insertion order and last duplicate value. */
  mst_put_record(&svc, "reloaded",
                 "{\"name\":\"reloaded\",\"bucket\":\"b1\",\"generation\":\"1\","
                 "\"metageneration\":\"1\",\"size\":\"1\",\"dataB64\":\"QQ==\",\"metadata\":{"
                 "\"m0\":\"old\",\"m1\":\"1\",\"m2\":\"2\",\"m3\":\"3\",\"m4\":\"4\",\"m5\":\"5\","
                 "\"m6\":\"6\",\"m7\":\"7\",\"m8\":\"8\",\"m9\":\"9\",\"m10\":\"10\",\"m11\":\"11\","
                 "\"m12\":\"12\",\"m13\":\"13\",\"m14\":\"14\",\"m15\":\"15\",\"m16\":\"16\",\"m0\":\"new\"}}");
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/reloaded", "", "Bearer owner", NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"m0\":\"new\",\"m1\":\"1\",\"m10\":\"10\""));

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);

  /* Scaling check: 4x more keys (within the 64 KiB JSON limit) must not grow quadratically. */
  double small = 1e9, large = 1e9;
  for (int i = 0; i < 3; i++) {
    double a = mst_patch_many_keys_seconds(1000U);
    double b = mst_patch_many_keys_seconds(4000U);
    if (a < small) small = a;
    if (b < large) large = b;
  }
  if (small < 0.005) small = 0.005;
  fprintf(stderr, "metadata_many_keys: %.4fs for 1000 keys, %.4fs for 4000 keys (ratio %.2f)\n", small, large,
          large / small);
  CHECK(large / small < 10.0);
}
