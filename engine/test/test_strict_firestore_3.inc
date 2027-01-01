/* Compatibility regressions for the third strict Firestore unit: production's composite index rules (the planner of
   reference `index.rs`, the refusal texts of `index_messages.rs`, the catalog of `local.rs` `planning_indexes`) and
   Explain (`service/explain.rs`). test/test_main.c includes this file; each suite here is listed in
   FEMU_TEST_SUITES_STRICT_FIRESTORE_3 and in test/suites/46-strict-firestore-3.suite. */

#include "femu_fs_index.h"
#include "femu_fs_query_index.h"

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_3(X) \
  X(test_strict_firestore_3_configured_composite_serves) \
  X(test_strict_firestore_3_message_goldens) \
  X(test_strict_firestore_3_admin_index_lifecycle) \
  X(test_strict_firestore_3_field_overrides) \
  X(test_strict_firestore_3_override_refusals) \
  X(test_strict_firestore_3_explain_query) \
  X(test_strict_firestore_3_explain_aggregation) \
  X(test_strict_firestore_3_zero_count_pict) \
  X(test_strict_firestore_3_count_clock_pict) \
  X(test_strict_firestore_3_runquery_clock_pict) \
  X(test_strict_firestore_3_read_floor_pict) \
  X(test_strict_firestore_3_namespace_clock_pict) \
  X(test_strict_firestore_3_named_snapshot_clock) \
  X(test_strict_firestore_3_name_cursor_pict) \
  X(test_strict_firestore_3_grpc_explain_and_gate) \
  X(test_strict_firestore_3_ttl_sweep) \
  X(test_strict_firestore_3_grpc_admin) \
  X(test_strict_firestore_3_grpc_admin_codec) \
  X(test_strict_firestore_3_grpc_admin_requests) \
  X(test_strict_firestore_3_decode_texts) \
  X(test_firestore_value_clock_and_query_reasons) \
  X(test_firestore_refusals_stay_with_their_request) \
  X(test_firestore_first_commits_without_changes) \
  X(test_strict_firestore_3_query_bound_refusals) \
  X(test_strict_firestore_3_query_count_protojson) \
  X(test_strict_firestore_3_explain_options) \
  X(test_strict_firestore_3_config_keys) \
  X(test_strict_firestore_3_planner_reference) \
  X(test_strict_firestore_3_pict_index_gate)

#define SF3_DBS "/v1/projects/p1/databases"
#define SF3_CONSOLE "https://console.firebase.google.com/v1/r/project/p1/firestore/indexes"
#define SF3_LINK SF3_CONSOLE "?create_composite="

static bool sf3_starts(const char *s, const char *prefix) {
  bool ok = s != NULL && strncmp(s, prefix, strlen(prefix)) == 0;
  if (!ok) fprintf(stderr, "got  %s\nwant %s...\n", s != NULL ? s : "(null)", prefix);
  return ok;
}

static uint16_t sf3_post(sf_ctx_t *c, const char *method, const char *body, femu_slice_t *rb) {
  char path[256];
  snprintf(path, sizeof(path), SF3_DBS "/(default)/documents:%s", method);
  return fsc_req(&c->svc, &c->arena, c->now, "POST", path, "", "owner", body, rb);
}

static uint16_t sf3_run_query(sf_ctx_t *c, const char *query_json, femu_slice_t *rb) {
  char body[8192];
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s}", query_json);
  return sf3_post(c, "runQuery", body, rb);
}

static void sf3_configure(sf_ctx_t *c, const char *file) {
  char err[512] = {0};
  CHECK(femu_fs_admin_configure_indexes(&c->svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(file),
                                        "firestore.indexes.json", err, sizeof(err)));
}

/* Writes `fields_json` (a Firestore `fields` object) at `path` (relative to the documents root). */
static void sf3_put(sf_ctx_t *c, const char *path, const char *fields_json) {
  char url[512], body[2048];
  femu_slice_t rb;
  snprintf(url, sizeof(url), SF3_DBS "/(default)/documents/%s", path);
  snprintf(body, sizeof(body), "{\"fields\":%s}", fields_json);
  CHECK(fsc_req(&c->svc, &c->arena, c->now, "PATCH", url, "", "owner", body, &rb) == 200U);
}

/* The message of a one-element error array, unescaped enough to compare (`\"` and `\n`). */
static bool sf3_error_message(femu_slice_t body, char *out, size_t cap) {
  const char *k = "\"message\":\"";
  size_t kl = strlen(k);
  for (size_t i = 0U; i + kl <= body.len; i++) {
    if (memcmp(body.ptr + i, k, kl) != 0) continue;
    size_t n = 0U;
    for (size_t j = i + kl; j < body.len && body.ptr[j] != '"' && n + 1U < cap; j++) {
      if (body.ptr[j] == '\\' && j + 1U < body.len) {
        j++;
        out[n++] = body.ptr[j] == 'n' ? '\n' : (char)body.ptr[j];
      } else {
        out[n++] = (char)body.ptr[j];
      }
    }
    out[n] = '\0';
    return true;
  }
  return false;
}

#define SF3_EQ_THEN_ORDER                                                                                           \
  "{\"from\":[{\"collectionId\":\"items\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":"     \
  "\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}},\"orderBy\":[{\"field\":{\"fieldPath\":\"b\"},\"direction\":" \
  "\"DESCENDING\"}]}"
#define SF3_TWO_ORDERS                                                                                       \
  "{\"from\":[{\"collectionId\":\"items\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"a\"},\"direction\":" \
  "\"ASCENDING\"},{\"field\":{\"fieldPath\":\"b\"},\"direction\":\"DESCENDING\"}]}"

/* Reference `index.rs` `composite_fields_serve`: an equality on `a` then an order on `b` is served by the configured
 * index (a ASC, b DESC); with no such index the strict profile refuses it with the console link; the emulator
 * profile serves it either way. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_configured_composite_serves(void) {
  for (unsigned flags = 0U; flags < 8U; ++flags) {
    bool strict = (flags & 1U) != 0U;
    bool descending = (flags & 2U) != 0U;
    bool name = (flags & 4U) != 0U;
    const bool expected[] = {false, descending && name, strict, strict};
    for (size_t count = 0U; count < sizeof(expected) / sizeof(*expected); ++count)
      CHECK(femu_fs_list_index_required(strict, count, descending, name) == expected[count]);
  }
  static const char k_file[] =
      "{\"indexes\":[{\"collectionGroup\":\"items\",\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\","
      "\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"DESCENDING\"}]}],\"fieldOverrides\":[]}";
  sf_ctx_t c;
  femu_slice_t rb;
  sf_open(&c, FEMU_PROFILE_STRICT);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 400U);
  CHECK(fsc_has(rb, "\"status\":\"FAILED_PRECONDITION\""));
  CHECK(fsc_has(rb, "The query requires an index. You can create it here: " SF3_LINK));
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 400U);
  c.svc.assertion_firestore = true;
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items", "orderBy=a,b%20desc", "owner", NULL, &rb) == 200U);
  c.svc.assertion_firestore = false;
  sf3_configure(&c, k_file);
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items", "orderBy=a,b%20desc", "owner", NULL, &rb) == 200U);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 200U);
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 200U);
  /* A group-scoped index serves a collection query as well (R1 `scopes-and-exemptions#group-scope-composite-for-
   * collection`), but a collection-scoped one does not serve a collection group query. */
  sf_close(&c);
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_configure(&c, "{\"indexes\":[{\"collectionGroup\":\"items\",\"queryScope\":\"COLLECTION_GROUP\",\"fields\":["
                    "{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"DESCENDING\"}]}]}");
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 200U);
  sf_close(&c);
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_configure(&c, "{\"indexes\":[{\"collectionGroup\":\"items\",\"queryScope\":\"COLLECTION\",\"fields\":["
                    "{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"DESCENDING\"}]}]}");
  CHECK(sf3_run_query(&c, "{\"from\":[{\"collectionId\":\"items\",\"allDescendants\":true}],\"where\":{\"fieldFilter\":{"
                          "\"field\":{\"fieldPath\":\"a\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}},\"orderBy\":"
                          "[{\"field\":{\"fieldPath\":\"b\"},\"direction\":\"DESCENDING\"}]}",
                      &rb) == 400U);
  /* A single equality, an order on one field and no filter need no composite index. */
  CHECK(sf3_run_query(&c, "{\"from\":[{\"collectionId\":\"items\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                          "\"a\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}",
                      &rb) == 200U);
  CHECK(sf3_run_query(&c, "{\"from\":[{\"collectionId\":\"items\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"b\"},"
                          "\"direction\":\"DESCENDING\"}]}",
                      &rb) == 200U);
  CHECK(sf3_run_query(&c, "{\"from\":[{\"collectionId\":\"items\"}]}", &rb) == 200U);
  /* `missingIndexes: report` serves the query (and only notes it). */
  c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/unconfigured", "orderBy=a,b", "owner", NULL, &rb) == 200U);
  femu_missing_report_t *report = c.svc.missing_reports;
  while (report && (!report->fragment || !strstr(report->fragment, "unconfigured"))) report = report->next;
  CHECK(report && strstr(report->fragment, "\"a\"") && strstr(report->fragment, "\"b\""));
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 200U);
  sf_close(&c);

  sf_open(&c, FEMU_PROFILE_EMULATOR);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 200U);
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 200U);
  sf_close(&c);
}

static femu_fs_index_field_t sf3_f(const char *path, femu_fs_index_mode_t mode) {
  femu_fs_index_field_t f;
  memset(&f, 0, sizeof(f));
  f.path = (char *)path;
  f.mode = mode;
  return f;
}

/* Production's texts recorded on 2026-09-24 (reference `index_messages.rs` tests): a building index is named by id
 * in the console link of a named database, a deleted one the same way without "building", a composite link, the
 * multiple-range guide, the exemption kinds, a `__name__`-descending requirement and the vector `gcloud` command. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_message_goldens(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_slice_t proj = femu_slice_from_cstr("fireemu-oracle-query");
  femu_fs_index_field_t f3[3] = {sf3_f("a", FEMU_FS_INDEX_ASCENDING), sf3_f("b", FEMU_FS_INDEX_DESCENDING),
                                 sf3_f("__name__", FEMU_FS_INDEX_DESCENDING)};
  femu_fs_index_def_t req = {(char *)"items", false, 3U, f3};
#define k_blob                                                                                                           \
  "Cl1wcm9qZWN0cy9maXJlZW11LW9yYWNsZS1xdWVyeS9kYXRhYmFzZXMvY2ZneDA5MjRrL2NvbGxlY3Rpb25Hcm91cHMvaXRlbXMvaW5kZXhlcy9DSU" \
  "NBZ09qWGg0RUsQARoFCgFhEAEaBQoBYhACGgwKCF9fbmFtZV9fEAI"
  const char *msg = femu_fs_index_building_message(proj, femu_slice_from_cstr("cfgx0924k"), "CICAgOjXh4EK", &req, &arena);
  CHECK(msg != NULL && strcmp(msg,
                              "The query requires an index. That index is currently building and cannot be used yet. See its "
                              "status here: https://console.firebase.google.com/v1/r/project/fireemu-oracle-query/firestore/"
                              "databases/cfgx0924k/indexes?create_composite=" k_blob) == 0);
  msg = femu_fs_index_deleted_message(proj, femu_slice_from_cstr("cfgx0924k"), "CICAgOjXh4EK", &req, &arena);
  CHECK(msg != NULL && strcmp(msg,
                              "The query requires an index. You can create it here: https://console.firebase.google.com/v1/r/"
                              "project/fireemu-oracle-query/firestore/databases/cfgx0924k/indexes?create_composite=" k_blob) == 0);
  msg = femu_fs_index_missing_message(proj, femu_slice_from_cstr("cfgx0924k"), &req, false, &arena);
  CHECK(msg != NULL && sf3_starts(msg, "The query requires an index. You can create it here: https://console.firebase.google.com/v1/r/"
                               "project/fireemu-oracle-query/firestore/databases/cfgx0924k/indexes?create_composite="));

  femu_slice_t dflt = femu_slice_from_cstr("(default)");
  femu_fs_index_field_t flt[3] = {sf3_f("q", FEMU_FS_INDEX_ASCENDING), sf3_f("z", FEMU_FS_INDEX_ASCENDING),
                                  sf3_f("__name__", FEMU_FS_INDEX_ASCENDING)};
  femu_fs_index_def_t fr = {(char *)"flt", false, 3U, flt};
  msg = femu_fs_index_missing_message(proj, dflt, &fr, false, &arena);
  CHECK(msg != NULL &&
        strcmp(msg, "The query requires an index. You can create it here: https://console.firebase.google.com/v1/r/project/"
                    "fireemu-oracle-query/firestore/indexes?create_composite=ClBwcm9qZWN0cy9maXJlZW11LW9yYWNsZS1xdWVyeS9kYXRh"
                    "YmFzZXMvKGRlZmF1bHQpL2NvbGxlY3Rpb25Hcm91cHMvZmx0L2luZGV4ZXMvXxABGgUKAXEQARoFCgF6EAEaDAoIX19uYW1lX18QAQ") == 0);

  femu_fs_index_field_t qx[3] = {sf3_f("b", FEMU_FS_INDEX_ASCENDING), sf3_f("a", FEMU_FS_INDEX_ASCENDING),
                                 sf3_f("__name__", FEMU_FS_INDEX_ASCENDING)};
  femu_fs_index_def_t qr = {(char *)"qx", false, 3U, qx};
  msg = femu_fs_index_missing_message(proj, dflt, &qr, true, &arena);
  static const char k_guide[] =
      " .\nThe query contains range and inequality filters on multiple fields, please refer to the documentation for index "
      "selection best practices: https://cloud.google.com/firestore/docs/query-data/multiple-range-fields.";
  CHECK(msg != NULL && strlen(msg) > strlen(k_guide) && strcmp(msg + strlen(msg) - strlen(k_guide), k_guide) == 0);
  msg = femu_fs_index_missing_message(proj, dflt, &qr, false, &arena);
  CHECK(msg != NULL && strstr(msg, "multiple fields") == NULL);

  /* Exemptions: one field (and `__name__`) names the single-field kind. */
  struct {
    const char *group;
    bool cg;
    const char *field;
    femu_fs_index_mode_t mode;
    femu_fs_index_mode_t name_mode;
    const char *head;
  } ex[] = {
      {"pk", false, "a", FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_ASCENDING,
       "The query requires a COLLECTION_ASC index for collection pk and field a. You can create it here: "
       "https://console.firebase.google.com/v1/r/project/fireemu-oracle-query/firestore/indexes?create_exemption="},
      {"qg", true, "n", FEMU_FS_INDEX_DESCENDING, FEMU_FS_INDEX_DESCENDING,
       "The query requires a COLLECTION_GROUP_DESC index for collection qg and field n."},
      {"qg", true, "tags", FEMU_FS_INDEX_CONTAINS, FEMU_FS_INDEX_ASCENDING,
       "The query requires a COLLECTION_GROUP_CONTAINS index for collection qg and field tags."},
      {"pk", false, "a", FEMU_FS_INDEX_DESCENDING, FEMU_FS_INDEX_DESCENDING,
       "The query requires a COLLECTION_DESC index for collection pk and field a."},
      {"pk", false, "t", FEMU_FS_INDEX_CONTAINS, FEMU_FS_INDEX_ASCENDING,
       "The query requires a COLLECTION_CONTAINS index for collection pk and field t."},
      {"qg", true, "n", FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_ASCENDING,
       "The query requires a COLLECTION_GROUP_ASC index for collection qg and field n."},
  };
  for (size_t i = 0U; i < sizeof(ex) / sizeof(ex[0]); i++) {
    femu_fs_index_field_t ef[2] = {sf3_f(ex[i].field, ex[i].mode), sf3_f("__name__", ex[i].name_mode)};
    femu_fs_index_def_t er = {(char *)ex[i].group, ex[i].cg, 2U, ef};
    msg = femu_fs_index_missing_message(proj, dflt, &er, false, &arena);
    CHECK(msg != NULL && sf3_starts(msg, ex[i].head));
  }
  /* `__name__` descending alone, and mixed directions, stay composite. */
  femu_fs_index_field_t nd[1] = {sf3_f("__name__", FEMU_FS_INDEX_DESCENDING)};
  femu_fs_index_def_t ndr = {(char *)"qn", false, 1U, nd};
  msg = femu_fs_index_missing_message(proj, dflt, &ndr, false, &arena);
  CHECK(msg != NULL && sf3_starts(msg, "The query requires an index. You can create it here:"));
  femu_fs_index_field_t mx[2] = {sf3_f("n", FEMU_FS_INDEX_DESCENDING), sf3_f("__name__", FEMU_FS_INDEX_ASCENDING)};
  femu_fs_index_def_t mxr = {(char *)"qn", false, 2U, mx};
  msg = femu_fs_index_missing_message(proj, dflt, &mxr, false, &arena);
  CHECK(msg != NULL && sf3_starts(msg, "The query requires an index. You can create it here:"));
  /* The vector command. */
  femu_fs_index_field_t vf[2] = {sf3_f("n", FEMU_FS_INDEX_ASCENDING), sf3_f("emb", FEMU_FS_INDEX_VECTOR)};
  vf[1].dimension = 3U;
  femu_fs_index_def_t vr = {(char *)"qvec", false, 2U, vf};
  msg = femu_fs_index_missing_message(proj, dflt, &vr, false, &arena);
  CHECK(msg != NULL &&
        strcmp(msg, "Missing vector index configuration. Please create the required index with the following gcloud command: "
                    "gcloud firestore indexes composite create --project=fireemu-oracle-query --collection-group=qvec "
                    "--query-scope=COLLECTION --field-config=order=ASCENDING,field-path=n --field-config=vector-config='{"
                    "\"dimension\":\"3\",\"flat\": \"{}\"}',field-path=emb") == 0);

  /* The plan summary's properties. */
  const char *props = femu_fs_index_properties(&req, &arena);
  CHECK(props != NULL && strcmp(props, "(a ASC, b DESC, __name__ DESC)") == 0);
  femu_fs_index_def_t two = {(char *)"items", false, 2U, f3};
  props = femu_fs_index_properties(&two, &arena);
  CHECK(props != NULL && strcmp(props, "(a ASC, b DESC, __name__ DESC)") == 0);
  femu_fs_index_def_t one = {(char *)"items", false, 1U, f3};
  props = femu_fs_index_properties(&one, &arena);
  CHECK(props != NULL && strcmp(props, "(a ASC, __name__ ASC)") == 0);
  props = femu_fs_index_properties(&vr, &arena);
  CHECK(props != NULL && strcmp(props, "(n ASC, __name__ ASC, emb VECTOR<3>)") == 0);
  femu_fs_index_field_t tf[1] = {sf3_f("tags", FEMU_FS_INDEX_CONTAINS)};
  femu_fs_index_def_t tr = {(char *)"qg", true, 1U, tf};
  props = femu_fs_index_properties(&tr, &arena);
  CHECK(props != NULL && strcmp(props, "(tags ARRAY_CONTAINS, __name__ ASC)") == 0);

  /* The implied `__name__`: an index without it equals one that ends with it in the last ordered direction. */
  CHECK(femu_fs_index_same_with_implied_name(&req, &two));
  CHECK(!femu_fs_index_same_with_implied_name(&req, &one));
  femu_fs_index_def_t other_group = {(char *)"other", false, 3U, f3};
  CHECK(!femu_fs_index_same_with_implied_name(&req, &other_group));
  femu_fs_index_def_t other_scope = {(char *)"items", true, 3U, f3};
  CHECK(!femu_fs_index_same_with_implied_name(&req, &other_scope));
  femu_arena_destroy(&arena);
}
#undef k_blob

/* Reference `local.rs` `index_rejection` and `IndexRegistry::{building, deleted}`: an Admin index serves only once
 * built; while it builds the refusal names it; once deleted the refusal links its id; created again it is the same
 * index (the same id); a configured index deleted through the Admin API stops serving and is named the same way. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_admin_index_lifecycle(void) {
  sf_ctx_t c;
  femu_slice_t rb;
  char index_path[600], op_path[600], msg[2048], id[64], again[600];
  sf_open(&c, FEMU_PROFILE_STRICT);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(sf3_starts(msg, "The query requires an index. You can create it here: " SF3_LINK));
  CHECK(sf2_admin(&c, "POST", SF3_DBS "/(default)/collectionGroups/items/indexes", NULL, "owner",
                  "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":"
                  "\"b\",\"order\":\"DESCENDING\"}]}",
                  &rb) == 200U);
  sf2_index_of(&c, rb, index_path, sizeof(index_path), op_path, sizeof(op_path));
  snprintf(id, sizeof(id), "%s", strrchr(index_path, '/') + 1);
  /* Building: the refusal names the index (the link carries its id). */
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(sf3_starts(msg, "The query requires an index. That index is currently building and cannot be used yet. See its status "
                     "here: " SF3_LINK));
  char *link = strstr(msg, "create_composite=");
  CHECK(link != NULL);
  /* Built: served. */
  sf2_advance(&c, 1500000000LL);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 200U);
  /* Deleted: refused with the id in the link, not "building". */
  CHECK(sf2_admin(&c, "DELETE", index_path, NULL, "owner", NULL, &rb) == 200U);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 400U);
  char deleted[2048];
  CHECK(sf3_error_message(rb, deleted, sizeof(deleted)));
  CHECK(sf3_starts(deleted, "The query requires an index. You can create it here: " SF3_LINK));
  CHECK(link != NULL && strcmp(strstr(deleted, "create_composite="), link) == 0);
  /* Created again: the same id, building, then serving. */
  CHECK(sf2_admin(&c, "POST", SF3_DBS "/(default)/collectionGroups/items/indexes", NULL, "owner",
                  "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":"
                  "\"b\",\"order\":\"DESCENDING\"}]}",
                  &rb) == 200U);
  sf2_index_of(&c, rb, again, sizeof(again), op_path, sizeof(op_path));
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(strstr(msg, "currently building") != NULL);
  sf2_advance(&c, 1500000000LL);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 200U);
  /* The index serves its own orders too; a plan-only explain of a missing index answers production's short text. */
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 200U);
#define SF3_B_THEN_A                                                                                         \
  "{\"from\":[{\"collectionId\":\"items\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"b\"},\"direction\":" \
  "\"ASCENDING\"},{\"field\":{\"fieldPath\":\"a\"},\"direction\":\"ASCENDING\"}]}"
  CHECK(sf3_post(&c, "runQuery", "{\"structuredQuery\":" SF3_B_THEN_A ",\"explainOptions\":{}}", &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strcmp(msg, "no matching index found.") == 0);
  CHECK(sf3_post(&c, "runQuery", "{\"structuredQuery\":" SF3_B_THEN_A ",\"explainOptions\":{\"analyze\":true}}", &rb) ==
        400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)) && sf3_starts(msg, "The query requires an index."));
  sf_close(&c);

  /* A configured index deleted through the Admin API. */
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_configure(&c, "{\"indexes\":[{\"collectionGroup\":\"items\",\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":"
                    "\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"DESCENDING\"}]}]}");
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF3_DBS "/(default)/collectionGroups/items/indexes", NULL, "owner", NULL, &rb) == 200U);
  {
    femu_json_val_t root;
    CHECK(femu_json_parse(rb, &c.arena, &root) == FEMU_JSON_OK);
    const femu_json_val_t *list = femu_json_object_get(&root, femu_slice_from_cstr("indexes"));
    CHECK(list != NULL && list->kind == FEMU_JSON_ARRAY && list->u.array_val.count == 1U);
    const femu_json_val_t *name = femu_json_object_get(&list->u.array_val.items[0], femu_slice_from_cstr("name"));
    CHECK(name != NULL && name->kind == FEMU_JSON_STRING);
    snprintf(index_path, sizeof(index_path), "/v1/%.*s", (int)name->u.str_val.len, (const char *)name->u.str_val.ptr);
  }
  CHECK(sf2_admin(&c, "DELETE", index_path, NULL, "owner", NULL, &rb) == 200U);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(sf3_starts(msg, "The query requires an index. You can create it here: " SF3_LINK));
  /* Dropping the database takes the file's indexes with it: a database created again has none. */
  sf_close(&c);
}

/* Reference `index.rs` `single_field_modes` and `control.rs` `parse_field_overrides`: a field override replaces the
 * automatic indexes of its field (and of its map descendants without their own); an empty list exempts the field,
 * so a query on it is refused with the exemption link; `*` replaces the collection's default; the latest
 * declaration of a field wins. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_field_overrides(void) {
  sf_ctx_t c;
  femu_slice_t rb;
  char msg[2048];
  static const char k_eq_a[] = "{\"from\":[{\"collectionId\":\"pk\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                               "\"a\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}";
  static const char k_eq_m[] = "{\"from\":[{\"collectionId\":\"pk\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                               "\"m.x\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}";
  static const char k_order_a_desc[] = "{\"from\":[{\"collectionId\":\"pk\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"a\"},"
                                       "\"direction\":\"DESCENDING\"}]}";
  static const char k_contains_t[] = "{\"from\":[{\"collectionId\":\"pk\"}],\"where\":{\"fieldFilter\":{\"field\":{"
                                     "\"fieldPath\":\"t\"},\"op\":\"ARRAY_CONTAINS\",\"value\":{\"integerValue\":\"1\"}}}}";
  sf_open(&c, FEMU_PROFILE_STRICT);
  CHECK(sf3_run_query(&c, k_eq_a, &rb) == 200U);
  CHECK(sf3_run_query(&c, k_eq_m, &rb) == 200U);
  sf3_configure(&c, "{\"indexes\":[],\"fieldOverrides\":[{\"collectionGroup\":\"pk\",\"fieldPath\":\"a\",\"indexes\":[]},"
                    "{\"collectionGroup\":\"pk\",\"fieldPath\":\"m\",\"indexes\":[]},"
                    "{\"collectionGroup\":\"pk\",\"fieldPath\":\"t\",\"indexes\":[{\"order\":\"ASCENDING\",\"queryScope\":"
                    "\"COLLECTION\"}]}]}");
  CHECK(sf3_run_query(&c, k_eq_a, &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(sf3_starts(msg, "The query requires a COLLECTION_ASC index for collection pk and field a. You can create it here: "
                     SF3_CONSOLE "?create_exemption="));
  /* A map descendant without its own override inherits the map's. */
  CHECK(sf3_run_query(&c, k_eq_m, &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(strstr(msg, "COLLECTION_ASC index for collection pk and field m.x.") != NULL);
  CHECK(sf3_run_query(&c, k_order_a_desc, &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strstr(msg, "COLLECTION_DESC index for collection pk and field a.") != NULL);
  /* `t` keeps ascending only: array-contains is refused. */
  CHECK(sf3_run_query(&c, k_contains_t, &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strstr(msg, "COLLECTION_CONTAINS index for collection pk and field t.") != NULL);
  /* Another collection keeps its automatic indexes. */
  CHECK(sf3_run_query(&c, "{\"from\":[{\"collectionId\":\"other\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                          "\"a\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}",
                      &rb) == 200U);
  /* The emulator profile assumes every index. */
  c.svc.profile.kind = FEMU_PROFILE_EMULATOR;
  CHECK(sf3_run_query(&c, k_eq_a, &rb) == 200U);
  sf_close(&c);

  /* `*` replaces the default; a later override of the same field wins. */
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_configure(&c, "{\"fieldOverrides\":[{\"collectionGroup\":\"pk\",\"fieldPath\":\"*\",\"indexes\":[]},"
                    "{\"collectionGroup\":\"pk\",\"fieldPath\":\"a\",\"indexes\":[]},"
                    "{\"collectionGroup\":\"pk\",\"fieldPath\":\"a\",\"indexes\":[{\"order\":\"ASCENDING\"}]}]}");
  CHECK(sf3_run_query(&c, k_eq_a, &rb) == 200U);
  CHECK(sf3_run_query(&c, k_eq_m, &rb) == 400U);
  CHECK(sf3_run_query(&c, k_order_a_desc, &rb) == 400U);
  /* The group scope of an override serves a collection group query only. */
  sf_close(&c);
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_configure(&c, "{\"fieldOverrides\":[{\"collectionGroup\":\"pk\",\"fieldPath\":\"a\",\"indexes\":[{\"order\":"
                    "\"ASCENDING\",\"queryScope\":\"COLLECTION_GROUP\"}]}]}");
  CHECK(sf3_run_query(&c, k_eq_a, &rb) == 400U);
  CHECK(sf3_run_query(&c, "{\"from\":[{\"collectionId\":\"pk\",\"allDescendants\":true}],\"where\":{\"fieldFilter\":{"
                          "\"field\":{\"fieldPath\":\"a\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}",
                      &rb) == 200U);
  sf_close(&c);
}

/* Reference `control.rs` `parse_field_overrides`: what `firebase deploy` refuses under the strict profile, and what
 * both readings refuse. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_override_refusals(void) {
  struct {
    bool strict;
    const char *file;
    const char *err; /* NULL: accepted */
  } rows[] = {
      {true, "{\"fieldOverrides\":[{}]}", "fieldOverride without collectionGroup"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\"}]}", "fieldOverride without fieldPath"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"ttl\":1,\"indexes\":[]}]}",
       "field override a: ttl must be a boolean"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"ttl\":true}]}",
       "f.json: fieldOverrides[0] (g.a): Must contain \"indexes\" (an array, empty for a TTL-only override)"},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"ttl\":true}]}", NULL},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[null]}]}",
       "field override a: exactly one order, arrayConfig, or vectorConfig is required"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[null]}]}",
       "f.json: fieldOverrides[0] (g.a): Must contain exactly one of \"arrayConfig,order\" in each of its indexes"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"order\":\"ASCENDING\","
             "\"arrayConfig\":\"CONTAINS\"}]}]}",
       "f.json: fieldOverrides[0] (g.a): Must contain exactly one of \"arrayConfig,order\" in each of its indexes"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"vectorConfig\":{"
             "\"dimension\":3,\"flat\":{}}}]}]}",
       "f.json: fieldOverrides[0] (g.a): Must contain exactly one of \"arrayConfig,order\" in each of its indexes"},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"vectorConfig\":{"
              "\"dimension\":3,\"flat\":{}}}]}]}",
       NULL},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"vectorConfig\":{"
              "\"dimension\":0,\"flat\":{}}}]}]}",
       "field override a: vectorConfig.dimension must be an integer from 1 through 2048"},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"vectorConfig\":{"
              "\"dimension\":3}}]}]}",
       "field override a: vectorConfig.flat is required"},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{}]}]}",
       "field override a: exactly one order, arrayConfig, or vectorConfig is required"},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"order\":\"UP\"}]}]}",
       "field override a: exactly one order, arrayConfig, or vectorConfig is required"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"order\":\"ASCENDING\","
             "\"queryScope\":\"DATABASE\"}]}]}",
       "unsupported queryScope DATABASE"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"order\":\"ASCENDING\","
             "\"searchConfig\":{}}]}]}",
       "field override a: searchConfig is only accepted in a composite index (indexes[].fields), not in a field override"},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"order\":\"ASCENDING\","
              "\"searchConfig\":{}}]}]}",
       NULL},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"order\":true,"
              "\"arrayConfig\":\"CONTAINS\",\"searchConfig\":{}}]}]}",
       "field override a: invalid order or arrayConfig"},
      {false, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"indexes\":[{\"vectorConfig\":{"
              "\"dimension\":3,\"flat\":{}},\"searchConfig\":{}}]}]}",
       "field override a: searchConfig is only accepted in a composite index (indexes[].fields), not in a field override"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"a/b\",\"fieldPath\":\"a\",\"indexes\":[]}]}",
       "Invalid collection group id."},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"a..b\",\"indexes\":[]}]}",
       "Invalid field path: a..b"},
      {true, "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"*\",\"indexes\":[]},"
             "{\"collectionGroup\":\"g\",\"fieldPath\":\"a\",\"ttl\":false,\"indexes\":[{\"order\":\"DESCENDING\"},"
             "{\"order\":\"DESCENDING\"},{\"arrayConfig\":\"CONTAINS\",\"queryScope\":\"COLLECTION_GROUP\"}]}]}",
       NULL},
  };
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    sf_ctx_t c;
    sf_open(&c, rows[i].strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    char err[512] = {0};
    bool ok = femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(rows[i].file),
                                              "f.json", err, sizeof(err));
    if (ok != (rows[i].err == NULL) || (rows[i].err != NULL && strcmp(err, rows[i].err) != 0)) {
      fprintf(stderr, "row %zu: ok=%d err=%s\n", i, ok, err);
    }
    CHECK(ok == (rows[i].err == NULL));
    if (rows[i].err != NULL) CHECK(strcmp(err, rows[i].err) == 0);
    sf_close(&c);
  }
}

static void sf3_seed_numbers(sf_ctx_t *c) {
  char path[64], fields[256];
  for (int i = 0; i < 6; i++) {
    snprintf(path, sizeof(path), "qn/d%d", i);
    snprintf(fields, sizeof(fields),
             "{\"n\":{\"integerValue\":\"%d\"},\"g\":{\"integerValue\":\"%d\"},\"t\":{\"arrayValue\":{\"values\":["
             "{\"integerValue\":\"%d\"}]}}}",
             i, i % 2, i % 3);
    sf3_put(c, path, fields);
  }
}

/* Reference `service/explain.rs` and `local.rs` `run_query`: a plan-only explain answers the plan alone; an analyzed
 * one answers the documents and puts the metrics on the last element: the index entries each scan reads (`!=` two
 * scans, a merge's zig-zag walk), the documents, one read per document. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_explain_query(void) {
  sf_ctx_t c;
  femu_slice_t rb;
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_seed_numbers(&c);
  static const char k_eq[] = "{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                             "\"g\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}";
  char body[4096];
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{\"analyze\":false}}", k_eq);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_is(rb, "[{\"explainMetrics\":{\"planSummary\":{\"indexesUsed\":[{\"properties\":\"(g ASC, __name__ ASC)\","
                   "\"query_scope\":\"Collection\"}]}}}]"));
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{\"analyze\":\"true\"}}", k_eq);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_has(rb, "/documents/qn/d5\""));
  CHECK(fsc_has(rb, "Z\",\"explainMetrics\":{\"planSummary\":{\"indexesUsed\":[{\"properties\":\"(g ASC, __name__ ASC)\","
                    "\"query_scope\":\"Collection\"}]},\"executionStats\":{\"resultsReturned\":\"3\",\"executionDuration\":"));
  CHECK(fsc_has(rb, "\"readOperations\":\"3\",\"debugStats\":{\"index_entries_scanned\":\"3\",\"documents_scanned\":\"3\","
                    "\"billing_details\":{\"index_entries_billable\":\"0\",\"documents_billable\":\"3\",\"min_query_cost\":"
                    "\"0\",\"small_ops\":\"0\"}}}}}]"));
  /* An empty result: the metrics ride on the read-time element; one read is the minimum, billed as the minimum. */
  static const char k_none[] = "{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                               "\"g\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"7\"}}}}";
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{\"analyze\":true}}", k_none);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_has(rb, "[{\"readTime\":\""));
  CHECK(fsc_has(rb, "\",\"explainMetrics\":{\"planSummary\":{\"indexesUsed\":[{\"properties\":\"(g ASC, __name__ ASC)\","
                    "\"query_scope\":\"Collection\"}]},\"executionStats\":{\"executionDuration\":"));
  CHECK(fsc_has(rb, "\"readOperations\":\"1\",\"debugStats\":{\"index_entries_scanned\":\"0\",\"documents_scanned\":\"0\","
                    "\"billing_details\":{\"index_entries_billable\":\"0\",\"documents_billable\":\"0\",\"min_query_cost\":"
                    "\"1\",\"small_ops\":\"0\"}}}}}]"));
  /* `!=` scans the two ranges around its value; a limit reads one entry past it. */
  static const char k_ne[] = "{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                             "\"n\"},\"op\":\"NOT_EQUAL\",\"value\":{\"integerValue\":\"2\"}}},\"limit\":2}";
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{\"analyze\":true}}", k_ne);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_has(rb, "\"indexesUsed\":[{\"properties\":\"(n ASC, __name__ ASC)\",\"query_scope\":\"Collection\"},{"
                    "\"properties\":\"(n ASC, __name__ ASC)\",\"query_scope\":\"Collection\"}]"));
  CHECK(fsc_has(rb, "\"resultsReturned\":\"2\""));
  CHECK(fsc_has(rb, "\"debugStats\":{\"index_entries_scanned\":\"3\",\"documents_scanned\":\"2\""));
  /* Limit 0 names no index and reads nothing. */
  static const char k_zero[] = "{\"from\":[{\"collectionId\":\"qn\"}],\"limit\":0}";
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{}}", k_zero);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_is(rb, "[{\"explainMetrics\":{\"planSummary\":{}}}]"));
  /* A merge of two equalities (served by the automatic indexes): both members, joined by a zig-zag walk. */
  static const char k_merge[] =
      "{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[{\"fieldFilter\":{"
      "\"field\":{\"fieldPath\":\"g\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}},{\"fieldFilter\":{\"field\":{"
      "\"fieldPath\":\"t\"},\"op\":\"ARRAY_CONTAINS\",\"value\":{\"integerValue\":\"0\"}}}]}}}";
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{\"analyze\":true}}", k_merge);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_has(rb, "/documents/qn/d3\""));
  CHECK(fsc_has(rb, "\"indexesUsed\":[{\"properties\":\"(g ASC, __name__ ASC)\",\"query_scope\":\"Collection\"},{"
                    "\"properties\":\"(t ARRAY_CONTAINS, __name__ ASC)\",\"query_scope\":\"Collection\"}]"));
  CHECK(fsc_has(rb, "\"resultsReturned\":\"1\""));
  /* g=1: d1 d3 d5; t contains 0: d0 d3. The walk (`zig_zag_entries`): g seeks d1, t seeks d3 (target d3), g seeks d3
   * (match), g steps to d5, t steps past its end: four entries. */
  CHECK(fsc_has(rb, "\"debugStats\":{\"index_entries_scanned\":\"4\",\"documents_scanned\":\"1\""));
  /* A collection group query has no automatic single-field index; with the group scope enabled the plan names it. */
  static const char k_group[] = "{\"from\":[{\"collectionId\":\"qn\",\"allDescendants\":true}],\"where\":{\"fieldFilter\":{"
                                "\"field\":{\"fieldPath\":\"g\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}";
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{}}", k_group);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 400U);
  sf3_configure(&c, "{\"fieldOverrides\":[{\"collectionGroup\":\"qn\",\"fieldPath\":\"g\",\"indexes\":[{\"order\":"
                    "\"ASCENDING\",\"queryScope\":\"COLLECTION\"},{\"order\":\"ASCENDING\",\"queryScope\":"
                    "\"COLLECTION_GROUP\"}]}]}");
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_is(rb, "[{\"explainMetrics\":{\"planSummary\":{\"indexesUsed\":[{\"properties\":\"(g ASC, __name__ ASC)\","
                   "\"query_scope\":\"Collection group\"}]}}}]"));
  /* An `in` is one scan per value. */
  static const char k_in[] = "{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                             "\"n\"},\"op\":\"IN\",\"value\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"},{"
                             "\"integerValue\":\"4\"}]}}}}}";
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{\"analyze\":true}}", k_in);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_has(rb, "\"debugStats\":{\"index_entries_scanned\":\"2\",\"documents_scanned\":\"2\""));
  /* The unplanned name scan of an empty collection still answers the modeled metrics. */
  static const char k_all[] = "{\"from\":[{\"collectionId\":\"empty\"}]}";
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s,\"explainOptions\":{\"analyze\":true}}", k_all);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(fsc_has(rb, "\"indexesUsed\":[{\"properties\":\"(__name__ ASC)\",\"query_scope\":\"Collection\"}]"));
  CHECK(fsc_has(rb, "\"readOperations\":\"1\",\"debugStats\":{\"index_entries_scanned\":\"0\",\"documents_scanned\":\"0\""));
  /* Without explainOptions nothing changes. */
  CHECK(sf3_run_query(&c, k_eq, &rb) == 200U);
  CHECK(!fsc_has(rb, "explainMetrics"));
  sf_close(&c);
}

/* Reference `local.rs` `run_aggregation_query_with_stats`: a plan-only aggregation answers the plan alone; analyzed,
 * the result with metrics billed by index entries (one read per thousand). */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_explain_aggregation(void) {
  sf_ctx_t c;
  femu_slice_t rb;
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_seed_numbers(&c);
  static const char k_count[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{"
      "\"fieldFilter\":{\"field\":{\"fieldPath\":\"g\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}},"
      "\"aggregations\":[{\"alias\":\"c\",\"count\":{}}]},\"explainOptions\":%s}";
  char body[4096];
  snprintf(body, sizeof(body), k_count, "{}");
  CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == 200U);
  CHECK(fsc_is(rb, "[{\"explainMetrics\":{\"planSummary\":{\"indexesUsed\":[{\"properties\":\"(g ASC, __name__ ASC)\","
                   "\"query_scope\":\"Collection\"}]}}}]"));
  snprintf(body, sizeof(body), k_count, "{\"analyze\":true}");
  CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == 200U);
  CHECK(fsc_has(rb, "[{\"result\":{\"aggregateFields\":{\"c\":{\"integerValue\":\"3\"}}},\"readTime\":\""));
  CHECK(fsc_has(rb, "\"executionStats\":{\"resultsReturned\":\"1\",\"executionDuration\":"));
  CHECK(fsc_has(rb, "\"readOperations\":\"1\",\"debugStats\":{\"index_entries_scanned\":\"3\",\"documents_scanned\":\"0\","
                    "\"billing_details\":{\"index_entries_billable\":\"3\",\"documents_billable\":\"0\",\"min_query_cost\":"
                    "\"0\",\"small_ops\":\"0\"}}}}}]"));
  /* A count up to 2 stops at its cap without reading past it. */
  static const char k_up_to[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{"
      "\"fieldFilter\":{\"field\":{\"fieldPath\":\"g\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}},"
      "\"aggregations\":[{\"alias\":\"c\",\"count\":{\"upTo\":\"2\"}}]},\"explainOptions\":{\"analyze\":true}}";
  CHECK(sf3_post(&c, "runAggregationQuery", k_up_to, &rb) == 200U);
  CHECK(fsc_has(rb, "\"debugStats\":{\"index_entries_scanned\":\"2\""));
  /* An empty count still probes its index boundary: one entry scanned, nothing billed, the minimum cost. */
  static const char k_empty[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{"
      "\"fieldFilter\":{\"field\":{\"fieldPath\":\"g\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}},\"limit\":0},"
      "\"aggregations\":[{\"alias\":\"c\",\"count\":{}}]},\"explainOptions\":{\"analyze\":true}}";
  CHECK(sf3_post(&c, "runAggregationQuery", k_empty, &rb) == 200U);
  CHECK(fsc_has(rb, "\"readOperations\":\"1\",\"debugStats\":{\"index_entries_scanned\":\"1\",\"documents_scanned\":\"0\","
                    "\"billing_details\":{\"index_entries_billable\":\"0\",\"documents_billable\":\"0\",\"min_query_cost\":"
                    "\"1\""));
  const char *empty_sum = "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"empty\"}]},\"aggregations\":[{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"v\"}}}]}}";
  CHECK(sf3_post(&c, "runAggregationQuery", empty_sum, &rb) == 200U && fsc_has(rb, "\"s\":{\"integerValue\":\"0\"}"));
  c.svc.profile.firestore_enterprise = true;
  CHECK(sf3_post(&c, "runAggregationQuery", empty_sum, &rb) == 200U && fsc_has(rb, "\"s\":{\"nullValue\":null}"));
  c.svc.profile.firestore_enterprise = false;
  /* A plain count of a collection is the modeled name scan. */
  static const char k_plain[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]},"
      "\"aggregations\":[{\"alias\":\"c\",\"count\":{}}]},\"explainOptions\":{\"analyze\":true}}";
  CHECK(sf3_post(&c, "runAggregationQuery", k_plain, &rb) == 200U);
  CHECK(fsc_has(rb, "\"indexesUsed\":[{\"properties\":\"(__name__ ASC)\",\"query_scope\":\"Collection\"}]"));
  CHECK(fsc_has(rb, "\"debugStats\":{\"index_entries_scanned\":\"6\",\"documents_scanned\":\"0\","
                    "\"billing_details\":{\"index_entries_billable\":\"6\""));
  /* A sum that needs a composite index is refused in production's words; plan-only gets the short text. */
  static const char k_sum[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}],\"where\":{"
      "\"fieldFilter\":{\"field\":{\"fieldPath\":\"g\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}},"
      "\"aggregations\":[{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"n\"}}}]}%s}";
  snprintf(body, sizeof(body), k_sum, "");
  CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == 400U);
  CHECK(fsc_has(rb, "The query requires an index. You can create it here: " SF3_LINK));
  snprintf(body, sizeof(body), k_sum, ",\"explainOptions\":{}");
  CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == 400U);
  char msg[512];
  CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strcmp(msg, "no matching index found.") == 0);
  /* With the index: served, and the plan names it. */
  sf3_configure(&c, "{\"indexes\":[{\"collectionGroup\":\"qn\",\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":"
                    "\"g\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"n\",\"order\":\"ASCENDING\"}]}]}");
  CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == 200U);
  CHECK(fsc_is(rb, "[{\"explainMetrics\":{\"planSummary\":{\"indexesUsed\":[{\"properties\":\"(g ASC, n ASC, __name__ ASC)\","
                   "\"query_scope\":\"Collection\"}]}}}]"));
  sf_close(&c);
}

/* The reference reserves a pre-epoch read time for an ordinary result made only of zero-capped counts. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_zero_count_pict(void) {
  static const struct {
    const char *name, *aggregations, *fields;
    bool all_zero;
  } groups[] = {
      {"Zero", "{\"alias\":\"c\",\"count\":{\"upTo\":0}}", "\"c\":{\"integerValue\":\"0\"}", true},
      {"BothZero", "{\"alias\":\"c\",\"count\":{\"upTo\":\"0\"}},{\"alias\":\"d\",\"count\":{\"upTo\":{\"value\":0}}}",
       "\"c\":{\"integerValue\":\"0\"},\"d\":{\"integerValue\":\"0\"}", true},
      {"Mixed", "{\"alias\":\"c\",\"count\":{\"upTo\":0}},{\"alias\":\"d\",\"count\":{}}",
       "\"c\":{\"integerValue\":\"0\"},\"d\":{\"integerValue\":\"2\"}", false},
      {"Positive", "{\"alias\":\"c\",\"count\":{\"upTo\":1}}", "\"c\":{\"integerValue\":\"1\"}", false},
      {"Negative", "{\"alias\":\"c\",\"count\":{\"upTo\":-1}}", NULL, false},
  };
  enum { LATEST, READ_TIME, NEW_TX, TX, EXPLAIN_PLAN, EXPLAIN_ANALYZE };
  static const char *const reads[] = {"Latest", "ReadTime", "NewTransaction", "Transaction", "ExplainPlan", "ExplainAnalyze"};
  FILE *table = fopen("verification/pict/firestore-zero-count.tsv", "r");
  CHECK(table != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t cases = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char group[24], read[24], admission[24];
    CHECK(sscanf(row, "%23s %23s %23s", group, read, admission) == 3);
    size_t g = 0U, mode = 0U;
    while (g < sizeof(groups) / sizeof(groups[0]) && strcmp(group, groups[g].name) != 0) g++;
    while (mode < sizeof(reads) / sizeof(reads[0]) && strcmp(read, reads[mode]) != 0) mode++;
    CHECK(g < sizeof(groups) / sizeof(groups[0]) && mode < sizeof(reads) / sizeof(reads[0]));
    bool owner = strcmp(admission, "Owner") == 0;
    CHECK(owner || strcmp(admission, "Denied") == 0);

    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(FSC_RULES_CLOSED), NULL, NULL) == FEMU_CEL_OK);
    sf3_put(&c, "items/a", "{\"n\":{\"integerValue\":\"1\"}}");
    c.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1, 0U);
    sf3_put(&c, "items/b", "{\"n\":{\"integerValue\":\"2\"}}");
    char read_time[FEMU_RFC3339_MAX_BYTES];
    CHECK(femu_format_rfc3339(c.now, true, read_time, NULL) == FEMU_CLOCK_OK);
    c.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 2, 0U);
    char options[256] = "";
    femu_slice_t rb;
    if (mode == READ_TIME) {
      snprintf(options, sizeof(options), ",\"readTime\":\"%s\"", read_time);
    } else if (mode == NEW_TX) {
      snprintf(options, sizeof(options), ",\"newTransaction\":{\"readOnly\":{}}");
    } else if (mode == TX) {
      char token[128];
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", owner ? "owner" : NULL,
                    "{\"options\":{\"readOnly\":{}}}", &rb) == 200U);
      CHECK(fsc_json_str(rb, "transaction", token, sizeof(token)));
      snprintf(options, sizeof(options), ",\"transaction\":\"%s\"", token);
    } else if (mode == EXPLAIN_PLAN || mode == EXPLAIN_ANALYZE) {
      snprintf(options, sizeof(options), ",\"explainOptions\":{\"analyze\":%s}", mode == EXPLAIN_ANALYZE ? "true" : "false");
    }
    char body[640];
    snprintf(body, sizeof(body),
             "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},"
             "\"aggregations\":[%s]}%s}", groups[g].aggregations, options);
    uint16_t status = fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runAggregationQuery", "",
                              owner ? "owner" : NULL, body, &rb);
    uint16_t expected = groups[g].fields == NULL ? 400U : owner ? 200U : 403U;
    if (status != expected) fprintf(stderr, "zero-count PICT %s %s %s: got %u expected %u: %.*s\n",
                                    group, read, admission, (unsigned)status, (unsigned)expected, (int)rb.len,
                                    (const char *)rb.ptr);
    CHECK(status == expected);
    if (groups[g].fields == NULL) {
      CHECK(fsc_has(rb, "The `up_to` value in a COUNT aggregation must be greater than or equal to zero."));
    }
    if (status == 200U) {
      CHECK(fsc_has(rb, "\"explainMetrics\"") == (mode == EXPLAIN_PLAN || mode == EXPLAIN_ANALYZE));
      CHECK(fsc_has(rb, "\"transaction\"") == (mode == NEW_TX));
      if (mode == EXPLAIN_PLAN) {
        CHECK(!fsc_has(rb, "\"result\"") && !fsc_has(rb, "\"readTime\""));
      } else {
        char got_read_time[FEMU_RFC3339_MAX_BYTES];
        CHECK(fsc_has(rb, groups[g].fields));
        CHECK(fsc_json_str(rb, "readTime", got_read_time, sizeof(got_read_time)));
        CHECK((strcmp(got_read_time, "1969-12-31T23:59:59.999999Z") == 0) ==
              (groups[g].all_zero && mode == LATEST));
        if (mode == READ_TIME) CHECK(strcmp(got_read_time, read_time) == 0);
        if (groups[g].all_zero && mode == LATEST) {
          char wrote_at[FEMU_RFC3339_MAX_BYTES], expected[FEMU_RFC3339_MAX_BYTES];
          CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/after", "", "owner",
                        "{\"fields\":{\"n\":{\"integerValue\":\"3\"}}}", &rb) == 200U);
          CHECK(fsc_json_str(rb, "updateTime", wrote_at, sizeof(wrote_at)));
          CHECK(femu_format_rfc3339(c.now, true, expected, NULL) == FEMU_CLOCK_OK);
          CHECK(strcmp(wrote_at, expected) == 0);
        }
      }
    }
    sf_close(&c);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0);
  CHECK(cases == 31U);
}

/* At one frozen instant, explicit readTime includes the writes that committed at or before it. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_count_clock_pict(void) {
  static const struct {
    const char *name;
    const char *aggregations;
    bool counts_only;
  } groups[] = {
      {"Count", "{\"count\":{}}", true},
      {"Positive", "{\"count\":{\"upTo\":15}}", true},
      {"CountsWithZero", "{\"count\":{}},{\"count\":{\"upTo\":0}}", true},
      {"AllZero", "{\"count\":{\"upTo\":0}}", true},
      {"Sum", "{\"sum\":{\"field\":{\"fieldPath\":\"n\"}}}", false},
      {"CountWithSum", "{\"count\":{}},{\"sum\":{\"field\":{\"fieldPath\":\"n\"}}}", false},
  };
  const int64_t seconds = FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1;
  char instant[FEMU_RFC3339_MAX_BYTES];
  CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(seconds, 0U), true, instant, NULL) == FEMU_CLOCK_OK);
  FILE *table = fopen("verification/pict/firestore-count-clock.tsv", "r");
  CHECK(table != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t cases = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char group[24], read[24], earlier[24], prior[24];
    CHECK(sscanf(row, "%23s %23s %23s %23s", group, read, earlier, prior) == 4);
    size_t g = 0U;
    while (g < sizeof(groups) / sizeof(groups[0]) && strcmp(group, groups[g].name) != 0) g++;
    CHECK(g < sizeof(groups) / sizeof(groups[0]));
    bool latest = strcmp(read, "Latest") == 0;
    bool explicit_time = strcmp(read, "Explicit") == 0;
    bool explain = strcmp(read, "Explain") == 0;
    CHECK(latest || explicit_time || explain || strcmp(read, "Transaction") == 0);
    bool same_commit = strcmp(earlier, "Same") == 0;
    CHECK(same_commit || strcmp(earlier, "Before") == 0);
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    if (same_commit) c.now = femu_i128_from_sec_nanos(seconds, 0U);
    sf3_put(&c, "items/seed", "{\"n\":{\"integerValue\":\"1\"}}");
    c.now = femu_i128_from_sec_nanos(seconds, 0U);
    bool prior_query = strcmp(prior, "AnalyzeQuery") == 0;
    CHECK(prior_query || strcmp(prior, "None") == 0);
    femu_slice_t rb;
    if (prior_query) {
      CHECK(sf3_post(&c, "runQuery", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},"
                                     "\"explainOptions\":{\"analyze\":true}}", &rb) == 200U);
    }
    char options[128] = "";
    if (explicit_time) {
      snprintf(options, sizeof(options), ",\"readTime\":\"%s\"", instant);
    } else if (explain) {
      snprintf(options, sizeof(options), ",\"explainOptions\":{\"analyze\":true}");
    } else if (!latest) {
      snprintf(options, sizeof(options), ",\"newTransaction\":{\"readOnly\":{}}");
    }
    char request[640];
    static const char shape[] =
        "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},"
        "\"aggregations\":[%s]}%s}";
    snprintf(request, sizeof(request), shape, groups[g].aggregations, options);
    CHECK(sf3_post(&c, "runAggregationQuery", request, &rb) == 200U);
    char read_time[FEMU_RFC3339_MAX_BYTES];
    CHECK(fsc_json_str(rb, "readTime", read_time, sizeof(read_time)));
    const char *expected_time = latest && strcmp(group, "AllZero") == 0 ? "1969-12-31T23:59:59.999999Z" : instant;
    CHECK(strcmp(read_time, expected_time) == 0);

    /* Like Rust `store.rs:5387`, no read (including AnalyzeQuery, Sum, CountWithSum, Explain, or
     * Transaction) advances the commit floor; only an earlier commit at the same instant does. */
    bool first_hidden = same_commit;
    for (unsigned i = 0U; i < 2U; i++) {
      const char *path = i == 0U ? FSC_DOCS "/items/first" : FSC_DOCS "/items/second";
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner",
                    "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
      char got[FEMU_RFC3339_MAX_BYTES], want[FEMU_RFC3339_MAX_BYTES];
      CHECK(fsc_json_str(rb, "updateTime", got, sizeof(got)));
      CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(seconds, (i + (unsigned)first_hidden) * 1000U),
                                true, want, NULL) == FEMU_CLOCK_OK);
      if (strcmp(got, want) != 0) fprintf(stderr, "%s %s %s commit %u: got %s, want %s\n", group, read, earlier, i, got, want);
      CHECK(strcmp(got, want) == 0);
    }
    snprintf(options, sizeof(options), ",\"readTime\":\"%s\"", instant);
    snprintf(request, sizeof(request), shape, "{\"alias\":\"c\",\"count\":{}}", options);
    CHECK(sf3_post(&c, "runAggregationQuery", request, &rb) == 200U);
    CHECK(fsc_has(rb, first_hidden ? "\"c\":{\"integerValue\":\"1\"}" : "\"c\":{\"integerValue\":\"2\"}"));
    sf_close(&c);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0);
  CHECK(cases == 26U);
}

/* An ordinary REST query samples a clock without reserving it against the database's next commit. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_runquery_clock_pict(void) {
  static const char *const roots[] = {SF3_DBS "/(default)/documents", SF3_DBS "/other-db/documents"};
  static const char query[] = "\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]}";
  const int64_t seconds = FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1;
  char instant[FEMU_RFC3339_MAX_BYTES], next[FEMU_RFC3339_MAX_BYTES];
  CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(seconds, 0U), true, instant, NULL) == FEMU_CLOCK_OK);
  CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(seconds, 1000U), true, next, NULL) == FEMU_CLOCK_OK);
  FILE *table = fopen("verification/pict/firestore-runquery-clock.tsv", "r");
  CHECK(table != NULL);
  char row[96];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t cases = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[16], result[16], write_db[16], relation[16];
    CHECK(sscanf(row, "%15s %15s %15s %15s", profile, result, write_db, relation) == 4);
    bool strict = strcmp(profile, "Strict") == 0;
    bool nonempty = strcmp(result, "Nonempty") == 0;
    bool named = strcmp(write_db, "Named") == 0;
    bool same = strcmp(relation, "Same") == 0;
    CHECK(strict || strcmp(profile, "Emulator") == 0);
    CHECK(nonempty || strcmp(result, "Empty") == 0);
    CHECK(named || strcmp(write_db, "Default") == 0);
    CHECK(same || strcmp(relation, "Other") == 0);
    const char *write_root = roots[named];
    const char *read_root = roots[same ? named : !named];

    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("other-db")));
    char path[256], request[256], time[FEMU_RFC3339_MAX_BYTES];
    femu_slice_t rb;
    if (nonempty) {
      snprintf(path, sizeof(path), "%s/items/seed", read_root);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) == 200U);
    }
    c.now = femu_i128_from_sec_nanos(seconds, 0U);
    snprintf(path, sizeof(path), "%s:runQuery", read_root);
    snprintf(request, sizeof(request), "{%s}", query);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", path, "", "owner", request, &rb) == 200U);
    CHECK(fsc_has(rb, "\"document\":") == nonempty);
    CHECK(fsc_json_str(rb, "readTime", time, sizeof(time)) && strcmp(time, instant) == 0);

    snprintf(path, sizeof(path), "%s/items/first", write_root);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "updateTime", time, sizeof(time)) && strcmp(time, instant) == 0);
    snprintf(path, sizeof(path), "%s/items/second", write_root);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "updateTime", time, sizeof(time)) && strcmp(time, next) == 0);

    snprintf(path, sizeof(path), "%s:runQuery", write_root);
    snprintf(request, sizeof(request), "{%s,\"readTime\":\"%s\"}", query, instant);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", path, "", "owner", request, &rb) == 200U);
    CHECK(fsc_json_str(rb, "readTime", time, sizeof(time)) && strcmp(time, instant) == 0);
    CHECK(fsc_has(rb, "/items/first\"") && !fsc_has(rb, "/items/second\""));
    CHECK(fsc_has(rb, "/items/seed\"") == (same && nonempty));
    sf_close(&c);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0 && cases > 0U);
}

/* Frozen-clock write and replay isolation across Firestore resource namespaces. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_namespace_clock_pict(void) {
  static const char source[] = "/v1/projects/p1/databases/(default)/documents";
  static const char named[] = "/v1/projects/p1/databases/other-db/documents";
  static const char other[] = "/v1/projects/p2/databases/(default)/documents";
  static const char aggregate[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},"
      "\"aggregations\":[{\"alias\":\"c\",\"count\":{}}]}}";
  const int64_t seconds = FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1;
  char instant[FEMU_RFC3339_MAX_BYTES];
  const femu_i128_t frozen = femu_i128_from_sec_nanos(seconds, 0U);
  CHECK(femu_format_rfc3339(frozen, true, instant, NULL) == FEMU_CLOCK_OK);
  FILE *table = fopen("verification/pict/firestore-namespace-clock.tsv", "r");
  CHECK(table != NULL);
  char row[96];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t cases = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char relation[24], prior[24], volume[24];
    CHECK(sscanf(row, "%23s %23s %23s", relation, prior, volume) == 3);
    bool same = strcmp(relation, "Same") == 0;
    bool named_database = strcmp(relation, "OtherDatabase") == 0;
    CHECK(same || named_database || strcmp(relation, "OtherProject") == 0);
    const char *target = same ? source : named_database ? named : other;
    bool seeded = strcmp(prior, "Seeded") == 0;
    CHECK(seeded || strcmp(prior, "Empty") == 0);
    bool churn = strcmp(volume, "Churn") == 0;
    bool twice = strcmp(volume, "Two") == 0;
    CHECK(churn || twice || strcmp(volume, "One") == 0);
    unsigned writes = churn ? FEMU_TX_HISTORY_SLOTS + 1U : twice ? 2U : 1U;
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("other-db")));
    femu_slice_t rb;
    char path[256];
    char first_seed_time[FEMU_RFC3339_MAX_BYTES];
    bool historical = churn && seeded;
    if (seeded) {
      snprintf(path, sizeof(path), "%s/items/seed", target);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) == 200U);
      CHECK(fsc_json_str(rb, "updateTime", first_seed_time, sizeof(first_seed_time)));
      if (historical) {
        snprintf(path, sizeof(path), "%s/items/second-seed", target);
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) == 200U);
      }
    } else {
      c.now = frozen;
      char empty_replay[384];
      snprintf(empty_replay, sizeof(empty_replay), "{\"readTime\":\"%s\",%s", instant, aggregate + 1);
      snprintf(path, sizeof(path), "%s:runAggregationQuery", target);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", path, "", "owner", empty_replay, &rb) == 200U);
      CHECK(fsc_has(rb, "\"c\":{\"integerValue\":\"0\"}"));
    }
    c.now = frozen;
    for (unsigned i = 0U; i < writes; i++) {
      snprintf(path, sizeof(path), "%s/items/source-%u", source, i);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) == 200U);
    }
    char time[FEMU_RFC3339_MAX_BYTES], expected[FEMU_RFC3339_MAX_BYTES];
    snprintf(path, sizeof(path), "%s:runAggregationQuery", target);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", path, "", "owner", aggregate, &rb) == 200U);
    CHECK(fsc_json_str(rb, "readTime", time, sizeof(time)));
    CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(seconds, same ? (writes - 1U) * 1000U : 0U),
                                true, expected, NULL) == FEMU_CLOCK_OK);
    if (strcmp(time, expected) != 0) fprintf(stderr, "%s %s %s clock: got %s, want %s\n", relation, prior, volume, time, expected);
    CHECK(strcmp(time, expected) == 0);

    snprintf(path, sizeof(path), "%s/items/target", target);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "updateTime", time, sizeof(time)));
    CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(seconds, same ? writes * 1000U : 0U), true, expected,
                                NULL) == FEMU_CLOCK_OK);
    CHECK(strcmp(time, expected) == 0);

    char replay[384];
    snprintf(replay, sizeof(replay), "{\"readTime\":\"%s\",%s", instant, aggregate + 1);
    snprintf(path, sizeof(path), "%s:runAggregationQuery", target);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", path, "", "owner", replay, &rb) == 200U);
    CHECK(fsc_has(rb, historical ? "\"c\":{\"integerValue\":\"3\"}" :
                     seeded ? "\"c\":{\"integerValue\":\"2\"}" : "\"c\":{\"integerValue\":\"1\"}"));
    if (historical) {
      snprintf(replay, sizeof(replay), "{\"readTime\":\"%s\",%s", first_seed_time, aggregate + 1);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", path, "", "owner", replay, &rb) == 200U);
      CHECK(fsc_has(rb, "\"c\":{\"integerValue\":\"1\"}"));
    }
    sf_close(&c);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0 && cases > 0U);
}

#define SF3_CLOCK_TARGET "/v1/projects/p2/databases/(default)/documents"
static FEMU_TEST_NOINLINE void test_strict_firestore_3_named_snapshot_clock(void) {
  static const char aggregation[] =
      "{\"readTime\":\"%s\",\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},"
      "\"aggregations\":[{\"alias\":\"c\",\"count\":{}}]}}";
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  femu_session_registry_t *registry = femu_sessions_create("p1", false);
  CHECK(registry != NULL);
  femu_slice_t project = femu_slice_from_cstr("p2");
  femu_session_request_t request = {.has_project = true, .project = project};
  CHECK(femu_sessions_add(registry, &request, NULL, 0U) == 200U);
  c.svc.profile.auth_sessions = registry;
  femu_slice_t rb;
  char earlier[FEMU_RFC3339_MAX_BYTES], captured[FEMU_RFC3339_MAX_BYTES], body[384];
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_CLOCK_TARGET "/items/first", "", "owner", "{\"fields\":{}}", &rb) == 200U);
  CHECK(fsc_json_str(rb, "updateTime", earlier, sizeof(earlier)));
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_CLOCK_TARGET "/items/second", "", "owner", "{\"fields\":{}}", &rb) == 200U);
  CHECK(fsc_json_str(rb, "updateTime", captured, sizeof(captured)));
  femu_slice_t snapshot = femu_slice_from_cstr("clock");
  CHECK(femu_session_scope_capture(&c.svc, registry, project, snapshot, captured, NULL, NULL) == 200U);
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_CLOCK_TARGET "/items/third", "", "owner", "{\"fields\":{}}", &rb) == 200U);
  char third[64], fourth[64], fifth[64];
  CHECK(fsc_json_str(rb, "updateTime", third, sizeof(third)));
  CHECK(femu_session_scope_restore(&c.svc, registry, project, snapshot, NULL) == 200U);
  snprintf(body, sizeof(body), aggregation, earlier);
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", SF3_CLOCK_TARGET ":runAggregationQuery", "", "owner", body, &rb) == 400U);
  CHECK(fsc_has(rb, "The requested 'read_time' is no longer retained by this database."));
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_CLOCK_TARGET "/items/fourth", "", "owner", "{\"fields\":{}}", &rb) == 200U);
  CHECK(fsc_json_str(rb, "updateTime", fourth, sizeof(fourth)) && strcmp(fourth, third) > 0);
  snprintf(body, sizeof(body), aggregation, captured);
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", SF3_CLOCK_TARGET ":runAggregationQuery", "", "owner", body, &rb) == 200U);
  CHECK(fsc_has(rb, "\"c\":{\"integerValue\":\"2\"}"));
  CHECK(femu_session_scope_reset(&c.svc, registry, project) == 200U);
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_CLOCK_TARGET "/items/reset", "", "owner", "{}", &rb) == 200U);
  CHECK(fsc_json_str(rb, "updateTime", fifth, sizeof(fifth)) && strcmp(fifth, fourth) > 0);
  c.svc.profile.auth_sessions = NULL;
  femu_sessions_destroy(registry);
  sf_close(&c);
}

#undef SF3_CLOCK_TARGET

/* Only a strict cursor ordered by the document name requires a reference at that position. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_name_cursor_pict(void) {
  FILE *table = fopen("verification/pict/firestore-name-cursor.tsv", "r");
  CHECK(table != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t cases = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[16], boundary[16], operand[16], sort[16];
    CHECK(sscanf(row, "%15s %15s %15s %15s", profile, boundary, operand, sort) == 4);
    bool strict = strcmp(profile, "Strict") == 0;
    bool start = strcmp(boundary, "Start") == 0;
    bool string = strcmp(operand, "String") == 0;
    bool name = strcmp(sort, "Name") == 0;
    CHECK(strict || strcmp(profile, "Emulator") == 0);
    CHECK(start || strcmp(boundary, "End") == 0);
    CHECK(string || strcmp(operand, "Reference") == 0);
    CHECK(name || strcmp(sort, "Field") == 0);
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf3_put(&c, "items/first", "{\"label\":{\"stringValue\":\"other\"}}");
    char query[512], agg[640];
    snprintf(query, sizeof(query),
             "{\"from\":[{\"collectionId\":\"items\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"%s\"},"
             "\"direction\":\"ASCENDING\"}],\"%s\":{\"values\":[{\"%s\":\"%s\"}]}}",
             name ? "__name__" : "label", start ? "startAt" : "endAt",
             string ? "stringValue" : "referenceValue", string ? "outside/doc" : FSC_NAME "/outside/doc");
    snprintf(agg, sizeof(agg), "{\"structuredAggregationQuery\":{\"structuredQuery\":%s,\"aggregations\":["
                               "{\"count\":{\"upTo\":0}}]}}", query);
    bool invalid = strict && name && string;
    uint16_t expected = invalid ? 400U : 200U;
    femu_slice_t rb;
    CHECK(sf3_run_query(&c, query, &rb) == expected);
    if (invalid) CHECK(fsc_has(rb, "Cursor __key__ value is not a document reference."));
    CHECK(sf3_post(&c, "runAggregationQuery", agg, &rb) == expected);
    if (invalid) CHECK(fsc_has(rb, "Cursor __key__ value is not a document reference."));
    sf_close(&c);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0);
  CHECK(cases == 9U);
}

/* `explainOptions` goes through production's transcoder: an unknown member, or an `analyze` that is not a boolean, is
 * refused in its words; `"true"` and `"false"` read as booleans. */
/* A gRPC call; `out` (optional) receives a copy of the framed answer in the arena. */
static uint32_t sf3_grpc(sf_ctx_t *c, const char *rpc, const uint8_t *pb, size_t n, const char **msg, femu_slice_t *out) {
  uint8_t *framed = NULL;
  size_t flen = 0U;
  uint32_t st = fsc_grpc(&c->svc, &c->arena, c->now, rpc, "Bearer owner", pb, n, msg, &framed, &flen, NULL);
  if (out != NULL) {
    uint8_t *copy = (uint8_t *)femu_arena_alloc(&c->arena, flen + 1U);
    CHECK(copy != NULL);
    if (flen > 0U) memcpy(copy, framed, flen);
    *out = femu_slice_from_bytes(copy, flen);
  }
  free(framed);
  return st;
}

/* The number of gRPC frames of `framed` (each a 1-byte flag and a 4-byte big-endian length), or SIZE_MAX when the
 * frames do not add up. */
static size_t sf3_frames(femu_slice_t framed) {
  size_t count = 0U, pos = 0U;
  while (pos < framed.len) {
    if (pos + 5U > framed.len) return SIZE_MAX;
    size_t len = ((size_t)framed.ptr[pos + 1U] << 24) | ((size_t)framed.ptr[pos + 2U] << 16) |
                 ((size_t)framed.ptr[pos + 3U] << 8) | (size_t)framed.ptr[pos + 4U];
    pos += 5U + len;
    count++;
  }
  return pos == framed.len ? count : SIZE_MAX;
}

/* The offset of `needle` in `framed`, or SIZE_MAX. */
static size_t sf3_find(femu_slice_t framed, const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0U; i + n <= framed.len; i++) {
    if (memcmp(framed.ptr + i, needle, n) == 0) return i;
  }
  return SIZE_MAX;
}

/* `StructuredQuery { 2: from qn, 3?: where <field> == <v>, 4?: order_by <order> DESCENDING }`. */
static size_t sf3_pb_query(uint8_t *sq, const char *field, uint64_t v, const char *order) {
  uint8_t from[16], ref[32], value[16], ff[96], filter[128], ord[64];
  size_t fn = fsc_pb_str(from, 0U, 2U, "qn");
  size_t n = fsc_pb_bytes(sq, 0U, 2U, from, fn);
  if (field != NULL) {
    CHECK(strlen(field) <= sizeof(ref) - 2U); /* One tag and a one-byte length. */
    size_t rn = fsc_pb_str(ref, 0U, 2U, field);
    size_t vn = m5_pb_varint_field(value, 2U, v);           /* Value.integer_value */
    size_t ffn = fsc_pb_bytes(ff, 0U, 1U, ref, rn);         /* FieldFilter.field */
    ffn += m5_pb_varint_field(ff + ffn, 2U, 5U);            /* FieldFilter.op = EQUAL */
    ffn = fsc_pb_bytes(ff, ffn, 3U, value, vn);             /* FieldFilter.value */
    size_t fin = fsc_pb_bytes(filter, 0U, 2U, ff, ffn);     /* Filter.field_filter */
    n = fsc_pb_bytes(sq, n, 3U, filter, fin);
  }
  if (order != NULL) {
    CHECK(strlen(order) <= sizeof(ref) - 2U); /* One tag and a one-byte length. */
    size_t rn = fsc_pb_str(ref, 0U, 2U, order);
    size_t on = fsc_pb_bytes(ord, 0U, 1U, ref, rn);
    on += m5_pb_varint_field(ord + on, 2U, 2U);             /* Order.direction = DESCENDING */
    n = fsc_pb_bytes(sq, n, 4U, ord, on);
  }
  return n;
}

/* `RunQueryRequest { 1: parent, 2: structured_query, 10?: explain_options { 1: analyze } }`; `explain` -1 for none. */
static size_t sf3_pb_run_query(uint8_t *req, const uint8_t *sq, size_t sn, int explain) {
  size_t n = fsc_pb_str(req, 0U, 1U, FSC_NAME);
  n = fsc_pb_bytes(req, n, 2U, sq, sn);
  if (explain >= 0) {
    uint8_t eo[8];
    size_t en = explain > 0 ? m5_pb_varint_field(eo, 1U, 1U) : 0U;
    n = fsc_pb_bytes(req, n, 10U, eo, en);
  }
  return n;
}

/* The same explain over gRPC (`RunQueryResponse.explain_metrics` = 11, `RunAggregationQueryResponse.explain_metrics`
 * = 10, `ExplainMetrics` as protobuf with `Struct` entries), the index gate's refusals as status 9 with production's
 * text, and a malformed `explain_options` refused. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_grpc_explain_and_gate(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_seed_numbers(&c);
  uint8_t sq[512], req[768];
  const char *msg = NULL;
  femu_slice_t out;
  size_t sn = sf3_pb_query(sq, "g", 1U, NULL);
  sf3_configure(&c, "{\"indexes\":[],\"fieldOverrides\":[{\"collectionGroup\":\"qn\",\"fieldPath\":\"a\",\"indexes\":[]}]}");
  for (unsigned web = 0; web < 2; ++web) {
    uint8_t query[256], qt[384], target[512];
    size_t n = sf3_pb_query(query, "a", 1U, NULL);
    size_t qn = sf3_pb_run_query(qt, query, n, -1);
    size_t tn = fsc_pb_bytes(target, 0U, 2U, qt, qn);
    tn += m5_pb_varint_field(target + tn, 5U, 2U);
    size_t rn = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/(default)");
    rn = fsc_pb_bytes(req, rn, 2U, target, tn);
    femu_grpc_listen_stream_t *ls = web ? femu_services_wc_listen_stream_create(&c.svc) : femu_services_listen_stream_create(&c.svc);
    uint32_t status = 99U;
    uint8_t *frames = NULL;
    size_t length = 0U;
    CHECK(ls && femu_services_listen_stream_step(&c.svc, ls, femu_slice_from_cstr("Bearer owner"),
          femu_slice_from_bytes(req, rn), c.now, &c.arena, &status, &msg, &frames, &length));
    out = femu_slice_from_bytes(frames, length);
    CHECK(status == FEMU_GRPC_OK && sf3_frames(out) == 1U + web);
    CHECK(sf3_find(out, "\x08\x09\x12") != SIZE_MAX);
    CHECK(sf3_find(out, "COLLECTION_ASC index for collection qn and field a.") != SIZE_MAX);
    free(frames);
    femu_services_listen_stream_destroy(ls);
  }
  sf3_configure(&c, "{\"indexes\":[],\"fieldOverrides\":[]}");
  /* Without explain: the three documents, no metrics. */
  CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, sn, -1), &msg, &out) == 0U);
  CHECK(sf3_frames(out) == 3U && sf3_find(out, "/qn/d5") != SIZE_MAX && sf3_find(out, "properties") == SIZE_MAX);
  /* Plan only: one frame holding the plan alone. */
  CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, sn, 0), &msg, &out) == 0U);
  CHECK(sf3_frames(out) == 1U);
  CHECK(sf3_find(out, "/qn/") == SIZE_MAX && sf3_find(out, "executionStats") == SIZE_MAX);
  CHECK(sf3_find(out, "properties") != SIZE_MAX && sf3_find(out, "(g ASC, __name__ ASC)") != SIZE_MAX);
  CHECK(sf3_find(out, "query_scope") != SIZE_MAX && sf3_find(out, "Collection group") == SIZE_MAX);
  /* The whole plan-only answer: `RunQueryResponse { 11: ExplainMetrics { 1: PlanSummary { 1: Struct {
   * properties: "(g ASC, __name__ ASC)", query_scope: "Collection" } } } }`. */
  {
    static const uint8_t k_want[] = {
        0x5a, 0x48, 0x0a, 0x46, 0x0a, 0x44,
        0x0a, 0x25, 0x0a, 0x0a, 'p', 'r', 'o', 'p', 'e', 'r', 't', 'i', 'e', 's', 0x12, 0x17, 0x1a, 0x15,
        '(', 'g', ' ', 'A', 'S', 'C', ',', ' ', '_', '_', 'n', 'a', 'm', 'e', '_', '_', ' ', 'A', 'S', 'C', ')',
        0x0a, 0x1b, 0x0a, 0x0b, 'q', 'u', 'e', 'r', 'y', '_', 's', 'c', 'o', 'p', 'e', 0x12, 0x0c, 0x1a, 0x0a,
        'C', 'o', 'l', 'l', 'e', 'c', 't', 'i', 'o', 'n'};
    CHECK(out.len == 5U + sizeof(k_want) && memcmp(out.ptr + 5U, k_want, sizeof(k_want)) == 0);
  }
  /* Analyzed: the documents, the metrics on the last frame only. */
  CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, sn, 1), &msg, &out) == 0U);
  CHECK(sf3_frames(out) == 3U);
  size_t last = sf3_find(out, "/qn/d5");
  size_t stats = sf3_find(out, "index_entries_scanned");
  CHECK(last != SIZE_MAX && stats != SIZE_MAX && stats > sf3_find(out, "/qn/d3"));
  CHECK(sf3_find(out, "billing_details") != SIZE_MAX && sf3_find(out, "small_ops") != SIZE_MAX);
  CHECK(sf3_find(out, "knn_vector_index_entries_billable") == SIZE_MAX);
  /* A composite no index serves: production's text; plan-only its short text. */
  sn = sf3_pb_query(sq, "g", 1U, "n");
  CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, sn, -1), &msg, NULL) == 9U);
  CHECK(sf3_starts(msg, "The query requires an index. You can create it here: https://console.firebase.google.com/v1/r/"
                        "project/p1/firestore/indexes?create_composite="));
  CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, sn, 1), &msg, NULL) == 9U);
  CHECK(sf3_starts(msg, "The query requires an index."));
  CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, sn, 0), &msg, NULL) == 9U);
  CHECK(msg != NULL && strcmp(msg, "no matching index found.") == 0);
  /* A malformed `explain_options` (a truncated varint). */
  {
    size_t n = fsc_pb_str(req, 0U, 1U, FSC_NAME);
    n = fsc_pb_bytes(req, n, 2U, sq, sn);
    static const uint8_t k_bad[] = {0x08U, 0x80U};
    n = fsc_pb_bytes(req, n, 10U, k_bad, sizeof(k_bad));
    CHECK(sf3_grpc(&c, "RunQuery", req, n, &msg, NULL) == FEMU_GRPC_INTERNAL);
    CHECK(msg && strcmp(msg, "failed to decode Protobuf message: ExplainOptions.analyze: RunQueryRequest.explain_options: invalid varint") == 0);
  }
  /* Count, over gRPC: `StructuredAggregationQuery { 1: query, 3: Aggregation { 1: Count {}, 7: alias } }`. */
  {
    uint8_t agg[32], saq[600];
    size_t qn = sf3_pb_query(sq, NULL, 0U, NULL);
    size_t an = fsc_pb_bytes(agg, 0U, 1U, "", 0U);
    an = fsc_pb_str(agg, an, 7U, "c");
    size_t sqn = fsc_pb_bytes(saq, 0U, 1U, sq, qn);
    sqn = fsc_pb_bytes(saq, sqn, 3U, agg, an);
    for (int explain = -1; explain <= 1; explain++) {
      size_t n = fsc_pb_str(req, 0U, 1U, FSC_NAME);
      n = fsc_pb_bytes(req, n, 2U, saq, sqn);
      if (explain >= 0) {
        uint8_t eo[8];
        size_t en = explain > 0 ? m5_pb_varint_field(eo, 1U, 1U) : 0U;
        n = fsc_pb_bytes(req, n, 8U, eo, en);
      }
      CHECK(sf3_grpc(&c, "RunAggregationQuery", req, n, &msg, &out) == 0U);
      CHECK(sf3_frames(out) == 1U);
      bool has_metrics = sf3_find(out, "(__name__ ASC)") != SIZE_MAX;
      bool has_stats = sf3_find(out, "index_entries_billable") != SIZE_MAX;
      /* The result (`AggregationResult.aggregate_fields` entry `c` = 6) rides with a read time, not with a plan. */
      bool has_result = sf3_find(out, "\x0a\x01" "c") != SIZE_MAX;
      CHECK(has_metrics == (explain >= 0));
      CHECK(has_stats == (explain > 0));
      CHECK(has_result == (explain != 0));
    }
    /* Malformed explain options. */
    size_t n = fsc_pb_str(req, 0U, 1U, FSC_NAME);
    n = fsc_pb_bytes(req, n, 2U, saq, sqn);
    static const uint8_t k_bad[] = {0x08U, 0x80U};
    n = fsc_pb_bytes(req, n, 8U, k_bad, sizeof(k_bad));
    CHECK(sf3_grpc(&c, "RunAggregationQuery", req, n, &msg, NULL) == 13U);
    CHECK(msg != NULL && strstr(msg, "failed to decode Protobuf message: ExplainOptions.analyze") != NULL);
  }
  /* The shared zero-cap behavior has the same result and timestamp on the protobuf route. */
  {
    static const uint8_t zero_cap[] = {0x0aU, 0x00U}; /* Count.up_to is a present Int64Value containing 0. */
    static const uint8_t result[] = {0x0aU, 0x09U, 0x12U, 0x07U, 0x0aU, 0x01U, 'c', 0x12U, 0x02U, 0x10U, 0x00U};
    uint8_t agg[32], saq[600], timestamp[32], expected[40];
    size_t qn = sf3_pb_query(sq, NULL, 0U, NULL);
    size_t an = fsc_pb_bytes(agg, 0U, 1U, zero_cap, sizeof(zero_cap));
    an = fsc_pb_str(agg, an, 7U, "c");
    size_t sqn = fsc_pb_bytes(saq, 0U, 1U, sq, qn);
    sqn = fsc_pb_bytes(saq, sqn, 3U, agg, an);
    size_t n = fsc_pb_str(req, 0U, 1U, FSC_NAME);
    n = fsc_pb_bytes(req, n, 2U, saq, sqn);
    CHECK(sf3_grpc(&c, "RunAggregationQuery", req, n, &msg, &out) == 0U);
    size_t tn = m5_pb_varint_field(timestamp, 1U, UINT64_MAX);
    tn += m5_pb_varint_field(timestamp + tn, 2U, 999999000U);
    size_t en = fsc_pb_bytes(expected, 0U, 3U, timestamp, tn);
    CHECK(sf3_frames(out) == 1U && out.len == 5U + sizeof(result) + en);
    CHECK(memcmp(out.ptr + 5U, result, sizeof(result)) == 0);
    CHECK(memcmp(out.ptr + 5U + sizeof(result), expected, en) == 0);

    /* Explain analyzes the same zero result at the regular read time. */
    const uint64_t now_secs = FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1U;
    c.now = femu_i128_from_sec_nanos((int64_t)now_secs, 0U);
    static const uint8_t analyze[] = {0x08U, 0x01U};
    n = fsc_pb_bytes(req, n, 8U, analyze, sizeof(analyze));
    CHECK(sf3_grpc(&c, "RunAggregationQuery", req, n, &msg, &out) == 0U);
    tn = m5_pb_varint_field(timestamp, 1U, now_secs);
    en = fsc_pb_bytes(expected, 0U, 3U, timestamp, tn);
    CHECK(sf3_frames(out) == 1U && out.len > 5U + sizeof(result) + en);
    CHECK(memcmp(out.ptr + 5U, result, sizeof(result)) == 0);
    CHECK(memcmp(out.ptr + 5U + sizeof(result), expected, en) == 0);
    CHECK(sf3_find(out, "index_entries_billable") != SIZE_MAX);

    /* An ordinary COUNT leaves the next commit at the same instant when there is no floor there. */
    an = fsc_pb_bytes(agg, 0U, 1U, "", 0U);
    an = fsc_pb_str(agg, an, 7U, "c");
    sqn = fsc_pb_bytes(saq, 0U, 1U, sq, qn);
    sqn = fsc_pb_bytes(saq, sqn, 3U, agg, an);
    n = fsc_pb_str(req, 0U, 1U, FSC_NAME);
    n = fsc_pb_bytes(req, n, 2U, saq, sqn);
    c.now = femu_i128_from_sec_nanos((int64_t)now_secs + 1LL, 0U);
    CHECK(sf3_grpc(&c, "RunAggregationQuery", req, n, &msg, &out) == 0U);
    femu_slice_t rb;
    char wrote_at[FEMU_RFC3339_MAX_BYTES], expected_time[FEMU_RFC3339_MAX_BYTES];
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/qn/after", "", "owner",
                  "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "updateTime", wrote_at, sizeof(wrote_at)));
    CHECK(femu_format_rfc3339(c.now, true, expected_time, NULL) == FEMU_CLOCK_OK);
    CHECK(strcmp(wrote_at, expected_time) == 0);
  }
  sf_close(&c);
  /* The emulator profile keeps serving the composite query (no gate without explain). */
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  sf3_seed_numbers(&c);
  sn = sf3_pb_query(sq, "g", 1U, "n");
  CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, sn, -1), &msg, &out) == 0U);
  CHECK(sf3_frames(out) == 3U);
  sf_close(&c);
}

/* Formats `transaction=<url-encoded b64>` into `out` so `+`, `/`, and `=` pass query decoding. */
static void sf3_qs_tx(char *out, size_t cap, const char *b64) {
  static const char kHex[] = "0123456789ABCDEF";
  size_t pos = (size_t)snprintf(out, cap, "transaction=");
  for (const char *p = b64; *p != '\0' && pos + 4U < cap; p++) {
    unsigned char ch = (unsigned char)*p;
    if (ch == '+' || ch == '/' || ch == '=') {
      out[pos++] = '%';
      out[pos++] = kHex[ch >> 4];
      out[pos++] = kHex[ch & 0xFU];
    } else {
      out[pos++] = (char)ch;
    }
  }
  out[pos] = '\0';
}

/* Extracts a length-delimited transaction token at `field_num` from the first matching gRPC frame. */
static bool sf3_pb_extract_tx(femu_slice_t framed, uint32_t field_num, uint8_t out_tok[FEMU_TX_TOKEN_BYTES]) {
  size_t pos = 0U;
  uint8_t want_tag = (uint8_t)((field_num << 3) | 2U);
  while (pos + 5U <= framed.len) {
    size_t flen = ((size_t)framed.ptr[pos + 1U] << 24) | ((size_t)framed.ptr[pos + 2U] << 16) |
                  ((size_t)framed.ptr[pos + 3U] << 8) | (size_t)framed.ptr[pos + 4U];
    pos += 5U;
    if (pos + flen > framed.len) return false;
    const uint8_t *p = framed.ptr + pos;
    for (size_t i = 0U; i + 2U + FEMU_TX_TOKEN_BYTES <= flen; i++) {
      if (p[i] == want_tag && p[i + 1U] == FEMU_TX_TOKEN_BYTES) {
        memcpy(out_tok, p + i + 2U, FEMU_TX_TOKEN_BYTES);
        return true;
      }
    }
    pos += flen;
  }
  return false;
}

/* No Firestore read (REST/gRPC queries, aggregations, explain, get/batchGet/list, gRPC Listen,
 * or RO/RW transaction begin/read) raises the commit floor, while active transactions stay
 * isolated via their forked snapshot view. Non-mutating commits advance the commit floor except
 * for an empty commit of a transaction that has already read (`store.rs:4782-4926`). */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_read_floor_pict(void) {
  static const char kDb[] = "projects/p1/databases/(default)";
  static const char kSeedDoc[] = FSC_NAME "/items/seed";
  const int64_t t1_sec = FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1;
  char t1_str[FEMU_RFC3339_MAX_BYTES], t1_plus1[FEMU_RFC3339_MAX_BYTES], t1_plus2[FEMU_RFC3339_MAX_BYTES];
  CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(t1_sec, 0U), true, t1_str, NULL) == FEMU_CLOCK_OK);
  CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(t1_sec, 1000U), true, t1_plus1, NULL) == FEMU_CLOCK_OK);
  CHECK(femu_format_rfc3339(femu_i128_from_sec_nanos(t1_sec, 2000U), true, t1_plus2, NULL) == FEMU_CLOCK_OK);

  FILE *table = fopen("verification/pict/firestore-read-floor.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL);
  size_t cases = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char op[32], transport[16], tx_mode[24], profile[16];
    CHECK(sscanf(line, "%31s %15s %23s %15s", op, transport, tx_mode, profile) == 4);
    bool is_grpc = strcmp(transport, "gRPC") == 0;
    bool is_strict = strcmp(profile, "strict") == 0;
    bool is_ro = strcmp(tx_mode, "ReadOnly") == 0;
    bool is_rw = strcmp(tx_mode, "ReadWrite") == 0;
    bool is_new_ro = strcmp(tx_mode, "NewReadOnly") == 0;
    bool is_new_rw = strcmp(tx_mode, "NewReadWrite") == 0;
    bool is_noop_empty = strcmp(op, "NoopCommitEmpty") == 0;
    bool is_noop_verify = strcmp(op, "NoopCommitVerify") == 0;
    bool is_noop_same = strcmp(op, "NoopCommitSameUpdate") == 0;
    bool is_noop = is_noop_empty || is_noop_verify || is_noop_same;

    sf_ctx_t c;
    sf_open(&c, is_strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf3_put(&c, "items/seed", "{\"n\":{\"integerValue\":\"10\"}}");
    c.now = femu_i128_from_sec_nanos(t1_sec, 0U);

    femu_slice_t rb;
    const char *gmsg = NULL;
    femu_slice_t gout;
    bool has_active_tx = false;
    char tx_b64[128] = {0};
    uint8_t tx_raw[FEMU_TX_TOKEN_BYTES];
    memset(tx_raw, 0, sizeof(tx_raw));

    if (is_ro || is_rw) {
      if (!is_grpc) {
        const char *bbody = is_ro ? "{\"options\":{\"readOnly\":{}}}" : "{\"options\":{\"readWrite\":{}}}";
        CHECK(sf3_post(&c, "beginTransaction", bbody, &rb) == 200U);
        CHECK(fsc_json_str(rb, "transaction", tx_b64, sizeof(tx_b64)));
        femu_slice_t dec;
        CHECK(femu_base64_std_decode(femu_slice_from_cstr(tx_b64), &c.arena, &dec) == FEMU_CRYPTO_OK &&
              dec.len == FEMU_TX_TOKEN_BYTES);
        memcpy(tx_raw, dec.ptr, FEMU_TX_TOKEN_BYTES);
      } else {
        uint8_t breq[128], opts[8];
        size_t on = fsc_pb_bytes(opts, 0U, is_ro ? 2U : 3U, "", 0U);
        size_t bn = fsc_pb_str(breq, 0U, 1U, kDb);
        bn = fsc_pb_bytes(breq, bn, 2U, opts, on);
        CHECK(sf3_grpc(&c, "BeginTransaction", breq, bn, &gmsg, &gout) == 0U);
        CHECK(sf3_pb_extract_tx(gout, 1U, tx_raw));
        femu_slice_t enc;
        CHECK(femu_base64_std_encode(femu_slice_from_bytes(tx_raw, FEMU_TX_TOKEN_BYTES), &c.arena, &enc) ==
                  FEMU_CRYPTO_OK &&
              enc.len < sizeof(tx_b64));
        memcpy(tx_b64, enc.ptr, enc.len);
        tx_b64[enc.len] = '\0';
      }
      has_active_tx = !is_noop;
    }

    if (strcmp(op, "Listen") == 0) {
      uint8_t from[16], sq[32], qt[128], tgt[160], lreq[256];
      size_t fn = fsc_pb_str(from, 0U, 2U, "items");
      size_t sn = fsc_pb_bytes(sq, 0U, 2U, from, fn);
      size_t qn = fsc_pb_str(qt, 0U, 1U, FSC_NAME);
      qn = fsc_pb_bytes(qt, qn, 2U, sq, sn);
      size_t tn = fsc_pb_bytes(tgt, 0U, 2U, qt, qn);
      tn += m5_pb_varint_field(tgt + tn, 5U, 2U);
      size_t ln = fsc_pb_str(lreq, 0U, 1U, kDb);
      ln = fsc_pb_bytes(lreq, ln, 2U, tgt, tn);
      femu_grpc_listen_stream_t *ls = femu_services_listen_stream_create(&c.svc);
      CHECK(ls != NULL);
      uint32_t gs = 99U;
      uint8_t *framed = NULL;
      size_t flen = 0U;
      CHECK(femu_services_listen_stream_step(&c.svc, ls, femu_slice_from_cstr("Bearer owner"),
                                             femu_slice_from_bytes(lreq, ln), c.now, &c.arena, &gs, &gmsg, &framed,
                                             &flen));
      CHECK(gs == 0U);
      free(framed);
      femu_services_listen_stream_destroy(ls);
    } else if (is_noop) {
      if (is_noop_empty && (is_ro || is_rw)) {
        if (!is_grpc) {
          char qs[256];
          sf3_qs_tx(qs, sizeof(qs), tx_b64);
          CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/seed", qs, "owner", "", &rb) == 200U);
        } else {
          uint8_t greq[160];
          size_t gn = fsc_pb_str(greq, 0U, 1U, kSeedDoc);
          gn = fsc_pb_bytes(greq, gn, 3U, tx_raw, FEMU_TX_TOKEN_BYTES);
          CHECK(sf3_grpc(&c, "GetDocument", greq, gn, &gmsg, NULL) == 0U);
        }
      }
      if (!is_grpc) {
        char cbody[512];
        const char *writes_json = is_noop_empty
                                      ? "[]"
                                      : is_noop_verify
                                            ? "[{\"verify\":\"" FSC_NAME "/items/seed\",\"currentDocument\":{\"exists\":true}}]"
                                            : "[{\"update\":{\"name\":\"" FSC_NAME
                                              "/items/seed\",\"fields\":{\"n\":{\"integerValue\":\"10\"}}}}]";
        if (is_ro || is_rw) {
          snprintf(cbody, sizeof(cbody), "{\"transaction\":\"%s\",\"writes\":%s}", tx_b64, writes_json);
        } else {
          snprintf(cbody, sizeof(cbody), "{\"writes\":%s}", writes_json);
        }
        CHECK(sf3_post(&c, "commit", cbody, &rb) == 200U);
      } else {
        uint8_t creq[384];
        size_t cn = fsc_pb_str(creq, 0U, 1U, kDb);
        if (is_noop_verify) {
          uint8_t wbuf[128], pre[8];
          size_t pn = m5_pb_varint_field(pre, 1U, 1U);
          size_t wn = fsc_pb_str(wbuf, 0U, 5U, kSeedDoc);
          wn = fsc_pb_bytes(wbuf, wn, 4U, pre, pn);
          cn = fsc_pb_bytes(creq, cn, 2U, wbuf, wn);
        } else if (is_noop_same) {
          uint8_t val[8], ent[32], doc[160], wbuf[192];
          size_t vn = m5_pb_varint_field(val, 2U, 10U);
          size_t en = fsc_pb_str(ent, 0U, 1U, "n");
          en = fsc_pb_bytes(ent, en, 2U, val, vn);
          size_t dn = fsc_pb_str(doc, 0U, 1U, kSeedDoc);
          dn = fsc_pb_bytes(doc, dn, 2U, ent, en);
          size_t wn = fsc_pb_bytes(wbuf, 0U, 1U, doc, dn);
          cn = fsc_pb_bytes(creq, cn, 2U, wbuf, wn);
        }
        if (is_ro || is_rw) cn = fsc_pb_bytes(creq, cn, 3U, tx_raw, FEMU_TX_TOKEN_BYTES);
        CHECK(sf3_grpc(&c, "Commit", creq, cn, &gmsg, NULL) == 0U);
      }
    } else if (!is_grpc) {
      char tx_clause[192] = "";
      if (is_ro || is_rw) {
        snprintf(tx_clause, sizeof(tx_clause), ",\"transaction\":\"%s\"", tx_b64);
      } else if (is_new_ro) {
        snprintf(tx_clause, sizeof(tx_clause), ",\"newTransaction\":{\"readOnly\":{}}");
      } else if (is_new_rw) {
        snprintf(tx_clause, sizeof(tx_clause), ",\"newTransaction\":{\"readWrite\":{}}");
      }
      if (strcmp(op, "Get") == 0) {
        char qs[256] = "";
        if (is_ro || is_rw) sf3_qs_tx(qs, sizeof(qs), tx_b64);
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/seed", qs, "owner", "", &rb) == 200U);
      } else if (strcmp(op, "ListDocuments") == 0) {
        char qs[256] = "";
        if (is_ro || is_rw) sf3_qs_tx(qs, sizeof(qs), tx_b64);
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items", qs, "owner", "", &rb) == 200U);
      } else if (strcmp(op, "ListCollectionIds") == 0) {
        CHECK(sf3_post(&c, "listCollectionIds", "{}", &rb) == 200U);
      } else if (strcmp(op, "BatchGet") == 0) {
        char body[384];
        snprintf(body, sizeof(body), "{\"documents\":[\"%s\"]%s}", kSeedDoc, tx_clause);
        CHECK(sf3_post(&c, "batchGet", body, &rb) == 200U);
      } else if (strcmp(op, "RunQuery") == 0 || strcmp(op, "ExplainPlanQuery") == 0 ||
                 strcmp(op, "ExplainAnalyzeQuery") == 0) {
        const char *ex = strcmp(op, "ExplainPlanQuery") == 0
                             ? ",\"explainOptions\":{\"analyze\":false}"
                             : strcmp(op, "ExplainAnalyzeQuery") == 0 ? ",\"explainOptions\":{\"analyze\":true}" : "";
        char body[512];
        snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]}%s%s}", ex, tx_clause);
        CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
      } else {
        const char *aggs =
            strcmp(op, "AggSum") == 0
                ? "{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"n\"}}}"
                : strcmp(op, "AggAvg") == 0
                      ? "{\"alias\":\"a\",\"avg\":{\"field\":{\"fieldPath\":\"n\"}}}"
                      : strcmp(op, "AggMixed") == 0
                            ? "{\"alias\":\"c\",\"count\":{}},{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"n\"}}}"
                            : "{\"alias\":\"c\",\"count\":{}}";
        const char *ex = strcmp(op, "ExplainPlanAgg") == 0
                             ? ",\"explainOptions\":{\"analyze\":false}"
                             : strcmp(op, "ExplainAnalyzeAgg") == 0 ? ",\"explainOptions\":{\"analyze\":true}" : "";
        char body[768];
        snprintf(body, sizeof(body),
                 "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},"
                 "\"aggregations\":[%s]}%s%s}",
                 aggs, ex, tx_clause);
        CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == 200U);
      }
      if (is_new_ro || is_new_rw) {
        CHECK(fsc_json_str(rb, "transaction", tx_b64, sizeof(tx_b64)));
        has_active_tx = true;
      }
    } else {
      uint8_t ntx_opts[8];
      size_t ntx_len = 0U;
      if (is_new_ro || is_new_rw) ntx_len = fsc_pb_bytes(ntx_opts, 0U, is_new_ro ? 2U : 3U, "", 0U);
      if (strcmp(op, "Get") == 0) {
        uint8_t req[160];
        size_t rn = fsc_pb_str(req, 0U, 1U, kSeedDoc);
        if (is_ro || is_rw) rn = fsc_pb_bytes(req, rn, 3U, tx_raw, FEMU_TX_TOKEN_BYTES);
        CHECK(sf3_grpc(&c, "GetDocument", req, rn, &gmsg, &gout) == 0U);
      } else if (strcmp(op, "ListDocuments") == 0) {
        uint8_t req[192];
        size_t rn = fsc_pb_str(req, 0U, 1U, FSC_NAME);
        rn = fsc_pb_str(req, rn, 2U, "items");
        if (is_ro || is_rw) rn = fsc_pb_bytes(req, rn, 8U, tx_raw, FEMU_TX_TOKEN_BYTES);
        CHECK(sf3_grpc(&c, "ListDocuments", req, rn, &gmsg, &gout) == 0U);
      } else if (strcmp(op, "ListCollectionIds") == 0) {
        uint8_t req[128];
        size_t rn = fsc_pb_str(req, 0U, 1U, FSC_NAME);
        CHECK(sf3_grpc(&c, "ListCollectionIds", req, rn, &gmsg, &gout) == 0U);
      } else if (strcmp(op, "BatchGet") == 0) {
        uint8_t req[256];
        size_t rn = fsc_pb_str(req, 0U, 1U, kDb);
        rn = fsc_pb_str(req, rn, 2U, kSeedDoc);
        if (is_ro || is_rw) rn = fsc_pb_bytes(req, rn, 4U, tx_raw, FEMU_TX_TOKEN_BYTES);
        else if (is_new_ro || is_new_rw) rn = fsc_pb_bytes(req, rn, 5U, ntx_opts, ntx_len);
        CHECK(sf3_grpc(&c, "BatchGetDocuments", req, rn, &gmsg, &gout) == 0U);
        if (is_new_ro || is_new_rw) {
          CHECK(sf3_pb_extract_tx(gout, 3U, tx_raw));
          femu_slice_t enc;
          CHECK(femu_base64_std_encode(femu_slice_from_bytes(tx_raw, FEMU_TX_TOKEN_BYTES), &c.arena, &enc) ==
                    FEMU_CRYPTO_OK &&
                enc.len < sizeof(tx_b64));
          memcpy(tx_b64, enc.ptr, enc.len);
          tx_b64[enc.len] = '\0';
          has_active_tx = true;
        }
      } else if (strcmp(op, "RunQuery") == 0 || strcmp(op, "ExplainPlanQuery") == 0 ||
                 strcmp(op, "ExplainAnalyzeQuery") == 0) {
        uint8_t from[16], sq[32], req[256];
        size_t fn = fsc_pb_str(from, 0U, 2U, "items");
        size_t sn = fsc_pb_bytes(sq, 0U, 2U, from, fn);
        size_t rn = fsc_pb_str(req, 0U, 1U, FSC_NAME);
        rn = fsc_pb_bytes(req, rn, 2U, sq, sn);
        if (is_ro || is_rw) rn = fsc_pb_bytes(req, rn, 5U, tx_raw, FEMU_TX_TOKEN_BYTES);
        else if (is_new_ro || is_new_rw) rn = fsc_pb_bytes(req, rn, 6U, ntx_opts, ntx_len);
        if (strcmp(op, "ExplainPlanQuery") == 0) {
          rn = fsc_pb_bytes(req, rn, 10U, "", 0U);
        } else if (strcmp(op, "ExplainAnalyzeQuery") == 0) {
          static const uint8_t kAn[] = {0x08U, 0x01U};
          rn = fsc_pb_bytes(req, rn, 10U, kAn, sizeof(kAn));
        }
        CHECK(sf3_grpc(&c, "RunQuery", req, rn, &gmsg, &gout) == 0U);
        if (is_new_ro || is_new_rw) {
          CHECK(sf3_pb_extract_tx(gout, 2U, tx_raw));
          femu_slice_t enc;
          CHECK(femu_base64_std_encode(femu_slice_from_bytes(tx_raw, FEMU_TX_TOKEN_BYTES), &c.arena, &enc) ==
                    FEMU_CRYPTO_OK &&
                enc.len < sizeof(tx_b64));
          memcpy(tx_b64, enc.ptr, enc.len);
          tx_b64[enc.len] = '\0';
          has_active_tx = true;
        }
      } else {
        uint8_t from[16], sq[32], fref[16], fld[24], agg1[64], agg2[64], saq[256], req[384];
        size_t fn = fsc_pb_str(from, 0U, 2U, "items");
        size_t sn = fsc_pb_bytes(sq, 0U, 2U, from, fn);
        size_t frn = fsc_pb_str(fref, 0U, 2U, "n");
        size_t fln = fsc_pb_bytes(fld, 0U, 1U, fref, frn);
        size_t sqn = fsc_pb_bytes(saq, 0U, 1U, sq, sn);
        if (strcmp(op, "AggSum") == 0) {
          size_t an = fsc_pb_bytes(agg1, 0U, 2U, fld, fln);
          an = fsc_pb_str(agg1, an, 7U, "s");
          sqn = fsc_pb_bytes(saq, sqn, 3U, agg1, an);
        } else if (strcmp(op, "AggAvg") == 0) {
          size_t an = fsc_pb_bytes(agg1, 0U, 3U, fld, fln);
          an = fsc_pb_str(agg1, an, 7U, "a");
          sqn = fsc_pb_bytes(saq, sqn, 3U, agg1, an);
        } else if (strcmp(op, "AggMixed") == 0) {
          size_t a1 = fsc_pb_bytes(agg1, 0U, 1U, "", 0U);
          a1 = fsc_pb_str(agg1, a1, 7U, "c");
          size_t a2 = fsc_pb_bytes(agg2, 0U, 2U, fld, fln);
          a2 = fsc_pb_str(agg2, a2, 7U, "s");
          sqn = fsc_pb_bytes(saq, sqn, 3U, agg1, a1);
          sqn = fsc_pb_bytes(saq, sqn, 3U, agg2, a2);
        } else {
          size_t an = fsc_pb_bytes(agg1, 0U, 1U, "", 0U);
          an = fsc_pb_str(agg1, an, 7U, "c");
          sqn = fsc_pb_bytes(saq, sqn, 3U, agg1, an);
        }
        size_t rn = fsc_pb_str(req, 0U, 1U, FSC_NAME);
        rn = fsc_pb_bytes(req, rn, 2U, saq, sqn);
        if (is_ro || is_rw) rn = fsc_pb_bytes(req, rn, 4U, tx_raw, FEMU_TX_TOKEN_BYTES);
        else if (is_new_ro || is_new_rw) rn = fsc_pb_bytes(req, rn, 5U, ntx_opts, ntx_len);
        if (strcmp(op, "ExplainPlanAgg") == 0) {
          rn = fsc_pb_bytes(req, rn, 8U, "", 0U);
        } else if (strcmp(op, "ExplainAnalyzeAgg") == 0) {
          static const uint8_t kAn[] = {0x08U, 0x01U};
          rn = fsc_pb_bytes(req, rn, 8U, kAn, sizeof(kAn));
        }
        CHECK(sf3_grpc(&c, "RunAggregationQuery", req, rn, &gmsg, &gout) == 0U);
        if (is_new_ro || is_new_rw) {
          CHECK(sf3_pb_extract_tx(gout, 2U, tx_raw));
          femu_slice_t enc;
          CHECK(femu_base64_std_encode(femu_slice_from_bytes(tx_raw, FEMU_TX_TOKEN_BYTES), &c.arena, &enc) ==
                    FEMU_CRYPTO_OK &&
                enc.len < sizeof(tx_b64));
          memcpy(tx_b64, enc.ptr, enc.len);
          tx_b64[enc.len] = '\0';
          has_active_tx = true;
        }
      }
    }

    bool expects_bumped = is_noop && !(is_noop_empty && (is_ro || is_rw));
    char w1[FEMU_RFC3339_MAX_BYTES], w2[FEMU_RFC3339_MAX_BYTES];
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/other/probe", "", "owner",
                  "{\"fields\":{\"v\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "updateTime", w1, sizeof(w1)));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/other/probe2", "", "owner",
                  "{\"fields\":{\"v\":{\"integerValue\":\"2\"}}}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "updateTime", w2, sizeof(w2)));
    const char *want_w1 = expects_bumped ? t1_plus1 : t1_str;
    const char *want_w2 = expects_bumped ? t1_plus2 : t1_plus1;
    if (strcmp(w1, want_w1) != 0 || strcmp(w2, want_w2) != 0) {
      fprintf(stderr, "read-floor PICT %s %s %s %s: w1=%s (want %s) w2=%s (want %s)\n",
              op, transport, tx_mode, profile, w1, want_w1, w2, want_w2);
    }
    CHECK(strcmp(w1, want_w1) == 0 && strcmp(w2, want_w2) == 0);

    char replay_req[256];
    snprintf(replay_req, sizeof(replay_req),
             "{\"readTime\":\"%s\",\"structuredQuery\":{\"from\":[{\"collectionId\":\"other\"}]}}", t1_str);
    CHECK(sf3_post(&c, "runQuery", replay_req, &rb) == 200U);
    CHECK(fsc_has(rb, "/other/probe\"") == !expects_bumped);
    CHECK(!fsc_has(rb, "/other/probe2\""));

    if (has_active_tx) {
      char qs[256], qbody[256], rb_body[192];
      sf3_qs_tx(qs, sizeof(qs), tx_b64);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/other/probe", qs, "owner", "", &rb) == 404U);
      snprintf(qbody, sizeof(qbody),
               "{\"transaction\":\"%s\",\"structuredQuery\":{\"from\":[{\"collectionId\":\"other\"}]}}", tx_b64);
      CHECK(sf3_post(&c, "runQuery", qbody, &rb) == 200U);
      CHECK(!fsc_has(rb, "/other/probe\""));
      snprintf(rb_body, sizeof(rb_body), "{\"transaction\":\"%s\"}", tx_b64);
      CHECK(sf3_post(&c, "rollback", rb_body, &rb) == 200U);
    }
    sf_close(&c);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0 && cases == 73U);

  /* Edge cases: empty commit on an unread tx consumes a commit time; verify/empty commit after a
   * same-instant write advances by +1us each time (`store.rs:4786, 4923`). */
  for (int prof = 0; prof < 2; prof++) {
    femu_profile_kind_t pk = prof == 0 ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT;
    for (int ro = 0; ro < 2; ro++) {
      sf_ctx_t c;
      sf_open(&c, pk);
      sf3_put(&c, "items/seed", "{\"n\":{\"integerValue\":\"10\"}}");
      c.now = femu_i128_from_sec_nanos(t1_sec, 0U);
      femu_slice_t rb;
      char tx_b64[128], cbody[192], w1[FEMU_RFC3339_MAX_BYTES];
      CHECK(sf3_post(&c, "beginTransaction", ro ? "{\"options\":{\"readOnly\":{}}}" : "{\"options\":{\"readWrite\":{}}}",
                     &rb) == 200U);
      CHECK(fsc_json_str(rb, "transaction", tx_b64, sizeof(tx_b64)));
      snprintf(cbody, sizeof(cbody), "{\"transaction\":\"%s\",\"writes\":[]}", tx_b64);
      CHECK(sf3_post(&c, "commit", cbody, &rb) == 200U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/other/probe", "", "owner",
                    "{\"fields\":{\"v\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
      CHECK(fsc_json_str(rb, "updateTime", w1, sizeof(w1)) && strcmp(w1, t1_plus1) == 0);
      sf_close(&c);
    }
    for (int verify = 0; verify < 2; verify++) {
      sf_ctx_t c;
      sf_open(&c, pk);
      sf3_put(&c, "items/seed", "{\"n\":{\"integerValue\":\"10\"}}");
      c.now = femu_i128_from_sec_nanos(t1_sec, 0U);
      femu_slice_t rb;
      char w0[FEMU_RFC3339_MAX_BYTES], vc[FEMU_RFC3339_MAX_BYTES], w1[FEMU_RFC3339_MAX_BYTES];
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/other/w0", "", "owner",
                    "{\"fields\":{\"v\":{\"integerValue\":\"0\"}}}", &rb) == 200U);
      CHECK(fsc_json_str(rb, "updateTime", w0, sizeof(w0)) && strcmp(w0, t1_str) == 0);
      if (verify) {
        CHECK(sf3_post(&c, "commit",
                       "{\"writes\":[{\"verify\":\"" FSC_NAME "/items/seed\",\"currentDocument\":{\"exists\":true}}]}",
                       &rb) == 200U);
        CHECK(fsc_json_str(rb, "commitTime", vc, sizeof(vc)) && strcmp(vc, t1_plus1) == 0);
      } else {
        CHECK(sf3_post(&c, "commit", "{\"writes\":[]}", &rb) == 200U);
      }
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/other/w1", "", "owner",
                    "{\"fields\":{\"v\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
      CHECK(fsc_json_str(rb, "updateTime", w1, sizeof(w1)) && strcmp(w1, t1_plus2) == 0);
      sf_close(&c);
    }
  }
}

/* A gRPC Admin call (`/<service>/<rpc>`) with `bearer`; `out` receives the message (the frame's payload). */
static uint32_t sf3_admin_grpc(sf_ctx_t *c, const char *service, const char *rpc, const char *bearer, const uint8_t *pb,
                               size_t n, const char **msg, femu_slice_t *out) {
  char path[160], auth[256] = {0};
  snprintf(path, sizeof(path), "/%s/%s", service, rpc);
  if (bearer != NULL) snprintf(auth, sizeof(auth), "Bearer %s", bearer);
  uint32_t st = 99U;
  uint8_t *framed = NULL;
  size_t flen = 0U;
  bool mutated = false;
  CHECK(femu_fs_admin_grpc(&c->svc, femu_slice_from_cstr(path), femu_slice_from_cstr(auth), femu_slice_from_bytes(pb, n),
                           c->now, &c->arena, &st, msg, &framed, &flen, &mutated));
  if (out != NULL) {
    *out = femu_slice_from_bytes(NULL, 0U);
    if (st == 0U) {
      CHECK(flen >= 5U && framed[0] == 0U);
      size_t len = ((size_t)framed[1] << 24) | ((size_t)framed[2] << 16) | ((size_t)framed[3] << 8) | framed[4];
      CHECK(len + 5U == flen);
      uint8_t *copy = (uint8_t *)femu_arena_alloc(&c->arena, len + 1U);
      CHECK(copy != NULL);
      if (len > 0U) memcpy(copy, framed + 5U, len);
      *out = femu_slice_from_bytes(copy, len);
    }
  }
  free(framed);
  return st;
}

/* The bytes of the length-delimited field `no` of `msg` (its first occurrence), or an empty slice with `ptr` NULL. */
static femu_slice_t sf3_pb_get(femu_slice_t msg, uint32_t no) {
  uint32_t pos = 0U, lim = (uint32_t)msg.len;
  uint8_t *buf = (uint8_t *)(uintptr_t)msg.ptr;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag(buf, lim, pos, lim, &fno, &wt, &next) != 0U) break;
    if (wt == 2U) {
      uint32_t s = 0U, e = 0U;
      if (FemuPbWire_pb_read_len_delim(buf, lim, next, lim, &s, &e) != 0U) break;
      if (fno == no) return femu_slice_from_bytes(msg.ptr + s, (size_t)(e - s));
      pos = e;
    } else {
      uint32_t e = 0U;
      if (FemuPbWire_pb_skip_payload(buf, lim, wt, next, lim, &e) != 0U) break;
      pos = e;
    }
  }
  return femu_slice_from_bytes(NULL, 0U);
}

static bool sf3_slice_is(femu_slice_t s, const char *text) {
  return s.ptr != NULL && femu_slice_eq(s, femu_slice_from_cstr(text));
}

/* The REST error message of `body` (`{"error":{"message":...}}`). */
static bool sf3_rest_message(sf_ctx_t *c, femu_slice_t body, char *out, size_t cap) {
  return sf2_json_str(body, "error", "message", &c->arena, out, cap);
}

#define SF3_ADMIN "google.firestore.admin.v1.FirestoreAdmin"
#define SF3_LRO "google.longrunning.Operations"

/* Reference `admin/grpc.rs`: each Admin method is answered by the REST core, the request rendered as its REST request
 * and the JSON answer read back into the protobuf message; a name of another kind is refused before routing; the
 * managed infrastructure is UNIMPLEMENTED; a REST refusal keeps its code and text. */
/* A protobuf writer for any field number: varint fields and length-delimited fields. */
static size_t sf3_varint(uint8_t *b, size_t n, uint64_t v) {
  do {
    uint8_t byte = (uint8_t)(v & 0x7FU);
    v >>= 7U;
    b[n++] = (uint8_t)(byte | (v != 0U ? 0x80U : 0U));
  } while (v != 0U);
  return n;
}

static size_t sf3_fv(uint8_t *b, size_t n, uint32_t no, uint64_t v) {
  n = sf3_varint(b, n, ((uint64_t)no << 3U) | 0U);
  return sf3_varint(b, n, v);
}

static size_t sf3_fb(uint8_t *b, size_t n, uint32_t no, const void *data, size_t len) {
  n = sf3_varint(b, n, ((uint64_t)no << 3U) | 2U);
  n = sf3_varint(b, n, len);
  if (len > 0U) memcpy(b + n, data, len);
  return n + len;
}

static size_t sf3_fs(uint8_t *b, size_t n, uint32_t no, const char *s) { return sf3_fb(b, n, no, s, strlen(s)); }

/* `{1: seconds, 2: nanos}` (a Timestamp or a Duration) as field `no`. */
static size_t sf3_fsn(uint8_t *b, size_t n, uint32_t no, int64_t seconds, int32_t nanos) {
  uint8_t m[32];
  size_t mn = 0U;
  if (seconds != 0) mn = sf3_fv(m, mn, 1U, (uint64_t)seconds);
  if (nanos != 0) mn = sf3_fv(m, mn, 2U, (uint64_t)(int64_t)nanos);
  return sf3_fb(b, n, no, m, mn);
}

#define SF3_T "type.googleapis.com/google.firestore.admin.v1."

static bool sf3_pb_json_is(const char *type, const uint8_t *pb, size_t n, const char *want) {
  femu_arena_t a;
  femu_arena_init(&a, 1U << 16);
  const char *got = femu_fs_admin_grpc_pb_to_json(type, femu_slice_from_bytes(pb, n), &a);
  bool ok = want == NULL ? got == NULL : (got != NULL && strcmp(got, want) == 0);
  if (!ok) fprintf(stderr, "pb_to_json %s: got %s, want %s\n", type ? type : "(null)", got ? got : "(null)", want ? want : "(null)");
  femu_arena_destroy(&a);
  return ok;
}

static bool sf3_json_pb_is(const char *type, const char *json, const uint8_t *want, size_t want_len) {
  femu_arena_t a;
  femu_arena_init(&a, 1U << 16);
  femu_slice_t got;
  bool ok = femu_fs_admin_grpc_json_to_pb(type, femu_slice_from_cstr(json), &a, &got) && got.len == want_len &&
            (want_len == 0U || memcmp(got.ptr, want, want_len) == 0);
  if (!ok) {
    fprintf(stderr, "json_to_pb %s: got %zu bytes:", type, got.len);
    for (size_t i = 0U; i < got.len; i++) fprintf(stderr, " %02x", got.ptr[i]);
    fprintf(stderr, "\n");
  }
  femu_arena_destroy(&a);
  return ok;
}

/* Reference `admin/grpc.rs` (`decode_request`, `encode_response`): the Admin messages read from protobuf into the
 * REST core's proto3 JSON and written back. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_grpc_admin_codec(void) {
  uint8_t pb[512], m[256], m2[128];
  size_t n;
  /* Every kind of field of a Database; the last occurrence of a field wins; an unknown enum number stays a number. */
  n = sf3_fs(pb, 0U, 1U, "projects/p/databases/x");
  n = sf3_fs(pb, n, 1U, "projects/p/databases/d");
  n = sf3_fv(pb, n, 10U, 1U);
  n = sf3_fv(pb, n, 15U, 2U);
  n = sf3_fsn(pb, n, 17U, 3600, 0);
  n = sf3_fsn(pb, n, 18U, 1700000000, 5);
  n = sf3_fv(pb, n, 22U, 7U);
  n = sf3_fv(pb, n, 30U, 0U);
  n = sf3_fs(pb, n, 99U, "e\"1");
  n = sf3_fv(pb, n, 1000U, 9U); /* unknown: skipped */
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, n,
                       "{\"name\":\"projects/p/databases/d\",\"type\":\"FIRESTORE_NATIVE\",\"concurrencyMode\":"
                       "\"PESSIMISTIC\",\"versionRetentionPeriod\":\"3600s\",\"earliestVersionTime\":"
                       "\"2023-11-14T22:13:20.000000005Z\",\"deleteProtectionState\":7,\"freeTier\":false,"
                       "\"etag\":\"e\\\"1\"}"));
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, 0U, "{}"));
  /* Durations: fractions, signs, and the refused mixes. */
  static const struct {
    int64_t s;
    int32_t ns;
    const char *json; /* NULL: refused */
  } k_durs[] = {
      {0, 0, "\"0s\""},
      {-5, -500000000, "\"-5.500000000s\""},
      {0, -1, "\"-0.000000001s\""},
      {1, 1, "\"1.000000001s\""},
      {0, 999999999, "\"0.999999999s\""},
      {1, -1, NULL},
      {-1, 1, NULL},
      {0, 1000000000, NULL},
      {0, -1000000000, NULL},
  };
  for (size_t i = 0U; i < sizeof(k_durs) / sizeof(k_durs[0]); i++) {
    char want[96];
    n = sf3_fsn(pb, 0U, 17U, k_durs[i].s, k_durs[i].ns);
    snprintf(want, sizeof(want), "{\"versionRetentionPeriod\":%s}", k_durs[i].json ? k_durs[i].json : "");
    CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, k_durs[i].json ? want : NULL));
  }
  /* Timestamps: the shortest fraction; nanos outside [0, 1e9) refused. */
  n = sf3_fsn(pb, 0U, 5U, -1, 500000000);
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, "{\"createTime\":\"1969-12-31T23:59:59.500Z\"}"));
  n = sf3_fsn(pb, 0U, 5U, 0, 0);
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, "{\"createTime\":\"1970-01-01T00:00:00Z\"}"));
  n = sf3_fsn(pb, 0U, 5U, 1, -1);
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
  n = sf3_fsn(pb, 0U, 5U, 1, 1000000000);
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
  /* A Timestamp whose seconds or nanos come length-delimited is refused, as is a malformed one. */
  {
    size_t mn = sf3_fs(m, 0U, 1U, "x");
    n = sf3_fb(pb, 0U, 5U, m, mn);
    CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
    mn = sf3_fs(m, 0U, 2U, "x");
    n = sf3_fb(pb, 0U, 5U, m, mn);
    CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
    m[0] = 0x08U;
    m[1] = 0x80U; /* a truncated varint */
    n = sf3_fb(pb, 0U, 5U, m, 2U);
    CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
    n = sf3_fv(pb, 0U, 5U, 1U);
    CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
  }
  /* Each kind refuses the other wire type. */
  n = sf3_fv(pb, 0U, 1U, 1U);
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
  n = sf3_fs(pb, 0U, 10U, "x");
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
  n = sf3_fs(pb, 0U, 30U, "x");
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, n, NULL));
  n = sf3_fs(pb, 0U, 1U, "x"); /* an int32 (Status.code) */
  CHECK(sf3_pb_json_is("type.googleapis.com/google.rpc.Status", pb, n, NULL));
  n = sf3_fs(pb, 0U, 1U, "x"); /* an int64 (Progress) */
  CHECK(sf3_pb_json_is(SF3_T "Progress", pb, n, NULL));
  n = sf3_fv(pb, 0U, 3U, 1U); /* a message (Index.fields) */
  CHECK(sf3_pb_json_is(SF3_T "Index", pb, n, NULL));
  n = sf3_fv(pb, 0U, 2U, 1U); /* an Any (Operation.metadata) */
  CHECK(sf3_pb_json_is("type.googleapis.com/google.longrunning.Operation", pb, n, NULL));
  n = sf3_fb(pb, 0U, 2U, "", 0U);
  CHECK(sf3_pb_json_is("type.googleapis.com/google.longrunning.Operation", pb, n, NULL));
  /* A fixed-width wire type at a known field, and malformed input. */
  pb[0] = (uint8_t)((1U << 3U) | 5U);
  memset(pb + 1, 0, 4U);
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, 5U, NULL));
  pb[0] = (uint8_t)((2U << 3U) | 5U); /* skipped at an unknown field */
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, 5U, "{}"));
  pb[0] = 0x0AU;
  pb[1] = 0x05U; /* a length past the end */
  CHECK(sf3_pb_json_is(SF3_T "Database", pb, 2U, NULL));
  CHECK(sf3_pb_json_is(SF3_T "Nothing", pb, 0U, NULL));
  CHECK(sf3_pb_json_is(NULL, pb, 0U, NULL));
  /* Int32 and int64 signs (a negative int32 is ten varint bytes); a string field keeps invalid escapes out. */
  n = sf3_fv(pb, 0U, 1U, (uint64_t)(int64_t)-3);
  n = sf3_fs(pb, n, 2U, "a\nb");
  CHECK(sf3_pb_json_is("type.googleapis.com/google.rpc.Status", pb, n, "{\"code\":-3,\"message\":\"a\\u000ab\"}"));
  n = sf3_fv(pb, 0U, 1U, (uint64_t)(int64_t)-1);
  n = sf3_fv(pb, n, 2U, 12345678901ULL);
  CHECK(sf3_pb_json_is(SF3_T "Progress", pb, n, "{\"estimatedWork\":\"-1\",\"completedWork\":\"12345678901\"}"));
  /* Repeated fields: strings keep an empty element; messages nest. */
  n = sf3_fs(pb, 0U, 2U, "a");
  n = sf3_fs(pb, n, 2U, "");
  n = sf3_fs(pb, n, 3U, "gs://b");
  n = sf3_fs(pb, n, 2U, "c");
  n = sf3_fsn(pb, n, 5U, 2, 0);
  CHECK(sf3_pb_json_is(SF3_T "ExportDocumentsRequest", pb, n,
                       "{\"collectionIds\":[\"a\",\"\",\"c\"],\"outputUriPrefix\":\"gs://b\",\"snapshotTime\":"
                       "\"1970-01-01T00:00:02Z\"}"));
  {
    size_t vn = sf3_fv(m2, 0U, 1U, 3U);
    vn = sf3_fb(m2, vn, 2U, "", 0U);
    size_t fn = sf3_fs(m, 0U, 1U, "v");
    fn = sf3_fb(m, fn, 4U, m2, vn);
    n = sf3_fv(pb, 0U, 2U, 1U);
    n = sf3_fb(pb, n, 3U, m, fn);
    fn = sf3_fs(m, 0U, 1U, "a");
    fn = sf3_fv(m, fn, 2U, 2U);
    n = sf3_fb(pb, n, 3U, m, fn);
    n = sf3_fv(pb, n, 7U, 1U);
    CHECK(sf3_pb_json_is(SF3_T "Index", pb, n,
                         "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"v\",\"vectorConfig\":{"
                         "\"dimension\":3,\"flat\":{}}},{\"fieldPath\":\"a\",\"order\":\"DESCENDING\"}],"
                         "\"multikey\":true}"));
  }

  /* JSON -> protobuf. */
  n = sf3_fs(pb, 0U, 1U, "projects/p/databases/d");
  n = sf3_fv(pb, n, 10U, 2U);
  n = sf3_fv(pb, n, 15U, 2U);
  n = sf3_fsn(pb, n, 17U, -1, -500000000);
  n = sf3_fsn(pb, n, 18U, -1, 500000000);
  n = sf3_fv(pb, n, 30U, 0U);
  CHECK(sf3_json_pb_is(SF3_T "Database",
                       "{\"name\":\"projects/p/databases/d\",\"uid\":\"\",\"type\":\"DATASTORE_MODE\","
                       "\"concurrencyMode\":2,\"versionRetentionPeriod\":\"-1.5s\",\"earliestVersionTime\":"
                       "\"1969-12-31T23:59:59.5Z\",\"appEngineIntegrationMode\":\"BOGUS\",\"keyPrefix\":7,"
                       "\"pointInTimeRecoveryEnablement\":-1,\"databaseEdition\":true,\"freeTier\":false,"
                       "\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_UNSPECIFIED\",\"etag\":null}",
                       pb, n));
  static const struct {
    const char *json;
    int64_t s;
    int32_t ns;
    bool written;
  } k_durj[] = {
      {"\"1.000000001s\"", 1, 1, true}, {"\"0.5s\"", 0, 500000000, true}, {"\"12s\"", 12, 0, true},
      {"\"-0.25s\"", 0, -250000000, true}, {"\"0s\"", 0, 0, true},      {"\"1.s\"", 0, 0, false},
      {"\"s\"", 0, 0, false},           {"\"1\"", 0, 0, false},         {"\"1.5\"", 0, 0, false},
      {"\"1.5ss\"", 0, 0, false},       {"\"1.0000000001s\"", 0, 0, false}, {"\"-s\"", 0, 0, false},
      {"\"1234567890123s\"", 0, 0, false}, {"\"x1s\"", 0, 0, false},   {"15", 0, 0, false},
  };
  for (size_t i = 0U; i < sizeof(k_durj) / sizeof(k_durj[0]); i++) {
    char json[96];
    snprintf(json, sizeof(json), "{\"versionRetentionPeriod\":%s}", k_durj[i].json);
    n = k_durj[i].written ? sf3_fsn(pb, 0U, 17U, k_durj[i].s, k_durj[i].ns) : 0U;
    CHECK(sf3_json_pb_is(SF3_T "Database", json, pb, n));
  }
  /* A timestamp that does not parse is left out. */
  CHECK(sf3_json_pb_is(SF3_T "Database", "{\"createTime\":\"yesterday\",\"updateTime\":5}", pb, 0U));
  /* Int64 as a string or a number; anything else left out. */
  n = sf3_fv(pb, 0U, 1U, 123U);
  n = sf3_fv(pb, n, 2U, 7U);
  CHECK(sf3_json_pb_is(SF3_T "Progress", "{\"estimatedWork\":\"123\",\"completedWork\":7}", pb, n));
  n = sf3_fv(pb, 0U, 1U, (uint64_t)(int64_t)-9223372036854775807LL);
  CHECK(sf3_json_pb_is(SF3_T "Progress", "{\"estimatedWork\":\"-9223372036854775807\"}", pb, n));
  CHECK(sf3_json_pb_is(SF3_T "Progress", "{\"estimatedWork\":\"12x\",\"completedWork\":\"\"}", pb, 0U));
  CHECK(sf3_json_pb_is(SF3_T "Progress", "{\"estimatedWork\":\"123456789012345678901\"}", pb, 0U));
  CHECK(sf3_json_pb_is(SF3_T "Progress", "{\"estimatedWork\":\"0\",\"completedWork\":true}", pb, 0U));
  /* Int32, bool (written only when true unless optional), enum numbers in range. */
  n = sf3_fv(pb, 0U, 2U, 3U);
  n = sf3_fv(pb, n, 7U, 1U);
  n = sf3_fv(pb, n, 8U, 5U);
  CHECK(sf3_json_pb_is(SF3_T "Index",
                       "{\"queryScope\":3,\"multikey\":true,\"shardCount\":5,\"unique\":false,\"density\":0,"
                       "\"apiScope\":2147483648}",
                       pb, n));
  CHECK(sf3_json_pb_is(SF3_T "Index", "{\"shardCount\":0,\"multikey\":\"yes\",\"queryScope\":\"\"}", pb, 0U));
  /* Repeated: an empty string stays; a non-array is skipped. Nested messages and an Any by its @type. */
  n = sf3_fs(pb, 0U, 2U, "a");
  n = sf3_fb(pb, n, 2U, "", 0U);
  CHECK(sf3_json_pb_is(SF3_T "ExportDocumentsRequest",
                       "{\"collectionIds\":[\"a\",\"\",7],\"namespaceIds\":\"x\"}", pb, n));
  {
    size_t an = sf3_fs(m2, 0U, 3U, "projects/p/databases/d/collectionGroups/g/indexes/i");
    an = sf3_fv(m2, an, 4U, 2U);
    size_t mn = sf3_fs(m, 0U, 1U, SF3_T "IndexOperationMetadata");
    mn = sf3_fb(m, mn, 2U, m2, an);
    n = sf3_fs(pb, 0U, 1U, "op");
    n = sf3_fb(pb, n, 2U, m, mn);
    n = sf3_fv(pb, n, 3U, 1U);
    size_t en = sf3_fv(m2, 0U, 1U, 5U);
    en = sf3_fs(m2, en, 2U, "gone");
    n = sf3_fb(pb, n, 4U, m2, en);
    CHECK(sf3_json_pb_is("type.googleapis.com/google.longrunning.Operation",
                         "{\"name\":\"op\",\"metadata\":{\"@type\":\"" SF3_T
                         "IndexOperationMetadata\",\"index\":\"projects/p/databases/d/collectionGroups/g/indexes/i\","
                         "\"state\":\"PROCESSING\"},\"done\":true,\"error\":{\"code\":5,\"message\":\"gone\"},"
                         "\"response\":{\"@type\":\"type.googleapis.com/Unknown\"}}",
                         pb, n));
    n = sf3_fs(pb, 0U, 1U, "op");
    mn = sf3_fs(m, 0U, 1U, SF3_T "CreateDatabaseMetadata");
    mn = sf3_fb(m, mn, 2U, "", 0U);
    n = sf3_fb(pb, n, 2U, m, mn);
    CHECK(sf3_json_pb_is("type.googleapis.com/google.longrunning.Operation",
                         "{\"name\":\"op\",\"metadata\":{\"@type\":\"" SF3_T
                         "CreateDatabaseMetadata\"},\"response\":{\"@type\":7},\"error\":[]}",
                         pb, n));
  }
  {
    femu_arena_t a;
    femu_arena_init(&a, 1U << 12);
    femu_slice_t out;
    CHECK(!femu_fs_admin_grpc_json_to_pb(SF3_T "Database", femu_slice_from_cstr("[]"), &a, &out));
    CHECK(!femu_fs_admin_grpc_json_to_pb(SF3_T "Database", femu_slice_from_cstr("{"), &a, &out));
    CHECK(!femu_fs_admin_grpc_json_to_pb(SF3_T "Nothing", femu_slice_from_cstr("{}"), &a, &out));
    femu_arena_destroy(&a);
  }
}

/* The REST request a gRPC Admin request becomes (reference `admin/grpc.rs` `rest_request`). */
static bool sf3_rest_is(const char *service, const char *rpc, const uint8_t *pb, size_t n, uint32_t want_status,
                        const char *want_method, const char *want_path, const char *want_query, const char *want_body) {
  char path[160];
  snprintf(path, sizeof(path), "/%s/%s", service, rpc);
  femu_arena_t a;
  femu_arena_init(&a, 1U << 16);
  uint32_t st = 99U;
  const char *msg = NULL, *method = NULL, *p = NULL, *q = NULL, *b = NULL;
  bool ok = femu_fs_admin_grpc_rest_request(femu_slice_from_cstr(path), femu_slice_from_bytes(pb, n), &a, &st, &msg,
                                            &method, &p, &q, &b) &&
            st == want_status;
  if (ok && want_status == 0U) {
    ok = strcmp(method, want_method) == 0 && strcmp(p, want_path) == 0 && strcmp(q, want_query) == 0 &&
         strcmp(b, want_body) == 0;
  } else if (ok && want_path != NULL) {
    ok = msg != NULL && strcmp(msg, want_path) == 0; /* the refusal's text */
  }
  if (!ok) {
    fprintf(stderr, "rest %s: %u %s | %s %s ? %s | %s\n", rpc, st, msg ? msg : "", method ? method : "",
            p ? p : "", q ? q : "", b ? b : "");
  }
  femu_arena_destroy(&a);
  return ok;
}

static FEMU_TEST_NOINLINE void test_strict_firestore_3_grpc_admin_requests(void) {
  uint8_t pb[512], m[256];
  size_t n, mn;
#define SF3_GROUP "projects/p/databases/d/collectionGroups/g"
  /* The list query: each character outside the unreserved set percent-encoded, pageSize always for ListIndexes. */
  n = sf3_fs(pb, 0U, 1U, SF3_GROUP);
  n = sf3_fs(pb, n, 2U, "a b&c=d/\xC3\xA9~-_.Z9%+");
  n = sf3_fs(pb, n, 4U, "t");
  CHECK(sf3_rest_is(SF3_ADMIN, "ListIndexes", pb, n, 0U, "GET", "/v1/" SF3_GROUP "/indexes",
                    "filter=a%20b%26c%3Dd%2F%C3%A9~-_.Z9%25%2B&pageToken=t&pageSize=0", ""));
  n = sf3_fs(pb, 0U, 1U, SF3_GROUP);
  n = sf3_fv(pb, n, 3U, 25U);
  CHECK(sf3_rest_is(SF3_ADMIN, "ListIndexes", pb, n, 0U, "GET", "/v1/" SF3_GROUP "/indexes", "pageSize=25", ""));
  n = sf3_fs(pb, 0U, 1U, SF3_GROUP);
  n = sf3_fv(pb, n, 3U, (uint64_t)(int64_t)-2);
  CHECK(sf3_rest_is(SF3_ADMIN, "ListIndexes", pb, n, 0U, "GET", "/v1/" SF3_GROUP "/indexes", "pageSize=-2", ""));
  /* ListFields and ListOperations send no page size (as the reference); ListOperations takes its name from field 4. */
  n = sf3_fs(pb, 0U, 1U, SF3_GROUP);
  n = sf3_fs(pb, n, 2U, "indexConfig.usesAncestorConfig:false");
  n = sf3_fv(pb, n, 3U, 5U);
  CHECK(sf3_rest_is(SF3_ADMIN, "ListFields", pb, n, 0U, "GET", "/v1/" SF3_GROUP "/fields",
                    "filter=indexConfig.usesAncestorConfig%3Afalse", ""));
  n = sf3_fs(pb, 0U, 4U, "projects/p/databases/d");
  n = sf3_fs(pb, n, 1U, "f");
  n = sf3_fv(pb, n, 2U, 3U);
  n = sf3_fs(pb, n, 3U, "tok");
  CHECK(sf3_rest_is(SF3_LRO, "ListOperations", pb, n, 0U, "GET", "/v1/projects/p/databases/d/operations",
                    "filter=f&pageToken=tok", ""));
  /* ListDatabases: showDeleted only when true. */
  n = sf3_fs(pb, 0U, 1U, "projects/p");
  n = sf3_fv(pb, n, 4U, 1U);
  CHECK(sf3_rest_is(SF3_ADMIN, "ListDatabases", pb, n, 0U, "GET", "/v1/projects/p/databases", "showDeleted=true", ""));
  n = sf3_fs(pb, 0U, 1U, "projects/p");
  n = sf3_fv(pb, n, 4U, 0U);
  CHECK(sf3_rest_is(SF3_ADMIN, "ListDatabases", pb, n, 0U, "GET", "/v1/projects/p/databases", "", ""));
  /* UpdateDatabase: the name inside the database, the mask camel-cased. */
  mn = sf3_fs(m, 0U, 1U, "projects/p/databases/d");
  mn = sf3_fv(m, mn, 22U, 2U);
  n = sf3_fb(pb, 0U, 1U, m, mn);
  {
    uint8_t mask[96];
    size_t kn = sf3_fs(mask, 0U, 1U, "delete_protection_state");
    kn = sf3_fs(mask, kn, 1U, "point_in_time_recovery_enablement_");
    kn = sf3_fs(mask, kn, 1U, "a_1b");
    n = sf3_fb(pb, n, 2U, mask, kn);
    CHECK(sf3_rest_is(SF3_ADMIN, "UpdateDatabase", pb, n, 0U, "PATCH", "/v1/projects/p/databases/d",
                      "updateMask=deleteProtectionState%2CpointInTimeRecoveryEnablement%2Ca1b",
                      "{\"name\":\"projects/p/databases/d\",\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\"}"));
    /* A mask path given as a varint, or not UTF-8, is malformed. */
    n = sf3_fb(pb, 0U, 1U, m, mn);
    kn = sf3_fv(mask, 0U, 1U, 1U);
    n = sf3_fb(pb, n, 2U, mask, kn);
    CHECK(sf3_rest_is(SF3_ADMIN, "UpdateDatabase", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
    n = sf3_fb(pb, 0U, 1U, m, mn);
    kn = sf3_fs(mask, 0U, 1U, "\xFF");
    n = sf3_fb(pb, n, 2U, mask, kn);
    CHECK(sf3_rest_is(SF3_ADMIN, "UpdateDatabase", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
    n = sf3_fb(pb, 0U, 1U, m, mn);
    n = sf3_fv(pb, n, 2U, 1U);
    CHECK(sf3_rest_is(SF3_ADMIN, "UpdateDatabase", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  }
  /* The holder of the name given as a varint, or malformed, is refused; an absent holder is no name. */
  n = sf3_fv(pb, 0U, 1U, 1U);
  CHECK(sf3_rest_is(SF3_ADMIN, "UpdateDatabase", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  pb[0] = 0x0AU;
  pb[1] = 0x02U;
  pb[2] = 0x0AU;
  pb[3] = 0x05U;
  CHECK(sf3_rest_is(SF3_ADMIN, "UpdateDatabase", pb, 4U, 3U, NULL, "Malformed request", NULL, NULL));
  CHECK(sf3_rest_is(SF3_ADMIN, "UpdateDatabase", pb, 0U, 3U, NULL, "\"\" is not a valid database name.", NULL, NULL));
  /* UpdateField: the name inside the field. */
  mn = sf3_fs(m, 0U, 1U, SF3_GROUP "/fields/ttl");
  n = sf3_fb(pb, 0U, 1U, m, mn);
  CHECK(sf3_rest_is(SF3_ADMIN, "UpdateField", pb, n, 0U, "PATCH", "/v1/" SF3_GROUP "/fields/ttl", "",
                    "{\"name\":\"" SF3_GROUP "/fields/ttl\"}"));
  /* CreateDatabase, DeleteDatabase, CancelOperation and the request bodies. */
  mn = sf3_fv(m, 0U, 10U, 1U);
  n = sf3_fs(pb, 0U, 1U, "projects/p");
  n = sf3_fb(pb, n, 2U, m, mn);
  n = sf3_fs(pb, n, 3U, "new-db");
  CHECK(sf3_rest_is(SF3_ADMIN, "CreateDatabase", pb, n, 0U, "POST", "/v1/projects/p/databases", "databaseId=new-db",
                    "{\"type\":\"FIRESTORE_NATIVE\"}"));
  n = sf3_fs(pb, 0U, 1U, "projects/p");
  CHECK(sf3_rest_is(SF3_ADMIN, "CreateDatabase", pb, n, 0U, "POST", "/v1/projects/p/databases", "", "{}"));
  n = sf3_fs(pb, 0U, 1U, "projects/p");
  n = sf3_fv(pb, n, 2U, 1U);
  CHECK(sf3_rest_is(SF3_ADMIN, "CreateDatabase", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  n = sf3_fs(pb, 0U, 1U, "projects/p");
  n = sf3_fv(pb, n, 3U, 1U);
  CHECK(sf3_rest_is(SF3_ADMIN, "CreateDatabase", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  n = sf3_fs(pb, 0U, 1U, "projects/p");
  n = sf3_fs(pb, n, 3U, "\xC3");
  CHECK(sf3_rest_is(SF3_ADMIN, "CreateDatabase", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  n = sf3_fs(pb, 0U, 1U, "projects/p/databases/d");
  n = sf3_fs(pb, n, 3U, "\"e\"");
  CHECK(sf3_rest_is(SF3_ADMIN, "DeleteDatabase", pb, n, 0U, "DELETE", "/v1/projects/p/databases/d", "etag=%22e%22", ""));
  n = sf3_fs(pb, 0U, 1U, "projects/p/databases/d/operations/o1");
  CHECK(sf3_rest_is(SF3_LRO, "CancelOperation", pb, n, 0U, "POST", "/v1/projects/p/databases/d/operations/o1:cancel", "",
                    "{}"));
  n = sf3_fs(pb, 0U, 1U, "projects/p/databases/d");
  n = sf3_fs(pb, n, 2U, "c1");
  n = sf3_fs(pb, n, 3U, "gs://b/p");
  CHECK(sf3_rest_is(SF3_ADMIN, "ExportDocuments", pb, n, 0U, "POST", "/v1/projects/p/databases/d:exportDocuments", "",
                    "{\"collectionIds\":[\"c1\"],\"outputUriPrefix\":\"gs://b/p\"}"));
  n = sf3_fs(pb, 0U, 1U, "projects/p/databases/d");
  n = sf3_fs(pb, n, 3U, "gs://b/p");
  CHECK(sf3_rest_is(SF3_ADMIN, "ImportDocuments", pb, n, 0U, "POST", "/v1/projects/p/databases/d:importDocuments", "",
                    "{\"inputUriPrefix\":\"gs://b/p\"}"));
  n = sf3_fs(pb, 0U, 1U, "projects/p/databases/d");
  n = sf3_fv(pb, n, 2U, 1U);
  CHECK(sf3_rest_is(SF3_ADMIN, "BulkDeleteDocuments", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  /* The query's wire types. */
  n = sf3_fs(pb, 0U, 1U, SF3_GROUP);
  n = sf3_fv(pb, n, 2U, 1U);
  CHECK(sf3_rest_is(SF3_ADMIN, "ListIndexes", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  n = sf3_fs(pb, 0U, 1U, SF3_GROUP);
  n = sf3_fs(pb, n, 3U, "5");
  CHECK(sf3_rest_is(SF3_ADMIN, "ListIndexes", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  n = sf3_fs(pb, 0U, 1U, "projects/p");
  n = sf3_fs(pb, n, 4U, "x");
  CHECK(sf3_rest_is(SF3_ADMIN, "ListDatabases", pb, n, 3U, NULL, "Malformed request", NULL, NULL));
  /* Ids: control characters (C0, DEL, C1) refused; other characters kept, routing characters encoded. */
  static const struct {
    const char *name;
    const char *path; /* NULL: refused */
  } k_ids[] = {
      {"projects/p/databases/a b", "/v1/projects/p/databases/a%20b"},
      {"projects/p/databases/a%2Fb", "/v1/projects/p/databases/a%252Fb"},
      {"projects/p/databases/a?b#c:d\\e", "/v1/projects/p/databases/a%3Fb%23c%3Ad%5Ce"},
      {"projects/p/databases/\xC2\xA0\x7E\xC3\xA9", "/v1/projects/p/databases/\xC2\xA0~\xC3\xA9"},
      {"projects/p/databases/a\x1F", NULL},
      {"projects/p/databases/a\x7F", NULL},
      {"projects/p/databases/a\xC2\x80", NULL},
      {"projects/p/databases/a\xC2\x9F", NULL},
      {"projects/p/databases/\x20", "/v1/projects/p/databases/%20"},
      {"projects/p/databases/", NULL},
      {"projects//databases/d", NULL},
      {"projects/p/databases/d/x", NULL},
      {"projects/p/database/d", NULL},
  };
  for (size_t i = 0U; i < sizeof(k_ids) / sizeof(k_ids[0]); i++) {
    char want[160];
    n = sf3_fs(pb, 0U, 1U, k_ids[i].name);
    if (k_ids[i].path != NULL) {
      CHECK(sf3_rest_is(SF3_ADMIN, "GetDatabase", pb, n, 0U, "GET", k_ids[i].path, "", ""));
    } else {
      femu_arena_t a;
      femu_arena_init(&a, 1U << 12);
      uint32_t st = 0U;
      const char *msg = NULL, *mt, *pp, *qq, *bb;
      CHECK(femu_fs_admin_grpc_rest_request(femu_slice_from_cstr("/" SF3_ADMIN "/GetDatabase"),
                                            femu_slice_from_bytes(pb, n), &a, &st, &msg, &mt, &pp, &qq, &bb));
      snprintf(want, sizeof(want), " is not a valid database name.");
      CHECK(st == 3U && msg != NULL && strstr(msg, want) != NULL && mt == NULL);
      femu_arena_destroy(&a);
    }
  }
  /* Another service, a malformed path, an unknown method. */
  {
    femu_arena_t a;
    femu_arena_init(&a, 1U << 12);
    uint32_t st = 0U;
    const char *msg = NULL, *mt, *pp, *qq, *bb;
    CHECK(!femu_fs_admin_grpc_rest_request(femu_slice_from_cstr("/google.firestore.v1.Firestore/GetDocument"),
                                           femu_slice_from_bytes(pb, 0U), &a, &st, &msg, &mt, &pp, &qq, &bb));
    CHECK(!femu_fs_admin_grpc_rest_request(femu_slice_from_cstr("x"), femu_slice_from_bytes(pb, 0U), &a, &st, &msg, &mt,
                                           &pp, &qq, &bb));
    CHECK(!femu_fs_admin_grpc_rest_request(femu_slice_from_cstr("/" SF3_ADMIN), femu_slice_from_bytes(pb, 0U), &a, &st,
                                           &msg, &mt, &pp, &qq, &bb));
    CHECK(femu_fs_admin_grpc_rest_request(femu_slice_from_cstr("/" SF3_LRO "/WaitOperation"),
                                          femu_slice_from_bytes(pb, 0U), &a, &st, &msg, &mt, &pp, &qq, &bb));
    CHECK(st == 12U && strcmp(msg, "Method not implemented") == 0 && mt == NULL);
    femu_arena_destroy(&a);
  }
#undef SF3_GROUP
}

static FEMU_TEST_NOINLINE void test_strict_firestore_3_ttl_sweep(void) {
  FILE *cases = fopen("verification/pict/iac_field.tsv", "r");
  char row[96], mask[16], idx[16], policy[16];
  CHECK(cases && fgets(row, sizeof(row), cases));
  while (fgets(row, sizeof(row), cases)) {
    CHECK(sscanf(row, "%15s %15s %15s", mask, idx, policy) == 3);
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    femu_slice_t rb;
    const char *path = "/v1/projects/p1/databases/(default)/collectionGroups/logs/fields/ts";
    bool active = !strcmp(policy, "object"), override = !strcmp(idx, "object"), both = !strcmp(mask, "both");
    bool valid = strcmp(policy, "invalid") && (active || override || both);
    char json[96];
    snprintf(json, sizeof(json), "{\"indexConfig\":%s,\"ttlConfig\":%s}", override ? "{\"indexes\":[]}" : "null", active ? "{}" : !strcmp(policy, "null") ? "null" : "42");
    CHECK(sf2_admin(&c, "PATCH", path, !strcmp(mask, "both") ? "updateMask=indexConfig,ttlConfig" : NULL, "owner", json, &rb) == (valid ? 200U : 400U));
    if (valid) {
      CHECK(fsc_has(rb, "\"ttlConfigDelta\"") == (both || active));
      CHECK(fsc_has(rb, "\"indexConfigDeltas\"") == (both || override));
    }
    CHECK(sf2_admin(&c, "GET", path, "", "owner", "", &rb) == 200U);
    CHECK(fsc_has(rb, "\"ttlConfig\"") == active);
    CHECK(fsc_has(rb, "usesAncestorConfig") == !(valid && override));
    if (active && override && both) {
      CHECK(sf2_admin(&c, "PATCH", path, NULL, "owner", "{\"indexConfig\":{},\"ttlConfig\":null}", &rb) == 200U);
      CHECK(!fsc_has(rb, "ttlConfigDelta"));
      CHECK(sf2_admin(&c, "GET", path, "", "owner", "", &rb) == 200U && fsc_has(rb, "ttlConfig"));
      CHECK(sf2_admin(&c, "PATCH", path, "updateMask=ttlConfig", "owner", "{}", &rb) == 200U);
      const char *combined = "updateMask=indexConfig,ttlConfig";
      CHECK(sf2_admin(&c, "PATCH", path, combined, "owner",
                      "{\"indexConfig\":{\"indexes\":[{\"queryScope\":\"COLLECTION_GROUP\",\"fields\":[{\"order\":\"ASCENDING\"}]}]},\"ttlConfig\":{}}", &rb) == 200U);
      CHECK(sf2_admin(&c, "GET", path, "", "owner", "", &rb) == 200U);
      CHECK(fsc_has(rb, "CREATING") && !fsc_has(rb, "READY") && fsc_has(rb, "\"ttlConfig\":{\"state\":\"CREATING\""));
      sf2_advance(&c, 1500000000LL);
      CHECK(sf2_admin(&c, "GET", path, "", "owner", "", &rb) == 200U);
      CHECK(fsc_has(rb, "READY") && fsc_has(rb, "ACTIVE") && !fsc_has(rb, "CREATING"));
      CHECK(sf2_admin(&c, "PATCH", path, combined, "owner", "{\"indexConfig\":null,\"ttlConfig\":{}}", &rb) == 200U);
      char operation[320], url[336];
      CHECK(sf2_json_str(rb, NULL, "name", &c.arena, operation, sizeof(operation)));
      snprintf(url, sizeof(url), "/v1/%s", operation);
      sf2_advance(&c, 1500000000LL);
      CHECK(sf2_admin(&c, "GET", url, "", "owner", "", &rb) == 200U);
      CHECK(fsc_has(rb, "SUCCESSFUL") && !fsc_has(rb, "usesAncestorConfig"));
    }
    if (active && override && !both) {
      CHECK(sf2_admin(&c, "PATCH", path, "updateMask=ttlConfig", "owner", "{\"indexConfig\":null}", &rb) == 200U);
      CHECK(sf2_admin(&c, "PATCH", path, NULL, "owner", "{\"indexConfig\":null,\"ttlConfig\":{}}", &rb) == 200U);
      CHECK(sf2_admin(&c, "GET", path, "", "owner", "", &rb) == 200U);
      CHECK(fsc_has(rb, "\"ttlConfig\"") && !fsc_has(rb, "usesAncestorConfig"));
      CHECK(sf2_admin(&c, "PATCH", path, "updateMask=indexConfig,ttlConfig", "owner", "{\"indexConfig\":42,\"ttlConfig\":null}", &rb) == 400U);
      CHECK(sf2_admin(&c, "GET", path, "", "owner", "", &rb) == 200U && fsc_has(rb, "\"ttlConfig\""));
      CHECK(sf2_admin(&c, "PATCH", path, "updateMask=indexConfig", "owner", "{\"indexConfig\":{},\"ttlConfig\":null}", &rb) == 200U);
      CHECK(!fsc_has(rb, "ttlConfigDelta"));
      CHECK(sf2_admin(&c, "PATCH", path, "updateMask=ttlConfig", "owner", "{\"indexConfig\":42,\"ttlConfig\":{}}", &rb) == 200U);
      CHECK(!fsc_has(rb, "indexConfigDeltas"));
      CHECK(sf2_admin(&c, "PATCH", path, NULL, "owner", "{\"indexConfig\":null}", &rb) == 200U);
      CHECK(!fsc_has(rb, "ttlConfigDelta"));
      CHECK(sf2_admin(&c, "GET", path, "", "owner", "", &rb) == 200U);
      CHECK(fsc_has(rb, "\"ttlConfig\"") && fsc_has(rb, "usesAncestorConfig"));
      CHECK(sf2_admin(&c, "PATCH", path, NULL, "owner", "{}", &rb) == 400U);
    }
    sf_close(&c);
  }
  fclose(cases);
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    c.svc.profile.firestore_enterprise = true;
    femu_slice_t rb;
    const char *field_path = "/v1/projects/p1/databases/(default)/collectionGroups/logs/fields/end";
    CHECK(sf2_admin(&c, "PATCH", "/v1/projects/p1/databases/(default)/collectionGroups/logs/fields/*",
                    NULL, "owner", "{\"ttlConfig\":{}}", &rb) == 400U);
    CHECK(sf2_admin(&c, "PATCH", field_path, "updateMask=ttlConfig", "owner", "{\"ttlConfig\":{}}", &rb) == 200U);
    CHECK(sf2_admin(&c, "GET", field_path, "", "owner", "", &rb) == 200U && fsc_has(rb, "\"ttlConfig\""));
    CHECK(sf2_admin(&c, "PATCH", field_path, "updateMask=indexConfig", "owner", "{}", &rb) == 501U);
    sf_close(&c);
  }
  FILE *rows = fopen("verification/pict/fs_ttl.tsv", "r");
  char line[128], value[24], offset[24], project[24];
  CHECK(rows && fgets(line, sizeof(line), rows));
  unsigned tested = 0;
  while (fgets(line, sizeof(line), rows)) {
    CHECK(sscanf(line, "%23s%23s%23s", value, offset, project) == 3);
    femu_server_t *srv = calloc(1, sizeof(*srv));
    CHECK(srv && femu_arena_init(&srv->scratch_arena, 65536));
    femu_cow_btree_t store;
    femu_btree_init(&store);
    CHECK(femu_services_init(&srv->services, &store));
    strcpy(srv->project_id, "p1");
    srv->bound_firestore_port = 1;
    srv->sessions = femu_sessions_create("p1", false);
    femu_session_request_t other = {.has_project = true, .project = femu_slice_from_cstr("demo-other")};
    char error[256];
    CHECK(srv->sessions && femu_sessions_add(srv->sessions, &other, error, sizeof(error)) == 200);
    femu_arena_t *arena = &srv->scratch_arena;
    bool subsecond = !strcmp(value, "Subsecond");
    femu_i128_t now = femu_i128_from_sec_nanos(1704067201, subsecond ? 1 : 0);
    femu_slice_t rb;
    uint16_t status;
    bool mutated;
    bool zero = !strcmp(offset, "Zero"), same = !strcmp(project, "Same");
    const char *cfg = zero ? "{\"ttlConfig\":{}}" : "{\"ttlConfig\":{\"expirationOffset\":\"2s\"}}";
    CHECK(femu_fs_admin_http1(&srv->services, femu_slice_from_cstr("PATCH"),
                              femu_slice_from_cstr(SF2_DBS "/(default)/collectionGroups/logs/fields/meta.end"),
                              femu_slice_from_cstr("updateMask=ttlConfig"), femu_slice_from_cstr(cfg),
                              femu_slice_from_cstr("Bearer owner"), now, arena, &status, &rb, &mutated));
    CHECK(status == 200 && mutated && fsc_has(rb, "INITIALIZING"));
    char operation[320], url[340];
    CHECK(sf2_json_str(rb, NULL, "name", arena, operation, sizeof(operation)));
    snprintf(url, sizeof(url), "/v1/%s", operation);
    char body[256];
    const char *v = !strcmp(value, "Text") ? "\"stringValue\":\"expired\"" :
                    !strcmp(value, "Past") ? "\"timestampValue\":\"2024-01-01T00:00:00Z\"" :
                    (subsecond || !strcmp(value, "Equal")) ? "\"timestampValue\":\"2024-01-01T00:00:01Z\"" :
                                              "\"timestampValue\":\"2024-01-01T00:00:02Z\"";
    snprintf(body, sizeof(body), "{\"fields\":{\"meta\":{\"mapValue\":{\"fields\":{\"end\":{%s}}}}}}", v);
    const char *doc = FSC_DOCS "/parents/p/logs/a";
    CHECK(fsc_req(&srv->services, arena, now, "PATCH", doc, "", "owner", body, &rb) == 200);
    CHECK(fsc_req(&srv->services, arena, now, "PATCH", FSC_DOCS "/logs/keep", "", "owner", "{\"fields\":{}}", &rb) == 200);
    CHECK(femu_fs_admin_http1(&srv->services, femu_slice_from_cstr("GET"), femu_slice_from_cstr(url),
                              femu_slice_from_cstr(""), femu_slice_from_cstr(""), femu_slice_from_cstr("Bearer owner"),
                              femu_i128_from_sec_nanos(1704067203, 0), arena, &status, &rb, &mutated));
    CHECK(status == 200 && fsc_has(rb, "progressDocuments") && fsc_has(rb, "\"completedWork\":\"2\""));
    femu_http1_req_t req = {.method = femu_slice_from_cstr("POST")};
    req.path_raw = femu_slice_from_cstr(same ? "/v1/firestore/ttl:sweep" : "/v1/sessions/demo-other/firestore/ttl:sweep");
    bool expired = zero && (subsecond || !strcmp(value, "Past"));
    for (int attempt = 0; attempt < 3; ++attempt) {
      femu_server_route_reply_t reply = {0};
      CHECK(femu_control_sessions_route(srv, &req, true, now, &reply));
      bool removed = expired && attempt == (same ? 0 : 1);
      CHECK(reply.status == 200 && sf3_slice_is(reply.body, removed ? "{\"deletedDocumentCount\":1}" : "{\"deletedDocumentCount\":0}"));
      CHECK(fsc_req(&srv->services, arena, now, "GET", doc, "", "owner", NULL, &rb) ==
            (expired && (same || attempt) ? 404 : 200));
      CHECK(fsc_req(&srv->services, arena, now, "GET", FSC_DOCS "/logs/keep", "", "owner", NULL, &rb) == 200);
      req.path_raw = femu_slice_from_cstr("/v1/sessions/default/firestore/ttl:sweep");
    }
    if (expired && !same) {
      const char *other_doc = "/v1/projects/demo-other/databases/(default)/documents/logs/b";
      CHECK(femu_fs_admin_http1(&srv->services, femu_slice_from_cstr("PATCH"),
                                femu_slice_from_cstr("/v1/projects/demo-other/databases/(default)/collectionGroups/logs/fields/meta.end"),
                                femu_slice_from_cstr(""), femu_slice_from_cstr(cfg), femu_slice_from_cstr("Bearer owner"),
                                now, arena, &status, &rb, &mutated));
      CHECK(status == 200 && mutated);
      CHECK(fsc_req(&srv->services, arena, now, "PATCH", other_doc, "", "owner", body, &rb) == 200);
      femu_server_route_reply_t reply = {0};
      CHECK(femu_control_sessions_route(srv, &req, true, now, &reply));
      CHECK(sf3_slice_is(reply.body, "{\"deletedDocumentCount\":0}"));
      req.path_raw = femu_slice_from_cstr("/v1/sessions/demo-other/firestore/ttl:sweep");
      CHECK(femu_control_sessions_route(srv, &req, true, now, &reply));
      CHECK(sf3_slice_is(reply.body, "{\"deletedDocumentCount\":1}"));
      CHECK(fsc_req(&srv->services, arena, now, "GET", other_doc, "", "owner", NULL, &rb) == 404);
    }
    femu_services_destroy(&srv->services);
    femu_sessions_destroy(srv->sessions);
    femu_btree_destroy(&store);
    femu_arena_destroy(arena);
    free(srv);
    ++tested;
  }
  CHECK(!ferror(rows) && tested >= 11);
  fclose(rows);

  /* A single clock jump crosses two full delete batches and one partial batch. */
  femu_server_config_t cfg = {.project_id = "p1", .pinned_clock = true,
                              .clock_start = femu_i128_from_sec_nanos(1704067201, 0)};
  femu_server_t *srv = calloc(1, sizeof(*srv));
  CHECK(srv && femu_server_init(srv, &cfg));
  CHECK(femu_server_step(srv, 0) && srv->ttl_sweep_initialized);
  femu_arena_t *arena = &srv->scratch_arena;
  femu_slice_t rb;
  uint16_t status;
  bool mutated;
  CHECK(femu_fs_admin_http1(&srv->services, femu_slice_from_cstr("PATCH"),
                            femu_slice_from_cstr(SF2_DBS "/(default)/collectionGroups/logs/fields/end"),
                            femu_slice_from_cstr("updateMask=ttlConfig"), femu_slice_from_cstr("{\"ttlConfig\":{}}"),
                            femu_slice_from_cstr("Bearer owner"), cfg.clock_start, arena, &status, &rb, &mutated));
  CHECK(status == 200 && mutated);
  const char *expired = "{\"fields\":{\"end\":{\"timestampValue\":\"2024-01-01T01:00:00Z\"}}}";
  for (unsigned i = 0; i < 2500; ++i) {
    char path[128];
    snprintf(path, sizeof(path), FSC_DOCS "/logs/%04u", i);
    femu_arena_reset_state(arena);
    CHECK(fsc_req(&srv->services, arena, cfg.clock_start, "PATCH", path, "", "owner", expired, &rb) == 200);
  }
  CHECK(femu_vclock_advance(&srv->clock, femu_i128_from_sec_nanos(86400, 0), femu_i128_zero()) == FEMU_CLOCK_OK);
  CHECK(femu_server_step(srv, 0));
  femu_i128_t after = femu_i128_from_sec_nanos(1704153601, 0);
  CHECK(femu_i128_cmp(srv->next_ttl_sweep_ns, after) > 0);
  size_t remaining;
  CHECK(femu_fs_admin_ttl_sweep(&srv->services, femu_slice_from_cstr("p1"), after, &remaining) && remaining == 0);
  femu_server_destroy(srv);
  free(srv);
}

static FEMU_TEST_NOINLINE void test_strict_firestore_3_grpc_admin(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  uint8_t req[1024], db[256];
  const char *msg = NULL;
  femu_slice_t out, rb;
  char text[512];
  /* CreateDatabase (`1: parent, 2: database { 9: location_id, 10: type }, 3: database_id`). */
  size_t dn = fsc_pb_str(db, 0U, 9U, "us-central1");
  dn += m5_pb_varint_field(db + dn, 10U, 1U);
  size_t n = fsc_pb_str(req, 0U, 1U, "projects/p1");
  n = fsc_pb_bytes(req, n, 2U, db, dn);
  n = fsc_pb_str(req, n, 3U, "grpc-a");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "CreateDatabase", "owner", req, n, &msg, &out) == 0U);
  /* `Operation { 1: name, 2: metadata Any, 3: done, 5: response Any { Database } }` */
  CHECK(sf3_starts((const char *)sf3_pb_get(out, 1U).ptr, "projects/p1/databases/grpc-a/operations/"));
  CHECK(sf3_slice_is(sf3_pb_get(sf3_pb_get(out, 2U), 1U),
                     "type.googleapis.com/google.firestore.admin.v1.CreateDatabaseMetadata"));
  femu_slice_t any = sf3_pb_get(out, 5U);
  CHECK(sf3_slice_is(sf3_pb_get(any, 1U), "type.googleapis.com/google.firestore.admin.v1.Database"));
  femu_slice_t created = sf3_pb_get(any, 2U);
  CHECK(sf3_slice_is(sf3_pb_get(created, 1U), "projects/p1/databases/grpc-a"));
  CHECK(sf3_slice_is(sf3_pb_get(created, 9U), "us-central1"));
  CHECK(sf3_find(out, "\x18\x01") != SIZE_MAX); /* done */
  /* The REST core sees the same database. */
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/grpc-a", NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "\"type\":\"FIRESTORE_NATIVE\"") && fsc_has(rb, "\"locationId\":\"us-central1\""));
  /* GetDatabase: the timestamps, enums and the etag as protobuf. */
  n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/grpc-a");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, &out) == 0U);
  CHECK(sf3_slice_is(sf3_pb_get(out, 1U), "projects/p1/databases/grpc-a"));
  CHECK(sf3_pb_get(out, 5U).ptr != NULL);                     /* create_time */
  CHECK(sf2_json_str(rb, NULL, "etag", &c.arena, text, sizeof(text)) && sf3_slice_is(sf3_pb_get(out, 99U), text));
  CHECK(sf3_find(out, "\x50\x01") != SIZE_MAX);               /* 10: type FIRESTORE_NATIVE */
  CHECK(sf3_find(out, "\x78\x02") != SIZE_MAX);               /* 15: concurrency_mode PESSIMISTIC */
  /* All seven UserCreds methods validate their own resource and ask REST about the collection. */
  static const struct {
    const char *rpc;
    bool parent;
  } credentials[] = {{"CreateUserCreds", true}, {"GetUserCreds", false}, {"ListUserCreds", true},
                     {"EnableUserCreds", false}, {"DisableUserCreds", false}, {"ResetUserPassword", false},
                     {"DeleteUserCreds", false}};
  for (size_t i = 0U; i < sizeof(credentials) / sizeof(credentials[0]); i++) {
    const char *rpc = credentials[i].rpc;
    const char *parent = "projects/p1/databases/grpc-a";
    const char *name = "projects/p1/databases/grpc-a/userCreds/alice";
    n = fsc_pb_str(req, 0U, 1U, credentials[i].parent ? parent : name);
    CHECK(sf3_rest_is(SF3_ADMIN, rpc, req, n, 0U, "GET", "/v1/projects/p1/databases/grpc-a/userCreds", "", ""));
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, rpc, "owner", req, n, &msg, NULL) == 9U);
    CHECK(msg != NULL && strcmp(msg, "This operation requires an Enterprise database.") == 0);
    n = fsc_pb_str(req, 0U, 1U, credentials[i].parent ? "projects/p1/databases/grpc-z"
                                                    : "projects/p1/databases/grpc-z/userCreds/alice");
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, rpc, "owner", req, n, &msg, NULL) == 5U);
    n = fsc_pb_str(req, 0U, 1U, credentials[i].parent ? name : parent);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, rpc, "owner", req, n, &msg, NULL) == 3U);
    CHECK(msg != NULL && strstr(msg, credentials[i].parent ? "not a valid database name" : "not a valid user credentials name"));
  }
  /* The REST refusals, with their codes and texts. */
  n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/grpc-z");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, NULL) == 5U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/grpc-z", NULL, "owner", NULL, &rb) == 404U);
  CHECK(sf3_rest_message(&c, rb, text, sizeof(text)) && msg != NULL && strcmp(msg, text) == 0);
  n = fsc_pb_str(req, 0U, 1U, "projects/p1");
  n = fsc_pb_bytes(req, n, 2U, db, dn);
  n = fsc_pb_str(req, n, 3U, "Bad_Id");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "CreateDatabase", "owner", req, n, &msg, NULL) == 3U);
  CHECK(msg != NULL && strcmp(msg, "database_id should be 4-63 characters, and valid characters are /[a-z][0-9]-/") == 0);
  /* Without the owner's credentials: REST's refusal. */
  n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/grpc-a");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", NULL, req, n, &msg, NULL) == 7U);
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", sf_user(&c, "alice"), req, n, &msg, NULL) == 7U);
  /* A name of another kind never reaches another route. */
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetIndex", "owner", req, n, &msg, NULL) == 3U);
  CHECK(msg != NULL && strcmp(msg, "\"projects/p1/databases/grpc-a\" is not a valid index name.") == 0);
  CHECK(sf3_admin_grpc(&c, SF3_LRO, "GetOperation", "owner", req, n, &msg, NULL) == 3U);
  static const char *const k_bad_names[] = {"", "projects/p1/databases/", "projects//databases/x", "projects/p1/dbs/x",
                                            "projects/p1/databases/x/y", "projects/p1/databases/a\x01" "b",
                                            "projects/p1/databases/a\x7f" "b", "projects/p1/databases/a\xc2\x85" "b"};
  for (size_t i = 0U; i < sizeof(k_bad_names) / sizeof(k_bad_names[0]); i++) {
    n = fsc_pb_str(req, 0U, 1U, k_bad_names[i]);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, NULL) == 3U);
    CHECK(sf3_starts(msg, "\"") && strstr(msg, " is not a valid database name.") != NULL);
  }
  n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/\xff");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, NULL) == 13U);
  CHECK(msg && strcmp(msg, "failed to decode Protobuf message: GetDatabaseRequest.name: invalid string value: data is not UTF-8 encoded") == 0);
  /* An id with a route's characters is passed encoded (`routing_safe`): it names no other route. */
  static const char *const k_routing[] = {"projects/p1/databases/grpc-a:exportDocuments", "projects/p1/databases/a?b=c",
                                          "projects/p1/databases/a#b", "projects/p1/databases/a%2Fb",
                                          "projects/p1/databases/a\\b", "projects/p1/databases/a b"};
  for (size_t i = 0U; i < sizeof(k_routing) / sizeof(k_routing[0]); i++) {
    n = fsc_pb_str(req, 0U, 1U, k_routing[i]);
    uint32_t st = sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, NULL);
    CHECK(st == 3U || st == 5U);
  }
  /* A NUL byte in a name is a control character. */
  {
    static const char k_nul[] = "projects/p1/databases/a\0b";
    n = fsc_pb_bytes(req, 0U, 1U, k_nul, sizeof(k_nul) - 1U);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, NULL) == 3U);
  }
  /* An oversized id: REST's own check answers it. */
  {
    char longname[1200];
    int ln = snprintf(longname, sizeof(longname), "projects/p1/databases/");
    memset(longname + ln, 'a', 900U);
    longname[ln + 900] = '\0';
    static uint8_t big[1300];
    size_t bn = 0U;
    big[bn++] = 0x0aU;
    size_t len = strlen(longname);
    big[bn++] = (uint8_t)(0x80U | (len & 0x7FU));
    big[bn++] = (uint8_t)(len >> 7);
    memcpy(big + bn, longname, len);
    bn += len;
    uint32_t st = sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", big, bn, &msg, NULL);
    CHECK(st == 3U || st == 5U);
  }
  /* Malformed protobuf, and a name of the wrong wire type. */
  {
    static const uint8_t k_trunc[] = {0x0aU, 0x10U, 'p'};
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", k_trunc, sizeof(k_trunc), &msg, NULL) == 13U);
    CHECK(msg && strcmp(msg, "failed to decode Protobuf message: GetDatabaseRequest.name: buffer underflow") == 0);
    static const uint8_t k_varint_name[] = {0x08U, 0x01U};
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", k_varint_name, sizeof(k_varint_name), &msg, NULL) == 13U);
    CHECK(msg && strcmp(msg, "failed to decode Protobuf message: GetDatabaseRequest.name: invalid wire type: Varint (expected LengthDelimited)") == 0);
  }
  /* The managed infrastructure and WaitOperation are not served; another service is not this route's. */
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetBackup", "owner", req, 0U, &msg, NULL) == 12U);
  CHECK(sf3_admin_grpc(&c, SF3_LRO, "WaitOperation", "owner", req, 0U, &msg, NULL) == 12U);
  {
    uint32_t st = 99U;
    uint8_t *framed = NULL;
    size_t flen = 0U;
    CHECK(!femu_fs_admin_grpc(&c.svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/GetDocument"),
                              femu_slice_from_cstr(""), femu_slice_from_bytes(req, 0U), c.now, &c.arena, &st, &msg,
                              &framed, &flen, NULL));
    CHECK(!femu_fs_admin_grpc(&c.svc, femu_slice_from_cstr("GetDatabase"), femu_slice_from_cstr(""),
                              femu_slice_from_bytes(req, 0U), c.now, &c.arena, &st, &msg, &framed, &flen, NULL));
    CHECK(st == 99U && framed == NULL);
  }
  /* ListDatabases: (default) and grpc-a. */
  n = fsc_pb_str(req, 0U, 1U, "projects/p1");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "ListDatabases", "owner", req, n, &msg, &out) == 0U);
  CHECK(sf3_find(out, "projects/p1/databases/(default)") != SIZE_MAX && sf3_find(out, "projects/p1/databases/grpc-a") != SIZE_MAX);
  /* UpdateDatabase (`1: database, 2: update_mask { 1: paths }`): the mask's paths camel-cased. */
  {
    uint8_t dbu[128], mask[64];
    size_t un = fsc_pb_str(dbu, 0U, 1U, "projects/p1/databases/grpc-a");
    un += m5_pb_varint_field(dbu + un, 22U, 2U); /* DELETE_PROTECTION_ENABLED */
    size_t mn = fsc_pb_str(mask, 0U, 1U, "delete_protection_state");
    n = fsc_pb_bytes(req, 0U, 1U, dbu, un);
    n = fsc_pb_bytes(req, n, 2U, mask, mn);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "UpdateDatabase", "owner", req, n, &msg, &out) == 0U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/grpc-a", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\""));
  }
  /* CreateIndex, then GetIndex, ListIndexes and the operations. */
  {
    uint8_t index[256], f1[64], f2[64];
    size_t a = fsc_pb_str(f1, 0U, 1U, "a");
    a += m5_pb_varint_field(f1 + a, 2U, 1U);
    size_t b = fsc_pb_str(f2, 0U, 1U, "b");
    b += m5_pb_varint_field(f2 + b, 2U, 2U);
    size_t in = m5_pb_varint_field(index, 2U, 1U); /* COLLECTION */
    in = fsc_pb_bytes(index, in, 3U, f1, a);
    in = fsc_pb_bytes(index, in, 3U, f2, b);
    n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/grpc-a/collectionGroups/items");
    n = fsc_pb_bytes(req, n, 2U, index, in);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "CreateIndex", "owner", req, n, &msg, &out) == 0U);
    femu_slice_t meta = sf3_pb_get(sf3_pb_get(out, 2U), 2U); /* IndexOperationMetadata */
    femu_slice_t index_name = sf3_pb_get(meta, 3U);
    CHECK(sf3_starts((const char *)index_name.ptr, "projects/p1/databases/grpc-a/collectionGroups/items/indexes/"));
    char iname[256];
    snprintf(iname, sizeof(iname), "%.*s", (int)index_name.len, (const char *)index_name.ptr);
    n = fsc_pb_str(req, 0U, 1U, iname);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetIndex", "owner", req, n, &msg, &out) == 0U);
    CHECK(sf3_slice_is(sf3_pb_get(out, 1U), iname));
    femu_slice_t first = sf3_pb_get(out, 3U);
    CHECK(sf3_slice_is(sf3_pb_get(first, 1U), "a") && sf3_find(first, "\x10\x01") != SIZE_MAX);
    n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/grpc-a/collectionGroups/items");
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "ListIndexes", "owner", req, n, &msg, &out) == 0U);
    CHECK(sf3_slice_is(sf3_pb_get(sf3_pb_get(out, 1U), 1U), iname));
    n = fsc_pb_str(req, 0U, 4U, "projects/p1/databases/grpc-a");
    CHECK(sf3_admin_grpc(&c, SF3_LRO, "ListOperations", "owner", req, n, &msg, &out) == 0U);
    /* The index's operation, with its metadata packed (`state` 4: INITIALIZING). */
    femu_slice_t op = sf3_pb_get(out, 1U);
    CHECK(sf3_starts((const char *)op.ptr, "\x0a"));
    CHECK(sf3_slice_is(sf3_pb_get(sf3_pb_get(op, 2U), 1U),
                       "type.googleapis.com/google.firestore.admin.v1.IndexOperationMetadata"));
    CHECK(sf3_slice_is(sf3_pb_get(sf3_pb_get(sf3_pb_get(op, 2U), 2U), 3U), iname));
    CHECK(sf3_find(sf3_pb_get(sf3_pb_get(op, 2U), 2U), "\x20\x01") != SIZE_MAX);
    n = fsc_pb_str(req, 0U, 1U, iname);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "DeleteIndex", "owner", req, n, &msg, &out) == 0U && out.len == 0U);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetIndex", "owner", req, n, &msg, NULL) == 5U);
  }
  {
#define TTL_GROUPS SF2_DBS "/grpc-a/collectionGroups/"
    const char *filters[] = {"filter=indexConfig.usesAncestorConfig=false", "filter=indexConfig.usesAncestorConfig=false%20OR%20ttlConfig:*",
                             "filter=ttlConfig:*%20OR%20indexConfig.usesAncestorConfig=false", "filter=indexConfig.usesAncestorConfig:false%20OR%20ttlConfig:*"};
    for (size_t k = 0; k < 4; ++k) {
      CHECK(sf2_admin(&c, "GET", TTL_GROUPS "-/fields", filters[k], "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, "/collectionGroups/__default__/fields/*"));
    }
    const char *group = "projects/p1/databases/grpc-a/collectionGroups/logs";
    const char *field = "projects/p1/databases/grpc-a/collectionGroups/logs/fields/end";
    size_t fn = fsc_pb_str(db, 0U, 1U, field);
    n = fsc_pb_bytes(req, 0U, 1U, db, fsc_pb_bytes(db, fn, 3U, req, 0U));
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "UpdateField", "owner", req, n, &msg, &out) == 0U);
    CHECK(sf3_find(out, "FieldOperationMetadata") != SIZE_MAX);
    const uint8_t fractional[] = {0x1a, 4, 8, 60, 16, 1};
    n = fsc_pb_bytes(req, 0U, 1U, db, fsc_pb_bytes(db, fn, 3U, fractional, sizeof(fractional)));
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "UpdateField", "owner", req, n, &msg, &out) == 3U);
    const uint8_t ttl[] = {0x1a, 2, 8, 60};
    fn = fsc_pb_bytes(db, fn, 3U, ttl, sizeof(ttl));
    n = fsc_pb_bytes(req, 0U, 1U, db, fn);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "UpdateField", "owner", req, n, &msg, &out) == 0U);
    CHECK(sf3_find(out, "FieldOperationMetadata") != SIZE_MAX);
    CHECK(sf3_slice_is(sf3_pb_get(sf3_pb_get(sf3_pb_get(out, 2U), 2U), 3U), field));
    n = fsc_pb_str(req, 0U, 1U, field);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetField", "owner", req, n, &msg, &out) == 0U);
    CHECK(sf3_pb_get(out, 3U).len && sf3_pb_get(out, 2U).len);
    femu_slice_t duration = sf3_pb_get(sf3_pb_get(out, 3U), 3U);
    CHECK(duration.len == 2 && duration.ptr[0] == 8 && duration.ptr[1] == 60);
    n = fsc_pb_str(req, 0U, 1U, group);
    n = fsc_pb_str(req, n, 2U, "ttlConfig:*");
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "ListFields", "owner", req, n, &msg, &out) == 0U);
    CHECK(sf3_slice_is(sf3_pb_get(sf3_pb_get(out, 1U), 1U), field));
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "logs/fields/end", "updateMask=ttlConfig&updateMask=indexConfig", "owner", "{}", &rb) == 400U);
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "logs/fields", "filter=ttlConfig:*&filter=ttlConfig:*", "owner", NULL, &rb) == 400U);
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "logs/fields/other", NULL, "owner", "{\"ttlConfig\":{}}", &rb) == 429U);
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "logs/fields/end", NULL, "owner", "{\"indexConfig\":{}}", &rb) == 200U);
    CHECK(fsc_has(rb, "indexConfigDeltas") && fsc_has(rb, "REMOVE"));
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "logs/fields", "filter=indexConfig.usesAncestorConfig:false", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, field) && fsc_has(rb, "ttlConfig") && fsc_has(rb, "ACTIVE") && !fsc_has(rb, "usesAncestorConfig"));
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "logs/fields/alpha", "updateMask=indexConfig", "owner",
                    "{\"indexConfig\":{\"indexes\":[{\"queryScope\":\"COLLECTION_GROUP\",\"fields\":[{\"order\":\"ASCENDING\"}]}]}}", &rb) == 200U);
    CHECK(fsc_has(rb, "\"changeType\":\"ADD\""));
    for (size_t k = 0; k < 4; ++k) {
      CHECK(sf2_admin(&c, "GET", TTL_GROUPS "-/fields", filters[k], "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, field) && fsc_has(rb, "/logs/fields/alpha"));
    }
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "logs/fields", "filter=ttlConfig:*%20OR%20indexConfig.usesAncestorConfig:false&pageSize=2", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, field) && fsc_has(rb, "/logs/fields/alpha") && !fsc_has(rb, "nextPageToken"));
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "-/fields", "filter=ttlConfig:*%20OR%20unknown", "owner", NULL, &rb) == 400U);
    char token[32], page[192];
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "logs/fields", "filter=indexConfig.usesAncestorConfig:false&pageSize=1", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "/fields/alpha") && !fsc_has(rb, "/fields/end") && fsc_has(rb, "CREATING"));
    CHECK(sf2_json_str(rb, NULL, "nextPageToken", &c.arena, token, sizeof(token)) && strlen(token) == 20);
    snprintf(page, sizeof(page), "filter=indexConfig.usesAncestorConfig:false&pageToken=%s", token);
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "logs/fields", page, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "/fields/end") && !fsc_has(rb, "/fields/alpha") && !fsc_has(rb, "nextPageToken"));
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "other/fields", page, "owner", NULL, &rb) == 400U);
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "logs/fields/end", "updateMask=indexConfig", "owner", "{}", &rb) == 200U);
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "logs/fields/end", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "usesAncestorConfig") && fsc_has(rb, "ASCENDING"));
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "-/fields", filters[1], "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, field) && fsc_has(rb, "/logs/fields/alpha"));
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "-/fields", filters[0], "owner", NULL, &rb) == 200U);
    CHECK(!fsc_has(rb, field) && fsc_has(rb, "/logs/fields/alpha"));
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "users/fields/a", "updateMask=indexConfig", "owner",
                    "{\"indexConfig\":{\"indexes\":[]}}", &rb) == 200U);
    const char *expected[] = {"/__default__/fields/*", "/logs/fields/alpha", "/logs/fields/end", "/users/fields/a"};
    snprintf(page, sizeof(page), "%s&pageSize=1", filters[1]);
    for (size_t k = 0; k < 4; ++k) {
      CHECK(sf2_admin(&c, "GET", TTL_GROUPS "-/fields", page, "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, expected[k]));
      if (k == 3) CHECK(!fsc_has(rb, "nextPageToken"));
      else {
        CHECK(sf2_json_str(rb, NULL, "nextPageToken", &c.arena, token, sizeof(token)));
        snprintf(page, sizeof(page), "%s&pageSize=1&pageToken=%s", filters[1], token);
      }
    }
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "logs/fields/end", NULL, "owner", "{\"ttlConfig\":{\"expirationOffset\":\"1.5s\"}}", &rb) == 400U);
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "logs/fields/end", NULL, "owner", "{\"ttlConfig\":{\"expirationOffset\":\"2s\"}}", &rb) == 200U);
    char operation[320];
    CHECK(sf2_json_str(rb, NULL, "name", &c.arena, operation, sizeof(operation)));
    snprintf(text, sizeof(text), "/v1/%s", operation);
    c.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 2, 0);
    CHECK(sf2_admin(&c, "GET", text, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "SUCCESSFUL") && fsc_has(rb, "ACTIVE") && fsc_has(rb, "\"expirationOffset\":\"2s\""));
    CHECK(sf2_admin(&c, "GET", TTL_GROUPS "logs/fields/alpha", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "COLLECTION_GROUP") && fsc_has(rb, "READY") && !fsc_has(rb, "CREATING"));
    for (unsigned i = 1; i <= 64; ++i) {
      snprintf(text, sizeof(text), TTL_GROUPS "g%u/fields/end", i);
      CHECK(sf2_admin(&c, "PATCH", text, NULL, "owner", "{\"ttlConfig\":{}}", &rb) == (i == 64 ? 429U : 200U));
    }
    CHECK(sf2_admin(&c, "PATCH", TTL_GROUPS "logs/fields/end", "updateMask=ttlConfig", "owner", "{}", &rb) == 200U);
    CHECK(sf2_admin(&c, "PATCH", text, NULL, "owner", "{\"ttlConfig\":{}}", &rb) == 200U);
#undef TTL_GROUPS
  }
  /* DeleteDatabase, refused while protected, then served. */
  n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/grpc-a");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "DeleteDatabase", "owner", req, n, &msg, NULL) == 9U);
  CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/grpc-a", "updateMask=deleteProtectionState", "owner",
                  "{\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\"}", &rb) == 200U);
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "DeleteDatabase", "owner", req, n, &msg, &out) == 0U);
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, NULL) == 5U);
  sf_close(&c);
}

static FEMU_TEST_NOINLINE void test_firestore_value_clock_and_query_reasons(void) {
  /* Exhaust the PICT factors (profile, mode, end action) across growth and hint collisions. */
  for (int strict = 0; strict <= 1; ++strict) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t body;
    char tokens[300][128];
    for (unsigned round = 0; round < 4; round++) {
      for (unsigned i = 0; i < 300; i++) {
        CHECK(sf3_post(&c, "beginTransaction", i % 2 ? "{\"options\":{\"readOnly\":{}}}" : "{}", &body) == 200U);
        CHECK(fsc_json_str(body, "transaction", tokens[i], sizeof(tokens[i])));
        femu_arena_reset_state(&c.arena);
      }
      CHECK(c.svc.active_rw_count == 150U);
      for (unsigned step = 0; step < 300; step++) {
        unsigned i = step * 97 % 300;
        unsigned action = (i / 2 + round) % 4;
        char req[192];
        snprintf(req, sizeof(req), "{\"transaction\":\"%s\"}", tokens[i]);
        if (action == 0) {
          CHECK(sf3_post(&c, "rollback", req, &body) == 200U);
          CHECK(sf3_post(&c, "rollback", req, &body) == 200U);
        } else if (action == 1) {
          CHECK(sf3_post(&c, "commit", req, &body) == 200U);
        } else if (action == 2) {
          femu_services_cancel_rest_tx(&c.svc, c.svc.next_tx_id - 300 + i);
        }
        femu_arena_reset_state(&c.arena);
        size_t count = 0;
        for (size_t j = 0; j < c.svc.tx_capacity; j++) {
          if (c.svc.txs[j].state != FEMU_TX_SLOT_ACTIVE_RW) continue;
          size_t pos = c.svc.txs[j].active_rw_pos;
          CHECK(pos < c.svc.active_rw_count && c.svc.active_rw[pos] == j);
          count++;
        }
        CHECK(count == c.svc.active_rw_count);
      }
      c.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1000 + 300 * round, 0U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/tx/expire", "", "owner", "{}", &body) == 200U);
      CHECK(c.svc.active_rw_count == 0);
    }
    sf_close(&c);
  }
  for (int strict = 0; strict <= 1; ++strict) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t body;
    CHECK(c.svc.max_active_tx == 4096U);
    CHECK(c.svc.txs == NULL && c.svc.tx_capacity == 0U);
    if (strict) c.svc.max_active_tx = 257U;
    for (size_t i = 0U; i < c.svc.max_active_tx; ++i) {
      CHECK(sf3_post(&c, "beginTransaction", "{}", &body) == 200U);
      CHECK(fsc_has(body, "\"transaction\""));
      femu_arena_reset_state(&c.arena);
    }
    CHECK(c.svc.tx_capacity == c.svc.max_active_tx);
    CHECK(c.svc.txs[0].state == FEMU_TX_SLOT_ACTIVE_RW);
    CHECK(c.svc.txs[256].tx_id != c.svc.txs[0].tx_id);
    CHECK(sf3_post(&c, "beginTransaction", "{}", &body) == 400U);
    CHECK(fsc_has(body, "FAILED_PRECONDITION"));
    CHECK(fsc_has(body, "too many active transactions"));
    uint8_t begin[64];
    size_t begin_size = fsc_pb_str(begin, 0U, 1U, "projects/p1/databases/(default)");
    const char *reason = NULL;
    CHECK(sf3_grpc(&c, "BeginTransaction", begin, begin_size, &reason, NULL) == 9U);
    CHECK(reason && !strcmp(reason, "too many active transactions"));
    sf_close(&c);
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    const char *path = SF3_DBS "/(default)/documents/qn/d";
    const char *doc = "{\"fields\":{\"v\":{\"integerValue\":null,\"stringValue\":\"x\"}}}";
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", doc, &body) == 200U);
    femu_slice_t first = body;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", doc, &body) == 200U);
    CHECK(femu_slice_eq(first, body));
    CHECK(sf3_run_query(&c, "{\"from\":[{\"collectionId\":\"qn\"}]}", &body) == 200U);
    CHECK(fsc_has(body, "\"readTime\":\"2026-08-29T12:01:00.000001Z\""));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner",
                  "{\"fields\":{\"v\":{\"stringValue\":1}}}", &body) == 400U);
    char message[128];
    CHECK(sf3_error_message(body, message, sizeof(message)) && !strcmp(message, "stringValue must be a string"));
    /* A null leaves out a member that Value has. A wrong name is refused with a null too. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner",
                  "{\"fields\":{\"v\":{\"stringValue\":\"x\",\"fooValue\":null}}}", &body) == 400U);
    CHECK(fsc_has(body, "a value must have exactly one *Value key"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", SF3_DBS "/(default)/documents/qn/missing", "", "owner", "", &body) == 200U);
    CHECK(sf3_run_query(&c, "{\"from\":[{\"collectionId\":\"qn\"}]}", &body) == 200U);
    CHECK(fsc_has(body, "\"readTime\":\"2026-08-29T12:01:00.000002Z\""));
    CHECK(sf3_post(&c, "commit", "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/qn/d\"},"
                   "\"updateTransforms\":[{\"fieldPath\":\"n\",\"appendMissingElements\":{\"values\":["
                   "{\"nullValue\":null},{\"bogus\":1}]}}]}]}", &body) == 400U);
    CHECK(fsc_has(body, "writes[0].update_transforms[0].append_missing_elements.values[1]"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", SF3_DBS "/missing-db/documents:runQuery", "", "owner",
                  "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"a/b\"}]}}", &body) == 400U);
    char token[256], commit[512];
    CHECK(sf3_post(&c, "beginTransaction", "{}", &body) == 200U);
    CHECK(fsc_json_str(body, "transaction", token, sizeof(token)));
    snprintf(commit, sizeof(commit), "{\"transaction\":\"%s\",\"writes\":[{\"delete\":\"" FSC_NAME "/qn/missing\"}]}", token);
    CHECK(sf3_post(&c, "commit", commit, &body) == 200U);
    CHECK(sf3_post(&c, "commit", commit, &body) == 409U);
    uint8_t from[64], request[256];
    size_t count = sf3_pb_query(from, NULL, 0U, NULL);
    memcpy(from + count, from, count);
    const char *why = NULL;
    CHECK(sf3_grpc(&c, "RunQuery", request, sf3_pb_run_query(request, from, 2U * count, -1), &why, NULL) == 3U);
    CHECK(why && !strcmp(why, "StructuredQuery.from cannot have more than one collection selector."));
    static const struct {
      const char *name;
      const char *error;
    } vectors[] = {
        {"empty", "Cannot have a zero length vector."},
        {"nan", "findNearest query vector must contain between 1 and 2048 finite dimensions"},
        {"reserved", "The distanceResultField.property.name \"__name__\" is reserved."},
        {"measure", "Unknown Distance Measure."},
        {"zero", "Unknown Distance Measure."},
        {"dot", "FindNearest.limit must be a positive integer of no more than 1000"},
        {"badName", "The distanceResultField.property.name \"__bad__\" is reserved."},
        {"limit", "FindNearest.limit must be a positive integer of no more than 1000"},
        {"scalar", "Query Value must be of type vector."},
        {"nul", "The distanceResultField.property.name cannot contain a NUL character."},
    };
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
      const char *name = vectors[i].name;
      double dim = !strcmp(name, "nan") ? NAN : 1.0;
      uint8_t value[384], nearest[448], ref[16], limit[8], sq[512], req[768], agg[600];
      size_t vn = !strcmp(name, "scalar") ? m5_pb_val_f64(value, dim)
                                         : m5_pb_val_vector(value, &dim, strcmp(name, "empty") != 0);
      size_t fn = fsc_pb_bytes(nearest, 0U, 1U, ref, fsc_pb_str(ref, 0U, 2U, "v"));
      fn = fsc_pb_bytes(nearest, fn, 2U, value, vn);
      unsigned measure = !strcmp(name, "measure") ? 4U : !strcmp(name, "dot") ? 3U : !strcmp(name, "zero") ? 0U : 1U;
      fn += m5_pb_varint_field(nearest + fn, 3U, measure);
      if (strcmp(name, "limit") && strcmp(name, "dot"))
        fn = fsc_pb_bytes(nearest, fn, 4U, limit, m5_pb_varint_field(limit, 1U, measure == 0U ? 0U : 1U));
      if (!strcmp(name, "badName")) fn = fsc_pb_str(nearest, fn, 5U, "__bad__");
      if (!strcmp(name, "reserved")) fn = fsc_pb_str(nearest, fn, 5U, "__name__");
      if (!strcmp(name, "nul")) fn = fsc_pb_bytes(nearest, fn, 5U, "a\0b", 3U);
      size_t n = fsc_pb_bytes(sq, sf3_pb_query(sq, NULL, 0, NULL), 9U, nearest, fn);
      const char *reason = NULL;
      CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, n, -1), &reason, NULL) == 3U);
      CHECK(reason && !strcmp(reason, vectors[i].error));
      size_t an = fsc_pb_bytes(agg, 0U, 1U, sq, n);
      an = fsc_pb_bytes(agg, an, 3U, "\x0a\x00", 2U);
      CHECK(sf3_grpc(&c, "RunAggregationQuery", req, sf3_pb_run_query(req, agg, an, -1), &reason, NULL) == 3U);
      CHECK(reason && !strcmp(reason, vectors[i].error));
    }
    sf_close(&c);
  }
}

#define SF3_VECTOR(x) "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[" x "]}}}}}"
static FEMU_TEST_NOINLINE void test_firestore_refusals_stay_with_their_request(void) {
  for (int strict = 0; strict <= 1; ++strict) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t body;
    /* The second write of the batch has a refusal of its own, whose text is not the vector's. */
    const char *batch = "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/qn/a\",\"fields\":{\"v\":" SF3_VECTOR("{\"doubleValue\":\"NaN\"}") "}}},"
                        "{\"update\":{\"name\":\"" FSC_NAME "/qn/b\",\"fields\":{\"big\":{\"stringValue\":\"%s\"}}}}]}";
    size_t size = 1100000U;
    char *big = (char *)malloc(size + 1U), *request = (char *)malloc(size + 1024U);
    CHECK(big != NULL && request != NULL);
    memset(big, 'x', size);
    big[size] = 0;
    snprintf(request, size + 1024U, batch, big);
    CHECK(sf3_post(&c, "batchWrite", request, &body) == 200U);
    const char *text = "Vector cannot contain NaN values.";
    CHECK(fsc_has(body, text));
    size_t seen = 0U;
    for (size_t i = 0U; i + strlen(text) <= body.len; i++) seen += !memcmp(body.ptr + i, text, strlen(text));
    CHECK(seen == 1U);
    free(big);
    free(request);

    /* A valid member in the other spelling is not the one that is named. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_DBS "/(default)/documents/qn/d", "", "owner",
                  "{\"fields\":{\"a\":{\"integer_value\":\"1\"},\"b\":{\"stringValue\":1}}}", &body) == 400U);
    CHECK(fsc_has(body, "stringValue must be a string"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_DBS "/(default)/documents/qn/d", "", "owner",
                  "{\"fields\":{\"a\":{\"integer_value\":\"1\"}}}", &body) == 200U);
    CHECK(fsc_has(body, "\"a\":{\"integerValue\":\"1\"}"));

    /* Only a pipeline literal may carry another tag: a stored map reserves the name, and says LONG for an integer only. */
    static const struct { const char *value, *text; } stored[] = {
      {"{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"x\"}}}}", "field name '__type__' is reserved."},
      {"{\"mapValue\":{\"fields\":{\"__type__\":{\"doubleValue\":1}}}}", "field name '__type__' is reserved."},
      {"{\"mapValue\":{\"fields\":{\"__type__\":{\"integer_value\":\"1\"}}}}", "Field __type__ must be a string; founds LONG."},
      {SF3_VECTOR(""), "Cannot have a zero length vector."},
      {"{\"booleanValue\":true},\"z\":{\"stringValue\":1}", "stringValue must be a string"},
    };
    for (size_t i = 0U; i < sizeof(stored) / sizeof(stored[0]); ++i) {
      char json[512];
      snprintf(json, sizeof(json), "{\"fields\":{\"a\":%s}}", stored[i].value);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_DBS "/(default)/documents/qn/d", "", "owner", json, &body) == 400U);
      if (!fsc_has(body, stored[i].text)) fprintf(stderr, "stored row %zu: %.*s\n", i, (int)body.len, (const char *)body.ptr);
      CHECK(fsc_has(body, stored[i].text));
    }
    for (size_t count = 2048U; count <= 2049U; ++count) {
      size_t capacity = count * 18U + 256U;
      char *json = (char *)malloc(capacity);
      CHECK(json != NULL);
      size_t at = (size_t)snprintf(json, capacity, "{\"fields\":{\"a\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[");
      for (size_t i = 0U; i < count; ++i) at += (size_t)snprintf(json + at, capacity - at, "%s{\"doubleValue\":1}", i ? "," : "");
      snprintf(json + at, capacity - at, "]}}}}}}}");
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF3_DBS "/(default)/documents/qn/wide", "", "owner", json, &body) == (count > 2048U ? 400U : 200U));
      if (count > 2048U) CHECK(fsc_has(body, "Vectors must be at most 2048 dimensions."));
      free(json);
    }

    CHECK(sf3_post(&c, "batchWrite", "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/qn/z\",\"fields\":{\"a\":{\"bytes_value\":\"YQ==\"},\"b\":{\"integerValue\":\"wrong\"}}}}]}", &body) == 400U);
    if (!fsc_has(body, "fields[1]")) fprintf(stderr, "batch: %.*s\n", (int)body.len, (const char *)body.ptr);
    CHECK(fsc_has(body, "fields[1]") && !fsc_has(body, "fields[0]"));

    /* A component that is no number is named in either spelling of the vector. */
    static const char *const spelled[] = {
      "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"double_value\":1},{\"stringValue\":\"x\"}]}}}}}",
      "{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"doubleValue\":1},{\"string_value\":\"x\"}]}}}}}"};
    for (int i = 0; i < 2; ++i) {
      char json[640];
      snprintf(json, sizeof(json), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}],\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},"
               "\"queryVector\":%s,\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1}}}", spelled[i]);
      CHECK(sf3_post(&c, "runQuery", json, &body) == 400U);
      if (!fsc_has(body, "invalid value: vector element is not a number")) fprintf(stderr, "spelled %d/%d: %.*s\n", strict, i, (int)body.len, (const char *)body.ptr);
      CHECK(fsc_has(body, "invalid value: vector element is not a number"));
    }

    /* RunQuery leaves a text in the request's arena. A Write stream that fails without one does not answer it. */
    uint8_t from[64], order[32], ref[8], pb[256], req[512];
    size_t sn = sf3_pb_query(from, NULL, 0U, NULL);
    size_t on = fsc_pb_bytes(order, 0U, 1U, ref, fsc_pb_str(ref, 0U, 2U, "n"));
    on += m5_pb_varint_field(order + on, 2U, 7U);
    sn = fsc_pb_bytes(from, sn, 4U, order, on);
    const char *msg = NULL;
    femu_arena_t own;
    CHECK(femu_arena_init(&own, 4096U));
    femu_arena_t shared = c.arena;
    c.arena = own;
    CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, from, sn, -1), &msg, NULL) == 3U);
    CHECK(msg != NULL && strstr(msg, "order direction 7") != NULL);
    femu_arena_destroy(&c.arena);
    c.arena = shared;
    femu_grpc_write_stream_t *ws = femu_services_write_stream_create(&c.svc);
    CHECK(ws != NULL);
    uint8_t doc[128], write[192], mask[8];
    size_t dn = fsc_pb_str(doc, 0U, 1U, FSC_NAME "/qn/w");
    size_t wn = fsc_pb_bytes(write, 0U, 1U, doc, dn);
    wn = fsc_pb_bytes(write, wn, 3U, mask, fsc_pb_str(mask, 0U, 1U, ""));
    for (int step = 0; step < 2; ++step) {
      size_t n = step ? fsc_pb_bytes(pb, 0U, 3U, write, wn) : fsc_pb_str(pb, 0U, 1U, "projects/p1/databases/(default)");
      uint32_t st = 99U;
      uint8_t *framed = NULL;
      size_t flen = 0U;
      bool mutated = false;
      CHECK(femu_services_write_stream_step(&c.svc, ws, femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, n),
                                            c.now, &c.arena, &st, &msg, &framed, &flen, &mutated));
      free(framed);
      CHECK(st == (step ? 3U : 0U));
    }
    CHECK(msg != NULL && strstr(msg, "order direction") == NULL);
    femu_services_write_stream_destroy(ws);

    static const struct { const char *rpc, *input, *text; } malformed[] = {
      {"BeginTransaction", FSC_NAME, "lacks \"/\" at index"},
      {"Commit", FSC_NAME, "lacks \"/\" at index"},
      {"BatchWrite", FSC_NAME, "lacks \"/\" at index"},
      {"Rollback", FSC_NAME, "lacks \"/\" at index"},
      {"CreateDocument", FSC_NAME, "identifier is empty"},
      {"DeleteDocument", FSC_NAME, "is not a document name"},
      {"ListCollectionIds", "projects/p1/databases/(default)", "invalid parent: projects/p1/databases/(default)"}
    };
    for (size_t j = 0; j < sizeof(malformed)/sizeof(*malformed); ++j) {
      uint8_t input[128];
      size_t size = fsc_pb_str(input, 0U, 1U, malformed[j].input);
      CHECK(sf3_grpc(&c, malformed[j].rpc, input, size, &msg, NULL) == 3U);
      CHECK(msg && strstr(msg, malformed[j].text));
    }
    for (int listen = 0; listen < 2; ++listen) {
      size_t n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
      femu_slice_t request = femu_slice_from_bytes(pb, n);
      femu_slice_t owner = femu_slice_from_cstr("Bearer owner");
      uint32_t st = 99U;
      uint8_t *framed = NULL;
      size_t flen = 0;
      if (listen) {
        femu_grpc_listen_stream_t *stream = femu_services_listen_stream_create(&c.svc);
        CHECK(stream && femu_services_listen_stream_step(&c.svc, stream, owner, request, c.now, &c.arena, &st, &msg, &framed, &flen));
        femu_services_listen_stream_destroy(stream);
      } else {
        bool mutated = false;
        femu_grpc_write_stream_t *stream = femu_services_write_stream_create(&c.svc);
        CHECK(stream && femu_services_write_stream_step(&c.svc, stream, owner, request, c.now, &c.arena, &st, &msg, &framed, &flen, &mutated));
        CHECK(!mutated);
        femu_services_write_stream_destroy(stream);
      }
      CHECK(st == 3U && msg && strstr(msg, FSC_NAME "/documents\" lacks \"/\" at index "));
      free(framed);
    }
    /* Listen refuses findNearest whatever it holds, but a clause that is cut off is a broken message. */
    for (int cut = 0; cut < 5; ++cut) {
      uint8_t sq[64], qt[128], tgt[160], lreq[256];
      size_t qn = sf3_pb_query(sq, NULL, 0U, NULL);
      if (cut == 2) qn = fsc_pb_bytes(sq, qn, 3U, "\x80", 1U); /* a filter whose only tag never ends */
      sq[qn++] = 0x4aU;
      sq[qn++] = cut == 1 ? 0x7fU : 0x00U;
      if (cut == 3) qn = fsc_pb_bytes(sq, qn, 3U, "\x80", 1U); /* the same after the clause */
      size_t tn = fsc_pb_str(qt, 0U, 1U, cut == 4 ? "projects/p1/databases/other/documents" : FSC_NAME);
      tn = fsc_pb_bytes(qt, tn, 2U, sq, qn);
      size_t gn = fsc_pb_bytes(tgt, 0U, 2U, qt, tn);
      gn += m5_pb_varint_field(tgt + gn, 5U, 2U);
      size_t ln = fsc_pb_str(lreq, 0U, 1U, "projects/p1/databases/(default)");
      ln = fsc_pb_bytes(lreq, ln, 2U, tgt, gn);
      femu_grpc_listen_stream_t *ls = femu_services_listen_stream_create(&c.svc);
      CHECK(ls != NULL);
      uint32_t st = 99U;
      uint8_t *framed = NULL;
      size_t flen = 0U;
      CHECK(femu_services_listen_stream_step(&c.svc, ls, femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(lreq, ln),
                                             c.now, &c.arena, &st, &msg, &framed, &flen));
      if (cut == 4) {
        femu_slice_t response = femu_slice_from_bytes(framed, flen);
        CHECK(st == 0U && fsc_has(response, "query parent does not belong to the stream database"));
      } else CHECK(st == (cut ? 13U : 0U) && (cut || flen > 0U));
      if (cut && cut != 4) CHECK(msg != NULL && strstr(msg, cut == 1 ? "StructuredQuery.find_nearest" : "StructuredQuery.r#where") != NULL);
      free(framed);
      femu_services_listen_stream_destroy(ls);
    }
    sf_close(&c);
  }
}
#undef SF3_VECTOR

/* The clock of a database moves even when its first commits change nothing. */
static FEMU_TEST_NOINLINE void test_firestore_first_commits_without_changes(void) {
  for (int strict = 0; strict <= 1; ++strict) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    char times[3][48] = {{0}};
    for (int i = 0; i < 3; ++i) {
      femu_slice_t body;
      CHECK(sf3_post(&c, "commit", "{\"writes\":[{\"delete\":\"" FSC_NAME "/qn/missing\"}]}", &body) == 200U);
      const char key[] = "\"commitTime\":\"";
      size_t at = 0U;
      while (at + sizeof(key) < body.len && memcmp(body.ptr + at, key, sizeof(key) - 1U)) at++;
      CHECK(at + sizeof(key) < body.len);
      at += sizeof(key) - 1U;
      for (size_t n = 0U; at + n < body.len && body.ptr[at + n] != '"' && n + 1U < sizeof(times[i]); ++n) times[i][n] = (char)body.ptr[at + n];
      CHECK(times[i][0] != 0 && (i == 0 || strcmp(times[i - 1], times[i]) != 0));
    }
    sf_close(&c);
  }
}

/* The REST adapter keeps the typed query refusal in both profiles. The profile still determines cursor arity. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_query_bound_refusals(void) {
#define SF3_BOUNDS(fields) "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]" fields "}}"
#define SF3_BOUNDS_CURSOR "Cursor has too many values."
  static const struct {
    const char *body;
    const char *strict;
    const char *emulator;
  } rows[] = {
      {SF3_BOUNDS(",\"offset\":-1"), "offset is negative", "offset is negative"},
      {SF3_BOUNDS(",\"limit\":-1"), "limit is negative", "limit is negative"},
      {SF3_BOUNDS(",\"limit\":{\"value\":-2}"), "limit is negative", "limit is negative"},
      {SF3_BOUNDS(",\"limit\":{\"value\":{\"value\":\"-2147483648\"}}"), "limit is negative", "limit is negative"},
      {SF3_BOUNDS(",\"limit\":-1,\"offset\":-2147483648"), "offset is negative", "offset is negative"},
      {SF3_BOUNDS(",\"limit\":0,\"offset\":0"), NULL, NULL},
      {SF3_BOUNDS(",\"orderBy\":[{\"field\":{\"fieldPath\":\"n\"}}],\"startAt\":{\"values\":[{\"integerValue\":\"1\"},"
                  "{\"referenceValue\":\"projects/p1/databases/(default)/documents/qn/d1\"}]}"), SF3_BOUNDS_CURSOR, NULL},
      {SF3_BOUNDS(",\"startAt\":{\"values\":[{\"referenceValue\":\"projects/p1/databases/(default)/documents/qn/d1\"}]}"),
       SF3_BOUNDS_CURSOR, NULL},
      {SF3_BOUNDS(",\"orderBy\":[{\"field\":{\"fieldPath\":\"n\"}}],\"endAt\":{\"values\":[{\"integerValue\":\"1\"}]}"),
       NULL, NULL},
      {SF3_BOUNDS(",\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"n\"},\"op\":\"GREATER_THAN\","
                  "\"value\":{\"integerValue\":\"1\"}}},\"startAt\":{\"values\":[{\"integerValue\":\"2\"}]}"),
       SF3_BOUNDS_CURSOR, NULL},
      {SF3_BOUNDS(",\"orderBy\":[{\"field\":{\"fieldPath\":\"n\"}}],\"startAt\":{\"values\":[{\"integerValue\":\"1\"},"
                  "{\"integerValue\":\"2\"},{\"integerValue\":\"3\"}]}"), SF3_BOUNDS_CURSOR, SF3_BOUNDS_CURSOR},
      {SF3_BOUNDS(",\"endAt\":{\"values\":[{\"referenceValue\":\"projects/p1/databases/(default)/documents/qn/d1\"},"
                  "{\"referenceValue\":\"projects/p1/databases/(default)/documents/qn/d2\"}]}"),
       SF3_BOUNDS_CURSOR, SF3_BOUNDS_CURSOR},
  };
#undef SF3_BOUNDS_CURSOR
#undef SF3_BOUNDS
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    for (int strict = 0; strict <= 1; strict++) {
      sf_ctx_t c;
      sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      sf3_seed_numbers(&c);
      femu_slice_t body;
      uint16_t status = sf3_post(&c, "runQuery", rows[i].body, &body);
      const char *expected = strict ? rows[i].strict : rows[i].emulator;
      char message[128];
      bool matches = expected == NULL
          ? status == 200U
          : status == 400U && sf3_error_message(body, message, sizeof(message)) && strcmp(message, expected) == 0;
      if (!matches) fprintf(stderr, "query bounds row %zu (strict=%d): %u %.*s\n", i, strict, status, (int)body.len, body.ptr);
      CHECK(matches);
      sf_close(&c);
    }
  }
}

static FEMU_TEST_NOINLINE void test_strict_firestore_3_query_count_protojson(void) {
#define SF3_COUNT(fields) "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]" fields "}}"
#define SF3_I32(field, value) "Invalid value at 'structured_query." field "' (TYPE_INT32), " value
  static const struct {
    const char *body;
    const char *message;
    const char *first_field;
    const char *second_field;
  } refusals[] = {
      {SF3_COUNT(",\"offset\":{\"value\":0}"), SF3_I32("offset", "{\"value\":0}"), "offset", NULL},
      {SF3_COUNT(",\"offset\":2147483648"), SF3_I32("offset", "2147483648"), "offset", NULL},
      {SF3_COUNT(",\"limit\":{\"value\":{\"value\":null}}"), SF3_I32("limit.value", "null"), "limit.value", NULL},
      {SF3_COUNT(",\"limit\":{}"), SF3_I32("limit.value", "{}"), "limit.value", NULL},
      {SF3_COUNT(",\"limit\":{\"value\":0,\"extra\":1}"), SF3_I32("limit.value", "{\"extra\":1,\"value\":0}"), "limit.value", NULL},
      {SF3_COUNT(",\"offset\":1.5"), SF3_I32("offset", "1.5"), "offset", NULL},
      {SF3_COUNT(",\"offset\":-1,\"limit\":2147483648"), SF3_I32("limit.value", "2147483648"), "limit.value", NULL},
      {SF3_COUNT(",\"offset\":-2147483649,\"limit\":-1"), SF3_I32("offset", "-2147483649"), "offset", NULL},
      {SF3_COUNT(",\"offset\":-2147483649,\"limit\":\"2147483648\""),
       SF3_I32("limit.value", "\"2147483648\"") "\n" SF3_I32("offset", "-2147483649"), "limit.value", "offset"},
  };
  for (size_t i = 0U; i < sizeof(refusals) / sizeof(refusals[0]); i++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    femu_slice_t body;
    char message[512];
    uint16_t status = sf3_post(&c, "runQuery", refusals[i].body, &body);
    bool matches = status == 400U && sf3_error_message(body, message, sizeof(message)) &&
                   strcmp(message, refusals[i].message) == 0;
    if (!matches) fprintf(stderr, "query count ProtoJSON row %zu: %u %.*s\n", i, status, (int)body.len, body.ptr);
    CHECK(matches);
    femu_json_val_t parsed;
    CHECK(femu_json_parse(body, &c.arena, &parsed) == FEMU_JSON_OK && parsed.kind == FEMU_JSON_ARRAY &&
          parsed.u.array_val.count == 1U);
    const femu_json_val_t *error = femu_json_object_get(&parsed.u.array_val.items[0], femu_slice_from_cstr("error"));
    const femu_json_val_t *details = femu_json_object_get(error, femu_slice_from_cstr("details"));
    CHECK(details != NULL && details->kind == FEMU_JSON_ARRAY && details->u.array_val.count == 1U);
    const femu_json_val_t *detail = &details->u.array_val.items[0];
    const femu_json_val_t *type = femu_json_object_get(detail, femu_slice_from_cstr("@type"));
    CHECK(type != NULL && type->kind == FEMU_JSON_STRING &&
          femu_slice_eq(type->u.str_val, femu_slice_from_cstr("type.googleapis.com/google.rpc.BadRequest")));
    const femu_json_val_t *violations = femu_json_object_get(detail, femu_slice_from_cstr("fieldViolations"));
    size_t count = refusals[i].second_field == NULL ? 1U : 2U;
    CHECK(violations != NULL && violations->kind == FEMU_JSON_ARRAY && violations->u.array_val.count == count);
    for (size_t j = 0U; j < count; j++) {
      const femu_json_val_t *entry = &violations->u.array_val.items[j];
      const femu_json_val_t *field = femu_json_object_get(entry, femu_slice_from_cstr("field"));
      const femu_json_val_t *description = femu_json_object_get(entry, femu_slice_from_cstr("description"));
      char path[64];
      snprintf(path, sizeof(path), "structured_query.%s", j == 0U ? refusals[i].first_field : refusals[i].second_field);
      CHECK(field != NULL && field->kind == FEMU_JSON_STRING && femu_slice_eq(field->u.str_val, femu_slice_from_cstr(path)));
      size_t start = j == 0U ? 0U : strcspn(refusals[i].message, "\n") + 1U;
      size_t length = strcspn(refusals[i].message + start, "\n");
      CHECK(description != NULL && description->kind == FEMU_JSON_STRING &&
            femu_slice_eq(description->u.str_val, femu_slice_from_bytes((const uint8_t *)refusals[i].message + start, length)));
    }
    sf_close(&c);
  }
  sf_ctx_t c;
  femu_slice_t body;
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_seed_numbers(&c);
  CHECK(sf3_post(&c, "runQuery", SF3_COUNT(",\"offset\":1.0,\"limit\":{\"value\":{\"value\":1e0}}"), &body) == 200U);
  CHECK(strstr((const char *)body.ptr, "/qn/d1\"") != NULL);
  CHECK(strstr((const char *)body.ptr, "/qn/d0\"") == NULL && strstr((const char *)body.ptr, "/qn/d2\"") == NULL);
  CHECK(sf3_post(&c, "runQuery", SF3_COUNT(",\"offset\":null,\"limit\":null"), &body) == 200U);
  CHECK(strstr((const char *)body.ptr, "/qn/d0\"") != NULL && strstr((const char *)body.ptr, "/qn/d2\"") != NULL);
  CHECK(sf3_post(&c, "runQuery", SF3_COUNT(",\"limit\":2147483647"), &body) == 200U);
  CHECK(strstr((const char *)body.ptr, "/qn/d0\"") != NULL && strstr((const char *)body.ptr, "/qn/d2\"") != NULL);
  CHECK(sf3_post(&c, "runQuery", SF3_COUNT(",\"offset\":2147483647"), &body) == 200U);
  CHECK(strstr((const char *)body.ptr, "/qn/d0\"") == NULL && strstr((const char *)body.ptr, "/qn/d2\"") == NULL);
  sf_close(&c);
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  sf3_seed_numbers(&c);
  CHECK(sf3_post(&c, "runQuery", SF3_COUNT(",\"offset\":{\"value\":1},\"limit\":1"), &body) == 200U);
  CHECK(strstr((const char *)body.ptr, "/qn/d1\"") != NULL);
  CHECK(sf3_post(&c, "runQuery", SF3_COUNT(",\"offset\":1.0"), &body) == 400U);
  sf_close(&c);
#undef SF3_I32
#undef SF3_COUNT
}

/* Reference `decode.rs` (`DecodeError::Refused`), `query_messages.rs` and `query.rs`: the strict profile answers a
 * refused filter or vector query with production's text. The emulator profile also accepts the empty `or`. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_decode_texts(void) {
#define SF3_Q(where_and_more) "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]" where_and_more "}}"
#define SF3_FIELD "\"field\":{\"fieldPath\":\"n\"}"
#define SF3_VALUE "\"value\":{\"integerValue\":\"1\"}"
#define SF3_VEC                                                                                               \
  "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{" \
  "\"values\":[{\"doubleValue\":1}]}}}}}"
  static const struct {
    const char *body;
    const char *strict; /* NULL: served under the strict profile */
    uint16_t emulator;  /* the emulator profile's status */
  } k_rows[] = {
      {SF3_Q(",\"where\":{\"fieldFilter\":{" SF3_FIELD "," SF3_VALUE "}}"), "Unknown FieldFilter operator.", 400U},
      {SF3_Q(",\"where\":{\"fieldFilter\":{" SF3_FIELD ",\"op\":\"OPERATOR_UNSPECIFIED\"," SF3_VALUE "}}"),
       "Unknown FieldFilter operator.", 400U},
      {SF3_Q(",\"where\":{\"fieldFilter\":{" SF3_FIELD ",\"op\":99," SF3_VALUE "}}"), "Unknown FieldFilter operator.", 400U},
      {SF3_Q(",\"where\":{\"fieldFilter\":{" SF3_FIELD ",\"op\":\"EQUAL\"}}"),
       "Cannot convert firestore.v1.Value with type unset.", 400U},
      {SF3_Q(",\"where\":{\"fieldFilter\":{\"op\":\"EQUAL\"," SF3_VALUE "}}"), "Invalid empty property path string.", 400U},
      {SF3_Q(",\"where\":{\"unaryFilter\":{" SF3_FIELD "}}"), "Unknown UnaryFilter operator.", 400U},
      {SF3_Q(",\"where\":{\"unaryFilter\":{" SF3_FIELD ",\"op\":\"OPERATOR_UNSPECIFIED\"}}"),
       "Unknown UnaryFilter operator.", 400U},
      {SF3_Q(",\"where\":{\"unaryFilter\":{\"op\":\"IS_NULL\"}}"), "Unsupported UnaryFilter operand type (non-FIELD).",
       400U},
      {SF3_Q(",\"where\":{\"compositeFilter\":{\"filters\":[]}}"), "Unsupported CompositeFilter operator.", 400U},
      {SF3_Q(",\"where\":{\"compositeFilter\":{\"op\":\"OPERATOR_UNSPECIFIED\",\"filters\":[]}}"),
       "Unsupported CompositeFilter operator.", 400U},
      {SF3_Q(",\"where\":{}"), "Unknown Filter type.", 400U},
      /* The empty `or`, nested or not; the empty `and` is served. */
      {SF3_Q(",\"where\":{\"compositeFilter\":{\"op\":\"OR\",\"filters\":[]}}"),
       "Composite filter must have at least one sub-filter.", 200U},
      {SF3_Q(",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[{\"compositeFilter\":{\"op\":\"OR\","
             "\"filters\":[]}}]}}"),
       "Composite filter must have at least one sub-filter.", 200U},
      {SF3_Q(",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[]}}"), NULL, 200U},
      /* `findNearest`, in the reference's order: field, vector, measure, limit. */
      {SF3_Q(",\"findNearest\":{\"queryVector\":" SF3_VEC ",\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1}"),
       "Invalid empty property path string.", 400U},
      {SF3_Q(",\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1}"),
       "Cannot convert firestore.v1.Value with type unset.", 400U},
      {SF3_Q(",\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":{\"arrayValue\":{\"values\":["
             "{\"doubleValue\":1}]}},\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1}"),
       "Query Value must be of type vector.", 400U},
      {SF3_Q(",\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":" SF3_VEC ",\"limit\":1}"),
       "Unknown Distance Measure.", 400U},
      {SF3_Q(",\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":" SF3_VEC
             ",\"distanceMeasure\":\"DISTANCE_MEASURE_UNSPECIFIED\",\"limit\":1}"),
       "Unknown Distance Measure.", 400U},
      {SF3_Q(",\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":" SF3_VEC
             ",\"distanceMeasure\":\"EUCLIDEAN\"}"),
       "FindNearest.limit must be a positive integer of no more than 1000", 400U},
      {SF3_Q(",\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":" SF3_VEC
             ",\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1001}"),
       "FindNearest.limit must be a positive integer of no more than 1000", 400U},
      {SF3_Q(",\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":" SF3_VEC
             ",\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":0}"),
       "FindNearest.limit must be a positive integer of no more than 1000", 400U},
  };
  char msg[512];
  femu_slice_t rb;
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    sf3_seed_numbers(&c);
    uint16_t st = sf3_post(&c, "runQuery", k_rows[i].body, &rb);
    if (k_rows[i].strict == NULL) {
      CHECK(st == 200U);
    } else {
      bool ok = st == 400U && sf3_error_message(rb, msg, sizeof(msg)) && strcmp(msg, k_rows[i].strict) == 0;
      if (!ok) fprintf(stderr, "decode row %zu: %u %.*s\n", i, st, (int)rb.len, (const char *)rb.ptr);
      CHECK(ok);
    }
    sf_close(&c);
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    sf3_seed_numbers(&c);
    st = sf3_post(&c, "runQuery", k_rows[i].body, &rb);
    if (st != k_rows[i].emulator) fprintf(stderr, "decode row %zu (emulator): %u\n", i, st);
    CHECK(st == k_rows[i].emulator);
    if (st == 400U) CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strcmp(msg, k_rows[i].strict) == 0);
    sf_close(&c);
  }
  /* A listing's page token holds the document name past the explicit order: the next page continues under both
   * profiles (production pages a listing ordered by a field). */
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf3_seed_numbers(&c);
    char tok[512], q[640];
    for (int desc = 0; desc <= 1; desc++) {
      const char *order = desc ? "orderBy=n%20desc" : "orderBy=n";
      snprintf(q, sizeof(q), "%s&pageSize=2", order);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", SF3_DBS "/(default)/documents/qn", q, "owner", "", &rb) == 200U);
      CHECK(sf2_json_str(rb, NULL, "nextPageToken", &c.arena, tok, sizeof(tok)));
      snprintf(q, sizeof(q), "%s&pageSize=2&pageToken=%s", order, tok);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", SF3_DBS "/(default)/documents/qn", q, "owner", "", &rb) == 200U);
      CHECK(strstr((const char *)rb.ptr, desc ? "qn/d3\"" : "qn/d2\"") != NULL);
      CHECK(strstr((const char *)rb.ptr, desc ? "qn/d5\"" : "qn/d0\"") == NULL);
    }
    sf_close(&c);
  }
  for (size_t len = 1499; len <= 1501; ++len) {
    char alias[1502], body[1800];
    memset(alias, 'a', len);
    alias[len] = 0;
    if (len == 1499) strcpy(alias, "__a__");
    snprintf(body, sizeof(body), "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]},\"aggregations\":[{\"alias\":\"%s\",\"count\":{}}]}}", alias);
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == (len == 1500 ? 200U : 400U));
    if (len != 1500) CHECK(sf3_error_message(rb, msg, sizeof(msg)) && !strcmp(msg, len == 1499 ? "The property.name \"__a__\" is reserved." : "The property.name is longer than 1500 bytes."));
    sf_close(&c);
  }
  /* The duplicate alias, named or implied (`field_1`). */
  {
    static const char *const k_aggs[] = {
        "[{\"alias\":\"x\",\"count\":{}},{\"alias\":\"x\",\"count\":{}}]",
        "[{\"count\":{}},{\"alias\":\"field_1\",\"count\":{}}]",
    };
    static const char *const k_want[] = {"Aggregation aliases contain duplicate alias: x.",
                                         "Aggregation aliases contain duplicate alias: field_1."};
    for (size_t i = 0U; i < 2U; i++) {
      char body[512];
      snprintf(body, sizeof(body),
               "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]},"
               "\"aggregations\":%s}}",
               k_aggs[i]);
      sf_ctx_t c;
      sf_open(&c, FEMU_PROFILE_STRICT);
      CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == 400U);
      CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strcmp(msg, k_want[i]) == 0);
      sf_close(&c);
      sf_open(&c, FEMU_PROFILE_EMULATOR);
      CHECK(sf3_post(&c, "runAggregationQuery", body, &rb) == 400U);
      CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strcmp(msg, k_want[i]) == 0);
      sf_close(&c);
    }
  }
  /* Over gRPC: the decode texts of a negative limit and offset and of the operators. */
  {
    sf_ctx_t c;
    for (int strict = 0; strict <= 1; strict++) {
      sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      uint8_t sq[256], req[512], wrap[16];
      const char *gmsg = NULL;
      size_t sn = sf3_pb_query(sq, NULL, 0U, NULL);
      size_t wn = m5_pb_varint_field(wrap, 1U, (uint64_t)(int64_t)-1); /* Int32Value { value: -1 } */
      size_t qn = fsc_pb_bytes(sq, sn, 5U, wrap, wn);
      CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, qn, -1), &gmsg, NULL) == 3U);
      CHECK(gmsg != NULL && strcmp(gmsg, "limit is negative") == 0);
      qn = sn + m5_pb_varint_field(sq + sn, 6U, (uint64_t)(int64_t)-3);
      CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, qn, -1), &gmsg, NULL) == 3U);
      CHECK(gmsg != NULL && strcmp(gmsg, "offset is negative") == 0);
      /* Both profiles report the cursor arity error. */
      uint8_t cursor[32], integer[8];
      size_t in = m5_pb_varint_field(integer, 2U, 1U);
      size_t cn = fsc_pb_bytes(cursor, 0U, 1U, integer, in);
      cn = fsc_pb_bytes(cursor, cn, 1U, integer, in);
      qn = fsc_pb_bytes(sq, sn, 7U, cursor, cn);
      CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, qn, -1), &gmsg, NULL) == 3U);
      CHECK(gmsg != NULL && strcmp(gmsg, "Cursor has too many values.") == 0);
      /* A field filter without an operator, and a unary filter without one. */
      uint8_t ref[32], ff[64], filter[96], uf[64];
      size_t rn = fsc_pb_str(ref, 0U, 2U, "n");
      size_t fn = fsc_pb_bytes(ff, 0U, 1U, ref, rn);
      uint8_t value[8];
      size_t vn = m5_pb_varint_field(value, 2U, 1U);
      fn = fsc_pb_bytes(ff, fn, 3U, value, vn);
      size_t fin = fsc_pb_bytes(filter, 0U, 2U, ff, fn);
      qn = fsc_pb_bytes(sq, sn, 3U, filter, fin);
      CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, qn, -1), &gmsg, NULL) == 3U);
      CHECK(gmsg != NULL && strcmp(gmsg, "Unknown FieldFilter operator.") == 0);
      size_t un = fsc_pb_bytes(uf, 0U, 2U, ref, rn);
      fin = fsc_pb_bytes(filter, 0U, 3U, uf, un);
      qn = fsc_pb_bytes(sq, sn, 3U, filter, fin);
      CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, qn, -1), &gmsg, NULL) == 3U);
      CHECK(gmsg != NULL && strcmp(gmsg, "Unknown UnaryFilter operator.") == 0);
      sf_close(&c);
    }
  }
#undef SF3_Q
#undef SF3_FIELD
#undef SF3_VALUE
#undef SF3_VEC
}

static FEMU_TEST_NOINLINE void test_strict_firestore_3_explain_options(void) {
  sf_ctx_t c;
  femu_slice_t rb;
  char msg[1024];
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf3_seed_numbers(&c);
  CHECK(sf3_post(&c, "runQuery", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]},\"explainOptions\":{"
                                 "\"verbose\":true}}",
                 &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(strcmp(msg, "Invalid JSON payload received. Unknown name \"verbose\" at 'explain_options': Cannot find field.") == 0);
  CHECK(fsc_has(rb, "google.rpc.BadRequest"));
  CHECK(sf3_post(&c, "runAggregationQuery",
                 "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]},"
                 "\"aggregations\":[{\"count\":{}}]},\"explainOptions\":{\"verbose\":true}}",
                 &rb) == 400U);
  CHECK(sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(strcmp(msg, "Invalid JSON payload received. Unknown name \"verbose\" at 'explain_options': Cannot find field.") == 0);
  CHECK(sf3_post(&c, "runQuery", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]},\"explainOptions\":{"
                                 "\"analyze\":1}}",
                 &rb) == 400U);
  CHECK(sf3_post(&c, "runQuery", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]},\"explainOptions\":{"
                                 "\"analyze\":\"false\"}}",
                 &rb) == 200U);
  CHECK(fsc_is(rb, "[{\"explainMetrics\":{\"planSummary\":{\"indexesUsed\":[{\"properties\":\"(__name__ ASC)\","
                   "\"query_scope\":\"Collection\"}]}}}]"));
  CHECK(sf3_post(&c, "runQuery", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"qn\"}]},\"explainOptions\":null}",
                 &rb) == 200U);
  CHECK(!fsc_has(rb, "explainMetrics"));
  /* The emulator profile explains too (assumed indexes stand for themselves). */
  sf_close(&c);
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  sf3_seed_numbers(&c);
  CHECK(sf3_post(&c, "runQuery", "{\"structuredQuery\":" SF3_TWO_ORDERS ",\"explainOptions\":{}}", &rb) == 200U);
  CHECK(fsc_is(rb, "[{\"explainMetrics\":{\"planSummary\":{\"indexesUsed\":[{\"properties\":\"(a ASC, b DESC, __name__ "
                   "DESC)\",\"query_scope\":\"Collection\"}]}}}]"));
  sf_close(&c);
}

/* Reference `config.rs` 6548 and 6591: `firestore.indexFile` names the default database's index file and
 * `firestore.missingIndexes` is `report` or `refuse` (`refuse` only under the strict profile). */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_config_keys(void) {
  struct {
    const char *json;
    const char *err;
    const char *index_file;
    int missing; /* -1: not checked */
  } rows[] = {
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"indexFile\":\"x/i.json\"}}", NULL, "x/i.json", FEMU_MISSING_INDEXES_REFUSE},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"missingIndexes\":\"report\"}}", NULL, "", FEMU_MISSING_INDEXES_REPORT},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"missingIndexes\":\"refuse\"}}", NULL, "", FEMU_MISSING_INDEXES_REFUSE},
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"firestore\":{\"missingIndexes\":\"report\"}}", NULL, "", FEMU_MISSING_INDEXES_REPORT},
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"firestore\":{\"missingIndexes\":\"refuse\"}}",
       "firestore.missingIndexes \"refuse\" requires the strict profile", NULL, -1},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"missingIndexes\":\"enforce\"}}",
       "firestore.missingIndexes must be \"report\" or \"refuse\"", NULL, -1},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"missingIndexes\":true}}",
       "firestore.missingIndexes must be \"report\" or \"refuse\"", NULL, -1},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"missingIndexes\":null}}",
       "firestore.missingIndexes must be \"report\" or \"refuse\"", NULL, -1},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"indexFile\":\"\"}}", "firestore.indexFile must not be empty", NULL, -1},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"indexFile\":7}}", NULL, "", FEMU_MISSING_INDEXES_REFUSE},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"firestore\":{\"indexFile\":\"a\\u0001b\"}}",
       "firestore.indexFile must be a path without control characters", NULL, -1},
  };
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    femu_config_t cfg;
    char err[512] = {0};
    char notes[4096] = {0};
    bool ok = femu_config_parse(femu_slice_from_cstr(rows[i].json), false, "t.json", &cfg, sf2_collect_note, notes, err,
                                sizeof(err));
    if (ok != (rows[i].err == NULL) || (rows[i].err != NULL && strcmp(err, rows[i].err) != 0)) {
      fprintf(stderr, "row %zu: ok=%d err=%s\n", i, ok, err);
    }
    CHECK(ok == (rows[i].err == NULL));
    if (ok) {
      CHECK(strcmp(cfg.firestore_index_file, rows[i].index_file) == 0);
      CHECK((int)cfg.profile.missing_indexes == rows[i].missing);
      /* Neither key is reported as ignored. */
      CHECK(strstr(notes, "indexFile") == NULL && strstr(notes, "missingIndexes") == NULL);
      femu_config_destroy(&cfg);
    } else {
      CHECK(strcmp(err, rows[i].err) == 0);
    }
  }
}

/* --- PICT: the index gate over scope x shape x kind x explain x policy x data (model and seed under the unit's
 * scratchpad, `pict/index_gate.{pict,seed.tsv}`; 27 rows with seed 7, the 7 required rows included). --- */

typedef enum { SF3_COLLECTION = 0, SF3_GROUP } sf3_scope_t;
typedef enum {
  SF3_SINGLE_EQ = 0,
  SF3_EQ_ORDER,
  SF3_TWO_ORDERS_S,
  SF3_EQ_RANGE,
  SF3_TWO_RANGES,
  SF3_ARRAY_ORDER,
  SF3_OR_EQ,
  SF3_NAME_DESC
} sf3_shape_t;
typedef enum { SF3_QUERY = 0, SF3_COUNT, SF3_SUM } sf3_kind_t;
typedef enum { SF3_X_NONE = 0, SF3_X_PLAN, SF3_X_ANALYZE } sf3_explain_t;
typedef enum { SF3_REFUSE = 0, SF3_REPORT, SF3_EMULATOR } sf3_policy_t;

typedef struct {
  sf3_scope_t scope;
  sf3_shape_t shape;
  sf3_kind_t kind;
  sf3_explain_t explain;
  sf3_policy_t policy;
  bool data;
} sf3_row_t;

/* The generated table (`pict index_gate.pict /e:index_gate.seed.tsv /r:7`). */
static const sf3_row_t k_sf3_rows[] = {
    {SF3_COLLECTION, SF3_EQ_ORDER, SF3_QUERY, SF3_X_NONE, SF3_REFUSE, true},
    {SF3_COLLECTION, SF3_TWO_RANGES, SF3_QUERY, SF3_X_NONE, SF3_REFUSE, true},
    {SF3_GROUP, SF3_EQ_ORDER, SF3_COUNT, SF3_X_PLAN, SF3_REFUSE, true},
    {SF3_COLLECTION, SF3_ARRAY_ORDER, SF3_QUERY, SF3_X_ANALYZE, SF3_REFUSE, true},
    {SF3_COLLECTION, SF3_SINGLE_EQ, SF3_QUERY, SF3_X_NONE, SF3_REFUSE, false},
    {SF3_COLLECTION, SF3_EQ_RANGE, SF3_SUM, SF3_X_ANALYZE, SF3_REPORT, true},
    {SF3_GROUP, SF3_TWO_ORDERS_S, SF3_QUERY, SF3_X_NONE, SF3_EMULATOR, true},
    {SF3_COLLECTION, SF3_NAME_DESC, SF3_SUM, SF3_X_NONE, SF3_REFUSE, true},
    {SF3_GROUP, SF3_EQ_ORDER, SF3_SUM, SF3_X_PLAN, SF3_REPORT, false},
    {SF3_COLLECTION, SF3_EQ_ORDER, SF3_COUNT, SF3_X_ANALYZE, SF3_EMULATOR, false},
    {SF3_GROUP, SF3_TWO_ORDERS_S, SF3_COUNT, SF3_X_ANALYZE, SF3_REPORT, false},
    {SF3_COLLECTION, SF3_OR_EQ, SF3_COUNT, SF3_X_NONE, SF3_REPORT, true},
    {SF3_GROUP, SF3_ARRAY_ORDER, SF3_SUM, SF3_X_NONE, SF3_EMULATOR, false},
    {SF3_GROUP, SF3_OR_EQ, SF3_SUM, SF3_X_ANALYZE, SF3_EMULATOR, false},
    {SF3_GROUP, SF3_EQ_RANGE, SF3_QUERY, SF3_X_NONE, SF3_REFUSE, false},
    {SF3_GROUP, SF3_NAME_DESC, SF3_QUERY, SF3_X_PLAN, SF3_REPORT, false},
    {SF3_COLLECTION, SF3_ARRAY_ORDER, SF3_COUNT, SF3_X_PLAN, SF3_REPORT, false},
    {SF3_COLLECTION, SF3_TWO_ORDERS_S, SF3_SUM, SF3_X_PLAN, SF3_REFUSE, false},
    {SF3_GROUP, SF3_SINGLE_EQ, SF3_COUNT, SF3_X_PLAN, SF3_EMULATOR, true},
    {SF3_GROUP, SF3_EQ_RANGE, SF3_COUNT, SF3_X_ANALYZE, SF3_EMULATOR, false},
    {SF3_COLLECTION, SF3_EQ_RANGE, SF3_COUNT, SF3_X_PLAN, SF3_REFUSE, false},
    {SF3_GROUP, SF3_TWO_RANGES, SF3_SUM, SF3_X_ANALYZE, SF3_REPORT, false},
    {SF3_GROUP, SF3_SINGLE_EQ, SF3_SUM, SF3_X_ANALYZE, SF3_REPORT, true},
    {SF3_COLLECTION, SF3_NAME_DESC, SF3_COUNT, SF3_X_ANALYZE, SF3_EMULATOR, false},
    {SF3_COLLECTION, SF3_TWO_RANGES, SF3_COUNT, SF3_X_NONE, SF3_EMULATOR, false},
    {SF3_GROUP, SF3_OR_EQ, SF3_QUERY, SF3_X_PLAN, SF3_REFUSE, true},
    {SF3_GROUP, SF3_TWO_RANGES, SF3_SUM, SF3_X_PLAN, SF3_REPORT, false},
};

static const char *sf3_shape_where(sf3_shape_t s) {
  switch (s) {
    case SF3_SINGLE_EQ:
    case SF3_EQ_ORDER:
      return "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}},";
    case SF3_EQ_RANGE:
      return "\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},"
             "\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}},{\"fieldFilter\":{\"field\":{\"fieldPath\":\"b\"},\"op\":"
             "\"GREATER_THAN\",\"value\":{\"integerValue\":\"0\"}}}]}},";
    case SF3_TWO_RANGES:
      return "\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},"
             "\"op\":\"GREATER_THAN\",\"value\":{\"integerValue\":\"0\"}}},{\"fieldFilter\":{\"field\":{\"fieldPath\":\"b\"},"
             "\"op\":\"GREATER_THAN\",\"value\":{\"integerValue\":\"0\"}}}]}},";
    case SF3_ARRAY_ORDER:
      return "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"t\"},\"op\":\"ARRAY_CONTAINS\",\"value\":{"
             "\"integerValue\":\"1\"}}},";
    case SF3_OR_EQ:
      return "\"where\":{\"compositeFilter\":{\"op\":\"OR\",\"filters\":[{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},"
             "\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}},{\"fieldFilter\":{\"field\":{\"fieldPath\":\"b\"},\"op\":"
             "\"EQUAL\",\"value\":{\"integerValue\":\"2\"}}}]}},";
    default: return "";
  }
}

static const char *sf3_shape_order(sf3_shape_t s) {
  switch (s) {
    case SF3_EQ_ORDER: return "\"orderBy\":[{\"field\":{\"fieldPath\":\"b\"},\"direction\":\"DESCENDING\"}],";
    case SF3_TWO_ORDERS_S:
      return "\"orderBy\":[{\"field\":{\"fieldPath\":\"a\"},\"direction\":\"ASCENDING\"},{\"field\":{\"fieldPath\":\"b\"},"
             "\"direction\":\"DESCENDING\"}],";
    case SF3_ARRAY_ORDER: return "\"orderBy\":[{\"field\":{\"fieldPath\":\"n\"},\"direction\":\"ASCENDING\"}],";
    case SF3_NAME_DESC: return "\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"},\"direction\":\"DESCENDING\"}],";
    default: return "";
  }
}

/* The request body of a row (`with_explain` false drops the options). */
static void sf3_row_body(const sf3_row_t *r, bool with_explain, char *out, size_t cap) {
  char q[2048];
  snprintf(q, sizeof(q), "{%s%s\"from\":[{\"collectionId\":\"pc\"%s}]}", sf3_shape_where(r->shape),
           sf3_shape_order(r->shape), r->scope == SF3_GROUP ? ",\"allDescendants\":true" : "");
  const char *x = !with_explain || r->explain == SF3_X_NONE ? ""
                  : r->explain == SF3_X_PLAN               ? ",\"explainOptions\":{}"
                                                           : ",\"explainOptions\":{\"analyze\":true}";
  if (r->kind == SF3_QUERY) {
    snprintf(out, cap, "{\"structuredQuery\":%s%s}", q, x);
  } else {
    snprintf(out, cap, "{\"structuredAggregationQuery\":{\"structuredQuery\":%s,\"aggregations\":[%s]}%s}", q,
             r->kind == SF3_COUNT ? "{\"alias\":\"c\",\"count\":{}}" : "{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"s\"}}}",
             x);
  }
}

static uint16_t sf3_row_post(sf_ctx_t *c, const sf3_row_t *r, bool with_explain, femu_slice_t *rb) {
  char body[4096];
  sf3_row_body(r, with_explain, body, sizeof(body));
  return sf3_post(c, r->kind == SF3_QUERY ? "runQuery" : "runAggregationQuery", body, rb);
}

/* The base64url text of a console link up to its end. */
static size_t sf3_b64url_decode(const char *s, uint8_t *out, size_t cap) {
  uint32_t acc = 0U;
  int bits = 0;
  size_t n = 0U;
  for (; *s != '\0' && *s != '"' && *s != ' ' && *s != '\n'; s++) {
    int v = *s >= 'A' && *s <= 'Z'   ? *s - 'A'
            : *s >= 'a' && *s <= 'z' ? *s - 'a' + 26
            : *s >= '0' && *s <= '9' ? *s - '0' + 52
            : *s == '-'              ? 62
            : *s == '_'              ? 63
                                     : -1;
    if (v < 0) break;
    acc = (acc << 6) | (uint32_t)v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (n < cap) out[n++] = (uint8_t)(acc >> bits);
    }
  }
  return n;
}

static bool sf3_pb_varint(const uint8_t *p, size_t len, size_t *i, uint64_t *v) {
  *v = 0U;
  for (int shift = 0; *i < len && shift < 64; shift += 7) {
    uint8_t b = p[(*i)++];
    *v |= (uint64_t)(b & 0x7FU) << shift;
    if ((b & 0x80U) == 0U) return true;
  }
  return false;
}

/* The Admin create body of the `google.firestore.admin.v1.Index` a `create_composite` link encodes, and its group. */
static bool sf3_link_to_admin(const char *msg, char *group, size_t gcap, char *body, size_t bcap) {
  const char *link = strstr(msg, "create_composite=");
  if (link == NULL) return false;
  uint8_t pb[1024];
  size_t len = sf3_b64url_decode(link + 17, pb, sizeof(pb));
  size_t i = 0U, bn = 0U;
  uint64_t scope = 0U;
  char fields[1024] = {0};
  size_t fn = 0U;
  while (i < len) {
    uint64_t key, v;
    if (!sf3_pb_varint(pb, len, &i, &key)) return false;
    if ((key & 7U) == 0U) {
      if (!sf3_pb_varint(pb, len, &i, &v)) return false;
      if ((key >> 3) == 2U) scope = v;
      continue;
    }
    if (!sf3_pb_varint(pb, len, &i, &v) || i + v > len) return false;
    if ((key >> 3) == 1U) {
      /* `projects/p/databases/d/collectionGroups/<g>/indexes/_` */
      const char *name = (const char *)pb + i;
      const char *cg = NULL;
      for (size_t k = 0U; k + 18U <= v; k++) {
        if (memcmp(name + k, "collectionGroups/", 17U) == 0) cg = name + k + 17;
      }
      if (cg == NULL) return false;
      size_t gl = 0U;
      while (cg + gl < name + v && cg[gl] != '/' && gl + 1U < gcap) gl++;
      memcpy(group, cg, gl);
      group[gl] = '\0';
    } else if ((key >> 3) == 3U) {
      size_t j = i, end = i + (size_t)v;
      char path[256] = {0};
      uint64_t order = 0U, array = 0U;
      while (j < end) {
        uint64_t k2, v2;
        if (!sf3_pb_varint(pb, end, &j, &k2)) return false;
        if ((k2 & 7U) == 0U) {
          if (!sf3_pb_varint(pb, end, &j, &v2)) return false;
          if ((k2 >> 3) == 2U) order = v2;
          if ((k2 >> 3) == 3U) array = v2;
        } else {
          if (!sf3_pb_varint(pb, end, &j, &v2) || j + v2 > end) return false;
          if ((k2 >> 3) == 1U && v2 < sizeof(path)) memcpy(path, pb + j, (size_t)v2);
          j += (size_t)v2;
        }
      }
      fn += (size_t)snprintf(fields + fn, sizeof(fields) - fn, "%s{\"fieldPath\":\"%s\",%s}", fn > 0U ? "," : "", path,
                             array == 1U       ? "\"arrayConfig\":\"CONTAINS\""
                             : order == 2U     ? "\"order\":\"DESCENDING\""
                                               : "\"order\":\"ASCENDING\"");
    }
    i += (size_t)v;
  }
  bn = (size_t)snprintf(body, bcap, "{\"queryScope\":\"%s\",\"fields\":[%s]}", scope == 2U ? "COLLECTION_GROUP" : "COLLECTION",
                        fields);
  return bn < bcap;
}

static void sf3_seed_pict(sf_ctx_t *c) {
  static const char *const paths[] = {"pc/d1", "pc/d2", "pc/d3", "x/y/pc/d4"};
  for (size_t i = 0U; i < 4U; i++) {
    char fields[512];
    snprintf(fields, sizeof(fields),
             "{\"a\":{\"integerValue\":\"%zu\"},\"b\":{\"integerValue\":\"%zu\"},\"n\":{\"integerValue\":\"%zu\"},"
             "\"s\":{\"integerValue\":\"%zu\"},\"t\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}}}",
             i % 2U, i + 1U, 4U - i, i * 10U);
    sf3_put(c, paths[i], fields);
  }
}

/* Replaces every `"readTime":"..."` value with `x` (in place). */
static void sf3_strip_read_times(char *s) {
  for (char *p = strstr(s, "\"readTime\":\""); p != NULL; p = strstr(p + 1, "\"readTime\":\"")) {
    char *v = p + 12;
    char *end = strchr(v, '"');
    if (end == NULL) return;
    *v = 'x';
    memmove(v + 1, end, strlen(end) + 1U);
  }
}

/* A filter on `tasks`-like collections, written compactly for the planner table. */
#define SF3_F(field, op, value) \
  "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" field "\"},\"op\":\"" op "\",\"value\":" value "}}"
#define SF3_AND(...) "{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" __VA_ARGS__ "]}}"
#define SF3_OR(...) "{\"compositeFilter\":{\"op\":\"OR\",\"filters\":[" __VA_ARGS__ "]}}"
#define SF3_S(s) "{\"stringValue\":\"" s "\"}"
#define SF3_I(i) "{\"integerValue\":\"" #i "\"}"
#define SF3_ORDER(field, dir) "{\"field\":{\"fieldPath\":\"" field "\"},\"direction\":\"" dir "\"}"
#define SF3_IDX(group, ...) "{\"collectionGroup\":\"" group "\",\"queryScope\":\"COLLECTION\",\"fields\":[" __VA_ARGS__ "]}"
#define SF3_ASC(f) "{\"fieldPath\":\"" f "\",\"order\":\"ASCENDING\"}"
#define SF3_DESC(f) "{\"fieldPath\":\"" f "\",\"order\":\"DESCENDING\"}"
#define SF3_VEC_IDX(f, d) "{\"fieldPath\":\"" f "\",\"vectorConfig\":{\"dimension\":" #d ",\"flat\":{}}}"
#define SF3_NEAREST                                                                                             \
  ",\"findNearest\":{\"vectorField\":{\"fieldPath\":\"embedding\"},\"queryVector\":{\"mapValue\":{\"fields\":{"   \
  "\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":0},"     \
  "{\"doubleValue\":1}]}}}}},\"distanceMeasure\":\"COSINE\",\"limit\":5}"
#define SF3_NAME_REF(id)"{\"referenceValue\":\"projects/p1/databases/(default)/documents/tasks/" id "\"}"

/* Reference `tests/index.rs` (the planner's decisions: automatic indexes, merges of single-field and composite indexes,
 * the disjunctions of an `or`, the document name, vector indexes), observed through the strict profile: a served
 * query's plan-only explain names its indexes in DNF order (a merge lists its members); a refused one answers
 * FAILED_PRECONDITION. */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_planner_reference(void) {
  static const struct {
    const char *file;   /* firestore.indexes.json, or NULL */
    const char *coll;   /* the collection */
    const char *where;  /* NULL: no filter */
    const char *order;  /* NULL: no order */
    const char *extra;  /* more structured query members (",\"findNearest\":..."), or "" */
    const char *used;   /* the indexesUsed properties in order joined by "|", or NULL when refused */
  } k_rows[] = {
      /* production_merges_single_field_indexes_for_scalar_equality_queries */
      {NULL, "tasks", SF3_AND(SF3_F("state", "EQUAL", SF3_S("open")) "," SF3_F("owner", "EQUAL", SF3_S("u1"))), NULL, "",
       "(owner ASC, __name__ ASC)|(state ASC, __name__ ASC)"},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_ASC("owner") "," SF3_ASC("state")) "]}", "tasks",
       SF3_AND(SF3_F("state", "EQUAL", SF3_S("open")) "," SF3_F("owner", "EQUAL", SF3_S("u1"))), NULL, "",
       "(owner ASC, state ASC, __name__ ASC)"},
      {"{\"fieldOverrides\":[{\"collectionGroup\":\"tasks\",\"fieldPath\":\"owner\",\"indexes\":[]}]}", "tasks",
       SF3_AND(SF3_F("state", "EQUAL", SF3_S("open")) "," SF3_F("owner", "EQUAL", SF3_S("u1"))), NULL, "", NULL},
      {NULL, "tasks", SF3_AND(SF3_F("state", "EQUAL", SF3_S("open")) "," SF3_F("owner", "EQUAL", SF3_S("u1"))),
       SF3_ORDER("__name__", "DESCENDING"), "", "(owner DESC, __name__ DESC)|(state DESC, __name__ DESC)"},
      {"{\"fieldOverrides\":[{\"collectionGroup\":\"tasks\",\"fieldPath\":\"owner\",\"indexes\":[{\"order\":"
       "\"ASCENDING\",\"queryScope\":\"COLLECTION\"}]}]}",
       "tasks", SF3_AND(SF3_F("state", "EQUAL", SF3_S("open")) "," SF3_F("owner", "EQUAL", SF3_S("u1"))),
       SF3_ORDER("__name__", "DESCENDING"), "", NULL},
      /* firebase_policy_index_merge_stops_at_ordering_arrays_and_inequalities */
      {NULL, "tasks", SF3_AND(SF3_F("state", "EQUAL", SF3_S("open")) "," SF3_F("owner", "EQUAL", SF3_S("u1"))),
       SF3_ORDER("createdAt", "ASCENDING"), "", NULL},
      {NULL, "tasks", SF3_AND(SF3_F("state", "EQUAL", SF3_S("open")) "," SF3_F("tags", "ARRAY_CONTAINS", SF3_S("t"))),
       NULL, "", "(state ASC, __name__ ASC)|(tags ARRAY_CONTAINS, __name__ ASC)"},
      {NULL, "tasks", SF3_AND(SF3_F("state", "EQUAL", SF3_S("open")) "," SF3_F("priority", "GREATER_THAN", SF3_I(1))),
       NULL, "", NULL},
      {NULL, "tasks",
       SF3_AND(SF3_F("state", "IN", "{\"arrayValue\":{\"values\":[" SF3_S("open") "," SF3_S("done") "]}}") "," SF3_F(
           "owner", "EQUAL", SF3_S("u1"))),
       NULL, "", "(owner ASC, __name__ ASC)|(state ASC, __name__ ASC)|(owner ASC, __name__ ASC)|(state ASC, __name__ ASC)"},
      /* or_queries_require_every_disjunction_to_be_servable */
      {NULL, "tasks",
       SF3_OR(SF3_F("done", "EQUAL", "{\"booleanValue\":true}") "," SF3_AND(
           SF3_F("owner", "EQUAL", SF3_S("u")) "," SF3_F("priority", "GREATER_THAN", SF3_I(1)))),
       NULL, "", NULL},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_ASC("owner") "," SF3_ASC("priority")) "]}", "tasks",
       SF3_OR(SF3_F("done", "EQUAL", "{\"booleanValue\":true}") "," SF3_AND(
           SF3_F("owner", "EQUAL", SF3_S("u")) "," SF3_F("priority", "GREATER_THAN", SF3_I(1)))),
       NULL, "", NULL},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_ASC("owner") "," SF3_ASC("priority")) "," SF3_IDX(
           "tasks", SF3_ASC("done") "," SF3_ASC("priority")) "]}",
       "tasks",
       SF3_OR(SF3_F("done", "EQUAL", "{\"booleanValue\":true}") "," SF3_AND(
           SF3_F("owner", "EQUAL", SF3_S("u")) "," SF3_F("priority", "GREATER_THAN", SF3_I(1)))),
       NULL, "", "(done ASC, priority ASC, __name__ ASC)|(owner ASC, priority ASC, __name__ ASC)"},
      /* production_merges_composite_indexes_sharing_the_order_suffix */
      {"{\"indexes\":[" SF3_IDX("restaurants", SF3_ASC("category") "," SF3_ASC("star_rating")) "," SF3_IDX(
           "restaurants", SF3_ASC("city") "," SF3_ASC("star_rating")) "," SF3_IDX("restaurants", SF3_ASC("editors_pick") "," SF3_ASC("star_rating")) "]}",
       "restaurants", SF3_AND(SF3_F("category", "EQUAL", SF3_S("burgers")) "," SF3_F("city", "EQUAL", SF3_S("SF"))),
       SF3_ORDER("star_rating", "ASCENDING"), "",
       "(category ASC, star_rating ASC, __name__ ASC)|(city ASC, star_rating ASC, __name__ ASC)"},
      {"{\"indexes\":[" SF3_IDX("restaurants", SF3_ASC("category") "," SF3_ASC("star_rating")) "," SF3_IDX(
           "restaurants", SF3_ASC("city") "," SF3_ASC("star_rating")) "," SF3_IDX("restaurants", SF3_ASC("editors_pick") "," SF3_ASC("star_rating")) "]}",
       "restaurants",
       SF3_AND(SF3_F("category", "EQUAL", SF3_S("burgers")) "," SF3_F("city", "EQUAL", SF3_S("SF")) "," SF3_F(
           "editors_pick", "EQUAL", "{\"booleanValue\":true}")),
       SF3_ORDER("star_rating", "ASCENDING"), "",
       "(category ASC, star_rating ASC, __name__ ASC)|(city ASC, star_rating ASC, __name__ ASC)|(editors_pick ASC, "
       "star_rating ASC, __name__ ASC)"},
      {"{\"indexes\":[" SF3_IDX("restaurants", SF3_ASC("category") "," SF3_ASC("star_rating")) "]}", "restaurants",
       SF3_AND(SF3_F("category", "EQUAL", SF3_S("burgers")) "," SF3_F("city", "EQUAL", SF3_S("SF"))),
       SF3_ORDER("star_rating", "ASCENDING"), "", NULL},
      {"{\"indexes\":[" SF3_IDX("restaurants", SF3_ASC("category") "," SF3_ASC("star_rating")) "," SF3_IDX(
           "restaurants", SF3_ASC("city") "," SF3_DESC("star_rating")) "]}",
       "restaurants", SF3_AND(SF3_F("category", "EQUAL", SF3_S("burgers")) "," SF3_F("city", "EQUAL", SF3_S("SF"))),
       SF3_ORDER("star_rating", "ASCENDING"), "", NULL},
      /* production_merges_a_composite_index_with_automatic_indexes */
      {"{\"indexes\":[" SF3_IDX("restaurants", SF3_ASC("category") "," SF3_ASC("city")) "]}", "restaurants",
       SF3_AND(SF3_F("category", "EQUAL", SF3_S("burgers")) "," SF3_F("city", "EQUAL", SF3_S("SF")) "," SF3_F(
           "editors_pick", "EQUAL", "{\"booleanValue\":true}")),
       NULL, "", "(category ASC, city ASC, __name__ ASC)|(editors_pick ASC, __name__ ASC)"},
      /* document_name_equality_is_served_without_field_indexes */
      {"{\"fieldOverrides\":[{\"collectionGroup\":\"tasks\",\"fieldPath\":\"*\",\"indexes\":[]}]}", "tasks",
       SF3_F("__name__", "EQUAL", SF3_NAME_REF("a")), NULL, "", "(__name__ ASC)"},
      {"{\"fieldOverrides\":[{\"collectionGroup\":\"tasks\",\"fieldPath\":\"*\",\"indexes\":[]}]}", "tasks",
       SF3_F("__name__", "IN", "{\"arrayValue\":{\"values\":[" SF3_NAME_REF("a") "," SF3_NAME_REF("b") "]}}"), NULL, "",
       "(__name__ ASC)|(__name__ ASC)"},
      {"{\"fieldOverrides\":[{\"collectionGroup\":\"tasks\",\"fieldPath\":\"*\",\"indexes\":[]}]}", "tasks",
       SF3_AND(SF3_F("__name__", "EQUAL", SF3_NAME_REF("a")) "," SF3_F("done", "EQUAL", "{\"booleanValue\":true}")),
       NULL, "", NULL},
      {NULL, "tasks",
       SF3_AND(SF3_F("__name__", "EQUAL", SF3_NAME_REF("a")) "," SF3_F("done", "EQUAL", "{\"booleanValue\":true}")),
       NULL, "", "(done ASC, __name__ ASC)"},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_ASC("done") "," SF3_ASC("owner")) "]}", "tasks",
       SF3_AND(SF3_F("__name__", "EQUAL", SF3_NAME_REF("a")) "," SF3_F("done", "EQUAL", "{\"booleanValue\":true}") "," SF3_F(
           "owner", "EQUAL", SF3_S("u1"))),
       NULL, "", "(done ASC, owner ASC, __name__ ASC)"},
      /* plan_scans_name_the_index_of_each_disjunct */
      {NULL, "tasks", NULL, NULL, "", "(__name__ ASC)"},
      {NULL, "tasks", SF3_OR(SF3_F("g", "EQUAL", SF3_I(1)) "," SF3_F("h", "EQUAL", SF3_I(0))), NULL, "",
       "(g ASC, __name__ ASC)|(h ASC, __name__ ASC)"},
      {NULL, "tasks", SF3_AND(SF3_F("g", "EQUAL", SF3_I(1)) "," SF3_F("n", "GREATER_THAN", SF3_I(3))), NULL, "", NULL},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_ASC("g") "," SF3_ASC("n")) "]}", "tasks",
       SF3_AND(SF3_F("g", "EQUAL", SF3_I(1)) "," SF3_F("n", "GREATER_THAN", SF3_I(3))), NULL, "",
       "(g ASC, n ASC, __name__ ASC)"},
      /* an_order_on_an_equality_field_disables_the_merge */
      {NULL, "tasks", SF3_AND(SF3_F("a", "EQUAL", SF3_I(1)) "," SF3_F("b", "EQUAL", SF3_I(1))), NULL, "",
       "(a ASC, __name__ ASC)|(b ASC, __name__ ASC)"},
      {NULL, "tasks", SF3_AND(SF3_F("a", "EQUAL", SF3_I(1)) "," SF3_F("b", "EQUAL", SF3_I(1))),
       SF3_ORDER("a", "ASCENDING"), "", NULL},
      /* vector_queries_require_a_dimensioned_vector_index_in_production; the prefilter needs the same composite. */
      {NULL, "tasks", NULL, NULL, SF3_NEAREST, NULL},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_VEC_IDX("embedding", 3)) "]}", "tasks", NULL, NULL, SF3_NEAREST, NULL},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_VEC_IDX("embedding", 2)) "]}", "tasks", NULL, NULL, SF3_NEAREST,
       "(__name__ ASC, embedding VECTOR<2>)"},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_VEC_IDX("embedding", 2)) "]}", "tasks",
       SF3_F("category", "EQUAL", SF3_S("book")), NULL, SF3_NEAREST, NULL},
      {"{\"indexes\":[" SF3_IDX("tasks", SF3_ASC("category") "," SF3_VEC_IDX("embedding", 2)) "]}", "tasks",
       SF3_F("category", "EQUAL", SF3_S("book")), NULL, SF3_NEAREST, "(category ASC, __name__ ASC, embedding VECTOR<2>)"},
  };
  size_t failures = 0U;
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    if (k_rows[i].file != NULL) sf3_configure(&c, k_rows[i].file);
    char body[8192], want[2048];
    snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"%s\"}]%s%s%s%s%s%s},"
                                 "\"explainOptions\":{}}",
             k_rows[i].coll, k_rows[i].where ? ",\"where\":" : "", k_rows[i].where ? k_rows[i].where : "",
             k_rows[i].order ? ",\"orderBy\":[" : "", k_rows[i].order ? k_rows[i].order : "",
             k_rows[i].order ? "]" : "", k_rows[i].extra);
    femu_slice_t rb;
    uint16_t st = sf3_post(&c, "runQuery", body, &rb);
    bool ok;
    if (k_rows[i].used == NULL) {
      ok = st == 400U && fsc_has(rb, "\"status\":\"FAILED_PRECONDITION\"");
    } else {
      /* Every index of the plan, in order: `{"properties":"(...)","query_scope":"Collection"}` each. */
      size_t n = 0U;
      n += (size_t)snprintf(want + n, sizeof(want) - n, "{\"planSummary\":{\"indexesUsed\":[");
      const char *p = k_rows[i].used;
      bool first = true;
      while (*p != '\0') {
        const char *bar = strchr(p, '|');
        size_t len = bar != NULL ? (size_t)(bar - p) : strlen(p);
        n += (size_t)snprintf(want + n, sizeof(want) - n, "%s{\"properties\":\"%.*s\",\"query_scope\":\"Collection\"}",
                              first ? "" : ",", (int)len, p);
        first = false;
        p += len + (bar != NULL ? 1U : 0U);
      }
      (void)snprintf(want + n, sizeof(want) - n, "]}");
      ok = st == 200U && fsc_has(rb, want);
    }
    if (!ok) fprintf(stderr, "planner row %zu: %u %.*s\n", i, st, (int)rb.len, (const char *)rb.ptr);
    failures += ok ? 0U : 1U;
    sf_close(&c);
  }
  CHECK(failures == 0U);
}

/* The properties over every row:
 * - P0: a sum with an explicit `__name__` order needs an index production does not have: `missingIndexes: refuse`
 *   answers production's INVALID_ARGUMENT, the other policies serve it;
 * - P1: the answer without explain under the emulator profile is the oracle of data: a served query returns it;
 * - P2: only the strict profile with `missingIndexes: refuse` refuses, and only with FAILED_PRECONDITION and an index
 *   text (a plan-only explain answers "no matching index found.");
 * - P3: a refusal that links a composite index is lifted by creating that index through the Admin API, which is
 *   first refused as building (naming it), then served once built, and refused again (deleted) after its delete;
 * - P4: an explained answer carries the metrics (the plan alone for plan-only). */
static FEMU_TEST_NOINLINE void test_strict_firestore_3_pict_index_gate(void) {
  size_t invalid = 0U, refused = 0U, lifted = 0U, served = 0U;
  for (size_t ri = 0U; ri < sizeof(k_sf3_rows) / sizeof(k_sf3_rows[0]); ri++) {
    const sf3_row_t *r = &k_sf3_rows[ri];
    char oracle[16384] = {0};
    femu_slice_t rb;
    uint16_t est;
    {
      sf_ctx_t e;
      sf_open(&e, FEMU_PROFILE_EMULATOR);
      if (r->data) sf3_seed_pict(&e);
      est = sf3_row_post(&e, r, false, &rb);
      snprintf(oracle, sizeof(oracle), "%.*s", (int)rb.len, (const char *)rb.ptr);
      sf_close(&e);
    }
    sf_ctx_t c;
    sf_open(&c, r->policy == SF3_EMULATOR ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT);
    if (r->policy == SF3_REPORT) c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
    if (r->data) sf3_seed_pict(&c);
    uint16_t st = sf3_row_post(&c, r, true, &rb);
    char msg[4096] = {0};
    CHECK(est == 200U);
    if (r->shape == SF3_NAME_DESC && r->kind == SF3_SUM && r->policy == SF3_REFUSE) {
      /* P0 */
      CHECK(st == 400U && fsc_has(rb, "\"status\":\"INVALID_ARGUMENT\"") && fsc_has(rb, " after __name__ and Firestore does not"));
      invalid++;
      sf_close(&c);
      continue;
    }
    if (st != 200U) {
      /* P2 */
      refused++;
      CHECK(r->policy == SF3_REFUSE);
      CHECK(st == 400U && fsc_has(rb, "\"status\":\"FAILED_PRECONDITION\""));
      CHECK(sf3_error_message(rb, msg, sizeof(msg)));
      if (r->explain == SF3_X_PLAN) {
        CHECK(strcmp(msg, "no matching index found.") == 0);
        st = sf3_row_post(&c, r, false, &rb);
        CHECK(st == 400U && sf3_error_message(rb, msg, sizeof(msg)));
      }
      CHECK(sf3_starts(msg, "The query requires a"));
      /* P3 */
      char group[128], admin[2048], url[512], index_path[600], op_path[600];
      if (strstr(msg, "create_composite=") != NULL) {
        CHECK(sf3_link_to_admin(msg, group, sizeof(group), admin, sizeof(admin)));
        snprintf(url, sizeof(url), SF3_DBS "/(default)/collectionGroups/%s/indexes", group);
        lifted++;
        CHECK(sf2_admin(&c, "POST", url, NULL, "owner", admin, &rb) == 200U);
        sf2_index_of(&c, rb, index_path, sizeof(index_path), op_path, sizeof(op_path));
        CHECK(sf3_row_post(&c, r, false, &rb) == 400U);
        CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strstr(msg, "currently building") != NULL);
        CHECK(strstr(msg, strrchr(index_path, '/') + 1) == NULL); /* the id is in the encoded link, not the text */
        sf2_advance(&c, 1500000000LL);
        st = sf3_row_post(&c, r, true, &rb);
        CHECK(st == 200U);
        if (st == 200U && r->explain != SF3_X_NONE) CHECK(fsc_has(rb, "\"explainMetrics\":{\"planSummary\":{"));
        CHECK(sf2_admin(&c, "DELETE", index_path, NULL, "owner", NULL, &rb) == 200U);
        CHECK(sf3_row_post(&c, r, false, &rb) == 400U);
        CHECK(sf3_error_message(rb, msg, sizeof(msg)) &&
              sf3_starts(msg, "The query requires an index. You can create it here:"));
      }
      sf_close(&c);
      continue;
    }
    /* P4 */
    served++;
    if (r->explain != SF3_X_NONE) CHECK(fsc_has(rb, "\"explainMetrics\":{\"planSummary\":{"));
    if (r->explain == SF3_X_PLAN) {
      CHECK(!fsc_has(rb, "\"readTime\"") && !fsc_has(rb, "\"document\"") && !fsc_has(rb, "\"result\""));
    }
    if (r->explain == SF3_X_ANALYZE) CHECK(fsc_has(rb, "\"executionStats\":{"));
    /* P1: the same documents (or results) as the emulator's answer without explain. */
    if (r->explain != SF3_X_PLAN) {
      st = sf3_row_post(&c, r, false, &rb);
      CHECK(st == 200U);
      char got[16384];
      snprintf(got, sizeof(got), "%.*s", (int)rb.len, (const char *)rb.ptr);
      sf3_strip_read_times(got);
      sf3_strip_read_times(oracle);
      if (strcmp(got, oracle) != 0) fprintf(stderr, "row %zu\ngot    %s\noracle %s\n", ri, got, oracle);
      CHECK(strcmp(got, oracle) == 0);
    }
    sf_close(&c);
  }
  /* Every path is taken by several rows. */
  CHECK(invalid >= 1U && refused >= 5U && lifted >= 3U && served >= 10U);
}
