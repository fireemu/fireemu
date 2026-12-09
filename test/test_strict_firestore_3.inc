/* Compatibility regressions for the third strict Firestore unit: production's composite index rules (the planner of
   reference `index.rs`, the refusal texts of `index_messages.rs`, the catalog of `local.rs` `planning_indexes`) and
   Explain (`service/explain.rs`). test/test_main.c includes this file; each suite here is listed in
   FEMU_TEST_SUITES_STRICT_FIRESTORE_3 and in test/suites/46-strict-firestore-3.suite. */

#include "femu_fs_index.h"

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_3(X) \
  X(test_strict_firestore_3_configured_composite_serves) \
  X(test_strict_firestore_3_message_goldens) \
  X(test_strict_firestore_3_admin_index_lifecycle) \
  X(test_strict_firestore_3_field_overrides) \
  X(test_strict_firestore_3_override_refusals) \
  X(test_strict_firestore_3_explain_query) \
  X(test_strict_firestore_3_explain_aggregation) \
  X(test_strict_firestore_3_grpc_explain_and_gate) \
  X(test_strict_firestore_3_grpc_admin) \
  X(test_strict_firestore_3_decode_texts) \
  X(test_strict_firestore_3_explain_options) \
  X(test_strict_firestore_3_config_keys) \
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
  sf3_configure(&c, k_file);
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
    size_t rn = fsc_pb_str(ref, 0U, 2U, field);
    size_t vn = m5_pb_varint_field(value, 2U, v);           /* Value.integer_value */
    size_t ffn = fsc_pb_bytes(ff, 0U, 1U, ref, rn);         /* FieldFilter.field */
    ffn += m5_pb_varint_field(ff + ffn, 2U, 5U);            /* FieldFilter.op = EQUAL */
    ffn = fsc_pb_bytes(ff, ffn, 3U, value, vn);             /* FieldFilter.value */
    size_t fin = fsc_pb_bytes(filter, 0U, 2U, ff, ffn);     /* Filter.field_filter */
    n = fsc_pb_bytes(sq, n, 3U, filter, fin);
  }
  if (order != NULL) {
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
    CHECK(sf3_grpc(&c, "RunQuery", req, n, &msg, NULL) == 3U);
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
    CHECK(sf3_grpc(&c, "RunAggregationQuery", req, n, &msg, NULL) == 3U);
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
                                            "projects/p1/databases/a\x7f" "b", "projects/p1/databases/a\xc2\x85" "b",
                                            "projects/p1/databases/\xff"};
  for (size_t i = 0U; i < sizeof(k_bad_names) / sizeof(k_bad_names[0]); i++) {
    n = fsc_pb_str(req, 0U, 1U, k_bad_names[i]);
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, NULL) == 3U);
    CHECK(sf3_starts(msg, i < 8U ? "\"" : "The name") && strstr(msg, " is not a valid database name.") != NULL);
  }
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
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", k_trunc, sizeof(k_trunc), &msg, NULL) == 3U);
    static const uint8_t k_varint_name[] = {0x08U, 0x01U};
    CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", k_varint_name, sizeof(k_varint_name), &msg, NULL) == 3U);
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
  /* DeleteDatabase, refused while protected, then served. */
  n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/grpc-a");
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "DeleteDatabase", "owner", req, n, &msg, NULL) == 9U);
  CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/grpc-a", "updateMask=deleteProtectionState", "owner",
                  "{\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\"}", &rb) == 200U);
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "DeleteDatabase", "owner", req, n, &msg, &out) == 0U);
  CHECK(sf3_admin_grpc(&c, SF3_ADMIN, "GetDatabase", "owner", req, n, &msg, NULL) == 5U);
  sf_close(&c);
}

/* Reference `decode.rs` (`DecodeError::Refused`), `query_messages.rs` and `query.rs`: the strict profile answers a
 * refused query with production's text; the emulator profile keeps its generic text (and serves the empty `or` and a
 * cursor over the implied order). */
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
      {SF3_Q(",\"offset\":-1"), "offset is negative", 400U},
      {SF3_Q(",\"limit\":-1"), "limit is negative", 400U},
      {SF3_Q(",\"limit\":{\"value\":-2}"), "limit is negative", 400U},
      /* The empty `or`, nested or not; the empty `and` is served. */
      {SF3_Q(",\"where\":{\"compositeFilter\":{\"op\":\"OR\",\"filters\":[]}}"),
       "Composite filter must have at least one sub-filter.", 200U},
      {SF3_Q(",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[{\"compositeFilter\":{\"op\":\"OR\","
             "\"filters\":[]}}]}}"),
       "Composite filter must have at least one sub-filter.", 200U},
      {SF3_Q(",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[]}}"), NULL, 200U},
      /* A cursor positions against the explicit order only. */
      {SF3_Q(",\"orderBy\":[{\"field\":{\"fieldPath\":\"n\"}}],\"startAt\":{\"values\":[{\"integerValue\":\"1\"},"
             "{\"referenceValue\":\"projects/p1/databases/(default)/documents/qn/d1\"}]}"),
       "Cursor has too many values.", 200U},
      {SF3_Q(",\"startAt\":{\"values\":[{\"referenceValue\":\"projects/p1/databases/(default)/documents/qn/d1\"}]}"),
       "Cursor has too many values.", 200U},
      {SF3_Q(",\"orderBy\":[{\"field\":{\"fieldPath\":\"n\"}}],\"endAt\":{\"values\":[{\"integerValue\":\"1\"}]}"), NULL,
       200U},
      {SF3_Q(",\"where\":{\"fieldFilter\":{" SF3_FIELD ",\"op\":\"GREATER_THAN\"," SF3_VALUE "}},\"startAt\":{\"values\":["
             "{\"integerValue\":\"2\"}]}"),
       "Cursor has too many values.", 200U},
      {SF3_Q(",\"orderBy\":[{\"field\":{\"fieldPath\":\"n\"}}],\"startAt\":{\"values\":[{\"integerValue\":\"1\"},"
             "{\"integerValue\":\"2\"},{\"integerValue\":\"3\"}]}"),
       "Cursor has too many values.", 400U},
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
    if (st == 400U) CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strcmp(msg, "Invalid argument") == 0);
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
      CHECK(sf3_error_message(rb, msg, sizeof(msg)) && strcmp(msg, "Invalid argument") == 0);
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
      CHECK(gmsg != NULL && strcmp(gmsg, strict ? "limit is negative" : "Invalid RunQueryRequest") == 0);
      qn = sn + m5_pb_varint_field(sq + sn, 6U, (uint64_t)(int64_t)-3);
      CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, qn, -1), &gmsg, NULL) == 3U);
      CHECK(gmsg != NULL && strcmp(gmsg, strict ? "offset is negative" : "Invalid RunQueryRequest") == 0);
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
      CHECK(gmsg != NULL && strcmp(gmsg, strict ? "Unknown FieldFilter operator." : "Invalid RunQueryRequest") == 0);
      size_t un = fsc_pb_bytes(uf, 0U, 2U, ref, rn);
      fin = fsc_pb_bytes(filter, 0U, 3U, uf, un);
      qn = fsc_pb_bytes(sq, sn, 3U, filter, fin);
      CHECK(sf3_grpc(&c, "RunQuery", req, sf3_pb_run_query(req, sq, qn, -1), &gmsg, NULL) == 3U);
      CHECK(gmsg != NULL && strcmp(gmsg, strict ? "Unknown UnaryFilter operator." : "Invalid RunQueryRequest") == 0);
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
    {SF3_COLLECTION, SF3_EQ_ORDER, SF3_COUNT, SF3_X_ANALYZE, SF3_EMULATOR, false},
    {SF3_GROUP, SF3_EQ_RANGE, SF3_SUM, SF3_X_PLAN, SF3_REFUSE, false},
    {SF3_GROUP, SF3_OR_EQ, SF3_COUNT, SF3_X_NONE, SF3_REPORT, false},
    {SF3_COLLECTION, SF3_OR_EQ, SF3_SUM, SF3_X_PLAN, SF3_EMULATOR, true},
    {SF3_GROUP, SF3_ARRAY_ORDER, SF3_SUM, SF3_X_PLAN, SF3_REPORT, false},
    {SF3_GROUP, SF3_OR_EQ, SF3_QUERY, SF3_X_ANALYZE, SF3_REFUSE, true},
    {SF3_GROUP, SF3_EQ_RANGE, SF3_COUNT, SF3_X_NONE, SF3_EMULATOR, false},
    {SF3_GROUP, SF3_NAME_DESC, SF3_COUNT, SF3_X_NONE, SF3_REPORT, true},
    {SF3_GROUP, SF3_TWO_RANGES, SF3_SUM, SF3_X_NONE, SF3_EMULATOR, false},
    {SF3_GROUP, SF3_EQ_RANGE, SF3_QUERY, SF3_X_PLAN, SF3_REPORT, false},
    {SF3_COLLECTION, SF3_NAME_DESC, SF3_QUERY, SF3_X_PLAN, SF3_REFUSE, false},
    {SF3_COLLECTION, SF3_NAME_DESC, SF3_SUM, SF3_X_ANALYZE, SF3_EMULATOR, true},
    {SF3_COLLECTION, SF3_TWO_ORDERS_S, SF3_COUNT, SF3_X_PLAN, SF3_REFUSE, false},
    {SF3_GROUP, SF3_SINGLE_EQ, SF3_COUNT, SF3_X_ANALYZE, SF3_EMULATOR, true},
    {SF3_COLLECTION, SF3_SINGLE_EQ, SF3_SUM, SF3_X_PLAN, SF3_REPORT, false},
    {SF3_COLLECTION, SF3_TWO_RANGES, SF3_COUNT, SF3_X_PLAN, SF3_REPORT, true},
    {SF3_COLLECTION, SF3_ARRAY_ORDER, SF3_COUNT, SF3_X_NONE, SF3_EMULATOR, true},
    {SF3_COLLECTION, SF3_EQ_ORDER, SF3_SUM, SF3_X_PLAN, SF3_REPORT, true},
    {SF3_GROUP, SF3_TWO_RANGES, SF3_QUERY, SF3_X_ANALYZE, SF3_REFUSE, true},
    {SF3_COLLECTION, SF3_TWO_ORDERS_S, SF3_SUM, SF3_X_ANALYZE, SF3_REPORT, false},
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

/* The properties over every row:
 * - P0: a query the other checks refuse is refused alike under every policy (the gate plans valid queries only);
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
    if (est != 200U) {
      /* P0: a query the other checks refuse is theirs: refused alike, never with an index text. */
      CHECK(st == est && !fsc_has(rb, "FAILED_PRECONDITION"));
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
