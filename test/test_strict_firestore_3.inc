/* Compatibility regressions for the third strict Firestore unit: production's composite index rules (the planner of
   reference `index.rs`, the refusal texts of `index_messages.rs`, the catalog of `local.rs` `planning_indexes`).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE_3 and in
   test/suites/46-strict-firestore-3.suite. */

#include "femu_fs_index.h"

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_3(X) \
  X(test_strict_firestore_3_configured_composite_serves)

#define SF3_DBS "/v1/projects/p1/databases"
#define SF3_LINK "https://console.firebase.google.com/v1/r/project/p1/firestore/indexes?create_composite="

static uint16_t sf3_run_query(sf_ctx_t *c, const char *query_json, femu_slice_t *rb) {
  char body[8192];
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s}", query_json);
  return fsc_req(&c->svc, &c->arena, c->now, "POST", SF3_DBS "/(default)/documents:runQuery", "", "owner", body, rb);
}

static void sf3_configure(sf_ctx_t *c, const char *file) {
  char err[512] = {0};
  CHECK(femu_fs_admin_configure_indexes(&c->svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(file),
                                        "firestore.indexes.json", err, sizeof(err)));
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
  CHECK(fsc_has(rb, "The query requires an index. You can create it here: " SF3_LINK));
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 400U);
  sf3_configure(&c, k_file);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 200U);
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 200U);
  sf_close(&c);

  sf_open(&c, FEMU_PROFILE_EMULATOR);
  CHECK(sf3_run_query(&c, SF3_EQ_THEN_ORDER, &rb) == 200U);
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 200U);
  sf_close(&c);
}
