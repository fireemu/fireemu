/* Who may run the owner-only Firestore methods, and what a pipeline leaves in a transaction. */

/* Methods without a rule of their own belong to the owner of a database that has rules, even when the default database has
 * none (the reference's emulator profile answers ListCollectionIds and PartitionQuery there). */
static FEMU_TEST_NOINLINE void test_fs_owner_only_named_database(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  svc.profile.firestore_enterprise = true;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  CHECK(femu_services_set_database_rules(&svc, femu_slice_from_cstr("named-one"), femu_slice_from_cstr(
      "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { match /{path=**} { allow read, write: if true; } } }"),
      NULL, NULL) == FEMU_CEL_OK);
  static const struct { const char *rest, *rpc, *body; } kMethods[] = {
    {":listCollectionIds", "ListCollectionIds", "{}"},
    {":batchWrite", "BatchWrite", "{\"writes\":[]}"},
    {":partitionQuery", "PartitionQuery", "{\"partitionCount\":2,\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\",\"allDescendants\":true}],"
                                          "\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"}}]}}"},
    {":executePipeline", "ExecutePipeline", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/c\"}]}]}}}"},
  };
  static const struct { const char *database; bool ruled; } kDatabases[] = {{"named-one", true}, {"(default)", false}, {"named-two", false}};
  for (size_t d = 0; d < 3; ++d) for (size_t m = 0; m < 4; ++m) for (unsigned owner = 0; owner < 2; ++owner) {
    char path[160], name[128];
    femu_slice_t body;
    bool refused = kDatabases[d].ruled && !owner;
    snprintf(path, sizeof(path), "/v1/projects/p1/databases/%s/documents%s", kDatabases[d].database, kMethods[m].rest);
    uint16_t answer = fsc_req(&svc, &arena, now, "POST", path, "", owner ? "owner" : NULL, kMethods[m].body, &body);
    CHECK(answer == (refused ? 403U : 200U));
    snprintf(name, sizeof(name), "projects/p1/databases/%s%s", kDatabases[d].database, m == 0 || m == 2 ? "/documents" : "");
    uint8_t pb[256], *framed = NULL;
    size_t framed_len = 0U, n = fsc_pb_str(pb, 0U, 1U, name);
    const char *message = NULL;
    uint32_t status = fsc_grpc(&svc, &arena, now, kMethods[m].rpc, owner ? "Bearer owner" : "", pb, n, &message, &framed, &framed_len, NULL);
    CHECK((status == FEMU_GRPC_PERMISSION_DENIED) == refused);
    free(framed);
  }
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}

/* A `documents` source that fails leaves the caller's transaction as it was, wherever it fails. */
static FEMU_TEST_NOINLINE void test_fs_pipeline_documents_reads(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  svc.profile.firestore_enterprise = true;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t body;
  char *doc = malloc(40100);
  CHECK(doc != NULL);
  int head = snprintf(doc, 64, "{\"fields\":{\"v\":{\"stringValue\":\"");
  memset(doc + head, 'x', 40000);
  snprintf(doc + head + 40000, 32, "\"}}}");
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/c/a", "", "owner", doc, &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/c/b", "", "owner", doc, &body) == 200U);
  free(doc);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":beginTransaction", "", "owner", "{}", &body) == 200U);
  femu_json_val_t begun;
  CHECK(femu_json_parse(body, &arena, &begun) == FEMU_JSON_OK);
  const femu_json_val_t *id = femu_json_object_get(&begun, femu_slice_from_cstr("transaction"));
  CHECK(id && id->kind == FEMU_JSON_STRING);
  char request[512];
  snprintf(request, sizeof(request), "{\"transaction\":\"%.*s\",\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"documents\","
           "\"args\":[{\"referenceValue\":\"/c/a\"},{\"referenceValue\":\"/c/b\"}]}]}}}", (int)id->u.str_val.len, (const char *)id->u.str_val.ptr);
  extern void femu_test_fail_pipeline_allocation(unsigned site);
  femu_test_fail_pipeline_allocation(15);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) != 200U);
  CHECK(svc.txs[0].read_key_count == 0);
  unsigned failed = 0;
  bool answered = false;
  for (size_t limit = 8192; limit <= 1048576 && !answered; limit += 4096) {
    femu_arena_t small;
    CHECK(femu_arena_init_bounded(&small, 0U, limit));
    answered = fsc_req(&svc, &small, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U;
    failed += !answered;
    CHECK(answered ? svc.txs[0].read_key_count == 2 : svc.txs[0].read_key_count == 0 || svc.txs[0].read_key_count == 2);
    femu_arena_destroy(&small);
  }
  CHECK(answered && failed > 10);

  /* Many paths, the first repeated one named. */
  enum { PATHS = 20000 };
  char *many = malloc(PATHS * 40U + 256U);
  CHECK(many != NULL);
  size_t len = (size_t)snprintf(many, 256U, "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"documents\",\"args\":[");
  for (unsigned i = 0; i < PATHS; ++i) {
    unsigned at = i == 19000 ? 7 : i == 19500 ? 3 : i; /* /d/7 is repeated first */
    len += (size_t)snprintf(many + len, 64U, "%s{\"referenceValue\":\"/d/%u\"}", i ? "," : "", at);
  }
  snprintf(many + len, 64U, "]}]}}}");
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", many, &body) == 400U);
  free(many);
  CHECK(fsc_has(body, "Duplicate path '/d/7' specified in document stage."));
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}

/* A stored timestamp has no part below a microsecond, whichever request writes it and however deep it lies. */
static FEMU_TEST_NOINLINE void test_fs_stored_micros(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  svc.profile.firestore_enterprise = true;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
#define STAMP(digits) "{\"timestampValue\":\"1969-12-31T23:59:59." digits "Z\"}"
#define FIELDS(digits) "\"fields\":{\"n\":{\"integerValue\":\"7\"},\"t\":" STAMP(digits) ",\"d\":{\"mapValue\":{\"fields\":{\"a\":" \
  "{\"arrayValue\":{\"values\":[{\"stringValue\":\"s\"}," STAMP(digits) "]}}}}}}"
#define NAME "projects/p1/databases/(default)/documents/m/"
  static const struct { const char *method, *path, *query, *body; } writes[] = {
    {"PATCH", FSC_DOCS "/m/patch", "", "{" FIELDS("500000999") "}"},
    {"PATCH", FSC_DOCS "/m/mask", "updateMask.fieldPaths=t&updateMask.fieldPaths=n&updateMask.fieldPaths=d", "{" FIELDS("500000999") "}"},
    {"POST", FSC_DOCS "/m", "documentId=create", "{" FIELDS("500000999") "}"},
    {"POST", FSC_DOCS ":commit", "", "{\"writes\":[{\"update\":{\"name\":\"" NAME "commit\"," FIELDS("500000999") "}}]}"},
    {"POST", FSC_DOCS ":batchWrite", "", "{\"writes\":[{\"update\":{\"name\":\"" NAME "batch\"," FIELDS("500000999") "}}]}"},
  };
  static const char *const names[] = {"patch", "mask", "create", "commit", "batch"};
  femu_slice_t body;
  char path[64];
  for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
    CHECK(fsc_req(&svc, &arena, now, writes[i].method, writes[i].path, writes[i].query, "owner", writes[i].body, &body) == 200U);
    snprintf(path, sizeof(path), FSC_DOCS "/m/%s", names[i]);
    CHECK(fsc_req(&svc, &arena, now, "GET", path, "", "owner", "", &body) == 200U);
    CHECK(fsc_has(body, "\"t\":" STAMP("500")) && fsc_has(body, "{\"stringValue\":\"s\"}," STAMP("500")));
    CHECK(fsc_has(body, "\"n\":{\"integerValue\":\"7\"}") && !fsc_has(body, "999"));
  }
  /* The same write again changes nothing, so the document keeps its time. */
  femu_i128_t later = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 60, 0U);
  femu_json_val_t before, after;
  const femu_json_val_t *was, *is;
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/patch", "", "owner", "", &body) == 200U);
  CHECK(femu_json_parse(body, &arena, &before) == FEMU_JSON_OK);
  CHECK(fsc_req(&svc, &arena, later, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" NAME "patch\"," FIELDS("500000001") "}}]}", &body) == 200U);
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/m/patch", "", "owner", "", &body) == 200U);
  CHECK(femu_json_parse(body, &arena, &after) == FEMU_JSON_OK);
  was = femu_json_object_get(&before, femu_slice_from_cstr("updateTime"));
  is = femu_json_object_get(&after, femu_slice_from_cstr("updateTime"));
  CHECK(was && is && femu_slice_eq(was->u.str_val, is->u.str_val));

  /* A rule sees the value as it is stored, through either name for it. */
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(
      "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { match /ruled/{id} { allow read, write: if "
      "request.resource.data.t.nanos() == 500000000 && request.resource.data.t == "
      "getAfter(/databases/$(db)/documents/ruled/$(id)).data.t; } } }"), NULL, NULL) == FEMU_CEL_OK);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/ruled", "documentId=create", NULL, "{" FIELDS("500000999") "}", &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/ruled/patch", "", NULL, "{" FIELDS("500000999") "}", &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/ruled/patch", "", NULL, "{" FIELDS("500001") "}", &body) == 403U);

  /* Array transforms compare and keep elements as stored: two of the three are one, and any of them removes it. */
#define TRANSFORM(op, values) "{\"writes\":[{\"transform\":{\"document\":\"" NAME "set\",\"fieldTransforms\":[{\"fieldPath\":\"a\",\"" op \
  "\":{\"values\":[" values "]}}]}}]}"
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                TRANSFORM("appendMissingElements", STAMP("500000001") "," STAMP("500000999") "," STAMP("500001")), &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/set", "", "owner", "", &body) == 200U);
  CHECK(fsc_has(body, "[" STAMP("500") "," STAMP("500001") "]"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                TRANSFORM("removeAllFromArray", STAMP("500000777")), &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/set", "", "owner", "", &body) == 200U);
  CHECK(fsc_has(body, "[" STAMP("500001") "]"));
#undef TRANSFORM
#undef NAME
#undef FIELDS
#undef STAMP
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}
