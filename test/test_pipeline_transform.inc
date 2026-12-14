static FEMU_TEST_NOINLINE void test_fs_enterprise_pipeline_transform(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  svc.profile.firestore_enterprise = true;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t body;
  const char *doc = "{\"fields\":{\"v\":{\"integerValue\":\"2\"},\"nested\":{\"mapValue\":{\"fields\":{\"x\":{\"booleanValue\":true}}}},\"a\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"4\"},{\"integerValue\":\"5\"}]}},\"vec\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1}]}}}}}}}";
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pipe/a", "", "owner", doc, &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pipe/b", "", "owner", doc, &body) == 200U);
  static const struct { const char *stage, *expected, *absent; } cases[] = {
    {"{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"greater_than\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"2\"}]}}]}", "executionTime", "results"},
    {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"y\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"1\"}]}}}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"nested\"}]}", "\"y\":{\"integerValue\":\"3\"}", "\"nested\""},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"n\":{\"functionValue\":{\"name\":\"sum\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}},{\"mapValue\":{}}]}", "\"n\":{\"integerValue\":\"4\"}", "createTime"},
    {"{\"name\":\"distinct\",\"args\":[{\"mapValue\":{\"fields\":{\"k\":{\"fieldReferenceValue\":\"v\"}}}}]}", "\"k\":{\"integerValue\":\"2\"}", "},{"},
    {"{\"name\":\"unnest\",\"args\":[{\"fieldReferenceValue\":\"a\"},{\"fieldReferenceValue\":\"item\"}]}", "\"item\":{\"integerValue\":\"5\"}", "\"error\""},
    {"{\"name\":\"replace_with\",\"args\":[{\"fieldReferenceValue\":\"nested\"}]}", "\"x\":{\"booleanValue\":true}", "createTime"},
    {"{\"name\":\"sample\",\"args\":[{\"integerValue\":\"0\"},{\"stringValue\":\"documents\"}]}", "executionTime", "results"},
    {"{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}]}}]},{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"n\":{\"functionValue\":{\"name\":\"count\"}}}}},{\"mapValue\":{}}]}", "\"n\":{\"integerValue\":\"4\"}", "createTime"},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":2}]}}}}},{\"stringValue\":\"euclidean\"}],\"options\":{\"limit\":{\"integerValue\":\"1\"},\"distance_field\":{\"fieldReferenceValue\":\"d\"}}}", "\"d\":{\"doubleValue\":1", "},{\"name\""},
    {"{\"name\":\"search\",\"options\":{\"query\":{\"functionValue\":{\"name\":\"document_matches\",\"args\":[{\"stringValue\":\"coffee\"}]}}}}", "FS_TEXT_INDEX", "results"}
  };
  for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
    char request[2048];
    CHECK(snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},%s]}}}", cases[i].stage) > 0);
    unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body);
    if (!fsc_has(body, cases[i].expected)) fprintf(stderr, "Stage %zu returned %.*s\n", i, (int)body.len, body.ptr);
    CHECK(code == (i == 9 ? 400U : 200U));
    CHECK(fsc_has(body, cases[i].expected) && !fsc_has(body, cases[i].absent));
  }
  const char *catalog = "[{\"index\":{\"name\":\"projects/p1/databases/(default)/collectionGroups/pipe/indexes/words\",\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"title\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\",\"matchType\":\"MATCH_GLOBALLY\"}]}}}]},\"xFirebaseTestd\":{\"state\":\"READY\"}}]";
  femu_json_val_t entries;
  CHECK(femu_json_parse(femu_slice_from_cstr(catalog), &arena, &entries) == FEMU_JSON_OK);
  svc.fs_text_indexes = &entries;
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/book/a", "", "owner", "{\"fields\":{\"title\":{\"stringValue\":\"Hot Coffee!\"}}}", &body) == 200U);
  const char *search = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/book\"}]},{\"name\":\"search\",\"options\":{\"query\":{\"functionValue\":{\"name\":\"document_matches\",\"args\":[{\"stringValue\":\"coffee\"}]}}}}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", search, &body) == 400U);
  char matching[512];
  CHECK(snprintf(matching, sizeof(matching), "%s", catalog) > 0);
  memcpy(strstr(matching, "/pipe/"), "/book", 5);
  CHECK(femu_json_parse(femu_slice_from_cstr(matching), &arena, &entries) == FEMU_JSON_OK);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", search, &body) == 200U);
  CHECK(fsc_has(body, "/book/a"));
  svc.fs_text_indexes = NULL;

  const char *expressions = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"quotient\":{\"functionValue\":{\"name\":\"divide\",\"args\":[{\"integerValue\":\"7\"},{\"fieldReferenceValue\":\"v\"}]}},\"modulo\":{\"functionValue\":{\"name\":\"mod\",\"args\":[{\"integerValue\":\"7\"},{\"fieldReferenceValue\":\"v\"}]}},\"absent\":{\"functionValue\":{\"name\":\"equal\",\"args\":[{\"fieldReferenceValue\":\"noSuch\"},{\"fieldReferenceValue\":\"missing\"}]}},\"incomparable\":{\"functionValue\":{\"name\":\"greater_than\",\"args\":[{\"stringValue\":\"x\"},{\"integerValue\":\"1\"}]}},\"choice\":{\"functionValue\":{\"name\":\"conditional\",\"args\":[{\"functionValue\":{\"name\":\"regex_contains\",\"args\":[{\"stringValue\":\"abc\"},{\"stringValue\":\"b\"}]}},{\"integerValue\":\"9\"},{\"integerValue\":\"0\"}]}},\"nested\":{\"functionValue\":{\"name\":\"map_get\",\"args\":[{\"fieldReferenceValue\":\"nested\"},{\"stringValue\":\"x\"}]}},\"length\":{\"functionValue\":{\"name\":\"array_length\",\"args\":[{\"fieldReferenceValue\":\"a\"}]}},\"time\":{\"functionValue\":{\"name\":\"timestamp_to_unix_seconds\",\"args\":[{\"functionValue\":{\"name\":\"unix_seconds_to_timestamp\",\"args\":[{\"integerValue\":\"123\"}]}}]}}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", expressions, &body) == 200U);
  CHECK(fsc_has(body, "\"quotient\":{\"integerValue\":\"3\"}"));
  CHECK(fsc_has(body, "\"modulo\":{\"integerValue\":\"1\"}"));
  CHECK(fsc_has(body, "\"absent\":{\"booleanValue\":true}"));
  CHECK(fsc_has(body, "\"incomparable\":{\"booleanValue\":false}"));
  CHECK(fsc_has(body, "\"choice\":{\"integerValue\":\"9\"}"));
  CHECK(fsc_has(body, "\"nested\":{\"booleanValue\":true}"));
  CHECK(fsc_has(body, "\"length\":{\"integerValue\":\"2\"}"));
  CHECK(fsc_has(body, "\"time\":{\"integerValue\":\"123\"}"));
  const char *grouped = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"unique\":{\"functionValue\":{\"name\":\"count_distinct\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}},\"items\":{\"functionValue\":{\"name\":\"array_agg\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}},{\"mapValue\":{\"fields\":{\"k\":{\"fieldReferenceValue\":\"v\"}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", grouped, &body) == 200U);
  CHECK(fsc_has(body, "\"unique\":{\"integerValue\":\"1\"}"));
  CHECK(fsc_has(body, "\"items\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"2\"},{\"integerValue\":\"2\"}]}}"));
  CHECK(fsc_has(body, "\"k\":{\"integerValue\":\"2\"}"));

  FILE *matrix = fopen("verification/pict/enterprise-transform.tsv", "r");
  char line[128];
  CHECK(matrix && fgets(line, sizeof(line), matrix));
  unsigned tested = 0;
  while (fgets(line, sizeof(line), matrix)) {
    char op[32], before[8], after[8], request[2048];
    CHECK(sscanf(line, "%31s %7s %7s", op, before, after) == 3);
    const char *limit = "{\"name\":\"limit\",\"args\":[{\"integerValue\":\"1\"}]}";
    const char *step = NULL;
    size_t expected = strcmp(before, "one") == 0 ? 1 : 2;
    if (!strcmp(op, "add_fields")) step = "{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"y\":{\"fieldReferenceValue\":\"v\"}}}}]}";
    else if (!strcmp(op, "remove_fields")) step = "{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}";
    else if (!strcmp(op, "union")) {
      step = "{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}]}}]}";
      expected += 2;
    } else {
      for (size_t k = 0; k < 9; ++k) {
        char prefix[64];
        CHECK(snprintf(prefix, sizeof(prefix), "{\"name\":\"%s\"", op) > 0);
        if (!strncmp(cases[k].stage, prefix, strlen(prefix))) step = cases[k].stage;
      }
      if (!strcmp(op, "where") || !strcmp(op, "sample")) expected = 0;
      if (!strcmp(op, "unnest")) expected *= 2;
      if (!strcmp(op, "distinct") || !strcmp(op, "aggregate") || !strcmp(op, "find_nearest")) expected = 1;
    }
    bool pre = !strcmp(before, "one"), post = !strcmp(after, "one");
    if (post && expected) expected = 1;
    CHECK(step && snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},%s%s%s%s%s]}}}",
                           pre ? limit : "", pre ? "," : "", step, post ? "," : "", post ? limit : "") > 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
    femu_json_val_t parsed;
    CHECK(femu_json_parse(body, &arena, &parsed) == FEMU_JSON_OK && parsed.kind == FEMU_JSON_ARRAY && parsed.u.array_val.count == 1);
    const femu_json_val_t *results = femu_json_object_get(parsed.u.array_val.items, femu_slice_from_cstr("results"));
    CHECK(expected ? results && results->kind == FEMU_JSON_ARRAY && results->u.array_val.count == expected : !results);
    ++tested;
  }
  CHECK(fclose(matrix) == 0 && tested == 20);

  /* Send a nested comparison over the protobuf transport, checking both filter outcomes. */
  for (unsigned threshold = 1; threshold <= 2; ++threshold) {
    uint8_t value[128], call[128], stage[256], pipeline[512], wrapped[600], request[768];
    size_t vn = m5_pb_cstr(value, 5, "/pipe"), sn = m5_pb_cstr(stage, 1, "collection");
    sn += m5_pb_bytes(stage + sn, 2, value, vn);
    size_t pn = m5_pb_bytes(pipeline, 1, stage, sn), cn = m5_pb_cstr(call, 1, "greater_than");
    vn = m5_pb_cstr(value, 19, "v");
    cn += m5_pb_bytes(call + cn, 2, value, vn);
    vn = m5_pb_val_int(value, threshold);
    cn += m5_pb_bytes(call + cn, 2, value, vn);
    vn = m5_pb_bytes(value, 20, call, cn);
    sn = m5_pb_cstr(stage, 1, "where");
    sn += m5_pb_bytes(stage + sn, 2, value, vn);
    pn += m5_pb_bytes(pipeline + pn, 1, stage, sn);
    size_t wn = m5_pb_bytes(wrapped, 1, pipeline, pn), rn = m5_pb_cstr(request, 1, "projects/p1/databases/(default)");
    rn += m5_pb_bytes(request + rn, 2, wrapped, wn);
    uint32_t status = 99;
    const char *message = NULL;
    uint8_t *framed = NULL;
    size_t size = 0;
    bool mutated = false;
    CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
          femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(request, rn), now, &arena, &status, &message, &framed, &size, &mutated));
    CHECK(!mutated && status == 0 && framed && fsc_has(femu_slice_from_bytes(framed, size), "/pipe/a") == (threshold == 1));
    free(framed);
  }
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}
