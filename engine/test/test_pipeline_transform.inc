#include "femu_fs_pipeline_dml_rules.h"
#include "femu_fs_pipeline.h"
#include "femu_config.h"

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
  femu_http_header_t headers[2];
  const char *rpc = "/google.firestore.v1.Firestore/ExecutePipeline";
  CHECK(!femu_services_grpc_error_headers(rpc, FEMU_GRPC_INTERNAL, "other", headers));
  CHECK(!femu_services_grpc_error_headers("/google.firestore.v1.Firestore/RunQuery", FEMU_GRPC_INVALID_ARGUMENT, "other", headers));
  const char *doc = "{\"fields\":{\"v\":{\"integerValue\":\"2\"},\"nested\":{\"mapValue\":{\"fields\":{\"x\":{\"booleanValue\":true}}}},\"a\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"4\"},{\"integerValue\":\"5\"}]}},\"vec\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1}]}}}}}}}";
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pipe/a", "", "owner", doc, &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pipe/b", "", "owner", doc, &body) == 200U);
  /* The client must not acquire the subquery's collection group with owner privileges. */
  const char *correlated = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}],\"options\":{}},{\"name\":\"let\",\"args\":[{\"mapValue\":{\"fields\":{\"parent_key\":{\"fieldReferenceValue\":\"key\"}}}}],\"options\":{}},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"key\":{\"fieldReferenceValue\":\"key\"},\"child\":{\"functionValue\":{\"name\":\"scalar\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection_group\",\"args\":[{\"referenceValue\":\"\"},{\"stringValue\":\"scalar_child_20261030\"}],\"options\":{}},{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"equal\",\"args\":[{\"fieldReferenceValue\":\"parentKey\"},{\"variableReferenceValue\":\"parent_key\"}]}}],\"options\":{}},{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"equal\",\"args\":[{\"fieldReferenceValue\":\"value\"},{\"stringValue\":\"child-a\"}]}}],\"options\":{}},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"value\":{\"fieldReferenceValue\":\"value\"}}}}],\"options\":{}}]}}]}}}}}],\"options\":{}}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", NULL, correlated, &body) == 403U);
#define R2_SOURCE(path) "{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/" path "\"}]},"
#define R2_SELECT(fields) "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{" fields "}}}]}"
#define R2_SCALAR(stages) "{\"functionValue\":{\"name\":\"scalar\",\"args\":[{\"pipelineValue\":{\"stages\":[" stages "]}}]}}"
#define R2_LIMIT "{\"name\":\"limit\",\"args\":[{\"integerValue\":\"1\"}]},"
#define R2_VAR "{\"variableReferenceValue\":\"x\"}"
#define R2_LET "{\"name\":\"let\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"integerValue\":\"77\"}}}}]},"
#define R2_ORDER "{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"__name__\"}}}}]},"
#define R2_NAME R2_SCALAR(R2_SOURCE("pipe") R2_ORDER R2_LIMIT R2_SELECT("\"__name__\":{\"fieldReferenceValue\":\"__name__\"}"))
#define R2_RUN(auth, stages) fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", auth, "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[" stages "]}}}", &body)
  for (unsigned strict = 0; strict < 2; ++strict) {
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    const char *expressions[] = {R2_NAME,
      "{\"functionValue\":{\"name\":\"and\",\"args\":[{\"booleanValue\":false}," R2_NAME "]}}",
      "{\"functionValue\":{\"name\":\"or\",\"args\":[{\"booleanValue\":true}," R2_NAME "]}}"};
    for (unsigned empty = 0; empty < 2; ++empty) {
      for (size_t i = 0; i < 3; ++i) {
        char request[2048];
        snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[" R2_SOURCE("%s") R2_SELECT("\"r\":%s") "]}}}", empty ? "empty" : "pipe", expressions[i]);
        CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", NULL, request, &body) == 403U);
      }
    }
    CHECK(R2_RUN("owner", R2_SOURCE("empty") R2_SELECT("\"r\":" R2_SCALAR(R2_SOURCE("pipe") R2_SELECT("\"v\":" R2_NAME)))) == 501U);
    CHECK(fsc_has(body, "scalar"));
    CHECK(R2_RUN("owner", R2_SOURCE("empty") R2_SELECT("\"r\":" R2_SCALAR(R2_SOURCE("pipe") "{\"name\":\"aggregate\",\"args\":[]}"))) == 501U);
    CHECK(fsc_has(body, "single-field select"));
    CHECK(R2_RUN("owner", R2_SOURCE("empty") R2_SELECT("\"r\":" R2_SCALAR(R2_SOURCE("pipe") R2_SELECT("\"a\":{\"integerValue\":1},\"b\":{\"integerValue\":2}")))) == 501U);
    CHECK(fsc_has(body, "scalar"));
    CHECK(R2_RUN("owner", R2_SOURCE("empty") R2_SELECT("\"r\":" R2_SCALAR(R2_SOURCE("pipe") R2_SELECT("\"v\":" R2_VAR)))) == 501U);
    CHECK(R2_RUN("owner", R2_SOURCE("empty") R2_LET "{\"name\":\"distinct\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]}," R2_SELECT("\"r\":" R2_VAR)) == 501U);
    CHECK(R2_RUN("owner", R2_SOURCE("empty") R2_LET "{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"n\":{\"functionValue\":{\"name\":\"sum\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}},{\"mapValue\":{}}]}," R2_SELECT("\"r\":" R2_VAR)) == 501U);
    CHECK(R2_RUN("owner", R2_SOURCE("pipe") R2_LET R2_SELECT("\"r\":{\"functionValue\":{\"name\":\"array_transform\",\"args\":[{\"fieldReferenceValue\":\"a\"},{\"stringValue\":\"x\"}," R2_SCALAR(R2_SOURCE("pipe") R2_LIMIT R2_SELECT("\"v\":" R2_VAR)) "]}}")) == 200U);
    CHECK(fsc_has(body, "\"integerValue\":\"4\"") && !fsc_has(body, "\"77\""));
  }
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
      "{\"newTransaction\":{\"readWrite\":{}},\"structuredPipeline\":{\"pipeline\":{\"stages\":[" R2_SOURCE("pipe") R2_SELECT("\"r\":" R2_NAME) "]}}}", &body) == 200U);
  CHECK(fsc_has(body, "\"referenceValue\":\"" FSC_NAME "/pipe/a\""));
  size_t reads = 0;
  for (size_t i = 0; i < svc.tx_capacity; ++i)
    if (svc.txs[i].state == FEMU_TX_SLOT_ACTIVE_RW) reads += svc.txs[i].query_count;
  CHECK(reads == 2U);
#undef R2_RUN
#undef R2_NAME
#undef R2_ORDER
#undef R2_LET
#undef R2_VAR
#undef R2_LIMIT
#undef R2_SCALAR
#undef R2_SELECT
#undef R2_SOURCE
  for (unsigned snake = 0; snake < 2; ++snake) {
    char request[768];
    const char *values[] = {
      snake ? "{\"timestamp_value\":\"2026-01-01T00:00:00\"}" : "{\"timestampValue\":\"2026-01-01T00:00:00\"}",
      snake ? "{\"array_value\":{\"values\":\"q\"}}" : "{\"arrayValue\":{\"values\":\"q\"}}"
    };
    for (size_t i = 0; i < 2; ++i) {
      snprintf(request, sizeof(request), "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/pipe/z\",\"fields\":{\"a\":{\"integerValue\":\"1\"},\"b\":%s}}}]}", values[i]);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", request, &body) == 400U);
      CHECK(fsc_has(body, i ? "value.array_value.values" : "value.timestamp_value"));
    }
    snprintf(request, sizeof(request), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"pipe\"}],\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":{\"%s\":{\"fields\":{\"__type__\":{\"%s\":\"__vector__\"},\"value\":{\"%s\":{\"values\":[{\"%s\":\"NaN\"}]}}}}},\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1}}}",
             snake ? "map_value" : "mapValue", snake ? "string_value" : "stringValue",
             snake ? "array_value" : "arrayValue", snake ? "double_value" : "doubleValue");
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", "owner", request, &body) == 400U);
    CHECK(fsc_has(body, "finite dimensions"));
  }
  /* Production overrides for pipeline.tsv come from 2026-12-31-enterprise-pipeline-options-nulls-and-storage-if-range.json
   * and fs-ent-pipeline-scalar-subquery-adjudication.json. Zero results follow the local null convention. */
  static const struct { const char *stage, *expected, *absent; } cases[] = {
    {"{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v\"}]}", "\"v\":", "error"},
    {"{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"greater_than\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"2\"}]}}]}", "executionTime", "results"},
    {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"y\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"1\"}]}}}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"nested\"}]}", "\"y\":{\"integerValue\":\"3\"}", "\"nested\""},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"n\":{\"functionValue\":{\"name\":\"sum\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}},{\"mapValue\":{}}]}", "\"n\":{\"integerValue\":\"4\"}", "createTime"},
    {"{\"name\":\"distinct\",\"args\":[{\"mapValue\":{\"fields\":{\"k\":{\"fieldReferenceValue\":\"v\"}}}}]}", "\"k\":{\"integerValue\":\"2\"}", "},{"},
    {"{\"name\":\"unnest\",\"args\":[{\"fieldReferenceValue\":\"a\"},{\"fieldReferenceValue\":\"item\"}]}", "\"item\":{\"integerValue\":\"5\"}", "\"error\""},
    {"{\"name\":\"replace_with\",\"args\":[{\"fieldReferenceValue\":\"nested\"}]}", "\"x\":{\"booleanValue\":true}", "createTime"},
    {"{\"name\":\"sample\",\"args\":[{\"integerValue\":\"0\"},{\"stringValue\":\"documents\"}]}", "executionTime", "results"},
    {"{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}]}}]},{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"n\":{\"functionValue\":{\"name\":\"count\"}}}}},{\"mapValue\":{}}]}", "\"n\":{\"integerValue\":\"4\"}", "createTime"},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":2}]}}}}},{\"stringValue\":\"euclidean\"}],\"options\":{\"limit\":{\"integerValue\":\"1\"},\"distance_field\":{\"fieldReferenceValue\":\"d\"}}}", "\"d\":{\"doubleValue\":1", "},{\"name\""},
    {"{\"name\":\"let\",\"args\":[{\"mapValue\":{\"fields\":{\"bound\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"result\":{\"variableReferenceValue\":\"bound\"}}}}]}", "\"result\":{\"integerValue\":\"2\"}", "\"bound\""},
    {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"created\":{\"fieldReferenceValue\":\"__create_time__\"}}}}]}", "\"created\":{\"timestampValue\":", "\"error\""},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"l\":{\"functionValue\":{\"name\":\"vector_length\",\"args\":[{\"nullValue\":null}]}}}}}]}", "\"l\":{\"nullValue\":null}", "\"error\""},
    {"{\"name\":\"search\",\"options\":{\"query\":{\"functionValue\":{\"name\":\"document_matches\",\"args\":[{\"stringValue\":\"coffee\"}]}}}}", "FS_TEXT_INDEX", "results"}
  };
  for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
    char request[2048];
    CHECK(snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},%s]}}}", cases[i].stage) > 0);
    unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body);
    if (!fsc_has(body, cases[i].expected)) fprintf(stderr, "Stage %zu returned %.*s\n", i, (int)body.len, body.ptr);
    CHECK(code == (i + 1 == sizeof(cases)/sizeof(*cases) ? 400U : 200U));
    CHECK(fsc_has(body, cases[i].expected) && !fsc_has(body, cases[i].absent));
  }
  static const struct { const char *stage, *text; unsigned strict, emulator; const char *alternate; } refusals[] = {
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{}}}]},{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"}]}", "Expected limit to be INTEGER_VALUE, but was STRING_VALUE.", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{}}}]},{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"}]}", "Expected limit to be INTEGER_VALUE, but was STRING_VALUE.", 400, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[{\"mapValue\":{\"fields\":{\"k\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"}]}", "Expected limit to be INTEGER_VALUE, but was STRING_VALUE.", 400, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[{\"map_value\":{\"fields\":{\"k\":{\"field_reference_value\":\"v\"}}}}]},{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"}]}", "Expected limit to be INTEGER_VALUE, but was STRING_VALUE.", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"document_id\",\"args\":[{\"doubleValue\":1}]}}}}}]},{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"}]}", "Expected limit to be INTEGER_VALUE, but was STRING_VALUE.", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"function_value\":{\"name\":\"document_id\",\"args\":[{\"double_value\":1}]}}}}}]},{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"}]}", "Expected limit to be INTEGER_VALUE, but was STRING_VALUE.", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"document_id\",\"args\":[{\"functionValue\":{\"name\":\"parent\",\"args\":[{\"functionValue\":{\"name\":\"parent\",\"args\":[{\"fieldReferenceValue\":\"__name__\"}]}}]}}]}}}}}]},{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"}]}", "Expected limit to be INTEGER_VALUE, but was STRING_VALUE.", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"function_value\":{\"name\":\"document_id\",\"args\":[{\"function_value\":{\"name\":\"parent\",\"args\":[{\"function_value\":{\"name\":\"parent\",\"args\":[{\"field_reference_value\":\"__name__\"}]}}]}}]}}}}}]},{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"}]}", "Expected limit to be INTEGER_VALUE, but was STRING_VALUE.", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"integerValue\":\"1\"}}}}]}", "integerValue", 200, 200, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"integer_value\":\"1\"}}}}]}", "integerValue", 200, 200, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{}}}}]}", "exactly one", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{}}}}]}", "exactly one", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"fieldReferenceValue\":5}}}}]}", "field_reference_value", 501, 400, "Payload isn't valid"},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"field_reference_value\":5}}}}]}", "field_reference_value", 501, 400, "Payload isn't valid"},
    {"{\"name\":\"sort\",\"args\":[{\"functionValue\":{\"name\":\"ascending\",\"args\":[{\"integerValue\":\"1\"}]}}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"function_value\":{\"name\":\"ascending\",\"args\":[{\"integer_value\":\"1\"}]}}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"functionValue\":{\"name\":\"ascending\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}]},{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"}]}", "ordering[0]", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"function_value\":{\"name\":\"ascending\",\"args\":[{\"field_reference_value\":\"v\"}]}}]},{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"}]}", "ordering[0]", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"functionValue\":{\"name\":\"ascending\",\"args\":[{\"integerValue\":\"1\"}]}}]},{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"function_value\":{\"name\":\"ascending\",\"args\":[{\"integer_value\":\"1\"}]}}]},{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"functionValue\":{\"name\":\"ascending\",\"args\":[{\"fieldReferenceValue\":\"__name__\"}]}}]},{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"function_value\":{\"name\":\"ascending\",\"args\":[{\"field_reference_value\":\"__name__\"}]}}]},{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"Infinity\"}]}}}}}}}}]}", "Infinity", 200, 200, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"double_value\":\"Infinity\"}]}}}}}}}}]}", "Infinity", 200, 200, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1},{\"doubleValue\":\"Infinity\"}]}}}}}}}}]}", "a literal of this shape", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"double_value\":1},{\"double_value\":\"Infinity\"}]}}}}}}}}]}", "a literal of this shape", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"-Infinity\"}]}}}}}}}}]}", "-Infinity", 200, 200, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"double_value\":\"-Infinity\"}]}}}}}}}}]}", "-Infinity", 200, 200, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1},{\"doubleValue\":\"-Infinity\"}]}}}}}}}}]}", "a literal of this shape", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"double_value\":1},{\"double_value\":\"-Infinity\"}]}}}}}}}}]}", "a literal of this shape", 501, 200, "executionTime"},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"c\":{\"functionValue\":{\"name\":\"count\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}}]}", "received 1", 501, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"map_value\":{\"fields\":{\"c\":{\"function_value\":{\"name\":\"count\",\"args\":[{\"field_reference_value\":\"v\"}]}}}}}]}", "received 1", 501, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"c\":{\"functionValue\":{\"name\":\"count\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}}],\"options\":null}", "received 1", 501, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"map_value\":{\"fields\":{\"c\":{\"function_value\":{\"name\":\"count\",\"args\":[{\"field_reference_value\":\"v\"}]}}}}}],\"options\":null}", "received 1", 501, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"integerValue\":\"1\"}]},{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"c\":{\"functionValue\":{\"name\":\"count\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}}]}", "received 1", 400, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"integer_value\":\"1\"}]},{\"name\":\"aggregate\",\"args\":[{\"map_value\":{\"fields\":{\"c\":{\"function_value\":{\"name\":\"count\",\"args\":[{\"field_reference_value\":\"v\"}]}}}}}]}", "received 1", 400, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"integerValue\":\"1\"}]},{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"c\":{\"functionValue\":{\"name\":\"count\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}}],\"options\":null}", "received 1", 501, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"integer_value\":\"1\"}]},{\"name\":\"aggregate\",\"args\":[{\"map_value\":{\"fields\":{\"c\":{\"function_value\":{\"name\":\"count\",\"args\":[{\"field_reference_value\":\"v\"}]}}}}}],\"options\":null}", "received 1", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"fieldReferenceValue\":\"v\"}}}}}}}]}", "FIELD_REFERENCE_VALUE", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"field_reference_value\":\"v\"}}}}}}}]}", "FIELD_REFERENCE_VALUE", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"nullValue\":null}}}}}}}]}", "founds NULL", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"null_value\":null}}}}}}}]}", "founds NULL", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"referenceValue\":\"projects/p1/databases/(default)/documents/pipe/a\"}}}}}}}]}", "ENTITY_REF", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"reference_value\":\"projects/p1/databases/(default)/documents/pipe/a\"}}}}}}}]}", "ENTITY_REF", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}}}}}}}}]}", "only contain", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"integer_value\":\"1\"}]}}}}}}}}]}", "only contain", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"x\"}]}}}}}}}}]}", "only contain", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"string_value\":\"x\"}]}}}}}}}}]}", "only contain", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":-0.0}]}}}}}}}}]}", "a literal of this shape is not observed locally", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"double_value\":-0.0}]}}}}}}}}]}", "a literal of this shape is not observed locally", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"vector_length\",\"args\":[{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"Infinity\"}]}}}}}]}}}}}]}", "a literal of this shape is not observed locally", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"function_value\":{\"name\":\"vector_length\",\"args\":[{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"double_value\":\"Infinity\"}]}}}}}]}}}}}]}", "a literal of this shape is not observed locally", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"Infinity\"}]}}}}}]}}}}}]}", "a literal of this shape is not observed locally", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"array_value\":{\"values\":[{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"double_value\":\"Infinity\"}]}}}}}]}}}}}]}", "a literal of this shape is not observed locally", 501, 200, "executionTime"},
    {"{\"name\":\"select\",\"args\":[{\"integerValue\":\"1\"}]}", "map of aliases to expressions", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"integer_value\":\"1\"}]}", "map of aliases to expressions", 501, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"}]}", "but was STRING_VALUE", 400, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"}]}", "but was STRING_VALUE", 400, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[{\"mapValue\":{\"fields\":{\"a\":{\"fieldReferenceValue\":\"v\"}}}},{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[]}}}}}}}}]}", "received 2", 501, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[{\"map_value\":{\"fields\":{\"a\":{\"field_reference_value\":\"v\"}}}},{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[]}}}}}}}}]}", "received 2", 501, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"doubleValue\":1}]}", "but was DOUBLE_VALUE", 400, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"double_value\":1}]}", "but was DOUBLE_VALUE", 400, 400, NULL},
    {"{\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"fieldReferenceValue\":\"v\"}}}}]}", "Unsupported stage:", 501, 400, NULL},
    {"{\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"field_reference_value\":\"v\"}}}}]}", "Unsupported stage:", 501, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{}}]}", "requires at least one field", 400, 400, NULL},
    {"{\"name\":\"select\",\"args\":[{\"map_value\":{}}]}", "requires at least one field", 400, 400, NULL},
    {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1},{\"fieldReferenceValue\":\"v\"}]}}}}}}}}]}", "a literal holding an expression", 501, 400, "FIELD_REFERENCE_VALUE"},
    {"{\"name\":\"add_fields\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[{\"double_value\":1},{\"field_reference_value\":\"v\"}]}}}}}}}}]}", "a literal holding an expression", 501, 400, "FIELD_REFERENCE_VALUE"},
    {"{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"equal\",\"args\":[{\"doubleValue\":1},{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[]}}}}}]}}]}", "a malformed vector", 501, 400, "zero length"},
    {"{\"name\":\"where\",\"args\":[{\"function_value\":{\"name\":\"equal\",\"args\":[{\"double_value\":1},{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"array_value\":{\"values\":[]}}}}}]}}]}", "a malformed vector", 501, 400, "zero length"},
    {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__foo__\":{\"stringValue\":\"x\"}}}}}}}]}", "production has not refused", 501, 400, "is reserved"},
    {"{\"name\":\"add_fields\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"map_value\":{\"fields\":{\"__foo__\":{\"string_value\":\"x\"}}}}}}}]}", "production has not refused", 501, 400, "is reserved"},
    {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"array\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"x\"}}}}]}]}}]}}}}}]}", "unsupported nested pipeline", 501, 501, NULL},
    {"{\"name\":\"add_fields\",\"args\":[{\"map_value\":{\"fields\":{\"x\":{\"function_value\":{\"name\":\"array\",\"args\":[{\"pipeline_value\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"reference_value\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"__type__\":{\"string_value\":\"x\"}}}}]}]}}]}}}}}]}", "unsupported nested pipeline", 501, 501, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"integerValue\":\"1\"}]}", "Expected ordering[0]", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"integer_value\":\"1\"}]}", "Expected ordering[0]", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":\"x\"}]}", "map_value", 501, 400, "Payload isn't valid"},
    {"{\"name\":\"sort\",\"args\":[{\"map_value\":\"x\"}]}", "map_value", 501, 400, "Payload isn't valid"},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{}}]}", "missing 'expression'", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"map_value\":{}}]}", "missing 'expression'", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":[]}}]}", "map_value.fields", 501, 400, "Payload isn't valid"},
    {"{\"name\":\"sort\",\"args\":[{\"map_value\":{\"fields\":[]}}]}", "map_value.fields", 501, 400, "Payload isn't valid"},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"x\"}}}}]}", "missing 'expression'", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"map_value\":{\"fields\":{\"direction\":{\"string_value\":\"x\"}}}}]}", "missing 'expression'", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"integerValue\":\"1\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}", "Expected Order.direction", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"map_value\":{\"fields\":{\"direction\":{\"integer_value\":\"1\"},\"expression\":{\"field_reference_value\":\"v\"}}}}]}", "Expected Order.direction", 400, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"x\"},\"expression\":{\"integerValue\":\"1\"}}}}]}", "Unsupported direction 'x'", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"map_value\":{\"fields\":{\"direction\":{\"string_value\":\"x\"},\"expression\":{\"integer_value\":\"1\"}}}}]}", "Unsupported direction 'x'", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"x\"},\"expression\":{\"fieldReferenceValue\":\"a..b\"}}}}]}", "Unsupported direction 'x'", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"map_value\":{\"fields\":{\"direction\":{\"string_value\":\"x\"},\"expression\":{\"field_reference_value\":\"a..b\"}}}}]}", "Unsupported direction 'x'", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"functionValue\":{\"name\":\"ascending\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}]},{\"name\":\"limit\",\"args\":[{\"integerValue\":\"1\"}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"function_value\":{\"name\":\"ascending\",\"args\":[{\"field_reference_value\":\"v\"}]}}]},{\"name\":\"limit\",\"args\":[{\"integer_value\":\"1\"}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"functionValue\":{\"name\":\"ascending\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}]},{\"name\":\"offset\",\"args\":[{\"stringValue\":\"x\"}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"function_value\":{\"name\":\"ascending\",\"args\":[{\"field_reference_value\":\"v\"}]}}]},{\"name\":\"offset\",\"args\":[{\"string_value\":\"x\"}]}", "ordering[0]", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"functionValue\":{\"name\":\"ascending\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}]},{\"name\":\"limit\",\"args\":[{\"stringValue\":\"x\"},{\"stringValue\":\"x\"}]}", "takes 1 argument(s), got 2", 501, 400, NULL},
    {"{\"name\":\"sort\",\"args\":[{\"function_value\":{\"name\":\"ascending\",\"args\":[{\"field_reference_value\":\"v\"}]}}]},{\"name\":\"limit\",\"args\":[{\"string_value\":\"x\"},{\"string_value\":\"x\"}]}", "takes 1 argument(s), got 2", 501, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"integerValue\":\"1\"},{\"stringValue\":\"documents\"},{\"stringValue\":\"extra\"}]}", "Stage 'sample(size: int64 | double, mode: SampleMode)' takes [2..2] argument(s), received 3.", 400, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"stringValue\":\"x\"}]}", "Stage 'sample(size: int64 | double, mode: SampleMode)' takes [2..2] argument(s), received 1.", 501, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[{\"stringValue\":\"x\"}]}", "Expected fields to be MAP_VALUE, but was STRING_VALUE.", 501, 400, NULL},
    {"{\"name\":\"union\",\"args\":[{\"mapValue\":{\"fields\":{}}}]}", "Expected other to be PIPELINE_VALUE, but was MAP_VALUE.", 501, 400, NULL},
    {"{\"name\":\"remove_fields\",\"args\":[{\"mapValue\":{\"fields\":{}}}]}", "Expected fields[0] to be FIELD_REFERENCE_VALUE, but was MAP_VALUE.", 501, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{}}}]}", "Stage 'aggregate(accumulators: Map[FieldPath, Expr], groups: Map[FieldPath, Expr])' takes [2..2] argument(s), received 1.", 400, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{}}},{\"integerValue\":\"1\"}]}", "Expected groups to be MAP_VALUE, but was INTEGER_VALUE.", 501, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"c\":{\"functionValue\":{\"name\":\"count\",\"args\":[]}}}}},{\"integerValue\":\"1\"}]}", "Expected groups to be MAP_VALUE, but was INTEGER_VALUE.", 400, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"stringValue\":\"x\"},{\"mapValue\":{\"fields\":{}}}]}", "Expected accumulators to be MAP_VALUE, but was STRING_VALUE.", 501, 400, NULL},
    {"{\"name\":\"limit\",\"args\":[{\"integerValue\":\"1\"}]},{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"c\":{\"functionValue\":{\"name\":\"count\",\"args\":[{\"fieldReferenceValue\":\"n\"}]}}}}}]}", "Stage 'aggregate(accumulators: Map[FieldPath, Expr], groups: Map[FieldPath, Expr])' takes [2..2] argument(s), received 1.", 400, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"c\":{\"functionValue\":{\"name\":\"count\",\"args\":[]}}}}},{\"mapValue\":{\"fields\":{}}},{\"mapValue\":{\"fields\":{}}}]}", "Stage 'aggregate(accumulators: Map[FieldPath, Expr], groups: Map[FieldPath, Expr])' takes [2..2] argument(s), received 3.", 400, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[{\"mapValue\":{\"fields\":{\"k\":{\"fieldReferenceValue\":\"g\"}}}},{\"mapValue\":{\"fields\":{\"j\":{\"fieldReferenceValue\":\"g\"}}}}]}", "Stage 'distinct(fields: Map[FieldPath, Expr])' takes [1..1] argument(s), received 2.", 400, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[],\"options\":{}}", "received 0", 400, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"integerValue\":1},{\"stringValue\":\"other\"}]},{\"name\":\"where\",\"args\":[]}", "Unsupported Sample Mode: other", 501, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"integerValue\":1},{\"stringValue\":\"other\"}],\"options\":{\"bad\":{\"integerValue\":1}}}", "Unsupported Sample Mode: other", 501, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"integerValue\":1},{\"integerValue\":1}]}", "SampleMode to be STRING_VALUE", 400, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"stringValue\":\"x\"},{\"stringValue\":\"percent\"}]}", "numeric for size", 400, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"doubleValue\":\"NaN\"},{\"stringValue\":\"percent\"}]}", "between 0.0 and 1.0", 400, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"integerValue\":-1},{\"stringValue\":\"documents\"}]}", "must be non-negative", 400, 400, NULL},
    {"{\"name\":\"where\",\"args\":[{\"pipelineValue\":{}}]},{\"name\":\"distinct\",\"args\":[]}", "Stage 'distinct", 501, 400, NULL},
    {"{\"name\":\"replace_with\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"integerValue\":1}]}", "a replace mode", 501, 501, "unsupported locally"},
    {"{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"integerValue\":1}]}", "fields[1]", 501, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[]}", "received 0", 400, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[{\"integerValue\":1}]}", "fields to be MAP_VALUE", 400, 400, NULL},
    {"{\"name\":\"union\",\"args\":[]}", "received 0", 400, 400, NULL},
    {"{\"name\":\"search\",\"args\":[],\"options\":{\"sort\":{\"integerValue\":1}}}", "ordering array", 501, 400, NULL},
    {"{\"name\":\"search\",\"args\":[],\"options\":{\"select\":{\"integerValue\":1}}}", "alias map", 501, 400, NULL},
    {"{\"name\":\"search\",\"args\":[],\"options\":{\"query_enhancement\":{\"integerValue\":1}}}", "a string", 501, 400, NULL},
    {"{\"name\":\"search\",\"args\":[],\"options\":{\"language_code\":{\"integerValue\":1}}}", "a string", 501, 400, NULL},
    {"{\"name\":\"search\",\"args\":[],\"options\":{\"add_fields\":{\"integerValue\":1}}}", "alias map", 501, 400, NULL},
    {"{\"name\":\"find_nearest\",\"args\":[{\"integerValue\":1},{\"mapValue\":{}},{\"stringValue\":\"cosine\"}]}", "a vector field", 501, 501, "unsupported locally"},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"mapValue\":{}},{\"stringValue\":\"cosine\"}],\"options\":{\"distance_field\":{\"integerValue\":1}}}", "a field name", 501, 501, "unsupported locally"},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"mapValue\":{}},{\"stringValue\":\"cosine\"}],\"options\":{\"distance_field\":{\"stringValue\":\"d\"}}}", "a field name", 501, 501, "unsupported locally"},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"mapValue\":{}},{\"stringValue\":\"cosine\"}],\"options\":{\"distance_field\":{\"fieldReferenceValue\":\"\"}}}", "field path is empty", 501, 400, NULL},
    {"{\"name\":\"unnest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"fieldReferenceValue\":\"vec\"}],\"options\":{\"index_field\":{\"integerValue\":1}}}", "a field name", 501, 501, "unsupported locally"},
    {"{\"name\":\"where\",\"args\":[{\"pipelineValue\":{\"stages\":[]}}]}", "got a pipeline", 501, 400, NULL},
    {"{\"name\":\"search\",\"args\":[],\"options\":{\"offset\":{\"integerValue\":0}}}", "search requires query", 501, 400, NULL},
    {"{\"name\":\"search\",\"args\":[],\"options\":{\"limit\":{\"integerValue\":\"0\"}}}", "search requires query", 501, 400, NULL},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"mapValue\":{}},{\"stringValue\":\"cosine\"}],\"options\":{\"limit\":{\"integerValue\":1}}}", "this nearest vector form", 501, 501, NULL},
    {"{\"name\":\"unnest\",\"args\":[{\"integerValue\":1},{\"stringValue\":\"v\"}],\"options\":{}}", "unnest alias type", 501, 501, NULL},
    {"{\"name\":\"search\",\"args\":[],\"options\":{\"query\":{\"functionValue\":{\"name\":\"other\",\"args\":[]}}}}", "without function options", 501, 501, NULL},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"arrayValue\":{\"values\":[]}},{\"stringValue\":\"cosine\"}],\"options\":{}}", "this nearest vector form", 501, 501, NULL},
    {"{\"name\":\"where\",\"args\":[]}", "takes 1 argument(s), got 0", 501, 400, NULL},
    {"{\"name\":\"add_fields\",\"args\":[{\"integerValue\":1}]}", "a map of aliases to expressions, got an integer", 501, 400, NULL},
    {"{\"name\":\"remove_fields\",\"args\":[{\"integerValue\":1}]}", "Expected fields[0] to be FIELD_REFERENCE_VALUE", 400, 400, NULL},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{}},{\"integerValue\":1}]}", "Expected groups to be MAP_VALUE", 501, 400, NULL},
    {"{\"name\":\"distinct\",\"args\":[]}", "takes [1..1] argument(s), received 0", 400, 400, NULL},
    {"{\"name\":\"union\",\"args\":[{\"integerValue\":1}]}", "Expected other to be PIPELINE_VALUE", 400, 400, NULL},
    {"{\"name\":\"sample\",\"args\":[{\"integerValue\":1},{\"stringValue\":\"documents\"},{\"integerValue\":1}]}", "received 3", 501, 400, NULL},
    {"{\"name\":\"unnest\",\"args\":[{\"integerValue\":1},{\"integerValue\":2}]}", "must be an alias", 501, 501, "is unsupported locally"},
    {"{\"name\":\"replace_with\",\"args\":[]}", "takes 1..=2", 501, 501, "is unsupported locally"},
    {"{\"name\":\"search\",\"options\":{\"limit\":{\"integerValue\":-1}}}", "nonnegative integer", 501, 400, NULL},
    {"{\"name\":\"search\",\"options\":{\"bad\\n\":{\"integerValue\":1}}}", "bad\\\\n", 501, 400, NULL},
    {"{\"name\":\"find_nearest\",\"args\":[]}", "takes 3 argument(s), got 0", 501, 501, "is unsupported locally"},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"integerValue\":1},{\"stringValue\":\"cosine\"}]}", "argument 1 must be a vector value", 501, 501, "is unsupported locally"},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"mapValue\":{}},{\"stringValue\":\"other\"}]}", "argument 2 must be a distance measure", 501, 501, "is unsupported locally"},
    {"{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"mapValue\":{}},{\"stringValue\":\"cosine\"}],\"options\":{\"limit\":{\"integerValue\":0}}}", "must be a positive integer", 501, 501, "is unsupported locally"}
  };
  for (unsigned strict = 0; strict < 2; ++strict) {
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    for (size_t i = 0; i < sizeof(refusals)/sizeof(*refusals); ++i) {
      char request[1024];
      snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},%s]}}}", refusals[i].stage);
      unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body);
      if (code != (strict ? refusals[i].strict : refusals[i].emulator)) fprintf(stderr, "%s returned %u %.*s\n", request, code, (int)body.len, body.ptr);
      CHECK(code == (strict ? refusals[i].strict : refusals[i].emulator));
      const char *expected = !strict && refusals[i].alternate ? refusals[i].alternate : refusals[i].text;
      if (!fsc_has(body, expected)) fprintf(stderr, "Expected %s for %s, got %.*s\n", expected, request, (int)body.len, body.ptr);
      CHECK(fsc_has(body, expected));
      if (strstr(expected, "takes 3 argument")) CHECK(fsc_has(body, "this text is not observed locally"));
    }
    static const struct { const char *values, *error; } vectors[] = {
      {"", "Cannot have a zero length vector."},
      {"{\"doubleValue\":\"Infinity\"}", "between 1 and 2048 finite dimensions"},
      {"{\"doubleValue\":\"NaN\"}", "between 1 and 2048 finite dimensions"},
      {"{\"doubleValue\":0}", "COSINE_DISTANCE_ON_ZERO_VECTOR"}
    };
    for (size_t i = 0; i < sizeof(vectors)/sizeof(*vectors); ++i) {
      char request[1024];
      snprintf(request, sizeof(request), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"pipe\"}],\"findNearest\":{\"vectorField\":{\"fieldPath\":\"vec\"},\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[%s]}}}}},\"distanceMeasure\":\"COSINE\",\"limit\":2}}}", vectors[i].values);
      unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", "owner", request, &body);
      if (!strict && i == 3) CHECK(code == 200 && !fsc_has(body, "document"));
      else CHECK(code == 400 && fsc_has(body, vectors[i].error));
    }
  }
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  /* Do not echo an oversized key or cut through a UTF-8 sequence. */
  for (unsigned length = 1024; length <= 1025; ++length) {
    char key[1026], request[2048];
    memset(key, 'x', length);
    key[length] = 0;
    static const char *const templates[] = {
      "{\"structuredPipeline\":{\"options\":{\"%s\":{\"integerValue\":1}}}}",
      "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"where\",\"args\":[{\"integerValue\":1}],\"options\":{\"%s\":{\"integerValue\":1}}}]}}}",
      "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"integerValue\":1},{\"stringValue\":\"%s\"}]}]}}}"
    };
    for (size_t j = 0; j < sizeof(templates)/sizeof(*templates); ++j) {
      snprintf(request, sizeof(request), templates[j], key);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 400);
      CHECK(fsc_has(body, length == 1024 ? key : "..."));
      if (length == 1025) CHECK(!fsc_has(body, key));
    }
  }
  uint64_t sample_requests = svc.fs_sample_requests;
  static const char *const valid[] = {
    "{\"name\":\"sample\",\"args\":[{\"integer_value\":\"0\"},{\"string_value\":\"percent\"}]}",
    "{\"name\":\"sample\",\"args\":[{\"integerValue\":1},{\"stringValue\":\"percent\"}]}",
    "{\"name\":\"replace_with\",\"args\":[{\"pipelineValue\":null,\"field_reference_value\":\"nested\"}]}"
  };
  for (size_t i = 0; i < sizeof(valid)/sizeof(*valid); ++i) {
    char request[512];
    snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},%s]}}}", valid[i]);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200);
  }
  svc.fs_sample_requests = sample_requests;
  const char *unicode = femu_pipeline_suffix(&arena, "", femu_slice_from_cstr("\xc2\x80\xc2\xa0"));
  CHECK(unicode && !strcmp(unicode, "\\u0080\xc2\xa0"));
  const char *escaped = femu_pipeline_suffix(&arena, "", femu_slice_from_bytes((const uint8_t *)"\0\r\n\x1f \x7f", 6));
  CHECK(escaped && !strcmp(escaped, "\\u0000\\u000d\\u000a\\u001f \\u007f"));
  femu_arena_t large;
  CHECK(femu_arena_init(&large, 8U * 1024U * 1024U));
  char dimensions[65536];
  size_t used = 0;
  for (size_t i = 1; i <= 2049; ++i) {
    used += (size_t)snprintf(dimensions + used, sizeof(dimensions) - used, "%s{\"doubleValue\":1}", i == 1 ? "" : ",");
    if (i < 2048) continue;
    char request[66000];
    snprintf(request, sizeof(request), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"pipe\"}],\"findNearest\":{\"vectorField\":{\"fieldPath\":\"vec\"},\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[%s]}}}}},\"distanceMeasure\":\"COSINE\",\"limit\":2}}}", dimensions);
    unsigned code = fsc_req(&svc, &large, now, "POST", FSC_DOCS ":runQuery", "", "owner", request, &body);
    CHECK(i == 2048 ? code == 200 : code == 400 && fsc_has(body, "between 1 and 2048 finite dimensions"));
    if (i == 2048) {
      char *invalid = strstr(request, "doubleValue");
      CHECK(invalid != NULL);
      memmove(invalid + 16, invalid + 14, strlen(invalid + 14) + 1);
      memcpy(invalid, "stringValue\":\"x\"", 16);
      CHECK(fsc_req(&svc, &large, now, "POST", FSC_DOCS ":runQuery", "", "owner", request, &body) == 400);
      CHECK(fsc_has(body, "vector element is not a number"));
    }
  }
  femu_arena_destroy(&large);
  /* find_nearest: a zero vector on either side has no distance under any measure. Skip non-vectors in both profiles. */
#define FSC_VECTOR(x, y) "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":" x "},{\"doubleValue\":" y "}]}}}}}"
  static const char *const measures[] = {"euclidean", "cosine", "dot_product"};
  static const struct { const char *row, *query; unsigned emulator, strict; bool hit; } sides[] = {
    {FSC_VECTOR("0.0", "2.0"), FSC_VECTOR("3.0", "4.0"), 200U, 200U, true},
    {FSC_VECTOR("0.0", "-0.0"), FSC_VECTOR("3.0", "4.0"), 501U, 501U, false},
    {FSC_VECTOR("3.0", "4.0"), FSC_VECTOR("0.0", "0.0"), 501U, 501U, false},
    {FSC_VECTOR("1e300", "1e300"), FSC_VECTOR("1e300", "-1e300"), 0U, 0U, false},
    {"{\"integerValue\":\"1\"}", FSC_VECTOR("3.0", "4.0"), 200U, 200U, false},
  };
  for (size_t m = 0; m < 3U; ++m) {
    for (size_t i = 0; i < 2U * sizeof(sides) / sizeof(*sides); ++i) {
      size_t row = i / 2U;
      svc.profile.kind = i % 2U ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
      unsigned want = i % 2U ? sides[row].strict : sides[row].emulator;
      bool hit = sides[row].hit;
      /* The squares of 1e300 overflow, and only the Euclidean distance scales them down. */
      if (!want) want = m == 0U ? 200U : 501U, hit = m == 0U;
      char request[2048];
      CHECK(snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},"
                     "{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"side\":%s}}}]},{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"side\"},%s,"
                     "{\"stringValue\":\"%s\"}],\"options\":{\"limit\":{\"integerValue\":\"1\"},\"distance_field\":{\"fieldReferenceValue\":\"gap\"}}}]}}}",
                     sides[row].row, sides[row].query, measures[m]) < (int)sizeof(request));
      unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body);
      if (code != want) fprintf(stderr, "%s row %zu: %u, %.*s\n", measures[m], i, code, (int)body.len, body.ptr);
      CHECK(code == want && fsc_has(body, "\"gap\"") == hit);
      if (row == 1U && svc.profile.kind == FEMU_PROFILE_STRICT) CHECK(fsc_has(body, "a literal of this shape is not observed locally"));
      else CHECK(want == 200U || fsc_has(body, "find_nearest: non-finite or zero vector distance;"));
    }
  }
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  /* Rows without a distance come before the rows that have one, and one row lies on each threshold. */
  static const struct { const char *id, *value; } near[] = {
    {"A", FSC_VECTOR("\"Infinity\"", "1.0")},
    {"a", "{\"integerValue\":\"1\"}"}, {"b", "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1}]}}}}}"},
    {"c", FSC_VECTOR("0.0", "0.0")}, {"d", FSC_VECTOR("1.7e308", "1.7e308")}, {"e", FSC_VECTOR("3.0", "4.0")}, {"f", FSC_VECTOR("0.0", "1.0")},
  };
  for (size_t i = 0; i < sizeof(near) / sizeof(*near); ++i) {
    char path[128], fields[512];
    snprintf(path, sizeof(path), "%s/near/%s", FSC_DOCS, near[i].id);
    snprintf(fields, sizeof(fields), "{\"fields\":{\"v\":%s}}", near[i].value);
    CHECK(fsc_req(&svc, &arena, now, "PATCH", path, "", "owner", fields, &body) == 200U);
  }
  /* An infinite element is stored and read back. The other writes of a batch pass beside a refused vector. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/near/A", "", "owner", "", &body) == 200U && fsc_has(body, FSC_VECTOR("\"Infinity\"", "1.0")));
  const char *batch = "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/batch/a\",\"fields\":{\"v\":" FSC_VECTOR("\"NaN\"", "1.0") "}}},"
                      "{\"update\":{\"name\":\"" FSC_NAME "/batch/b\",\"fields\":{}}}]}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", batch, &body) == 200U);
  CHECK(fsc_has(body, "Vector cannot contain NaN values."));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/batch/a", "", "owner", "", &body) == 404U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/batch/b", "", "owner", "", &body) == 200U);
  static const struct { const char *measure, *threshold, *order, *query; } ranks[] = {
    {"EUCLIDEAN", "", "fce", FSC_VECTOR("0.0", "1.0")},
    {"EUCLIDEAN", ",\"distanceThreshold\":1.0", "fc", FSC_VECTOR("0.0", "1.0")},
    {"COSINE", "", "fed", FSC_VECTOR("0.0", "1.0")},
    {"COSINE", ",\"distanceThreshold\":0.25", "fe", FSC_VECTOR("0.0", "1.0")},
    {"DOT_PRODUCT", "", "defc", FSC_VECTOR("0.0", "1.0")},
    {"DOT_PRODUCT", ",\"distanceThreshold\":1.0", "def", FSC_VECTOR("0.0", "1.0")},
    {"DOT_PRODUCT", "", "efc", FSC_VECTOR("1.0", "1.0")}, /* The product with d overflows. */
  };
  for (size_t i = 0; i <= sizeof(ranks) / sizeof(*ranks); ++i) {
    char request[1024], order[8] = "";
    bool pipeline = i == sizeof(ranks) / sizeof(*ranks);
    if (pipeline) {
      CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/near/A", "", "owner", "", &body) == 200U);
      CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/near/c", "", "owner", "", &body) == 200U);
      CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/near/d", "", "owner", "", &body) == 200U);
      snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/near\"}]},"
               "{\"name\":\"find_nearest\",\"args\":[{\"fieldReferenceValue\":\"v\"},%s,{\"stringValue\":\"euclidean\"}],"
               "\"options\":{\"limit\":{\"integerValue\":\"9\"},\"distance_field\":{\"fieldReferenceValue\":\"gap\"}}}]}}}", FSC_VECTOR("0.0", "1.0"));
    } else {
      snprintf(request, sizeof(request), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"near\"}],\"findNearest\":{\"vectorField\":{\"fieldPath\":\"v\"},"
               "\"queryVector\":%s,\"distanceMeasure\":\"%s\",\"limit\":9%s}}}", ranks[i].query, ranks[i].measure, ranks[i].threshold);
    }
    CHECK(fsc_req(&svc, &arena, now, "POST", pipeline ? FSC_DOCS ":executePipeline" : FSC_DOCS ":runQuery", "", "owner", request, &body) == 200U);
    size_t used = 0;
    for (size_t at = 0; at + 6U < body.len && used + 1U < sizeof(order); ++at)
      if (!memcmp(body.ptr + at, "/near/", 6U)) order[used++] = (char)body.ptr[at + 6U];
    const char *want = pipeline ? "fe" : ranks[i].order;
    if (strcmp(order, want)) fprintf(stderr, "nearest row %zu: %s, want %s\n", i, order, want);
    CHECK(!strcmp(order, want));
  }
  char request[1024];
  /* A literal's type tag is judged with the request: `/nothing` holds no document. */
  static const struct { const char *fields, *refusal; } tags[] = {
    {"\"__type__\":{\"stringValue\":\"__vector__\"}", "Vector map is missing key 'value'."},
    {"\"__type__\":{\"string_value\":\"__vector__\"},\"value\":{\"doubleValue\":1}", "Vector value type must be an array."},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{}},\"z\":{\"doubleValue\":1}", "Vector value map has extraneous entries."},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{}}", "Cannot have a zero length vector."},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1},{\"integerValue\":\"1\"}]}}", "Vector must only contain values of type 'double'"},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"NaN\"},{\"stringValue\":\"x\"}]}}", "Vector must only contain values of type 'double'"},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"NaN\"},{\"doubleValue\":1}]}}", "Vectors cannot contain NaN values."},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"fieldReferenceValue\":\"v\"}", "Value type is not supported: FIELD_REFERENCE_VALUE"},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"functionValue\":{\"name\":\"rand\",\"args\":[]}}]}}", "Value type is not supported: FUNCTION_VALUE"},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1},{\"fieldReferenceValue\":\"v\"},{\"functionValue\":{\"name\":\"rand\",\"args\":[]}}]}}", "Value type is not supported: FIELD_REFERENCE_VALUE"},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"functionValue\":{\"name\":\"rand\",\"args\":[]}},\"z\":{\"fieldReferenceValue\":\"v\"}", "Value type is not supported: FUNCTION_VALUE"},
    {"\"__type__\":{\"integer_value\":\"1\"}", "Field __type__ must be a string; founds LONG."},
    {"\"__type__\":{\"geoPointValue\":{}}", "Field __type__ must be a string; founds GEO_POINT."},
    {"\"__type__\":{\"map_value\":{}}", "Field __type__ must be a string; founds MAP."},
    {"\"__type__\":{\"null_value\":\"NULL_VALUE\"}", "Field __type__ must be a string; founds NULL."},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"field_reference_value\":\"v\"}", "Value type is not supported: FIELD_REFERENCE_VALUE"},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"function_value\":{\"name\":\"rand\",\"args\":[]}}", "Value type is not supported: FUNCTION_VALUE"},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"Infinity\"}]}}", NULL},
    {"\"__type__\":{\"stringValue\":\"x\"},\"z\":{\"doubleValue\":1}", NULL},
    {"\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1}]}}", NULL},
  };
  for (size_t i = 0; i < sizeof(tags) / sizeof(tags[0]); ++i)
    for (int place = 0; place < 2; ++place) {
      snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/%s\"}]},"
               "{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{%s}}}}}}]}]}}}", place ? "near" : "nothing", tags[i].fields);
      uint32_t code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body);
      if (code != (tags[i].refusal ? 400U : 200U) || (tags[i].refusal && !fsc_has(body, tags[i].refusal)))
        fprintf(stderr, "tag row %zu: %u %.*s\n", i, code, (int)body.len, (const char *)body.ptr);
      CHECK(tags[i].refusal ? code == 400U && fsc_has(body, tags[i].refusal) : code == 200U);
      if (!tags[i].refusal && place) CHECK(fsc_has(body, "\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":"));
    }
  for (size_t width = 2048U; width <= 2049U; ++width) {
    size_t capacity = width * 18U + 512U, at;
    char *wide = (char *)malloc(capacity);
    CHECK(wide != NULL);
    at = (size_t)snprintf(wide, capacity, "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/nothing\"}]},{\"name\":\"add_fields\",\"args\":[{\"mapValue\":"
                          "{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[");
    for (size_t i = 0U; i < width; ++i) at += (size_t)snprintf(wide + at, capacity - at, "%s{\"doubleValue\":1}", i ? "," : "");
    snprintf(wide + at, capacity - at, "]}}}}}}}}]}]}}}");
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", wide, &body) == (width > 2048U ? 400U : 200U));
    if (width > 2048U) CHECK(fsc_has(body, "Vectors must be at most 2048 dimensions."));
    free(wide);
  }
  static const char *const named[] = {"select", "add_fields"};
  for (size_t i = 0; i < 2U; ++i) {
    char want[64];
    snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/nothing\"}]},"
             "{\"name\":\"%s\",\"args\":[{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"x\"}}}}]}]}}}", named[i]);
    snprintf(want, sizeof(want), "Stage '%s': field name '__type__' is reserved.", named[i]);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 400U && fsc_has(body, want));
  }
  const char *window = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/near\"}]},{\"name\":\"limit\",\"args\":[{\"integer_value\":\"1\"}]},"
                       "{\"name\":\"select\",\"args\":[{\"map_value\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", window, &body) == 200U && fsc_has(body, "{\"fields\":{\"v\":{\"mapValue\""));
  const char *scalars = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{"
#define FSC_DISTANCE(name) "\"" name "\":{\"functionValue\":{\"name\":\"" name "\",\"args\":[" FSC_VECTOR("3.0", "0.0") "," FSC_VECTOR("3.0", "4.0") "]}}"
      FSC_DISTANCE("dot_product") "," FSC_DISTANCE("euclidean_distance") "," FSC_DISTANCE("cosine_distance") "}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", scalars, &body) == 200U);
  CHECK(fsc_has(body, "\"dot_product\":{\"doubleValue\":9.0}") && fsc_has(body, "\"euclidean_distance\":{\"doubleValue\":4.0}") &&
        fsc_has(body, "\"cosine_distance\":{\"doubleValue\":0.4}"));
  /* Either spelling of a member and a null beside it are read at every depth. The keys of a map are user data. */
  /* Every stage reads a field reference and an order in either spelling, beside a member left out with a null. */
  static const char *const references[] = {"{\"fieldReferenceValue\":\"v\"}", "{\"field_reference_value\":\"v\"}",
                                           "{\"fieldReferenceValue\":\"v\",\"booleanValue\":null}"};
  for (size_t i = 0; i < sizeof(references) / sizeof(*references); ++i) {
    for (int stage = 0; stage < 3; ++stage) {
      const char *map = i == 1 ? "map_value" : "mapValue", *string = i == 1 ? "string_value" : "stringValue";
      char order[320], select[256], body_text[1024];
      snprintf(order, sizeof(order), "{\"name\":\"sort\",\"args\":[{\"%s\":{\"fields\":{\"expression\":%s,\"direction\":{\"%s\":\"ascending\"}}}}]}", map, references[i], string);
      snprintf(select, sizeof(select), "{\"name\":\"%s\",\"args\":[{\"%s\":{\"fields\":{\"x\":%s}}}]}", stage == 2 ? "add_fields" : "select", map, references[i]);
      snprintf(body_text, sizeof(body_text), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/near\"}]},%s%s%s]}}}",
               stage == 1 ? order : select, stage > 1 ? "," : "", stage > 1 ? order : "");
      uint16_t code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", body_text, &body);
      if (code != 200U) fprintf(stderr, "reference %zu stage %d: %u %.*s\n", i, stage, code, (int)body.len, (const char *)body.ptr);
      CHECK(code == 200U && fsc_has(body, stage == 1 ? "\"v\":" : "\"x\":"));
    }
  }
  /* A later argument is judged like the first, and a stage's name must be a string. */
  static const struct { const char *stage, *refusal; } arguments[] = {
    {"{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"equal\",\"args\":[{\"doubleValue\":1},{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{}}}}}]}}]}", "Cannot have a zero length vector."},
    {"{\"name\":5,\"args\":[{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"x\"}}}}]}", "Payload isn't valid for request."},
  };
  for (size_t i = 0; i < sizeof(arguments) / sizeof(*arguments); ++i) {
    char body_text[768];
    snprintf(body_text, sizeof(body_text), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/near\"}]},%s]}}}", arguments[i].stage);
    uint16_t code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", body_text, &body);
    if (code != 400U || !fsc_has(body, arguments[i].refusal)) fprintf(stderr, "argument %zu: %u %.*s\n", i, code, (int)body.len, (const char *)body.ptr);
    CHECK(code == 400U && fsc_has(body, arguments[i].refusal));
  }
  /* Only a stage reserves the tag's name among its outputs; a function of that name is judged as a function. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
                "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/near\"}]},{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":"
                "{\"y\":{\"functionValue\":{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"q\"}}}}]}}}}}]}]}}}", &body) == 501U &&
        !fsc_has(body, "is reserved"));
  static const struct { const char *value, *stored; } spelled[] = {
    {"{\"array_value\":{\"values\":[{\"integer_value\":\"1\",\"string_value\":null}]}}", "{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}}"},
    {"{\"map_value\":{\"fields\":{\"string_value\":{\"mapValue\":{\"fields\":{\"z\":{\"boolean_value\":true}}}}}}}",
     "{\"mapValue\":{\"fields\":{\"string_value\":{\"mapValue\":{\"fields\":{\"z\":{\"booleanValue\":true}}}}}}}"},
    {"{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\",\"fooValue\":null}]}}", NULL},
    {FSC_VECTOR("\"NaN\"", "1.0"), NULL},
    {"{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[]}}}}}", NULL},
  };
  for (size_t i = 0; i < sizeof(spelled) / sizeof(*spelled); ++i) {
    char request[1024], want[256];
    snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},"
             "{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":%s}}}]}]}}}", spelled[i].value);
    unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body);
    snprintf(want, sizeof(want), "\"x\":%s", spelled[i].stored ? spelled[i].stored : "");
    CHECK(spelled[i].stored ? code == 200U && fsc_has(body, want) : code == 400U);
  }
#undef FSC_VECTOR
#undef FSC_DISTANCE
  /* Geospatial search uses the same catalog as lexical search, scoped by field. */
#define GEO_POINT(y,x) "{\"geoPointValue\":{\"latitude\":" y ",\"longitude\":" x "}}"
#define GEO_DISTANCE(p) "{\"functionValue\":{\"name\":\"geo_distance\",\"args\":[{\"fieldReferenceValue\":\"loc\"}," p "]}}"
#define GEO_D GEO_DISTANCE(GEO_POINT("0","180"))
#define GEO_CMP(op,d,r) "{\"functionValue\":{\"name\":\"" op "\",\"args\":[" d "," r "]}}"
#define GEO_ZERO "{\"integerValue\":\"0\"}"
#define GEO_ALL GEO_CMP("lte",GEO_D,"{\"integerValue\":\"21000000\"}")
#define GEO_TEXT "{\"functionValue\":{\"name\":\"document_matches\",\"args\":[{\"stringValue\":\"tea\"}]}}"
#define GEO_PLACEMENT "The 'geo_distance' function can only be used in the search(...) stage."
#define GEO_PIPE(step) "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/places\"}]}," step "]}}}"
#define GEO_SEARCH(q,opts) GEO_PIPE("{\"name\":\"search\",\"options\":{\"query\":" q opts "}}")
#define GEO_ORDER "{\"mapValue\":{\"fields\":{\"expression\":" GEO_D ",\"direction\":{\"stringValue\":\"ascending\"}}}}"
#define GEO_FIELDS "{\"mapValue\":{\"fields\":{\"meters\":" GEO_D "}}}"
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  svc.profile.production_exact = false;
  for (unsigned populated = 0; populated < 2; ++populated) {
    if (populated) CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/missing", "", "owner", "{\"fields\":{}}", &body) == 200);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
          GEO_SEARCH(GEO_CMP("lte",GEO_DISTANCE(GEO_POINT("91","0")),GEO_ZERO),""), &body) == 400 && fsc_has(body, "FS_GEO_QUERY: geoPointValue.latitude"));
    if (populated) CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
          GEO_PIPE("{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"d\":" GEO_DISTANCE(GEO_ZERO) "}}}]}"), &body) == 400);
    static const char *const exact_queries[] = {
      GEO_SEARCH(GEO_CMP("lte",GEO_DISTANCE(GEO_POINT("91","0")),GEO_ZERO),""),
      GEO_SEARCH(GEO_CMP("lte",GEO_DISTANCE(GEO_POINT("0","181")),GEO_ZERO),""),
      GEO_SEARCH(GEO_CMP("lte",GEO_DISTANCE(GEO_ZERO),GEO_ZERO),""),
    };
    svc.profile.kind = FEMU_PROFILE_STRICT;
    svc.profile.production_exact = true;
    for (size_t j = 0; j < sizeof(exact_queries)/sizeof(*exact_queries); ++j)
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", exact_queries[j], &body) == 501 &&
            fsc_has(body, "FS_GEO_UNOBSERVED"));
    static const struct { const char *stage; unsigned axis; double coordinate; bool exact; } cases[] = {
      {"search", 1, 90, false}, {"search", 1, 91, false}, {"search", 2, 181, false},
      {"search", 1, 91, true}, {"search", 2, 181, true}, {"search", 0, 0, true},
      {"search", 1, NAN, true}, {"search", 2, INFINITY, true}, {"search", 1, -INFINITY, true},
      {"search", 1, NAN, false}, {"search", 2, INFINITY, false}, {"search", 1, -INFINITY, false},
      {"add_fields", 1, 91, false}, {"sort", 2, 181, false},
    };
    for (size_t sample = 0; sample < sizeof(cases)/sizeof(*cases); ++sample) {
      bool exact = cases[sample].exact;
      svc.profile.production_exact = exact;
      svc.profile.kind = exact ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
      uint8_t point[16], value[128], call[128], entry[160], stage[256], pipeline[512], wrapped[600], request[768];
      size_t vn = m5_pb_cstr(value, 5, "/places"), sn = m5_pb_cstr(stage, 1, "collection");
      sn += m5_pb_bytes(stage + sn, 2, value, vn);
      size_t pn = m5_pb_bytes(pipeline, 1, stage, sn), cn = m5_pb_cstr(call, 1, "geo_distance");
      vn = m5_pb_cstr(value, 19, "loc");
      cn += m5_pb_bytes(call + cn, 2, value, vn);
      vn = !cases[sample].axis ? m5_pb_val_int(value, 0) :
           m5_pb_bytes(value, 8, point, m5_pb_f64_field(point, cases[sample].axis, cases[sample].coordinate));
      cn += m5_pb_bytes(call + cn, 2, value, vn);
      vn = m5_pb_bytes(value, 20, call, cn);
      sn = m5_pb_cstr(stage, 1, cases[sample].stage);
      if (!strcmp(cases[sample].stage, "search")) {
        cn = m5_pb_cstr(call, 1, "lte");
        cn += m5_pb_bytes(call + cn, 2, value, vn);
        vn = m5_pb_val_int(value, 0);
        cn += m5_pb_bytes(call + cn, 2, value, vn);
        vn = m5_pb_bytes(value, 20, call, cn);
        size_t en = m5_pb_cstr(entry, 1, "query");
        en += m5_pb_bytes(entry + en, 2, value, vn);
        sn += m5_pb_bytes(stage + sn, 3, entry, en);
      } else {
        bool sort = !strcmp(cases[sample].stage, "sort");
        size_t en = m5_pb_cstr(entry, 1, sort ? "expression" : "meters");
        en += m5_pb_bytes(entry + en, 2, value, vn);
        size_t mn = m5_pb_bytes(call, 1, entry, en);
        if (sort) {
          en = m5_pb_cstr(entry, 1, "direction");
          vn = m5_pb_cstr(value, 17, "ascending");
          en += m5_pb_bytes(entry + en, 2, value, vn);
          mn += m5_pb_bytes(call + mn, 1, entry, en);
        }
        vn = m5_pb_bytes(value, 6, call, mn);
        sn += m5_pb_bytes(stage + sn, 2, value, vn);
      }
      pn += m5_pb_bytes(pipeline + pn, 1, stage, sn);
      size_t wn = m5_pb_bytes(wrapped, 1, pipeline, pn), rn = m5_pb_cstr(request, 1, "projects/p1/databases/(default)");
      rn += m5_pb_bytes(request + rn, 2, wrapped, wn);
      uint32_t status;
      const char *message;
      uint8_t *framed = NULL;
      size_t size = 0;
      bool mutated = false;
      CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
            femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(request, rn), now, &arena, &status, &message, &framed, &size, &mutated));
      CHECK(!mutated && status == (exact ? FEMU_GRPC_UNIMPLEMENTED : sample ? FEMU_GRPC_INVALID_ARGUMENT : FEMU_GRPC_OK));
      if (exact) CHECK(message && strstr(message, "FS_GEO_UNOBSERVED"));
      else if (sample) CHECK(message && strstr(message, "FS_GEO_QUERY:"));
      free(framed);
    }
    svc.profile.kind = FEMU_PROFILE_EMULATOR;
    svc.profile.production_exact = false;
  }
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/a", "", "owner", "{\"fields\":{\"loc\":" GEO_POINT("0","-179") "}}", &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/b", "", "owner", "{\"fields\":{\"loc\":" GEO_POINT("0","-180") "}}", &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/c", "", "owner", "{\"fields\":{\"loc\":" GEO_POINT("90","180") "}}", &body) == 200U);
  femu_json_val_t geo_catalog;
  char diagnostic[128];
  CHECK(!femu_config_file_text_indexes(femu_slice_from_cstr("{\"indexes\":[{\"collectionGroup\":\"places\",\"fields\":[{\"fieldPath\":\"loc\",\"searchConfig\":{\"geoSpec\":{\"geoJsonIndexingDisabled\":true}}}]}]}"),
      femu_slice_from_cstr("p1"), "(default)", true, &arena, &geo_catalog, diagnostic));
  CHECK(geo_catalog.u.array_val.count == 1);
  FILE *geo_cases = fopen("verification/pict/enterprise-geo.tsv", "r");
  char line_geo[128];
  CHECK(geo_cases && fgets(line_geo, sizeof(line_geo), geo_cases));
  while (fgets(line_geo, sizeof(line_geo), geo_cases)) {
    char profile[16], index[16], op[16], request[1024];
    CHECK(sscanf(line_geo, "%15s%15s%15s", profile, index, op) == 3);
    svc.profile.production_exact = !strcmp(profile, "exact");
    svc.profile.kind = !strcmp(profile, "emulator") ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT;
    svc.fs_text_indexes = !strcmp(index, "ready") ? &geo_catalog : NULL;
    snprintf(request, sizeof(request), GEO_SEARCH(GEO_CMP("%s",GEO_D,GEO_ZERO),""), op);
    unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body);
    if (svc.profile.production_exact) CHECK(code == 501 && fsc_has(body, "FS_GEO_UNOBSERVED"));
    else if (svc.profile.kind == FEMU_PROFILE_STRICT && strcmp(op, "lte")) CHECK(code == 400 && fsc_has(body, "FS_GEO_QUERY"));
    else if (!svc.fs_text_indexes && svc.profile.kind == FEMU_PROFILE_STRICT) CHECK(code == 400 && fsc_has(body, "FS_GEO_INDEX"));
    else {
      CHECK(code == 200);
      CHECK(fsc_has(body, "/places/b") == (strlen(op) == 3));
      CHECK(fsc_has(body, "/places/a") == (op[0] == 'g'));
    }
  }
  fclose(geo_cases);
  svc.profile.production_exact = false;
  svc.profile.kind = FEMU_PROFILE_STRICT;
  svc.fs_text_indexes = &geo_catalog;
  static const struct { const char *request, *want; unsigned code; } geo_checks[] = {
    {GEO_SEARCH(GEO_ALL,",\"sort\":{\"arrayValue\":{\"values\":[" GEO_ORDER "]}},\"add_fields\":" GEO_FIELDS ",\"offset\":{\"integerValue\":\"1\"},\"limit\":{\"integerValue\":\"1\"}"), "\"meters\":{\"doubleValue\":111195", 200},
    {GEO_PIPE("{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"exists\",\"args\":[{\"fieldReferenceValue\":\"loc\"}]}}]},{\"name\":\"sort\",\"args\":[" GEO_ORDER "]},{\"name\":\"add_fields\",\"args\":[" GEO_FIELDS "]},{\"name\":\"limit\",\"args\":[{\"integerValue\":\"1\"}]}"), "/places/b", 200},
    {GEO_SEARCH(GEO_CMP("and",GEO_ALL,GEO_CMP("or",GEO_CMP("lt",GEO_D,"{\"doubleValue\":111196}"),GEO_CMP("lte",GEO_D,GEO_ZERO))),""), "/places/a", 200},
    {GEO_SEARCH(GEO_CMP("less_than_or_equal",GEO_DISTANCE(GEO_POINT("90","-20")),GEO_ZERO),""), "/places/c", 200},
    {GEO_SEARCH(GEO_CMP("lte",GEO_D,"{\"doubleValue\":-1}"),""), "nonnegative", 400},
    {GEO_SEARCH(GEO_CMP("lte",GEO_D,"{\"stringValue\":\"1\"}"),""), "number", 400},
    {GEO_SEARCH(GEO_CMP("lte",GEO_DISTANCE(GEO_ZERO),GEO_ZERO),""), "geoPoint", 400},
    {GEO_SEARCH(GEO_CMP("lte",GEO_DISTANCE(GEO_POINT("-91","0")),GEO_ZERO),""), "FS_GEO_QUERY: geoPointValue.latitude", 400},
    {GEO_SEARCH(GEO_CMP("lte",GEO_DISTANCE(GEO_POINT("0","181")),GEO_ZERO),""), "FS_GEO_QUERY: geoPointValue.longitude", 400},
    {GEO_SEARCH(GEO_CMP("lte",GEO_DISTANCE(GEO_POINT("\"bad\"","0")),GEO_ZERO),""), "FS_GEO_QUERY: geoPointValue.latitude must be a number", 400},
    {GEO_SEARCH(GEO_ALL,",\"offset\":{\"integerValue\":\"-1\"}"), "FS_GEO_QUERY", 400},
    {GEO_SEARCH(GEO_ALL,",\"limit\":{\"integerValue\":\"-1\"}"), "FS_GEO_QUERY", 400},
    {GEO_SEARCH(GEO_ALL,",\"retrieval_depth\":{\"integerValue\":\"-1\"}"), "FS_GEO_QUERY", 400},
    {GEO_SEARCH(GEO_ALL,",\"select\":" GEO_FIELDS), "FS_GEO_UNSUPPORTED", 501},
#define RATING_GT GEO_CMP("greater_than","{\"fieldReferenceValue\":\"rating\"}","{\"integerValue\":\"4\"}")
    {GEO_SEARCH(RATING_GT,""), "FS_TEXT_UNSUPPORTED", 501},
    {GEO_SEARCH(GEO_CMP("and",GEO_TEXT,RATING_GT),""), "FS_TEXT_UNSUPPORTED", 501},
#undef RATING_GT
  };
  for (size_t i = 0; i < sizeof(geo_checks)/sizeof(*geo_checks); ++i) {
    svc.profile.kind = i == 1 || i == 2 ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT;
    unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_checks[i].request, &body);
    if (code != geo_checks[i].code || !fsc_has(body, geo_checks[i].want)) fprintf(stderr, "geo %zu: %u %.*s\n", i, code, (int)body.len, body.ptr);
    CHECK(code == geo_checks[i].code && fsc_has(body, geo_checks[i].want));
    if (i < 2) CHECK(!fsc_has(body, "/places/c") && !fsc_has(body, i ? "/places/a" : "/places/b"));
    if (i == 2) CHECK(!fsc_has(body, "/places/c"));
  }
  const char *geo_request = GEO_SEARCH(GEO_ALL,"");
  svc.profile.firestore_enterprise = false;
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_request, &body) == 400 && fsc_has(body, "PIPELINE_REQUIRES_ENTERPRISE_EDITION"));
  svc.profile.firestore_enterprise = true;
  for (unsigned exact = 0; exact < 2; ++exact) {
    svc.profile.production_exact = exact != 0;
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
          GEO_PIPE("{\"name\":\"where\",\"args\":[" GEO_ALL "]}"), &body) == 400 && fsc_has(body, GEO_PLACEMENT));
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_checks[1].request, &body) == 400 && fsc_has(body, GEO_PLACEMENT));
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
          GEO_PIPE("{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"d\":" GEO_CMP("geo_distance",GEO_POINT("0","0"),GEO_POINT("1","1")) "}}}]}"), &body) == 400 && fsc_has(body, GEO_PLACEMENT));
  }
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_checks[4].request, &body) == 501 && fsc_has(body, "FS_GEO_UNOBSERVED"));
  svc.profile.production_exact = false;
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
        GEO_SEARCH(GEO_ALL,",\"sort\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"expression\":" GEO_D ",\"direction\":{\"stringValue\":\"descending\"}}}}]}},\"limit\":{\"integerValue\":\"1\"}"), &body) == 200 &&
        fsc_has(body, "/places/c") && !fsc_has(body, "/places/b") && !fsc_has(body, "/places/a"));
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/null", "", "owner", "{\"fields\":{\"loc\":{\"nullValue\":null}}}", &body) == 200);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/string", "", "owner", "{\"fields\":{\"loc\":{\"stringValue\":\"x\"}}}", &body) == 200);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/map", "", "owner", "{\"fields\":{\"loc\":{\"mapValue\":{}}}}", &body) == 200);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_request, &body) == 200);
  CHECK(fsc_has(body, "/places/a") && fsc_has(body, "/places/b") && fsc_has(body, "/places/c"));
  CHECK(!fsc_has(body, "/places/missing") && !fsc_has(body, "/places/null") && !fsc_has(body, "/places/string") && !fsc_has(body, "/places/map"));
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/a", "", "owner", "{\"fields\":{\"loc\":" GEO_POINT("0","-179") ",\"rank\":" GEO_POINT("0","0") "}}", &body) == 200);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/places/b", "", "owner", "{\"fields\":{\"loc\":" GEO_POINT("0","-180") ",\"rank\":{\"stringValue\":\"x\"}}}", &body) == 200);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
        GEO_SEARCH(GEO_ALL,",\"sort\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"expression\":" GEO_CMP("geo_distance","{\"fieldReferenceValue\":\"rank\"}",GEO_POINT("0","0")) ",\"direction\":{\"stringValue\":\"ascending\"}}}}]}}"), &body) == 200);
  CHECK(fsc_has(body, "/places/a") && !fsc_has(body, "/places/b") && !fsc_has(body, "/places/c"));
  for (unsigned profile = 0; profile < 2; ++profile) {
    svc.profile.kind = profile ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    const char *mixed[] = {GEO_SEARCH(GEO_CMP("and",GEO_TEXT,GEO_ALL),""), GEO_SEARCH(GEO_CMP("and",GEO_ALL,GEO_TEXT),""),
                           GEO_SEARCH(GEO_CMP("or",GEO_TEXT,GEO_ALL),""), GEO_SEARCH(GEO_CMP("or",GEO_ALL,GEO_TEXT),"")};
    for (size_t j = 0; j < 4; ++j)
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", mixed[j], &body) == 400 && fsc_has(body, "FS_GEO_QUERY: mixed"));
    svc.profile.production_exact = true;
    for (size_t j = 0; j < sizeof(mixed)/sizeof(*mixed); ++j)
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", mixed[j], &body) == 501 && fsc_has(body, "FS_GEO_UNOBSERVED"));
    svc.profile.production_exact = false;
  }
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_checks[2].request, &body) == 400 && fsc_has(body, "FS_GEO_QUERY"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner",
        GEO_SEARCH(GEO_CMP("lte",GEO_CMP("geo_distance","{\"fieldReferenceValue\":\"`loc`\"}",GEO_POINT("0","180")),GEO_ZERO),""), &body) == 200 && fsc_has(body, "/places/b"));
  CHECK(!femu_config_file_text_indexes(femu_slice_from_cstr("{\"indexes\":[{\"collectionGroup\":\"places\",\"fields\":[{\"fieldPath\":\"`loc`\",\"searchConfig\":{\"geoSpec\":{}}}]}]}"),
      femu_slice_from_cstr("p1"), "(default)", true, &arena, &geo_catalog, diagnostic));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_request, &body) == 200 && fsc_has(body, "/places/a"));
  CHECK(!femu_config_file_text_indexes(femu_slice_from_cstr("{\"indexes\":[{\"collectionGroup\":\"places\",\"fields\":[{\"fieldPath\":\"other\",\"searchConfig\":{\"geoSpec\":{}}}]}]}"),
      femu_slice_from_cstr("p1"), "(default)", true, &arena, &geo_catalog, diagnostic));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_request, &body) == 400 && fsc_has(body, "FS_GEO_INDEX"));
  CHECK(femu_config_file_text_indexes(femu_slice_from_cstr("{\"indexes\":[{\"collectionGroup\":\"places\",\"fields\":[{\"fieldPath\":\"loc\",\"searchConfig\":{\"geoSpec\":{\"geoJsonIndexingDisabled\":1}}}]}]}"),
      femu_slice_from_cstr("p1"), "(default)", true, &arena, &geo_catalog, diagnostic) != NULL);
  const char *policies[] = {"{}", "{\"buildPolicy\":\"manual\"}", "{\"state\":\"CREATING\"}", "{\"buildPolicy\":\"manual\",\"state\":\"READY\"}"};
  for (size_t j = 0; j < sizeof(policies)/sizeof(*policies); ++j) {
    char catalog[512];
    snprintf(catalog, sizeof(catalog), "{\"schemaVersion\":1,\"indexes\":[{\"xFirebaseTestd\":%s,\"index\":{\"name\":\"projects/p1/databases/(default)/collectionGroups/places/indexes/geo\",\"fields\":[{\"fieldPath\":\"loc\",\"searchConfig\":{\"geoSpec\":{}}}]}}]}", policies[j]);
    CHECK(!femu_config_text_indexes(femu_slice_from_cstr(catalog), &arena, &svc.fs_text_indexes));
    unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", geo_request, &body);
    if (j == 0 || j == 3) CHECK(code == 200);
    else CHECK(code == 400 && fsc_has(body, "FS_GEO_INDEX"));
  }
#undef GEO_TEXT
#undef GEO_PLACEMENT
#undef GEO_FIELDS
#undef GEO_ORDER
#undef GEO_SEARCH
#undef GEO_PIPE
#undef GEO_ALL
#undef GEO_ZERO
#undef GEO_CMP
#undef GEO_D
#undef GEO_DISTANCE
#undef GEO_POINT
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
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
  svc.profile.kind = FEMU_PROFILE_STRICT;
  for (int exact = 0; exact < 2; ++exact) {
    svc.profile.production_exact = exact != 0;
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", search, &body) == 200U);
    CHECK(fsc_has(body, "/book/a"));
  }
  svc.profile.production_exact = false;
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  /* M4: omitted queryScope defaults to COLLECTION; buildPolicy="manual" with omitted state defaults to CREATING. */
  const char *default_scope = "[{\"index\":{\"name\":\"projects/p1/databases/(default)/collectionGroups/book/indexes/words\",\"fields\":[{\"fieldPath\":\"title\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\",\"matchType\":\"MATCH_GLOBALLY\"}]}}}]}}]";
  CHECK(femu_json_parse(femu_slice_from_cstr(default_scope), &arena, &entries) == FEMU_JSON_OK);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", search, &body) == 200U);
  CHECK(fsc_has(body, "/book/a"));
  const char *manual_creating = "[{\"index\":{\"name\":\"projects/p1/databases/(default)/collectionGroups/book/indexes/words\",\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"title\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\",\"matchType\":\"MATCH_GLOBALLY\"}]}}}]},\"xFirebaseTestd\":{\"buildPolicy\":\"manual\"}}]";
  CHECK(femu_json_parse(femu_slice_from_cstr(manual_creating), &arena, &entries) == FEMU_JSON_OK);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", search, &body) == 400U);
  /* S2: ideographic space separates words with the bundled tables. */
  CHECK(femu_json_parse(femu_slice_from_cstr(matching), &arena, &entries) == FEMU_JSON_OK);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/book/ws", "", "owner", "{\"fields\":{\"title\":{\"stringValue\":\"alpha\xe3\x80\x80""beta\"}}}", &body) == 200U);
  const char *ws_search = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/book\"}]},{\"name\":\"search\",\"options\":{\"query\":{\"functionValue\":{\"name\":\"document_matches\",\"args\":[{\"stringValue\":\"alpha\"}]}}}}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", ws_search, &body) == 200U);
  CHECK(fsc_has(body, "/book/ws"));
  CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/book/ws", "", "owner", "", &body) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/book/b", "", "owner", "{\"fields\":{\"title\":{\"stringValue\":\"ＣＯＦＦÉＥ:coffee Straße 東京\"}}}", &body) == 200U);
  const char *ranked = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/book\"}]},{\"name\":\"search\",\"options\":{\"query\":{\"functionValue\":{\"name\":\"document_matches\",\"args\":[{\"stringValue\":\"coffee\"}]}},\"add_fields\":{\"mapValue\":{\"fields\":{\"rank\":{\"functionValue\":{\"name\":\"score\"}}}}},\"sort\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"expression\":{\"functionValue\":{\"name\":\"score\"}},\"direction\":{\"stringValue\":\"descending\"}}}}]}},\"limit\":{\"integerValue\":\"1\"}}}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", ranked, &body) == 200U);
  CHECK(fsc_has(body, "/book/b") && !fsc_has(body, "/book/a") && fsc_has(body, "\"rank\":{\"doubleValue\":0.75595"));
  /* Words that follow each other as in the query add to the score. */
  double order_rank[2] = {0.0, 0.0};
  for (size_t i = 0; i < 2U; ++i) {
    char request[1024];
    const char *word = strstr(ranked, "coffee");
    snprintf(request, sizeof(request), "%.*s%s%s", (int)(word - ranked), ranked, i ? "coffee hot" : "hot coffee", word + 6);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
    char text[2048];
    snprintf(text, sizeof(text), "%.*s", (int)body.len, (const char *)body.ptr);
    const char *rank = strstr(text, "\"rank\":{\"doubleValue\":");
    CHECK(rank != NULL && strstr(text, "/book/a") != NULL);
    order_rank[i] = strtod(rank + 22, NULL);
  }
  if (fabs(order_rank[0] - order_rank[1] - 0.3) > 1e-12) fprintf(stderr, "ranks %.17g %.17g\n", order_rank[0], order_rank[1]);
  CHECK(fabs(order_rank[0] - order_rank[1] - 0.3) <= 1e-12);
  static const struct { const char *query, *hit, *skip; } lexical[] = {
    {"\"STRASSE 東\"", "/book/b", "/book/a"},
    {"\"coffee -straße\"", "/book/a", "/book/b"},
    {"\"\\\"coffee strasse\\\"\"", "/book/b", "/book/a"},
    {"\"title:\\\"東京\\\"\"", "/book/b", "/book/a"},
    {"\"cOffÉe\"", "/book/a", "/book/absent"},
  };
  for (size_t i = 0; i < sizeof(lexical)/sizeof(*lexical); ++i) {
    char request[1024];
    int len = snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/book\"}]},{\"name\":\"search\",\"options\":{\"query\":{\"functionValue\":{\"name\":\"document_matches\",\"args\":[{\"stringValue\":%s}]}}}}]}}}", lexical[i].query);
    CHECK(len > 0 && (size_t)len < sizeof(request));
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
    CHECK(fsc_has(body, lexical[i].hit) && !fsc_has(body, lexical[i].skip));
  }
  svc.fs_text_indexes = NULL;

  const char *scalar_request = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"found\":{\"functionValue\":{\"name\":\"regex_find\",\"args\":[{\"stringValue\":\"id=42\"},{\"stringValue\":\"id=([0-9]+)\"}]}},\"last\":{\"functionValue\":{\"name\":\"array_get\",\"args\":[{\"fieldReferenceValue\":\"a\"},{\"integerValue\":\"-1\"}]}},\"keys\":{\"functionValue\":{\"name\":\"map_keys\",\"args\":[{\"fieldReferenceValue\":\"nested\"}]}},\"power\":{\"functionValue\":{\"name\":\"pow\",\"args\":[{\"integerValue\":\"2\"},{\"integerValue\":\"3\"}]}},\"epoch\":{\"functionValue\":{\"name\":\"timestamp_to_unix_millis\",\"args\":[{\"functionValue\":{\"name\":\"unix_micros_to_timestamp\",\"args\":[{\"integerValue\":\"-1\"}]}}]}}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", scalar_request, &body) == 200U);
  CHECK(fsc_has(body, "\"found\":{\"stringValue\":\"42\"}"));
  CHECK(fsc_has(body, "\"last\":{\"integerValue\":\"5\"}"));
  CHECK(fsc_has(body, "\"keys\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"x\"}]}}"));
  CHECK(fsc_has(body, "\"epoch\":{\"integerValue\":\"-1\"}"));
  CHECK(fsc_has(body, "\"power\":{\"doubleValue\":8"));
  const char *unicode_scalar_request = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"upper\":{\"functionValue\":{\"name\":\"to_upper\",\"args\":[{\"stringValue\":\"Stra\\u00dfe\"}]}},\"hour\":{\"functionValue\":{\"name\":\"timestamp_extract\",\"args\":[{\"functionValue\":{\"name\":\"unix_seconds_to_timestamp\",\"args\":[{\"integerValue\":\"1719835200\"}]}},{\"stringValue\":\"hour\"},{\"stringValue\":\"America/New_York\"}]}},\"day\":{\"functionValue\":{\"name\":\"timestamp_trunc\",\"args\":[{\"functionValue\":{\"name\":\"unix_seconds_to_timestamp\",\"args\":[{\"integerValue\":\"0\"}]}},{\"stringValue\":\"day\"},{\"stringValue\":\"Asia/Tokyo\"}]}}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", unicode_scalar_request, &body) == 200U);
  CHECK(fsc_has(body, "\"upper\":{\"stringValue\":\"STRASSE\"}"));
  CHECK(fsc_has(body, "\"hour\":{\"integerValue\":\"8\"}"));
  CHECK(fsc_has(body, "\"day\":{\"timestampValue\":\"1969-12-31T15:00:00Z\"}"));
  /* M5: DST ambiguous wall time (2023-11-05T01:30 EDT -> 01:00 occurs twice) is rejected with 501 UNSUPPORTED. */
  const char *dst_ambig = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"h\":{\"functionValue\":{\"name\":\"timestamp_trunc\",\"args\":[{\"functionValue\":{\"name\":\"unix_seconds_to_timestamp\",\"args\":[{\"integerValue\":\"1699165800\"}]}},{\"stringValue\":\"hour\"},{\"stringValue\":\"America/New_York\"}]}}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", dst_ambig, &body) == 501U);
  /* S1: regex_find_all with anchored alternation finds both ^a and b. */
  const char *anchored_alt = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"m\":{\"functionValue\":{\"name\":\"regex_find_all\",\"args\":[{\"stringValue\":\"ab\"},{\"stringValue\":\"^a|b\"}]}}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", anchored_alt, &body) == 200U);
  CHECK(fsc_has(body, "\"m\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"a\"},{\"stringValue\":\"b\"}]}}"));
  /* CRC scan order is b, a. The earlier zero-size request consumed seed zero. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"doubleValue\":0.5},{\"stringValue\":\"percent\"}]}]}}}", &body) == 200U);
  CHECK(fsc_has(body, "/pipe/b") && !fsc_has(body, "/pipe/a"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"integerValue\":\"1\"},{\"stringValue\":\"documents\"}]}]}}}", &body) == 200U);
  CHECK(fsc_has(body, "/pipe/a") && !fsc_has(body, "/pipe/b"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"integerValue\":\"1\"},{\"stringValue\":\"documents\"}]}]}}}", &body) == 200U);
  CHECK(fsc_has(body, "/pipe/a") && !fsc_has(body, "/pipe/b"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"integerValue\":\"1\"},{\"stringValue\":\"documents\"}]}]}}}", &body) == 200U);
  CHECK(fsc_has(body, "/pipe/b") && !fsc_has(body, "/pipe/a"));

  const char *collections = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"joined\":{\"functionValue\":{\"name\":\"join\",\"args\":[{\"functionValue\":{\"name\":\"split\",\"args\":[{\"stringValue\":\"a,b,c\"},{\"stringValue\":\",\"}]}},{\"stringValue\":\"-\"}]}},\"slice\":{\"functionValue\":{\"name\":\"array_slice\",\"args\":[{\"fieldReferenceValue\":\"a\"},{\"integerValue\":\"-1\"}]}},\"literal\":{\"functionValue\":{\"name\":\"map_get\",\"args\":[{\"functionValue\":{\"name\":\"map_set\",\"args\":[{\"fieldReferenceValue\":\"nested\"},{\"stringValue\":\"k.x\"},{\"integerValue\":\"42\"}]}},{\"stringValue\":\"k.x\"}]}},\"replaced\":{\"functionValue\":{\"name\":\"string_replace_all\",\"args\":[{\"stringValue\":\"abcabc\"},{\"stringValue\":\"bc\"},{\"stringValue\":\"x\"}]}},\"digits\":{\"functionValue\":{\"name\":\"regex_find_all\",\"args\":[{\"stringValue\":\"a1b2\"},{\"stringValue\":\"[0-9]\"}]}}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", collections, &body) == 200U);
  CHECK(fsc_has(body, "\"joined\":{\"stringValue\":\"a-b-c\"}"));
  CHECK(fsc_has(body, "\"slice\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"5\"}]}}"));
  CHECK(fsc_has(body, "\"literal\":{\"integerValue\":\"42\"}"));
  CHECK(fsc_has(body, "\"replaced\":{\"stringValue\":\"axax\"}"));
  CHECK(fsc_has(body, "\"digits\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"1\"},{\"stringValue\":\"2\"}]}}"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"integerValue\":\"2\"},{\"stringValue\":\"percent\"}]}]}}}", &body) == 400U);
  CHECK(fsc_has(body, "between 0.0 and 1.0"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"doubleValue\":\"NaN\"},{\"stringValue\":\"percent\"}]}]}}}", &body) == 400U);
  CHECK(fsc_has(body, "between 0.0 and 1.0"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"doubleValue\":-0.1},{\"stringValue\":\"percent\"}]}]}}}", &body) == 400U);
  CHECK(fsc_has(body, "between 0.0 and 1.0"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"doubleValue\":0.0},{\"stringValue\":\"percent\"}]}]}}}", &body) == 200U);
  CHECK(!fsc_has(body, "/pipe/a") && !fsc_has(body, "/pipe/b"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sample\",\"args\":[{\"doubleValue\":1.0},{\"stringValue\":\"percent\"}]}]}}}", &body) == 200U);
  CHECK(fsc_has(body, "/pipe/a") && fsc_has(body, "/pipe/b"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"regex_find\",\"args\":[{\"stringValue\":\"ab\"},{\"stringValue\":\"(a)(b)\"}]}}}}}]}]}}}", &body) == 400U);
  CHECK(fsc_has(body, "At most one capture group"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"timestamp_extract\",\"args\":[{\"functionValue\":{\"name\":\"unix_seconds_to_timestamp\",\"args\":[{\"integerValue\":\"0\"}]}},{\"stringValue\":\"day\"},{\"stringValue\":\"Not/AZone\"}]}}}}}]}]}}}", &body) == 400U);
  CHECK(fsc_has(body, "given an invalid timezone"));

  const char *callbacks = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"mapped\":{\"functionValue\":{\"name\":\"array_transform\",\"args\":[{\"fieldReferenceValue\":\"a\"},{\"stringValue\":\"x\"},{\"functionValue\":{\"name\":\"add\",\"args\":[{\"variableReferenceValue\":\"x\"},{\"integerValue\":\"1\"}]}}]}},\"recovery\":{\"functionValue\":{\"name\":\"if_error\",\"args\":[{\"functionValue\":{\"name\":\"sqrt\",\"args\":[{\"integerValue\":\"-1\"}]}},{\"integerValue\":\"42\"}]}},\"rounded\":{\"functionValue\":{\"name\":\"round\",\"args\":[{\"integerValue\":\"155\"},{\"integerValue\":\"-1\"}]}},\"trimmed\":{\"functionValue\":{\"name\":\"trim\",\"args\":[{\"stringValue\":\"　text \"}]}},\"numeric\":{\"functionValue\":{\"name\":\"is_type\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"stringValue\":\"number\"}]}},\"largest\":{\"functionValue\":{\"name\":\"maximum_n\",\"args\":[{\"fieldReferenceValue\":\"a\"},{\"integerValue\":\"1\"}]}},\"ref\":{\"functionValue\":{\"name\":\"collection_id\",\"args\":[{\"fieldReferenceValue\":\"__name__\"}]}},\"distance\":{\"functionValue\":{\"name\":\"dot_product\",\"args\":[{\"fieldReferenceValue\":\"vec\"},{\"fieldReferenceValue\":\"vec\"}]}}}}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", callbacks, &body) == 200U);
  CHECK(fsc_has(body, "\"mapped\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"5\"},{\"integerValue\":\"6\"}]}}"));
  CHECK(fsc_has(body, "\"recovery\":{\"integerValue\":\"42\"}"));
  CHECK(fsc_has(body, "\"rounded\":{\"integerValue\":\"160\"}"));
  CHECK(fsc_has(body, "\"trimmed\":{\"stringValue\":\"text\"}"));
  CHECK(fsc_has(body, "\"numeric\":{\"booleanValue\":true}"));
  CHECK(fsc_has(body, "\"largest\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"5\"}]}}"));
  CHECK(fsc_has(body, "\"ref\":{\"stringValue\":\"pipe\"}"));
  CHECK(fsc_has(body, "\"distance\":{\"doubleValue\":1"));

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
      for (size_t k = 0; k < sizeof(cases)/sizeof(*cases); ++k) {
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
  {
    svc.profile.kind = FEMU_PROFILE_STRICT;
    uint8_t value[32], stage[64], pipeline[128], wrapped[160], request[256];
    size_t vn = m5_pb_cstr(value, 5, "/pipe"), sn = m5_pb_cstr(stage, 1, "collection");
    sn += m5_pb_bytes(stage + sn, 2, value, vn);
    size_t pn = m5_pb_bytes(pipeline, 1, stage, sn);
    sn = m5_pb_cstr(stage, 1, "add_window_fields");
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
    CHECK(!mutated && status == FEMU_GRPC_UNIMPLEMENTED);
    free(framed);
  }
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}

static size_t growth_pb_call(uint8_t *out, const char *name, const uint8_t *arg, size_t len, unsigned times) {
  uint8_t call[1024];
  size_t n = m5_pb_cstr(call, 1, name);
  for (unsigned i = 0; i < times; ++i) n += m5_pb_bytes(call + n, 2, arg, len);
  CHECK(n <= sizeof(call));
  return m5_pb_bytes(out, 20, call, n);
}

/* {"name": value}, the argument of a select. */
static size_t growth_pb_map(uint8_t *out, const char *name, const uint8_t *value, size_t len) {
  uint8_t entry[1100], map[1200];
  size_t n = m5_pb_cstr(entry, 1, name);
  n += m5_pb_bytes(entry + n, 2, value, len);
  CHECK(n <= sizeof(entry));
  return m5_pb_bytes(out, 6, map, m5_pb_bytes(map, 1, entry, n));
}

static size_t growth_pb_stage(uint8_t *out, const char *name, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  uint8_t stage[1400];
  size_t n = m5_pb_cstr(stage, 1, name);
  n += m5_pb_bytes(stage + n, 2, a, a_len);
  if (b) n += m5_pb_bytes(stage + n, 2, b, b_len);
  CHECK(n <= sizeof(stage));
  return m5_pb_bytes(out, 1, stage, n);
}

/* `rows` rows whose text or array doubles `times` times, over gRPC: the answer's allowance is for all its messages. */
static void growth_over_grpc(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, unsigned rows, const char *function, unsigned times,
                             unsigned want) {
  uint8_t x[16], value[1300], call[1100], *stages = malloc(65536), *wrapped = malloc(65600), *request = malloc(65700), *frames = NULL;
  CHECK(stages && wrapped && request);
  size_t xn = m5_pb_cstr(x, 19, "x"), n = m5_pb_cstr(value, 5, "/pipe");
  size_t at = growth_pb_stage(stages, "collection", value, n, NULL, 0);
  uint8_t one[8];
  size_t one_len = m5_pb_cstr(one, 17, "a");
  n = growth_pb_map(value, "x", call, growth_pb_call(call, "array", one, one_len, rows));
  at += growth_pb_stage(stages + at, "select", value, n, NULL, 0);
  at += growth_pb_stage(stages + at, "unnest", x, xn, x, xn);
  n = growth_pb_map(value, "x", call, growth_pb_call(call, function, x, xn, 2));
  for (unsigned i = 0; i < times; ++i) at += growth_pb_stage(stages + at, "select", value, n, NULL, 0);
  CHECK(at < 65536U);
  n = m5_pb_cstr(request, 1, "projects/p1/databases/(default)");
  n += m5_pb_bytes(request + n, 2, wrapped, m5_pb_bytes(wrapped, 1, stages, at));
  uint32_t status = 99;
  const char *message = NULL;
  size_t size = 0, answers = 0;
  bool mutated = false;
  CHECK(femu_services_dispatch_grpc_framed(svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"), femu_slice_from_cstr("Bearer owner"),
      femu_slice_from_bytes(request, n), now, arena, &status, &message, &frames, &size, &mutated));
  for (size_t i = 0; i + 5 <= size; ++answers) i += 5 + ((size_t)frames[i+1] << 24 | (size_t)frames[i+2] << 16 | (size_t)frames[i+3] << 8 | frames[i+4]);
  if (status != want) fprintf(stderr, "%u rows, %s x %u: %u %s\n", rows, function, times, status, message);
  CHECK(status == want && (want ? !strcmp(message, FEMU_PIPELINE_TOO_LARGE) && !size : answers >= rows));
  free(frames);
  free(request);
  free(wrapped);
  free(stages);
  femu_arena_reset_state(arena);
}

/* Each select stage refers to its input twice, so a value doubles with every stage while it shares its subtrees. */
static FEMU_TEST_NOINLINE void test_fs_pipeline_growth(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  svc.profile.firestore_enterprise = true;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t body;
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pipe/a", "", "owner",
                "{\"fields\":{\"v\":{\"integerValue\":\"42\"}}}", &body) == 200U);
  static const char start[] = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},"
      "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"fieldReferenceValue\":\"v\"}}}}]}";
  static const char twice[] = ",{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x.a\":{\"fieldReferenceValue\":\"x\"},\"x.b\":{\"fieldReferenceValue\":\"x\"}}}}]}";
  static const char sort[] = ",{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"x\"}}}}]}";
  static const char none[] = ",{\"name\":\"limit\",\"args\":[{\"integerValue\":\"0\"}]}";
  static const struct { unsigned stages; const char *tail, *last; unsigned code; const char *text; } rows[] = {
    {10, "", "", 200, "\"42\""},
    {22, "", "", 501, FEMU_PIPELINE_TOO_LARGE},
    {30, "", "", 501, FEMU_PIPELINE_TOO_LARGE},
    {20, sort, none, 200, "executionTime"},
    {22, sort, none, 501, FEMU_PIPELINE_TOO_LARGE},
    {30, sort, none, 501, FEMU_PIPELINE_TOO_LARGE},
    {30, none, "", 200, "executionTime"}
  };
  for (size_t i = 0; i < sizeof(rows) / sizeof(*rows); ++i) {
    char request[8192];
    size_t used = (size_t)snprintf(request, sizeof(request), "%s", start);
    for (unsigned j = 0; j < rows[i].stages; ++j) used += (size_t)snprintf(request + used, sizeof(request) - used, "%s", twice);
    used += (size_t)snprintf(request + used, sizeof(request) - used, "%s%s]}}}", rows[i].tail, rows[i].last);
    CHECK(used < sizeof(request));
    unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body);
    if (code != rows[i].code) fprintf(stderr, "row %zu: %u %.*s\n", i, code, body.len > 200 ? 200 : (int)body.len, body.ptr);
    CHECK(code == rows[i].code && fsc_has(body, rows[i].text));
  }
  /* Every value and every stage alone stays small enough; only all of them together do not. */
  char name[1401], deep[1500];
  memset(name, 'k', 1400);
  name[1400] = 0;
  for (size_t i = 0; i < 1499; ++i) deep[i] = i % 2 ? '.' : 'a';
  deep[1499] = 0;
#define GROWTH_FIELD "{\"fieldReferenceValue\":\"x\"}"
#define GROWTH_CALL(name, args) "{\"functionValue\":{\"name\":\"" name "\",\"args\":[" args "]}}"
#define GROWTH_SELECT(name, value) ",{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"" name "\":" value "}}}]}"
  static const char pair[] = GROWTH_SELECT("x", GROWTH_CALL("array", GROWTH_FIELD "," GROWTH_FIELD));
  static const char joined[] = GROWTH_SELECT("x", GROWTH_CALL("array_concat", GROWTH_FIELD "," GROWTH_FIELD));
  static const char text[] = GROWTH_SELECT("x", "{\"stringValue\":\"ab\"}");
  static const char texts[] = GROWTH_SELECT("x", GROWTH_CALL("string_concat", GROWTH_FIELD "," GROWTH_FIELD));
  static const char same[] = GROWTH_CALL("equal", GROWTH_FIELD "," GROWTH_FIELD);
  static const char branch[] = ",{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}]}}]}"
      GROWTH_SELECT("x", "{\"stringValue\":\"ab\"}");
  char named[3200], wrap[1700], outer[1700];
  (void)snprintf(named, sizeof(named), ",{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x.%s\":" GROWTH_FIELD ",\"x.b\":" GROWTH_FIELD "}}}]}", name);
  (void)snprintf(outer, sizeof(outer), GROWTH_SELECT("%s", GROWTH_FIELD), deep);
  (void)snprintf(wrap, sizeof(wrap), GROWTH_SELECT("%s", "{\"fieldReferenceValue\":\"a\"}"), deep);
  static const char sort_a[] = ",{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"a\"}}}}]}";
  enum { NO_MORE = 0, COMPARE_OFTEN = 1 };
  const struct { const char *first, *each; unsigned times; const char *last; int more; unsigned code; const char *text; } together[] = {
    {branch, texts, 10, none, NO_MORE, 200, "executionTime"},
    {branch, texts, 40, none, NO_MORE, 501, FEMU_PIPELINE_TOO_LARGE},
    {"", pair, 10, "", COMPARE_OFTEN, 200, "{\"booleanValue\":true}"},
    {"", pair, 21, "", COMPARE_OFTEN, 501, FEMU_PIPELINE_TOO_LARGE},
    {pair, joined, 10, none, NO_MORE, 200, "executionTime"},
    {pair, joined, 30, none, NO_MORE, 501, FEMU_PIPELINE_TOO_LARGE},
    {text, texts, 10, none, NO_MORE, 200, "executionTime"},
    {text, texts, 40, none, NO_MORE, 501, FEMU_PIPELINE_TOO_LARGE},
    {"", named, 3, "", NO_MORE, 200, "kkkk"},
    {"", named, 17, "", NO_MORE, 501, FEMU_PIPELINE_TOO_LARGE},
    {outer, wrap, 300, none, NO_MORE, 200, "executionTime"},
    {outer, wrap, 300, "", NO_MORE, 200, "\"integerValue\":\"42\""},
    {outer, wrap, 4, sort_a, NO_MORE, 200, "\"integerValue\":\"42\""},
    {outer, wrap, 300, sort_a, NO_MORE, 501, "comparing a value nested this deeply is unsupported locally"}
  };
  size_t capacity = 600000;
  char *long_request = malloc(capacity);
  CHECK(long_request);
  for (size_t i = 0; i < sizeof(together) / sizeof(*together); ++i) {
    size_t used = (size_t)snprintf(long_request, capacity, "%s%s", start, together[i].first);
    for (unsigned j = 0; j < together[i].times; ++j) used += (size_t)snprintf(long_request + used, capacity - used, "%s", together[i].each);
    if (together[i].more == COMPARE_OFTEN) {
      used += (size_t)snprintf(long_request + used, capacity - used, ",{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"e\":{\"functionValue\":{\"name\":\"and\",\"args\":[");
      for (unsigned j = 0; j < 200; ++j) used += (size_t)snprintf(long_request + used, capacity - used, "%s%s", j ? "," : "", same);
      used += (size_t)snprintf(long_request + used, capacity - used, "]}}}}}]}");
    }
    used += (size_t)snprintf(long_request + used, capacity - used, "%s]}}}", together[i].last);
    CHECK(used < capacity);
    unsigned code = fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", long_request, &body);
    if (code != together[i].code || !fsc_has(body, together[i].text))
      fprintf(stderr, "together %zu: %u %.*s\n", i, code, body.len > 300 ? 300 : (int)body.len, body.ptr);
    CHECK(code == together[i].code && fsc_has(body, together[i].text));
    femu_arena_reset_state(&arena);
  }
  free(long_request);
  growth_over_grpc(&svc, &arena, now, 1, "array", 10, FEMU_GRPC_OK);
  growth_over_grpc(&svc, &arena, now, 4, "array", 18, FEMU_GRPC_OK); /* about 33 MiB */
  growth_over_grpc(&svc, &arena, now, 9, "array", 18, FEMU_GRPC_UNIMPLEMENTED);
  growth_over_grpc(&svc, &arena, now, 1, "string_concat", 10, FEMU_GRPC_OK);
  growth_over_grpc(&svc, &arena, now, 1, "string_concat", 40, FEMU_GRPC_UNIMPLEMENTED);
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}

static FEMU_TEST_NOINLINE void test_fs_pipeline_argument_shapes(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  svc.profile.firestore_enterprise = true;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t body;
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pipe/a", "", "owner",
                "{\"fields\":{\"v\":{\"integerValue\":\"42\"}}}", &body) == 200U);
  const char *format = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},%s]}}}";
  char line[128], request[4608], stage[4096];
#ifdef FEMU_TEST_ALLOC_COUNTERS
  extern void femu_test_fail_pipeline_allocation(unsigned site);
  for (unsigned site = 1; site <= 4; ++site) {
    const char *step = site == 3 ? "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__bad__\":{\"integerValue\":1}}}}}}}]}" :
        "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"a.b\":{\"fieldReferenceValue\":\"v\"}}}}]}";
    CHECK(snprintf(request, sizeof(request), format, step) > 0);
    if (site == 4) {
      CHECK(snprintf(request, sizeof(request), "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/pipe/a\",\"fieldTransforms\":[{\"fieldPath\":\"a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a\",\"increment\":{\"integerValue\":1}}]}}]}") > 0);
    }
    femu_test_fail_pipeline_allocation(site);
    CHECK(fsc_req(&svc, &arena, now, "POST", site == 4 ? FSC_DOCS ":commit" : FSC_DOCS ":executePipeline", "", "owner", request, &body) == 500U);
  }
  static const char *const allocations[] = {
    "{\"integerValue\":1}", "{\"integerValue\":1}", "{\"integerValue\":1}",
    "{\"integerValue\":1},\"extra\":{\"integerValue\":1}",
    "{\"functionValue\":{\"name\":\"no_such_function\"}}",
    "{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":1}]}}",
    "{\"functionValue\":{\"name\":\"abs\",\"args\":[{\"stringValue\":\"bad\"}]}}"
  };
  for (unsigned i = 0; i < sizeof(allocations)/sizeof(*allocations); ++i) {
    CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":%s}}}]}", allocations[i]) > 0);
    CHECK(snprintf(request, sizeof(request), format, stage) > 0);
    femu_test_fail_pipeline_allocation(5 + i);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 500U);
  }
  char long_name[1501];
  memset(long_name, 'a', 1500);
  long_name[1500] = 0;
  CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"%s\":{\"fieldReferenceValue\":\"v\"}}}}]}", long_name) > 0);
  const char *const decoded[] = {"{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"`a\\\\`b`\"}]}", stage};
  for (unsigned i = 0; i < 2; ++i) {
    CHECK(snprintf(request, sizeof(request), format, decoded[i]) > 0);
    femu_test_fail_pipeline_allocation(13 + i);
    /* A failure stays recorded in the arena, so it gets one of its own. */
    femu_arena_t failing;
    CHECK(femu_arena_init(&failing, 262144U));
    CHECK(fsc_req(&svc, &failing, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 500U);
    femu_arena_destroy(&failing);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == (i ? 400U : 200U));
  }
#endif
  CHECK(femu_pipeline_name_cmp(femu_slice_from_cstr("a/q"), femu_slice_from_cstr("a-b/q")) < 0);
  CHECK(femu_pipeline_name_cmp(femu_slice_from_cstr("a-b/q"), femu_slice_from_cstr("a/q")) > 0);
  CHECK(femu_pipeline_name_cmp(femu_slice_from_cstr("a/q"), femu_slice_from_cstr("a/q")) == 0);
  CHECK(femu_pipeline_name_cmp(femu_slice_from_cstr("a/q"), femu_slice_from_cstr("a/qq")) < 0);
  static const struct { const char *steps; unsigned emulator, strict; const char *text; } review[] = {
      {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"y\":{\"functionValue\":{\"name\":\"select\",\"args\":[{\"integerValue\":1}]}}}}}]}", 501, 501, "is unsupported locally"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"n\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"divide\",\"args\":[{\"fieldReferenceValue\":\"n\"},{\"integerValue\":0}]}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"integerValue\":0}}}}]},{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"descending\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}", 200, 200, "executionTime"},
      {"{\"name\":\"sort\"}", 400, 400, "received 0"},
      {"{\"name\":\"sort\",\"args\":null}", 400, 501, "received 0"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"v\"},\"__x__\":{\"integerValue\":\"1\"}}}}]}", 400, 501, "unexpected fields: [__x__]"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"v\"},\"extra\":{\"integerValue\":\"1\"}}}}]}", 400, 400, "unexpected fields: [extra]"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"up\\u0000down\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}", 400, 501, "up\\u0000down"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"nope\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}}}}}]}", 400, 400, "did you mean 'nor'"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"}]}}}}}]}", 400, 501, "takes [2..2]"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"variableReferenceValue\":\"a\"}}}}]}", 501, 501, "variable and pipeline operands"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"a..b\"}}}}]}", 400, 501, "field path segment 1 is empty"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"abs\",\"args\":[{\"stringValue\":\"bad\"}]}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"},{\"stringValue\":\"bad\"}]}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"divide\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"0\"}]}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"mod\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"0\"}]}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"distinct\",\"args\":[{},{\"integerValue\":1}]}", 400, 501, "exactly one *Value key"},
      {"{\"name\":\"distinct\",\"args\":[],\"options\":{\"x\":{\"integer_value\":null}}}", 400, 501, "exactly one *Value key"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"sqrt\",\"args\":[{\"integerValue\":\"-1\"}]}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"sort\",\"args\":[]}", 400, 400, "takes [1..+\u221e)"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{}}}]}", 400, 400, "missing 'expression'"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"integerValue\":\"1\"},\"z\":{\"integerValue\":\"1\"}}}}]}", 400, 501, "missing 'expression'"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}", 400, 400, "missing 'direction'"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"integerValue\":\"1\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}", 400, 400, "Expected Order.direction to be STRING_VALUE, but was INTEGER_VALUE."},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"up\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}", 400, 400, "Unsupported direction 'up'. Valid options are: [ascending, descending]."},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"zz\":{\"integerValue\":\"1\"},\"aa\":{\"integerValue\":\"1\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}", 400, 501, "unexpected fields: [aa, zz]"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"integerValue\":\"1\"}}}}]}", 200, 200, "executionTime"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"1\"}]}}}}}]}", 200, 200, "executionTime"},
      {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"nope\",\"args\":[{\"integerValue\":\"1\"}]}}}}}]}", 501, 501, "is unsupported locally"},
      {"{\"name\":\"distinct\",\"args\":[{\"geo_point_value\":{\"latitude\":91}},{\"integerValue\":\"1\"}]}", 400, 501, "latitude out of range"},
      {"{\"name\":\"distinct\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}],\"options\":{\"x\":{\"mapValue\":{\"fields\":{\"k\":{\"geoPointValue\":{\"longitude\":-181}}}}}}}", 400, 501, "longitude out of range"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"integerValue\":\"1\"},\"__extra__\":{\"integerValue\":\"1\"},\"value\":{\"arrayValue\":{\"values\":[]}}}}}}}}]}", 400, 501, "Field __type__ must be a string"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"__extra__\":{\"integerValue\":\"1\"},\"value\":{\"arrayValue\":{\"values\":[]}}}}}}}}]}", 400, 501, "Vector value map has extraneous entries."},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":\"x\"}}}}]}", 400, 501, "error"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{},\"extra\":1}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"arrayValue\":{\"values\":[],\"extra\":1}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"abs\",\"args\":[{\"integerValue\":1}],\"extra\":1}}}}}]}", 400, 501, "error"},
      {"{\"name\":\"distinct\",\"args\":[{\"timestampValue\":\"bad\"},{\"integerValue\":1}]}", 400, 501, "error"},
      {"{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]}]}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"__name__\"}]}", 200, 200, "createTime"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}]}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"__name__\"}]}", 200, 200, "createTime"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":-0}]}}}}}}}}]}", 200, 200, "executionTime"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__b__\":{\"integerValue\":1},\"__a__\":{\"integerValue\":2},\"__b__\":{\"integerValue\":3}}}}}}}]}", 400, 501, "field name '__a__'"},
      {"{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"equal\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"1\"}]}}]},{\"name\":\"select\",\"args\":[{\"integerValue\":\"1\"}]}", 400, 501, "got an integer"},
      {"{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"v\"}]},{\"name\":\"select\",\"args\":[{\"integerValue\":\"1\"}]}", 400, 501, "got an integer"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"select\",\"args\":[{\"integerValue\":\"1\"}]}", 400, 501, "got an integer"},
      {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"a\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[]}}}}}}}}]}", 400, 501, "received 1"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{}}}]},{\"name\":\"limit\",\"args\":[{\"booleanValue\":true}]}", 400, 501, "BOOLEAN_VALUE"},
      {"{\"name\":null,\"args\":[]}", 400, 501, "Unsupported stage:"},
      {"{\"name\":\"\"}", 400, 501, "Unsupported stage:"},
      {"{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"equal\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"Infinity\"}]}}}}}]}}]}", 200, 200, "executionTime"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"mapValue\":{\"fields\":{\"__b__\":{\"integerValue\":\"1\"},\"__a__\":{\"integerValue\":\"1\"}}}}}}}]}", 400, 400, "field name '__b__'"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"a\":{\"functionValue\":{\"name\":\"is_error\",\"args\":[{\"mapValue\":{\"fields\":{\"__x__\":{\"integerValue\":\"1\"}}}}]}}}}}]}", 400, 501, "field name '__x__'"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"a\":{\"functionValue\":{\"name\":\"if_error\",\"args\":[{\"mapValue\":{\"fields\":{\"__x__\":{\"integerValue\":\"1\"}}}},{\"integerValue\":\"1\"}]}}}}}]}", 400, 501, "field name '__x__'"},
      {"{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]}]}}]}", 200, 200, "createTime"},
      {"{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]}]}}]},{\"name\":\"limit\",\"args\":[{\"integerValue\":\"2\"}]}", 200, 200, "createTime"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}]}}]}", 200, 200, "createTime"},
      {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}]}}]},{\"name\":\"limit\",\"args\":[{\"integerValue\":\"2\"}]}", 200, 200, "createTime"},
  };
  for (unsigned strict = 0; strict < 2; ++strict) {
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    for (size_t i = 0; i < sizeof(review)/sizeof(review[0]); ++i) {
      CHECK(snprintf(request, sizeof(request), format, review[i].steps) > 0);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == (strict ? review[i].strict : review[i].emulator));
      if (strstr(review[i].steps, "\"name\":\"sort\"") && !strcmp(review[i].text, "error")) {
        if (strict) CHECK(fsc_has(body, "sort: a refusal inside this stage's expression"));
        else if (strstr(review[i].steps, "\"sqrt\"")) CHECK(fsc_has(body, "cannot be used on negative numbers"));
        else if (strstr(review[i].steps, "\"divide\"")) CHECK(fsc_has(body, "non-zero right operand"));
        else if (strstr(review[i].steps, "\"mod\"")) CHECK(fsc_has(body, "non-zero divisor"));
        else CHECK(fsc_has(body, "FUNCTION_WRONG_TYPE") && fsc_has(body, "STRING"));
      }
      CHECK(fsc_has(body, review[i].text));
    }
    const char *ids[] = {"projects/démo-oneof/databases/(default)/documents", "projects/p1/databases/(default)é/documents"};
    for (unsigned j = 0; j < 2; ++j) {
      uint8_t req[128], *reply = NULL;
      size_t len = m5_pb_cstr(req, 1, ids[j]), bytes = 0;
      uint32_t status;
      const char *msg;
      bool mutated;
      CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/Commit"),
          femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(req, len), now, &arena, &status, &msg, &reply, &bytes, &mutated));
      CHECK(status == (j ? 5U : 3U) && msg && strstr(msg, j ? "does not exist" : "invalid character at byte offset 1"));
      free(reply);
    }
    for (unsigned left = 0; left < 2; ++left) {
      uint8_t value[512], stage_pb[640], pipeline[1024], wrapped[1100], req[1200], *reply = NULL;
      size_t vn = m5_pb_cstr(value, 5, "/pipe");
      size_t sn = m5_pb_cstr(stage_pb, 1, "collection");
      sn += m5_pb_bytes(stage_pb + sn, 2, value, vn);
      size_t source = m5_pb_bytes(pipeline, 1, stage_pb, sn);
      uint8_t field[16], entry[32], map[64];
      size_t fn = m5_pb_cstr(field, 19, "v"), en = m5_pb_cstr(entry, 1, "out");
      en += m5_pb_bytes(entry + en, 2, field, fn);
      size_t mn = m5_pb_bytes(map, 1, entry, en);
      vn = m5_pb_bytes(value, 6, map, mn);
      sn = m5_pb_cstr(stage_pb, 1, "select");
      sn += m5_pb_bytes(stage_pb + sn, 2, value, vn);
      size_t both = source + m5_pb_bytes(pipeline + source, 1, stage_pb, sn);
      vn = m5_pb_bytes(value, 21, pipeline, left ? source : both);
      sn = m5_pb_cstr(stage_pb, 1, "union");
      sn += m5_pb_bytes(stage_pb + sn, 2, value, vn);
      size_t pn = left ? both : source;
      pn += m5_pb_bytes(pipeline + pn, 1, stage_pb, sn);
      size_t wn = m5_pb_bytes(wrapped, 1, pipeline, pn);
      size_t rn = m5_pb_cstr(req, 1, "projects/p1/databases/(default)"), bytes = 0;
      rn += m5_pb_bytes(req + rn, 2, wrapped, wn);
      uint32_t status;
      const char *msg;
      bool mutated;
      CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
          femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(req, rn), now, &arena, &status, &msg, &reply, &bytes, &mutated));
      CHECK(status == 0 && bytes > 5);
      size_t pos = 5;
      for (unsigned j = 0; j < 2; ++j) {
        CHECK(pos + 2 < bytes && reply[pos] == 0x12 && reply[pos+1] < 128);
        size_t size = reply[pos+1];
        pos += 2;
        CHECK(size && pos + size <= bytes);
        CHECK(reply[pos] == (left == j ? 0x0a : 0x12));
        if (left != j) CHECK(size == 11 && !memcmp(reply + pos, "\x12\x09\x0a\x03out\x12\x02\x10\x2a", 11));
        pos += size;
      }
      free(reply);
    }
    const unsigned depths[] = {31, 32, 33, 40, 200, 400, 750};
    for (size_t j = 0; j < sizeof(depths)/sizeof(depths[0]); ++j) {
      unsigned depth = depths[j];
      char path[1500];
      for (unsigned k = 0; k < depth; ++k) {
        path[2*k] = 'a';
        path[2*k+1] = k+1 == depth ? 0 : '.';
      }
      if (depth <= 200) {
        CHECK(snprintf(request, sizeof(request), "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/pipe/a\",\"fieldTransforms\":[{\"fieldPath\":\"%s\",\"increment\":{\"integerValue\":\"1\"}}]}}]}", path) > 0);
        CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", request, &body) == 400U);
        CHECK(fsc_has(body, "exceeds 20 (Exact)"));
        CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", request, &body) == 200U);
        CHECK(snprintf(stage, sizeof(stage), "DEPTH: %u exceeds 20 (Exact)", depth-1) > 0 && fsc_has(body, stage));
        uint8_t tf[512], transform[640], write[768], req[896], *reply = NULL;
        size_t tn = m5_pb_cstr(tf, 1, path);
        tn += m5_pb_bytes(tf + tn, 3, "\x10\x01", 2);
        size_t dn = m5_pb_cstr(transform, 1, "projects/p1/databases/(default)/documents/pipe/a");
        dn += m5_pb_bytes(transform + dn, 2, tf, tn);
        size_t wn = m5_pb_bytes(write, 6, transform, dn);
        size_t rn = m5_pb_cstr(req, 1, "projects/p1/databases/(default)"), bytes = 0;
        rn += m5_pb_bytes(req + rn, 2, write, wn);
        uint32_t status;
        const char *msg;
        bool mutated;
        CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/Commit"),
            femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(req, rn), now, &arena, &status, &msg, &reply, &bytes, &mutated));
        CHECK(status == 3 && msg && strstr(msg, stage));
        free(reply);
        CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/BatchWrite"),
            femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(req, rn), now, &arena, &status, &msg, &reply, &bytes, &mutated));
        CHECK(status == 0 && reply && memmem(reply, bytes, stage, strlen(stage)));
        free(reply);
      } else {
        CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"%s\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"%s\":{\"fieldReferenceValue\":\"a\"}}}}]}", path, path) > 0);
        CHECK(snprintf(request, sizeof(request), format, stage) > 0);
        CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
        CHECK(fsc_has(body, "42"));
        if (depth == 750) {
          CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"%s.a\":{\"fieldReferenceValue\":\"v\"},\"%s.b\":{\"fieldReferenceValue\":\"v\"}}}}]}", path, path) > 0);
          CHECK(snprintf(request, sizeof(request), format, stage) > 0);
          CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == (strict ? 501U : 400U));
          CHECK(fsc_has(body, "longer than 1500 bytes"));
        }
      }
    }
  }

  FILE *ordering = fopen("verification/pict/pipeline-order.tsv", "r");
  CHECK(ordering && fgets(line, sizeof(line), ordering));
  while (fgets(line, sizeof(line), ordering)) {
    char prefix[16], style[16], profile[16], position[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", prefix, style, profile, position) == 4);
    bool strict = !strcmp(profile, "strict"), second = !strcmp(position, "second");
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    const char *before = !strcmp(prefix, "where") ? "{\"name\":\"where\",\"args\":[{\"booleanValue\":true}]}," :
        !strcmp(prefix, "limit") ? "{\"name\":\"limit\",\"args\":[{\"integerValue\":\"1\"}]}," :
        !strcmp(prefix, "select") ? "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]}," :
        !strcmp(prefix, "union") ? "{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}]}}]}," : "";
    const char *first = "{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}},";
    CHECK(snprintf(stage, sizeof(stage), "%s{\"name\":\"sort\",\"args\":[%s{\"%s\":\"1\"}]}", before, second ? first : "", !strcmp(style, "snake") ? "integer_value" : "integerValue") > 0);
    CHECK(snprintf(request, sizeof(request), format, stage) > 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == (strict && *before ? 501U : 400U));
    CHECK(fsc_has(body, second ? "ordering[1] to be MAP_VALUE, but was INTEGER_VALUE" : "ordering[0] to be MAP_VALUE, but was INTEGER_VALUE"));
  }
  CHECK(!ferror(ordering) && fclose(ordering) == 0);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pipe-b/a", "", "owner", "{\"fields\":{\"v\":{\"integerValue\":\"1\"}}}", &body) == 200U);
  for (unsigned strict = 0; strict < 2; ++strict) {
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    for (unsigned late = 0; late < 2; ++late) {
      const char *deep = "v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v.v";
      CHECK(snprintf(request, sizeof(request), "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/pipe/a\",\"fieldTransforms\":[{\"fieldPath\":\"%s.%s\",\"increment\":{\"integerValue\":1}}]}}]}", late ? deep : "__name__", late ? "__name__" : deep) > 0);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", request, &body) == 400U);
      CHECK(fsc_has(body, "field name '__name__' is reserved."));
    }
    const char *keys[] = {"{\"fieldReferenceValue\":\"`__name__`\"}", "{\"function_value\":{\"name\":\"add\",\"args\":[{\"field_reference_value\":\"v\"},{\"integer_value\":\"1\"}]}}", "{\"fieldReferenceValue\":\"missing\"}", "{\"stringValue\":\"same\"}", "{\"fieldReferenceValue\":\"__name__\"}"};
    for (unsigned k = 0; k < 5; ++k) for (unsigned desc = 0; desc < 2; ++desc) {
      CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe-b\"}]}]}}]},{\"name\":\"sort\",\"args\":[{\"map_value\":{\"fields\":{\"direction\":{\"string_value\":\"%s\"},\"expression\":%s}}}]}", desc ? "descending" : "ascending", keys[k]) > 0);
      CHECK(snprintf(request, sizeof(request), format, stage) > 0);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
      const uint8_t *a = memmem(body.ptr, body.len, "/pipe/a", 7), *b = memmem(body.ptr, body.len, "/pipe-b/a", 9);
      CHECK(a && b && ((a < b) == ((k == 2 || k == 3) || desc == (k == 1))));
    }
  }
  const struct { const char *step; unsigned emulator, strict; const char *text; } operands[] = {
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"nope\",\"args\":[{\"integerValue\":\"1\"}]}}}}}]}", 501, 501, "is unsupported locally"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"}]}}}}}]}", 400, 400, "but 1 was provided"},
    {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"nope\",\"args\":[{\"integerValue\":\"1\"}]}}}}}]}", 501, 501, "is unsupported locally"},
    {"{\"name\":\"add_fields\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"}]}}}}}]}", 400, 501, "but 1 was provided"},
    {"{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"nope\",\"args\":[{\"integerValue\":\"1\"}]}}]}", 501, 501, "where expression is unsupported locally"},
    {"{\"name\":\"where\",\"args\":[{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"}]}}]}", 400, 501, "but 1 was provided"},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"sum\",\"args\":[{\"functionValue\":{\"name\":\"nope\",\"args\":[{\"integerValue\":\"1\"}]}}]}}}}},{\"mapValue\":{\"fields\":{}}}]}", 501, 501, "is unsupported locally"},
    {"{\"name\":\"aggregate\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"sum\",\"args\":[{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"}]}}]}}}}},{\"mapValue\":{\"fields\":{}}}]}", 400, 501, "but 1 was provided"},
    {"{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"up\\u0000x\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}]}}]}", 400, 501, "Unsupported direction"},
    {"{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]},{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"a..b\"}}}}]}]}}]}", 400, 501, "field path segment 1 is empty"},
  };
  for (unsigned strict = 0; strict < 2; ++strict) {
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    for (size_t i = 0; i < sizeof(operands)/sizeof(*operands); ++i) {
      CHECK(snprintf(request, sizeof(request), format, operands[i].step) > 0);
      unsigned expected = strict ? operands[i].strict : operands[i].emulator;
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == expected);
      CHECK(fsc_has(body, operands[i].text));
    }
  }
  FILE *sort_cases = fopen("verification/pict/pipeline-sort.tsv", "r");
  CHECK(sort_cases && fgets(line, sizeof(line), sort_cases));
  while (fgets(line, sizeof(line), sort_cases)) {
    char profile[16], style[16], pos[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, style, pos) == 3);
    bool strict = !strcmp(profile, "strict"), branch = !strcmp(pos, "union");
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    const char *prefix = branch ? "{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/pipe\"}]}," :
        !strcmp(pos, "where") ? "{\"name\":\"where\",\"args\":[{\"booleanValue\":true}]}," : "";
    const struct { const char *expr; unsigned code; const char *text; } cases[] = {
      {"{\"functionValue\":{\"name\":\"add\",\"args\":[{\"variableReferenceValue\":\"x\"},{\"integerValue\":\"1\"}]}}", 501, "variable and pipeline operands"},
      {"{\"functionValue\":{\"name\":\"array\",\"args\":[{\"pipelineValue\":{\"stages\":[]}}]}}", 501, "unsupported nested pipeline"},
      {"{\"mapValue\":{\"fields\":{\"x\":{\"fieldReferenceValue\":\"v\"}}}}", 400, "Value type is not supported: FIELD_REFERENCE_VALUE"},
      {"{\"arrayValue\":{\"values\":[{\"functionValue\":{\"name\":\"rand\"}}]}}", 400, "Value type is not supported: FUNCTION_VALUE"},
      {"{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"2\"}],\"options\":{\"x\":{\"integerValue\":\"1\"}}}}", 200, "options are not observed locally"},
      {"{\"functionValue\":{\"name\":\"if_error\",\"args\":[{\"functionValue\":{\"name\":\"abs\",\"args\":[{\"stringValue\":\"bad\"}]}},{\"integerValue\":\"0\"}]}}", 200, NULL},
      {"{\"functionValue\":{\"name\":\"is_error\",\"args\":[{\"functionValue\":{\"name\":\"abs\",\"args\":[{\"stringValue\":\"bad\"}]}}]}}", 200, NULL},
      {"{\"functionValue\":{\"name\":\"array_transform\",\"args\":[{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}},{\"stringValue\":\"x\"},{\"variableReferenceValue\":\"x\"}]}}", 200, NULL},
      {"{\"functionValue\":{\"name\":\"array_filter\",\"args\":[{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}},{\"stringValue\":\"x\"},{\"functionValue\":{\"name\":\"equal\",\"args\":[{\"variableReferenceValue\":\"x\"},{\"integerValue\":\"1\"}]}}]}}", 200, NULL},
      {"{\"functionValue\":{\"name\":\"array_transform\",\"args\":[{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}},{\"stringValue\":\"x\"},{\"stringValue\":\"i\"},{\"variableReferenceValue\":\"i\"}]}}", 200, NULL},
      {"{\"functionValue\":{\"name\":\"array_transform\",\"args\":[{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}},{\"integerValue\":\"1\"},{\"variableReferenceValue\":\"1\"}]}}", 501, "array callback aliases"},
      {"{\"functionValue\":{\"name\":\"array_transform\",\"args\":[{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}},{\"stringValue\":\"y\"},{\"variableReferenceValue\":\"x\"}]}}", 501, "variable and pipeline operands"},
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
      CHECK(snprintf(stage, sizeof(stage), "%s{\"name\":\"sort\",\"args\":[{\"%s\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":%s}}}]}%s",
                     prefix, !strcmp(style, "snake") ? "map_value" : "mapValue", cases[i].expr, branch ? "]}}]}" : "") > 0);
      CHECK(snprintf(request, sizeof(request), format, stage) > 0);
      if (!strcmp(pos, "empty")) memcpy(strstr(request, "/pipe"), "/none", 5);
      unsigned expected = strict && cases[i].text ? 501 : cases[i].code;
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == expected);
      if (expected != 200) CHECK(fsc_has(body, cases[i].text));
    }
    if (branch) {
      CHECK(snprintf(stage, sizeof(stage), "%s{\"name\":\"sort\",\"args\":[]}]}}]}", prefix) > 0);
      CHECK(snprintf(request, sizeof(request), format, stage) > 0);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == (strict ? 501U : 400U));
      CHECK(fsc_has(body, "received 0."));
    }
  }
  CHECK(!ferror(sort_cases) && fclose(sort_cases) == 0);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  extern const char *femu_test_pipeline_depth(const femu_json_val_t *, unsigned);
  femu_json_val_t scalar = {.kind = FEMU_JSON_INT64};
  femu_json_member_t member = {.key = femu_slice_from_cstr("integerValue"), .value = &scalar};
  femu_json_val_t leaf = {.kind = FEMU_JSON_OBJECT, .u.object_val = {.members = &member, .count = 1}};
  CHECK(!femu_test_pipeline_depth(&leaf, 99));
  CHECK(!strcmp(femu_test_pipeline_depth(&leaf, 100), "FS-LIMIT-NESTED-MAP-ARRAY-DEPTH has maximum 100, got 101"));
#endif
  FILE *matrix = fopen("verification/pict/pipeline-refusal.tsv", "r");
  CHECK(matrix && fgets(line, sizeof(line), matrix));
  size_t tested = 0;
  while (fgets(line, sizeof(line), matrix)) {
    char op[16], spelling[16], profile[16];
    CHECK(sscanf(line, "%15s %15s %15s", op, spelling, profile) == 3);
    bool strict = !strcmp(profile, "strict"), snake = !strcmp(spelling, "snake");
    bool limit = !strcmp(op, "limit"), select = !strcmp(op, "select");
    CHECK(limit || select || !strcmp(op, "distinct"));
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    const char *type = limit ? (snake ? "double_value" : "doubleValue") : (snake ? "integer_value" : "integerValue");
    CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"%s\",\"args\":[{\"%s\":1}]}", op, type) > 0);
    CHECK(snprintf(request, sizeof(request), format, stage) > 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == (strict && select ? 501U : 400U));
    CHECK(fsc_has(body, limit ? "but was DOUBLE_VALUE." : select ? "got an integer" : "Expected fields to be MAP_VALUE"));
    ++tested;
  }
  CHECK(!ferror(matrix) && tested && fclose(matrix) == 0);
  for (unsigned depth = 31; depth <= 33; ++depth) {
    char path[80];
    for (unsigned i = 0; i < depth; ++i) {
      path[2*i] = 'v';
      path[2*i+1] = i+1 == depth ? '\0' : '.';
    }
    for (int add = 0; add < 2; ++add) {
      CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"%s\",\"args\":[{\"mapValue\":{\"fields\":{\"%s.a\":{\"fieldReferenceValue\":\"v\"},\"%s.b\":{\"fieldReferenceValue\":\"v\"}}}}]}", add ? "add_fields" : "select", path, path) > 0);
      CHECK(snprintf(request, sizeof(request), format, stage) > 0);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
      CHECK(fsc_has(body, "\"a\":{\"integerValue\":\"42\"}") && fsc_has(body, "\"b\":{\"integerValue\":\"42\"}"));
      if (add) {
        size_t used = strlen(stage);
        CHECK(snprintf(stage + used, sizeof(stage) - used, ",{\"name\":\"remove_fields\",\"args\":[{\"field_reference_value\":\"%s.a\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"gone\":{\"fieldReferenceValue\":\"%s.a\"},\"kept\":{\"fieldReferenceValue\":\"%s.b\"}}}}]}", path, path, path) > 0);
        CHECK(snprintf(request, sizeof(request), format, stage) > 0);
        CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
        CHECK(!fsc_has(body, "\"gone\"") && fsc_has(body, "\"kept\":{\"integerValue\":\"42\"}"));
      }
    }
  }
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  const struct { const char *steps; unsigned code; const char *text; } validation_cases[] = {
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"a\":{\"fieldReferenceValue\":\"v\"},\"a.b\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"unused\"}]}", 400, "OVERLAPPING_PROPERTY_PATHS"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"__name__\":{\"fieldReferenceValue\":\"__name__\"}}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"unused\"}]}", 200, "/pipe/a"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"a..b\"}]}", 400, "segment 1"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"equal\",\"args\":[]}}}}}]}", 400, "equal("},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"s\":{\"functionValue\":{\"name\":\"score\",\"args\":[]}}}}}]}", 400, "search("},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"nope_fn\",\"args\":[]}}}}}]}", 400, "does not exist"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"trim\",\"args\":[]}}}}}]}", 400, "Valid options"},
    {"{\"name\":\"distinct\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"variableReferenceValue\":\"x\"}}}}]}", 501, "variable and pipeline"},
    {"{\"name\":\"replace_with\",\"args\":[{\"variableReferenceValue\":\"x\"}]}", 501, "variable and pipeline"},
    {"{\"name\":\"unnest\",\"args\":[{\"variableReferenceValue\":\"x\"},{\"fieldReferenceValue\":\"item\"}]}", 501, "variable and pipeline"},
  };
  for (size_t i = 0; i < sizeof(validation_cases)/sizeof(*validation_cases); ++i) {
    CHECK(snprintf(request, sizeof(request), format, validation_cases[i].steps) > 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == validation_cases[i].code);
    CHECK(fsc_has(body, validation_cases[i].text));
  }
  svc.profile.kind = FEMU_PROFILE_STRICT;
  const struct { const char *steps; unsigned code; const char *text; } strict_cases[] = {
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"m\":{\"fieldReferenceValue\":\"v\"},\"m.r\":{\"fieldReferenceValue\":\"v\"}}}}]}", 400, "OVERLAPPING_PROPERTY_PATHS"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"m\":{\"fieldReferenceValue\":\"v\"},\"m.r\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"unused\"}]}", 501, "not observed"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"a..b\":{\"fieldReferenceValue\":\"v\"}}}}]}", 400, "Invalid property path"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"a\":{\"fieldReferenceValue\":\"v\"},\"`a`\":{\"fieldReferenceValue\":\"v\"}}}}]}", 500, "internal error"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"`__name__`\":{\"fieldReferenceValue\":\"`__name__`\"}}}}]}", 501, "selecting __name__"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"array_reverse\",\"args\":[]}}}}}]}", 500, "internal error"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"array_slice\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}]}}}}}]}", 501, "2 to 3"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"map\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}]}}}}}]}", 501, "even number"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"map_set\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}]}}}}}]}", 501, "odd number"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"document_id\",\"args\":[]}}}}}]}", 400, "document_id("},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"string_concat\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}]}}}}}]}", 501, "not observed locally"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"switch_on\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}]}}}}}]}", 501, "not observed locally"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"map_merge\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}]}}}}}]}", 501, "not observed locally"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"array_concat\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}]}}}}}]}", 501, "not observed locally"},
    {"{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"map_remove\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}]}}}}}]}", 501, "not observed locally"},
    {"{\"name\":\"unnest\",\"args\":[{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}],\"options\":{\"k\":{\"integerValue\":\"1\"}}}},{\"fieldReferenceValue\":\"v\"}]}", 501, "options"},
    {"{\"name\":\"distinct\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}],\"options\":{\"k\":{\"integerValue\":\"1\"}}}}}}}]}", 501, "options"},
    {"{\"name\":\"replace_with\",\"args\":[{\"functionValue\":{\"name\":\"add\",\"args\":[{\"integerValue\":\"1\"},{\"integerValue\":\"1\"}],\"options\":{\"k\":{\"integerValue\":\"1\"}}}}]}", 501, "options"},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"expression\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"Infinity\"}]}}}}},\"direction\":{\"stringValue\":\"ascending\"}}}}]}", 200, "executionTime"},
    {"{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"expression\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"-Infinity\"}]}}}}},\"direction\":{\"stringValue\":\"ascending\"}}}}]}", 200, "executionTime"},
  };
  for (size_t i = 0; i < sizeof(strict_cases)/sizeof(*strict_cases); ++i) {
    CHECK(snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/empty\"}]},%s]}}}", strict_cases[i].steps) > 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == strict_cases[i].code);
    CHECK(fsc_has(body, strict_cases[i].text));
  }
  for (unsigned mode = 0; mode < 3; ++mode) {
    svc.profile.kind = mode == 2 ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT;
    uint8_t pb[512], stages[256], step[160], value[128], wrapper[300];
    size_t vn = m5_pb_cstr(value, 5, "/pipe");
    size_t sn = m5_pb_cstr(step, 1, "collection");
    sn += m5_pb_bytes(step + sn, 2, value, vn);
    size_t pn = m5_pb_bytes(stages, 1, step, sn);
    if (mode == 2) {
      uint8_t map[100], item[44], atom[12];
      size_t an = m5_pb_cstr(atom, 19, "v"), en = m5_pb_cstr(item, 1, "expression");
      en += m5_pb_bytes(item + en, 2, atom, an);
      size_t mn = m5_pb_bytes(map, 1, item, en);
      an = m5_pb_cstr(atom, 17, "up");
      en = m5_pb_cstr(item, 1, "direction");
      en += m5_pb_bytes(item + en, 2, atom, an);
      mn += m5_pb_bytes(map + mn, 1, item, en);
      vn = m5_pb_bytes(value, 6, map, mn);
      sn = m5_pb_cstr(step, 1, "sort");
    } else {
      vn = m5_pb_varint_field(value, 1, 1);
      sn = m5_pb_cstr(step, 1, "limit");
    }
    sn += m5_pb_bytes(step + sn, 2, value, vn);
    pn += m5_pb_bytes(stages + pn, 1, step, sn);
    size_t wn = m5_pb_bytes(wrapper, 1, stages, pn);
    size_t rn = m5_pb_cstr(pb, 1, "projects/p1/databases/(default)");
    rn += m5_pb_bytes(pb + rn, 2, wrapper, wn);
    if (mode == 1) {
      const uint8_t read_only[] = {18, 0};
      rn += m5_pb_bytes(pb + rn, 6, read_only, sizeof(read_only));
    }
    uint32_t status = 99;
    const char *message = NULL;
    uint8_t *frame = NULL;
    size_t len = 0;
    bool mutated = false;
    CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
        femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, rn), now, &arena, &status, &message, &frame, &len, &mutated));
    CHECK(status == 3U);
    free(frame);
  }
#ifdef FEMU_TEST_ALLOC_COUNTERS
  /* Fail the replacement map allocation after all 64 projected fields exist. */
  int used = snprintf(stage, sizeof(stage), "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{");
  for (unsigned i = 0; i < 64; ++i) {
    CHECK(used > 0 && (size_t)used < sizeof(stage));
    used += snprintf(stage + used, sizeof(stage) - (size_t)used, "%s\"k%u\":{\"fieldReferenceValue\":\"v\"}", i ? "," : "", i);
  }
  CHECK(used > 0 && (size_t)used < sizeof(stage));
  used += snprintf(stage + used, sizeof(stage) - (size_t)used, "}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"k0\"}]}");
  CHECK(used > 0 && (size_t)used < sizeof(stage));
  const char *remove_cases[] = {"{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}", stage};
  for (size_t i = 0; i < 2; ++i) {
    CHECK(snprintf(request, sizeof(request), format, remove_cases[i]) > 0);
    femu_test_fail_pipeline_allocation(12);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 500U);
  }
#endif
  femu_value_t nested_keys[FEMU_PIPELINE_KEY_DEPTH + 2] = {{0}};
  nested_keys[0].kind = FEMU_VAL_NULL;
  for (size_t i = 1; i < sizeof(nested_keys)/sizeof(*nested_keys); ++i) {
    nested_keys[i].kind = FEMU_VAL_ARRAY;
    nested_keys[i].u.array_val.items = &nested_keys[i-1];
    nested_keys[i].u.array_val.count = 1;
  }
  femu_slice_t key;
  CHECK(femu_encode_order_key(&nested_keys[FEMU_MAX_NESTING_DEPTH], &arena, &key) == FEMU_CODEC_OK);
  CHECK(femu_encode_order_key(&nested_keys[FEMU_MAX_NESTING_DEPTH + 1], &arena, &key) == FEMU_CODEC_ERR_NESTING_DEPTH);
  CHECK(femu_pipeline_order_key(&nested_keys[FEMU_PIPELINE_KEY_DEPTH], &arena, &key) == FEMU_CODEC_OK);
  CHECK(femu_pipeline_order_key(&nested_keys[FEMU_PIPELINE_KEY_DEPTH + 1], &arena, &key) == FEMU_CODEC_ERR_NESTING_DEPTH);
  /* A single-byte segment and a dot use the entire path budget at 750 segments. */
  char longest[1501];
  for (size_t i = 0; i < 1500; ++i) longest[i] = i % 2 && i < 1499 ? '.' : 'v';
  longest[1500] = '\0';
  CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"%s\":{\"fieldReferenceValue\":\"v\"}}}}]}", longest) > 0);
  CHECK(snprintf(request, sizeof(request), format, stage) > 0);
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 400U);
  CHECK(fsc_has(body, "PROPERTY_PATH_TOO_LONG"));
  longest[1499] = 0;
  CHECK(snprintf(stage, sizeof(stage), "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"%s\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]}", longest) > 0);
  CHECK(snprintf(request, sizeof(request), format, stage) > 0);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
  CHECK(fsc_has(body, "\"v\":{\"integerValue\":\"42\"}"));
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pipe/b", "", "owner", "{\"fields\":{\"v\":{\"integerValue\":\"2\"}}}", &body) == 200U);
  const char *windows[] = {
    "{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"1\"}]}}}}}]},{\"name\":\"limit\",\"args\":[{\"integerValue\":\"2\"}]},{\"name\":\"offset\",\"args\":[{\"integerValue\":\"1\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}",
    "{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"v\"}]},{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"1\"}]}}}}}]},{\"name\":\"limit\",\"args\":[{\"integerValue\":\"2\"}]},{\"name\":\"offset\",\"args\":[{\"integerValue\":\"1\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]}",
    "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"add\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"1\"}]}}}}}]},{\"name\":\"limit\",\"args\":[{\"integerValue\":\"2\"}]},{\"name\":\"offset\",\"args\":[{\"integerValue\":\"1\"}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"v\"}]}",
  };
  for (unsigned strict = 0; strict < 2; ++strict) {
    svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    for (size_t i = 0; i < sizeof(windows)/sizeof(*windows); ++i) {
      CHECK(snprintf(request, sizeof(request), format, windows[i]) > 0);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
      CHECK(fsc_has(body, "\"results\":[{}]"));
    }
  }
  CHECK(snprintf(request, sizeof(request), format, "{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"remove_fields\",\"args\":[{\"fieldReferenceValue\":\"v\"}]},{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"nested.value\":{\"fieldReferenceValue\":\"absent\"}}}}]}") > 0);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
  CHECK(fsc_has(body, "\"nested\":{\"mapValue\":{}}"));
  extern uint64_t femu_pipeline_expression_seed(uint64_t, uint64_t);
  CHECK(femu_pipeline_expression_seed(0, 0) == UINT64_C(0x117109942512db05));
  CHECK(femu_pipeline_expression_seed(42, 0) == UINT64_C(0x78e5a2ccc854dfda));
  CHECK(femu_pipeline_expression_seed(42, 1) == UINT64_C(0xdd9c42764937dcbe));
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  svc.fs_sample_seed_set = true;
  for (unsigned id = 0; id < 2; ++id) {
    bool order[4][4];
    bool seed_changes = false, request_changes = false;
    for (unsigned seed = 0; seed < 4; ++seed) for (unsigned seq = 0; seq < 4; ++seq) {
      for (unsigned extended = 0; extended < 2; ++extended) {
        svc.fs_sample_seed = seed;
        svc.fs_expression_requests = seq;
        CHECK(snprintf(stage, sizeof(stage), "%s{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"functionValue\":{\"name\":\"%s\"}}}}}]}",
                       extended ? "{\"name\":\"where\",\"args\":[{\"booleanValue\":true}]}," : "", id ? "autogen_document_id" : "rand") > 0);
        CHECK(snprintf(request, sizeof(request), format, stage) > 0);
        CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 200U);
        const uint8_t *a = memmem(body.ptr, body.len, "/pipe/a", 7), *b = memmem(body.ptr, body.len, "/pipe/b", 7);
        CHECK(a && b && svc.fs_expression_requests == seq + 1);
        if (!extended) order[seed][seq] = a < b;
        else CHECK(order[seed][seq] == (a < b));
      }
      seed_changes |= order[seed][seq] != order[0][seq];
      request_changes |= order[seed][seq] != order[seed][0];
    }
    CHECK(seed_changes && request_changes);
  }
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}

static FEMU_TEST_NOINLINE void test_fs_pipeline_sources(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  svc.profile.firestore_enterprise = true;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t body;
  const char *doc = "{\"fields\":{\"n\":{\"integerValue\":\"3\"}}}";
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/p/a", "", "owner", doc, &body) == 200);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/p/a/c/z", "", "owner", doc, &body) == 200);
  femu_json_val_t saved;
  CHECK(femu_json_parse(body, &arena, &saved) == FEMU_JSON_OK);
  const femu_json_val_t *stamp = femu_json_object_get(&saved, femu_slice_from_cstr("updateTime"));
  CHECK(stamp && stamp->kind == FEMU_JSON_STRING);
  now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 10, 0);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/p/a/c/z", "", "owner",
                "{\"fields\":{\"n\":{\"integerValue\":\"4\"}}}", &body) == 200);
  const char *sources[] = {
    "{\"name\":\"collection\",\"args\":[{\"reference_value\":\"/p/a/c\"}]}",
    "{\"name\":\"collection_group\",\"args\":[{\"referenceValue\":\"\"},{\"string_value\":\"c\"}]}",
    "{\"name\":\"documents\",\"args\":[{\"referenceValue\":\"/p/a/c/z\"},{\"referenceValue\":\"/missing/doc\"}]}",
    "{\"name\":\"database\"}"
  };
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/c/a", "", "owner", doc, &body) == 200);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/c-/a", "", "owner", doc, &body) == 200);
  const char *ordered = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"documents\",\"args\":[{\"referenceValue\":\"/c/a\"},{\"referenceValue\":\"/c-/a\"}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", ordered, &body) == 200);
  femu_json_val_t result;
  CHECK(femu_json_parse(body, &arena, &result) == FEMU_JSON_OK && result.kind == FEMU_JSON_ARRAY && result.u.array_val.count);
  const femu_json_val_t *rows = femu_json_object_get(result.u.array_val.items, femu_slice_from_cstr("results"));
  CHECK(rows && rows->kind == FEMU_JSON_ARRAY && rows->u.array_val.count == 2);
  const femu_json_val_t *first = femu_json_object_get(rows->u.array_val.items, femu_slice_from_cstr("name"));
  CHECK(first && first->kind == FEMU_JSON_STRING && fsc_is(first->u.str_val, FSC_NAME "/c-/a"));
  const char *everything[] = {
    "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"database\"}]}}}",
    "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"database\",\"args\":null}]}}}",
    ("{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/none\"}]},"
    "{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"database\"}]}}]}]}}}")
  };
  for (size_t i = 0; i < 3; ++i) {
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", everything[i], &body) == 200);
    CHECK(femu_json_parse(body, &arena, &result) == FEMU_JSON_OK && result.kind == FEMU_JSON_ARRAY && result.u.array_val.count);
    rows = femu_json_object_get(result.u.array_val.items, femu_slice_from_cstr("results"));
    CHECK(rows && rows->kind == FEMU_JSON_ARRAY && rows->u.array_val.count == 4);
    static const char *const kOrder[] = {"/c/a", "/c-/a", "/p/a", "/p/a/c/z"};
    for (size_t r = 0; r < 4; ++r) {
      char name[128];
      snprintf(name, sizeof(name), FSC_NAME "%s", kOrder[r]);
      const femu_json_val_t *found = femu_json_object_get(rows->u.array_val.items + r, femu_slice_from_cstr("name"));
      CHECK(found && found->kind == FEMU_JSON_STRING && fsc_is(found->u.str_val, name));
    }
    CHECK(fsc_has(body, FSC_NAME "/p/a/c/z") && fsc_has(body, FSC_NAME "/c-/a"));
  }
  svc.profile.kind = FEMU_PROFILE_STRICT;
  const char *foreign = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/c\"}]},"
      "{\"name\":\"union\",\"args\":[{\"pipelineValue\":{\"stages\":[{\"name\":\"documents\",\"args\":[{\"referenceValue\":\"projects/p/databases/d/documents/c/a\"}]}]}}]}]}}}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", foreign, &body) == 501);
  CHECK(fsc_has(body, "a reference that names no document of the request's database"));
  svc.profile.kind = FEMU_PROFILE_EMULATOR;
  const char *matches[] = {
    "/p/{id} { allow read: if true; }", "/p/{id}/c/{x} { allow read: if true; }",
    "/{path=**}/c/{x} { allow read: if true; }", "/{path=**} { allow read: if resource.data.n == 3; }",
    "/{path=**} { allow read: if resource.data.n == 2; }", "/{path=**} { allow read: if true; }"
  };
  const char *user = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1aWQiLCJ1c2VyX2lkIjoidWlkIiwiYXVkIjoicDEiLCJleHAiOjQxMDI0NDQ4MDB9.";
  char request[512], rules[512];
  for (size_t i = 0; i < sizeof(matches) / sizeof(*matches); ++i) {
    snprintf(rules, sizeof(rules), "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { match %s } }", matches[i]);
    CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
    for (size_t j = 0; j < 4; ++j) {
      snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[%s]}}}", sources[j]);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", user, request, &body) == 403);
      CHECK(!fsc_has(body, "results"));
    }
  }
  for (size_t j = 0; j < 4; ++j) {
    snprintf(request, sizeof(request), "{\"readTime\":\"%.*s\",\"structuredPipeline\":{\"pipeline\":{\"stages\":[%s]}}}",
             (int)stamp->u.str_val.len, (const char *)stamp->u.str_val.ptr, sources[j]);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == (j == 3 ? 501 : 200));
    CHECK(fsc_has(body, j == 3 ? "pipeline consistency is unsupported for this input" : "\"integerValue\":\"3\""));
    CHECK(!fsc_has(body, "\"integerValue\":\"4\"") && !fsc_has(body, "/c/a") && !fsc_has(body, "/c-/a"));
    snprintf(request, sizeof(request), "{\"newTransaction\":{\"readWrite\":{}},\"structuredPipeline\":{\"pipeline\":{\"stages\":[%s]}}}", sources[j]);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == (j == 3 ? 501 : 200));
    CHECK(fsc_has(body, j == 3 ? "pipeline consistency is unsupported for this input" : "/p/a/c/z"));
  }
  CHECK(svc.txs[0].query_count == 1 && svc.txs[1].query_count == 1);
  CHECK(svc.txs[2].read_key_count == 2);
  const char *bad[] = {"/p/a/c\\u0000hidden", "/p/a/c\\n", "/p/a/c\\u0080"};
  for (size_t i = 0; i < 3; ++i) {
    snprintf(request, sizeof(request), "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"%s\"}]}]}}}", bad[i]);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &body) == 400);
    CHECK(!fsc_has(body, "/p/a/c") && fsc_has(body, "Invalid control character in pipeline input."));
  }
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}

static bool fsc_pb_get(const uint8_t *, size_t, unsigned, size_t, const uint8_t **, size_t *, uint64_t *);
#define DML_SOURCE "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/src\"}]},"
#define DML_TARGET "{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/dst\"}}}"
#define DML_END "]}}}"
static void sf3_qs_tx(char *out, size_t cap, const char *b64);

static FEMU_TEST_NOINLINE void test_fs_pipeline_dml_profiles(void) {
  for (unsigned flags = 0; flags < 8; ++flags) {
    bool update = flags & 1, map = flags & 2, terminal = flags & 4;
    for (size_t n = 0; n <= 2; ++n) {
      bool valid = update ? n == 1 && map : n == 0;
      CHECK(femu_dml_problem(update, n, map, terminal) == (!valid ? 1U : terminal ? 0U : 2U));
      CHECK(femu_dml_diagnostic(update,map) == (update ? 1U : map ? 2U : 0U));
      CHECK(femu_dml_masked(update,n) == (update && n > 0));
      CHECK(femu_dml_reject(update,map,terminal) == (flags == 5));
      CHECK(femu_dml_named(n) == (n != 0));
      CHECK(femu_array_unwrap(n) == (n == 1));
    }
  }

  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  svc.profile.firestore_enterprise = true;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t body;
#define DML_REQ(method,path,data) fsc_req(&svc, &arena, now, method, FSC_DOCS path, "", "owner", data, &body)
#define DML_RUN(data) DML_REQ("POST",":executePipeline",data)
#define V_FIELD(k) "{\"fieldReferenceValue\":\"" k "\"}"
#define V_STAGE(op,arg) "{\"name\":\"" op "\",\"args\":[" arg "]}"
#define V_MAP(fields) "{\"mapValue\":{\"fields\":{" fields "}}}"
#define V_FN(op,args) "{\"functionValue\":" V_STAGE(op,args) "}"
#define V_FILTER V_STAGE("where",V_FN("equal",V_FIELD("v") ",{\"stringValue\":\"a\"}")) ","
#define V_UPDATE V_STAGE("update",V_MAP("\"updated\":{\"booleanValue\":true},\"score\":" V_FN("add",V_FIELD("score") ",{\"integerValue\":\"5\"}")))
#define V_DELETE V_STAGE("delete","")
#define V_SELECT V_STAGE("select",V_MAP("\"v\":" V_FIELD("v"))) ","
#define V_JOIN(extra) V_STAGE("let",V_MAP("\"key\":" V_FIELD("v"))) "," \
    V_STAGE("add_fields",V_MAP("\"orders\":" V_FN("array","{\"pipelineValue\":{\"stages\":[" \
      V_STAGE("collection","{\"referenceValue\":\"/orders\"}") "," \
      V_STAGE("where",V_FN("equal",V_FIELD("buyer") ",{\"variableReferenceValue\":\"key\"}")) "," \
      V_STAGE("select",V_MAP("\"item\":" V_FIELD("item") extra)) "]}}")))
#define V_UNNEST "," V_STAGE("unnest",V_FIELD("orders") "," V_FIELD("ord"))
  CHECK(DML_REQ("PATCH","/src/a","{\"fields\":{\"score\":{\"integerValue\":\"10\"},\"v\":{\"stringValue\":\"a\"}}}") == 200);
  CHECK(DML_REQ("PATCH","/src/b","{\"fields\":{\"v\":{\"stringValue\":\"b\"}}}") == 200);
  CHECK(DML_REQ("PATCH","/orders/1","{\"fields\":{\"buyer\":{\"stringValue\":\"a\"},\"item\":{\"stringValue\":\"book\"},\"qty\":{\"integerValue\":\"2\"}}}") == 200);
  CHECK(DML_REQ("PATCH","/orders/2","{\"fields\":{\"buyer\":{\"stringValue\":\"a\"},\"item\":{\"stringValue\":\"pen\"},\"qty\":{\"integerValue\":\"5\"}}}") == 200);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  extern bool (*const femu_test_constant_operand)(const femu_json_val_t *, unsigned);
  extern void femu_test_fail_pipeline_allocation(unsigned site);
  const char *operands[] = {"{\"integerValue\":\"1\"}", "{\"pipelineValue\":{}}", V_FIELD("v"), "{\"variableReferenceValue\":\"key\"}"};
  for (size_t i = 0; i < sizeof(operands)/sizeof(*operands); ++i) {
    femu_json_val_t expr;
    CHECK(femu_json_parse(femu_slice_from_cstr(operands[i]),&arena,&expr) == FEMU_JSON_OK);
    CHECK(femu_test_constant_operand(&expr,32) == (i == 0));
    CHECK(!femu_test_constant_operand(&expr,33));
  }
  /* A malformed two-argument array is never a subquery, even before validation. */
  extern bool (*const femu_test_pipeline_literal)(const femu_json_val_t *, femu_arena_t *, femu_value_t *, bool *);
  femu_json_val_t bad_array;
  CHECK(femu_json_parse(femu_slice_from_cstr(V_FN("array","{\"pipelineValue\":{}},{\"integerValue\":\"1\"}")),&arena,&bad_array) == FEMU_JSON_OK);
  femu_pipeline_env_t preflight = {.arena = &arena, .literal = femu_test_pipeline_literal};
  femu_value_t result;
  femu_slice_t key;
  CHECK(femu_pipeline_write_row(&preflight,&(femu_fs_doc_t){0},&bad_array,NULL,&key,&result) == FEMU_SVC_ERR_INVALID_ARGUMENT);
  femu_test_fail_pipeline_allocation(20);
  CHECK(DML_RUN(DML_SOURCE V_JOIN("") DML_END) == 500);
#endif
  CHECK(DML_RUN(DML_SOURCE V_FILTER V_STAGE("add_fields",V_MAP(
      "\"one\":" V_FN("array",V_FIELD("v")) ",\"single\":" V_FN("scalar","{\"pipelineValue\":{\"stages\":["
      V_STAGE("collection","{\"referenceValue\":\"/orders\"}") "," V_STAGE("limit","{\"integerValue\":\"1\"}") ","
      V_STAGE("select",V_MAP("\"buyer\":" V_FIELD("buyer"))) "]}}"))) DML_END) == 200);
  CHECK(fsc_has(body,"\"one\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"a\"}]}") &&
        fsc_has(body,"\"single\":{\"stringValue\":\"a\"}"));
  CHECK(DML_RUN(DML_SOURCE V_JOIN("") DML_END) == 200);
  CHECK(fsc_has(body,"\"orders\":{\"arrayValue\":{}}") || fsc_has(body,"\"orders\":{\"arrayValue\":{\"values\":[]}}"));
  CHECK(DML_RUN(DML_SOURCE V_JOIN("") V_UNNEST DML_END) == 200);
  CHECK(fsc_has(body,"\"ord\":{\"stringValue\":\"book\"}") && fsc_has(body,"\"ord\":{\"stringValue\":\"pen\"}") && !fsc_has(body,"/src/b"));
  CHECK(DML_RUN(DML_SOURCE V_JOIN(",\"qty\":" V_FIELD("qty")) V_UNNEST DML_END) == 200);
  CHECK(fsc_has(body,"\"ord\":{\"mapValue\":{\"fields\":") && fsc_has(body,"\"qty\":{\"integerValue\":\"2\"}"));
  static const struct { const char *request, *detail; } errors[] = {
    {DML_SOURCE V_STAGE("join","") DML_END, "Unsupported stage: join"},
    {DML_SOURCE V_STAGE("update","") DML_END, "takes [1..1] argument(s), received 0."},
    {DML_SOURCE V_STAGE("update",V_MAP("") "," V_MAP("")) DML_END, "takes [1..1] argument(s), received 2."},
    {DML_SOURCE V_STAGE("update",V_FIELD("v")) DML_END, "takes [1..1] argument(s), received 1."},
    {DML_SOURCE V_STAGE("delete",V_FIELD("v")) DML_END, "INVALID_ARGUMENT"},
    {DML_SOURCE V_UPDATE "," V_DELETE DML_END, "Only transforms are allowed in the middle of a pipeline."},
    {DML_SOURCE V_DELETE "," V_UPDATE DML_END, "Only transforms are allowed in the middle of a pipeline."},
    {DML_SOURCE V_SELECT V_UPDATE DML_END, "The 'select' stage must have a '__name__' field in a non-transactional DML context."},
    {DML_SOURCE V_SELECT V_DELETE DML_END, "The 'select' stage must have a '__name__' field in a non-transactional DML context."}
  };
  for (size_t j = 0; j < sizeof(errors)/sizeof(*errors); ++j) {
    CHECK(DML_RUN(errors[j].request) == 400);
    CHECK(fsc_has(body,errors[j].detail));
  }
#define V_MODIFIED(n) fsc_has(body,"\"documents_modified\":{\"integerValue\":\"" n "\"}")
  CHECK(DML_RUN(DML_SOURCE V_JOIN(",\"__name__\":" V_FIELD("__name__")) DML_END) == 200);
  CHECK(fsc_has(body,"\"__name__\":{\"referenceValue\":\"projects/p1/databases/(default)/documents/orders/1\"}") &&
        fsc_has(body,"\"__name__\":{\"referenceValue\":\"projects/p1/databases/(default)/documents/orders/2\"}") &&
        fsc_has(body,"\"item\":{\"stringValue\":\"book\"}") && fsc_has(body,"\"item\":{\"stringValue\":\"pen\"}"));
#define V_NONE V_STAGE("where","{\"booleanValue\":false}") ","
  CHECK(DML_RUN(DML_SOURCE V_NONE V_SELECT V_DELETE DML_END) == 400 && fsc_has(body,"__name__"));
  CHECK(DML_RUN(DML_SOURCE V_NONE V_SELECT V_UPDATE DML_END) == 400 && fsc_has(body,"__name__"));
  CHECK(DML_RUN(DML_SOURCE V_NONE V_DELETE DML_END) == 200 && V_MODIFIED("0"));
  CHECK(DML_RUN(DML_SOURCE V_NONE V_UPDATE DML_END) == 200 && V_MODIFIED("0"));
  CHECK(DML_RUN(DML_SOURCE V_NONE V_STAGE("replace_with",V_FIELD("v")) "," V_DELETE DML_END) == 400);
  CHECK(DML_RUN(DML_SOURCE V_STAGE("limit","{\"integerValue\":\"0\"}") "," V_SELECT V_UPDATE DML_END) == 400);
  CHECK(DML_RUN("{\"structuredPipeline\":{\"pipeline\":{\"stages\":[" V_STAGE("collection","{\"referenceValue\":\"/empty\"}") "," V_SELECT V_DELETE DML_END) == 400 && fsc_has(body,"__name__"));
  CHECK(DML_REQ("PATCH","/conflict/doc","{\"fields\":{\"v\":{\"integerValue\":\"1\"}}}") == 200);
  CHECK(DML_REQ("GET","/conflict/doc","") == 200);
  uint8_t before_conflict[512];
  size_t before_conflict_len = body.len;
  CHECK(before_conflict_len <= sizeof(before_conflict));
  memcpy(before_conflict,body.ptr,before_conflict_len);
  for (unsigned variant = 0; variant < 8; ++variant) {
    const char *source = variant & 1U ? "/empty" : "/conflict";
    const char *key = variant & 2U ? "`a`" : "a.b";
    if (variant & 4U) {
      uint8_t val[64], entry[32], map[48], stage[96], pipeline[160], wrapped[180], pb[256], *frame = NULL;
      size_t sn = m5_pb_cstr(stage,1,"collection"), vn = m5_pb_cstr(val,5,source);
      sn += m5_pb_bytes(stage+sn,2,val,vn);
      size_t pn = m5_pb_bytes(pipeline,1,stage,sn), mn = 0;
      for (unsigned j = 0; j < 2; ++j) {
        size_t en = m5_pb_cstr(entry,1,j ? key : "a");
        vn = m5_pb_varint_field(val,2,j ? 7 : 5);
        en += m5_pb_bytes(entry+en,2,val,vn);
        mn += m5_pb_bytes(map+mn,1,entry,en);
      }
      sn = m5_pb_cstr(stage,1,"update");
      vn = m5_pb_bytes(val,6,map,mn);
      sn += m5_pb_bytes(stage+sn,2,val,vn);
      pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
      size_t wn = m5_pb_bytes(wrapped,1,pipeline,pn), rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
      rn += m5_pb_bytes(pb+rn,2,wrapped,wn);
      const char *message = NULL;
      uint32_t status = 99;
      size_t len = 0;
      bool mutated = false;
      CHECK(femu_services_dispatch_grpc_framed(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
          femu_slice_from_cstr("Bearer owner"),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&frame,&len,&mutated));
      CHECK(status == FEMU_GRPC_INVALID_ARGUMENT && !mutated && !frame);
      free(frame);
    } else {
      char request[512];
      snprintf(request,sizeof(request),"{\"structuredPipeline\":{\"pipeline\":{\"stages\":["
          V_STAGE("collection","{\"referenceValue\":\"%s\"}") ","
          V_STAGE("update",V_MAP("\"a\":{\"integerValue\":\"5\"},\"%s\":{\"integerValue\":\"7\"}")) DML_END,source,key);
      CHECK(DML_RUN(request) == 400 && fsc_has(body,"INVALID_ARGUMENT"));
    }
    CHECK(DML_REQ("GET","/conflict/doc","") == 200 && body.len == before_conflict_len && !memcmp(body.ptr,before_conflict,before_conflict_len));
  }
  for (unsigned variant = 0; variant < 12; ++variant) {
    bool update = variant & 1U, limit = variant & 2U, lost = variant < 8;
    const char *field = variant < 4 ? "__name__" : lost ? "`__name__`" : "v";
    char request[768];
    snprintf(request,sizeof(request),"%s" V_STAGE("remove_fields",V_FIELD("score") "," V_FIELD("%s")) ",%s" DML_END,
        limit ? "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[" V_STAGE("collection","{\"referenceValue\":\"/empty\"}") "," V_STAGE("limit","{\"integerValue\":\"0\"}") "," :
        DML_SOURCE V_NONE,field,update ? V_STAGE("update",V_MAP("")) : V_DELETE);
    CHECK(DML_RUN(request) == (lost ? 400 : 200));
    CHECK(lost ? fsc_has(body,"__name__") : V_MODIFIED("0"));
    uint8_t val[64], stage[128], pipeline[384], wrapped[400], pb[512], *frame = NULL;
    size_t sn = m5_pb_cstr(stage,1,"collection"), vn = m5_pb_cstr(val,5,limit ? "/empty" : "/src");
    sn += m5_pb_bytes(stage+sn,2,val,vn);
    size_t pn = m5_pb_bytes(pipeline,1,stage,sn);
    sn = m5_pb_cstr(stage,1,limit ? "limit" : "where");
    vn = m5_pb_varint_field(val,limit ? 2 : 1,0);
    sn += m5_pb_bytes(stage+sn,2,val,vn);
    pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
    sn = m5_pb_cstr(stage,1,"remove_fields");
    vn = m5_pb_cstr(val,19,field);
    sn += m5_pb_bytes(stage+sn,2,val,vn);
    pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
    sn = m5_pb_cstr(stage,1,update ? "update" : "delete");
    if (update) {
      vn = m5_pb_bytes(val,6,stage,0);
      sn += m5_pb_bytes(stage+sn,2,val,vn);
    }
    pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
    size_t wn = m5_pb_bytes(wrapped,1,pipeline,pn), rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
    rn += m5_pb_bytes(pb+rn,2,wrapped,wn);
    const char *message = NULL;
    uint32_t status = 99;
    size_t len = 0;
    bool mutated = false;
    CHECK(femu_services_dispatch_grpc_framed(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
        femu_slice_from_cstr("Bearer owner"),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&frame,&len,&mutated));
    CHECK(status == (lost ? FEMU_GRPC_INVALID_ARGUMENT : 0U));
    if (lost) CHECK(!frame && message && strstr(message,"__name__"));
    else {
      const char zero[] = "documents_modified\x12\x02\x10\x00";
      size_t j = 0;
      while (j + sizeof(zero)-1 <= len && memcmp(frame+j,zero,sizeof(zero)-1)) ++j;
      CHECK(j + sizeof(zero)-1 <= len);
    }
    free(frame);
  }
#undef V_NONE
#define V_LET_UPDATE V_STAGE("let",V_MAP("\"x\":" V_FIELD("score"))) "," \
    V_STAGE("update",V_MAP("\"copy\":{\"variableReferenceValue\":\"x\"}"))
  CHECK(DML_RUN(DML_SOURCE V_FILTER V_LET_UPDATE DML_END) == 200 && V_MODIFIED("1"));
  CHECK(DML_REQ("GET","/src/a","") == 200 && fsc_has(body,"\"copy\":{\"integerValue\":\"10\"}"));
  CHECK(DML_RUN(DML_SOURCE V_FILTER V_UPDATE DML_END) == 200 && V_MODIFIED("1"));
  CHECK(DML_REQ("GET","/src/a","") == 200 && fsc_has(body,"\"integerValue\":\"15\"") && fsc_has(body,"\"booleanValue\":true") && fsc_has(body,"\"stringValue\":\"a\""));
  CHECK(DML_REQ("GET","/src/b","") == 200 && !fsc_has(body,"updated"));
  CHECK(DML_REQ("PATCH","/src/c","{\"fields\":{\"v\":{\"stringValue\":\"a\"}}}") == 200);
  CHECK(DML_RUN(DML_SOURCE V_FILTER V_DELETE DML_END) == 200 && V_MODIFIED("2"));
  CHECK(DML_REQ("GET","/src/a","") == 404 && DML_REQ("GET","/src/c","") == 404);
  CHECK(DML_REQ("GET","/src/b","") == 200 && fsc_has(body,"\"stringValue\":\"b\""));
  CHECK(DML_RUN(DML_SOURCE V_FILTER V_DELETE DML_END) == 200 && V_MODIFIED("0"));
  CHECK(DML_RUN(DML_SOURCE V_FILTER V_UPDATE DML_END) == 200 && V_MODIFIED("0"));
  CHECK(DML_REQ("PATCH","/src/a","{\"fields\":{\"v\":{\"stringValue\":\"a\"}}}") == 200);
  svc.profile.kind = FEMU_PROFILE_STRICT;
#define E_SOURCE "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/followup\"}]},"
#define E_EMPTY V_STAGE("update",V_MAP(""))
#define E_EXPAND V_STAGE("unnest",V_FIELD("items") "," V_FIELD("item")) ","
#define E_UPDATE V_STAGE("update",V_MAP("\"v\":{\"integerValue\":\"99\"}"))
  CHECK(DML_REQ("PATCH","/followup/d2","{\"fields\":{\"score\":{\"integerValue\":\"42\"},\"v\":{\"integerValue\":\"10\"},\"keep\":{\"stringValue\":\"ok\"},\"drop\":{\"booleanValue\":true},\"items\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}},\"nested\":" V_MAP("\"b\":{\"integerValue\":\"1\"},\"c\":{\"integerValue\":\"2\"}") "}}") == 200);
  CHECK(DML_RUN(E_SOURCE V_STAGE("where",V_FN("equal",V_FIELD("v") ",{\"integerValue\":\"10\"}")) ","
      V_STAGE("add_fields",V_MAP("\"newNull\":{\"nullValue\":null}")) "," V_STAGE("remove_fields",V_FIELD("drop")) "," E_EMPTY DML_END) == 200);
  CHECK(DML_REQ("GET","/followup/d2","") == 200 && fsc_has(body,"\"newNull\":{\"nullValue\":null}") && !fsc_has(body,"\"drop\""));
  CHECK(DML_RUN(E_SOURCE V_STAGE("update",V_MAP("\"nested.b\":{\"integerValue\":\"99\"},\"a.b.c\":{\"integerValue\":\"7\"}")) DML_END) == 200);
  CHECK(DML_REQ("GET","/followup/d2","") == 200 && fsc_has(body,"\"b\":{\"integerValue\":\"99\"}") && fsc_has(body,"\"c\":{\"integerValue\":\"2\"}") &&
        fsc_has(body,"\"c\":{\"integerValue\":\"7\"}") && !fsc_has(body,"nested.b") && fsc_has(body,"\"keep\":{\"stringValue\":\"ok\"}"));
  CHECK(DML_RUN(E_SOURCE V_STAGE("select",V_MAP("\"__name__\":" V_FIELD("__name__"))) ","
      V_STAGE("update",V_MAP("\"mark\":{\"booleanValue\":true}")) DML_END) == 200);
  CHECK(DML_REQ("GET","/followup/d2","") == 200 && fsc_has(body,"\"keep\":{\"stringValue\":\"ok\"}") && fsc_has(body,"\"mark\""));
  CHECK(DML_RUN(E_SOURCE V_JOIN("") "," V_STAGE("limit","{\"integerValue\":\"-1\"}") "," V_DELETE DML_END) >= 400 &&
        fsc_has(body,"cannot have a negative value") && !fsc_has(body,"NON_TRANSACTIONAL_DML_NOT_LINEARIZABLE"));
  const char *timed[] = {E_SOURCE E_EXPAND E_UPDATE DML_END, E_SOURCE E_EXPAND V_DELETE DML_END,
                         E_SOURCE E_UPDATE DML_END, E_SOURCE V_DELETE DML_END};
  for (size_t i = 0; i < sizeof(timed)/sizeof(*timed); ++i) {
    char request[1024];
    snprintf(request,sizeof(request),"{\"readTime\":\"2026-08-29T12:01:00Z\",%s",timed[i]+1);
    CHECK(DML_RUN(request) == 400 && fsc_has(body,"INVALID_ARGUMENT"));
  }
  const char *blocked[] = {
      E_SOURCE V_STAGE("update",V_MAP("\"copy\":" V_FN("array","{\"pipelineValue\":{\"stages\":["
          V_STAGE("collection","{\"referenceValue\":\"/orders\"}") "," V_STAGE("select",V_MAP("\"item\":" V_FIELD("item"))) "]}}"))) DML_END,
      E_SOURCE V_STAGE("search","") "," V_DELETE DML_END,
      E_SOURCE V_STAGE("subquery","") "," E_EMPTY DML_END,E_SOURCE E_EXPAND E_UPDATE DML_END,E_SOURCE E_EXPAND V_DELETE DML_END,
      E_SOURCE V_JOIN("") "," E_EMPTY DML_END,E_SOURCE V_STAGE("aggregate","") "," V_DELETE DML_END,
      E_SOURCE V_STAGE("union","") "," E_EMPTY DML_END,E_SOURCE V_STAGE("distinct","") "," V_DELETE DML_END};
  for (size_t i = 0; i < sizeof(blocked)/sizeof(*blocked); ++i) {
    CHECK(DML_RUN(blocked[i]) == 400 && fsc_has(body,"NON_TRANSACTIONAL_DML_NOT_LINEARIZABLE") && fsc_has(body,"INVALID_ARGUMENT"));
  }
  for (unsigned mode = 0; mode < 4; ++mode) {
    CHECK(DML_REQ("POST",":beginTransaction","{}") == 200);
    femu_json_val_t begun;
    CHECK(femu_json_parse(body,&arena,&begun) == FEMU_JSON_OK);
    const femu_json_val_t *id = femu_json_object_get(&begun,femu_slice_from_cstr("transaction"));
    CHECK(id && id->kind == FEMU_JSON_STRING && id->u.str_val.len < 128);
    char token[160], request[1024];
    snprintf(token,sizeof(token),"\"transaction\":\"%.*s\"",(int)id->u.str_val.len,(const char *)id->u.str_val.ptr);
    char query[512], raw[128];
    snprintf(raw,sizeof(raw),"%.*s",(int)id->u.str_val.len,(const char *)id->u.str_val.ptr);
    sf3_qs_tx(query,sizeof(query),raw);
    femu_slice_t tx_bytes;
    CHECK(femu_base64_std_decode(id->u.str_val,&arena,&tx_bytes) == FEMU_CRYPTO_OK);
    const char *write = mode == 0 ? E_SOURCE V_LET_UPDATE DML_END : mode == 2 ?
        E_SOURCE E_EXPAND V_STAGE("let",V_MAP("\"x\":" V_FIELD("score"))) ","
        V_STAGE("update",V_MAP("\"copy\":{\"variableReferenceValue\":\"x\"},\"v\":{\"integerValue\":\"99\"}")) DML_END : E_SOURCE V_DELETE DML_END;
    snprintf(request,sizeof(request),"{%s,%s",token,write+1);
    CHECK(DML_RUN(request) == 200 && V_MODIFIED("1"));
    if (!mode) {
      const char *rpc = "/google.firestore.v1.Firestore/ExecutePipeline";
      for (unsigned scenario = 0; scenario < 4; ++scenario) {
        uint8_t value[64], stage[128], pipeline[256], wrapped[300], pb[400], *frame = NULL;
        size_t sn = m5_pb_cstr(stage,1,"collection"), vn = m5_pb_cstr(value,5,"/followup");
        sn += m5_pb_bytes(stage+sn,2,value,vn);
        size_t pn = m5_pb_bytes(pipeline,1,stage,sn);
        if (scenario) {
          sn = m5_pb_cstr(stage,1,"unnest");
          vn = m5_pb_cstr(value,19,"items");
          sn += m5_pb_bytes(stage+sn,2,value,vn);
          vn = m5_pb_cstr(value,19,"item");
          sn += m5_pb_bytes(stage+sn,2,value,vn);
          pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
          sn = m5_pb_cstr(stage,1,scenario == 3 ? "delete" : "update");
          if (scenario != 3) {
            vn = m5_pb_bytes(value,6,stage,0);
            sn += m5_pb_bytes(stage+sn,2,value,vn);
          }
          pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
        }
        size_t wn = m5_pb_bytes(wrapped,1,pipeline,pn), rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
        rn += m5_pb_bytes(pb+rn,2,wrapped,wn);
        if (!scenario) rn += m5_pb_bytes(pb+rn,5,tx_bytes.ptr,tx_bytes.len);
        if (scenario >= 2) {
          vn = m5_pb_varint_field(value,1,FEMU_DEFAULT_CLOCK_START_UNIX_SECS);
          rn += m5_pb_bytes(pb+rn,7,value,vn);
        }
        const char *message = NULL;
        uint32_t status = 0;
        size_t len = 0;
        bool mutated = false;
        CHECK(femu_services_dispatch_grpc_framed(&svc,femu_slice_from_cstr(rpc),femu_slice_from_cstr("Bearer owner"),
            femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&frame,&len,&mutated));
        CHECK(!frame && status == (scenario ? FEMU_GRPC_INVALID_ARGUMENT : FEMU_GRPC_FAILED_PRECONDITION));
        if (scenario < 2) {
          femu_http_header_t headers[2];
          CHECK(femu_services_grpc_error_headers(rpc,status,message,headers) >= 1);
          CHECK(fsc_is(headers[0].name,"grpc-status-details-bin"));
          uint8_t b64[4096];
          size_t n = headers[0].value.len;
          CHECK(n <= sizeof(b64)-3);
          if (scenario == 1) {
            femu_server_config_t cfg = {.project_id = "p1"};
            femu_server_t server;
            CHECK(femu_server_init(&server, &cfg));
            server.services.profile.firestore_enterprise = true;
            int fd = m5_h2_open(&server, server.bound_firestore_port);
            uint8_t rx[8192], oversized[8193];
            memset(oversized, 'A', sizeof oversized);
            size_t received = 0;
            /* Force the optional trailer to overflow, then reuse the connection for the real details. */
            for (uint32_t sid = 1; sid <= 3; sid += 2) {
              m5_h2_open_grpc_stream(fd, &server, sid, rpc, "Bearer owner");
              if (sid == 1) server.unary_details = femu_slice_from_bytes(oversized, sizeof oversized);
              m5_h2_send_grpc_msg(fd, &server, sid, pb, rn, true);
              m5_h2_stream_collect_t result;
              m5_h2_pump_collect(fd, &server, rx, &received, sizeof rx, sid, 0, true, &result);
              CHECK(result.got_end_stream && result.header_count == 2 && result.grpc_status == 3);
              CHECK(memmem(result.trailers, result.trailers_len, "grpc-message", 12));
              const uint8_t *field = memmem(result.trailers, result.trailers_len, "grpc-status-details-bin", 23);
              if (sid == 1) {
                CHECK(!field);
                continue;
              }
              CHECK(field && n > 1024 && (size_t)(result.trailers + result.trailers_len - field) >= 26 + n);
              CHECK(field[23] == 127 && field[24] == (128 | ((n - 127) & 127)) && field[25] == (n - 127) / 128);
              memcpy(b64, field + 26, n);
            }
            close(fd);
            femu_server_destroy(&server);
          } else {
            memcpy(b64,headers[0].value.ptr,n);
          }
          while (n % 4) b64[n++] = '=';
          femu_slice_t decoded;
          CHECK(femu_base64_std_decode(femu_slice_from_bytes(b64,n),&arena,&decoded) == FEMU_CRYPTO_OK);
          CHECK(fsc_has(decoded,"type.googleapis.com/google.rpc.ErrorInfo") && fsc_has(decoded,message));
          CHECK(fsc_has(decoded,scenario ? "NON_TRANSACTIONAL_DML_NOT_LINEARIZABLE" : "READS_AFTER_WRITE_NOT_ALLOWED"));
        }
      }
    }
    femu_arena_reset_state(&arena);
    CHECK(DML_REQ("GET","/followup/d2","") == 200 && fsc_has(body,"\"v\":{\"integerValue\":\"10\"}"));
    snprintf(request,sizeof(request),"{%s,%s",token,&(E_SOURCE V_SELECT V_STAGE("limit","{\"integerValue\":\"1\"}") DML_END)[1]);
    CHECK(DML_RUN(request) == 400 && fsc_has(body,"READS_AFTER_WRITE_NOT_ALLOWED") && fsc_has(body,"FAILED_PRECONDITION"));
    CHECK(fsc_req(&svc,&arena,now,"GET",FSC_DOCS "/followup/d2",query,"owner",NULL,&body) == 400 && fsc_has(body,"READS_AFTER_WRITE_NOT_ALLOWED"));
    snprintf(request,sizeof(request),"{%s,\"documents\":[\"projects/p1/databases/(default)/documents/followup/d2\"]}",token);
    CHECK(DML_REQ("POST",":batchGet",request) == 400 && fsc_has(body,"READS_AFTER_WRITE_NOT_ALLOWED"));
    snprintf(request,sizeof(request),"{%s,\"structuredQuery\":{\"from\":[{\"collectionId\":\"followup\"}]}}",token);
    CHECK(DML_REQ("POST",":runQuery",request) == 400 && fsc_has(body,"READS_AFTER_WRITE_NOT_ALLOWED"));
    snprintf(request,sizeof(request),"{%s}",token);
    CHECK((mode < 2 ? DML_REQ("POST",":rollback",request) : DML_REQ("POST",":commit",request)) == 200);
    CHECK(DML_REQ("GET","/followup/d2","") == (mode == 3 ? 404 : 200));
    if (mode < 3) CHECK(fsc_has(body,mode == 2 ? "\"v\":{\"integerValue\":\"99\"}" : "\"v\":{\"integerValue\":\"10\"}"));
    if (mode == 2) CHECK(fsc_has(body,"\"copy\":{\"integerValue\":\"42\"}"));
    if (mode == 2) CHECK(DML_REQ("PATCH","/followup/d2","{\"fields\":{\"v\":{\"integerValue\":\"10\"}}}") == 200);
  }
  CHECK(DML_REQ("PATCH","/followup/d2","{\"fields\":{\"discard\":{\"booleanValue\":true},\"nested\":" V_MAP("\"x\":{\"integerValue\":\"7\"}") "}}") == 200);
  femu_json_val_t original, replaced;
  CHECK(femu_json_parse(body,&arena,&original) == FEMU_JSON_OK);
  CHECK(DML_RUN(E_SOURCE V_STAGE("replace_with",V_FIELD("nested")) ","
      V_STAGE("update",V_MAP("\"created\":" V_FIELD("__create_time__") ",\"changed\":" V_FIELD("__update_time__"))) DML_END) == 200);
  CHECK(DML_REQ("GET","/followup/d2","") == 200 && femu_json_parse(body,&arena,&replaced) == FEMU_JSON_OK);
  const femu_json_val_t *copied = femu_json_object_get(&replaced,femu_slice_from_cstr("fields"));
  for (unsigned i = 0; i < 2; ++i) {
    const femu_json_val_t *stamp = femu_json_object_get(&original,femu_slice_from_cstr(i ? "updateTime" : "createTime"));
    const femu_json_val_t *field = femu_json_object_get(copied,femu_slice_from_cstr(i ? "changed" : "created"));
    const femu_json_val_t *value = femu_json_object_get(field,femu_slice_from_cstr("timestampValue"));
    CHECK(stamp && value && stamp->kind == FEMU_JSON_STRING && value->kind == FEMU_JSON_STRING &&
          femu_slice_eq(stamp->u.str_val,value->u.str_val));
  }
  CHECK(DML_RUN(E_SOURCE V_STAGE("replace_with",V_FIELD("nested")) "," E_EMPTY DML_END) == 200 && V_MODIFIED("1"));
  CHECK(DML_REQ("GET","/followup/d2","") == 200 && fsc_has(body,"\"x\":{\"integerValue\":\"7\"}") && !fsc_has(body,"\"nested\"") && !fsc_has(body,"\"discard\""));
  CHECK(DML_REQ("DELETE","/followup/d2","") == 200);
  for (unsigned branch = 0; branch < 2; ++branch) {
    CHECK(DML_REQ("PATCH","/followup/a","{\"fields\":{\"items\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"},{\"integerValue\":\"2\"}]}}}}") == 200);
    if (branch) CHECK(DML_REQ("PATCH","/followup/b","{\"fields\":{}}") == 200);
    CHECK(DML_REQ("POST",":beginTransaction","{}") == 200);
    femu_json_val_t begun;
    CHECK(femu_json_parse(body,&arena,&begun) == FEMU_JSON_OK);
    const femu_json_val_t *id = femu_json_object_get(&begun,femu_slice_from_cstr("transaction"));
    CHECK(id && id->kind == FEMU_JSON_STRING && id->u.str_val.len < 128);
    char token[160], request[1024];
    snprintf(token,sizeof(token),"\"transaction\":\"%.*s\"",(int)id->u.str_val.len,(const char *)id->u.str_val.ptr);
    const char *grouped = branch ? E_SOURCE V_STAGE("distinct",V_MAP("\"v\":" V_FIELD("v"))) "," V_STAGE("limit","{\"integerValue\":\"0\"}") "," E_EMPTY DML_END :
        E_SOURCE V_STAGE("aggregate",V_MAP("\"n\":" V_FN("count","")) "," V_MAP("")) "," V_STAGE("limit","{\"integerValue\":\"0\"}") "," V_DELETE DML_END;
    snprintf(request,sizeof(request),"{%s,%s",token,grouped+1);
    CHECK(DML_RUN(request) == 400 && fsc_has(body,"__name__"));
    const char *write = branch ? E_SOURCE V_STAGE("union","{\"pipelineValue\":{\"stages\":[" V_STAGE("collection","{\"referenceValue\":\"/followup\"}") "]}}") "," V_DELETE DML_END :
        E_SOURCE E_EXPAND V_DELETE DML_END;
    snprintf(request,sizeof(request),"{%s,%s",token,write+1);
    CHECK(DML_RUN(request) == 200 && (branch ? V_MODIFIED("2") : V_MODIFIED("1")));
    CHECK(DML_REQ("GET","/followup/a","") == 200);
    snprintf(request,sizeof(request),"{%s}",token);
    CHECK(DML_REQ("POST",":commit",request) == 200);
    CHECK(DML_REQ("GET","/followup/a","") == 404);
    if (branch) CHECK(DML_REQ("GET","/followup/b","") == 404);
  }
#undef V_LET_UPDATE
#undef E_SOURCE
#undef E_UPDATE
#undef E_EMPTY
#undef E_EXPAND
  /* Drop the request arena before commit to exercise transaction-owned mask paths. */
  {
    CHECK(DML_REQ("POST",":beginTransaction","{}") == 200);
    femu_json_val_t begun;
    CHECK(femu_json_parse(body,&arena,&begun) == FEMU_JSON_OK);
    const femu_json_val_t *id = femu_json_object_get(&begun,femu_slice_from_cstr("transaction"));
    CHECK(id && id->kind == FEMU_JSON_STRING && id->u.str_val.len < 128);
    char token[160], request[512];
    snprintf(token,sizeof(token),"\"transaction\":\"%.*s\"",(int)id->u.str_val.len,(const char *)id->u.str_val.ptr);
    snprintf(request,sizeof(request),"{%s,%s",token,&(DML_SOURCE V_STAGE("update",V_MAP("\"mark\":{\"booleanValue\":true}")) DML_END)[1]);
    CHECK(DML_RUN(request) == 200 && V_MODIFIED("2"));
    femu_arena_reset_state(&arena);
    CHECK(DML_REQ("GET","/src/a","") == 200 && !fsc_has(body,"\"mark\""));
    snprintf(request,sizeof(request),"{%s}",token);
    CHECK(DML_REQ("POST",":commit",request) == 200);
    CHECK(DML_REQ("GET","/src/b","") == 200 && fsc_has(body,"\"mark\"") && fsc_has(body,"\"stringValue\":\"b\""));
  }
  /* Encode the same correlation and both writes on the ExecutePipeline wire. */
  for (unsigned operation = 0; operation < 3; ++operation) {
    uint8_t val[512], entry[512], map[512], stage[512], fn[512], inner[512], pipeline[1024], wrapped[1100], pb[1200];
    size_t sn = m5_pb_cstr(stage,1,"collection"), vn = m5_pb_cstr(val,5,"/src");
    sn += m5_pb_bytes(stage+sn,2,val,vn);
    size_t pn = m5_pb_bytes(pipeline,1,stage,sn);
#define V_PB_MAP(name,key) do { \
      size_t en = m5_pb_cstr(entry,1,key); \
      en += m5_pb_bytes(entry+en,2,val,vn); \
      size_t mn = m5_pb_bytes(map,1,entry,en); \
      vn = m5_pb_bytes(val,6,map,mn); \
      sn = m5_pb_cstr(stage,1,name); \
      sn += m5_pb_bytes(stage+sn,2,val,vn); \
    } while (0)
    if (!operation) {
      vn = m5_pb_cstr(val,19,"v");
      V_PB_MAP("let","key");
      pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
      sn = m5_pb_cstr(stage,1,"collection");
      vn = m5_pb_cstr(val,5,"/orders");
      sn += m5_pb_bytes(stage+sn,2,val,vn);
      size_t in = m5_pb_bytes(inner,1,stage,sn);
      size_t fnn = m5_pb_cstr(fn,1,"equal");
      vn = m5_pb_cstr(val,19,"buyer");
      fnn += m5_pb_bytes(fn+fnn,2,val,vn);
      vn = m5_pb_cstr(val,22,"key");
      fnn += m5_pb_bytes(fn+fnn,2,val,vn);
      vn = m5_pb_bytes(val,20,fn,fnn);
      sn = m5_pb_cstr(stage,1,"where");
      sn += m5_pb_bytes(stage+sn,2,val,vn);
      in += m5_pb_bytes(inner+in,1,stage,sn);
      vn = m5_pb_cstr(val,19,"item");
      V_PB_MAP("select","item");
      in += m5_pb_bytes(inner+in,1,stage,sn);
      vn = m5_pb_bytes(val,21,inner,in);
      fnn = m5_pb_cstr(fn,1,"array");
      fnn += m5_pb_bytes(fn+fnn,2,val,vn);
      vn = m5_pb_bytes(val,20,fn,fnn);
      V_PB_MAP("select","orders");
      pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
      sn = m5_pb_cstr(stage,1,"unnest");
      vn = m5_pb_cstr(val,19,"orders");
      sn += m5_pb_bytes(stage+sn,2,val,vn);
      vn = m5_pb_cstr(val,19,"ord");
      sn += m5_pb_bytes(stage+sn,2,val,vn);
    } else if (operation == 1) {
      vn = m5_pb_cstr(val,19,"v");
      V_PB_MAP("update","copy");
    } else sn = m5_pb_cstr(stage,1,"delete");
#undef V_PB_MAP
    pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
    size_t wn = m5_pb_bytes(wrapped,1,pipeline,pn), rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
    rn += m5_pb_bytes(pb+rn,2,wrapped,wn);
    const char *message = NULL;
    uint32_t status = 99;
    size_t len = 0;
    bool mutated = false;
    uint8_t *frame = NULL;
    CHECK(femu_services_dispatch_grpc_framed(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
        femu_slice_from_cstr("Bearer owner"),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&frame,&len,&mutated));
    CHECK(!status && len > 5);
    femu_slice_t reply = femu_slice_from_bytes(frame,len);
    if (!operation) CHECK(fsc_has(reply,"book") && fsc_has(reply,"pen") && fsc_has(reply,"ord"));
    else CHECK(fsc_has(reply,"documents_modified\x12\x02\x10\x02"));
    free(frame);
    if (operation == 1) CHECK(DML_REQ("GET","/src/b","") == 200 && fsc_has(body,"\"copy\":{\"stringValue\":\"b\"}"));
    if (operation == 2) CHECK(DML_REQ("GET","/src/b","") == 404);
  }
#undef V_MODIFIED
#undef V_UNNEST
#undef V_JOIN
#undef V_SELECT
#undef V_DELETE
#undef V_UPDATE
#undef V_FILTER
#undef V_FN
#undef V_MAP
#undef V_STAGE
#undef V_FIELD
  CHECK(DML_REQ("PATCH","/src/a","{\"fields\":{\"v\":{\"stringValue\":\"a\"}}}") == 200);
  CHECK(DML_REQ("PATCH","/src/b","{\"fields\":{\"v\":{\"stringValue\":\"b\"}}}") == 200);
  char req[1024];
  enum { VALID, OPTION, ARITY, TYPE, MAP_OPTION, CONFLICT, NEW_TX };
  /* Cover the full PICT product and both transaction selectors on each transport. */
  for (unsigned scenario = 0; scenario < 8; ++scenario) {
    bool strict = scenario & 1U, grpc = scenario & 2U, update = scenario & 4U;
    for (unsigned shape = VALID; shape <= NEW_TX; ++shape) {
      bool conflict = shape == CONFLICT;
      if ((conflict && update) || (shape == MAP_OPTION && !update)) continue;
      bool option_present = shape == OPTION || shape == MAP_OPTION;
      svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
      const char *verb = update ? "upsert" : "insert";
      bool map_arg = shape == ARITY ? !update : update && shape != OPTION && shape != TYPE;
      bool invalid = shape == TYPE || shape == MAP_OPTION || (strict && shape <= ARITY);
      const char *detail = conflict ? (strict ? "Document already exists: " FSC_NAME "/taken/b" : "Document already exists") :
          option_present ? (strict ? "does not support option(s) [transformations]." : NULL) :
          shape == ARITY ? (update ? "takes [1..1] argument(s), received 0." : "takes [0..0] argument(s), received 1.") :
          shape == VALID ? (update ? "non-transactional Upsert" : "non-transactional Insert") : NULL;
      const char *signature = update ? "Stage 'upsert(transforms: Map[FieldPath, Expr], collection: Collection?, document_id: Expr?)'" :
          "Stage 'insert(collection: Collection?, document_id: Expr?)'";
      if (conflict) CHECK(DML_REQ("PATCH","/taken/b","{}") == 200);
      uint64_t seq = svc.mutation_seq;
      if (!grpc) {
        char selector[300] = "";
        if (conflict) {
          CHECK(DML_REQ("POST",":beginTransaction","{}") == 200);
          femu_json_val_t begun;
          CHECK(femu_json_parse(body,&arena,&begun) == FEMU_JSON_OK);
          const femu_json_val_t *token = femu_json_object_get(&begun,femu_slice_from_cstr("transaction"));
          CHECK(token && token->kind == FEMU_JSON_STRING);
          snprintf(selector,sizeof(selector),"\"transaction\":\"%.*s\",",(int)token->u.str_val.len,token->u.str_val.ptr);
        } else if (shape == NEW_TX) {
          strcpy(selector,"\"newTransaction\":{\"readWrite\":{}},\"autoCommitTransaction\":true,");
        }
        snprintf(req,sizeof(req),"{%s\"structuredPipeline\":{\"pipeline\":{\"stages\":[%s,{\"name\":\"%s\",\"args\":[%s],\"options\":{%s}}]}}}",
            selector, conflict ? "{\"name\":\"documents\",\"args\":[{\"referenceValue\":\"/src/a\"},{\"referenceValue\":\"/src/b\"}]}" :
            "{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/empty\"}]}", verb,
            map_arg ? "{\"mapValue\":{}}" : shape == TYPE ? "{\"stringValue\":\"bad\"}" : "",
            conflict ? "\"collection\":{\"referenceValue\":\"/taken\"},\"document_id\":{\"fieldReferenceValue\":\"v\"}" :
            option_present ? "\"transformations\":{\"mapValue\":{}}" : "");
        unsigned code = DML_RUN(req);
        CHECK(code == (conflict ? 409U : invalid ? 400U : 200U));
        if (invalid || conflict) {
          CHECK(fsc_has(body,conflict ? "ALREADY_EXISTS" : "INVALID_ARGUMENT"));
          CHECK(!detail || fsc_has(body,detail));
          if (strict && invalid && shape != VALID) CHECK(fsc_has(body,signature));
        }
      } else {
        uint8_t val[64], option[96], stage[160], pipeline[256], wrapped[300], pb[400], *frame = NULL;
        size_t sn = m5_pb_cstr(stage,1,conflict ? "documents" : "collection");
        for (unsigned j = 0; j < (conflict ? 2U : 1U); ++j) {
          size_t vn = m5_pb_cstr(val,5,conflict ? (j ? "/src/b" : "/src/a") : "/empty");
          sn += m5_pb_bytes(stage+sn,2,val,vn);
        }
        size_t pn = m5_pb_bytes(pipeline,1,stage,sn);
        sn = m5_pb_cstr(stage,1,verb);
        if (map_arg || shape == TYPE) {
          size_t vn = map_arg ? m5_pb_cstr(val,6,"") : m5_pb_cstr(val,17,"bad");
          sn += m5_pb_bytes(stage+sn,2,val,vn);
        }
        for (unsigned j = 0; j < (conflict ? 2U : option_present); ++j) {
          size_t on = m5_pb_cstr(option,1,conflict ? (j ? "document_id" : "collection") : "transformations");
          size_t vn = conflict ? m5_pb_cstr(val,j ? 19 : 5,j ? "v" : "/taken") : m5_pb_cstr(val,6,"");
          on += m5_pb_bytes(option+on,2,val,vn);
          sn += m5_pb_bytes(stage+sn,3,option,on);
        }
        pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
        size_t wn = m5_pb_bytes(wrapped,1,pipeline,pn), rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
        const char *message = NULL;
        uint32_t status = 99;
        size_t len = 0;
        bool mutated = false;
        if (conflict) {
          CHECK(femu_services_dispatch_grpc_unary(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/BeginTransaction"),
              femu_slice_from_cstr("Bearer owner"),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&body));
          const uint8_t *token;
          size_t tn;
          CHECK(!status && fsc_pb_get(body.ptr,body.len,1,0,&token,&tn,NULL));
          rn += m5_pb_bytes(pb+rn,5,token,tn);
        } else if (shape == NEW_TX) {
          const uint8_t rw[] = {0x1a,0};
          rn += m5_pb_bytes(pb+rn,6,rw,sizeof(rw));
          rn += m5_pb_varint_field(pb+rn,9,1);
        }
        rn += m5_pb_bytes(pb+rn,2,wrapped,wn);
        CHECK(femu_services_dispatch_grpc_framed(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
            femu_slice_from_cstr("Bearer owner"),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&frame,&len,&mutated));
        CHECK(status == (conflict ? FEMU_GRPC_ALREADY_EXISTS : invalid ? FEMU_GRPC_INVALID_ARGUMENT : 0U));
        if (status) CHECK(!frame && !mutated && (!detail || (message && strstr(message,detail))));
        if (strict && invalid && shape != VALID) CHECK(message && strstr(message,signature));
        if (strict && shape == VALID) {
          CHECK(message && strstr(message,"Only the literals(...) input stage is allowed"));
          CHECK(strstr(message,update ? "upsert(collection=\"newCol\")" : "insert(collection=\"newCol\")"));
        }
        free(frame);
      }
      if (conflict) {
        CHECK(svc.mutation_seq == seq && DML_REQ("GET","/taken/a","") == 404);
        for (size_t k = 0; k < svc.tx_capacity; ++k) CHECK(!svc.txs[k].pipeline_count);
      }
    }
  }
  svc.profile.kind = FEMU_PROFILE_STRICT;
  for (unsigned variant = 0; variant < 4; ++variant) {
    bool update = variant & 1U, timed = variant & 2U;
    uint64_t seq = svc.mutation_seq;
    snprintf(req,sizeof(req),"%s%s{\"name\":\"%s\",%s\"options\":{\"collection\":{\"referenceValue\":\"/dst\"},\"document_id\":{\"fieldReferenceValue\":\"v\"}}}" DML_END,
        timed ? "{\"readTime\":\"2026-08-29T12:01:00Z\"," : "{", &DML_SOURCE[1],
        update ? "upsert" : "insert", update ? "\"args\":[{\"mapValue\":{}}]," : "");
    CHECK(DML_RUN(req) == 400);
    CHECK(fsc_has(body,update ? "non-transactional Upsert" : "non-transactional Insert"));
    if (update) CHECK(!fsc_has(body,"\"details\""));
    else CHECK(fsc_has(body,"\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"NON_TRANSACTIONAL_INSERT_NOT_LINEARIZABLE\",\"domain\":\"firestore.googleapis.com\"}]"));
    CHECK(svc.mutation_seq == seq);
    CHECK(DML_REQ("GET","/dst/a","") == 404 && DML_REQ("GET","/dst/b","") == 404);
  }
  CHECK(DML_RUN("{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"literals\",\"args\":[]},{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/dst\"}}}]}}}") == 501);
  CHECK(!fsc_has(body,"non-transactional Insert") && !fsc_has(body,"NON_TRANSACTIONAL_INSERT_NOT_LINEARIZABLE"));
#ifdef FEMU_TEST_ALLOC_COUNTERS
  extern void femu_test_fail_pipeline_allocation(unsigned site);
  femu_test_fail_pipeline_allocation(16);
  CHECK(DML_RUN(DML_SOURCE "{\"name\":\"upsert\"}" DML_END) == 500);
  femu_test_fail_pipeline_allocation(17);
  CHECK(DML_RUN(DML_SOURCE DML_TARGET DML_END) == 500);
#endif
#undef DML_RUN
#undef DML_REQ
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}

static FEMU_TEST_NOINLINE void test_fs_pipeline_dml(void) {
  test_fs_pipeline_dml_profiles();
  /* PICT rows plus the remaining triples. */
  static const unsigned cases[][3] = {{0,0,0},{0,0,1},{1,1,1},{0,1,0},{1,0,0},{1,0,1},{0,1,1},{1,1,0}};
  for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
    bool upsert = cases[i][0], exists = cases[i][1], duplicate = cases[i][2];
    femu_cow_btree_t tree;
    femu_btree_init(&tree);
    femu_services_t svc;
    CHECK(femu_services_init(&svc, &tree));
    svc.profile.firestore_enterprise = true;
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 262144U));
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    femu_slice_t body;
#define DML_REQ(method,path,data) fsc_req(&svc, &arena, now, method, FSC_DOCS path, "", "owner", data, &body)
#define DML_RUN(data) DML_REQ("POST",":executePipeline",data)
    CHECK(DML_REQ("PATCH","/src/a","{\"fields\":{\"v\":{\"stringValue\":\"a\"}}}") == 200);
    CHECK(DML_REQ("PATCH","/src/b","{\"fields\":{\"v\":{\"stringValue\":\"b\"}}}") == 200);
    if (exists) CHECK(DML_REQ("PATCH","/dst/b","{\"fields\":{\"obsolete\":{\"stringValue\":\"old\"}}}") == 200);
    CHECK(DML_RUN(DML_SOURCE DML_TARGET ",{\"name\":\"limit\",\"args\":[{\"integerValue\":1}]}" DML_END) == 400);
    char req[1024];
    snprintf(req,sizeof(req), DML_SOURCE
      "{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]},"
      "{\"name\":\"%s\",\"options\":{\"collection\":{\"referenceValue\":\"/dst\"},\"document_id\":{%s}},\"args\":[%s]}" DML_END,
      upsert ? "upsert" : "insert", duplicate ? "\"stringValue\":\"b\"" : "\"fieldReferenceValue\":\"v\"",
      upsert ? "{\"mapValue\":{\"fields\":{\"copy\":{\"fieldReferenceValue\":\"v\"}}}}" : "");
    r3_fs_stage_log_t log = {0};
    svc.on_fs_stage_mutated = r3_fs_stage_recorder;
    svc.trigger_ctx = &log;
    uint64_t before = svc.mutation_seq;
    bool fail = !upsert && (exists || duplicate);
    CHECK(DML_RUN(req) == (fail ? 409 : 200));
    CHECK(fsc_has(body, fail ? "ALREADY_EXISTS" : "executionTime"));
    unsigned applied = fail ? (duplicate && exists ? 0U : 1U) : 2U;
    CHECK(log.calls == applied);
    CHECK(svc.mutation_seq == before + applied);
    svc.on_fs_stage_mutated = NULL;
    svc.trigger_ctx = NULL;
    CHECK(DML_REQ("GET","/dst/a","") == (duplicate ? 404 : 200));
    CHECK(DML_REQ("GET","/dst/b","") == 200);
    if (!fail) CHECK(fsc_has(body,"\"stringValue\":\"b\"") && fsc_has(body,"updateTime") && (!upsert || fsc_has(body,"\"copy\"")));
    else if (exists) CHECK(fsc_has(body,"old"));
    if (upsert && exists) CHECK(!fsc_has(body,"obsolete"));
    if (i == 0) {
#define DML_MAP "{\"functionValue\":{\"name\":\"map\",\"args\":[{\"fieldReferenceValue\":\"v\"},{\"integerValue\":\"1\"}]}}"
#define DML_ONE "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/one\"}]},"
      CHECK(DML_RUN("{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/src\"}]}]}}}") == 200);
      CHECK(DML_RUN("{\"readTime\":\"2026-08-29T12:01:00Z\",\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/one\"}]}," DML_TARGET DML_END) == 400);
      static const char *bad_outputs[] = {
        "{\"options\":{\"collection\":{\"stringValue\":\"/out\"}}}",
        "{\"options\":{\"collection\":{\"referenceValue\":\"\"}}}",
        "{\"options\":{\"collection\":{\"referenceValue\":\"out\"}}}",
        "{\"options\":{\"collection\":{\"referenceValue\":\"/out\\u0000tail\"}}}",
        "{\"options\":{\"collection\":{\"referenceValue\":\"/____\"}}}",
        "{\"options\":{\"transformations\":{\"stringValue\":\"x\"}}}",
        "{\"args\":[{\"mapValue\":{\"fields\":{\"__bad__\":{\"stringValue\":\"x\"}}}}]}",
        "{\"args\":[{\"mapValue\":{\"fields\":{\"x..y\":{\"stringValue\":\"x\"}}}}]}"
      };
      for (size_t bad = 0; bad < sizeof(bad_outputs)/sizeof(*bad_outputs); ++bad) {
        snprintf(req,sizeof(req),DML_ONE "{\"name\":\"upsert\",%s" DML_END,bad_outputs[bad]+1);
        CHECK(DML_RUN(req) == 400);
      }
      CHECK(DML_RUN(DML_ONE "{\"name\":\"upsert\",\"options\":{\"transformations\":{\"mapValue\":{\"fields\":{}}}}}" DML_END) == 200);
      for (unsigned rows = 0; rows <= 1; ++rows) {
        if (rows) CHECK(DML_REQ("PATCH","/one/__id7__","{\"fields\":{\"v\":{\"stringValue\":\"key\"}}}") == 200);
        CHECK(DML_RUN(DML_ONE "{\"name\":\"upsert\",\"args\":[{\"mapValue\":{\"fields\":{\"x\":" DML_MAP "}}}]}" DML_END) == 400);
        CHECK(DML_RUN(DML_ONE "{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"},\"documentId\":" DML_MAP "}}" DML_END) == 400);
      }
      svc.profile.kind = FEMU_PROFILE_STRICT;
#define DML_TX_ONE "{\"newTransaction\":{\"readWrite\":{}},\"autoCommitTransaction\":true,\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/one\"}]},"
      CHECK(DML_RUN(DML_TX_ONE "{\"name\":\"upsert\",\"args\":[{\"mapValue\":{}}],\"options\":{\"collection\":{\"referenceValue\":\"/out\"}}}" DML_END) == 200);
      CHECK(DML_REQ("GET","/out/__id7__","") == 200 && fsc_has(body,"key"));
      CHECK(DML_RUN(DML_TX_ONE "{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"},\"document_id\":{\"stringValue\":\"__id07__\"}}}" DML_END) == 400);
      CHECK(DML_RUN(DML_TX_ONE "{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"},\"document_id\":{\"stringValue\":\"canonical\"}}}" DML_END) == 200);
      CHECK(DML_REQ("GET","/out/canonical","") == 200);
#define DML_ALIAS DML_TX_ONE "{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"},\"documentId\":{\"stringValue\":\"alias\"}}}" DML_END
      CHECK(DML_RUN(DML_ALIAS) == 400);
      svc.profile.kind = FEMU_PROFILE_EMULATOR;
      CHECK(DML_RUN(DML_ALIAS) == 200 && !fsc_has(body,"\"details\""));
      CHECK(DML_REQ("GET","/out/alias","") == 200);
#undef DML_ALIAS
#undef DML_TX_ONE
      CHECK(DML_RUN(DML_ONE "{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"},\"documentId\":{\"stringValue\":\"x/y/z\"}}}" DML_END) == 400);
      CHECK(DML_REQ("GET","/out/x/y/z","") == 404);
      CHECK(DML_RUN(DML_ONE "{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"},\"documentId\":{\"integerValue\":\"1\"}}}" DML_END) == 400);
#undef DML_ONE
#undef DML_MAP
      CHECK(DML_RUN(DML_SOURCE DML_TARGET DML_END) == 200);
      CHECK(fsc_has(body,"documents_modified") && fsc_has(body,"\"integerValue\":\"2\""));
      CHECK(DML_RUN(DML_SOURCE "{\"name\":\"insert\"}" DML_END) == 409 && !fsc_has(body,"\"details\""));
      CHECK(DML_RUN(DML_SOURCE "{\"name\":\"upsert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"},\"documentId\":{\"stringValue\":\"x/y\"}}}" DML_END) == 400);
      CHECK(DML_RUN(DML_SOURCE "{\"name\":\"upsert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"},\"unknown\":{\"booleanValue\":true}}}" DML_END) == 400);
      CHECK(DML_RUN(DML_SOURCE "{\"name\":\"upsert\",\"args\":[{\"mapValue\":{\"fields\":{\"processed\":{\"booleanValue\":true}}}}]}" DML_END) == 200);
      CHECK(DML_REQ("GET","/src/a","") == 200 && fsc_has(body,"processed"));
#define DML_COPY "{\"name\":\"upsert\",\"options\":{\"collection\":{\"referenceValue\":\"/held\"}}}"
      /* A dropped response cannot leave an unannounced transaction holding locks. */
      uint64_t minted = 0;
      svc.rest_handoff = &minted;
      snprintf(req,sizeof(req),"{\"newTransaction\":{\"readWrite\":{}},%s",&(DML_SOURCE DML_COPY DML_END)[1]);
      CHECK(DML_RUN(req) == 200 && fsc_has(body,"transaction"));
      size_t slot = 0;
      while (slot < svc.tx_capacity && svc.txs[slot].tx_id != minted) ++slot;
      CHECK(minted && slot < svc.tx_capacity && svc.txs[slot].pipeline_count == 2);
      femu_services_cancel_rest_tx(&svc, minted);
      CHECK(!svc.txs[slot].pipeline_writes && !svc.txs[slot].pipeline_count);
      svc.rest_handoff = NULL;
      for (unsigned commit = 0; commit < 2; ++commit) {
        CHECK(DML_REQ("POST",":beginTransaction","{}") == 200);
        femu_json_val_t begun;
        CHECK(femu_json_parse(body, &arena, &begun) == FEMU_JSON_OK);
        const femu_json_val_t *id = femu_json_object_get(&begun, femu_slice_from_cstr("transaction"));
        CHECK(id && id->kind == FEMU_JSON_STRING);
        char token[256];
        snprintf(token,sizeof(token),"\"transaction\":\"%.*s\"", (int)id->u.str_val.len, (const char *)id->u.str_val.ptr);
        snprintf(req,sizeof(req),"{%s,%s",token, &(DML_SOURCE DML_COPY DML_END)[1]);
        CHECK(DML_RUN(req) == 200 && fsc_has(body,"documents_modified"));
        CHECK(DML_REQ("GET","/held/a","") == 404);
        CHECK(DML_RUN(req) == 400 && fsc_has(body,"FAILED_PRECONDITION"));
        snprintf(req,sizeof(req),"{%s}",token);
        if (commit) {
          snprintf(req,sizeof(req),"{%s,\"writes\":[{\"delete\":\"" FSC_NAME "/extra/old\"},{\"update\":{\"name\":\"" FSC_NAME "/extra/new\"}}]}",token);
          CHECK(DML_REQ("POST",":commit",req) == 200);
          femu_json_val_t reply;
          CHECK(femu_json_parse(body,&arena,&reply) == FEMU_JSON_OK);
          const femu_json_val_t *results = femu_json_object_get(&reply,femu_slice_from_cstr("writeResults"));
          const femu_json_val_t *stamp = femu_json_object_get(&reply,femu_slice_from_cstr("commitTime"));
          CHECK(results && results->kind == FEMU_JSON_ARRAY && results->u.array_val.count == 2);
          CHECK(!femu_json_object_get(results->u.array_val.items,femu_slice_from_cstr("updateTime")));
          const femu_json_val_t *updated = femu_json_object_get(results->u.array_val.items+1,femu_slice_from_cstr("updateTime"));
          CHECK(stamp && updated && stamp->kind == FEMU_JSON_STRING && updated->kind == FEMU_JSON_STRING &&
                femu_slice_eq(stamp->u.str_val,updated->u.str_val));
          CHECK(DML_REQ("GET","/held/a","") == 200 && fsc_has(body,"processed"));
        } else {
          CHECK(DML_REQ("POST",":rollback",req) == 200);
          CHECK(DML_REQ("GET","/held/a","") == 404);
        }
      }
      snprintf(req,sizeof(req),"{\"autoCommitTransaction\":true,\"newTransaction\":{\"readWrite\":{}},%s",
               &(DML_SOURCE DML_COPY DML_END)[1]);
      CHECK(DML_RUN(req) == 200);
      snprintf(req,sizeof(req),"{\"newTransaction\":{\"readOnly\":{}},%s",&(DML_SOURCE DML_COPY DML_END)[1]);
      CHECK(DML_RUN(req) == 400);
#undef DML_COPY
      CHECK(DML_RUN(DML_SOURCE "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"upsert\"}" DML_END) == 400);
      CHECK(DML_RUN(DML_SOURCE "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":{\"fieldReferenceValue\":\"v\"}}}}]},{\"name\":\"upsert\",\"options\":{\"collection\":{\"referenceValue\":\"/out\"}}}" DML_END) == 400);
      CHECK(DML_RUN(DML_SOURCE "{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/ids\"},\"document_id\":{\"functionValue\":{\"name\":\"concat\",\"args\":[{\"stringValue\":\"item-\"},{\"fieldReferenceValue\":\"v\"}]}}}}" DML_END) == 200);
      CHECK(DML_REQ("GET","/ids/item-a","") == 200 && fsc_has(body,"processed"));
      uint8_t val[64], option[96], stage[160], pipeline[256], wrapped[300], pb[400], *framed = NULL;
      size_t vn = m5_pb_cstr(val, 5U, "/src"), sn = m5_pb_cstr(stage, 1U, "collection");
      sn += m5_pb_bytes(stage + sn, 2U, val, vn);
      size_t pn = m5_pb_bytes(pipeline, 1U, stage, sn);
      sn = m5_pb_cstr(stage, 1U, "upsert");
      vn = m5_pb_cstr(val, 5U, "/grpc");
      size_t on = m5_pb_cstr(option, 1U, "collection");
      on += m5_pb_bytes(option + on, 2U, val, vn);
      sn += m5_pb_bytes(stage + sn, 3U, option, on);
      pn += m5_pb_bytes(pipeline + pn, 1U, stage, sn);
      size_t wn = m5_pb_bytes(wrapped, 1U, pipeline, pn), rn = m5_pb_cstr(pb, 1U, "projects/p1/databases/(default)");
      rn += m5_pb_bytes(pb + rn, 2U, wrapped, wn);
      const char *message = NULL;
      size_t len = 0;
      bool mutated = false;
      uint32_t status = 99;
      CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
          femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, rn), now, &arena, &status, &message, &framed, &len, &mutated));
      CHECK(status == 0);
      CHECK(mutated && len > 5 && fsc_has(femu_slice_from_bytes(framed,len),"documents_modified"));
      free(framed);
      CHECK(DML_REQ("GET","/grpc/b","") == 200);
      /* Pulling a frame precedes the transport's final DATA chunk. */
      minted = 0;
      svc.rest_handoff = &minted;
      femu_grpc_producer_t *producer = NULL;
      const uint8_t read_write[] = {0x1aU, 0U};
      rn += m5_pb_bytes(pb + rn, 6U, read_write, sizeof(read_write));
      CHECK(femu_services_dispatch_grpc_streaming(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
          femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, rn), now, &arena, &status, &message, &framed, &len, &mutated, &producer));
      CHECK(status == 0 && producer && minted && !mutated);
      CHECK(femu_grpc_producer_next(producer, &framed, &len, NULL) && len > 5 && framed[5] == 10);
      free(framed);
      femu_services_cancel_rest_tx(&svc, minted);
      femu_grpc_producer_free(producer);
      svc.rest_handoff = NULL;
      /* Commit two explicit writes after the two buffered rows. */
      CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
          femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, rn), now, &arena, &status, &message, &framed, &len, &mutated));
      const uint8_t *token_bytes, *result, *stamp, *updated;
      size_t tn, result_n, stamp_n, updated_n;
      CHECK(!status && len > 5 && fsc_pb_get(framed+5,len-5,1,0,&token_bytes,&tn,NULL));
      rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
      sn = m5_pb_cstr(stage,2,FSC_NAME "/extra/new");
      rn += m5_pb_bytes(pb+rn,2,stage,sn);
      vn = m5_pb_cstr(val,1,FSC_NAME "/extra/grpc");
      sn = m5_pb_bytes(stage,1,val,vn);
      rn += m5_pb_bytes(pb+rn,2,stage,sn);
      rn += m5_pb_bytes(pb+rn,3,token_bytes,tn);
      free(framed);
      CHECK(femu_services_dispatch_grpc_unary(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/Commit"),
          femu_slice_from_cstr("Bearer owner"),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&body));
      CHECK(!status && fsc_pb_get(body.ptr,body.len,2,0,&stamp,&stamp_n,NULL) && stamp_n);
      CHECK(fsc_pb_get(body.ptr,body.len,1,0,&result,&result_n,NULL) && !result_n);
      CHECK(fsc_pb_get(body.ptr,body.len,1,1,&result,&result_n,NULL) && fsc_pb_get(result,result_n,1,0,&updated,&updated_n,NULL));
      CHECK(updated_n == stamp_n && !memcmp(updated,stamp,stamp_n) && !fsc_pb_get(body.ptr,body.len,1,2,NULL,NULL,NULL));
      CHECK(DML_REQ("GET","/extra/grpc","") == 200 && DML_REQ("GET","/extra/new","") == 404);
      sn = m5_pb_cstr(stage, 1U, "insert");
      vn = m5_pb_cstr(val, 5U, "/src");
      size_t input = m5_pb_cstr(option, 1U, "collection");
      input += m5_pb_bytes(option + input, 2U, val, vn);
      pn = m5_pb_bytes(pipeline, 1U, option, input);
      pn += m5_pb_bytes(pipeline + pn, 1U, stage, sn);
      wn = m5_pb_bytes(wrapped, 1U, pipeline, pn);
      rn = m5_pb_cstr(pb, 1U, "projects/p1/databases/(default)");
      rn += m5_pb_bytes(pb + rn, 2U, wrapped, wn);
      framed = NULL;
      CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
          femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, rn), now, &arena, &status, &message, &framed, &len, &mutated));
      CHECK(status == FEMU_GRPC_ALREADY_EXISTS && !mutated && !framed);
      CHECK(femu_services_set_rules(&svc,femu_slice_from_cstr(
          "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents {"
          " match /src/{id} { allow read: if true; } match /allowed/{id} { allow create: if true; } } }"),NULL,NULL) == FEMU_CEL_OK);
      const char *client = DML_SOURCE "{\"name\":\"upsert\",\"options\":{\"collection\":{\"referenceValue\":\"/allowed\"}}}" DML_END;
      CHECK(fsc_req(&svc,&arena,now,"POST",FSC_DOCS ":executePipeline","",NULL,client,&body) == 200);
      CHECK(fsc_req(&svc,&arena,now,"POST",FSC_DOCS ":executePipeline","",NULL,client,&body) == 403);
#define DML_CLIENT(data) fsc_req(&svc,&arena,now,"POST",FSC_DOCS ":executePipeline","",NULL,data,&body)
#define DML_RULES(read,write) CHECK(femu_services_set_rules(&svc,femu_slice_from_cstr( \
          "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents {" \
          " match /src/{id} { allow read: if " read "; } match /allowed/{id} { allow " write "; } } }"),NULL,NULL) == FEMU_CEL_OK)
      CHECK(DML_CLIENT("{\"structuredPipeline\":{\"pipeline\":{\"stages\":[]}}}") == 403);
      CHECK(DML_CLIENT(DML_SOURCE "{\"name\":\"limit\",\"args\":[]}" DML_END) == 403);
      /* A malformed selector must not reveal read validation to a non-owner. */
      pn = m5_pb_bytes(pipeline,1,option,input);
      wn = m5_pb_bytes(wrapped,1,pipeline,pn);
      rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
      rn += m5_pb_bytes(pb+rn,2,wrapped,wn);
      rn += m5_pb_bytes(pb+rn,5,val,0);
      CHECK(femu_services_dispatch_grpc_framed(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
          femu_slice_from_cstr(""),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&framed,&len,&mutated));
      CHECK(status == FEMU_GRPC_PERMISSION_DENIED && !framed && !mutated);
      DML_RULES("false","write: if true");
      CHECK(DML_CLIENT(client) == 403);
      CHECK(DML_CLIENT("{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"documents\",\"args\":[{\"referenceValue\":\"/src/a\"}]},{\"name\":\"insert\",\"options\":{\"collection\":{\"referenceValue\":\"/allowed\"}}}" DML_END) == 403);
      DML_RULES("true","update: if true");
      CHECK(DML_CLIENT(client) == 200);
      CHECK(DML_REQ("DELETE","/allowed/b","") == 200);
      CHECK(DML_CLIENT(client) == 403);
      DML_RULES("true","write: if true");
      CHECK(DML_CLIENT(client) == 200);
      size_t source_len = pn;
      for (unsigned create = 0; create < 2; ++create) {
        pn = source_len;
        sn = m5_pb_cstr(stage,1,create ? "insert" : "upsert");
        vn = m5_pb_cstr(val,5,"/allowed");
        on = m5_pb_cstr(option,1,"collection");
        on += m5_pb_bytes(option+on,2,val,vn);
        sn += m5_pb_bytes(stage+sn,3,option,on);
        pn += m5_pb_bytes(pipeline+pn,1,stage,sn);
        wn = m5_pb_bytes(wrapped,1,pipeline,pn);
        rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
        rn += m5_pb_bytes(pb+rn,2,wrapped,wn);
        CHECK(femu_services_dispatch_grpc_framed(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
            femu_slice_from_cstr(""),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&framed,&len,&mutated));
        CHECK(!status && framed && len > 5);
        free(framed);
      }
      for (unsigned del = 0; del < 2; ++del) {
        const char *write = del ? DML_SOURCE "{\"name\":\"delete\"}" DML_END :
            DML_SOURCE "{\"name\":\"update\",\"args\":[{\"mapValue\":{}}]}" DML_END;
        for (unsigned allow = 0; allow < 2; ++allow) {
          char rules[256];
          snprintf(rules,sizeof(rules),"rules_version = '2'; service cloud.firestore { match /databases/{db}/documents {"
              " match /src/{id} { allow read: if true; allow %s: if %s; } } }",del ? "delete" : "update",allow ? "true" : "false");
          CHECK(femu_services_set_rules(&svc,femu_slice_from_cstr(rules),NULL,NULL) == FEMU_CEL_OK);
          CHECK(DML_CLIENT(write) == (allow ? 200 : 403));
          if (del && allow) CHECK(DML_REQ("PATCH","/src/a","{\"fields\":{\"v\":{\"stringValue\":\"a\"}}}") == 200);
          sn = m5_pb_cstr(stage,1,del ? "delete" : "update");
          if (!del) {
            vn = m5_pb_bytes(val,6,option,0);
            sn += m5_pb_bytes(stage+sn,2,val,vn);
          }
          pn = source_len + m5_pb_bytes(pipeline+source_len,1,stage,sn);
          wn = m5_pb_bytes(wrapped,1,pipeline,pn);
          rn = m5_pb_cstr(pb,1,"projects/p1/databases/(default)");
          rn += m5_pb_bytes(pb+rn,2,wrapped,wn);
          framed = NULL;
          CHECK(femu_services_dispatch_grpc_framed(&svc,femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
              femu_slice_from_cstr(""),femu_slice_from_bytes(pb,rn),now,&arena,&status,&message,&framed,&len,&mutated));
          CHECK(status == (allow ? FEMU_GRPC_OK : FEMU_GRPC_PERMISSION_DENIED));
          free(framed);
        }
      }
      CHECK(DML_REQ("GET","/src/a","") == 404);
      CHECK(DML_REQ("PATCH","/src/a","{\"fields\":{\"v\":{\"stringValue\":\"a\"}}}") == 200);
      CHECK(DML_REQ("PATCH","/src/b","{\"fields\":{\"v\":{\"stringValue\":\"b\"}}}") == 200);
      CHECK(DML_REQ("DELETE","/allowed/a","") == 200 && DML_REQ("DELETE","/allowed/b","") == 200);
      DML_RULES("true","write: if id == 'a'");
      const char *ordered = DML_SOURCE
        "{\"name\":\"sort\",\"args\":[{\"mapValue\":{\"fields\":{\"direction\":{\"stringValue\":\"ascending\"},\"expression\":{\"fieldReferenceValue\":\"v\"}}}}]},"
        "{\"name\":\"upsert\",\"options\":{\"collection\":{\"referenceValue\":\"/allowed\"}}}" DML_END;
      for (unsigned automatic = 0; automatic < 2; ++automatic) {
        snprintf(req,sizeof(req),"{\"newTransaction\":{\"readWrite\":{}},\"autoCommitTransaction\":%s,%s",automatic ? "true" : "false",ordered+1);
        CHECK(DML_CLIENT(req) == 403);
        CHECK(DML_REQ("GET","/allowed/a","") == 404 && DML_REQ("GET","/allowed/b","") == 404);
        for (size_t slot = 0; slot < svc.tx_capacity; ++slot) CHECK(svc.txs[slot].state != FEMU_TX_SLOT_ACTIVE_RW);
        CHECK(DML_REQ("PATCH","/src/a","{\"fields\":{\"v\":{\"stringValue\":\"a\"}}}") == 200);
      }
      CHECK(DML_REQ("PATCH","/src/c","{\"fields\":{\"v\":{\"stringValue\":\"c\"}}}") == 200);
      DML_RULES("true","write: if id != 'b'");
      CHECK(DML_CLIENT(ordered) == 403);
      CHECK(DML_REQ("GET","/allowed/c","") == 404);
      CHECK(DML_REQ("GET","/allowed/a","") == 200 && DML_REQ("GET","/allowed/b","") == 404);
#undef DML_RULES
#undef DML_CLIENT
    }
#undef DML_RUN
#undef DML_REQ
    femu_arena_destroy(&arena);
    femu_services_destroy(&svc);
    femu_btree_destroy(&tree);
  }
}
#undef DML_SOURCE
#undef DML_TARGET
#undef DML_END
