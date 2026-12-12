static void fs_rest_field_mask_error(femu_arena_t *arena, femu_slice_t body, const char *exact) {
  femu_json_val_t response;
  CHECK(femu_json_parse(body, arena, &response) == FEMU_JSON_OK);
  const femu_json_val_t *envelope = &response;
  if (response.kind == FEMU_JSON_ARRAY) {
    CHECK(response.u.array_val.count == 1U);
    envelope = &response.u.array_val.items[0];
  }
  const femu_json_val_t *error = femu_json_object_get(envelope, femu_slice_from_cstr("error"));
  const femu_json_val_t *status = femu_json_object_get(error, femu_slice_from_cstr("status"));
  const femu_json_val_t *message = femu_json_object_get(error, femu_slice_from_cstr("message"));
  CHECK(status && status->kind == FEMU_JSON_STRING && fsc_is(status->u.str_val, "INVALID_ARGUMENT"));
  CHECK(message && message->kind == FEMU_JSON_STRING && fsc_is(message->u.str_val, exact));
}

static FEMU_TEST_NOINLINE void test_fs_rest_field_masks(void) {
  static const char empty_segment[] =
      "Invalid property path \"a..b\". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), "
      "and quoted property paths must match regex (`(?:[^`\\\\]|(?:\\\\.))+`)";
  static const char wrong_operation[] = "invalid query: update_mask is only valid with an update operation";
  static const char seed[] = "{\"fields\":{\"v\":{\"integerValue\":\"1\"},\"keep\":{\"integerValue\":\"2\"}}}";
  static const char mixed[] =
      "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/m/absent\",\"fields\":{\"v\":{\"integerValue\":\"3\"}}}},%s]}";
  static const char bad_update[] = "{\"update\":{\"name\":\"" FSC_NAME "/m/kept\"},\"updateMask\":{\"fieldPaths\":[\"a..b\"]}}";
  static const struct { const char *query; const char *message; } malformed[] = {
    {"a..b", empty_segment},
    {"", "invalid field path: field path is empty"},
    {"a-b", "invalid field path: character at byte 1 must be backtick-quoted"},
    {"a.%60bad", "invalid field path: unterminated backtick quote at byte 2"},
    {"%60bad%5Cq%60", "invalid field path: character at byte 4 must be backtick-quoted"},
    {"%60a%C2%80%60", "invalid field path: control character at byte 1"},
    {"a%1Fb", "invalid field path: control character at byte 1"},
    {"a%7Fb", "invalid field path: control character at byte 1"},
    {"%60a%C2%9F%60", "invalid field path: control character at byte 1"},
    {"__reserved__.__name__", "invalid field path: segment 0 matches the reserved pattern __.*__"},
    {"__reserved__.0bad", "invalid field path: character at byte 13 must be backtick-quoted"},
  };
  for (unsigned strict = 0U; strict < 2U; strict++) {
    femu_cow_btree_t tree;
    femu_btree_init(&tree);
    femu_services_t svc;
    CHECK(femu_services_init(&svc, &tree));
    femu_profile_set(&svc.profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 524288U));
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    femu_slice_t body;
    CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/m/kept", "", "owner", seed, &body) == 200U);
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/kept", "mask.fieldPaths=v", "owner", NULL, &body) == 200U);
    CHECK(fsc_has(body, "\"v\":{\"integerValue\":\"1\"}") && !fsc_has(body, "\"keep\""));
    for (size_t i = 0U; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
      char query[128];
      CHECK(snprintf(query, sizeof(query), "mask.fieldPaths=%s", malformed[i].query) > 0);
      CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/absent", query, "owner", NULL, &body) == 400U);
      fs_rest_field_mask_error(&arena, body, malformed[i].message);
    }
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m", "mask.fieldPaths=a..b", "owner", NULL, &body) == 400U);
    fs_rest_field_mask_error(&arena, body, empty_segment);
    CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/m/kept", "updateMask.fieldPaths=a..b", "owner", "{}", &body) == 400U);
    fs_rest_field_mask_error(&arena, body, empty_segment);
    const char *bad_read =
        "{\"documents\":[\"" FSC_NAME "/m/kept\"],\"mask\":{\"fieldPaths\":[\"a..b\"]},\"newTransaction\":{}}";
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchGet", "", "owner", bad_read, &body) == 400U);
    fs_rest_field_mask_error(&arena, body, empty_segment);
    const char *new_write = "{\"delete\":\"" FSC_NAME "/m/kept\",\"updateMask\":null}";
    const char *const rejected[] = {
      bad_update,
      "{\"delete\":\"" FSC_NAME "/m/kept\",\"updateMask\":{\"fieldPaths\":[\"v\"]}}",
      "{\"delete\":\"" FSC_NAME "/m/kept\",\"updateMask\":{\"fieldPaths\":[\"a..b\"]}}",
      "{\"verify\":\"" FSC_NAME "/m/kept\",\"updateMask\":{}}",
    };
    char payload[2048];
    for (size_t i = 0U; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
      CHECK(snprintf(payload, sizeof(payload), mixed, rejected[i]) > 0);
      const char *message = i == 0U ? empty_segment : wrong_operation;
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", payload, &body) == 400U);
      fs_rest_field_mask_error(&arena, body, message);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", payload, &body) == 400U);
      fs_rest_field_mask_error(&arena, body, message);
      CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/kept", "", "owner", NULL, &body) == 200U);
      CHECK(fsc_has(body, "\"v\":{\"integerValue\":\"1\"}") && fsc_has(body, "\"keep\":{\"integerValue\":\"2\"}"));
      CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/absent", "", "owner", NULL, &body) == 404U);
    }
    char field[1502];
    memset(field, 'a', sizeof(field));
    field[1501] = 0;
    const char *stored = "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/m/stored\",\"fields\":{\"%.*s\":{\"integerValue\":\"1\"}}}}]}";
    CHECK(snprintf(payload, sizeof(payload), stored, 1501, field) > 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", payload, &body) == 400U);
    fs_rest_field_mask_error(&arena, body, "invalid field path: segment 0 is 1501 bytes, maximum is 1500");
    CHECK(snprintf(payload, sizeof(payload), stored, 1500, field) > 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", payload, &body) == 200U);
    for (int len = 1499; len <= 1501; ++len) {
      CHECK(snprintf(payload, sizeof(payload), "mask.fieldPaths=%%60%.*s%%60", len, field) > 0);
      CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/stored", payload, "owner", NULL, &body) ==
            (len == 1499 ? 200U : 400U));
      if (len > 1499) {
        fs_rest_field_mask_error(&arena, body, len == 1500 ? "property path is longer than 1500 bytes." :
                                 "invalid field path: segment 0 is 1501 bytes, maximum is 1500");
      }
    }
    CHECK(snprintf(payload, sizeof(payload), mixed, new_write) > 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", payload, &body) == 200U);
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/kept", "", "owner", NULL, &body) == 404U);
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/m/absent", "", "owner", NULL, &body) == 200U);
    CHECK(fsc_has(body, "\"v\":{\"integerValue\":\"3\"}"));
    femu_arena_destroy(&arena);
    femu_services_destroy(&svc);
    femu_btree_destroy(&tree);
  }
}
