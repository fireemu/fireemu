static const char *fsc_kindless_list_error(bool strict, bool kindless, const char *option) {
  if (strcmp(option, "ShowOrder") == 0) return "cannot specify an order when show_missing is true";
  if (!strict || !kindless) return NULL;
  if (strcmp(option, "ShowMissing") == 0) return "collection id must be set when show_missing is true";
  if (strcmp(option, "NameDesc") == 0 || strcmp(option, "FieldOrder") == 0 || strcmp(option, "FieldPage") == 0) {
    return "kind is required for all orders except __key__ ascending";
  }
  return NULL;
}

static void fsc_kindless_list_pict_row(femu_services_t *svc,
                                      femu_arena_t *arena,
                                      femu_i128_t now,
                                      const char *profile,
                                      const char *scope,
                                      const char *collection,
                                      const char *option) {
  static const struct {
    const char *label;
    const char *parent_suffix;
    const char *by_name[4];
    const char *by_rank[4];
  } parents[] = {
      {"Root", "", {"a/top", "p/d", "q/r"}, {"p/d", "a/top", "q/r"}},
      {"Existing", "/p/d", {"p/d/other/o1", "p/d/sub/s1", "p/d/sub/s2"}, {"p/d/sub/s1", "p/d/sub/s2", "p/d/other/o1"}},
      {"Missing", "/missing/parent", {"missing/parent/sub/present"}, {"missing/parent/sub/present"}},
      {"Empty", "/q/r", {NULL}, {NULL}},
      {"Prefix", "/common/parent", {"common/parent/a/x", "common/parent/a-/y"}, {"common/parent/a-/y", "common/parent/a/x"}},
  };
  bool strict = strcmp(profile, "Strict") == 0;
  femu_profile_set(&svc->profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
  size_t p = 0U;
  while (p < sizeof(parents) / sizeof(parents[0]) && strcmp(scope, parents[p].label) != 0) p++;
  CHECK(p < sizeof(parents) / sizeof(parents[0]));
  bool named = strcmp(collection, "Named") == 0;
  bool show = strcmp(option, "ShowMissing") == 0;
  bool field_page = strcmp(option, "FieldPage") == 0;
  bool page = strcmp(option, "Page") == 0 || field_page;
  bool desc = strcmp(option, "NameDesc") == 0;
  bool mask = strcmp(option, "Mask") == 0;
  bool ordered_by_rank = strcmp(option, "FieldOrder") == 0 || field_page;
  const char *want_error = fsc_kindless_list_error(strict, !named, option);

  char parent[128];
  (void)snprintf(parent, sizeof(parent), "%s%s", FSC_NAME, parents[p].parent_suffix);
  uint8_t base[256], pb[1024];
  size_t base_len = fsc_pb_str(base, 0U, 1U, parent);
  if (strcmp(collection, "Omitted") != 0) base_len = fsc_pb_str(base, base_len, 2U, named ? "sub" : "");
  if (page) base_len = fsc_pb_varint(base, base_len, 3U, 1U);
  if (show || strcmp(option, "ShowOrder") == 0) base_len = fsc_pb_varint(base, base_len, 12U, 1U);
  if (desc || strcmp(option, "NameAsc") == 0 || ordered_by_rank || strcmp(option, "ShowOrder") == 0) {
    const char *order = desc ? "__name__ desc" : strcmp(option, "NameAsc") == 0 ? "__name__ asc" : "rank desc";
    base_len = fsc_pb_str(base, base_len, 6U, order);
  }
  if (mask) {
    uint8_t msg[16];
    size_t msg_len = fsc_pb_str(msg, 0U, 1U, "rank");
    base_len = fsc_pb_bytes(base, base_len, 7U, msg, msg_len);
  }

  const char *expected[4];
  size_t match_count = 0U;
  const char *const *rows = ordered_by_rank ? parents[p].by_rank : parents[p].by_name;
  if (named && show && p == 1U) expected[match_count++] = "p/d/sub/ghost";
  for (size_t i = 0U; rows[i] != NULL; i++) {
    const char *path = rows[i];
    if (!named || strstr(path, "/sub/") != NULL) expected[match_count++] = path;
  }
  memcpy(pb, base, base_len);
  size_t n = base_len, seen = 0U;
  do {
    uint8_t *framed = NULL;
    size_t framed_len = 0U;
    const char *error = NULL;
    uint32_t status = fsc_grpc(svc, arena, now, "ListDocuments", "Bearer owner", pb, n, &error, &framed,
                               &framed_len, NULL);
    if (want_error != NULL) {
      CHECK(status == 3U && error != NULL && strcmp(error, want_error) == 0);
      free(framed);
      return;
    }
    if (strict && named && desc) {
      const char *index_error = "The query requires an index.";
      CHECK(status == 9U && error != NULL && strncmp(error, index_error, strlen(index_error)) == 0);
      free(framed);
      return;
    }
    if (status != 0U) fprintf(stderr, "ListDocuments %s %s %s %s: %u %s\n",
                              profile, scope, collection, option, status, error == NULL ? "" : error);
    CHECK(status == 0U);
    const uint8_t *msg;
    size_t msg_len;
    CHECK(fsc_grpc_msg(framed, framed_len, &msg, &msg_len));
    size_t emitted = page && seen < match_count ? 1U : match_count - seen;
    for (size_t i = 0U; i < emitted; i++) {
      const uint8_t *doc;
      size_t doc_len;
      char name[128], path[128], keys[40];
      size_t index = desc ? match_count - seen - i - 1U : seen + i;
      CHECK(fsc_pb_get(msg, msg_len, 1U, i, &doc, &doc_len, NULL));
      fsc_pb_join(doc, doc_len, 1U, 0U, name, sizeof(name));
      (void)snprintf(path, sizeof(path), FSC_NAME "/%s", expected[index]);
      CHECK(strcmp(path, name) == 0);
      fsc_pb_join(doc, doc_len, 2U, 1U, keys, sizeof(keys));
      CHECK(strcmp(keys, strcmp(expected[index], "p/d/sub/ghost") == 0 ? "" : mask ? "rank" : "label,rank") == 0);
    }
    CHECK(!fsc_pb_get(msg, msg_len, 1U, emitted, NULL, NULL, NULL));
    seen += emitted;
    const uint8_t *token;
    size_t token_len;
    bool has_token = fsc_pb_get(msg, msg_len, 2U, 0U, &token, &token_len, NULL);
    CHECK(has_token == (seen < match_count));
    if (has_token) {
      CHECK(token_len > 0U && token_len < sizeof(pb) - base_len - 4U);
      n = fsc_pb_bytes(pb, base_len, 4U, token, token_len);
      if (seen == 1U && !named && p == 1U) {
        uint8_t foreign[1024], *refused = NULL;
        size_t foreign_len = fsc_pb_str(foreign, 0U, 1U, parent);
        foreign_len = fsc_pb_str(foreign, foreign_len, 2U, "sub");
        foreign_len = fsc_pb_bytes(foreign, foreign_len, 4U, token, token_len);
        CHECK(fsc_grpc(svc, arena, now, "ListDocuments", "Bearer owner", foreign, foreign_len,
                       &error, &refused, &framed_len, NULL) == 3U);
        CHECK(error != NULL && strcmp(error, "Invalid page token.") == 0);
        free(refused);
      }
    }
    free(framed);
  } while (seen < match_count);
}

static FEMU_TEST_NOINLINE void test_fs_grpc_kindless_list_pict(void) {
  static const struct { const char *path; unsigned rank; } fixtures[] = {
      {"/a/top", 4U}, {"/a/top/little/k", 9U}, {"/p/d", 7U}, {"/q/r", 2U},
      {"/p/d/sub/s1", 3U}, {"/p/d/sub/s2", 2U}, {"/p/d/other/o1", 1U},
      {"/p/d/sub/s1/deep/inside", 8U}, {"/p/d/sub/ghost/n/d", 6U},
      {"/p/d2/sub/separate", 6U}, {"/missing/parent/sub/present", 5U},
      {"/common/parent/a/x", 1U}, {"/common/parent/a-/y", 2U},
  };
  femu_cow_btree_t store;
  femu_btree_init(&store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &store));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4U * 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  for (size_t i = 0U; i < sizeof(fixtures) / sizeof(fixtures[0]); i++) {
    char path[128], body[128];
    (void)snprintf(path, sizeof(path), FSC_DOCS "%s", fixtures[i].path);
    (void)snprintf(body, sizeof(body), "{\"fields\":{\"rank\":{\"integerValue\":\"%u\"},\"label\":{\"stringValue\":\"x\"}}}",
                   fixtures[i].rank);
    femu_slice_t response;
    CHECK(fsc_req(&svc, &arena, now, "PATCH", path, "", "owner", body, &response) == 200U);
  }

  FILE *table = fopen("verification/pict/firestore-grpc-kindless-list.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tParent\tCollection\tOptions\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], parent[16], collection[16], options[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", profile, parent, collection, options) == 4);
    fsc_kindless_list_pict_row(&svc, &arena, now, profile, parent, collection, options);
    rows++;
  }
  CHECK(feof(table) && rows >= 51U && fclose(table) == 0);
  fsc_kindless_list_pict_row(&svc, &arena, now, "Emulator", "Existing", "Omitted", "FieldPage");

  static const char direct_rules[] =
      "service cloud.firestore { match /databases/{database}/documents {"
      "match /{collection}/{document} { allow list: if request.query.limit == 1; } } }";
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(direct_rules), NULL, NULL) == FEMU_CEL_OK);
  uint8_t request[128], *framed = NULL;
  size_t n = fsc_pb_str(request, 0U, 1U, FSC_NAME);
  size_t one = fsc_pb_varint(request, n, 3U, 1U);
  const char *message;
  size_t framed_len;
  CHECK(fsc_grpc(&svc, &arena, now, "ListDocuments", NULL, request, one, &message, &framed, &framed_len, NULL) == 0U);
  free(framed);
  CHECK(fsc_grpc(&svc, &arena, now, "ListDocuments", NULL, request, n, &message, &framed, &framed_len, NULL) == 7U);
  CHECK(message != NULL && strcmp(message, "Missing or insufficient permissions.") == 0);
  free(framed);
  femu_services_destroy(&svc);
  femu_btree_destroy(&store);
  femu_arena_destroy(&arena);
}
