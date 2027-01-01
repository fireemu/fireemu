/* Cloud Storage, eighth part: what the server client libraries send besides single calls: `objects.move`, the JSON API
   batch, buckets under the emulator profile, a doubled leading slash, and the 501 bodies.
   test/test_main.c includes this file after test_strict_storage_7.inc; it uses the `s2_`, `s3_` and `a4_` helpers of the
   earlier Storage files. Each suite here is listed in FEMU_TEST_SUITES_STRICT_STORAGE_8 and in
   test/suites/63b-strict-storage-8.suite. */

#define FEMU_TEST_SUITES_STRICT_STORAGE_8(X) \
  X(test_strict_storage8_move_matrix)        \
  X(test_strict_storage8_move_events)        \
  X(test_strict_storage8_move_rollback)      \
  X(test_strict_storage8_move_refusals)      \
  X(test_strict_storage8_batch_calls)        \
  X(test_strict_storage8_batch_headers)      \
  X(test_strict_storage8_batch_bounds)       \
  X(test_strict_storage8_batch_mangled)      \
  X(test_strict_storage8_batch_app_check)    \
  X(test_strict_storage8_buckets)            \
  X(test_strict_storage8_double_slash)       \
  X(test_strict_storage8_compose) \
  X(test_strict_storage8_unsupported)

/* A token whose payload is `{"firebase":{}}`. */
#define S8_ID_TOKEN "Bearer a.eyJmaXJlYmFzZSI6e319.c"

/* --- objects.move --- */

/* How many generations of `name` the listing with versions shows. */
static size_t s8_versions(s2_env_t *s, const char *name) {
  CHECK(s3_call(s, "GET", S3_B "/o?versions=true", "") == 200U);
  const femu_json_val_t *items = s3_at(s3_body(s), "items");
  size_t n = 0U;
  for (size_t i = 0U; items != NULL && i < items->u.array_val.count; i++) {
    const femu_json_val_t *v = s3_at(&items->u.array_val.items[i], "name");
    if (v != NULL && femu_slice_eq(v->u.str_val, femu_slice_from_cstr(name))) n++;
  }
  return n;
}

static void s8_move_row(bool strict, bool versioned, const char *to, bool missing, const char *guard, bool encoded) {
  const char *from = encoded ? "dir%2Fa.txt" : "a.txt", *from_name = encoded ? "dir/a.txt" : "a.txt";
  const char *dst = encoded ? "dir%2Fb.txt" : "b.txt", *dst_name = encoded ? "dir/b.txt" : "b.txt";
  bool same = strcmp(to, "Same") == 0, live = strcmp(to, "Live") == 0;
  if (same) dst = from, dst_name = from_name;
  s2_env_t s;
  s3_open_profile(&s, strict);
  if (versioned) s3_set_versioning(&s, true);
  uint64_t source = 1U, target = 1U;
  if (!missing) {
    source = s3_upload(&s, from, "source");
    CHECK(s3_object(&s, "PATCH", from, "", "{\"metadata\":{\"k\":\"v\"},\"contentType\":\"text/x-moved\"}") == 200U);
  }
  if (live) target = s3_upload(&s, dst, "target");
  g_s3_event_count = 0U;
  char path[512], query[128] = "";
  if (strcmp(guard, "SourceMatch") == 0) snprintf(query, sizeof(query), "?ifSourceGenerationMatch=%" PRIu64, source);
  if (strcmp(guard, "SourceMismatch") == 0) snprintf(query, sizeof(query), "?ifSourceGenerationMatch=%" PRIu64, source + 1U);
  if (strcmp(guard, "TargetZero") == 0) snprintf(query, sizeof(query), "?ifGenerationMatch=0");
  if (strcmp(guard, "TargetMatch") == 0) snprintf(query, sizeof(query), "?ifGenerationMatch=%" PRIu64, target);
  if (strcmp(guard, "TargetMismatch") == 0) snprintf(query, sizeof(query), "?ifGenerationMatch=%" PRIu64, target + 1U);
  snprintf(path, sizeof(path), S3_B "/o/%s/moveTo/o/%s%s", from, dst, query);
  bool refused = strcmp(guard, "SourceMismatch") == 0 || strcmp(guard, "TargetMismatch") == 0 ||
                 (strcmp(guard, "TargetZero") == 0 && live) || (strcmp(guard, "TargetMatch") == 0 && !live);
  uint16_t want = same ? 400U : missing ? 404U : refused ? 412U : 200U;
  uint16_t got = s3_call(&s, "POST", path, "");
  if (got != want) fprintf(stderr, "move %d %d %s %d %s: %u, want %u\n", strict, versioned, to, missing, guard, got, want);
  CHECK(got == want);
  if (want == 200U) {
    CHECK(s3_str_is(&s, "kind", "storage#object") && s3_str_is(&s, "name", dst_name) && s3_str_is(&s, "bucket", S3_BUCKET));
    CHECK(s3_str_is(&s, "metadata.k", "v") && s3_str_is(&s, "contentType", "text/x-moved") && s3_str_is(&s, "size", "6"));
    CHECK(s3_str_is(&s, "metageneration", "1"));
    uint64_t moved = s3_gen_of(s3_body(&s));
    CHECK(moved > source && (!live || moved > target));
    CHECK(g_s3_event_count > 0U);
    CHECK(s3_object(&s, "GET", from, "", "") == 404U);
    CHECK(s3_media_is(&s, dst, "", "source"));
    CHECK(s8_versions(&s, from_name) == (versioned ? 1U : 0U));
    CHECK(s8_versions(&s, dst_name) == (versioned && live ? 2U : 1U));
  } else {
    CHECK(g_s3_event_count == 0U);
    CHECK(missing ? s3_object(&s, "GET", from, "", "") == 404U : s3_media_is(&s, from, "", "source"));
    if (live) CHECK(s3_media_is(&s, dst, "", "target"));
    if (!live && !same) CHECK(s3_object(&s, "GET", dst, "", "") == 404U);
  }
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage8_move_matrix(void) {
  FILE *table = fopen("verification/pict/storage-move.tsv", "r");
  CHECK(table != NULL);
  char row[160];
  size_t rows = 0U;
  CHECK(fgets(row, sizeof(row), table) != NULL && strcmp(row, "Profile\tVersioning\tTarget\tSource\tGuard\tSlash\n") == 0);
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[16], versioning[16], target[16], source[16], guard[24], slash[16];
    CHECK(sscanf(row, "%15s %15s %15s %15s %23s %15s", profile, versioning, target, source, guard, slash) == 6);
    s8_move_row(strcmp(profile, "Strict") == 0, strcmp(versioning, "On") == 0, target, strcmp(source, "Missing") == 0, guard,
                strcmp(slash, "Encoded") == 0);
    rows++;
  }
  CHECK(rows >= 18U);
  (void)fclose(table);
}

/* The source's removal and the destination's creation are one batch of events, committed once. */
static FEMU_TEST_NOINLINE void test_strict_storage8_move_events(void) {
  for (int versioned = 0; versioned < 2; versioned++) {
    s2_env_t s;
    s3_open(&s);
    if (versioned) s3_set_versioning(&s, true);
    s.e.svc.on_trigger_batch_abort = s3_abort_events;
    s.e.svc.on_trigger_batch_commit = s3_commit_events;
    uint64_t source = s3_upload(&s, "a.txt", "one");
    g_s3_event_count = g_s3_commit_count = g_s3_abort_count = 0U;
    CHECK(s3_call(&s, "POST", S3_B "/o/a.txt/moveTo/o/b.txt", "") == 200U);
    uint64_t moved = s3_gen_of(s3_body(&s));
    char want[128];
    snprintf(want, sizeof(want), "%s:%" PRIu64 " finalized:%" PRIu64, versioned ? "archived" : "deleted", source, moved);
    CHECK(s3_events_are(want));
    CHECK(g_s3_commit_count == 1U && g_s3_abort_count == 0U);
    /* A deletion after it commits its own event: nothing is left held. */
    CHECK(s3_object(&s, "DELETE", "b.txt", "", "") == 204U && g_s3_commit_count == 2U);
    s2_close(&s);
  }
}

/* A move that cannot be finished leaves the store as it was: each event refused, then each allocation failing. */
static FEMU_TEST_NOINLINE void test_strict_storage8_move_rollback(void) {
  static const char k_move[] = S3_B "/o/a.txt/moveTo/o/b.txt";
  s2_env_t s;
  s3_open(&s);
  s.e.svc.on_trigger_batch_abort = s3_abort_events;
  s.e.svc.on_trigger_batch_commit = s3_commit_events;
  uint64_t source = s3_upload(&s, "a.txt", "one"), target = s3_upload(&s, "b.txt", "two");
  static const uint8_t k_events[] = {0U, 1U}; /* finalized, deleted */
  for (size_t i = 0U; i < sizeof(k_events); i++) {
    g_s3_event_count = g_s3_commit_count = g_s3_abort_count = 0U;
    g_s3_reject_event = k_events[i];
    CHECK(s3_call(&s, "POST", k_move, "") == 500U);
    g_s3_reject_event = UINT8_MAX;
    CHECK(g_s3_event_count == 0U && g_s3_commit_count == 0U && g_s3_abort_count > 0U);
    CHECK(s3_media_is(&s, "a.txt", "", "one") && s3_media_is(&s, "b.txt", "", "two"));
  }
  /* Without a trigger runtime there is no batch to abort. */
  s.e.svc.on_trigger_batch_abort = NULL;
  g_s3_reject_event = 0U;
  CHECK(s3_call(&s, "POST", k_move, "") == 500U);
  g_s3_reject_event = UINT8_MAX;
  s.e.svc.on_trigger_batch_abort = s3_abort_events;
  CHECK(s3_media_is(&s, "a.txt", "", "one") && s3_media_is(&s, "b.txt", "", "two"));
  size_t failed = 0U;
  bool done = false;
  for (size_t room = 0U; !done; room += 16U) {
    CHECK(room < 1U << 20);
    size_t limit = s.e.arena.max_total_bytes;
    g_s3_event_count = g_s3_commit_count = 0U;
    s.e.arena.max_total_bytes = s.e.arena.total_used + room;
    s.e.arena.allocation_failed = false;
    uint16_t status = s3_call(&s, "POST", k_move, "");
    s.e.arena.max_total_bytes = limit;
    s.e.arena.allocation_failed = false;
    done = g_s3_commit_count == 1U;
    if (!done) {
      failed++;
      CHECK(status != 200U && g_s3_commit_count == 0U && g_s3_event_count == 0U);
      CHECK(s3_object(&s, "GET", "a.txt", "", "") == 200U && s3_gen_of(s3_body(&s)) == source);
      CHECK(s3_object(&s, "GET", "b.txt", "", "") == 200U && s3_gen_of(s3_body(&s)) == target);
    }
  }
  CHECK(failed > 0U);
  CHECK(s3_object(&s, "GET", "a.txt", "", "") == 404U && s3_media_is(&s, "b.txt", "", "one"));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage8_move_refusals(void) {
  for (int strict = 0; strict < 2; strict++) {
    s2_env_t s;
    s3_open_profile(&s, strict != 0);
    (void)s3_upload(&s, "a.txt", "12345");
    /* Moving frees what it takes: a store at its bound can still rename. */
    s.e.svc.profile.storage_max_stored_bytes = 5U;
    CHECK(s3_call(&s, "POST", S3_B "/o/a.txt/moveTo/o/b.txt", "") == 200U);
    /* A guard that is no number is refused before anything is read. */
    CHECK(s3_call(&s, "POST", S3_B "/o/b.txt/moveTo/o/c.txt?ifSourceGenerationMatch=x", "") == 400U);
    CHECK(s3_call(&s, "POST", S3_B "/o/b.txt/moveTo/o/c.txt?ifGenerationMatch=x", "") == 400U);
    CHECK(s3_call(&s, "POST", S3_B "/o/b.txt/moveTo/o/bad%0Aname", "") == 400U);
    CHECK(s3_call(&s, "POST", S3_B "/o/b.txt/moveTo/o/", "") >= 400U);
    /* Only this shape is the operation. */
    CHECK(s3_call(&s, "POST", S3_B "/o/b.txt/moveTo/x/c.txt", "") >= 400U);
    CHECK(s3_call(&s, "GET", S3_B "/o/b.txt/moveTo/o/c.txt", "") >= 400U);
    /* An end user's Firebase token is no credential of the JSON API in strict. */
    static const s2_hdr_t k_bad[] = {{"Authorization", S8_ID_TOKEN}};
    if (strict) CHECK(s2_send(&s, "POST", S3_B "/o/b.txt/moveTo/o/c.txt", k_bad, 1U) == 401U);
    CHECK(s3_media_is(&s, "b.txt", "", "12345") && s3_object(&s, "GET", "c.txt", "", "") == 404U);
    s2_close(&s);
  }
}

/* --- Batch --- */

#define S8_BATCH "/batch/storage/v1"
#define S8_JAVA "--__END_OF_PART__x__\r\nContent-Length: 90\r\nContent-Type: application/http\r\ncontent-id: "
#define S8_JAVA_END "--__END_OF_PART__x__--\r\n"
#define S8_URL "http://127.0.0.1:9199" S3_B "/o/"

static uint16_t s8_batch(s2_env_t *s, const char *type, const char *body) {
  const s2_hdr_t h[] = {{"Content-Type", type}};
  return s2_send_body(s, S2_START, "POST", S8_BATCH, h, 1U, body, strlen(body));
}

static uint16_t s8_java(s2_env_t *s, const char *body) {
  return s8_batch(s, "multipart/mixed; boundary=__END_OF_PART__x__", body);
}

/* The `i`-th part of the last batch answer, checked for its framing; empty when there are fewer. */
static const char *s8_part(size_t i) {
  static char all[1U << 18], *part;
  static const char k_type[] = "multipart/mixed; boundary=";
  CHECK(g_s2.ct != NULL && strncmp(g_s2.ct, k_type, sizeof(k_type) - 1U) == 0 && g_s2.body.len < sizeof(all));
  const char *boundary = g_s2.ct + sizeof(k_type) - 1U;
  CHECK(strncmp(boundary, "batch_", 6U) == 0);
  memcpy(all, g_s2.body.ptr, g_s2.body.len);
  all[g_s2.body.len] = '\0';
  char delim[128], closing[128];
  snprintf(delim, sizeof(delim), "--%s\r\n", boundary);
  snprintf(closing, sizeof(closing), "--%s--\r\n", boundary);
  size_t c = strlen(closing);
  CHECK(g_s2.body.len >= c && strcmp(all + g_s2.body.len - c, closing) == 0);
  part = strstr(all, delim);
  CHECK(part == all);
  for (; part != NULL && i > 0U; i--) part = strstr(part + strlen(delim), delim);
  if (part == NULL) return "";
  part += strlen(delim);
  char *end = strstr(part, delim);
  if (end == NULL) end = strstr(part, closing);
  CHECK(end != NULL && end - part >= 2 && memcmp(end - 2, "\r\n", 2U) == 0);
  end[-2] = '\0';
  /* The inner answer has exactly one length, that of its body. */
  const char *length = strcasestr(part, "\r\nContent-Length: "), *blank = strstr(part, "\r\n\r\nHTTP/1.1 ");
  CHECK(length != NULL && strcasestr(length + 2, "\r\nContent-Length:") == NULL && blank != NULL);
  const char *data = strstr(blank + 4, "\r\n\r\n");
  CHECK(data != NULL && strtoul(length + 18, NULL, 10) == strlen(data + 4));
  CHECK(strncmp(part, "Content-Type: application/http\r\n", 32U) == 0);
  return part;
}

static bool s8_part_has(size_t i, const char *want) {
  const char *part = s8_part(i);
  bool ok = strstr(part, want) != NULL;
  if (!ok) fprintf(stderr, "part %zu has no \"%s\": %s\n", i, want, part);
  return ok;
}

static FEMU_TEST_NOINLINE void test_strict_storage8_batch_calls(void) {
  for (int strict = 0; strict < 2; strict++) {
    s2_env_t s;
    s3_open_profile(&s, strict != 0);
    (void)s3_upload(&s, "a.txt", "one");
    (void)s3_upload(&s, "dir%2Fb.txt", "two");
    (void)s3_upload(&s, "c.txt", "three");
    /* `storage.get(List<BlobId>)` of the Java client: absolute URLs, CRLF, a missing object among them. */
    CHECK(s8_java(&s, S8_JAVA "1\r\ncontent-transfer-encoding: binary\r\n\r\nGET " S8_URL "a.txt?projection=full HTTP/1.1\r\n\r\n\r\n"
                      S8_JAVA "2\r\n\r\nGET " S8_URL "dir%2Fb.txt HTTP/1.1\r\n\r\n\r\n"
                      S8_JAVA "3\r\n\r\nGET " S8_URL "absent HTTP/1.1\r\n\r\n\r\n" S8_JAVA_END) == 200U);
    CHECK(s8_part_has(0U, "Content-ID: response-1\r\n") && s8_part_has(0U, "HTTP/1.1 200 OK\r\n"));
    CHECK(s8_part_has(0U, "a.txt") && s8_part_has(1U, "Content-ID: response-2\r\n") && s8_part_has(1U, "dir/b.txt"));
    CHECK(s8_part_has(2U, "HTTP/1.1 404 ") && s8_part_has(2U, "No such object") && s8_part(3U)[0] == '\0');
    /* `storage.update(BlobInfo...)`: a PATCH and its body. */
    CHECK(s8_java(&s, S8_JAVA "9\r\n\r\nPATCH " S8_URL "a.txt HTTP/1.1\r\nContent-Type: application/json\r\n"
                      "Content-Length: 27\r\n\r\n{\"contentType\":\"text/x-new\"}\r\n" S8_JAVA_END) == 200U);
    CHECK(s8_part_has(0U, "HTTP/1.1 400 ")); /* One byte short: what follows the length is not the body */
    CHECK(s8_java(&s, S8_JAVA "9\r\n\r\nPATCH " S8_URL "a.txt HTTP/1.1\r\nContent-Type: application/json\r\n"
                      "Content-Length: 28\r\n\r\n{\"contentType\":\"text/x-new\"}\r\n" S8_JAVA_END) == 200U);
    CHECK(s8_part_has(0U, "HTTP/1.1 200 OK\r\n"));
    CHECK(s3_object(&s, "GET", "a.txt", "", "") == 200U && s3_str_is(&s, "contentType", "text/x-new"));
    /* `storage.delete(BlobId...)`: each stands alone, so the missing one stops nothing. */
    CHECK(s8_java(&s, S8_JAVA "1\r\n\r\nDELETE " S8_URL "a.txt HTTP/1.1\r\n\r\n\r\n"
                      S8_JAVA "2\r\n\r\nDELETE " S8_URL "absent HTTP/1.1\r\n\r\n\r\n"
                      S8_JAVA "3\r\n\r\nDELETE " S8_URL "dir%2Fb.txt HTTP/1.1\r\n\r\n\r\n" S8_JAVA_END) == 200U);
    CHECK(s8_part_has(0U, "HTTP/1.1 204 No Content\r\n") && s8_part_has(1U, "HTTP/1.1 404 "));
    CHECK(s8_part_has(2U, "HTTP/1.1 204 No Content\r\n"));
    CHECK(s3_object(&s, "GET", "a.txt", "", "") == 404U && s3_object(&s, "GET", "dir%2Fb.txt", "", "") == 404U);
    /* The Python client: LF lines, a quoted boundary, an angled id, a relative target and no version. */
    CHECK(s8_batch(&s, "multipart/mixed; boundary=\"===1==\"",
                   "--===1==\nContent-Type: application/http\nMIME-Version: 1.0\nContent-ID: <u+1>\n\nGET " S3_B
                   "/o/c.txt\n\n\n--===1==--\n") == 200U);
    CHECK(s8_part_has(0U, "Content-ID: <response-u+1>\r\n") && s8_part_has(0U, "HTTP/1.1 200 OK\r\n"));
    /* What a batch does not carry is refused in its place, and the calls around it still run. */
    static const char *const k_refused[] = {"POST /batch/storage/v1 HTTP/1.1", "POST /upload/storage/v1/b/" S3_BUCKET "/o?name=x HTTP/1.1",
                                            "GET " S3_B "/o/c.txt?alt=media HTTP/1.1", "GET /v0/b/" S3_BUCKET "/o HTTP/1.1",
                                            "PUT /internal/setRules HTTP/1.1", "GET " S3_B "/o/c.txt#x HTTP/1.1",
                                            "GET " S3_B "/o/c.txt HTTP/2", "BREW " S3_B "/o/c.txt HTTP/1.1", "GET", "GET ",
                                            "GET ftp://h" S3_B "/o/c.txt HTTP/1.1"};
    for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
      char body[1024];
      snprintf(body, sizeof(body), S8_JAVA "1\r\n\r\n%s\r\n\r\n\r\n" S8_JAVA "2\r\n\r\nGET " S8_URL "c.txt HTTP/1.1\r\n\r\n\r\n" S8_JAVA_END,
               k_refused[i]);
      CHECK(s8_java(&s, body) == 200U);
      CHECK(s8_part_has(0U, "HTTP/1.1 400 ") && s8_part_has(0U, "response-1") && s8_part_has(1U, "HTTP/1.1 200 OK\r\n"));
    }
    s2_close(&s);
  }
}

/* A call takes the batch's credential unless it names its own, and none of the batch's body headers or guards. */
static FEMU_TEST_NOINLINE void test_strict_storage8_batch_headers(void) {
  s2_env_t s;
  s3_open(&s);
  (void)s3_upload(&s, "a.txt", "one");
  static const char k_get[] = S8_JAVA "1\r\n\r\nGET " S8_URL "a.txt HTTP/1.1\r\n\r\n\r\n" S8_JAVA_END;
  static const char k_own[] = S8_JAVA "1\r\n\r\nGET " S8_URL "a.txt HTTP/1.1\r\nAuthorization: Bearer owner\r\n\r\n\r\n" S8_JAVA_END;
  static const char k_type[] = "multipart/mixed; boundary=__END_OF_PART__x__";
  const s2_hdr_t user[] = {{"Content-Type", k_type}, {"Authorization", S8_ID_TOKEN}};
  CHECK(s2_send_body(&s, S2_START, "POST", S8_BATCH, user, 2U, k_get, strlen(k_get)) == 200U);
  CHECK(s8_part_has(0U, "HTTP/1.1 401 "));
  CHECK(s2_send_body(&s, S2_START, "POST", S8_BATCH, user, 2U, k_own, strlen(k_own)) == 200U);
  CHECK(s8_part_has(0U, "HTTP/1.1 200 OK\r\n"));
  /* The batch's own length, encoding and method are not its calls'. */
  static const char k_post[] = S8_JAVA "1\r\n\r\nPOST " S8_URL "a.txt HTTP/1.1\r\n\r\n\r\n" S8_JAVA_END;
  const s2_hdr_t override[] = {{"Content-Type", k_type}, {"X-HTTP-Method-Override", "DELETE"}};
  CHECK(s2_send_body(&s, S2_START, "POST", S8_BATCH, override, 2U, k_post, strlen(k_post)) == 200U);
  CHECK(strstr(s8_part(0U), "HTTP/1.1 204 ") == NULL && s3_media_is(&s, "a.txt", "", "one"));
  char number[32];
  snprintf(number, sizeof(number), "%zu", strlen(k_get));
  const s2_hdr_t length[] = {{"Content-Type", k_type}, {"Content-Length", number}};
  CHECK(s2_send_body(&s, S2_START, "POST", S8_BATCH, length, 2U, k_get, strlen(k_get)) == 200U);
  CHECK(s8_part_has(0U, "HTTP/1.1 200 OK\r\n"));
  /* Malformed headers of a call, and more than a request can have. */
  static const char *const k_bad[] = {"no colon", "nocolon", "Bad Name: x", ": x", "X-A: a\rb", "Content-Length: 1x", "Content-Length: 99"};
  char body[16384];
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    snprintf(body, sizeof(body), S8_JAVA "1\r\n\r\nGET " S8_URL "a.txt HTTP/1.1\r\n%s\r\n\r\n" S8_JAVA_END, k_bad[i]);
    CHECK(s8_java(&s, body) == 200U && s8_part_has(0U, "HTTP/1.1 400 "));
  }
  size_t at = (size_t)snprintf(body, sizeof(body), S8_JAVA "1\r\n\r\nGET " S8_URL "a.txt HTTP/1.1\r\n");
  for (size_t i = 0U; i <= FEMU_HTTP1_MAX_HEADERS; i++) at += (size_t)snprintf(body + at, sizeof(body) - at, "X-%zu: 1\r\n", i);
  snprintf(body + at, sizeof(body) - at, "\r\n\r\n" S8_JAVA_END);
  CHECK(s8_java(&s, body) == 200U && s8_part_has(0U, "HTTP/1.1 400 "));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage8_batch_bounds(void) {
  s2_env_t s;
  s3_open(&s);
  (void)s3_upload(&s, "a.txt", "one");
  const size_t cap = 10485760U + 64U;
  char *body = (char *)malloc(cap);
  CHECK(body != NULL);
  const size_t counts[] = {1U, 100U, 101U};
  size_t overhead = 0U;
  for (size_t j = 0U; j < 3U; j++) {
    size_t calls = counts[j];
    size_t at = 0U;
    for (size_t i = 0U; i < calls; i++) {
      at += (size_t)snprintf(body + at, cap - at, "--b\r\nContent-Type: application/http\r\n\r\nGET " S3_B "/o/a.txt\r\n\r\n\r\n");
    }
    snprintf(body + at, cap - at, "--b--\r\n");
    size_t before = s.e.arena.total_used;
    CHECK(s8_batch(&s, "multipart/mixed; boundary=b", body) == (calls <= 100U ? 200U : 400U));
    if (calls == 1U) overhead = s.e.arena.total_used - before - 2U * g_s2.body.len;
    if (calls == 100U) {
      /* Strict framing copies the response once for JSON detection. Allow for arena alignment. */
      CHECK(s.e.arena.total_used - before <= 2U * g_s2.body.len + overhead + 64U);
      CHECK(s8_part_has(99U, "HTTP/1.1 200 OK"));
    }
    if (calls == 101U) CHECK(s3_str_is(&s, "error.message", "A batch request must hold 1 to 100 complete parts."));
  }
  /* The size: 10 MiB is read, one byte more is not. */
  int head = snprintf(body, cap, "--b\r\nContent-Type: application/http\r\n\r\nDELETE " S3_B "/o/a.txt\r\n\r\n");
  memset(body + head, ' ', cap - (size_t)head);
  static const char k_end[] = "\r\n--b--";
  const s2_hdr_t h[] = {{"Content-Type", "multipart/mixed; boundary=b"}};
  for (size_t over = 2U; over-- > 0U;) {
    size_t len = 10485760U + over;
    memset(body + len - 8U, ' ', 10U);
    memcpy(body + len - (sizeof(k_end) - 1U), k_end, sizeof(k_end) - 1U);
    uint16_t got = s2_send_body(&s, S2_START, "POST", S8_BATCH, h, 1U, body, len);
    CHECK(got == (over == 1U ? 413U : 200U));
    CHECK(s3_object(&s, "GET", "a.txt", "", "") == (over == 1U ? 200U : 404U));
  }
  free(body);
  static const char *const k_types[] = {"application/json", "multipart/mixed", "multipart/mixed; boundary="};
  for (size_t i = 0U; i < 3U; i++) CHECK(s8_batch(&s, k_types[i], "--b--\r\n") == 400U);
  static const char *const k_bodies[] = {"", "--b--", "--b\r\n", "--c\r\n\r\n--c--", "--b\r\nContent-Type: application/http\r\n\r\nGET /"};
  for (size_t i = 0U; i < 5U; i++) CHECK(s8_batch(&s, "multipart/mixed; boundary=b", k_bodies[i]) == 400U);
  CHECK(s3_call(&s, "GET", S8_BATCH, "") >= 400U);
  s2_close(&s);
}

/* Batches with bytes changed, dropped or doubled: every answer is a whole batch or one refusal, and an object no call can
 * name stays. */
static FEMU_TEST_NOINLINE void test_strict_storage8_batch_mangled(void) {
  static const char k_seed[] = "--b\r\nContent-Type: application/http\r\nContent-ID: <1>\r\n\r\nGET " S3_B "/o/a.txt HTTP/1.1\r\nX-A: 1\r\n\r\n\r\n"
                               "--b\nContent-Type: application/http\n\nPATCH " S3_B "/o/a.txt\nContent-Length: 2\n\n{}\n--b--\n";
  static const char k_bytes[] = "\r\n -b:/ \0<%?h";
  const s2_hdr_t h[] = {{"Content-Type", "multipart/mixed; boundary=b"}};
  s2_env_t s;
  s3_open(&s);
  size_t whole = 0U, refused = 0U;
  uint32_t seed = 20261225U;
  for (size_t round = 0U; round < 20000U; round++) {
    if (round % 500U == 0U) {
      s2_close(&s);
      s3_open(&s);
      (void)s3_upload(&s, "a.txt", "one");
    }
    char body[sizeof(k_seed) + 8U];
    size_t len = sizeof(k_seed) - 1U;
    memcpy(body, k_seed, len);
    for (size_t edits = 1U + round % 4U; edits > 0U; edits--) {
      seed = seed * 1664525U + 1013904223U;
      size_t at = (seed >> 8U) % len;
      if (seed >> 31U != 0U) {
        body[at] = k_bytes[(seed >> 4U) % (sizeof(k_bytes) - 1U)];
      } else if ((seed >> 30U & 1U) != 0U) {
        memmove(body + at, body + at + 1U, --len - at);
      } else {
        memmove(body + at + 1U, body + at, len++ - at);
      }
    }
    /* An exact copy, so a read past the end is seen by the address sanitizer. */
    char *exact = (char *)malloc(len);
    CHECK(exact != NULL);
    memcpy(exact, body, len);
    uint16_t status = s2_send_body(&s, S2_START, "POST", S8_BATCH, h, 1U, exact, len);
    if (status == 200U) {
      whole++;
      CHECK(memmem(g_s2.body.ptr, g_s2.body.len, "HTTP/1.1 ", 9U) != NULL && memcmp(g_s2.body.ptr, "--batch_", 8U) == 0);
      CHECK(memcmp(g_s2.body.ptr + g_s2.body.len - 4U, "--\r\n", 4U) == 0);
    } else {
      refused++;
      CHECK(status == 400U && s3_has(&s, "error.message"));
    }
    free(exact);
  }
  CHECK(whole > 1000U && refused > 1000U);
  s2_close(&s);
}

/* App Check judges every call by the sender of the batch: a browser needs a token there too, and a call cannot pass for a
 * server's by naming the sender's headers itself. */
static FEMU_TEST_NOINLINE void test_strict_storage8_batch_app_check(void) {
#define S8_MOVE "POST /storage/v1/b/" A4_BUCKET "/o/a.txt/moveTo/o/b.txt HTTP/1.1\r\n"
#define S8_ONE(HEADERS) "--b\r\nContent-Type: application/http\r\n\r\n" S8_MOVE HEADERS "\r\n\r\n--b--"
  static const char k_forged[] = S8_ONE("Host: 127.0.0.1:9199\r\nOrigin: \r\nReferer: \r\nCookie: \r\nSec-Fetch-Site: \r\nSec-Fetch-Dest: \r\n");
  static const char k_plain[] = S8_ONE("");
  static const s2_hdr_t k_type = {"content-type", "multipart/mixed; boundary=b"};
  const s2_hdr_t evidence[] = {{"origin", "http://127.0.0.1:9199"}, {"referer", "http://127.0.0.1:9199/"}, {"cookie", "a=b"},
                               {"sec-fetch-site", "same-origin"}, {"sec-fetch-dest", "empty"}};
  a4_env_t a;
  a4_open(&a, "enforced");
  (void)a4_seed(&a, "a.txt");
  for (size_t i = 0U; i < sizeof(evidence) / sizeof(evidence[0]); i++) {
    CHECK(a4_req(&a, "POST", S8_BATCH, A4_HDRS(k_type, evidence[i]), NULL, k_plain) == 200U);
    CHECK(s8_part_has(0U, "HTTP/1.1 403 ") && s8_part_has(0U, "APP_CHECK_REQUIRED"));
    CHECK(a4_req(&a, "POST", S8_BATCH, A4_HDRS(k_type, evidence[i]), NULL, k_forged) == 200U);
    CHECK(s8_part_has(0U, "HTTP/1.1 403 ") && s8_part_has(0U, "APP_CHECK_REQUIRED"));
  }
  /* A host that is not this computer's, claimed as such by the call. */
  const s2_hdr_t remote[] = {k_type};
  CHECK(a4_send(&a, "emulator.example:9199", "POST", S8_BATCH, remote, 1U, NULL, 0U, k_forged, sizeof(k_forged) - 1U) != 200U ||
        s8_part_has(0U, "HTTP/1.1 403 "));
  /* The move is refused alone as in a batch, then runs for a server, and with a token for a browser. */
  static const char k_move[] = "/storage/v1/b/" A4_BUCKET "/o/a.txt/moveTo/o/b.txt";
  CHECK(a4_req(&a, "POST", k_move, A4_HDRS(evidence[0]), NULL, "") == 403U && a4_refused(&a, "APP_CHECK_REQUIRED"));
  CHECK(a4_req(&a, "POST", S8_BATCH, A4_HDRS(k_type), NULL, k_plain) == 200U && s8_part_has(0U, "HTTP/1.1 200 OK\r\n"));
  (void)a4_seed(&a, "a.txt");
  CHECK(a4_req(&a, "POST", S8_BATCH, A4_HDRS(k_type, evidence[0]), a4_token(&a), k_plain) == 200U);
  CHECK(s8_part_has(0U, "HTTP/1.1 200 OK\r\n"));
  a4_close(&a);
#undef S8_ONE
#undef S8_MOVE
}

/* --- Buckets, slashes and refusals --- */

static FEMU_TEST_NOINLINE void test_strict_storage8_buckets(void) {
  for (int strict = 0; strict < 2; strict++) {
    s2_env_t s;
    s3_open_profile(&s, strict != 0);
    CHECK(s3_call(&s, "POST", "/storage/v1/b?project=demo-app&prettyPrint=false",
                  "{\"name\":\"made\",\"labels\":{\"env\":\"ci\"},\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":true}}}") ==
          200U);
    CHECK(s3_str_is(&s, "name", "made") && s3_str_is(&s, "labels.env", "ci"));
    CHECK(s3_call(&s, "POST", "/storage/v1/b?project=demo-app", "{\"name\":\"made\"}") == 409U);
    CHECK(s3_call(&s, "GET", "/storage/v1/b?project=demo-app", "") == 200U);
    CHECK(s3_str_is(&s, "kind", "storage#buckets"));
    CHECK(memmem(g_s2.body.ptr, g_s2.body.len, "\"made\"", 6U) != NULL);
    CHECK(s3_call(&s, "GET", "/storage/v1/b/made", "") == 200U && s3_str_is(&s, "labels.env", "ci"));
    static const int64_t delays[] = {3600, 1, 86400};
    static const char *const objects[] = {"my-bucket", "other-bucket"};
    for (size_t i = 0; i < 3; i++) {
      for (size_t j = 0; j < 2; j++) {
        char put[64], key[64];
        snprintf(put, sizeof(put), "/b/%s", objects[j]);
        snprintf(key, sizeof(key), "obj/b/%s", objects[j]);
        for (int step = 0; step < 2; step++) {
          int64_t now = S2_START + step * delays[i];
          CHECK(s2_send_at(&s, now, "GET", "/storage/v1/b/made", NULL, 0U) == 200U);
          CHECK(s3_str_is(&s, "timeCreated", "2026-08-29T12:01:00.000Z"));
          CHECK(s3_str_is(&s, "updated", "2026-08-29T12:01:00.000Z"));
          CHECK(s3_str_is(&s, "generation", "1788004860000000000"));
        }
        CHECK(s2_send_body(&s, S2_START + delays[i], "PUT", put, NULL, 0U, "data", 4U) == 501U);
        /* A GET can reject the one-character bucket before looking up the object. */
        femu_slice_t value;
        CHECK(!femu_btree_get(&s.e.svc.storage_store, femu_slice_from_cstr(key), &value));
      }
    }
    /* Only the two-segment PUT is reserved. */
    if (!strict) {
      CHECK(s3_call(&s, "PUT", "/b/my-bucket/child", "data") == 200U);
      CHECK(s3_call(&s, "DELETE", "/b/my-bucket?uploadId=missing", "") == 404U && s2_body_has("NoSuchUpload"));
    } else {
      CHECK(s3_call(&s, "DELETE", "/b/my-bucket/child", "") != 501U);
    }
    /* The Java client's update repeats the bucket's name. */
    CHECK(s3_call(&s, "PATCH", "/storage/v1/b/made", "{\"name\":\"made\",\"labels\":{\"env\":\"dev\",\"team\":\"a\"}}") == 200U);
    CHECK(s3_str_is(&s, "labels.env", "dev") && s3_str_is(&s, "labels.team", "a"));
    CHECK(s3_call(&s, "PATCH", "/storage/v1/b/made", "{\"labels\":{\"env\":null}}") == 200U);
    CHECK(!s3_has(&s, "labels.env") && s3_str_is(&s, "labels.team", "a"));
    CHECK(s3_call(&s, "PATCH", "/storage/v1/b/made", "{\"name\":\"other\"}") == 400U);
    CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"\"}") == 400U);
    /* Imported buckets may lack a separate uniform-access enablement time. */
    bool changed;
    femu_slice_t key = femu_slice_from_cstr("bkt/made");
    if (strict) {
      const char *records[] = {
          "{\"timeCreated\":\"2026-08-29T12:01:00.000Z\",\"uniformAccess\":true}",
          "{\"timeCreated\":\"2026-08-29T12:01:00.000Z\",\"uniformAccess\":true,\"ublaEnabledAtMs\":1788008460000}"};
      for (size_t i = 0; i < 2; i++) {
        CHECK(femu_btree_upsert(&s.e.svc.storage_store, key, femu_slice_from_cstr(records[i]), &changed) == FEMU_STORE_OK);
        CHECK(s3_call(&s, "GET", "/storage/v1/b/made", "") == 200U);
        CHECK(s3_str_is(&s, "generation", "1788004860000000000"));
        CHECK(s3_str_is(&s, "iamConfiguration.uniformBucketLevelAccess.lockedTime",
                        i ? "2026-11-27T13:01:00.000Z" : "2026-11-27T12:01:00.000Z"));
      }
    }
    /* Default bucket without a stored creation time gets a stable positive 19-digit generation. */
    CHECK(s2_send_at(&s, S2_START, "GET", "/storage/v1/b/demo-app.appspot.com", NULL, 0U) == 200U);
    CHECK(s3_str_is(&s, "generation", "1767225600000000000"));
    CHECK(s2_send_at(&s, S2_START + 3600, "GET", "/storage/v1/b/demo-app.appspot.com", NULL, 0U) == 200U);
    CHECK(s3_str_is(&s, "generation", "1767225600000000000"));
    /* Imported bucket with malformed timeCreated falls back cleanly on both GET and PATCH. */
    CHECK(femu_btree_upsert(&s.e.svc.storage_store, key, femu_slice_from_cstr("{\"timeCreated\":\"invalid\",\"uniformAccess\":true}"), &changed) == FEMU_STORE_OK);
    CHECK(s3_call(&s, "GET", "/storage/v1/b/made", "") == 200U && s3_str_is(&s, "generation", "1767225600000000000"));
    CHECK(s3_call(&s, "PATCH", "/storage/v1/b/made", "{\"labels\":{\"k\":\"v\"}}") == 200U && s3_str_is(&s, "generation", "1767225600000000000"));
    s2_close(&s);
  }
}

/* A client whose host ends in a slash (`STORAGE_EMULATOR_HOST=http://127.0.0.1:9199/`) doubles the first one. */
static FEMU_TEST_NOINLINE void test_strict_storage8_double_slash(void) {
  for (int strict = 0; strict < 2; strict++) {
    s2_env_t s;
    s3_open_profile(&s, strict != 0);
    CHECK(s3_call(&s, "POST", "//storage/v1/b?project=demo-app", "{\"name\":\"made\"}") == 200U);
    CHECK(s3_call(&s, "GET", "//storage/v1/b?project=demo-app", "") == 200U && s3_str_is(&s, "kind", "storage#buckets"));
    CHECK(s3_call(&s, "POST", "//upload/storage/v1/b/made/o?uploadType=media&name=a", "one") == 200U);
    CHECK(s3_call(&s, "GET", "///download/storage/v1/b/made/o/a?alt=media", "") == 200U && s2_body_is("one"));
    static const char k_batch[] = "--b\r\nContent-Type: application/http\r\n\r\nGET http://127.0.0.1:9199//storage/v1/b/made/o/a HTTP/1.1\r\n\r\n\r\n--b--";
    const s2_hdr_t h[] = {{"Content-Type", "multipart/mixed; boundary=b"}};
    CHECK(s2_send_body(&s, S2_START, "POST", "//batch/storage/v1", h, 1U, k_batch, sizeof(k_batch) - 1U) == 200U);
    CHECK(s8_part_has(0U, "HTTP/1.1 200 OK\r\n"));
    /* Only the JSON API's paths: an object read by its URL keeps its empty segments, and the control route its name. */
    CHECK(s3_call(&s, "GET", "//made/a", "") != 200U);
    CHECK(s3_call(&s, "PUT", "//internal/setRules", "{}") != 200U);
    s2_close(&s);
  }
}

static FEMU_TEST_NOINLINE void test_strict_storage8_compose(void) {
  /* verification/pict/compose.tsv */
  static const unsigned rows[][3] = {{1,1,0},{1,32,1},{1,33,0},{1,0,0},{0,33,1},{0,0,1},{0,1,1},{0,32,0}};
  s2_env_t s;
  s3_open_profile(&s, false);
  (void)s3_upload_to(&s, "demo-storage-probe.appspot.com", "open%2Funsupported%2Fo.txt", "o");
  CHECK(s3_call(&s, "POST", "/storage/v1/b/demo-storage-probe.appspot.com/o/open%2Funsupported%2Fcomposed.txt/compose", "{\"sourceObjects\":[{\"name\":\"open/unsupported/o.txt\"}]}") == 200U);
  CHECK(s3_str_is(&s, "crc32c", "baj8Fw==") && !s3_has(&s, "contentType"));
  s2_close(&s);
  for (size_t i = 0; i < sizeof(rows)/sizeof(rows[0]); i++) {
    unsigned n = rows[i][1];
    s3_open_profile(&s, rows[i][0] != 0);
    (void)s3_upload(&s, "a", "hello ");
    char body[1024] = "{\"sourceObjects\":[";
    for (unsigned j = 0; j < n; j++) strcat(body, j ? ",{\"name\":\"a\"}" : "{\"name\":\"a\"}");
    strcat(body, rows[i][2] ? "],\"deleteSourceObjects\":true" : "]");
    strcat(body, ",\"destination\":{\"contentType\":\"text/plain\",\"cacheControl\":\"no-cache\",\"metadata\":{\"k1\":\"v1\"}}}");
    bool valid = n == 1 || n == 32;
    g_s3_event_count = 0;
    CHECK(s3_call(&s, "POST", S3_B "/o/out/compose", body) == (valid ? 200U : 400U));
    if (valid) {
      const femu_json_val_t *v = s3_at(s3_body(&s), "componentCount");
      CHECK(v && v->kind == FEMU_JSON_INT64 && v->u.int64_val == n);
      CHECK(!s3_has(&s, "md5Hash") && s3_str_is(&s, "contentType", "text/plain"));
      CHECK(s3_str_is(&s, "cacheControl", "no-cache") && s3_str_is(&s, "metadata.k1", "v1"));
      CHECK(s3_str_is(&s, "size", n == 1 ? "6" : "192"));
      CHECK(g_s3_event_count && !g_s3_events[0].has_md5);
      if (n == 1) CHECK(g_s3_events[0].single_component && s3_str_is(&s, "crc32c", "fmJ+WA=="));
    } else {
      CHECK(s3_str_is(&s, "error.errors.0.reason", n ? "invalid" : "required"));
      CHECK(s3_str_is(&s, "error.message", n ? "The number of source components provided (33) exceeds the maximum (32)" :
                                              "You must provide at least one source component."));
    }
    CHECK(s3_object(&s, "GET", "a", "", "") == (valid && rows[i][2] ? 404U : 200U));
    s2_close(&s);
  }
  const char *path = S3_B "/o/out/compose";
  const char *two = "{\"sourceObjects\":[{\"name\":\"a\"},{\"name\":\"b\"}]}";
  for (unsigned del = 0; del < 2; del++) {
    s3_open(&s);
    uint64_t old = s3_upload(&s, "a", "AA");
    (void)s3_upload(&s, "b", "BB");
    CHECK(s3_call(&s, "POST", S3_B "/o/a/compose", del ?
          "{\"sourceObjects\":[{\"name\":\"a\"},{\"name\":\"b\"}],\"deleteSourceObjects\":true}" : two) == 200U);
    CHECK(s3_gen_of(s3_body(&s)) > old && s3_has(&s, "etag") && !s3_has(&s, "md5Hash"));
    CHECK(s3_has(&s, "componentCount") && s3_at(s3_body(&s), "componentCount")->u.int64_val == 2);
    CHECK(s3_media_is(&s, "a", "", "AABB") && s2_header_is("x-goog-hash", "crc32c=JLI3ng=="));
    CHECK(s3_object(&s, "GET", "b", "", "") == (del ? 404U : 200U));
    s2_close(&s);
  }
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t first = s3_upload(&s, "a", "old");
  uint64_t current = s3_upload(&s, "a", "live");
  uint64_t other = s3_upload(&s, "b", "B");
  char request[512], query[64];
  snprintf(request, sizeof(request), "{\"sourceObjects\":[{\"name\":\"a\",\"generation\":\"%" PRIu64 "\"},{\"name\":\"b\"}],\"deleteSourceObjects\":true}", first);
  CHECK(s3_call(&s, "POST", S3_B "/o/a/compose", request) == 200U);
  uint64_t latest = s3_gen_of(s3_body(&s));
  CHECK(latest > current && s3_media_is(&s, "a", "", "oldB"));
  CHECK(s3_object(&s, "GET", "a", s3_gq(query, sizeof(query), first), "") == 404U);
  CHECK(s3_media_is(&s, "a", s3_gq(query, sizeof(query), current), "live"));
  CHECK(s3_object(&s, "GET", "b", s3_gq(query, sizeof(query), other), "") == 404U);
  s2_close(&s);

  const char *delete_two = "{\"sourceObjects\":[{\"name\":\"a\"},{\"name\":\"b\"}],\"deleteSourceObjects\":true}";
  for (unsigned versioned = 0; versioned < 2; versioned++) {
    s3_open(&s);
    s3_set_versioning(&s, versioned != 0);
    uint64_t old = s3_upload(&s, "a", "A");
    (void)s3_upload(&s, "b", "B");
    CHECK(s3_call(&s, "PATCH", S3_B, "{\"retentionPolicy\":{\"retentionPeriod\":60}}") == 200U);
    CHECK(s3_call(&s, "POST", S3_B "/o/a/compose", "{\"sourceObjects\":[{\"name\":\"a\"},{\"name\":\"a\"}],\"deleteSourceObjects\":true}") == (versioned ? 200U : 403U));
    if (!versioned) CHECK(s3_str_is(&s, "error.errors.0.reason", "retentionPolicyNotMet"));
    CHECK(s3_media_is(&s, "a", "", versioned ? "AA" : "A"));
    CHECK(s3_media_is(&s, "a", s3_gq(query, sizeof(query), old), "A"));
    CHECK(s3_call(&s, "POST", S3_B "/o/a/compose", delete_two) == 403U);
    s2_close(&s);
  }

  s3_open(&s);
  (void)s3_upload(&s, "a", "A");
  CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"a\",\"generation\":null}]}") == 200U);
  CHECK(s3_media_is(&s, "out", "", "A"));
  CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"a\",\"objectPreconditions\":{\"ifGenerationMatch\":null}}]}") == 200U);
  CHECK(s3_call(&s, "POST", S3_B "/o/b/compose", "{\"sourceObjects\":[{\"name\":\"a\"}],\"destination\":{\"storageClass\":\"COLDLINE\"}}") == 200U);
  for (unsigned uniform = 0; uniform < 2; uniform++) {
    if (uniform) CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":true}}}") == 200U);
    g_s3_event_count = 0;
    CHECK(s3_call(&s, "POST", uniform ? S3_B "/o/rejected/compose?destinationPredefinedAcl=private" :
          S3_B "/o/rejected/compose", uniform ? "{\"sourceObjects\":[{\"name\":\"a\"}],\"deleteSourceObjects\":true}" : delete_two) == 400U);
    CHECK(!g_s3_event_count && s3_object(&s, "GET", "rejected", "", "") == 404U);
    CHECK(s3_media_is(&s, "a", "", "A") && s3_media_is(&s, "b", "", "A"));
  }
  g_s3_event_count = 0;
  CHECK(s3_call(&s, "POST", S3_B "/o/rejected/compose",
      "{\"sourceObjects\":[{\"name\":\"a\"}],\"destination\":{\"acl\":[{\"entity\":\"allUsers\",\"role\":\"READER\"}]}}") == 400U);
  CHECK(!g_s3_event_count && s3_object(&s, "GET", "rejected", "", "") == 404U);
  s2_close(&s);

  s3_open(&s);
  (void)s3_upload(&s, "a", "A");
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"storageClass\":\"NEARLINE\"}") == 200U);
  (void)s3_upload(&s, "b", "B");
  CHECK(s3_object(&s, "GET", "a", "", "") == 200U && s3_str_is(&s, "storageClass", "STANDARD"));
  CHECK(s3_object(&s, "GET", "b", "", "") == 200U && s3_str_is(&s, "storageClass", "NEARLINE"));
  g_s3_event_count = 0;
  CHECK(s3_call(&s, "POST", path, delete_two) == 400U);
  CHECK(!g_s3_event_count && s3_object(&s, "GET", "out", "", "") == 404U);
  CHECK(s3_media_is(&s, "a", "", "A") && s3_media_is(&s, "b", "", "B"));
  CHECK(s3_call(&s, "POST", S3_B "/o/standard/compose",
      "{\"sourceObjects\":[{\"name\":\"b\"}],\"destination\":{\"storageClass\":\"STANDARD\"}}") == 200U);
  CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"a\"},{\"name\":\"standard\"}]}") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "NEARLINE") && s3_media_is(&s, "out", "", "AB"));
  s2_close(&s);

  s3_open(&s);
  s3_set_versioning(&s, true);
  first = s3_upload(&s, "a", "old");
  current = s3_upload(&s, "a", "live");
  other = s3_upload(&s, "b", "B");
  for (unsigned match = 0; match < 2; match++) {
    snprintf(request, sizeof(request), "{\"sourceObjects\":[{\"name\":\"a\",\"generation\":\"%" PRIu64 "\",\"objectPreconditions\":{\"ifGenerationMatch\":%" PRIu64 "}},{\"name\":\"a\",\"generation\":%" PRIu64 "},{\"name\":\"b\"}],\"deleteSourceObjects\":true}", first, match ? first : current, first);
    g_s3_event_count = 0;
    CHECK(s3_call(&s, "POST", path, request) == (match ? 200U : 412U));
    if (!match) CHECK(!g_s3_event_count);
  }
  CHECK(g_s3_event_count == 3 && g_s3_events[1].kind == 1 && g_s3_events[1].generation == first &&
        g_s3_events[2].kind == 1 && g_s3_events[2].generation == other);
  CHECK(s3_object(&s, "GET", "a", s3_gq(query, sizeof(query), first), "") == 404U);
  CHECK(s3_object(&s, "GET", "b", s3_gq(query, sizeof(query), other), "") == 404U);
  CHECK(s3_media_is(&s, "a", s3_gq(query, sizeof(query), current), "live"));
  CHECK(s3_media_is(&s, "out", "", "oldoldB"));
  s2_close(&s);

  s3_open(&s);
  (void)s3_upload(&s, "a", "A");
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"retentionPolicy\":{\"retentionPeriod\":60}}") == 200U);
  CHECK(s3_object(&s, "PATCH", "a", "", "{\"eventBasedHold\":true}") == 200U);
  const char *release = "{\"eventBasedHold\":false}";
  const char *consume = "{\"sourceObjects\":[{\"name\":\"a\"}],\"deleteSourceObjects\":true}";
  const s2_hdr_t json = {"Content-Type", "application/json"};
  CHECK(s2_send_body(&s, S2_START + 90, "PATCH", S3_B "/o/a", &json, 1, release, strlen(release)) == 200U);
  CHECK(s2_send_body(&s, S2_START + 149, "POST", path, &json, 1, consume, strlen(consume)) == 403U);
  CHECK(s3_str_is(&s, "error.errors.0.reason", "retentionPolicyNotMet"));
  CHECK(s2_send_body(&s, S2_START + 150, "POST", path, &json, 1, consume, strlen(consume)) == 200U);
  s2_close(&s);

  for (unsigned protection = 0; protection < 3; protection++) {
    for (unsigned overwrite = 0; overwrite < 2; overwrite++) {
      s3_open(&s);
      (void)s3_upload(&s, "e", "EE");
      (void)s3_upload(&s, "f", "FF");
      if (overwrite) (void)s3_upload(&s, "out", "old");
      if (protection == 2)
        CHECK(s3_call(&s, "PATCH", S3_B, "{\"retentionPolicy\":{\"retentionPeriod\":60}}") == 200U);
      else
        CHECK(s3_object(&s, "PATCH", overwrite ? "out" : "f", "", protection ?
              "{\"eventBasedHold\":true}" : "{\"temporaryHold\":true}") == 200U);
      for (unsigned del = 0; del < 2; del++) {
        if (!del && !overwrite) continue;
        g_s3_event_count = 0;
        CHECK(s3_call(&s, "POST", path, del ?
              "{\"sourceObjects\":[{\"name\":\"e\"},{\"name\":\"f\"}],\"deleteSourceObjects\":true}" :
              "{\"sourceObjects\":[{\"name\":\"e\"},{\"name\":\"f\"}]}") == 403U);
        CHECK(g_s3_event_count == 0 && s3_str_is(&s, "error.errors.0.reason", protection == 2 ? "retentionPolicyNotMet" : "forbidden"));
        if (!overwrite && protection < 2)
          CHECK(s3_str_is(&s, "error.message", protection ?
                "Object '" S3_BUCKET "/f' is under active Event-Based hold and cannot be deleted, overwritten or archived until hold is removed." :
                "Object '" S3_BUCKET "/f' is under active Temporary hold and cannot be deleted, overwritten or archived until hold is removed."));
        CHECK(overwrite ? s3_media_is(&s, "out", "", "old") : s3_object(&s, "GET", "out", "", "") == 404U);
        CHECK(s3_media_is(&s, "e", "", "EE") && s3_media_is(&s, "f", "", "FF"));
      }
      if (!overwrite)
        CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"e\"},{\"name\":\"f\"}]}") == 200U);
      s2_close(&s);
    }
  }
  s3_open(&s);
  uint64_t gen = s3_upload(&s, "a", "hello ");
  CHECK(s3_call(&s, "POST", path, two) == 404U);
  CHECK(s3_str_is(&s, "error.message", "No such object: " S3_BUCKET "/b") && s3_str_is(&s, "error.errors.0.reason", "notFound"));
  (void)s3_upload(&s, "b", "world");
  s.e.svc.profile.storage_max_object_bytes = 10U;
  CHECK(s3_call(&s, "POST", path, two) == 413U);
  s.e.svc.profile.storage_max_object_bytes = 11U;
  s.e.svc.profile.storage_max_stored_bytes = 21U;
  CHECK(s3_call(&s, "POST", path, two) == 402U);
  s.e.svc.profile.storage_max_stored_bytes = 22U;
  g_s3_event_count = 0;
  CHECK(s3_call(&s, "POST", S3_B "/o/out/compose?ifGenerationMatch=0&deleteSourceObjects=true", two) == 200U);
  CHECK(g_s3_event_count == 1U && !g_s3_events[0].has_md5);
  CHECK(!s3_has(&s, "contentType") && !s3_has(&s, "md5Hash") && s3_str_is(&s, "crc32c", "yZRlqg=="));
  CHECK(s3_media_is(&s, "out", "", "hello world"));
  CHECK(s2_header_is("x-goog-hash", "crc32c=yZRlqg=="));
  CHECK(s3_object(&s, "GET", "out", "", "") == 200U && !s3_has(&s, "md5Hash"));
  CHECK(s3_has(&s, "componentCount") && s3_at(s3_body(&s), "componentCount")->u.int64_val == 2);
  CHECK(s3_call(&s, "POST", S3_B "/o/out/compose?ifGenerationMatch=0", two) == 412U);
  CHECK(s3_str_is(&s, "error.message", "At least one of the pre-conditions you specified did not hold."));
  CHECK(s3_call(&s, "POST", S3_B "/o/out/compose?ifMetagenerationMatch=2", two) == 412U);
  s.e.svc.profile.storage_max_object_bytes = 0;
  s.e.svc.profile.storage_max_stored_bytes = 0;
  CHECK(s3_media_is(&s, "out", "", "hello world"));
  char validator[128];
  CHECK(s2_header("etag") != NULL);
  snprintf(validator, sizeof(validator), "%s", s2_header("etag"));
  const s2_hdr_t none = {"If-None-Match", validator}, required = {"If-Match", validator};
  CHECK(s2_send(&s, "GET", S3_B "/o/out?alt=media", &none, 1) == 304U);
  CHECK(s2_send(&s, "GET", S3_B "/o/out?alt=media", &required, 1) == 200U);
  const s2_hdr_t copy = {"x-goog-copy-source", "/" S3_BUCKET "/out"};
  CHECK(s2_put(&s, "/" S3_BUCKET "/copy", &copy, 1, "") == 200U);
  CHECK(s2_header_is("x-goog-hash", "crc32c=yZRlqg=="));
  CHECK(s2_header("etag") && strlen(s2_header("etag")) > 2);
  snprintf(validator, sizeof(validator), "%s", s2_header("etag"));
  CHECK(s2_body_has(validator));
  CHECK(s2_send(&s, "GET", "/" S3_BUCKET "/copy", NULL, 0) == 200U && s2_header_is("etag", validator));
  char body[256], msg[256];
  snprintf(msg, sizeof(msg), "Generation 1 required for component object (" S3_BUCKET "/a), but actual generation is %" PRIu64 ".", gen);
  CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"a\",\"generation\":\"1\"}]}") == 404U);
  CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"a\",\"objectPreconditions\":{\"ifGenerationMatch\":\"1\"}}]}") == 412U);
  CHECK(s3_str_is(&s, "error.message", msg) && s3_str_is(&s, "error.errors.0.reason", "conditionNotMet"));
  snprintf(body, sizeof(body), "{\"sourceObjects\":[{\"name\":\"out\"},{\"name\":\"a\",\"objectPreconditions\":{\"ifGenerationMatch\":\"%" PRIu64 "\"}}],\"destination\":{\"temporaryHold\":true},\"deleteSourceObjects\":true}", gen);
  g_s3_event_count = 0;
  CHECK(s3_call(&s, "POST", path, body) == 200U);
  CHECK(g_s3_event_count == 3U);
  CHECK(s3_has(&s, "componentCount") && s3_at(s3_body(&s), "componentCount")->u.int64_val == 3);
  CHECK(s3_media_is(&s, "out", "", "hello worldhello "));
  CHECK(s3_object(&s, "GET", "a", "", "") == 404U);
  CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"b\"}]}") == 403U);
  CHECK(s3_call(&s, "POST", S3_B "/o/other/compose", "{\"sourceObjects\":[{\"name\":\"out\"}],\"deleteSourceObjects\":true}") == 403U);
  CHECK(s3_object(&s, "GET", "out", "", "") == 200U);
  CHECK(s3_call(&s, "POST", S3_B "/o/custom/compose",
      "{\"sourceObjects\":[{\"name\":\"b\"}],\"destination\":{\"contentDisposition\":\"inline\","
      "\"contentEncoding\":\"identity\",\"contentLanguage\":\"en\",\"customTime\":\"2026-01-01T00:00:00Z\","
      "\"storageClass\":\"COLDLINE\",\"eventBasedHold\":true}}") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "COLDLINE") && s3_str_is(&s, "contentDisposition", "inline"));
  CHECK(s3_str_is(&s, "contentEncoding", "identity") && s3_str_is(&s, "contentLanguage", "en"));
  CHECK(s3_str_is(&s, "customTime", "2026-01-01T00:00:00Z") && s3_has(&s, "eventBasedHold"));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"defaultEventBasedHold\":true,\"storageClass\":\"NEARLINE\"}") == 200U);
  CHECK(s3_call(&s, "POST", S3_B "/o/defaults/compose", "{\"sourceObjects\":[{\"name\":\"b\"}]}") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "NEARLINE") && s3_has(&s, "eventBasedHold") && s3_at(s3_body(&s), "eventBasedHold")->u.bool_val);
  CHECK(s3_call(&s, "POST", S3_B "/o/defaults/compose", "{\"sourceObjects\":[{\"name\":\"b\"}]}") == 403U);
  s2_close(&s);

  s3_open(&s);
  s.e.svc.on_trigger_batch_abort = s3_abort_events;
  s.e.svc.on_trigger_batch_commit = s3_commit_events;
  (void)s3_upload(&s, "a", "A");
  (void)s3_upload(&s, "b", "B");
  g_s3_event_count = g_s3_commit_count = g_s3_abort_count = 0;
  g_s3_reject_event = 1U;
  CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"a\"}],\"deleteSourceObjects\":true}") == 500U);
  g_s3_reject_event = UINT8_MAX;
  CHECK(!g_s3_commit_count && g_s3_abort_count == 1U && !g_s3_event_count);
  CHECK(s3_media_is(&s, "a", "", "A") && s3_object(&s, "GET", "out", "", "") == 404U);
  s3_set_versioning(&s, true);
  CHECK(s3_call(&s, "POST", path, two) == 200U);
  g_s3_event_count = 0;
  CHECK(s3_call(&s, "POST", path, two) == 200U);
  CHECK(g_s3_event_count == 2U && g_s3_events[0].kind == 0U && g_s3_events[1].kind == 3U);
  (void)s3_upload(&s, "z", "");
  char repeat[768] = "{\"sourceObjects\":[";
  for (unsigned i = 0; i < 32; i++) strcat(repeat, i ? ",{\"name\":\"z\"}" : "{\"name\":\"z\"}");
  strcat(repeat, "]}");
  for (int i = 0; i < 2; i++) CHECK(s3_call(&s, "POST", S3_B "/o/z/compose", repeat) == 200U);
  CHECK(s3_has(&s, "componentCount") && s3_at(s3_body(&s), "componentCount")->u.int64_val == 1024);
  CHECK(s3_call(&s, "POST", path, "{\"sourceObjects\":[{\"name\":\"z\"},{\"name\":\"a\"}]}") == 200U);
  CHECK(s3_at(s3_body(&s), "componentCount")->u.int64_val == 1025);
  for (int i = 0; i < 6; i++) CHECK(s3_call(&s, "POST", S3_B "/o/z/compose", repeat) == 200U);
  CHECK(s3_at(s3_body(&s), "componentCount")->u.int64_val == INT32_MAX);
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage8_unsupported(void) {
  for (int strict = 0; strict < 2; strict++) {
    s2_env_t s;
    s3_open_profile(&s, strict != 0);
    CHECK(s3_call(&s, "POST", S3_B "/o/all.txt/compose", "{}") == 400U);
    CHECK(s3_str_is(&s, "error.message", "You must provide at least one source component."));
    CHECK(s3_str_is(&s, "error.errors.0.reason", "required"));
    CHECK(s3_call(&s, "POST", "/storage/v1/nothing?x=secret", "{}") == 501U);
    CHECK(s3_str_is(&s, "error.message", "Unsupported Storage operation: POST /storage/v1/nothing"));
    /* A path that is no plain text, or a long one, is not repeated. */
    CHECK(s3_call(&s, "POST", "/storage/v1/no\x01thing", "{}") == 501U);
    CHECK(s3_str_is(&s, "error.message", "Unsupported Storage operation"));
    char path[600];
    for (size_t len = 512U; len <= 513U; len++) {
      memset(path, 'x', len);
      memcpy(path, "/storage/v1/", 12U);
      path[len] = '\0';
      CHECK(s3_call(&s, "POST", path, "{}") == 501U);
      const femu_json_val_t *message = s3_at(s3_body(&s), "error.message");
      CHECK(message != NULL && message->u.str_val.len == (len == 512U ? 36U + len : 29U));
    }
    s2_close(&s);
  }
}
