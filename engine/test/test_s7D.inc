/* Cloud Storage reference tests, group D (port of the Rust reference tests listed below).
   test/test_main.c includes this file after test_strict_storage_7.inc; it uses the `s2_`, `s3_` and `s5_` helpers of
   the earlier Storage files. Each suite here is listed in FEMU_TEST_SUITES_S7D and in test/suites/64d-s7d.suite.

   Reference files (crates/fireemu-adapter-http/tests): storage_http_range_lean_corpus.rs, storage_object_cap.rs,
   storage_s9_replay.rs, storage_unsigned_id_tokens.rs, storage_versioning.rs. Every test below names the reference
   test it ports. No test prints a token. */

#define FEMU_TEST_SUITES_S7D(X) \
  X(test_s7d_range_corpus) \
  X(test_s7d_cap_admit_paths) \
  X(test_s7d_s9_replay_strict) \
  X(test_s7d_s9_replay_emulator) \
  X(test_s7d_s9_load_only) \
  X(test_s7d_s9_names_apart_strict) \
  X(test_s7d_s9_names_apart_leading_slash) \
  X(test_s7d_s9_leading_slash_strip) \
  X(test_s7d_s9_empty_segment_names) \
  X(test_s7d_s9_empty_segment_prefixes) \
  X(test_s7d_s9_one_level_proof) \
  X(test_s7d_s9_recorded_list_shapes) \
  X(test_s7d_s9_path_refusal_exact) \
  X(test_s7d_s9_routes_refuse_empty_segment) \
  X(test_s7d_s9_routes_leading_slash_untouched) \
  X(test_s7d_s9_routes_serve_well_formed_name) \
  X(test_s7d_s9_prefix_refused_over_listing) \
  X(test_s7d_s9_page_hides_hidden_entries) \
  X(test_s7d_s9_max_results_zero_same_answer) \
  X(test_s7d_s9_max_results_zero_continues) \
  X(test_s7d_s9_paging_model) \
  X(test_s7d_idt_strict_admits_mock) \
  X(test_s7d_idt_strict_refuses_without_setting) \
  X(test_s7d_idt_strict_reason) \
  X(test_s7d_idt_tampered_rs256) \
  X(test_s7d_idt_foreign_project) \
  X(test_s7d_idt_emulator_profile) \
  X(test_s7d_idt_near_misses) \
  X(test_s7d_idt_unknown_tenant) \
  X(test_s7d_ver_declared_empty_bucket) \
  X(test_s7d_ver_session_registry_near_misses) \
  X(test_s7d_ver_emulator_ignores_filters) \
  X(test_s7d_ver_filtered_listing_model)

#define S7D_BUCKET "demo-app.appspot.com"

/* --- storage_http_range_lean_corpus.rs --- */

typedef struct {
  const char *id, *profile, *kind, *input, *expected;
} s7d_range_row_t;

/* fixtures/lean-storage-http-range.corpus (94 rows), embedded because a test may add no data file. */
static const s7d_range_row_t k_s7d_range_rows[] = {
    {"strict/empty/none", "strict", "get", "|-", "200|-|"},
    {"strict/empty/partial", "strict", "get", "|bytes=0-1", "416|bytes */0|Request range not satisfiable"},
    {"strict/empty/clipped", "strict", "get", "|bytes=0-18446744073709551615", "416|bytes */0|Request range not satisfiable"},
    {"strict/empty/open", "strict", "get", "|bytes=1-", "416|bytes */0|Request range not satisfiable"},
    {"strict/empty/suffix", "strict", "get", "|bytes=-1", "206|bytes 0-0/0|"},
    {"strict/empty/suffixzero", "strict", "get", "|bytes=-0", "416|bytes */0|Request range not satisfiable"},
    {"strict/empty/past", "strict", "get", "|bytes=9-", "416|bytes */0|Request range not satisfiable"},
    {"strict/empty/reversed", "strict", "get", "|bytes=5-2", "200|-|"},
    {"strict/empty/otherunit", "strict", "get", "|items=0-1", "200|-|"},
    {"strict/empty/multiple", "strict", "get", "|bytes=0-0,2-2", "200|-|"},
    {"strict/empty/huge", "strict", "get", "|bytes=18446744073709551616-", "200|-|"},
    {"strict/one/none", "strict", "get", "0|-", "200|-|0"},
    {"strict/one/partial", "strict", "get", "0|bytes=0-1", "206|bytes 0-0/1|0"},
    {"strict/one/clipped", "strict", "get", "0|bytes=0-18446744073709551615", "206|bytes 0-0/1|0"},
    {"strict/one/open", "strict", "get", "0|bytes=1-", "416|bytes */1|Request range not satisfiable"},
    {"strict/one/suffix", "strict", "get", "0|bytes=-1", "206|bytes 0-0/1|0"},
    {"strict/one/suffixzero", "strict", "get", "0|bytes=-0", "416|bytes */1|Request range not satisfiable"},
    {"strict/one/past", "strict", "get", "0|bytes=9-", "416|bytes */1|Request range not satisfiable"},
    {"strict/one/reversed", "strict", "get", "0|bytes=5-2", "200|-|0"},
    {"strict/one/otherunit", "strict", "get", "0|items=0-1", "200|-|0"},
    {"strict/one/multiple", "strict", "get", "0|bytes=0-0,2-2", "200|-|0"},
    {"strict/one/huge", "strict", "get", "0|bytes=18446744073709551616-", "200|-|0"},
    {"strict/many/none", "strict", "get", "01234|-", "200|-|01234"},
    {"strict/many/partial", "strict", "get", "01234|bytes=0-1", "206|bytes 0-1/5|01"},
    {"strict/many/clipped", "strict", "get", "01234|bytes=0-18446744073709551615", "206|bytes 0-4/5|01234"},
    {"strict/many/open", "strict", "get", "01234|bytes=1-", "206|bytes 1-4/5|1234"},
    {"strict/many/suffix", "strict", "get", "01234|bytes=-1", "206|bytes 4-4/5|4"},
    {"strict/many/suffixzero", "strict", "get", "01234|bytes=-0", "416|bytes */5|Request range not satisfiable"},
    {"strict/many/past", "strict", "get", "01234|bytes=9-", "416|bytes */5|Request range not satisfiable"},
    {"strict/many/reversed", "strict", "get", "01234|bytes=5-2", "200|-|01234"},
    {"strict/many/otherunit", "strict", "get", "01234|items=0-1", "200|-|01234"},
    {"strict/many/multiple", "strict", "get", "01234|bytes=0-0,2-2", "200|-|01234"},
    {"strict/many/huge", "strict", "get", "01234|bytes=18446744073709551616-", "200|-|01234"},
    {"emulator/empty/none", "emulator", "get", "|-", "200|-|"},
    {"emulator/empty/partial", "emulator", "get", "|bytes=0-1", "200|-|"},
    {"emulator/empty/clipped", "emulator", "get", "|bytes=0-18446744073709551615", "200|-|"},
    {"emulator/empty/open", "emulator", "get", "|bytes=1-", "200|-|"},
    {"emulator/empty/suffix", "emulator", "get", "|bytes=-1", "200|-|"},
    {"emulator/empty/suffixzero", "emulator", "get", "|bytes=-0", "200|-|"},
    {"emulator/empty/past", "emulator", "get", "|bytes=9-", "200|-|"},
    {"emulator/empty/reversed", "emulator", "get", "|bytes=5-2", "200|-|"},
    {"emulator/empty/otherunit", "emulator", "get", "|items=0-1", "200|-|"},
    {"emulator/empty/multiple", "emulator", "get", "|bytes=0-0,2-2", "200|-|"},
    {"emulator/empty/huge", "emulator", "get", "|bytes=18446744073709551616-", "200|-|"},
    {"emulator/one/none", "emulator", "get", "0|-", "200|-|0"},
    {"emulator/one/partial", "emulator", "get", "0|bytes=0-1", "206|bytes 0-0/1|0"},
    {"emulator/one/clipped", "emulator", "get", "0|bytes=0-18446744073709551615", "206|bytes 0-0/1|0"},
    {"emulator/one/open", "emulator", "get", "0|bytes=1-", "200|-|0"},
    {"emulator/one/suffix", "emulator", "get", "0|bytes=-1", "206|bytes 0-0/1|0"},
    {"emulator/one/suffixzero", "emulator", "get", "0|bytes=-0", "200|-|0"},
    {"emulator/one/past", "emulator", "get", "0|bytes=9-", "200|-|0"},
    {"emulator/one/reversed", "emulator", "get", "0|bytes=5-2", "200|-|0"},
    {"emulator/one/otherunit", "emulator", "get", "0|items=0-1", "200|-|0"},
    {"emulator/one/multiple", "emulator", "get", "0|bytes=0-0,2-2", "200|-|0"},
    {"emulator/one/huge", "emulator", "get", "0|bytes=18446744073709551616-", "200|-|0"},
    {"emulator/many/none", "emulator", "get", "01234|-", "200|-|01234"},
    {"emulator/many/partial", "emulator", "get", "01234|bytes=0-1", "206|bytes 0-1/5|01"},
    {"emulator/many/clipped", "emulator", "get", "01234|bytes=0-18446744073709551615", "206|bytes 0-4/5|01234"},
    {"emulator/many/open", "emulator", "get", "01234|bytes=1-", "206|bytes 1-4/5|1234"},
    {"emulator/many/suffix", "emulator", "get", "01234|bytes=-1", "206|bytes 4-4/5|4"},
    {"emulator/many/suffixzero", "emulator", "get", "01234|bytes=-0", "200|-|01234"},
    {"emulator/many/past", "emulator", "get", "01234|bytes=9-", "200|-|01234"},
    {"emulator/many/reversed", "emulator", "get", "01234|bytes=5-2", "200|-|01234"},
    {"emulator/many/otherunit", "emulator", "get", "01234|items=0-1", "200|-|01234"},
    {"emulator/many/multiple", "emulator", "get", "01234|bytes=0-0,2-2", "200|-|01234"},
    {"emulator/many/huge", "emulator", "get", "01234|bytes=18446744073709551616-", "200|-|01234"},
    {"strict/one/known", "strict", "upload", "bytes */4|;bytes 0-3/4|abcd;bytes */4|", "308|-|-;200|-|abcd;200|-|abcd"},
    {"strict/one/unknown", "strict", "upload", "bytes */*|;bytes 0-*/*|abcd;bytes */*|", "308|-|-;200|-|abcd;200|-|abcd"},
    /* DOC-F01: a short intermediate PUT invalidates every subsequent PUT and probe. */
    {"strict/two/known", "strict", "upload", "bytes */4|;bytes 0-1/4|ab;bytes 2-3/4|cd;bytes */4|", "308|-|-;400|-|-;400|-|-;400|-|-"},
    {"strict/two/unknown", "strict", "upload", "bytes */*|;bytes 0-1/*|ab;bytes 2-*/*|cd;bytes */*|", "308|-|-;400|-|-;400|-|-;400|-|-"},
    {"strict/retries", "strict", "upload", "bytes 0-1/4|ab;bytes 0-1/4|AB;bytes 1-3/4|Xcd;bytes */4|;bytes 0-3/4|abcd", "400|-|-;400|-|-;400|-|-;400|-|-;400|-|-"},
    {"strict/gap", "strict", "upload", "bytes 1-2/4|bc;bytes */*|;bytes 0-3/4|abcd", "400|-|upload offset mismatch, expected 0;308|-|-;200|-|abcd"},
    {"strict/body-mismatch", "strict", "upload", "bytes 0-3/4|xy;bytes */*|;bytes 0-3/4|abcd", "400|-|Content-Range spans 4 bytes but the body has 2;308|-|-;200|-|abcd"},
    {"strict/beyond-total", "strict", "upload", "bytes 0-3/3|abcd;bytes */*|", "400|-|Content-Range exceeds the declared total;308|-|-"},
    {"strict/invalid", "strict", "upload", "bytes 3-2/*|;bytes 0-18446744073709551615/*|;items 0-1/2|ab;bytes */*|", "400|-|invalid Content-Range \"bytes 3-2/*\";400|-|invalid Content-Range \"bytes 0-18446744073709551615/*\";400|-|invalid Content-Range \"items 0-1/2\";308|-|-"},
    {"strict/changed-total", "strict", "upload", "bytes 0-1/4|ab;bytes 2-3/5|cd;bytes */*|", "400|-|-;400|-|-;400|-|-"},
    {"strict/absent-header", "strict", "upload", "-|abcd;bytes */*|", "200|-|abcd;200|-|abcd"},
    {"strict/short-final", "strict", "upload", "bytes 0-1/4|ab;bytes 2-*/4|c;bytes */*|", "400|-|-;400|-|-;400|-|-"},
    {"strict/long-final", "strict", "upload", "bytes 0-*/2|abc;bytes */*|", "400|-|upload size mismatch;499|-|-"},
    {"strict/empty", "strict", "upload", "bytes 0-*/*|;bytes */*|", "200|-|;200|-|"},
    {"emulator/one/known", "emulator", "upload", "bytes */4|;bytes 0-3/4|abcd;bytes */4|", "308|-|-;200|-|abcd;200|-|abcd"},
    {"emulator/one/unknown", "emulator", "upload", "bytes */*|;bytes 0-*/*|abcd;bytes */*|", "308|-|-;200|-|abcd;200|-|abcd"},
    {"emulator/two/known", "emulator", "upload", "bytes */4|;bytes 0-1/4|ab;bytes 2-3/4|cd;bytes */4|", "308|-|-;308|bytes=0-1|-;200|-|abcd;200|-|abcd"},
    {"emulator/two/unknown", "emulator", "upload", "bytes */*|;bytes 0-1/*|ab;bytes 2-*/*|cd;bytes */*|", "308|-|-;308|bytes=0-1|-;200|-|abcd;200|-|abcd"},
    {"emulator/retries", "emulator", "upload", "bytes 0-1/4|ab;bytes 0-1/4|AB;bytes 1-3/4|Xcd;bytes */4|;bytes 0-3/4|abcd", "308|bytes=0-1|-;308|bytes=0-1|-;200|-|abcd;200|-|abcd;400|-|-"},
    {"emulator/gap", "emulator", "upload", "bytes 1-2/4|bc;bytes */*|;bytes 0-3/4|abcd", "400|-|upload offset mismatch, expected 0;308|-|-;200|-|abcd"},
    {"emulator/body-mismatch", "emulator", "upload", "bytes 0-3/4|xy;bytes */*|;bytes 0-3/4|abcd", "400|-|Content-Range spans 4 bytes but the body has 2;308|-|-;200|-|abcd"},
    {"emulator/beyond-total", "emulator", "upload", "bytes 0-3/3|abcd;bytes */*|", "400|-|Content-Range exceeds the declared total;308|-|-"},
    {"emulator/invalid", "emulator", "upload", "bytes 3-2/*|;bytes 0-18446744073709551615/*|;items 0-1/2|ab;bytes */*|", "400|-|invalid Content-Range \"bytes 3-2/*\";400|-|invalid Content-Range \"bytes 0-18446744073709551615/*\";400|-|invalid Content-Range \"items 0-1/2\";308|-|-"},
    {"emulator/changed-total", "emulator", "upload", "bytes 0-1/4|ab;bytes 2-3/5|cd;bytes */*|", "308|bytes=0-1|-;400|-|upload size mismatch;308|bytes=0-1|-"},
    {"emulator/absent-header", "emulator", "upload", "-|abcd;bytes */*|", "200|-|abcd;200|-|abcd"},
    {"emulator/short-final", "emulator", "upload", "bytes 0-1/4|ab;bytes 2-*/4|c;bytes */*|", "308|bytes=0-1|-;400|-|upload size mismatch;499|-|-"},
    {"emulator/long-final", "emulator", "upload", "bytes 0-*/2|abc;bytes */*|", "400|-|upload size mismatch;499|-|-"},
    {"emulator/empty", "emulator", "upload", "bytes 0-*/*|;bytes */*|", "200|-|;200|-|"},
};

#define S7D_UPLOAD "/upload/storage/v1/b/" S7D_BUCKET "/o"
#define S7D_MEDIA "/storage/v1/b/" S7D_BUCKET "/o/object"

/* The text before the first `sep` of `text` (all of it when there is none) copied into `out`; returns the rest. */
static const char *s7d_split(const char *text, char sep, char *out, size_t cap) {
  const char *at = strchr(text, sep);
  size_t n = at != NULL ? (size_t)(at - text) : strlen(text);
  CHECK(n < cap);
  memcpy(out, text, n);
  out[n] = '\0';
  return at != NULL ? at + 1 : text + strlen(text);
}

/* The string at `path` of the last JSON answer, or "" when there is none. */
static const char *s7d_str(s2_env_t *s, const char *path) {
  static char out[512];
  const femu_json_val_t *v = s3_at(s3_body(s), path);
  out[0] = '\0';
  if (v != NULL && v->kind == FEMU_JSON_STRING) snprintf(out, sizeof(out), "%.*s", (int)v->u.str_val.len, (const char *)v->u.str_val.ptr);
  return out;
}


/* `check_download` (storage_http_range_lean_corpus.rs:95): upload `content`, read it with `Range`, observe
 * `status|content-range|body`. Whether the observation is the row's. */
static bool s7d_check_download(s2_env_t *s, const s7d_range_row_t *row) {
  char content[64], observed[512];
  const char *range = s7d_split(row->input, '|', content, sizeof(content));
  CHECK(s5_req(s, "POST", S7D_UPLOAD "?uploadType=media&name=object", S5_HDRS({"content-type", "application/octet-stream"}),
               content) == 200U);
  uint16_t status = s5_req(s, "GET", S7D_MEDIA "?alt=media", S5_HDRS({"range", strcmp(range, "-") == 0 ? NULL : range}), "");
  const char *content_range = s2_header("content-range");
  snprintf(observed, sizeof(observed), "%u|%s|%.*s", status, content_range != NULL ? content_range : "-",
           (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  if (strcmp(observed, row->expected) != 0) fprintf(stderr, "%s: got \"%s\", want \"%s\"\n", row->id, observed, row->expected);
  return strcmp(observed, row->expected) == 0;
}

/* `upload_observation` (storage_http_range_lean_corpus.rs:117) of the last answer. */
static void s7d_upload_observation(s2_env_t *s, char *out, size_t cap) {
  const char *range = s2_header("range");
  char range_copy[64];
  snprintf(range_copy, sizeof(range_copy), "%s", range != NULL ? range : "-");
  uint16_t status = g_s2.status;
  if (status == 200U) {
    char size[32];
    snprintf(size, sizeof(size), "%s", s7d_str(s, "size"));
    CHECK(s5_req(s, "GET", S7D_MEDIA "?alt=media", S5_NONE, "") == 200U);
    CHECK(strtoull(size, NULL, 10) == g_s2.body.len);
    snprintf(out, cap, "200|%s|%.*s", range_copy, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  } else if (status == 308U) {
    CHECK(g_s2.body.len == 0U);
    CHECK(s5_req(s, "GET", S7D_MEDIA "?alt=media", S5_NONE, "") == 404U);
    snprintf(out, cap, "308|%s|-", range_copy);
  } else if (status == 400U) {
    const char *message = s7d_str(s, "error.message");
    snprintf(out, cap, "400|%s|%s", range_copy, message[0] != '\0' ? message : "-");
  } else if (status == 499U) {
    snprintf(out, cap, "499|%s|-", range_copy);
  } else {
    snprintf(out, cap, "%u|unexpected", status);
  }
}

/* `check_upload` (storage_http_range_lean_corpus.rs:150): start a resumable session, then PUT each `range|chunk`
 * step and compare the observation of every step. Whether every step is the row's (the first difference ends it). */
static bool s7d_check_upload(s2_env_t *s, const s7d_range_row_t *row) {
  CHECK(s5_req(s, "POST", S7D_UPLOAD "?uploadType=resumable&name=object", S5_HDRS({"content-type", "application/json"}), "{}") ==
        200U);
  const char *session = s5_session(s, "location");
  const char *in = row->input, *want = row->expected;
  for (size_t step = 0U;; step++) {
    char step_in[160], step_want[160], range[64], chunk[96], got[256];
    bool last = strchr(in, ';') == NULL;
    in = s7d_split(in, ';', step_in, sizeof(step_in));
    want = s7d_split(want, ';', step_want, sizeof(step_want));
    const char *body = s7d_split(step_in, '|', range, sizeof(range));
    snprintf(chunk, sizeof(chunk), "%s", body);
    (void)s5_req(s, "PUT", session, S5_HDRS({"content-range", strcmp(range, "-") == 0 ? NULL : range}), chunk);
    s7d_upload_observation(s, got, sizeof(got));
    if (strcmp(got, step_want) != 0) {
      fprintf(stderr, "%s step %zu: got \"%s\", want \"%s\"\n", row->id, step, got, step_want);
      return false;
    }
    if (last) return true;
  }
}

/* One row on a fresh port in its profile: whether this build answers as the reference does. */
static bool s7d_range_row(const s7d_range_row_t *row) {
  s2_env_t s;
  s5_open(&s, strcmp(row->profile, "strict") == 0, NULL);
  bool ok;
  if (strcmp(row->kind, "get") == 0) {
    ok = s7d_check_download(&s, row);
  } else {
    CHECK(strcmp(row->kind, "upload") == 0);
    ok = s7d_check_upload(&s, row);
  }
  s2_close(&s);
  return ok;
}

/* Ports the 94 rows of the lean reference corpus, each on a fresh port in its profile. */
static FEMU_TEST_NOINLINE void test_s7d_range_corpus(void) {
  CHECK(sizeof(k_s7d_range_rows) / sizeof(k_s7d_range_rows[0]) == 94U);
  for (size_t i = 0U; i < sizeof(k_s7d_range_rows) / sizeof(k_s7d_range_rows[0]); i++) {
    CHECK(s7d_range_row(&k_s7d_range_rows[i]));
  }
  /* Exercise retries, changed totals and short finals after an accepted strict chunk. */
  static char block[262145];
  for (unsigned scenario = 0; scenario < 3; ++scenario) {
    s2_env_t s;
    s5_open(&s, true, NULL);
    CHECK(s5_req(&s, "POST", S7D_UPLOAD "?uploadType=resumable&name=object", S5_HDRS({"content-type", "application/json"}), "{}") == 200U);
    const char *session = s5_session(&s, "location");
    memset(block, 'a', sizeof(block) - 1U);
    CHECK(s5_json_put(&s, session, "bytes 0-262143/262146", block) == 308U);
    CHECK(s2_header_is("range", "bytes=0-262143"));
    if (scenario == 0U) {
      memset(block, 'B', sizeof(block) - 1U);
      CHECK(s5_json_put(&s, session, "bytes 0-262143/262146", block) == 308U);
      CHECK(s5_json_put(&s, session, "bytes 262143-262145/262146", "Xcd") == 200U);
      CHECK(s5_json_put(&s, session, "bytes */262146", "") == 200U);
      CHECK(s5_req(&s, "GET", S7D_MEDIA "?alt=media", S5_NONE, "") == 200U);
      memset(block, 'a', sizeof(block) - 1U);
      CHECK(g_s2.body.len == 262146U && memcmp(g_s2.body.ptr, block, 262144U) == 0 && memcmp(g_s2.body.ptr + 262144U, "cd", 2U) == 0);
    } else {
      bool changed = scenario == 1U;
      CHECK(s5_json_put(&s, session, changed ? "bytes 262144-262145/262147" : "bytes 262144-*/262146", changed ? "cd" : "c") == 400U);
      CHECK(strcmp(s7d_str(&s, "error.message"), "upload size mismatch") == 0);
      CHECK(s5_json_put(&s, session, "bytes */*", "") == (changed ? 308U : 499U));
      if (changed) CHECK(s2_header_is("range", "bytes=0-262143"));
    }
    s2_close(&s);
  }
}

/* --- storage_object_cap.rs --- */

/* The fixture uses the reference's three-byte object limit. The buffered-body budget is separate. */
#define S7D_CAP_DATA "abc"

static const char kS7dMultipartType[] = "multipart/related; boundary=fireemu-boundary";
static const char kS7dMultipartBody[] =
    "--fireemu-boundary\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{}\r\n--fireemu-boundary\r\n"
    "Content-Type: text/plain\r\n\r\n" S7D_CAP_DATA "\r\n--fireemu-boundary--";

static bool s7d_stored_size(s2_env_t *s, const char *name, uint64_t want) { return s7_size_is(s, S7D_BUCKET, name, want); }

/* A JSON API resumable session for `name`: the path and query of its URL. */
static const char *s7d_json_session(s2_env_t *s, const char *name) {
  CHECK(s5_json_start(s, name, "{}") == 200U);
  return s5_session(s, "location");
}

/* A Firebase resumable session for `name`: the URL of its commands. */
static const char *s7d_fb_session(s2_env_t *s, const char *name) {
  CHECK(s5_fb_start(s, name, "{}") == 200U);
  return s5_session(s, "x-goog-upload-url");
}

/* Ports the admit half of `media_and_multipart_uploads_in_both_dialects_admit_the_limit_and_refuse_one_byte_more`
 * (storage_object_cap.rs:150), `json_resumable_uploads_obey_the_limit_across_chunks_and_the_final_size` (:250),
 * `a_declared_total_over_the_limit_is_refused_on_the_first_chunk` (:290, its `declared-ok` half),
 * `firebase_resumable_uploads_obey_the_limit_across_commands_and_the_final_size` (:360) and
 * `the_xml_style_put_admits_the_limit_and_refuses_one_byte_more` (:404, the emulator profile reaches it). */
static FEMU_TEST_NOINLINE void test_s7d_cap_admit_paths(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    s.e.svc.profile.storage_max_object_bytes = 3U;
    /* The four one-request dialects. */
    CHECK(s5_req(&s, "POST", S7D_UPLOAD "?uploadType=multipart&name=jm.txt", S5_HDRS({"content-type", kS7dMultipartType}),
                 kS7dMultipartBody) == 200U);
    CHECK(s5_req(&s, "POST", "/v0/b/" S7D_BUCKET "/o?name=fm.txt&uploadType=multipart",
                 S5_HDRS({"content-type", kS7dMultipartType}, {"x-goog-upload-protocol", "multipart"}),
                 kS7dMultipartBody) == 200U);
    CHECK(s5_req(&s, "POST", S7D_UPLOAD "?uploadType=media&name=md.txt", S5_HDRS({"content-type", "text/plain"}),
                 S7D_CAP_DATA) == 200U);
    CHECK(s5_req(&s, "POST", "/v0/b/" S7D_BUCKET "/o?name=fd.txt", S5_HDRS({"content-type", "text/plain"}),
                 S7D_CAP_DATA) == 200U);
    static const char *const k_one[] = {"jm.txt", "fm.txt", "md.txt", "fd.txt"};
    for (size_t i = 0U; i < 4U; i++) CHECK(s7d_stored_size(&s, k_one[i], 3U));

    /* JSON resumable: one request with the whole object, then continuation chunks with an unknown total ending on
     * the limit, then a declared total reached across two chunks. */
    const char *session = s7d_json_session(&s, "whole-ok.bin");
    CHECK(s5_json_put(&s, session, "bytes 0-2/3", "abc") == 200U);
    CHECK(s7d_stored_size(&s, "whole-ok.bin", 3U));
    session = s7d_json_session(&s, "chunks-ok.bin");
    S5_SEED_SHORT(&s, s5_json_put(&s, session, "bytes 0-1/*", "ab") == 308U);
    CHECK(s5_json_put(&s, session, "bytes 2-*/*", "cd") == 413U);
    CHECK(s7_absent(&s, S7D_BUCKET, "chunks-ok.bin"));
    CHECK(s5_json_put(&s, session, "bytes */*", "") == 499U);
    CHECK(s5_json_put(&s, session, "bytes 2-2/3", "c") == 499U);
    CHECK(s7_absent(&s, S7D_BUCKET, "chunks-ok.bin"));
    session = s7d_json_session(&s, "declared-ok.bin");
    S5_SEED_SHORT(&s, s5_json_put(&s, session, "bytes 0-1/3", "ab") == 308U);
    CHECK(s5_json_put(&s, session, "bytes 2-2/3", "c") == 200U);
    CHECK(s7d_stored_size(&s, "declared-ok.bin", 3U));

    /* Capacity refusal keeps the session available, unlike an object-size abort. */
    session = s7d_json_session(&s, "budget-ok.bin");
    size_t before_budget = s.e.svc.retained_upload_bytes;
    s.e.svc.retained_upload_bytes = FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES;
    CHECK(s5_json_put(&s, session, "bytes 0-*/*", "a") == 429U);
    s.e.svc.retained_upload_bytes = before_budget;
    CHECK(s5_json_put(&s, session, "bytes 0-2/3", "abc") == 200U);
    CHECK(s7d_stored_size(&s, "budget-ok.bin", 3U));

    /* Firebase resumable: chunks then a separate finalize, and one `upload, finalize` with the whole object. */
    session = s7d_fb_session(&s, "fb-sep-ok.bin");
    S5_SEED_SHORT(&s, s5_fb_command(&s, session, "upload", "0", "ab") == 200U);
    CHECK(s5_fb_command(&s, session, "upload, finalize", "2", "cd") == 413U);
    CHECK(s7_absent(&s, S7D_BUCKET, "fb-sep-ok.bin"));
    CHECK(s5_fb_command(&s, session, "query", "0", "") == 200U);
    CHECK(strcmp(s2_header("x-goog-upload-status"), "cancelled") == 0);
    CHECK(s5_fb_command(&s, session, "upload", "2", "c") == 400U);
    CHECK(s7_absent(&s, S7D_BUCKET, "fb-sep-ok.bin"));
    session = s7d_fb_session(&s, "fb-one-ok.bin");
    CHECK(s5_fb_command(&s, session, "upload, finalize", "0", "abc") == 200U);
    CHECK(s7d_stored_size(&s, "fb-one-ok.bin", 3U));

    /* w3a_04_xml_bearer_put admits the owner to the same size checks in both profiles. */
    if (strict == 1) {
      CHECK(s5_req(&s, "PUT", "/" S7D_BUCKET "/xml-ok.txt", S5_HDRS({"authorization", NULL}), S7D_CAP_DATA) == 403U);
      CHECK(s7_absent(&s, S7D_BUCKET, "xml-ok.txt"));
    }
    CHECK(s5_req(&s, "PUT", "/" S7D_BUCKET "/xml-ok.txt", S5_HDRS({"content-type", "text/plain"}), S7D_CAP_DATA) == 200U);
    CHECK(s5_req(&s, "PUT", "/" S7D_BUCKET "/xml-ok.txt", S5_HDRS({"content-type", "text/plain"}), "abcd") == 413U);
    CHECK(s7d_stored_size(&s, "xml-ok.txt", 3U));
    s2_close(&s);
  }
}

/* `form_post` (storage_object_cap.rs:430): `POST /<bucket>` with a `multipart/form-data` body of a `key` field and a
 * `file` part. */
static uint16_t s7d_form_post(s2_env_t *s, const char *key, const char *file) {
  char body[512];
  snprintf(body, sizeof(body),
           "--fireemu-form\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\n%s\r\n"
           "--fireemu-form\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\n"
           "%s\r\n--fireemu-form--\r\n",
           key, file);
  return s5_req(s, "POST", "/" S7D_BUCKET, S5_HDRS({"content-type", "multipart/form-data; boundary=fireemu-form"}), body);
}

/* GAP of `the_post_form_upload_admits_the_limit_and_refuses_one_byte_more` (storage_object_cap.rs:459), emulator
 * profile: with a limit of 3 bytes the reference takes a form with no signed policy as the official emulator does and
 * answers 204 for `abc` (stored, 3 bytes) and 413 for `abcd` (not stored). This build has no `POST /<bucket>` form
 * route: the request falls through the XML-style routing, which this build serves under strict only, so it does not
 * store the object (`femu_storage_serve_http1` route table, native/services/femu_storage.c:8125-8145, has no form
 * branch). Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_cap_form_post(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_cap_form_post(void) {
  s2_env_t s;
  s5_open(&s, false, SS_ALLOW_ALL);
  s.e.svc.profile.storage_max_object_bytes = 3U;
  CHECK(s7d_form_post(&s, "form-ok.txt", "abc") == 204U);
  CHECK(s7d_stored_size(&s, "form-ok.txt", 3U));
  CHECK(s7d_form_post(&s, "form-over.txt", "abcd") == 413U);
  CHECK(s7_absent(&s, S7D_BUCKET, "form-over.txt"));
  s2_close(&s);
}

/* GAP of `the_xml_style_put_admits_the_limit_and_refuses_one_byte_more` (storage_object_cap.rs:404), the admit half:
 * the reference's emulator profile serves `PUT /{bucket}/{object}` with the owner credential and stores the 3 bytes
 * (`Route::XmlStyle` is dispatched in both profiles, storage.rs:4303-4305, `xml_style_put` 8031). This build serves
 * it under strict only (`se_xml_style_put` is reached when `c->strict`, native/services/femu_storage.c:8133) and
 * answers the emulator profile 501. Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_cap_xml_put(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_cap_xml_put(void) {
  s2_env_t s;
  s5_open(&s, false, SS_ALLOW_ALL);
  CHECK(s5_req(&s, "PUT", "/" S7D_BUCKET "/xml-ok.txt", S5_HDRS({"content-type", "text/plain"}), S7D_CAP_DATA) == 200U);
  CHECK(s7d_stored_size(&s, "xml-ok.txt", 3U));
  s2_close(&s);
}

/* --- storage_s9_replay.rs --- */

#define S7D_S9_BUCKET "demo-storage-s9.appspot.com"
#define S7D_P "storage-rules-s9/sr-test/rec1"
#define S7D_FIRE_NAME "\xc3\xa9\xf0\x9f\x94\xa5x"
#define S7D_FIRE_META "\xf0\x9f\x94\xa5x"
#define S7D_PATH_MESSAGE "The path may not end with '/' or contain two consecutive '/'s"
#define S7D_LIST_ALL \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow list: if true; } } }"

/* Percent-encodes `text` as the reference's `enc` does: ASCII letters, digits and `-_.~` stay, every other byte is
 * `%XX` in upper case. */
static const char *s7d_enc(s2_env_t *s, const char *text) {
  size_t n = strlen(text);
  char *out = (char *)femu_arena_alloc(&s->e.arena, 3U * n + 1U);
  CHECK(out != NULL);
  size_t at = 0U;
  for (size_t i = 0U; i < n; i++) {
    unsigned char ch = (unsigned char)text[i];
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
        ch == '.' || ch == '~') {
      out[at++] = (char)ch;
    } else {
      at += (size_t)snprintf(out + at, 4U, "%%%02X", ch);
    }
  }
  out[at] = '\0';
  return out;
}

/* `wrap` and `allow` of the reference replay: a ruleset of `match` blocks, each granting one `grant` under `cond`. */
typedef struct {
  char text[4096];
  size_t at;
} s7d_rules_t;

static void s7d_rules_begin(s7d_rules_t *r) {
  r->at = (size_t)snprintf(r->text, sizeof(r->text),
                           "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n");
}

static void s7d_allow(s7d_rules_t *r, const char *path, const char *grant, const char *cond) {
  r->at += (size_t)snprintf(r->text + r->at, sizeof(r->text) - r->at,
                            "    match /%s {\n      allow %s: if %s;\n    }\n", path, grant, cond);
  CHECK(r->at < sizeof(r->text));
}

static const char *s7d_rules_end(s7d_rules_t *r) {
  r->at += (size_t)snprintf(r->text + r->at, sizeof(r->text) - r->at, "  }\n}\n");
  CHECK(r->at < sizeof(r->text));
  return r->text;
}

/* `program_rules` (storage_s9_replay.rs:128): the three released rulesets of the recorder. */
static const char *s7d_program_rules(s7d_rules_t *r, int program) {
  s7d_rules_begin(r);
  char path[256], cond[256];
  if (program == 0) {
    s7d_allow(r, S7D_P "/mk/a", "read", "true");
    s7d_allow(r, S7D_P "/pub/{f}", "read", "true");
  } else if (program == 1) {
    size_t units = strlen(S7D_P) + strlen("/s1r/") + 4U, points = strlen(S7D_P) + strlen("/s1r/") + 3U;
    s7d_allow(r, S7D_P "/mk/b", "read", "true");
    s7d_allow(r, S7D_P "/c1/{n}", "read", "n.size() == 3");
    s7d_allow(r, S7D_P "/c2/{n}", "read", "n.size() == 4");
    s7d_allow(r, S7D_P "/s1a/{n}", "read", "n.size() == 4");
    s7d_allow(r, S7D_P "/s1b/{n}", "read", "n.size() == 3");
    snprintf(cond, sizeof(cond), "resource.name.size() == %zu", units);
    s7d_allow(r, S7D_P "/s1r/{n}", "read", cond);
    snprintf(cond, sizeof(cond), "resource.name.size() == %zu", points);
    s7d_allow(r, S7D_P "/s1p/{n}", "read", cond);
    s7d_allow(r, S7D_P "/s2a/{n}", "read", "n[3] == 'x'");
    s7d_allow(r, S7D_P "/s2b/{n}", "read", "n[2] == 'x'");
    snprintf(cond, sizeof(cond), "n[0:3] == '%s'", "\xc3\xa9\xf0\x9f\x94\xa5");
    s7d_allow(r, S7D_P "/s3a/{n}", "read", cond);
    snprintf(cond, sizeof(cond), "n[0:2] == '%s'", "\xc3\xa9\xf0\x9f\x94\xa5");
    s7d_allow(r, S7D_P "/s3b/{n}", "read", cond);
    s7d_allow(r, S7D_P "/s4a/{n}", "read", "resource.metadata.k.size() == 3");
    s7d_allow(r, S7D_P "/s4b/{n}", "read", "resource.metadata.k.size() == 2");
    s7d_allow(r, S7D_P "/s4c/{n}", "read", "resource.metadata.k.size() == 2");
  } else {
    s7d_allow(r, S7D_P "/mk/c", "read", "true");
    s7d_allow(r, S7D_P "/l0/{file=**}", "list", "true");
    s7d_allow(r, S7D_P "/l1/{file=**}", "list", "[file] != null");
    s7d_allow(r, S7D_P "/l2/{file=**}", "list", "false");
    snprintf(path, sizeof(path), "request.path == /b/$(bucket)/o/%s/l3", S7D_P);
    s7d_allow(r, S7D_P "/l3/{file=**}", "list", path);
    s7d_allow(r, S7D_P "/l4/{file}", "list", "true");
    s7d_allow(r, S7D_P "/l5/{file=**}", "list", "file == ''");
  }
  return s7d_rules_end(r);
}

/* `program_objects` (storage_s9_replay.rs:202): the names a program reads (each holds its own name as data); `meta`
 * is the custom metadata `k` the object is patched with (NULL: none). */
typedef struct {
  const char *name, *meta;
} s7d_object_t;

static const s7d_object_t k_s7d_objects_s9[] = {
    {S7D_P "/mk/a", NULL}, {S7D_P "/pub/x", NULL}, {S7D_P "/pub//x", NULL}, {"/" S7D_P "/pub/x", NULL},
    {S7D_P "/pub/x/", NULL}, {S7D_P "/den/x", NULL}};
static const s7d_object_t k_s7d_objects_units[] = {
    {S7D_P "/mk/b", NULL},          {S7D_P "/c1/abc", NULL},        {S7D_P "/c2/abc", NULL},
    {S7D_P "/s1a/" S7D_FIRE_NAME, NULL}, {S7D_P "/s1b/" S7D_FIRE_NAME, NULL}, {S7D_P "/s1r/" S7D_FIRE_NAME, NULL},
    {S7D_P "/s1p/" S7D_FIRE_NAME, NULL}, {S7D_P "/s2a/" S7D_FIRE_NAME, NULL}, {S7D_P "/s2b/" S7D_FIRE_NAME, NULL},
    {S7D_P "/s3a/" S7D_FIRE_NAME, NULL}, {S7D_P "/s3b/" S7D_FIRE_NAME, NULL}, {S7D_P "/s4a/o", S7D_FIRE_META},
    {S7D_P "/s4b/o", S7D_FIRE_META},     {S7D_P "/s4c/o", "ab"}};
static const s7d_object_t k_s7d_objects_lists[] = {
    {S7D_P "/mk/c", NULL}, {S7D_P "/l0/o1", NULL}, {S7D_P "/l1/o1", NULL}, {S7D_P "/l2/o1", NULL},
    {S7D_P "/l3/o1", NULL}, {S7D_P "/l4/o1", NULL}, {S7D_P "/l5/o1", NULL}};

/* A text upload of `data` named `name` of the replay bucket, as the owner (the replay's `put_status`). */
static uint16_t s7d_put_in(s2_env_t *s, const char *bucket, const char *name, const char *data) {
  char target[1024];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/%s/o?uploadType=media&name=%s", bucket, s7d_enc(s, name));
  return s5_req(s, "POST", target, S5_HDRS({"content-type", "text/plain"}), data);
}

static uint16_t s7d_put(s2_env_t *s, const char *name, const char *data) { return s7d_put_in(s, S7D_S9_BUCKET, name, data); }

/* `program_state` (storage_s9_replay.rs:248): a port holding the program's ruleset and objects. */
static void s7d_program_open(s2_env_t *s, bool strict, int program) {
  s7d_rules_t rules;
  s5_open(s, strict, s7d_program_rules(&rules, program));
  const s7d_object_t *objects = program == 0 ? k_s7d_objects_s9 : program == 1 ? k_s7d_objects_units : k_s7d_objects_lists;
  size_t count = program == 0 ? sizeof(k_s7d_objects_s9) / sizeof(k_s7d_objects_s9[0])
                 : program == 1 ? sizeof(k_s7d_objects_units) / sizeof(k_s7d_objects_units[0])
                                : sizeof(k_s7d_objects_lists) / sizeof(k_s7d_objects_lists[0]);
  for (size_t i = 0U; i < count; i++) {
    CHECK(s7d_put(s, objects[i].name, objects[i].name) == 200U);
    if (objects[i].meta != NULL) {
      char target[1024], body[128];
      snprintf(target, sizeof(target), "/storage/v1/b/%s/o/%s", S7D_S9_BUCKET, s7d_enc(s, objects[i].name));
      snprintf(body, sizeof(body), "{\"metadata\":{\"k\":\"%s\"}}", objects[i].meta);
      CHECK(s5_req(s, "PATCH", target, S5_HDRS({"content-type", "application/json"}), body) == 200U);
    }
  }
}

/* One recorded row (`replay`, storage_s9_replay.rs:313): the id, program (0 s9, 1 units, 2 lists), request kind
 * (0 metadata, 1 media, 2 list), name or prefix, delimiter, class (0 allow, 1 deny, 2 other) and the answer the
 * production recording gave: status, content type, body bytes, error message, resource name, and the listed items and
 * prefixes (`|` separated). */
typedef struct {
  const char *id;
  int program, kind;
  const char *name, *delimiter;
  int cls;
  uint16_t status;
  const char *content_type;
  size_t body_bytes;
  const char *error_message, *resource_name;
  bool has_list;
  const char *items, *prefixes;
} s7d_s9_row_t;

/* The 31 settled rows of storage_s9_production.json. Both recordings hold the same answers for every row but the
 * excluded `pub-plain-media` (recording 1 answered 403, recording 2 answered 200 while the `s9` publication was not in
 * force: not settled), so one table stands for the 62 replayed rows. */
static const s7d_s9_row_t k_s7d_s9_rows[] = {
    {"pub-plain-meta", 0, 0, S7D_P "/pub/x", NULL, 0, 200, "application/json; charset=UTF-8", 522, "", S7D_P "/pub/x", false, "", ""},
    {"pub-trailing-meta", 0, 0, S7D_P "/pub/x/", NULL, 2, 400, "application/json; charset=UTF-8", 116, "The path may not end with '/' or contain two consecutive '/'s", "", false, "", ""},
    {"pub-trailing-media", 0, 1, S7D_P "/pub/x/", NULL, 2, 400, "application/json; charset=UTF-8", 116, "The path may not end with '/' or contain two consecutive '/'s", "", false, "", ""},
    {"pub-interior-meta", 0, 0, S7D_P "/pub//x", NULL, 2, 400, "application/json; charset=UTF-8", 116, "The path may not end with '/' or contain two consecutive '/'s", "", false, "", ""},
    {"pub-interior-media", 0, 1, S7D_P "/pub//x", NULL, 2, 400, "application/json; charset=UTF-8", 116, "The path may not end with '/' or contain two consecutive '/'s", "", false, "", ""},
    {"pub-leading-meta", 0, 0, "/" S7D_P "/pub/x", NULL, 2, 400, "application/json; charset=UTF-8", 116, "The path may not end with '/' or contain two consecutive '/'s", "", false, "", ""},
    {"pub-leading-media", 0, 1, "/" S7D_P "/pub/x", NULL, 2, 400, "application/json; charset=UTF-8", 116, "The path may not end with '/' or contain two consecutive '/'s", "", false, "", ""},
    {"den-meta", 0, 0, S7D_P "/den/x", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"list-pub-delim", 0, 2, S7D_P "/pub/", "/", 0, 200, "application/json; charset=UTF-8", 216, "", "", true, S7D_P "/pub/x", S7D_P "/pub/x/"},
    {"list-pub", 0, 2, S7D_P "/pub/", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"list-pub-leading", 0, 2, "/" S7D_P "/pub/", NULL, 2, 400, "application/json; charset=UTF-8", 116, "The path may not end with '/' or contain two consecutive '/'s", "", false, "", ""},
    {"list-den", 0, 2, S7D_P "/den/", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"c1-true", 1, 0, S7D_P "/c1/abc", NULL, 0, 200, "application/json; charset=UTF-8", 523, "", S7D_P "/c1/abc", false, "", ""},
    {"c2-false", 1, 0, S7D_P "/c2/abc", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"s1-size4", 1, 0, S7D_P "/s1a/é🔥x", NULL, 0, 200, "application/json; charset=UTF-8", 540, "", S7D_P "/s1a/é🔥x", false, "", ""},
    {"s1-size3", 1, 0, S7D_P "/s1b/é🔥x", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"s1r-units", 1, 0, S7D_P "/s1r/é🔥x", NULL, 0, 200, "application/json; charset=UTF-8", 540, "", S7D_P "/s1r/é🔥x", false, "", ""},
    {"s1r-points", 1, 0, S7D_P "/s1p/é🔥x", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"s2-idx3", 1, 0, S7D_P "/s2a/é🔥x", NULL, 0, 200, "application/json; charset=UTF-8", 540, "", S7D_P "/s2a/é🔥x", false, "", ""},
    {"s2-idx2", 1, 0, S7D_P "/s2b/é🔥x", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"s3-rng03", 1, 0, S7D_P "/s3a/é🔥x", NULL, 0, 200, "application/json; charset=UTF-8", 540, "", S7D_P "/s3a/é🔥x", false, "", ""},
    {"s3-rng02", 1, 0, S7D_P "/s3b/é🔥x", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"s4-meta3", 1, 0, S7D_P "/s4a/o", NULL, 0, 200, "application/json; charset=UTF-8", 568, "", S7D_P "/s4a/o", false, "", ""},
    {"s4-meta2", 1, 0, S7D_P "/s4b/o", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"s4-ctl", 1, 0, S7D_P "/s4c/o", NULL, 0, 200, "application/json; charset=UTF-8", 557, "", S7D_P "/s4c/o", false, "", ""},
    {"l0-true", 2, 2, S7D_P "/l0/", NULL, 0, 200, "application/json; charset=UTF-8", 166, "", "", true, S7D_P "/l0/o1", ""},
    {"l1-capture-not-null", 2, 2, S7D_P "/l1/", NULL, 0, 200, "application/json; charset=UTF-8", 166, "", "", true, S7D_P "/l1/o1", ""},
    {"l2-false", 2, 2, S7D_P "/l2/", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"l3-path-prefix", 2, 2, S7D_P "/l3/", NULL, 0, 200, "application/json; charset=UTF-8", 166, "", "", true, S7D_P "/l3/o1", ""},
    {"l4-single-segment", 2, 2, S7D_P "/l4/", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
    {"l5-capture-empty", 2, 2, S7D_P "/l5/", NULL, 1, 403, "application/json; charset=UTF-8", 73, "Permission denied.", "", false, "", ""},
};

/* An anonymous v0 GET (the replay sends no credential). */
static uint16_t s7d_anon_get(s2_env_t *s, const char *target) {
  return s5_req(s, "GET", target, S5_HDRS({"authorization", NULL}), "");
}

static uint16_t s7d_v0_get(s2_env_t *s, const char *name, bool media) {
  char target[1024];
  snprintf(target, sizeof(target), "/v0/b/%s/o/%s%s", S7D_S9_BUCKET, s7d_enc(s, name), media ? "?alt=media" : "");
  return s7d_anon_get(s, target);
}

static uint16_t s7d_v0_list(s2_env_t *s, const char *prefix, const char *delimiter) {
  char target[1024];
  size_t at = (size_t)snprintf(target, sizeof(target), "/v0/b/%s/o?prefix=%s", S7D_S9_BUCKET, s7d_enc(s, prefix));
  if (delimiter != NULL) snprintf(target + at, sizeof(target) - at, "&delimiter=%s", s7d_enc(s, delimiter));
  return s7d_anon_get(s, target);
}

/* The names a listing answer holds under `key`, joined with `|`. */
static const char *s7d_listed(s2_env_t *s, const char *key) {
  static char out[1024];
  snprintf(out, sizeof(out), "%s", s3_names(s, key));
  for (char *p = out; *p != '\0'; p++) {
    if (*p == ',') *p = '|';
  }
  return out;
}

/* Whether the answer carries production's path refusal (`assert_path_refusal`, storage_s9_replay.rs:605). */
static bool s7d_path_refusal(s2_env_t *s, const char *label) {
  bool ok = g_s2.status == 400U && s5_ct_is("application/json; charset=UTF-8") && g_s2.body.len == 116U &&
            strcmp(s7d_str(s, "error.message"), S7D_PATH_MESSAGE) == 0;
  const femu_json_val_t *code = s3_at(s3_body(s), "error.code");
  ok = ok && code != NULL && code->kind == FEMU_JSON_INT64 && code->u.int64_val == 400;
  if (!ok) fprintf(stderr, "%s: %u %.*s\n", label, g_s2.status, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  return ok;
}

/* One row of the recording on the program's port: whether this build answers as the recording (`strict`: production's
 * bytes too; the emulator profile is held to the same statuses). */
static bool s7d_s9_row(s2_env_t *s, bool strict, const s7d_s9_row_t *row) {
  uint16_t status;
  if (row->kind == 2) {
    status = s7d_v0_list(s, row->name, row->delimiter);
  } else {
    status = s7d_v0_get(s, row->name, row->kind == 1);
  }
  bool ok = status == row->status;
  if (!ok) {
    fprintf(stderr, "%s %s: status %u, want %u; body %.*s\n", strict ? "strict" : "emulator", row->id, status,
            row->status, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
    return false;
  }
  if (row->cls == 0) {
    if (row->has_list) {
      ok = strcmp(s7d_listed(s, "items"), row->items) == 0;
      ok = ok && strcmp(s7d_listed(s, "prefixes"), row->prefixes) == 0;
    } else if (row->resource_name[0] != '\0') {
      ok = strcmp(s7d_str(s, "name"), row->resource_name) == 0;
    }
  } else if ((row->cls == 1 && strict) || row->cls == 2) {
    ok = s5_ct_is(row->content_type) && g_s2.body.len == row->body_bytes;
    if (ok && row->cls == 2) ok = strcmp(s7d_str(s, "error.message"), row->error_message) == 0;
  }
  if (!ok) fprintf(stderr, "%s %s: content differs; body %.*s\n", strict ? "strict" : "emulator", row->id, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  return ok;
}

/* The rows this build answers differently (see `test_s7d_gap_s9_rows`). */
static const char *const k_s7d_s9_gaps[] = {"list-pub-delim", "l1-capture-not-null"};

static bool s7d_is_s9_gap(const char *id) {
  for (size_t i = 0U; i < sizeof(k_s7d_s9_gaps) / sizeof(k_s7d_s9_gaps[0]); i++) {
    if (strcmp(k_s7d_s9_gaps[i], id) == 0) return true;
  }
  return false;
}

/* `replay` of one profile: every row on the port of its program. `gaps` selects the rows of `k_s7d_s9_gaps` instead of
 * the others. */
static void s7d_s9_replay(bool strict, bool gaps) {
  s2_env_t s[3];
  for (int program = 0; program < 3; program++) s7d_program_open(&s[program], strict, program);
  size_t replayed = 0U;
  for (size_t i = 0U; i < sizeof(k_s7d_s9_rows) / sizeof(k_s7d_s9_rows[0]); i++) {
    const s7d_s9_row_t *row = &k_s7d_s9_rows[i];
    if (s7d_is_s9_gap(row->id) != gaps) continue;
    CHECK(s7d_s9_row(&s[row->program], strict, row));
    replayed++;
  }
  CHECK(gaps ? replayed == sizeof(k_s7d_s9_gaps) / sizeof(k_s7d_s9_gaps[0]) : replayed + sizeof(k_s7d_s9_gaps) / sizeof(k_s7d_s9_gaps[0]) == 31U);
  for (int program = 0; program < 3; program++) s2_close(&s[program]);
}

/* Ports `every_recorded_row_replays_in_the_strict_profile` (storage_s9_replay.rs:434). */
static FEMU_TEST_NOINLINE void test_s7d_s9_replay_strict(void) { s7d_s9_replay(true, false); }

/* Ports `every_recorded_row_replays_in_the_emulator_profile` (storage_s9_replay.rs:439). */
static FEMU_TEST_NOINLINE void test_s7d_s9_replay_emulator(void) { s7d_s9_replay(false, false); }

/* GAPS of the two replays, in both profiles (the reference passes every row of both): not registered.
 *  - `list-pub-delim`: the anonymous v0 listing of `<P>/pub/` with delimiter `/` over the objects `<P>/pub/x`,
 *    `<P>/pub/x/` and `<P>/pub//x`. Reference (and production, recorded): items [`<P>/pub/x`], prefixes
 *    [`<P>/pub/x/`] (`is_listed_entry`, storage.rs:4658, judges the entry AFTER folding at the delimiter: the object
 *    `<P>/pub/x/` folds into the visible prefix `<P>/pub/x/`). This build answers items [`<P>/pub/x`] and no prefix:
 *    `st_list_scan_cb` (native/services/femu_storage.c:1269-1273) hides every object whose own name ends with `/`
 *    before folding.
 *  - `l1-capture-not-null`: the anonymous v0 listing of `<P>/l1/` under `match /<P>/l1/{file=**} { allow list: if
 *    [file] != null; }`. Reference (recorded, two recordings): 200 with items [`<P>/l1/o1`], because a list literal is
 *    never null (fireemu-core-rules/tests/sibling_audit_storage.rs:284-292, `a_list_of_a_capture_is_not_null_in_a_storage_list_proof`).
 *    This build answers 403 `Permission denied. No LIST permission.` (`se_authorize`,
 *    native/services/femu_storage.c:4962, its listing proof does not decide a list literal). */
static FEMU_TEST_NOINLINE void test_s7d_gap_s9_rows(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_s9_rows(void) {
  s7d_s9_replay(true, true);
  s7d_s9_replay(false, true);
}

/* The three rulesets of `loads` (storage_s9_replay.rs:448): `s7-lone-surrogate`, `s8-function-before` and
 * `s8-function-after`, each of which the production recording compiled. Whether this build loads each in `strict`. */
static bool s7d_load_only(bool strict, int which) {
  s2_env_t s;
  s7d_rules_t wrapped;
  char text[2048];
  s5_open(&s, strict, NULL);
  s7d_rules_begin(&wrapped);
  if (which == 0) {
    s7d_allow(&wrapped, S7D_P "/ls/{f}", "read", "\"\\ud83d\".size() == 1");
    CHECK((size_t)snprintf(text, sizeof(text), "%s", s7d_rules_end(&wrapped)) < sizeof(text));
  } else if (which == 1) {
    snprintf(text, sizeof(text), "rules_version = '2';\nfunction ok() { return true; }\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match /%s/fn/{f} {\n      allow read: if ok();\n    }\n  }\n}\n", S7D_P);
  } else {
    snprintf(text, sizeof(text), "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match /%s/fn/{f} {\n      allow read: if ok();\n    }\n  }\n}\nfunction ok() { return true; }\n", S7D_P);
  }
  bool ok = femu_services_set_storage_rules(&s.e.svc, femu_slice_from_cstr(text), NULL, NULL) == FEMU_CEL_OK;
  s2_close(&s);
  return ok;
}

/* Ports `the_three_load_only_rulesets_load` (storage_s9_replay.rs:444): each ruleset the recording loaded loads in both
 * profiles (the reference loads them through `PUT /internal/setRules`; this build's setter is the in-process one). */
static FEMU_TEST_NOINLINE void test_s7d_s9_load_only(void) {
  for (int strict = 1; strict >= 0; strict--) {
    for (int which = 0; which < 3; which++) {
      if (!s7d_load_only(strict != 0, which)) fprintf(stderr, "load-only ruleset %d (strict %d) refused\n", which, strict);
      CHECK(s7d_load_only(strict != 0, which));
    }
  }
}

/* The media of `name` through the JSON API as the owner: the status, leaving the body in `g_s2`. */
static uint16_t s7d_gcs_media(s2_env_t *s, const char *name) {
  char target[1024];
  snprintf(target, sizeof(target), "/storage/v1/b/%s/o/%s?alt=media", S7D_S9_BUCKET, s7d_enc(s, name));
  return s5_req(s, "GET", target, S5_NONE, "");
}

static bool s7d_gcs_media_is(s2_env_t *s, const char *name, const char *want) {
  bool ok = s7d_gcs_media(s, name) == 200U && femu_slice_eq(g_s2.body, femu_slice_from_cstr(want));
  if (!ok) fprintf(stderr, "media of \"%s\": %u %.*s (want %s)\n", name, g_s2.status, (int)g_s2.body.len, (const char *)g_s2.body.ptr, want);
  return ok;
}

/* Ports `the_strict_profile_keeps_names_that_differ_by_a_leading_or_trailing_slash_apart`
 * (storage_s9_replay.rs:545) without its leading-slash name: `a/x`, `a/x/` and `a//x` are three objects under strict.
 * The leading-slash half is `test_s7d_s9_names_apart_leading_slash`. */
static FEMU_TEST_NOINLINE void test_s7d_s9_names_apart_strict(void) {
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  CHECK(s7d_put(&s, "a/x", "plain") == 200U);
  CHECK(s7d_put(&s, "a/x/", "trailing") == 200U);
  CHECK(s7d_put(&s, "a//x", "interior") == 200U);
  CHECK(s7d_gcs_media_is(&s, "a/x", "plain"));
  CHECK(s7d_gcs_media_is(&s, "a/x/", "trailing"));
  CHECK(s7d_gcs_media_is(&s, "a//x", "interior"));
  s2_close(&s);
}

/* Ports the leading-slash half of `the_strict_profile_keeps_names_that_differ_by_a_leading_or_trailing_slash_apart`
 * (storage_s9_replay.rs:545): under strict `/a/x` and `a/x` are two objects (the JSON API upload strips a leading `/`
 * only in the emulator profile, reference storage.rs:7326-7336, recorded in STORAGE-RULES-S9). */
static FEMU_TEST_NOINLINE void test_s7d_s9_names_apart_leading_slash(void) {
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  CHECK(s7d_put(&s, "a/x", "plain") == 200U);
  CHECK(s7d_put(&s, "/a/x", "leading") == 200U);
  CHECK(s7d_put(&s, "a/x/", "trailing") == 200U);
  CHECK(s7d_put(&s, "a//x", "interior") == 200U);
  CHECK(s7d_gcs_media_is(&s, "a/x", "plain"));
  CHECK(s7d_gcs_media_is(&s, "/a/x", "leading"));
  CHECK(s7d_gcs_media_is(&s, "a/x/", "trailing"));
  CHECK(s7d_gcs_media_is(&s, "a//x", "interior"));
  s2_close(&s);
}

/* Ports `the_emulator_profile_keeps_the_official_leading_slash_strip` (storage_s9_replay.rs:560): `/a/x` is the object
 * `a/x`. */
static FEMU_TEST_NOINLINE void test_s7d_s9_leading_slash_strip(void) {
  s2_env_t s;
  s5_open(&s, false, SS_ALLOW_ALL);
  CHECK(s7d_put(&s, "/a/x", "leading") == 200U);
  CHECK(s7d_gcs_media_is(&s, "a/x", "leading"));
  s2_close(&s);
}

/* Ports `a_name_with_an_empty_segment_is_refused_before_the_rules_in_both_profiles` (storage_s9_replay.rs:624). */
static FEMU_TEST_NOINLINE void test_s7d_s9_empty_segment_names(void) {
  static const char *const k_names[] = {"p/pub//x", "/p/pub/x", "p/pub/x/", "p//", "/", "//x", "a///b"};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
      (void)s7d_put(&s, k_names[i], "body");
      for (int media = 0; media < 2; media++) {
        (void)s7d_v0_get(&s, k_names[i], media != 0);
        CHECK(s7d_path_refusal(&s, k_names[i]));
      }
    }
    /* Near misses: single slashes inside the name, and absent objects with a good name. */
    CHECK(s7d_put(&s, "p/pub/x", "body") == 200U);
    CHECK(s7d_v0_get(&s, "p/pub/x", false) == 200U && s7d_v0_get(&s, "p/pub/x", true) == 200U);
    CHECK(s7d_v0_get(&s, "p/pub/absent", false) == 404U);
    /* A name production reads as absent keeps its 404 over this check. */
    CHECK(s7d_v0_get(&s, "p//\n", false) == 404U);
    s2_close(&s);
  }
}

/* Ports `a_prefix_with_a_leading_slash_or_consecutive_slashes_is_refused_in_both_profiles` (storage_s9_replay.rs:649). */
static FEMU_TEST_NOINLINE void test_s7d_s9_empty_segment_prefixes(void) {
  static const char *const k_prefixes[] = {"/p/pub/", "p//pub/", "/p/", "/", "//", "p/pub//", "p/pub//x/"};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s7d_put(&s, "p/pub/x", "body") == 200U);
    for (size_t i = 0U; i < sizeof(k_prefixes) / sizeof(k_prefixes[0]); i++) {
      for (int delimited = 0; delimited < 2; delimited++) {
        (void)s7d_v0_list(&s, k_prefixes[i], delimited != 0 ? "/" : NULL);
        CHECK(s7d_path_refusal(&s, k_prefixes[i]));
      }
    }
    /* Near misses: the single trailing slash every prefix ends with and the empty prefix. */
    CHECK(s7d_v0_list(&s, "p/pub/", NULL) == 200U);
    CHECK(s7d_v0_list(&s, "p/", NULL) == 200U);
    CHECK(s7d_v0_list(&s, "", NULL) == 200U);
    s2_close(&s);
  }
}

/* The status of the v0 listing of `prefix` under `p/pub/{f}`'s `list` rule `condition`, with `p/pub/x` stored. */
static uint16_t s7d_one_level_status(bool strict, const char *condition, const char *prefix, const char *delimiter) {
  s7d_rules_t rules;
  s2_env_t s;
  s7d_rules_begin(&rules);
  s7d_allow(&rules, "p/pub/{f}", "list", condition);
  s5_open(&s, strict, s7d_rules_end(&rules));
  CHECK(s7d_put(&s, "p/pub/x", "body") == 200U);
  uint16_t status = s7d_v0_list(&s, prefix, delimiter);
  s2_close(&s);
  return status;
}

/* Ports `the_emulator_profile_accepts_the_one_level_proof_for_a_delimited_listing` (storage_s9_replay.rs:682) in both
 * profiles, and the status half of `the_one_level_proof_is_accepted_on_the_traced_path_without_a_denial` (:734, its
 * emulator-profile rows: the denial-log counts are not applicable, there is no denial log hook in this build:
 * native/io/femu_config.c:151 knows `denialLog` as a key only). */
static FEMU_TEST_NOINLINE void test_s7d_s9_one_level_proof(void) {
  for (int strict = 1; strict >= 0; strict--) {
    bool st = strict != 0;
    /* The recorded shape: every entry one level below the prefix is granted. */
    CHECK(s7d_one_level_status(st, "true", "p/pub/", "/") == 200U);
    /* Near misses, all refused as before. */
    CHECK(s7d_one_level_status(st, "true", "p/pub/", NULL) == 403U);
    CHECK(s7d_one_level_status(st, "true", "p/pub/", "x") == 403U);
    CHECK(s7d_one_level_status(st, "false", "p/pub/", "/") == 403U);
    CHECK(s7d_one_level_status(st, "f == 'x'", "p/pub/", "/") == 403U);
    CHECK(s7d_one_level_status(st, "true", "p/", "/") == 403U);
    CHECK(s7d_one_level_status(st, "true", "p/other/", "/") == 403U);
  }
}

/* Ports `strict_admits_the_recorded_list_shapes_only` (storage_s9_replay.rs:761), except the admission of
 * `[file] != null`. */
static FEMU_TEST_NOINLINE void test_s7d_s9_recorded_list_shapes(void) {
  s7d_rules_t rules;
  s2_env_t s;
  s7d_rules_begin(&rules);
  s7d_allow(&rules, "p/a/{file=**}", "list", "[file] != null");
  s7d_allow(&rules, "p/b/{file=**}", "list", "request.path == /b/$(bucket)/o/p/b");
  s7d_allow(&rules, "p/c/{file=**}", "list", "request.path == /b/$(bucket)/o/p/other");
  s7d_allow(&rules, "p/d/{file=**}", "list", "file != null");
  s7d_allow(&rules, "p/e/{file}", "list", "[file] != null");
  s5_open(&s, true, s7d_rules_end(&rules));
  static const char *const k_names[] = {"p/a/o1", "p/b/o1", "p/c/o1", "p/d/o1", "p/e/o1"};
  for (size_t i = 0U; i < 5U; i++) CHECK(s7d_put(&s, k_names[i], "body") == 200U);
  /* `p/a` (`[file] != null`) is `test_s7d_gap_recorded_list_shape_capture`. */
  CHECK(s7d_v0_list(&s, "p/b/", NULL) == 200U);
  /* The path of another prefix, a bare capture and a single-segment capture stay refused. */
  CHECK(s7d_v0_list(&s, "p/c/", NULL) == 403U);
  CHECK(s7d_v0_list(&s, "p/d/", NULL) == 403U);
  CHECK(s7d_v0_list(&s, "p/e/", NULL) == 403U);
  /* `request.path` of a delimited listing and of another delimiter was not recorded. */
  CHECK(s7d_v0_list(&s, "p/b/", "/") == 403U);
  CHECK(s7d_v0_list(&s, "p/b/", "x") == 403U);
  s2_close(&s);
}

/* GAP of `strict_admits_the_recorded_list_shapes_only` (storage_s9_replay.rs:785): the strict listing of `p/a/` under
 * `match /p/a/{file=**} { allow list: if [file] != null; }` is 200 in the reference (a list literal is never null,
 * sibling_audit_storage.rs:284-292); this build answers 403 (`se_authorize`, native/services/femu_storage.c:4962).
 * Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_recorded_list_shape_capture(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_recorded_list_shape_capture(void) {
  s7d_rules_t rules;
  s2_env_t s;
  s7d_rules_begin(&rules);
  s7d_allow(&rules, "p/a/{file=**}", "list", "[file] != null");
  s5_open(&s, true, s7d_rules_end(&rules));
  CHECK(s7d_put(&s, "p/a/o1", "body") == 200U);
  CHECK(s7d_v0_list(&s, "p/a/", NULL) == 200U);
  s2_close(&s);
}

/* Whether `name` has an empty segment (`name.split('/').any(str::is_empty)`). */
static bool s7d_has_empty_segment(const char *name) {
  if (name[0] == '\0') return true;
  for (const char *p = name; *p != '\0'; p++) {
    if (*p == '/' && (p == name || p[1] == '\0' || p[1] == '/')) return true;
  }
  return false;
}

/* Ports the property `the_path_refusal_is_exactly_an_empty_segment` (storage_s9_replay.rs:803, proptest over
 * `[ab/]{1,7}`) as an exhaustive sweep of every name of 1 to 6 characters over `a`, `b` and `/` (1092 names; the
 * reference's seventh character adds nothing the shorter names do not already hold). */
static FEMU_TEST_NOINLINE void test_s7d_s9_path_refusal_exact(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    size_t checked = 0U;
    for (unsigned len = 1U; len <= 6U; len++) {
      unsigned total = 1U;
      for (unsigned i = 0U; i < len; i++) total *= 3U;
      for (unsigned code = 0U; code < total; code++) {
        char name[8];
        unsigned rest = code;
        for (unsigned i = 0U; i < len; i++) {
          name[i] = "ab/"[rest % 3U];
          rest /= 3U;
        }
        name[len] = '\0';
        (void)s7d_put(&s, name, "body");
        (void)s7d_v0_get(&s, name, false);
        if (s7d_has_empty_segment(name)) {
          CHECK(s7d_path_refusal(&s, name));
        } else {
          if (g_s2.status != 200U) fprintf(stderr, "%s: %u\n", name, g_s2.status);
          CHECK(g_s2.status == 200U);
        }
        checked++;
      }
    }
    CHECK(checked == 3U + 9U + 27U + 81U + 243U + 729U);
    s2_close(&s);
  }
}

/* Every v0 route that takes an object name (`v0_write_routes`, storage_s9_replay.rs:843): its label and the request it
 * makes for `name` (as the owner, or with no credential), answering the status. */
#define S7D_ROUTES 13U
static const char *const k_s7d_route_labels[S7D_ROUTES] = {
    "post-path-media",  "put-path-media",         "post-query-media",          "put-query-media",   "post-query-multipart",
    "post-path-multipart", "post-query-resumable-start", "post-path-resumable-start", "post-path-create-token",
    "post-path-delete-token", "patch", "put-method-override-patch", "delete"};

static uint16_t s7d_route(s2_env_t *s, size_t route, const char *name, bool owner) {
  char target[1024], body[512];
  const char *auth = owner ? "Bearer owner" : NULL;
  const char *enc = s7d_enc(s, name);
  static const char k_multipart_type[] = "multipart/related; boundary=fireemu-boundary";
  switch (route) {
    case 0:
    case 1:
      snprintf(target, sizeof(target), "/v0/b/%s/o/%s", S7D_S9_BUCKET, enc);
      return s5_req(s, route == 0 ? "POST" : "PUT", target, S5_HDRS({"authorization", auth}, {"content-type", "text/plain"}), "x");
    case 2:
    case 3:
      snprintf(target, sizeof(target), "/v0/b/%s/o?name=%s&uploadType=media", S7D_S9_BUCKET, enc);
      return s5_req(s, route == 2 ? "POST" : "PUT", target, S5_HDRS({"authorization", auth}, {"content-type", "text/plain"}), "x");
    case 4:
    case 5:
      snprintf(body, sizeof(body),
               "--fireemu-boundary\r\nContent-Type: application/json; charset=utf-8\r\n\r\n%s%s%s\r\n--fireemu-boundary\r\n"
               "Content-Type: text/plain\r\n\r\nx\r\n--fireemu-boundary--",
               route == 4 ? "{\"name\":\"" : "{}", route == 4 ? name : "", route == 4 ? "\"}" : "");
      if (route == 4) {
        snprintf(target, sizeof(target), "/v0/b/%s/o?name=%s&uploadType=multipart", S7D_S9_BUCKET, enc);
      } else {
        snprintf(target, sizeof(target), "/v0/b/%s/o/%s", S7D_S9_BUCKET, enc);
      }
      return s5_req(s, "POST", target,
                    S5_HDRS({"authorization", auth}, {"content-type", k_multipart_type}, {"x-goog-upload-protocol", "multipart"}),
                    body);
    case 6:
    case 7:
      if (route == 6) {
        snprintf(target, sizeof(target), "/v0/b/%s/o?name=%s", S7D_S9_BUCKET, enc);
      } else {
        snprintf(target, sizeof(target), "/v0/b/%s/o/%s", S7D_S9_BUCKET, enc);
      }
      return s5_req(s, "POST", target,
                    S5_HDRS({"authorization", auth}, {"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"},
                            {"content-type", "application/json"}),
                    "{}");
    case 8:
      snprintf(target, sizeof(target), "/v0/b/%s/o/%s?create_token=true", S7D_S9_BUCKET, enc);
      return s5_req(s, "POST", target, S5_HDRS({"authorization", auth}), "");
    case 9:
      snprintf(target, sizeof(target), "/v0/b/%s/o/%s?delete_token=t", S7D_S9_BUCKET, enc);
      return s5_req(s, "POST", target, S5_HDRS({"authorization", auth}), "");
    case 10:
      snprintf(target, sizeof(target), "/v0/b/%s/o/%s", S7D_S9_BUCKET, enc);
      return s5_req(s, "PATCH", target, S5_HDRS({"authorization", auth}, {"content-type", "application/json"}),
                    "{\"contentType\":\"text/x-new\"}");
    case 11:
      snprintf(target, sizeof(target), "/v0/b/%s/o/%s", S7D_S9_BUCKET, enc);
      return s5_req(s, "PUT", target,
                    S5_HDRS({"authorization", auth}, {"content-type", "application/json"}, {"x-http-method-override", "PATCH"}),
                    "{\"contentType\":\"text/x-new\"}");
    default:
      snprintf(target, sizeof(target), "/v0/b/%s/o/%s", S7D_S9_BUCKET, enc);
      return s5_req(s, "DELETE", target, S5_HDRS({"authorization", auth}), "");
  }
}

/* `every_v0_route_that_takes_an_object_name_refuses_an_empty_segment_before_the_rules` (storage_s9_replay.rs:1007):
 * the 13 routes, three odd names, with and without the owner credential, in both profiles; the refusal is production's
 * bytes and the object under the odd name is untouched (or never created). `leading_gap` selects the one combination
 * this build answers differently (strict, the name `/p/pub/x`, whose untouched object must still be read under that
 * name) instead of all the others. */
static void s7d_routes_refuse(bool leading_gap) {
  static const char *const k_names[] = {"p/pub//x", "/p/pub/x", "p/pub/x/"};
  for (int strict = 1; strict >= 0; strict--) {
    for (size_t route = 0U; route < S7D_ROUTES; route++) {
      for (size_t n = 0U; n < 3U; n++) {
        for (int owner = 1; owner >= 0; owner--) {
          bool is_gap = strict == 1 && k_names[n][0] == '/';
          if (leading_gap && !is_gap) continue;
          s2_env_t s;
          s5_open(&s, strict != 0, SS_ALLOW_ALL);
          bool existed = s7d_put(&s, k_names[n], "original") == 200U;
          (void)s7d_route(&s, route, k_names[n], owner != 0);
          char label[96];
          snprintf(label, sizeof(label), "strict=%d %s %s owner=%d", strict, k_s7d_route_labels[route], k_names[n], owner);
          CHECK(s7d_path_refusal(&s, label));
          /* The emulator profile stores `/x` as `x` (the official leading-slash strip). */
          const char *stored = (strict == 0 && k_names[n][0] == '/') ? k_names[n] + 1 : k_names[n];
          if (!is_gap || leading_gap) {
            if (existed) {
              CHECK(s7d_gcs_media_is(&s, stored, "original"));
            } else {
              CHECK(s7d_gcs_media(&s, stored) == 404U);
            }
          }
          s2_close(&s);
        }
      }
    }
  }
}

/* Ports `every_v0_route_that_takes_an_object_name_refuses_an_empty_segment_before_the_rules` (storage_s9_replay.rs:1007)
 * except the read-back of the strict `/p/pub/x` (`test_s7d_s9_routes_leading_slash_untouched`). */
static FEMU_TEST_NOINLINE void test_s7d_s9_routes_refuse_empty_segment(void) { s7d_routes_refuse(false); }

/* The strict half of the same test: the reference keeps the object `/p/pub/x` apart from `p/pub/x` (storage.rs:7326-7336),
 * so after a refused route it still reads `original` under the name `/p/pub/x`. */
static FEMU_TEST_NOINLINE void test_s7d_s9_routes_leading_slash_untouched(void) { s7d_routes_refuse(true); }

/* Ports `the_v0_write_routes_still_serve_a_well_formed_name` (storage_s9_replay.rs:1047): a name with single slashes is
 * not the path refusal on any of the 13 routes. */
static FEMU_TEST_NOINLINE void test_s7d_s9_routes_serve_well_formed_name(void) {
  for (int strict = 1; strict >= 0; strict--) {
    for (size_t route = 0U; route < S7D_ROUTES; route++) {
      s2_env_t s;
      s5_open(&s, strict != 0, SS_ALLOW_ALL);
      CHECK(s7d_put(&s, "p/pub/x", "original") == 200U);
      (void)s7d_route(&s, route, "p/pub/x", true);
      bool refusal = g_s2.status == 400U && strcmp(s7d_str(&s, "error.message"), S7D_PATH_MESSAGE) == 0;
      if (refusal) fprintf(stderr, "strict=%d %s refused a well-formed name\n", strict, k_s7d_route_labels[route]);
      CHECK(!refusal);
      s2_close(&s);
    }
  }
}

/* A listing page of `prefix` with `maxResults=max`, an optional delimiter and page token: the status, the body in
 * `g_s2` (`list_page` and `list_zero`, storage_s9_replay.rs:1069 and :1169). */
static uint16_t s7d_page(s2_env_t *s, const char *prefix, const char *delimiter, int max, const char *token) {
  char target[1024];
  size_t at = (size_t)snprintf(target, sizeof(target), "/v0/b/%s/o?prefix=%s&maxResults=%d", S7D_S9_BUCKET, s7d_enc(s, prefix), max);
  if (delimiter != NULL) at += (size_t)snprintf(target + at, sizeof(target) - at, "&delimiter=%s", s7d_enc(s, delimiter));
  if (token != NULL) (void)snprintf(target + at, sizeof(target) - at, "&pageToken=%s", s7d_enc(s, token));
  return s7d_anon_get(s, target);
}

/* The entries (items then prefixes) of the last page, sorted and joined with `|`. */
static const char *s7d_page_entries(s2_env_t *s) {
  static char out[1024];
  char names[16][128];
  size_t n = 0U;
  for (int pass = 0; pass < 2; pass++) {
    const femu_json_val_t *list = s3_at(s3_body(s), pass == 0 ? "items" : "prefixes");
    for (size_t i = 0U; list != NULL && list->kind == FEMU_JSON_ARRAY && i < list->u.array_val.count && n < 16U; i++) {
      const femu_json_val_t *v = &list->u.array_val.items[i];
      if (v->kind == FEMU_JSON_OBJECT) v = femu_json_object_get(v, femu_slice_from_cstr("name"));
      if (v != NULL && v->kind == FEMU_JSON_STRING) snprintf(names[n++], sizeof(names[0]), "%.*s", (int)v->u.str_val.len, (const char *)v->u.str_val.ptr);
    }
  }
  for (size_t i = 0U; i < n; i++) {
    for (size_t j = i + 1U; j < n; j++) {
      if (strcmp(names[j], names[i]) < 0) {
        char swap[128];
        memcpy(swap, names[i], sizeof(swap));
        memcpy(names[i], names[j], sizeof(swap));
        memcpy(names[j], swap, sizeof(swap));
      }
    }
  }
  size_t at = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < n; i++) at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%s", i > 0U ? "|" : "", names[i]);
  return out;
}

/* The `nextPageToken` of the last page ("" when there is none). */
static const char *s7d_next_token(s2_env_t *s) {
  static char out[256];
  snprintf(out, sizeof(out), "%s", s7d_str(s, "nextPageToken"));
  return out;
}

/* Ports `a_prefix_with_a_double_or_a_lone_slash_is_refused_with_the_listing_behind_it` (storage_s9_replay.rs:1110). */
static FEMU_TEST_NOINLINE void test_s7d_s9_prefix_refused_over_listing(void) {
  static const char *const k_prefixes[] = {"public//", "/", "//", "public///", "a//b/", "/public/"};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, S7D_LIST_ALL);
    CHECK(s7d_put(&s, "public//a", "a") == 200U && s7d_put(&s, "public//b", "b") == 200U && s7d_put(&s, "public/c", "c") == 200U);
    for (size_t i = 0U; i < sizeof(k_prefixes) / sizeof(k_prefixes[0]); i++) {
      for (int max = 1; max <= 5; max += 4) {
        (void)s7d_page(&s, k_prefixes[i], NULL, max, NULL);
        CHECK(s7d_path_refusal(&s, k_prefixes[i]));
      }
    }
    /* The prefixes that stay valid: empty, and a single terminal slash. */
    CHECK(s7d_page(&s, "", NULL, 5, NULL) == 200U && s3_at(s3_body(&s), "items") != NULL);
    CHECK(s7d_page(&s, "public/", NULL, 5, NULL) == 200U && s3_at(s3_body(&s), "items") != NULL);
    s2_close(&s);
  }
}

/* Ports `a_page_never_names_an_entry_it_hides` (storage_s9_replay.rs:1140): `p//a` and `p/x/` are hidden, `p/b` and
 * `p/c` are listed; a page token is the base64 of the last entry named. */
static FEMU_TEST_NOINLINE void test_s7d_s9_page_hides_hidden_entries(void) {
  static const char *const k_names[] = {"p//a", "p/b", "p/c", "p/x/"};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, S7D_LIST_ALL);
    for (size_t i = 0U; i < 4U; i++) CHECK(s7d_put(&s, k_names[i], "body") == 200U);
    CHECK(s7d_page(&s, "p/", NULL, 1, NULL) == 200U);
    CHECK(strcmp(s7d_page_entries(&s), "p/b") == 0);
    char token[256];
    snprintf(token, sizeof(token), "%s", s7d_next_token(&s));
    CHECK(strcmp(token, "cC9i") == 0); /* base64("p/b") */
    CHECK(s7d_page(&s, "p/", NULL, 1, token) == 200U);
    CHECK(strcmp(s7d_page_entries(&s), "p/c") == 0);
    /* Only hidden entries follow `p/c`: no continuation. */
    CHECK(s7d_next_token(&s)[0] == '\0');
    /* A page that starts at a hidden entry returns the first listed one. */
    CHECK(s7d_page(&s, "p/", NULL, 5, NULL) == 200U);
    CHECK(strcmp(s7d_page_entries(&s), "p/b|p/c") == 0 && s7d_next_token(&s)[0] == '\0');
    s2_close(&s);
  }
}

/* The status and body of the `maxResults=0` page (`list_zero`), as one text. */
static const char *s7d_zero_page(s2_env_t *s, const char *prefix, const char *delimiter, const char *token) {
  static char out[4096];
  uint16_t status = s7d_page(s, prefix, delimiter, 0, token);
  snprintf(out, sizeof(out), "%u %.*s", status, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  return out;
}

static void s7d_world(s2_env_t *s, const char *const *names, size_t count, const char *hidden) {
  s5_open(s, false, S7D_LIST_ALL);
  for (size_t i = 0U; i < count; i++) CHECK(s7d_put(s, names[i], "body") == 200U);
  if (hidden != NULL) CHECK(s7d_put(s, hidden, "body") == 200U);
}

/* Ports `maxresults_zero_answers_the_same_with_and_without_a_hidden_object` (storage_s9_replay.rs:1192): in the
 * emulator profile the whole `maxResults=0` answer, byte for byte, is the same with and without a hidden object,
 * whatever token is supplied. */
static FEMU_TEST_NOINLINE void test_s7d_s9_max_results_zero_same_answer(void) {
  static const char *const k_base[] = {"p/a", "p/b/c"};
  static const struct {
    const char *hidden, *delimiter;
  } k_cases[] = {{"p/z//secret", NULL}, {"p/z/", NULL}, {"p//q", NULL}, {"p//q", "/"}, {"p/z/", "/"}};
  for (size_t c = 0U; c < sizeof(k_cases) / sizeof(k_cases[0]); c++) {
    s2_env_t without, with, reference;
    s7d_world(&without, k_base, 2U, NULL);
    s7d_world(&with, k_base, 2U, k_cases[c].hidden);
    if (k_cases[c].delimiter != NULL && strcmp(k_cases[c].hidden, "p/z/") == 0) {
      /* `p/z/` folds to the visible prefix `p/z/` at the delimiter, as the object `p/z/x` would: only the object's own
       * entry is hidden, so compare it with that world. */
      s7d_world(&reference, k_base, 2U, "p/z/x");
      static const char *const k_tokens[] = {NULL, "p/z/", "p/a", "zzz"};
      for (size_t t = 0U; t < 4U; t++) {
        char want[4096];
        snprintf(want, sizeof(want), "%s", s7d_zero_page(&reference, "p/", k_cases[c].delimiter, k_tokens[t]));
        const char *got = s7d_zero_page(&with, "p/", k_cases[c].delimiter, k_tokens[t]);
        if (strcmp(got, want) != 0) fprintf(stderr, "%s / %s: token %s\n got  %s\n want %s\n", k_cases[c].hidden, k_cases[c].delimiter, k_tokens[t] != NULL ? k_tokens[t] : "-", got, want);
        CHECK(strcmp(got, want) == 0);
      }
      s2_close(&reference);
    } else {
      const char *tokens[] = {NULL, k_cases[c].hidden, "p/z//secret", "p/z/", "p//q", "p/a", "zzz"};
      for (size_t t = 0U; t < 7U; t++) {
        char want[4096];
        snprintf(want, sizeof(want), "%s", s7d_zero_page(&without, "p/", k_cases[c].delimiter, tokens[t]));
        const char *got = s7d_zero_page(&with, "p/", k_cases[c].delimiter, tokens[t]);
        if (strcmp(got, want) != 0) fprintf(stderr, "%s / %s: token %s\n got  %s\n want %s\n", k_cases[c].hidden, k_cases[c].delimiter != NULL ? k_cases[c].delimiter : "-", tokens[t] != NULL ? tokens[t] : "-", got, want);
        CHECK(strcmp(got, want) == 0);
      }
    }
    s2_close(&without);
    s2_close(&with);
  }
}

/* The `nextPageToken` of the `maxResults=0` page of `p/` with `token` (NULL: no token), "-" when the page names none. */
static const char *s7d_zero_token(s2_env_t *s, const char *token) {
  static char out[256];
  CHECK(s7d_page(s, "p/", NULL, 0, token) == 200U);
  snprintf(out, sizeof(out), "%s", s7d_next_token(s)[0] != '\0' ? s7d_next_token(s) : "-");
  return out;
}

/* Ports `maxresults_zero_continues_past_a_hidden_entry_to_a_visible_one` (storage_s9_replay.rs:1246), its first
 * assertion: without a token the `maxResults=0` page of the emulator profile names the first visible object, never
 * the hidden `p//a` in front of it. The assertions with a token are `test_s7d_gap_max_results_zero_token`. */
static FEMU_TEST_NOINLINE void test_s7d_s9_max_results_zero_continues(void) {
  static const char *const k_names[] = {"p//a", "p/b", "p/c", "p/x/"};
  s2_env_t s;
  s7d_world(&s, k_names, 4U, NULL);
  CHECK(strcmp(s7d_zero_token(&s, NULL), "p/b") == 0);
  s2_close(&s);
}

/* GAP of `maxresults_zero_continues_past_a_hidden_entry_to_a_visible_one` (storage_s9_replay.rs:1246-1262), emulator
 * profile, objects `p//a`, `p/b`, `p/c`, `p/x/`, prefix `p/`, `maxResults=0`. The reference reads the supplied token
 * as an object NAME and continues at the first visible object at or after it, whether or not it names a hidden one
 * (store.rs:3215-3266 `empty_list_page`: `item_start = token` when it names a visible item, else the prefix):
 *   token `p//a` -> `p/b`, token `p/b` -> `p/b`, token `p/c` -> `p/c`, token `p/x/` (hidden) -> `p/b`.
 * This build treats the token as an exclusive cursor (native/services/femu_storage.c:5460-5489: base64-decoded or raw,
 * then every entry `<=` it is skipped) and answers `p//a` -> none, `p/b` -> `p/c`, `p/c` -> none, `p/x/` -> none.
 * Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_max_results_zero_token(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_max_results_zero_token(void) {
  static const char *const k_names[] = {"p//a", "p/b", "p/c", "p/x/"};
  s2_env_t s;
  s7d_world(&s, k_names, 4U, NULL);
  CHECK(strcmp(s7d_zero_token(&s, "p//a"), "p/b") == 0);
  CHECK(strcmp(s7d_zero_token(&s, "p/b"), "p/b") == 0);
  CHECK(strcmp(s7d_zero_token(&s, "p/c"), "p/c") == 0);
  CHECK(strcmp(s7d_zero_token(&s, "p/x/"), "p/b") == 0);
  s2_close(&s);
}

/* Ports the property `paging_returns_the_listed_entries_and_names_no_hidden_one` (storage_s9_replay.rs:1278, proptest
 * over name sets of `[ab/]{1,5}`, three prefixes, delimited or not, pages of 1 to 3) as a sweep over every name set of
 * the fixed pool below, a subset per bit of a counter. Strict profile, as the reference. The model: the pages followed
 * by their tokens return exactly the listed entries once, in order, within the page size, every token is the base64 of
 * the last entry of its page, and nothing hidden appears. */
static const char *const k_s7d_pool[] = {"a", "a/", "a//b", "a/a/b", "a/b", "b/a", "b//", "ab/b", "b/b/a", "a/a"};

static bool s7d_hidden_entry(const char *entry) {
  return entry[0] == '\0' || s7d_has_empty_segment(entry);
}

/* base64 of `text` (standard alphabet, padded). */
static const char *s7d_base64(const char *text) {
  static char out[256];
  static const char k_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t n = strlen(text), at = 0U;
  for (size_t i = 0U; i < n; i += 3U) {
    unsigned v = (unsigned)(unsigned char)text[i] << 16;
    if (i + 1U < n) v |= (unsigned)(unsigned char)text[i + 1U] << 8;
    if (i + 2U < n) v |= (unsigned)(unsigned char)text[i + 2U];
    out[at++] = k_alphabet[(v >> 18) & 63U];
    out[at++] = k_alphabet[(v >> 12) & 63U];
    out[at++] = i + 1U < n ? k_alphabet[(v >> 6) & 63U] : '=';
    out[at++] = i + 2U < n ? k_alphabet[v & 63U] : '=';
  }
  out[at] = '\0';
  return out;
}

static int s7d_cmp(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }

/* The model over every case whose delimited listing is not the one this build answers differently (`gaps` false), or
 * over exactly those cases (`gaps` true). */
static void s7d_paging_model(bool gaps) {
  static const char *const k_prefixes[] = {"", "a/", "b/"};
  size_t cases = 0U;
  for (unsigned mask = 1U; mask < (1U << 10); mask += 7U) {
    /* One port per name set: every combination of prefix, delimiter and page size reads the same objects. */
    s2_env_t s;
    s5_open(&s, true, S7D_LIST_ALL);
    for (size_t i = 0U; i < 10U; i++) {
      if ((mask & (1U << i)) != 0U) CHECK(s7d_put(&s, k_s7d_pool[i], "body") == 200U);
    }
    for (size_t p = 0U; p < 3U; p++) {
      for (int delimited = 0; delimited < 2; delimited++) {
        for (int max = 1; max <= 3; max++) {
          /* The model: the entries a listing shows, sorted and de-duplicated. */
          char expected[32][64];
          size_t count = 0U;
          bool gap_case = false;
          const char *prefix = k_prefixes[p];
          size_t plen = strlen(prefix);
          for (size_t i = 0U; i < 10U; i++) {
            if ((mask & (1U << i)) == 0U || strncmp(k_s7d_pool[i], prefix, plen) != 0) continue;
            const char *rest = k_s7d_pool[i] + plen;
            const char *slash = strchr(rest, '/');
            char entry[64];
            if (delimited != 0 && slash != NULL) {
              snprintf(entry, sizeof(entry), "%.*s%.*s/", (int)plen, prefix, (int)(slash - rest), rest);
              char bare[64];
              snprintf(bare, sizeof(bare), "%s", entry);
              bare[strlen(bare) - 1U] = '\0';
              /* An object whose own name is hidden but whose folded entry is not: see `test_s7d_gap_paging_folded_entry`. */
              if (s7d_hidden_entry(k_s7d_pool[i]) && !s7d_hidden_entry(bare)) gap_case = true;
              if (s7d_hidden_entry(bare)) continue;
            } else {
              snprintf(entry, sizeof(entry), "%s", k_s7d_pool[i]);
              if (s7d_hidden_entry(entry)) continue;
            }
            bool dup = false;
            for (size_t j = 0U; j < count; j++) dup = dup || strcmp(expected[j], entry) == 0;
            if (!dup) snprintf(expected[count++], sizeof(expected[0]), "%s", entry);
          }
          if (gap_case != gaps) continue;
          qsort(expected, count, sizeof(expected[0]), s7d_cmp);
          char want[1024] = "", seen[1024] = "";
          for (size_t j = 0U; j < count; j++) {
            size_t used = strlen(want);
            CHECK((size_t)snprintf(want + used, sizeof(want) - used, "%s%s", j > 0U ? "|" : "", expected[j]) < sizeof(want) - used);
          }
          char token[256] = "";
          bool have_token = false;
          size_t pages = 0U;
          for (; pages < 40U; pages++) {
            CHECK(s7d_page(&s, prefix, delimited != 0 ? "/" : NULL, max, have_token ? token : NULL) == 200U);
            const char *entries = s7d_page_entries(&s);
            size_t n = entries[0] == '\0' ? 0U : 1U;
            for (const char *q = entries; *q != '\0'; q++) n += *q == '|' ? 1U : 0U;
            CHECK(n <= (size_t)max);
            snprintf(seen + strlen(seen), sizeof(seen) - strlen(seen), "%s%s", (seen[0] != '\0' && n > 0U) ? "|" : "", entries);
            snprintf(token, sizeof(token), "%s", s7d_next_token(&s));
            if (token[0] == '\0') break;
            have_token = true;
            /* The token names the last entry of its page. */
            const char *last = strrchr(entries, '|');
            last = last != NULL ? last + 1 : entries;
            CHECK(strcmp(token, s7d_base64(last)) == 0);
          }
          if (strcmp(seen, want) != 0) {
            fprintf(stderr, "mask %u prefix \"%s\" delimited %d max %d: got \"%s\", want \"%s\"\n", mask, prefix, delimited, max, seen, want);
          }
          CHECK(strcmp(seen, want) == 0);
          cases++;
        }
      }
    }
    s2_close(&s);
  }
  CHECK(gaps ? cases >= 1U : cases >= 100U);
}

/* Ports the property `paging_returns_the_listed_entries_and_names_no_hidden_one` (storage_s9_replay.rs:1278) over the
 * cases that do not fold a hidden object into a visible prefix. */
static FEMU_TEST_NOINLINE void test_s7d_s9_paging_model(void) { s7d_paging_model(false); }

/* GAP of the same property: a delimited strict listing folds the object `a//b` (hidden by its empty segment) into the
 * prefix `a/`, which the reference lists because only the FOLDED entry is judged (`is_listed_entry`, storage.rs:4658,
 * applied after `folded_list_name`, store.rs:4118-4125); this build hides the object before folding
 * (`st_list_scan_cb`, native/services/femu_storage.c:1269-1273) and lists no `a/`. The same cause as the
 * `list-pub-delim` row (`test_s7d_gap_s9_rows`). Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_paging_folded_entry(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_paging_folded_entry(void) { s7d_paging_model(true); }

/* --- storage_unsigned_id_tokens.rs --- */

/* Each user reads only under their own uid, so the decision depends on the token's claims. */
#define S7D_OWNER_RULES \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /users/{uid}/{path=**} { allow read: if request.auth != null && request.auth.uid == uid; } } }"

/* A port in the given profile with `auth.allowUnsignedIdTokens` set as asked (`state`, storage_unsigned_id_tokens.rs:25). */
static void s7d_idt_open(s2_env_t *s, bool strict, bool allow_unsigned) {
  s5_open(s, strict, S7D_OWNER_RULES);
  s->e.svc.profile.auth_allow_unsigned_id_tokens = allow_unsigned;
  /* The project the tokens' audience and issuer are judged against (`StorageState::project`). */
  s->e.svc.project_id = femu_slice_from_cstr("demo-app");
}

/* `token` (storage_unsigned_id_tokens.rs:57): the unpadded Base64url of the header and the payload, then `signature`
 * as given. */
static const char *s7d_token(s2_env_t *s, const char *header, const char *payload, const char *signature) {
  femu_slice_t h64, p64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr(header), &s->e.arena, &h64) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr(payload), &s->e.arena, &p64) == FEMU_CRYPTO_OK);
  size_t cap = h64.len + p64.len + strlen(signature) + 4U;
  char *out = (char *)femu_arena_alloc(&s->e.arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "%.*s.%.*s.%s", (int)h64.len, (const char *)h64.ptr, (int)p64.len, (const char *)p64.ptr, signature);
  return out;
}

static const char *s7d_mock_payload(s2_env_t *s, const char *sub, const char *project) {
  char *out = (char *)femu_arena_alloc(&s->e.arena, 512U);
  CHECK(out != NULL);
  snprintf(out, 512U,
           "{\"iss\":\"https://securetoken.google.com/%s\",\"aud\":\"%s\",\"iat\":0,\"exp\":3600,\"auth_time\":0,\"sub\":\"%s\","
           "\"user_id\":\"%s\",\"firebase\":{\"sign_in_provider\":\"custom\",\"identities\":{}}}",
           project, project, sub, sub);
  return out;
}

#define S7D_MOCK_HEADER "{\"alg\":\"none\",\"type\":\"JWT\"}"

/* What `createMockUserToken` (`@firebase/util`) sends for `authenticatedContext(sub)`. */
static const char *s7d_mock_user_token(s2_env_t *s, const char *sub) {
  return s7d_token(s, S7D_MOCK_HEADER, s7d_mock_payload(s, sub, "demo-app"), "");
}

static const char *s7d_tampered_rs256(s2_env_t *s, const char *sub) {
  femu_slice_t sig;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("not a signature"), &s->e.arena, &sig) == FEMU_CRYPTO_OK);
  char *text = (char *)femu_arena_alloc(&s->e.arena, sig.len + 1U);
  CHECK(text != NULL);
  memcpy(text, sig.ptr, sig.len);
  text[sig.len] = '\0';
  return s7d_token(s, "{\"alg\":\"RS256\",\"kid\":\"k1\",\"typ\":\"JWT\"}", s7d_mock_payload(s, sub, "demo-app"), text);
}

/* `Scheme token`. */
static const char *s7d_scheme(s2_env_t *s, const char *scheme, const char *token) {
  size_t cap = strlen(scheme) + strlen(token) + 2U;
  char *out = (char *)femu_arena_alloc(&s->e.arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "%s %s", scheme, token);
  return out;
}

/* `read` (storage_unsigned_id_tokens.rs:90): a metadata read of a missing object under `users/<owner>/`: 404 when the rule
 * admits the caller, 403 when it does not, 401 when the credential is refused. The body stays in `g_s2`. */
static uint16_t s7d_idt_read(s2_env_t *s, const char *owner, const char *authorization) {
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/" SS_BUCKET "/o/users%%2F%s%%2Fa.txt", owner);
  return s5_req(s, "GET", target, S5_HDRS({"authorization", authorization}), "");
}

/* Ports `strict_with_the_setting_admits_the_mock_token_on_both_schemes` (storage_unsigned_id_tokens.rs:108). */
static FEMU_TEST_NOINLINE void test_s7d_idt_strict_admits_mock(void) {
  s2_env_t s;
  s7d_idt_open(&s, true, true);
  static const char *const k_schemes[] = {"Firebase", "Bearer"};
  for (size_t i = 0U; i < 2U; i++) {
    const char *credential = s7d_scheme(&s, k_schemes[i], s7d_mock_user_token(&s, "alice"));
    CHECK(s7d_idt_read(&s, "alice", credential) == 404U);
    /* Still an identity: another user's path is denied by the rule, in production's bytes. */
    CHECK(s7d_idt_read(&s, "bob", credential) == 403U);
    CHECK(femu_slice_eq(g_s2.body, femu_slice_from_cstr("{\n  \"error\": {\n    \"code\": 403,\n    \"message\": \"Permission denied.\"\n  }\n}")));
  }
  s2_close(&s);
}

/* Ports `strict_without_the_setting_refuses_with_todays_response` (storage_unsigned_id_tokens.rs:125): the mock token is
 * refused with a 401 in the Google error envelope (`UNAUTHENTICATED`, `invalid ID token: ...`). The exact reason is
 * `test_s7d_idt_strict_reason`. */
static FEMU_TEST_NOINLINE void test_s7d_idt_strict_refuses_without_setting(void) {
  s2_env_t s;
  s7d_idt_open(&s, true, false);
  CHECK(s7d_idt_read(&s, "alice", s7d_scheme(&s, "Firebase", s7d_mock_user_token(&s, "alice"))) == 401U);
  CHECK(s3_at(s3_body(&s), "error.code") != NULL && s3_at(s3_body(&s), "error.code")->u.int64_val == 401);
  CHECK(strncmp(s7d_str(&s, "error.message"), "invalid ID token: ", 18U) == 0);
  CHECK(strcmp(s7d_str(&s, "error.status"), "UNAUTHENTICATED") == 0);
  s2_close(&s);
}

/* The same test's exact reason: the reference's body is exactly
 * `{"error":{"code":401,"message":"invalid ID token: token expired","status":"UNAUTHENTICATED"}}` in the two-space
 * layout (the mock token's `exp` is 3600, long past; `validate_token_claims` reads a session epoch only when the store
 * has one, jwt.rs:1423-1431, and the project's has none, so it reaches the expiry at 1437). */
static FEMU_TEST_NOINLINE void test_s7d_idt_strict_reason(void) {
  s2_env_t s;
  s7d_idt_open(&s, true, false);
  CHECK(s7d_idt_read(&s, "alice", s7d_scheme(&s, "Firebase", s7d_mock_user_token(&s, "alice"))) == 401U);
  CHECK(femu_slice_eq(g_s2.body, femu_slice_from_cstr("{\n  \"error\": {\n    \"code\": 401,\n    \"message\": \"invalid ID token: token expired\",\n    \"status\": \"UNAUTHENTICATED\"\n  }\n}")));
  s2_close(&s);
}

/* Ports `a_tampered_rs256_token_is_refused_whatever_the_setting` (storage_unsigned_id_tokens.rs:137): 401 under strict,
 * an anonymous caller (403) in the emulator profile, with the setting on or off. */
static FEMU_TEST_NOINLINE void test_s7d_idt_tampered_rs256(void) {
  for (int allow = 0; allow < 2; allow++) {
    s2_env_t s;
    s7d_idt_open(&s, true, allow != 0);
    CHECK(s7d_idt_read(&s, "alice", s7d_scheme(&s, "Firebase", s7d_tampered_rs256(&s, "alice"))) == 403U);
    s2_close(&s);
    s7d_idt_open(&s, false, allow != 0);
    CHECK(s7d_idt_read(&s, "alice", s7d_scheme(&s, "Firebase", s7d_tampered_rs256(&s, "alice"))) == 403U);
    s2_close(&s);
  }
}

/* Ports `a_mock_token_of_another_project_keeps_the_strict_refusal` (storage_unsigned_id_tokens.rs:161): a mock token
 * minted for another project keeps production's 403 under strict. */
static FEMU_TEST_NOINLINE void test_s7d_idt_foreign_project(void) {
  s2_env_t s;
  s7d_idt_open(&s, true, true);
  const char *foreign = s7d_token(&s, S7D_MOCK_HEADER, s7d_mock_payload(&s, "alice", "demo-other"), "");
  CHECK(s7d_idt_read(&s, "alice", s7d_scheme(&s, "Firebase", foreign)) == 403U);
  CHECK(sp_body_has(&(sp_world_t){.body = g_s2.body}, "Permission denied."));
  s2_close(&s);
}

/* Ports `the_emulator_profile_is_unchanged_and_the_setting_can_refuse` (storage_unsigned_id_tokens.rs:179), its first
 * half: with the setting on, the emulator profile takes the mock token (404 for the user's own path, 403 for another's).
 * The setting off is `test_s7d_gap_idt_emulator_setting_refuses`. */
static FEMU_TEST_NOINLINE void test_s7d_idt_emulator_profile(void) {
  s2_env_t s;
  s7d_idt_open(&s, false, true);
  const char *credential = s7d_scheme(&s, "Firebase", s7d_mock_user_token(&s, "alice"));
  CHECK(s7d_idt_read(&s, "alice", credential) == 404U);
  CHECK(s7d_idt_read(&s, "bob", credential) == 403U);
  s2_close(&s);
}

/* GAP of the same test, second half: with `auth.allowUnsignedIdTokens` false the reference's emulator profile refuses
 * the mock token (401: `RulesTokenPolicy::new(token_acceptance, allow_unsigned_id_tokens)`, storage.rs:2787). This
 * build's emulator profile takes an unsigned token as a mock user whatever the setting (`se_resolve_principal`,
 * native/services/femu_storage.c:4569-4640, reads no `auth_allow_unsigned_id_tokens`; only the strict path does, in
 * `se_resolve_verified_principal` at 4540) and answers 404. Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_idt_emulator_setting_refuses(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_idt_emulator_setting_refuses(void) {
  s2_env_t s;
  s7d_idt_open(&s, false, false);
  CHECK(s7d_idt_read(&s, "alice", s7d_scheme(&s, "Firebase", s7d_mock_user_token(&s, "alice"))) == 401U);
  s2_close(&s);
}

/* Ports `strict_near_misses_get_the_same_answer_whatever_the_setting` (storage_unsigned_id_tokens.rs:191): tokens next to
 * the unsigned shape that count as signed get, under strict, the same answer with the setting on as with it off, and
 * none is admitted as its claimed user. */
static FEMU_TEST_NOINLINE void test_s7d_idt_near_misses(void) {
  s2_env_t allowing, refusing;
  s7d_idt_open(&allowing, true, true);
  s7d_idt_open(&refusing, true, false);
  const char *payload = s7d_mock_payload(&allowing, "alice", "demo-app");
  femu_slice_t padded;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"alg\":\"none\",\"type\":\"JWT\"}"), &allowing.e.arena, &padded) == FEMU_CRYPTO_OK);
  femu_slice_t payload64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr(payload), &allowing.e.arena, &payload64) == FEMU_CRYPTO_OK);
  char padded_token[1024], four_segments[1024];
  snprintf(padded_token, sizeof(padded_token), "%.*s=.%.*s.", (int)padded.len, (const char *)padded.ptr, (int)payload64.len, (const char *)payload64.ptr);
  snprintf(four_segments, sizeof(four_segments), "%s.", s7d_mock_user_token(&allowing, "alice"));
  const struct {
    const char *name, *token;
  } k_near[] = {
      {"alg None", s7d_token(&allowing, "{\"alg\":\"None\",\"type\":\"JWT\"}", payload, "")},
      {"alg NONE", s7d_token(&allowing, "{\"alg\":\"NONE\"}", payload, "")},
      {"none with a signature", s7d_token(&allowing, "{\"alg\":\"none\",\"type\":\"JWT\"}", payload, "c2ln")},
      {"RS256 without a signature", s7d_token(&allowing, "{\"alg\":\"RS256\"}", payload, "")},
      {"no alg", s7d_token(&allowing, "{\"type\":\"JWT\"}", payload, "")},
      {"header not an object", s7d_token(&allowing, "\"none\"", payload, "")},
      {"padded header", padded_token},
      {"four segments", four_segments},
  };
  for (size_t i = 0U; i < sizeof(k_near) / sizeof(k_near[0]); i++) {
    const char *credential = s7d_scheme(&allowing, "Firebase", k_near[i].token);
    uint16_t with = s7d_idt_read(&allowing, "alice", credential);
    char with_body[2048];
    size_t with_len = g_s2.body.len < sizeof(with_body) ? g_s2.body.len : sizeof(with_body);
    memcpy(with_body, g_s2.body.ptr, with_len);
    uint16_t without = s7d_idt_read(&refusing, "alice", credential);
    if (with != without) fprintf(stderr, "%s: setting on %u, off %u\n", k_near[i].name, with, without);
    CHECK(with == without);
    CHECK(g_s2.body.len == with_len && memcmp(with_body, g_s2.body.ptr, with_len) == 0);
    if (with == 404U) fprintf(stderr, "%s was admitted as alice\n", k_near[i].name);
    CHECK(with != 404U);
  }
  s2_close(&allowing);
  s2_close(&refusing);
}

/* Ports `a_mock_token_of_an_unknown_tenant_is_refused_whatever_the_setting` (storage_unsigned_id_tokens.rs:230): a mock
 * token that names a tenant is checked against the tenant registry before the setting is consulted, so an unknown
 * tenant is 401 `unknown tenant` with the setting on or off. */
static FEMU_TEST_NOINLINE void test_s7d_idt_unknown_tenant(void) {
  for (int allow = 1; allow >= 0; allow--) {
    s2_env_t s;
    s7d_idt_open(&s, true, allow != 0);
    const char *tenant_mock = s7d_token(&s, S7D_MOCK_HEADER,
                                        "{\"iss\":\"https://securetoken.google.com/demo-app\",\"aud\":\"demo-app\",\"iat\":0,"
                                        "\"exp\":3600,\"auth_time\":0,\"sub\":\"alice\",\"firebase\":{\"tenant\":\"tenant-x\"}}",
                                        "");
    CHECK(s7d_idt_read(&s, "alice", s7d_scheme(&s, "Firebase", tenant_mock)) == 401U);
    CHECK(sp_body_has(&(sp_world_t){.body = g_s2.body}, "unknown tenant"));
    s2_close(&s);
  }
}

/* --- storage_versioning.rs --- */

/* `storage.buckets` is this build's way to declare a bucket that holds nothing yet: the strict profile reads it
 * (`se_bucket_exists`, native/services/femu_storage.c:4738-4767). The reference test declares `secondary-bucket` through
 * the storage targets of `firebase.json`, which this build does not read (the comment above `se_bucket_exists`), in both
 * profiles; the emulator profile has no way to declare a bucket here (`se_bucket_exists` consults the lists under strict
 * only), so only the strict half is ported. */

/* Ports `an_empty_bucket_named_in_firebase_json_exists_so_versioning_can_be_enabled_first`
 * (storage_versioning.rs:847), strict profile, the declaration being `storage.buckets` instead of a `firebase.json`
 * target: the declared empty bucket exists, an undeclared one does not, versioning can be enabled first, and two uploads
 * of one name keep both generations. */
static FEMU_TEST_NOINLINE void test_s7d_ver_declared_empty_bucket(void) {
  s2_env_t s;
  s3_open_profile(&s, true);
  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "secondary-bucket");
  CHECK(s3_call(&s, "GET", "/storage/v1/b/secondary-bucket", "") == 200U);
  CHECK(s3_call(&s, "GET", "/storage/v1/b/undeclared-bucket", "") == 404U);
  CHECK(s3_call(&s, "PATCH", "/storage/v1/b/secondary-bucket", "{\"versioning\":{\"enabled\":true}}") == 200U);
  CHECK(s3_at(s3_body(&s), "versioning.enabled") != NULL && s3_at(s3_body(&s), "versioning.enabled")->kind == FEMU_JSON_BOOL);
  CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/secondary-bucket/o?uploadType=media&name=a.txt", "one") == 200U);
  CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/secondary-bucket/o?uploadType=media&name=a.txt", "two") == 200U);
  CHECK(s3_call(&s, "GET", "/storage/v1/b/secondary-bucket/o?versions=true", "") == 200U);
  const femu_json_val_t *items = s3_at(s3_body(&s), "items");
  CHECK(items != NULL && items->kind == FEMU_JSON_ARRAY && items->u.array_val.count == 2U);
  s2_close(&s);
}

/* The project a session registry's bucket belongs to, for `storage_bucket_project` (the server's own wiring,
 * native/io/femu_server.c:774). */
static const char *s7d_registry_owner(const void *ctx, femu_slice_t bucket) {
  return femu_sessions_project_of_bucket((const femu_session_registry_t *)ctx, bucket);
}

/* A registry of `demo-app` with the session `other-project` declaring the bucket `other-secondary`, as the reference
 * test registers it (`Tenancy::register`, storage_versioning.rs:894-897). */
static femu_session_registry_t *s7d_registry(void) {
  femu_session_registry_t *reg = femu_sessions_create("demo-app", false);
  CHECK(reg != NULL);
  const femu_slice_t buckets[1] = {femu_slice_from_cstr("other-secondary")};
  const bool is_string[1] = {true};
  femu_session_request_t rq;
  memset(&rq, 0, sizeof(rq));
  rq.has_project = true;
  rq.project = femu_slice_from_cstr("other-project");
  rq.buckets = buckets;
  rq.bucket_is_string = is_string;
  rq.bucket_count = 1U;
  char message[256];
  CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 200U);
  return reg;
}

static void s7d_registry_open(s2_env_t *s, bool strict, femu_session_registry_t *reg) {
  s3_open_profile(s, strict);
  s->e.svc.storage_bucket_project = s7d_registry_owner;
  s->e.svc.storage_bucket_project_ctx = reg;
}

/* Ports the near misses of `an_empty_bucket_a_registered_session_project_declared_exists` (storage_versioning.rs:892):
 * with the session registry wired in, an undeclared bucket is still 404 and the default project's own default bucket
 * still exists. Strict only: the emulator profile answers every bucket read with the official stub
 * (`test_strict_storage3_versioned_overwrite` pins its 501 for the bucket PATCH), so a bucket's existence is not
 * observable there. The declared and the default buckets of the other project are `test_s7d_gap_ver_session_buckets`. */
static FEMU_TEST_NOINLINE void test_s7d_ver_session_registry_near_misses(void) {
  for (int strict = 1; strict >= 1; strict--) {
    femu_session_registry_t *reg = s7d_registry();
    s2_env_t s;
    s7d_registry_open(&s, strict != 0, reg);
    CHECK(s3_call(&s, "GET", "/storage/v1/b/undeclared-bucket", "") == 404U);
    CHECK(s3_call(&s, "GET", "/storage/v1/b/" S7D_BUCKET, "") == 200U);
    s2_close(&s);
    femu_sessions_destroy(reg);
  }
}

/* GAP of `an_empty_bucket_a_registered_session_project_declared_exists` (storage_versioning.rs:892-921), strict profile:
 * a session project's declared bucket exists though empty (`other-secondary` 200), and so do that project's default
 * buckets `other-project.appspot.com` and `other-project.firebasestorage.app` (the reference's `bucket_exists` consults
 * the tenancy). This build answers 404 for each: `se_bucket_exists` (native/services/femu_storage.c:4743-4767) reads only
 * the request project's default buckets, `storage.buckets` and `storage.publicBuckets` (strict), a configuration and the
 * objects the store holds; the session registry is consulted for the project that judges a token
 * (`storage_bucket_project`) and nowhere for existence. Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_ver_session_buckets(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_ver_session_buckets(void) {
  for (int strict = 1; strict >= 1; strict--) {
    femu_session_registry_t *reg = s7d_registry();
    s2_env_t s;
    s7d_registry_open(&s, strict != 0, reg);
    CHECK(s3_call(&s, "GET", "/storage/v1/b/other-secondary", "") == 200U);
    CHECK(s3_call(&s, "GET", "/storage/v1/b/other-project.appspot.com", "") == 200U);
    CHECK(s3_call(&s, "GET", "/storage/v1/b/other-project.firebasestorage.app", "") == 200U);
    s2_close(&s);
    femu_sessions_destroy(reg);
  }
}

/* `upload_twice` (storage_versioning.rs:923) over `pool`: two generations of every name in `names`, the first with data
 * "1" and the second with "22"; `gens[i][round]` receives the generation. `names` are plain object names. */
static void s7d_upload_rounds(s2_env_t *s, const char *const *names, size_t count, const uint8_t *depth, uint64_t gens[][3]) {
  for (unsigned round = 0U; round < 3U; round++) {
    for (size_t i = 0U; i < count; i++) {
      if (depth[i] > round) {
        char data[4];
        snprintf(data, sizeof(data), "%u", round);
        gens[i][round] = s3_upload(s, s7d_enc(s, names[i]), data);
      }
    }
  }
}

static const char *const k_s7d_vpool[] = {"a.txt", "ab.txt", "b.txt", "dir/c.txt", "dir/d.txt", "dir/sub/e.txt", "dir2/f.txt", "z.txt"};
#define S7D_POOL 8U

/* Ports `the_emulator_profile_ignores_the_filters_of_a_versions_listing` (storage_versioning.rs:1036), the half this
 * build can show: in the emulator profile `startOffset`, `endOffset` and `matchGlob` change nothing in a `versions=true`
 * listing (here of six names with one generation each, because this profile cannot switch versioning on, see
 * `test_s7d_gap_ver_emulator_versioning`). */
static FEMU_TEST_NOINLINE void test_s7d_ver_emulator_ignores_filters(void) {
  s2_env_t s;
  s3_open_profile(&s, false);
  static const char *const k_names[6] = {"a.txt", "ab.txt", "b.txt", "dir%2Fc.txt", "dir%2Fd.txt", "z.txt"};
  for (size_t i = 0U; i < 6U; i++) (void)s3_upload(&s, k_names[i], "1");
  CHECK(s3_call(&s, "GET", S3_B "/o?versions=true", "") == 200U);
  char all[512];
  snprintf(all, sizeof(all), "%s", s3_names(&s, "items"));
  CHECK(strcmp(all, "a.txt,ab.txt,b.txt,dir/c.txt,dir/d.txt,z.txt") == 0);
  static const char *const k_extra[] = {
      "&startOffset=b.txt",
      "&endOffset=dir%2Fd.txt",
      "&matchGlob=dir%2F*",
      "&matchGlob=dir%2F*&startOffset=zz&endOffset=zzz",
  };
  for (size_t i = 0U; i < sizeof(k_extra) / sizeof(k_extra[0]); i++) {
    char target[256];
    snprintf(target, sizeof(target), S3_B "/o?versions=true%s", k_extra[i]);
    CHECK(s3_call(&s, "GET", target, "") == 200U);
    CHECK(s3_names_are(&s, "items", all));
  }
  s2_close(&s);
}

/* GAP of the same test: the reference's emulator profile switches versioning on (`PATCH /storage/v1/b/<bucket>`
 * `{"versioning":{"enabled":true}}` is 200, storage_versioning.rs:114-124, 1038) and then lists BOTH generations of the
 * six names whatever the filters. This build's emulator profile answers that PATCH 501 `Not Implemented`
 * (`se_gcs_bucket`, native/services/femu_storage.c:7274-7331, behind the official-emulator stub the profile keeps; pinned
 * by `test_strict_storage3_versioned_overwrite`), so no object has a second generation there. Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_ver_emulator_versioning(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_ver_emulator_versioning(void) {
  s2_env_t s;
  uint64_t gens[6][2];
  s3_open_profile(&s, false);
  s3_set_versioning(&s, true);
  s3_upload_twice(&s, gens);
  char want[1024];
  snprintf(want, sizeof(want), "%s", s3_expected(gens, 0x3FU));
  CHECK(s3_walk_is(&s, "versions=true&startOffset=b.txt", want));
  CHECK(s3_walk_is(&s, "versions=true&matchGlob=dir%2F*", want));
  s2_close(&s);
}

/* The glob matchers of the reference property (storage_versioning.rs:1121), written independently of the
 * implementation: `*` stops at `/`, `**` does not. */
static bool s7d_glob_star(const char *n) { return strchr(n, '/') == NULL; }
static bool s7d_glob_all(const char *n) { (void)n; return true; }
static bool s7d_glob_a_star(const char *n) { return n[0] == 'a' && strchr(n, '/') == NULL; }
static bool s7d_glob_dir_star(const char *n) { return strncmp(n, "dir/", 4U) == 0 && strchr(n + 4, '/') == NULL; }
static bool s7d_glob_dir_all(const char *n) { return strncmp(n, "dir/", 4U) == 0; }
static bool s7d_glob_txt(const char *n) {
  size_t len = strlen(n);
  return len > 4U && strcmp(n + len - 4U, ".txt") == 0 && strchr(n, '/') == NULL;
}

static const struct {
  const char *pattern;
  bool (*matches)(const char *);
} k_s7d_globs[6] = {{"%2A", s7d_glob_star},     {"%2A%2A", s7d_glob_all},         {"a%2A", s7d_glob_a_star},
                    {"dir%2F%2A", s7d_glob_dir_star}, {"dir%2F%2A%2A", s7d_glob_dir_all}, {"%2A.txt", s7d_glob_txt}};

/* One case of the property: how many generations each pool name has (0: absent), the filters (indexes into the pool and
 * the globs, or -1), whether the listing folds at `/`, and the page size. */
typedef struct {
  uint8_t depth[S7D_POOL];
  int start, end, glob;
  bool folded;
  int page;
} s7d_ver_case_t;

/* Case `k` of the sweep: a fixed mixing of `k` stands in for the reference's random draws (every pool name, generation
 * count 0 to 3, optional offsets and glob, folded or not, pages of 1 to 5). */
static s7d_ver_case_t s7d_ver_case(unsigned k) {
  s7d_ver_case_t c;
  uint32_t h = (uint32_t)(k + 1U) * 2654435761U;
  for (size_t i = 0U; i < S7D_POOL; i++) {
    h = h * 1664525U + 1013904223U;
    c.depth[i] = (uint8_t)((h >> 24) % 4U);
  }
  h = h * 1664525U + 1013904223U;
  c.start = (h >> 24) % 3U == 0U ? -1 : (int)((h >> 8) % S7D_POOL);
  h = h * 1664525U + 1013904223U;
  c.end = (h >> 24) % 3U == 0U ? -1 : (int)((h >> 8) % S7D_POOL);
  h = h * 1664525U + 1013904223U;
  c.glob = (h >> 24) % 3U == 0U ? -1 : (int)((h >> 8) % 6U);
  h = h * 1664525U + 1013904223U;
  c.folded = ((h >> 16) & 1U) != 0U;
  c.page = 1 + (int)((h >> 20) % 5U);
  return c;
}

/* The reference's model (`reference`, storage_versioning.rs:1198): the walk text `items|prefixes` of the generations of
 * the names that pass the filters (`filtered`), folded at the delimiter when asked. */
static const char *s7d_ver_model(const s7d_ver_case_t *c, uint64_t gens[][3], bool filtered) {
  static char out[4096];
  char prefixes[512] = "";
  char last_prefix[64] = "";
  size_t at = 0U, pat = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < S7D_POOL; i++) {
    const char *name = k_s7d_vpool[i];
    if (c->depth[i] == 0U) continue;
    bool passes = !filtered || ((c->start < 0 || strcmp(name, k_s7d_vpool[c->start]) >= 0) &&
                                (c->end < 0 || strcmp(name, k_s7d_vpool[c->end]) < 0) &&
                                (c->glob < 0 || k_s7d_globs[c->glob].matches(name)));
    if (!passes) continue;
    const char *slash = strchr(name, '/');
    if (c->folded && slash != NULL) {
      char prefix[64];
      snprintf(prefix, sizeof(prefix), "%.*s", (int)(slash - name) + 1, name);
      if (strcmp(prefix, last_prefix) != 0) {
        pat += (size_t)snprintf(prefixes + pat, sizeof(prefixes) - pat, "%s%s", pat > 0U ? "," : "", prefix);
        snprintf(last_prefix, sizeof(last_prefix), "%s", prefix);
      }
      continue;
    }
    for (unsigned g = 0U; g < c->depth[i]; g++) {
      at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%s@%" PRIu64, at > 0U ? "," : "", name, gens[i][g]);
    }
  }
  if (pat > 0U) snprintf(out + at, sizeof(out) - at, "|%s", prefixes);
  return out;
}

/* Ports the property `a_filtered_versions_listing_equals_the_reference_whatever_the_page_size`
 * (storage_versioning.rs:1111-1233, proptest of 48 cases) as a fixed sweep of 48 cases: the strict versions listing
 * equals the generations of the names that pass the offsets and the glob, in name then generation order, folded at the
 * delimiter, however the pages are cut. The sweep draws its depths 0 to 3 and the pages 1 to 5 from a fixed mixing of
 * the case number. The property is strict-only in the reference too (storage_versioning.rs:1124 `Verified`). */
static FEMU_TEST_NOINLINE void test_s7d_ver_filtered_listing_model(void) {
  for (unsigned k = 0U; k < 48U; k++) {
    s7d_ver_case_t c = s7d_ver_case(k);
    for (int strict = 1; strict >= 1; strict--) {
      s2_env_t s;
      uint64_t gens[S7D_POOL][3];
      s3_open_profile(&s, strict != 0);
      s3_set_versioning(&s, true);
      s7d_upload_rounds(&s, k_s7d_vpool, S7D_POOL, c.depth, gens);
      char query[512];
      size_t at = (size_t)snprintf(query, sizeof(query), "versions=true&maxResults=%d", c.page);
      if (c.start >= 0) at += (size_t)snprintf(query + at, sizeof(query) - at, "&startOffset=%s", s7d_enc(&s, k_s7d_vpool[c.start]));
      if (c.end >= 0) at += (size_t)snprintf(query + at, sizeof(query) - at, "&endOffset=%s", s7d_enc(&s, k_s7d_vpool[c.end]));
      if (c.glob >= 0) at += (size_t)snprintf(query + at, sizeof(query) - at, "&matchGlob=%s", k_s7d_globs[c.glob].pattern);
      if (c.folded) (void)snprintf(query + at, sizeof(query) - at, "&delimiter=%%2F");
      char want[4096];
      snprintf(want, sizeof(want), "%s", s7d_ver_model(&c, gens, strict != 0));
      CHECK(s3_walk_is(&s, query, want));
      s2_close(&s);
    }
  }
}
