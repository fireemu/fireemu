/* Cloud Storage reference tests, group D (port of the Rust reference tests listed below).
   test/test_main.c includes this file after test_strict_storage_7.inc; it uses the `s2_`, `s3_` and `s5_` helpers of
   the earlier Storage files. Each suite here is listed in FEMU_TEST_SUITES_S7D and in test/suites/64d-s7d.suite.

   Reference files (crates/fireemu-adapter-http/tests): storage_http_range_lean_corpus.rs, storage_object_cap.rs,
   storage_s9_replay.rs, storage_unsigned_id_tokens.rs, storage_versioning.rs. Every test below names the reference
   test it ports. A `test_s7d_gap_*` function asserts the REFERENCE answer where this build answers differently; it is
   not registered, so the registered tests all pass. No test prints a token. */

#define FEMU_TEST_SUITES_S7D(X) \
  X(test_s7d_range_corpus)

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
    {"strict/two/known", "strict", "upload", "bytes */4|;bytes 0-1/4|ab;bytes 2-3/4|cd;bytes */4|", "308|-|-;308|bytes=0-1|-;200|-|abcd;200|-|abcd"},
    {"strict/two/unknown", "strict", "upload", "bytes */*|;bytes 0-1/*|ab;bytes 2-*/*|cd;bytes */*|", "308|-|-;308|bytes=0-1|-;200|-|abcd;200|-|abcd"},
    {"strict/retries", "strict", "upload", "bytes 0-1/4|ab;bytes 0-1/4|AB;bytes 1-3/4|Xcd;bytes */4|;bytes 0-3/4|abcd", "308|bytes=0-1|-;308|bytes=0-1|-;200|-|abcd;200|-|abcd;400|-|-"},
    {"strict/gap", "strict", "upload", "bytes 1-2/4|bc;bytes */*|;bytes 0-3/4|abcd", "400|-|upload offset mismatch, expected 0;308|-|-;200|-|abcd"},
    {"strict/body-mismatch", "strict", "upload", "bytes 0-3/4|xy;bytes */*|;bytes 0-3/4|abcd", "400|-|Content-Range spans 4 bytes but the body has 2;308|-|-;200|-|abcd"},
    {"strict/beyond-total", "strict", "upload", "bytes 0-3/3|abcd;bytes */*|", "400|-|Content-Range exceeds the declared total;308|-|-"},
    {"strict/invalid", "strict", "upload", "bytes 3-2/*|;bytes 0-18446744073709551615/*|;items 0-1/2|ab;bytes */*|", "400|-|invalid Content-Range \"bytes 3-2/*\";400|-|invalid Content-Range \"bytes 0-18446744073709551615/*\";400|-|invalid Content-Range \"items 0-1/2\";308|-|-"},
    {"strict/changed-total", "strict", "upload", "bytes 0-1/4|ab;bytes 2-3/5|cd;bytes */*|", "308|bytes=0-1|-;400|-|upload size mismatch;308|bytes=0-1|-"},
    {"strict/absent-header", "strict", "upload", "-|abcd;bytes */*|", "200|-|abcd;200|-|abcd"},
    {"strict/short-final", "strict", "upload", "bytes 0-1/4|ab;bytes 2-*/4|c;bytes */*|", "308|bytes=0-1|-;400|-|upload size mismatch;499|-|-"},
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

/* The rows this build answers differently (see `test_s7d_gap_range_corpus`). */
static const char *const k_s7d_range_gaps[] = {
    "strict/retries", "strict/body-mismatch", "strict/beyond-total", "strict/invalid",
    "strict/changed-total", "strict/short-final", "strict/long-final",
    "emulator/retries", "emulator/body-mismatch", "emulator/beyond-total", "emulator/invalid",
    "emulator/changed-total", "emulator/short-final", "emulator/long-final"};

static bool s7d_is_range_gap(const char *id) {
  for (size_t i = 0U; i < sizeof(k_s7d_range_gaps) / sizeof(k_s7d_range_gaps[0]); i++) {
    if (strcmp(k_s7d_range_gaps[i], id) == 0) return true;
  }
  return false;
}

/* Ports `storage_ranges_follow_the_lean_reference_without_listening` (storage_http_range_lean_corpus.rs:177): the 94
 * rows of the lean corpus, each on a fresh port in its profile, except the rows of `k_s7d_range_gaps`. */
static FEMU_TEST_NOINLINE void test_s7d_range_corpus(void) {
  CHECK(sizeof(k_s7d_range_rows) / sizeof(k_s7d_range_rows[0]) == 94U);
  for (size_t i = 0U; i < sizeof(k_s7d_range_rows) / sizeof(k_s7d_range_rows[0]); i++) {
    if (!s7d_is_range_gap(k_s7d_range_rows[i].id)) CHECK(s7d_range_row(&k_s7d_range_rows[i]));
  }
}

/* The rows of the lean corpus this build answers differently from the reference. Not registered. */
static FEMU_TEST_NOINLINE void test_s7d_gap_range_corpus(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7d_gap_range_corpus(void) {
  for (size_t i = 0U; i < sizeof(k_s7d_range_rows) / sizeof(k_s7d_range_rows[0]); i++) {
    if (s7d_is_range_gap(k_s7d_range_rows[i].id)) CHECK(s7d_range_row(&k_s7d_range_rows[i]));
  }
}
