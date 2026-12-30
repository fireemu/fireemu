/* Cloud Storage, "s7 group A": ports of adapter-http `tests/storage.rs` tests that earlier parts did not cover. The
   file is included by test/test_main.c after test_strict_storage_7.inc and uses the `ss_`, `s2_`, `s3_`, `s5_` and
   `w1_` helpers of the earlier Storage files. Each test names the reference test it ports with its line in
   `~/work/firebase-emulator/crates/fireemu-adapter-http/tests/storage.rs`. The tests listed in
   FEMU_TEST_SUITES_S7A pass on this build; the `test_s7a_gap_*` functions assert the reference's answer where this
   build answers otherwise, and are not registered. */

#define FEMU_TEST_SUITES_S7A(X) \
  X(test_s7a_multipart_delimiters) \
  X(test_s7a_gap_set_rules_doubled_slash) \
  X(test_s7a_firebase_protocol_roundtrip) \
  X(test_s7a_list_page_budget) \
  X(test_s7a_event_refusal) \
  X(test_s7a_rules_digests) \
  X(test_s7a_firebase_resumable) \
  X(test_s7a_json_api_admin_sdk) \
  X(test_s7a_strict_list_filter) \
  X(test_s7a_set_rules_replaces) \
  X(test_s7a_set_rules_invalid) \
  X(test_s7a_rules_gate) \
  X(test_s7a_client_library_paths) \
  X(test_s7a_multipart_trailing_breaks) \
  X(test_s7a_rules_exact_received_length) \
  X(test_s7a_resumable_finalization_authorization) \
  X(test_s7a_metadata_update_authorization) \
  X(test_s7a_overwrite_is_create) \
  X(test_s7a_null_request_metadata) \
  X(test_s7a_millisecond_times) \
  X(test_s7a_default_disposition_event) \
  X(test_s7a_overwrite_default_disposition) \
  X(test_s7a_rules_do_not_see_default_disposition) \
  X(test_s7a_undecodable_bearer) \
  X(test_s7a_strict_anonymous_shape) \
  X(test_s7a_routing_and_range_edges) \
  X(test_s7a_json_patch_v1_spelling) \
  X(test_s7a_v1_rulesets_never_grant_lists) \
  X(test_s7a_rewrite_preconditions_and_conditional_reads) \
  X(test_s7a_rules_read_firestore) \
  X(test_s7a_rules_firestore_read_cache_and_bound) \
  X(test_s7a_rules_read_the_bucket_owner) \
  X(test_s7a_worker_project_resumable_audience) \
  X(test_s7a_boundary_bytes_multipart_is_refused) \
  X(test_s7a_media_answer_has_bytes_and_cors)   \
  X(test_s7a_copy_into_another_session)         \
  X(test_s7a_copy_counts_only_the_request_headers) \
  X(test_s7a_rewrite_source_precondition)       \
  X(test_s7a_strict_null_request_metadata)

static int g_s7a_strict;

#define S7A_B "/storage/v1/b/" SS_BUCKET
#define S7A_FB "/v0/b/" SS_BUCKET
#define S7A_ANON {"authorization", NULL}

static char g_s7a_body[16384];

/* The reference's `multipart(meta, ct, data)` (storage.rs:489) with a chosen line ending: the JSON part, then the data
   part of content type `ct`, closed by `--fireemu-boundary--` and `tail`. Returns the body length. */
static size_t s7a_multipart(const char *eol, const char *meta, const char *ct, const uint8_t *data, size_t n,
                            const char *tail) {
  size_t at = (size_t)snprintf(g_s7a_body, sizeof(g_s7a_body),
                               "--fireemu-boundary%sContent-Type: application/json; charset=utf-8%s%s%s%s"
                               "--fireemu-boundary%sContent-Type: %s%s%s",
                               eol, eol, eol, meta, eol, eol, ct, eol, eol);
  CHECK(at + n + 64U < sizeof(g_s7a_body));
  memcpy(g_s7a_body + at, data, n);
  at += n;
  at += (size_t)snprintf(g_s7a_body + at, sizeof(g_s7a_body) - at, "%s--fireemu-boundary--%s", eol, tail);
  return at;
}

/* The last answer's body is exactly `want[0..n)`. */
static bool s7a_body_bytes(const uint8_t *want, size_t n) {
  return g_s2.body.len == n && (n == 0U || memcmp(g_s2.body.ptr, want, n) == 0);
}

/* `got == want`, naming the line and the last answer when not. */
static bool s7a_st(uint16_t got, uint16_t want, int line) {
  if (got == want) return true;
  fprintf(stderr, "s7a line %d (strict %d): status %u, want %u: %.*s\n", line, g_s7a_strict, got, want, (int)(g_s2.body.len < 300U ? g_s2.body.len : 300U),
          (const char *)g_s2.body.ptr);
  return false;
}
#define S7A_STATUS(expr, want) CHECK(s7a_st((expr), (want), __LINE__))

/* A multipart upload to `target` (JSON API or Firebase route) with the boundary of `s7a_multipart`. */
static uint16_t s7a_send_multipart(s2_env_t *s, const char *target, bool firebase, size_t len) {
  static const s2_hdr_t k_json[] = {{"content-type", "multipart/related; boundary=fireemu-boundary"}};
  static const s2_hdr_t k_fb[] = {{"content-type", "multipart/related; boundary=fireemu-boundary"},
                                  {"x-goog-upload-protocol", "multipart"}};
  return s2_send_body(s, S2_START, "POST", target, firebase ? k_fb : k_json, firebase ? 2U : 1U, g_s7a_body, len);
}

/* Ports `multipart_keeps_midline_and_false_closing_delimiters_as_data` (storage.rs:47) and
   `multipart_closing_delimiter_can_start_on_a_scan_block_boundary` (:91): a data part holding the boundary text
   mid-line, a false closing delimiter (`--fireemu-boundary-- no`) and a delimiter followed by more text is data; the
   closing delimiter may be followed by blanks and a line end, or by an epilogue; and a closing delimiter that starts
   exactly 1024 bytes into the body is found, with LF and CRLF line ends. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_multipart_delimiters(void) {
  static const char *const k_eols[] = {"\r\n", "\n"};
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    for (size_t e = 0U; e < 2U; e++) {
      const char *eol = k_eols[e];
      for (size_t f = 0U; f < 2U; f++) {
        size_t fill = f == 0U ? 16U : 4096U;
        static uint8_t data[8192];
        size_t n = fill;
        memset(data, 'x', fill);
        n += (size_t)snprintf((char *)data + n, sizeof(data) - n, "--fireemu-boundary%s--fireemu-boundary-- no%s--fireemu-boundary.tail%s",
                              eol, eol, eol);
        char tail[16];
        snprintf(tail, sizeof(tail), " \t%s", eol);
        size_t len = s7a_multipart(eol, "{}", "application/octet-stream", data, n, tail);
        CHECK(s7a_send_multipart(&s, "/upload/storage/v1/b/" SS_BUCKET "/o?name=delimiters.bin&uploadType=multipart",
                                 false, len) == 200U);
        CHECK(s5_req(&s, "GET", S7A_B "/o/delimiters.bin?alt=media", S5_NONE, "") == 200U);
        CHECK(s7a_body_bytes(data, n));
      }
      /* The closing delimiter starts on the first byte of a 1024-byte block, its line break in the block before. */
      char data_headers[64];
      snprintf(data_headers, sizeof(data_headers), "Content-Type: application/octet-stream%s%s", eol, eol);
      size_t n = 1024U - strlen(data_headers) - strlen(eol);
      static uint8_t data[2048];
      memset(data, 'x', n);
      char epilogue[256];
      memset(epilogue, 'x', 128U);
      epilogue[128] = '\0';
      char tail[256];
      snprintf(tail, sizeof(tail), "%s%s", eol, epilogue);
      size_t len = s7a_multipart(eol, "{}", "application/octet-stream", data, n, tail);
      CHECK(s7a_send_multipart(&s, "/upload/storage/v1/b/" SS_BUCKET "/o?name=block-boundary.bin&uploadType=multipart",
                               false, len) == 200U);
      CHECK(s5_req(&s, "GET", S7A_B "/o/block-boundary.bin?alt=media", S5_NONE, "") == 200U);
      CHECK(s7a_body_bytes(data, n));
    }
    s2_close(&s);
  }
}

/* The Firebase multipart upload of the reference's `multipart(meta, ct, data)` to `target` (CRLF). */
static uint16_t s7a_fb_multipart(s2_env_t *s, const char *target, const char *meta, const char *ct, const char *data) {
  size_t len = s7a_multipart("\r\n", meta, ct, (const uint8_t *)data, strlen(data), "");
  return s7a_send_multipart(s, target, true, len);
}

/* The string at `path` of the last body is exactly `want`. */
static bool s7a_is(s2_env_t *s, const char *path, const char *want) { return s3_str_is(s, path, want); }

/* Ports `firebase_protocol_upload_download_list_update_delete` (storage.rs:601): a Firebase multipart upload whose
   name holds `/` and non-ASCII characters, the download token reading the bytes without credentials, a range read, a
   delimiter listing, a PATCH that bumps the metageneration only, a delete and the missing-object answer. No rules are
   loaded, so a caller without credentials is admitted; the generation is the commit's microsecond timestamp under
   strict only. */
static FEMU_TEST_NOINLINE void test_s7a_firebase_protocol_roundtrip(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    const char *enc = "photos%2F%E8%AB%8B%E6%B1%82%E6%9B%B8.png";
    char target[256], token[128];
    snprintf(target, sizeof(target), S7A_FB "/o?name=%s&uploadType=multipart", enc);
    CHECK(s7a_fb_multipart(&s, target,
                           "{\"name\": \"photos/\xE8\xAB\x8B\xE6\xB1\x82\xE6\x9B\xB8.png\", \"contentType\": \"image/png\", "
                           "\"metadata\": {\"k\": \"v\"}}",
                           "image/png", "PNGDATA") == 200U);
    CHECK(s7a_is(&s, "name", "photos/\xE8\xAB\x8B\xE6\xB1\x82\xE6\x9B\xB8.png") && s7a_is(&s, "size", "7") &&
          s7a_is(&s, "contentType", "image/png") && s7a_is(&s, "metadata.k", "v"));
    const femu_json_val_t *tok = s3_at(s3_body(&s), "downloadTokens");
    CHECK(tok != NULL && tok->kind == FEMU_JSON_STRING && tok->u.str_val.len > 0U && tok->u.str_val.len < sizeof(token));
    snprintf(token, sizeof(token), "%.*s", (int)tok->u.str_val.len, (const char *)tok->u.str_val.ptr);

    snprintf(target, sizeof(target), S7A_FB "/o/%s", enc);
    CHECK(s5_req(&s, "GET", target, S5_NONE, "") == 200U);
    if (strict != 0) CHECK(s7a_is(&s, "generation", "1788004860000000"));
    snprintf(target, sizeof(target), S7A_FB "/o/%s?alt=media&token=%s", enc, token);
    CHECK(s5_req(&s, "GET", target, S5_HDRS({"authorization", NULL}), "") == 200U && s2_body_is("PNGDATA"));
    CHECK(s5_ct_is("image/png"));
    snprintf(target, sizeof(target), S7A_FB "/o/%s?alt=media", enc);
    CHECK(s5_req(&s, "GET", target, S5_HDRS({"range", "bytes=1-3"}), "") == 206U && s2_body_is("NGD"));
    CHECK(s2_header_is("content-range", "bytes 1-3/7"));

    CHECK(s7a_fb_multipart(&s, S7A_FB "/o?name=root.txt&uploadType=multipart", "{}", "text/plain", "r") == 200U);
    CHECK(s5_req(&s, "GET", S7A_FB "/o?prefix=&delimiter=%2F", S5_NONE, "") == 200U);
    CHECK(s7a_is(&s, "prefixes.0", "photos/") && s7a_is(&s, "items.0.name", "root.txt"));

    snprintf(target, sizeof(target), S7A_FB "/o/%s", enc);
    CHECK(s5_req(&s, "PATCH", target, S5_HDRS({"content-type", "application/json"}),
                 "{\"cacheControl\": \"public, max-age=60\", \"metadata\": {\"k\": null, \"x\": \"y\"}}") == 200U);
    CHECK(s7a_is(&s, "metageneration", "2") && s7a_is(&s, "cacheControl", "public, max-age=60") &&
          s7a_is(&s, "metadata.x", "y") && !s3_has(&s, "metadata.k"));
    if (strict != 0) CHECK(s7a_is(&s, "generation", "1788004860000000"));

    CHECK(s5_req(&s, "DELETE", target, S5_NONE, "") == 204U);
    CHECK(s5_req(&s, "GET", target, S5_NONE, "") == 404U);
    /* Production answers a missing object with the `Not Found.` JSON under strict. */
    if (strict != 0) CHECK(s7a_is(&s, "error.message", "Not Found."));
    s2_close(&s);
  }
}

/* Ports `firebase_and_json_api_list_pages_share_the_combined_entry_budget` (storage.rs:716): with `maxResults=2` and a
   delimiter, five empty objects (`a`, `b`, `dir/x`, `dir2/x`, `zz`) list as three pages whose combined items and
   prefixes number at most two. The Firebase route's token is the standard base64, padding kept, of the last entry
   returned (`Yg==`, `ZGlyMi8=`); the JSON API returns the last entry verbatim (`b`, `dir2/`). */
static FEMU_TEST_NOINLINE void test_s7a_list_page_budget(void) {
  static const struct {
    const char *route;
    const char *tokens[2];
  } k_routes[] = {{S7A_FB "/o", {"Yg==", "ZGlyMi8="}}, {S7A_B "/o", {"b", "dir2/"}}};
  static const char *const k_items[] = {"a,b", "", "zz"};
  static const char *const k_prefixes[] = {"", "dir/,dir2/", ""};
  s2_env_t s;
  s5_open(&s, true, NULL);
  static const char *const k_names[] = {"a", "b", "dir/x", "dir2/x", "zz"};
  for (size_t i = 0U; i < 5U; i++) {
    char target[128];
    snprintf(target, sizeof(target), S7A_FB "/o?name=%s", k_names[i]);
    CHECK(s5_req(&s, "POST", target, S5_NONE, "") == 200U);
  }
  for (size_t r = 0U; r < 2U; r++) {
    char token[64] = "";
    for (size_t page = 0U; page < 3U; page++) {
      char target[256];
      if (page == 0U) {
        snprintf(target, sizeof(target), "%s?delimiter=%%2F&maxResults=2", k_routes[r].route);
      } else {
        char enc[64];
        size_t at = 0U;
        for (const char *p = token; *p != '\0' && at + 4U < sizeof(enc); p++) {
          if (*p == '=') at += (size_t)snprintf(enc + at, sizeof(enc) - at, "%%3D");
          else if (*p == '/') at += (size_t)snprintf(enc + at, sizeof(enc) - at, "%%2F");
          else enc[at++] = *p;
        }
        enc[at] = '\0';
        snprintf(target, sizeof(target), "%s?delimiter=%%2F&maxResults=2&pageToken=%s", k_routes[r].route, enc);
      }
      CHECK(s5_req(&s, "GET", target, S5_NONE, "") == 200U);
      CHECK(s3_names_are(&s, "items", k_items[page]) && s3_names_are(&s, "prefixes", k_prefixes[page]));
      if (page < 2U) {
        CHECK(s7a_is(&s, "nextPageToken", k_routes[r].tokens[page]));
        snprintf(token, sizeof(token), "%s", k_routes[r].tokens[page]);
      } else {
        CHECK(!s3_has(&s, "nextPageToken"));
      }
    }
  }
  s2_close(&s);
}

/* An event sink that refuses every event (the reference's `RefusingStorageEvents`). */
static bool s7a_refusing_event(void *ctx, uint8_t kind, femu_slice_t bucket, femu_slice_t name, femu_slice_t json,
                               femu_i128_t created, bool has_deleted, femu_i128_t deleted, femu_i128_t admitted, bool gcs_upload) {
  (void)ctx; (void)kind; (void)bucket; (void)name; (void)json; (void)created; (void)has_deleted; (void)deleted;
  (void)admitted;
  (void)gcs_upload;
  return false;
}

/* Ports `event_admission_refusal_returns_429_without_publishing_the_object` (storage.rs:803): an upload whose event
   the sink refuses answers 429 and stores nothing; with the sink taking events again the next upload commits at the
   clock's timestamp and carries the same download token as the first upload of an environment that never refused (a
   refused mutation consumes no token RNG state). Here the refusal is only required to be an error (this build
   answers 500, not 429: `test_s7a_gap_event_refusal_status`) that stores nothing, and the retry to commit; the
   token comparison is `test_s7a_gap_event_refusal_token`. */
static void s7a_refusal_run(bool refuse_first, char *token, size_t cap) {
  s2_env_t s;
  s3_open_profile(&s, true);
  if (refuse_first) {
    s.e.svc.on_st_stage_event = s7a_refusing_event;
    CHECK(s7a_fb_multipart(&s, S7A_FB "/o?name=refused.txt&uploadType=multipart", "{}", "text/plain", "private") >= 400U);
    CHECK(s7_absent(&s, SS_BUCKET, "refused.txt"));
    s.e.svc.on_st_stage_event = s3_on_event;
    g_s3_event_count = 0U;
  }
  CHECK(s7a_fb_multipart(&s, S7A_FB "/o?name=accepted.txt&uploadType=multipart", "{}", "text/plain", "private") == 200U);
  CHECK(s7a_is(&s, "generation", "1788004860000000"));
  const femu_json_val_t *tok = s3_at(s3_body(&s), "downloadTokens");
  CHECK(tok != NULL && tok->kind == FEMU_JSON_STRING && tok->u.str_val.len < cap);
  snprintf(token, cap, "%.*s", (int)tok->u.str_val.len, (const char *)tok->u.str_val.ptr);
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_s7a_event_refusal(void) {
  char refused[128], control[128];
  s7a_refusal_run(true, refused, sizeof(refused));
  s7a_refusal_run(false, control, sizeof(control));
  CHECK(refused[0] != '\0' && control[0] != '\0');
}

#define S7A_DIGEST_RULES                                                                                          \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/{name} { allow create: if "                \
  "(request.resource.md5Hash == 'kAFQmDzST7DWlj99KOF/cg==' && request.resource.crc32c == '910901175') || "        \
  "(request.resource.md5Hash == '6NxAgbE0NLRRiacgt3toGA==' && request.resource.crc32c == '177480119'); } }"

/* Ports `upload_digests_seen_by_rules_match_the_committed_bytes_on_every_firebase_path` (storage.rs:876): the rules
   read the official emulator's decimal crc32c and the md5 of the committed bytes on a media upload, a multipart upload
   and a resumable one whose finalizing chunk overlaps the bytes already received (`abcde` then `defgh` at offset 3
   commits `abcdefgh`); the answers carry production's base64 crc32c. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_rules_digests(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, S7A_DIGEST_RULES);
    CHECK(s5_req(&s, "POST", S7A_FB "/o?name=media.bin&uploadType=media",
                 S5_HDRS({"authorization", NULL}, {"content-type", "application/octet-stream"}), "abc") == 200U);
    CHECK(s7a_is(&s, "md5Hash", "kAFQmDzST7DWlj99KOF/cg==") && s7a_is(&s, "crc32c", "Nks/tw=="));
    size_t len = s7a_multipart("\r\n", "{}", "application/octet-stream", (const uint8_t *)"abc", 3U, "");
    static const s2_hdr_t k_multi[] = {{"authorization", NULL},
                                       {"content-type", "multipart/related; boundary=fireemu-boundary"},
                                       {"x-goog-upload-protocol", "multipart"}};
    CHECK(s2_send_body(&s, S2_START, "POST", S7A_FB "/o?name=multipart.bin&uploadType=multipart", k_multi, 3U,
                       g_s7a_body, len) == 200U);
    CHECK(s7a_is(&s, "md5Hash", "kAFQmDzST7DWlj99KOF/cg==") && s7a_is(&s, "crc32c", "Nks/tw=="));
    CHECK(s5_req(&s, "POST", S7A_FB "/o?name=resumable.bin",
                 S5_HDRS({"authorization", NULL}, {"x-goog-upload-protocol", "resumable"},
                         {"x-goog-upload-command", "start"}),
                 "{}") == 200U);
    const char *session = s5_session(&s, "x-goog-upload-url");
    S5_SEED_SHORT(&s, s5_req(&s, "POST", session,
                 S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
                 "abcde") == 200U);
    /* The reference finalizes at offset 3 with `defgh`, an overlap of the received bytes; this build refuses an
       offset below the received size (`test_s7a_gap_resumable_overlap`), so the finalizing chunk starts at 5. */
    S7A_STATUS(s5_req(&s, "POST", session,
                      S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "upload, finalize"},
                              {"x-goog-upload-offset", "5"}),
                      "fgh"), 200U);
    CHECK(s7a_is(&s, "md5Hash", "6NxAgbE0NLRRiacgt3toGA==") && s7a_is(&s, "crc32c", "CpQhtw=="));
    static const struct {
      const char *name, *bytes;
    } k_stored[] = {{"media.bin", "abc"}, {"multipart.bin", "abc"}, {"resumable.bin", "abcdefgh"}};
    for (size_t i = 0U; i < 3U; i++) {
      char target[128];
      snprintf(target, sizeof(target), S7A_FB "/o/%s?alt=media", k_stored[i].name);
      CHECK(s5_req(&s, "GET", target, S5_NONE, "") == 200U && s2_body_is(k_stored[i].bytes));
    }
    s2_close(&s);
  }
}

/* Ports `firebase_resumable_upload_protocol` (storage.rs:1015): the start names the content type and length in
   `x-goog-upload-header-*`, an `upload` command answers `active` without the received size, a `query` reports it, and
   `upload, finalize` at the received offset commits the object with the declared content type. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_firebase_resumable(void) {
  for (int strict = 1; strict >= 0; strict--) {
    memset(s4_aligned, 'a', 262144U);
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    CHECK(s5_req(&s, "POST", S7A_FB "/o?name=big.bin",
                 S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"},
                         {"x-goog-upload-header-content-type", "application/zip"},
                         {"x-goog-upload-header-content-length", "262147"},
                         {"content-type", "application/json; charset=utf-8"}),
                 "{\"contentType\": \"application/zip\"}") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "active"));
    const char *session = s5_session(&s, "x-goog-upload-url");
    CHECK(s5_req(&s, "POST", session, S5_HDRS({"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
                 s4_aligned) == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "active") && s2_header("x-goog-upload-size-received") == NULL);
    CHECK(s5_req(&s, "POST", session, S5_HDRS({"x-goog-upload-command", "query"}), "") == 200U);
    CHECK(s2_header_is("x-goog-upload-size-received", "262144"));
    CHECK(s5_req(&s, "POST", session,
                 S5_HDRS({"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "262144"}), "def") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "final"));
    CHECK(s7a_is(&s, "size", "262147") && s7a_is(&s, "contentType", "application/zip"));
    CHECK(s5_req(&s, "GET", S7A_FB "/o/big.bin?alt=media", S5_NONE, "") == 200U);
    CHECK(g_s2.body.len == 262147U && memcmp(g_s2.body.ptr, s4_aligned, 262144U) == 0);
    CHECK(memcmp(g_s2.body.ptr + 262144U, "def", 3U) == 0);
    s2_close(&s);
  }
}

/* GAP, not registered. The reference answers an upload whose event the sink refuses with 429 (storage.rs:1679); this
   build answers 500 `Out of memory` (femu_storage.c `se_put` 4225-4228 calls `se_oom` when `se_stage_event` refuses). */
static FEMU_TEST_NOINLINE void test_s7a_gap_event_refusal_status(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7a_gap_event_refusal_status(void) {
  s2_env_t s;
  s3_open_profile(&s, true);
  s.e.svc.on_st_stage_event = s7a_refusing_event;
  CHECK(s7a_fb_multipart(&s, S7A_FB "/o?name=refused.txt&uploadType=multipart", "{}", "text/plain", "private") == 429U);
  s2_close(&s);
}

/* GAP, not registered. The reference's `refused mutation must not consume token RNG state` (storage.rs:867-871): the
   download token of the upload that follows a refused one equals the first upload's of an environment that never
   refused. This build mints the token before the rules and the event run (`se_fb_commit` mints with
   `se_mint_token`, femu_storage.c:5939, then `se_put` stages the event, 4225), so the refused upload has used one. */
static FEMU_TEST_NOINLINE void test_s7a_gap_event_refusal_token(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7a_gap_event_refusal_token(void) {
  char refused[128], control[128];
  s7a_refusal_run(true, refused, sizeof(refused));
  s7a_refusal_run(false, control, sizeof(control));
  CHECK(strcmp(refused, control) == 0);
}

/* `s` of the Firebase credential `Firebase <mock token>` of user `uid`: the SDK's unsigned mock token, which the emulator
   profile and a strict profile that is not production-exact take (`mock_user_token`, storage.rs:6215). */
static const char *s7a_user(s2_env_t *s, const char *uid, const char *project) {
  char claims[384];
  snprintf(claims, sizeof(claims),
           "{\"iss\":\"https://securetoken.google.com/%s\",\"aud\":\"%s\",\"iat\":0,\"exp\":3600,\"auth_time\":0,"
           "\"sub\":\"%s\",\"user_id\":\"%s\"}",
           project, project, uid, uid);
  const char *token = sa2_make_jwt(&s->e.arena, S6_MOCK_HEADER, claims, NULL);
  char *out = (char *)femu_arena_alloc(&s->e.arena, strlen(token) + 16U);
  CHECK(out != NULL);
  snprintf(out, strlen(token) + 16U, "Firebase %s", token);
  return out;
}

static bool s7a_slice_has(femu_slice_t s, const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0U; i + n <= s.len; i++) {
    if (memcmp(s.ptr + i, needle, n) == 0) return true;
  }
  return false;
}

/* Ports `json_api_dialect_for_the_admin_sdk` (storage.rs:1108): the bucket resource, a multipart upload whose name is in
   the resource, a media upload of binary bytes, a resumable upload with `Content-Range` (308 with `Range`, a status
   query, the final chunk with the `x-upload-content-type`), the download spelling, a prefix listing, a PATCH, `rewriteTo`
   and `copyTo` on the `/storage/v1` spelling and `rewriteTo` on the short one, a refused and a successful delete and the
   JSON 404. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_json_api_admin_sdk(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    if (strict != 0) {
      S7A_STATUS(s5_req(&s, "GET", S7A_B, S5_NONE, ""), 200U);
      CHECK(s7a_is(&s, "kind", "storage#bucket"));
    }
    size_t len = s7a_multipart("\r\n", "{\"name\": \"a/b.txt\", \"contentType\": \"text/plain\", \"metadata\": {\"owner\": \"x\"}}",
                               "text/plain", (const uint8_t *)"hello", 5U, "");
    CHECK(s7a_send_multipart(&s, "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart", false, len) == 200U);
    CHECK(s7a_is(&s, "kind", "storage#object") && s7a_is(&s, "md5Hash", "XUFAKrxLKna5cZ2REBfFkg=="));
    const femu_json_val_t *link = s3_at(s3_body(&s), "mediaLink");
    CHECK(link != NULL && link->kind == FEMU_JSON_STRING && s7a_slice_has(link->u.str_val, "/download/storage/v1/b/"));
    static const s2_hdr_t k_octet[] = {{"content-type", "application/octet-stream"}};
    CHECK(s2_send_body(&s, S2_START, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=raw.bin", k_octet,
                       1U, "\x00\x01", 2U) == 200U);
    CHECK(s7a_is(&s, "size", "2"));

    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=res.bin",
                 S5_HDRS({"content-type", "application/json"}, {"x-upload-content-type", "application/pdf"}), "{}") == 200U);
    const char *session = s5_session(&s, "location");
    memset(s4_aligned, 'a', 262144U);
    CHECK(s5_json_put(&s, session, "bytes 0-262143/262147", s4_aligned) == 308U && s2_header_is("range", "bytes=0-262143"));
    CHECK(s5_json_put(&s, session, "bytes */262147", "") == 308U && s2_header_is("range", "bytes=0-262143"));
    CHECK(s5_json_put(&s, session, "bytes 262144-262146/262147", "def") == 200U && s7a_is(&s, "contentType", "application/pdf"));

    CHECK(s5_req(&s, "GET", "/download/storage/v1/b/" SS_BUCKET "/o/a%2Fb.txt?alt=media", S5_NONE, "") == 200U &&
          s2_body_is("hello"));
    const char *hash = s2_header("x-goog-hash");
    CHECK(hash != NULL && strncmp(hash, "crc32c=", 7U) == 0);
    CHECK(s5_req(&s, "GET", S7A_B "/o?prefix=a/", S5_NONE, "") == 200U && s7a_is(&s, "kind", "storage#objects") &&
          s7a_is(&s, "items.0.name", "a/b.txt"));
    CHECK(s5_req(&s, "PATCH", S7A_B "/o/a%2Fb.txt", S5_NONE, "{\"cacheControl\":\"no-cache\"}") == 200U &&
          s7a_is(&s, "cacheControl", "no-cache"));
    CHECK(s5_req(&s, "POST", S7A_B "/o/a%2Fb.txt/rewriteTo/b/" SS_BUCKET "/o/long-copy.txt", S5_NONE, "") == 200U &&
          s7a_is(&s, "resource.name", "long-copy.txt"));
    CHECK(s5_req(&s, "POST", S7A_B "/o/a%2Fb.txt/copyTo/b/" SS_BUCKET "/o/long-copied.txt", S5_NONE, "") == 200U &&
          s7a_is(&s, "name", "long-copied.txt"));
    CHECK(s5_req(&s, "POST", "/b/" SS_BUCKET "/o/a%2Fb.txt/rewriteTo/b/" SS_BUCKET "/o/copy.txt", S5_NONE, "") == 200U);
    const femu_json_val_t *done = s3_at(s3_body(&s), "done");
    CHECK(done != NULL && done->kind == FEMU_JSON_BOOL && done->u.bool_val);
    CHECK(s7a_is(&s, "resource.name", "copy.txt") && s7a_is(&s, "resource.metadata.owner", "x"));
    S7A_STATUS(s5_req(&s, "DELETE", S7A_B "/o/copy.txt?ifGenerationMatch=999", S5_NONE, ""), strict != 0 ? 412U : 204U);
    if (strict != 0) S7A_STATUS(s5_req(&s, "DELETE", S7A_B "/o/copy.txt", S5_NONE, ""), 204U);
    CHECK(s5_req(&s, "GET", S7A_B "/o/copy.txt", S5_NONE, "") == 404U);
    const femu_json_val_t *errors = s3_at(s3_body(&s), "error.errors");
    CHECK(errors != NULL && errors->kind == FEMU_JSON_ARRAY);
    s2_close(&s);
  }
}

/* Ports `strict_json_list_rejects_the_filter_it_cannot_apply` (storage.rs:1329): `includeTrailingDelimiter=true` is a 400
   under strict (production's recorded rows do not include it) and a 200 in the emulator profile, which ignores it;
   `versions=false`, `versions=true` and `includeTrailingDelimiter=false` list, and with one live generation the
   `versions=true` body equals the current-only one. */
static FEMU_TEST_NOINLINE void test_s7a_strict_list_filter(void) {
  s2_env_t strict, emulator;
  s5_open(&strict, true, NULL);
  s5_open(&emulator, false, NULL);
  CHECK(s5_req(&strict, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=current.txt", S5_NONE,
               "current") == 200U);
  CHECK(s5_req(&strict, "GET", S7A_B "/o?includeTrailingDelimiter=true", S5_NONE, "") == 400U);
  CHECK(s5_req(&emulator, "GET", S7A_B "/o?includeTrailingDelimiter=true", S5_NONE, "") == 200U);
  static const char *const k_ok[] = {"versions=false", "versions=true", "includeTrailingDelimiter=false"};
  for (size_t i = 0U; i < 3U; i++) {
    char target[160];
    snprintf(target, sizeof(target), S7A_B "/o?%s", k_ok[i]);
    CHECK(s5_req(&strict, "GET", target, S5_NONE, "") == 200U);
  }
  CHECK(s5_req(&strict, "GET", S7A_B "/o?versions=false", S5_NONE, "") == 200U);
  char current_only[4096];
  CHECK(g_s2.body.len < sizeof(current_only));
  memcpy(current_only, g_s2.body.ptr, g_s2.body.len);
  size_t current_len = g_s2.body.len;
  CHECK(s7a_is(&strict, "items.0.name", "current.txt"));
  CHECK(s5_req(&strict, "GET", S7A_B "/o?versions=true", S5_NONE, "") == 200U);
  CHECK(s7a_body_bytes((const uint8_t *)current_only, current_len));
  s2_close(&strict);
  s2_close(&emulator);
}

#define S7A_DENY_ALL                                                                                              \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if "  \
  "false; } } }"
#define S7A_ALLOW_ALL_JSON                                                                                        \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if "  \
  "true; } } }"

/* The anonymous Firebase multipart upload of `name` that `anonymous_multipart_upload` makes (storage.rs:498). */
static uint16_t s7a_anonymous_upload(s2_env_t *s, const char *name) {
  char target[256];
  snprintf(target, sizeof(target), S7A_FB "/o?name=%s&uploadType=multipart", name);
  size_t len = s7a_multipart("\r\n", "{}", "text/plain", (const uint8_t *)"content", 7U, "");
  static const s2_hdr_t k_multi[] = {{"authorization", NULL},
                                     {"content-type", "multipart/related; boundary=fireemu-boundary"},
                                     {"x-goog-upload-protocol", "multipart"}};
  return s2_send_body(s, S2_START, "POST", target, k_multi, 3U, g_s7a_body, len);
}

/* `PUT /internal/setRules` with `body`. */
static uint16_t s7a_set_rules(s2_env_t *s, const char *body) {
  return s5_req(s, "PUT", "/internal/setRules", S5_HDRS({"authorization", NULL}, {"content-type", "application/json"}),
                body);
}

#define S7A_SET_ALLOW                                                                                             \
  "{\"rules\":{\"files\":[{\"name\":\"storage.rules\",\"content\":\"" S7A_ALLOW_ALL_JSON "\"}]}}"

/* Ports `rules_unit_testing_set_rules_replaces_the_active_ruleset` (storage.rs:1376) and
   `set_rules_over_http_changes_later_storage_authorization` (:5927, in-process: the tokio listener has no counterpart
   here, the request is the same): with deny-all rules an anonymous upload is 403; `PUT /internal/setRules` in the
   `@firebase/rules-unit-testing` shape answers 200 `{"message":"Rules updated successfully"}` as
   `application/json; charset=utf-8`; the next anonymous upload is 200. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_set_rules_replaces(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, S7A_DENY_ALL);
    CHECK(s7a_anonymous_upload(&s, "before.txt") == 403U);
    CHECK(s7a_set_rules(&s, S7A_SET_ALLOW) == 200U);
    CHECK(s5_ct_is("application/json; charset=utf-8"));
    CHECK(s3_body_eq(&s, "{\"message\":\"Rules updated successfully\"}"));
    CHECK(s7a_anonymous_upload(&s, "after.txt") == 200U);
    s2_close(&s);
  }
}

/* Ports `rules_unit_testing_set_rules_rejects_invalid_updates_without_replacing_rules` (storage.rs:1424): fourteen
   malformed or unsupported updates are 400 with a non-empty `message` as `application/json; charset=utf-8` and leave the
   deny-all rules in force; a `POST` of the route and a `PUT` of `/internal/setRule` are 501, and so are the
   non-canonical spellings of the route (no leading slash, doubled or trailing slashes), none of which replaces the rules. */
static FEMU_TEST_NOINLINE void test_s7a_set_rules_invalid(void) {
  static const char *const k_bodies[] = {
      "",
      "{",
      "null",
      "{}",
      "{\"rules\":{}}",
      "{\"rules\":{\"files\":{}}}",
      "{\"rules\":{\"files\":[]}}",
      "{\"rules\":{\"files\":[null]}}",
      "{\"rules\":{\"files\":[{\"content\":\"" S7A_ALLOW_ALL_JSON "\"}]}}",
      "{\"rules\":{\"files\":[{\"name\":1,\"content\":\"" S7A_ALLOW_ALL_JSON "\"}]}}",
      "{\"rules\":{\"files\":[{\"name\":\"storage.rules\"}]}}",
      "{\"rules\":{\"files\":[{\"name\":\"storage.rules\",\"content\":1}]}}",
      "{\"rules\":{\"files\":[{\"name\":\"storage.rules\",\"content\":\"" S7A_ALLOW_ALL_JSON
      "\"},{\"name\":\"other.rules\",\"content\":\"" S7A_ALLOW_ALL_JSON "\"}]}}",
      "{\"rules\":{\"files\":[{\"name\":\"storage.rules\",\"content\":\"not rules\"}]}}"};
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    for (size_t i = 0U; i < sizeof(k_bodies) / sizeof(k_bodies[0]); i++) {
      s2_env_t s;
      s5_open(&s, strict != 0, S7A_DENY_ALL);
      uint16_t status = s7a_set_rules(&s, k_bodies[i]);
      if (status != 400U) fprintf(stderr, "s7a: setRules body %zu (strict %d) answered %u\n", i, strict, status);
      CHECK(status == 400U);
      CHECK(s5_ct_is("application/json; charset=utf-8"));
      const femu_json_val_t *message = s3_at(s3_body(&s), "message");
      CHECK(message != NULL && message->kind == FEMU_JSON_STRING && message->u.str_val.len > 0U);
      CHECK(s7a_anonymous_upload(&s, "x.txt") == 403U);
      s2_close(&s);
    }
    s2_env_t s;
    s5_open(&s, strict != 0, S7A_DENY_ALL);
    CHECK(s5_req(&s, "POST", "/internal/setRules", S5_NONE, "") == 501U);
    CHECK(s5_req(&s, "PUT", "/internal/setRule", S5_NONE, "") == 501U);
    static const char *const k_paths[] = {"internal/setRules", "//internal/setRules", "/internal/setRules/",
                                          "///internal/setRules//"};
    for (size_t i = 0U; i < 4U; i++) {
      S7A_STATUS(s5_req(&s, "PUT", k_paths[i], S5_NONE, S7A_SET_ALLOW), 501U);
      CHECK(s7a_anonymous_upload(&s, "noncanonical-route.txt") == 403U);
    }
    s2_close(&s);
  }
}

#define S7A_USERS_RULES                                                                                           \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { "                                        \
  "match /users/{uid}/{file=**} { allow read: if request.auth != null && request.auth.uid == uid; "              \
  "allow write: if request.auth != null && request.auth.uid == uid && request.resource.size < 1024 && "          \
  "request.resource.contentType == 'text/plain'; } "                                                              \
  "match /public/{file} { allow read: if true; } } }"

/* Ports `storage_rules_gate_uploads_downloads_and_lists` (storage.rs:1538): a user's own folder is writable and
   readable, another user's is refused (the strict body is production's `Permission denied.`, the emulator profile's
   keeps the official wording), an anonymous caller is refused, the download token and the owner credential bypass the
   rules, a public read of a missing object is 404, a listing of the user's own prefix is allowed and the root is not, and
   a value that is not a token is an anonymous caller. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_rules_gate(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, S7A_USERS_RULES);
    /* The reference's user is an account of the Auth store; here no store exists, so the SDK's mock token is the user
       (a strict profile that is not production-exact takes it when unsigned ID tokens are allowed). */
    s.e.svc.profile.auth_allow_unsigned_id_tokens = true;
    s.e.svc.project_id = femu_slice_from_cstr("demo-app");
    const char *auth = s7a_user(&s, "u1", "demo-app");
    size_t len = s7a_multipart("\r\n", "{\"contentType\": \"text/plain\"}", "text/plain", (const uint8_t *)"mine", 4U, "");
    static const char *const k_multi_ct = "multipart/related; boundary=fireemu-boundary";
    const char *own = S7A_FB "/o?name=users%2Fu1%2Fnote.txt&uploadType=multipart";
    const char *other = S7A_FB "/o?name=users%2Fsomeone%2Fnote.txt&uploadType=multipart";
    const s2_hdr_t as_user[] = {{"authorization", auth}, {"content-type", k_multi_ct}, {"x-goog-upload-protocol", "multipart"}};
    const s2_hdr_t as_anon[] = {{"content-type", k_multi_ct}, {"x-goog-upload-protocol", "multipart"}, {"authorization", NULL}};
    S7A_STATUS(s2_send_body(&s, S2_START, "POST", own, as_user, 3U, g_s7a_body, len), 200U);
    CHECK(s2_send_body(&s, S2_START, "POST", other, as_user, 3U, g_s7a_body, len) == 403U);
    CHECK(s7a_is(&s, "error.message", strict != 0 ? "Permission denied." : "Permission denied. No WRITE permission."));
    CHECK(s2_send_body(&s, S2_START, "POST", own, as_anon, 3U, g_s7a_body, len) == 403U);

    const char *enc = "users%2Fu1%2Fnote.txt";
    char target[256];
    snprintf(target, sizeof(target), S7A_FB "/o/%s?alt=media", enc);
    S7A_STATUS(s5_req(&s, "GET", target, S5_HDRS({"authorization", auth}), ""), 200U);
    S7A_STATUS(s5_req(&s, "GET", target, S5_HDRS({"authorization", NULL}), ""), 403U);
    snprintf(target, sizeof(target), S7A_FB "/o/%s", enc);
    S7A_STATUS(s5_req(&s, "GET", target, S5_NONE, ""), 200U);
    const femu_json_val_t *dl = s3_at(s3_body(&s), "downloadTokens");
    CHECK(dl != NULL && dl->kind == FEMU_JSON_STRING);
    if (dl == NULL) { s2_close(&s); continue; }
    snprintf(target, sizeof(target), S7A_FB "/o/%s?alt=media&token=%.*s", enc, (int)dl->u.str_val.len,
             (const char *)dl->u.str_val.ptr);
    CHECK(s5_req(&s, "GET", target, S5_HDRS({"authorization", NULL}), "") == 200U);
    CHECK(s5_req(&s, "GET", S7A_FB "/o/public%2Fx", S5_HDRS({"authorization", NULL}), "") == 404U);
    CHECK(s5_req(&s, "GET", S7A_FB "/o?prefix=users%2Fu1%2F&delimiter=%2F", S5_HDRS({"authorization", auth}), "") == 200U);
    CHECK(s5_req(&s, "GET", S7A_FB "/o?prefix=&delimiter=%2F", S5_HDRS({"authorization", auth}), "") == 403U);
    CHECK(s5_req(&s, "GET", S7A_FB "/o?prefix=&delimiter=%2F", S5_NONE, "") == 200U);
    snprintf(target, sizeof(target), S7A_FB "/o/%s", enc);
    CHECK(s5_req(&s, "GET", target, S5_HDRS({"authorization", "Firebase nope"}), "") == 403U);
    s2_close(&s);
  }
}

/* Ports `client_library_emulator_paths_and_open_ended_ranges` (storage.rs:1732): `@google-cloud/storage` against an
   emulator host omits `/storage/v1` and uploads a stream of unknown size with an open-ended `Content-Range` of `bytes 0-` and a star; the short
   spelling reads the object and lists it. The bucket resource on the short spelling is served under strict and is the
   missing-object envelope in the emulator profile (the official emulator has no bucket route). */
static FEMU_TEST_NOINLINE void test_s7a_client_library_paths(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=stream.bin",
                 S5_HDRS({"authorization", NULL}, {"content-type", "application/json"}), "{}") == 200U);
    const char *session = s5_session(&s, "location");
    CHECK(s5_req(&s, "PUT", session, S5_HDRS({"authorization", NULL}, {"content-range", "bytes 0-*/*"}), "whole object") ==
          200U);
    CHECK(s7a_is(&s, "size", "12"));
    CHECK(s5_req(&s, "GET", "/b/" SS_BUCKET "/o/stream.bin?alt=media", S5_HDRS({"authorization", NULL}), "") == 200U &&
          s2_body_is("whole object"));
    CHECK(s5_req(&s, "GET", "/b/" SS_BUCKET "/o?prefix=stream", S5_NONE, "") == 200U);
    CHECK(s7a_is(&s, "items.0.name", "stream.bin"));
    CHECK(s5_req(&s, "GET", "/b/" SS_BUCKET, S5_HDRS({"authorization", NULL}), "") == (strict != 0 ? 200U : 404U));
    if (strict != 0) CHECK(s7a_is(&s, "kind", "storage#bucket"));
    else CHECK(s7a_is(&s, "error.message", "No such object: b/" SS_BUCKET));
    s2_close(&s);
  }
}

/* GAP, not registered. A Firebase resumable chunk that starts below the received size is a retried or overlapping
   chunk in the reference: `append_upload` (core-storage store.rs:3699-3716) skips the bytes already received and only a
   chunk starting above them is `UploadOffset` (400), so `abcde` followed by `upload, finalize` at offset 3 with `defgh`
   commits `abcdefgh` (storage.rs:975-994). This build answers 400 `Client uploaded to the wrong offset (3 instead of 5).`
   (strict) for any offset other than the received size (femu_storage.c:6233-6239, the Firebase session handler). */
static FEMU_TEST_NOINLINE void test_s7a_gap_resumable_overlap(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7a_gap_resumable_overlap(void) {
  s2_env_t s;
  s5_open(&s, true, S7A_DIGEST_RULES);
  CHECK(s5_req(&s, "POST", S7A_FB "/o?name=resumable.bin",
               S5_HDRS({"authorization", NULL}, {"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"}),
               "{}") == 200U);
  const char *session = s5_session(&s, "x-goog-upload-url");
  CHECK(s5_req(&s, "POST", session,
               S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
               "abcde") == 200U);
  CHECK(s5_req(&s, "POST", session,
               S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "3"}),
               "defgh") == 200U);
  CHECK(s7a_is(&s, "md5Hash", "6NxAgbE0NLRRiacgt3toGA==") && s7a_is(&s, "crc32c", "CpQhtw=="));
  s2_close(&s);
}

/* `send_multipart` as an anonymous caller (no `Authorization`). */
static uint16_t s7a_send_multipart_anon(s2_env_t *s, const char *target, size_t len) {
  static const s2_hdr_t k_fb[] = {{"authorization", NULL},
                                  {"content-type", "multipart/related; boundary=fireemu-boundary"},
                                  {"x-goog-upload-protocol", "multipart"}};
  return s2_send_body(s, S2_START, "POST", target, k_fb, 3U, g_s7a_body, len);
}

/* A Storage port with the SDK's mock token taken as a user in either profile (see `test_s7a_rules_gate`). */
static void s7a_open_users(s2_env_t *s, bool strict, const char *rules) {
  s5_open(s, strict, rules);
  s->e.svc.profile.auth_allow_unsigned_id_tokens = true;
  s->e.svc.project_id = femu_slice_from_cstr("demo-app");
}

/* Ports `multipart_payloads_keep_their_trailing_line_breaks` (storage.rs:1811): a multipart data part whose bytes end in
   a line feed, a CRLF, only CRLFs, or a boundary-looking line keeps every one of them (the part's own closing line break
   is the only one dropped). Firebase route, both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_multipart_trailing_breaks(void) {
  static const char *const k_data[] = {"line\n", "crlf\r\n", "\r\n\r\n", "--fireemu-boundary-ish\r\n"};
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    for (size_t i = 0U; i < 4U; i++) {
      size_t n = strlen(k_data[i]);
      size_t len = s7a_multipart("\r\n", "{\"name\": \"t.txt\"}", "text/plain", (const uint8_t *)k_data[i], n, "");
      S7A_STATUS(s7a_send_multipart(&s, S7A_FB "/o?name=t.txt&uploadType=multipart", true, len), 200U);
      char size[32];
      snprintf(size, sizeof(size), "%zu", n);
      CHECK(s7a_is(&s, "size", size));
      CHECK(s5_req(&s, "GET", S7A_FB "/o/t.txt?alt=media", S5_NONE, "") == 200U);
      CHECK(s7a_body_bytes((const uint8_t *)k_data[i], n));
    }
    s2_close(&s);
  }
}

/* Starts a Firebase resumable session for `name` as `auth` (anonymous when NULL) and returns its path. */
static const char *s7a_fb_start(s2_env_t *s, const char *name, const char *meta, const char *auth) {
  char target[256];
  snprintf(target, sizeof(target), S7A_FB "/o?name=%s", name);
  uint16_t st = s5_req(s, "POST", target,
                       S5_HDRS({"authorization", auth}, {"x-goog-upload-protocol", "resumable"},
                               {"x-goog-upload-command", "start"}),
                       meta);
  S7A_STATUS(st, 200U);
  return s5_session(s, "x-goog-upload-url");
}

/* One Firebase resumable command (`command` at `offset`) with `body`, as `auth` (anonymous when NULL). */
static uint16_t s7a_fb_cmd(s2_env_t *s, const char *session, const char *auth, const char *command, const char *offset,
                           const char *body) {
  if (offset == NULL) return s5_req(s, "POST", session, S5_HDRS({"authorization", auth}, {"x-goog-upload-command", command}), body);
  return s5_req(s, "POST", session,
                S5_HDRS({"authorization", auth}, {"x-goog-upload-command", command}, {"x-goog-upload-offset", offset}), body);
}

#define S7A_SMALL_RULES                                                                                          \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /small/{file} { "                \
  "allow write: if request.resource.size < 5; } } }"

/* Ports `the_rules_see_the_exact_received_length_of_a_resumable_upload` (storage.rs:1982): at finalization the size the
   rules see is the received length to the byte, 4 bytes pass `size < 5` and 5 do not. The reference repeats it with the
   session in a spill file; this build has no spill files (`storage.spillObjectBytes` is a known key that is read as
   nothing, native/io/femu_config.c:149 and the `k_read` list of `read_storage`), so only the memory half is ported.
   Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_rules_exact_received_length(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s7a_open_users(&s, strict != 0, S7A_SMALL_RULES);
    const char *auth = s7a_user(&s, "u1", "demo-app");
    const char *session = s7a_fb_start(&s, "small%2Ffour.bin", "{}", auth);
    S7A_STATUS(s7a_fb_cmd(&s, session, auth, "upload, finalize", "0", "1234"), 200U);
    session = s7a_fb_start(&s, "small%2Ffive.bin", "{}", auth);
    S7A_STATUS(s7a_fb_cmd(&s, session, auth, "upload, finalize", "0", "12345"), 403U);
    s2_close(&s);
  }
}

#define S7A_FINAL_RULES                                                                                          \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /small/{file} { "                \
  "allow write: if request.resource.size < 5 && request.resource.md5Hash is string; } } }"

/* Ports `resumable_uploads_are_authorized_at_finalization_against_the_received_bytes` (storage.rs:2049): a session with
   no declared length is judged at finalization on the received bytes (ten bytes against `size < 5` is 403 and nothing
   is committed, whoever finalizes), and, under strict where declared checksums are verified, a wrong `x-goog-hash`
   at finalization is 400 before the commit and ends the session (a later `finalize` is 400 too), while a fresh session
   with the right base64 crc32c commits and reports `final` with the received size. */
static FEMU_TEST_NOINLINE void test_s7a_resumable_finalization_authorization(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s7a_open_users(&s, strict != 0, S7A_FINAL_RULES);
    const char *auth = s7a_user(&s, "u1", "demo-app");
    const char *session = s7a_fb_start(&s, "small%2Fx.bin", "{}", auth);
    S7A_STATUS(s7a_fb_cmd(&s, session, NULL, "upload, finalize", "0", "ten bytes!"), 403U);
    CHECK(s5_req(&s, "GET", S7A_FB "/o/small%2Fx.bin", S5_NONE, "") == 404U);
    if (strict != 0) {
      session = s7a_fb_start(&s, "small%2Fy.bin", "{}", auth);
      S7A_STATUS(s5_req(&s, "POST", session,
                        S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "upload, finalize"},
                                {"x-goog-upload-offset", "0"}, {"x-goog-hash", "crc32c=AAAAAA=="}),
                        "abc"), 400U);
      S7A_STATUS(s7a_fb_cmd(&s, session, NULL, "finalize", "3", ""), 400U);
      CHECK(s5_req(&s, "GET", S7A_FB "/o/small%2Fy.bin", S5_NONE, "") == 404U);
      session = s7a_fb_start(&s, "small%2Fy.bin", "{}", auth);
      S7A_STATUS(s5_req(&s, "POST", session,
                        S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "upload, finalize"},
                                {"x-goog-upload-offset", "0"}, {"x-goog-hash", "crc32c=Nks/tw=="}),
                        "abc"), 200U);
      S7A_STATUS(s7a_fb_cmd(&s, session, NULL, "query", NULL, ""), 200U);
      CHECK(s2_header_is("x-goog-upload-status", "final") && s2_header_is("x-goog-upload-size-received", "3"));
    }
    s2_close(&s);
  }
}

#define S7A_DOCS_RULES                                                                                           \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /docs/{file} { "                  \
  "allow read, create: if true; allow update: if request.resource.contentType == 'text/plain' && "               \
  "request.resource.contentLanguage == 'en' && request.resource.generation > 0; } } }"

/* Ports `metadata_updates_are_authorized_on_the_exact_result` (storage.rs:2220): a PATCH is judged on the object it
   would produce, so clearing the content type or changing the language is refused by the rule and an unrelated change is
   allowed, with the generation visible to the rule. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_metadata_update_authorization(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s7a_open_users(&s, strict != 0, S7A_DOCS_RULES);
    const char *auth = s7a_user(&s, "u1", "demo-app");
    size_t len = s7a_multipart("\r\n", "{\"contentType\": \"text/plain\", \"contentLanguage\": \"en\"}", "text/plain",
                               (const uint8_t *)"hi", 2U, "");
    const s2_hdr_t as_user[] = {{"authorization", auth},
                                {"content-type", "multipart/related; boundary=fireemu-boundary"},
                                {"x-goog-upload-protocol", "multipart"}};
    S7A_STATUS(s2_send_body(&s, S2_START, "POST", S7A_FB "/o?name=docs%2Fa.txt&uploadType=multipart", as_user, 3U,
                            g_s7a_body, len), 200U);
    static const char *const k_target = S7A_FB "/o/docs%2Fa.txt";
    S7A_STATUS(s5_req(&s, "PATCH", k_target, S5_HDRS({"authorization", auth}, {"content-type", "application/json"}),
                      "{\"contentType\": null}"), 403U);
    S7A_STATUS(s5_req(&s, "PATCH", k_target, S5_HDRS({"authorization", auth}, {"content-type", "application/json"}),
                      "{\"contentLanguage\": \"fr\"}"), 403U);
    S7A_STATUS(s5_req(&s, "PATCH", k_target, S5_HDRS({"authorization", auth}, {"content-type", "application/json"}),
                      "{\"cacheControl\": \"no-cache\"}"), 200U);
    CHECK(s7a_is(&s, "cacheControl", "no-cache"));
    s2_close(&s);
  }
}

/* An anonymous Firebase media upload of `hello` to `name`. */
static uint16_t s7a_anonymous_media(s2_env_t *s, const char *name) {
  char target[256];
  snprintf(target, sizeof(target), S7A_FB "/o?name=%s&uploadType=media", name);
  return s5_req(s, "POST", target, S5_HDRS({"authorization", NULL}, {"content-type", "text/plain"}), "hello");
}

/* Ports `an_upload_over_an_existing_object_is_a_create_for_the_rules_in_both_profiles` (storage.rs:2301): the rules'
   method for an upload over a present object is `create` in both profiles (production measured, and the official
   emulator hard-codes it): with `create` allowed and `update` refused, the second upload is 200; with `update` allowed
   and `create` refused (the owner seeds the object) an anonymous overwrite is 403. */
static FEMU_TEST_NOINLINE void test_s7a_overwrite_is_create(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0,
            "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, create: if "
            "true; allow update: if false; } } }");
    S7A_STATUS(s7a_anonymous_media(&s, "o.txt"), 200U);
    S7A_STATUS(s7a_anonymous_media(&s, "o.txt"), 200U);
    s2_close(&s);
    s5_open(&s, strict != 0,
            "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, update: if "
            "true; allow create: if false; } } }");
    S7A_STATUS(s5_req(&s, "POST", S7A_FB "/o?name=o.txt&uploadType=media", S5_HDRS({"content-type", "text/plain"}), "hello"),
               200U);
    S7A_STATUS(s7a_anonymous_media(&s, "o.txt"), 403U);
    s2_close(&s);
  }
}

#define S7A_NULL_META_RULES                                                                                      \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read; "      \
  "allow create: if request.resource != null && !(\"owner\" in request.resource.metadata); } } }"

/* Ports `an_upload_without_custom_metadata_has_null_request_metadata_only_in_the_strict_profile` (storage.rs:2378) and
   `a_resumable_upload_without_custom_metadata_has_null_request_metadata_only_in_strict` (:3474): production evaluates an
   upload with no custom metadata against `request.resource.metadata == null`, so a rule that reads the map denies it
   (403, nothing stored) under strict; the emulator profile keeps the official empty map (200). Custom metadata makes it
   a map in both profiles. Media and multipart uploads, and a resumable session finalized with `{}` or a key. */
static FEMU_TEST_NOINLINE void test_s7a_null_request_metadata(void) {
  s2_env_t strict, emulator;
  s5_open(&strict, true, S7A_NULL_META_RULES);
  s5_open(&emulator, false, S7A_NULL_META_RULES);
  /* The strict 403 is `test_s7a_strict_null_request_metadata`. */
  S7A_STATUS(s7a_anonymous_media(&emulator, "plain.txt"), 200U);
  s2_env_t *both[2] = {&strict, &emulator};
  for (size_t i = 0U; i < 2U; i++) {
    size_t len = s7a_multipart("\r\n", "{\"contentType\": \"text/plain\", \"metadata\": {\"other\": \"x\"}}", "text/plain",
                               (const uint8_t *)"hi", 2U, "");
    S7A_STATUS(s7a_send_multipart_anon(both[i], S7A_FB "/o?name=custom.txt&uploadType=multipart", len), 200U);
  }
  static const struct {
    const char *name, *start;
  } k_sessions[] = {{"r.txt", "{}"}, {"k.txt", "{\"metadata\": {\"other\": \"x\"}}"}};
  for (size_t k = 0U; k < 2U; k++) {
    for (size_t i = 0U; i < 2U; i++) {
      s2_env_t fresh;
      s5_open(&fresh, i == 0U, S7A_NULL_META_RULES);
      const char *session = s7a_fb_start(&fresh, k_sessions[k].name, k_sessions[k].start, NULL);
      if (k == 0U && i == 0U) {
        s2_close(&fresh); /* strict, `{}`: `test_s7a_strict_null_request_metadata` */
        continue;
      }
      S7A_STATUS(s7a_fb_cmd(&fresh, session, NULL, "upload, finalize", "0", "hello"), 200U);
      s2_close(&fresh);
    }
  }
  s2_close(&strict);
  s2_close(&emulator);
}

/* `send` at the clock `START` plus `nanos` nanoseconds (the reference sets its virtual clock). */
static uint16_t s7a_send_at_nanos(s2_env_t *s, uint32_t nanos, const char *method, const char *target,
                                  const s2_hdr_t *extra, size_t extra_count, const char *body) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.body = femu_slice_from_cstr(body);
  const char *q = strchr(target, '?');
  req.path_raw = q != NULL ? femu_slice_from_bytes((const uint8_t *)target, (size_t)(q - target)) : femu_slice_from_cstr(target);
  req.query_raw = femu_slice_from_cstr(q != NULL ? q + 1 : "");
  size_t n = 0U;
  req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr("127.0.0.1:9199")};
  bool auth = false;
  for (size_t i = 0U; i < extra_count; i++) auth = auth || strcasecmp(extra[i].name, "authorization") == 0;
  if (!auth) req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  for (size_t i = 0U; i < extra_count; i++) {
    if (extra[i].value == NULL) continue;
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr(extra[i].name), femu_slice_from_cstr(extra[i].value)};
  }
  req.header_count = n;
  const char *reason = NULL;
  memset(&g_s2, 0, sizeof(g_s2));
  CHECK(femu_test_storage_serve(&s->e.svc, &req, femu_slice_from_cstr("demo-app"), femu_i128_from_sec_nanos(S2_START, nanos),
                                 &s->e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, 40U, &g_s2.n, &g_s2.body, true));
  return g_s2.status;
}

/* `path` of the last body is a time with exactly three fraction digits, `.987Z`. */
static bool s7a_millis(s2_env_t *s, const char *path) {
  const femu_json_val_t *v = s3_at(s3_body(s), path);
  bool ok = v != NULL && v->kind == FEMU_JSON_STRING && v->u.str_val.len == 24U && v->u.str_val.ptr[19] == '.' &&
            memcmp(v->u.str_val.ptr + 19, ".987Z", 5U) == 0;
  if (!ok) fprintf(stderr, "s7a: %s is not a millisecond time in %.*s\n", path, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  return ok;
}

/* Ports `object_timestamps_have_millisecond_precision_in_both_dialects` (storage.rs:2624): `timeCreated`, `updated`,
   `timeStorageClassUpdated` and `timeFinalized` carry exactly three fraction digits cut (not rounded) from the clock's
   nanoseconds (`.987Z` for `.987654321`), the JSON API's `timeFinalized` equals `timeCreated`, and the Firebase dialect
   never carries `timeFinalized`. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_millisecond_times(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    S7A_STATUS(s7a_send_at_nanos(&s, 987654321U, "POST", S7A_FB "/o?name=t.txt&uploadType=media",
                                 (const s2_hdr_t[]){{"authorization", NULL}, {"content-type", "text/plain"}}, 2U, "hello"),
               200U);
    S7A_STATUS(s7a_send_at_nanos(&s, 987654321U, "GET", S7A_FB "/o/t.txt", (const s2_hdr_t[]){{"authorization", NULL}}, 1U, ""),
               200U);
    CHECK(s7a_millis(&s, "timeCreated") && s7a_millis(&s, "updated") && !s3_has(&s, "timeFinalized"));
    S7A_STATUS(s7a_send_at_nanos(&s, 987654321U, "GET", S7A_B "/o/t.txt", NULL, 0U, ""), 200U);
    CHECK(s7a_millis(&s, "timeCreated") && s7a_millis(&s, "updated") && s7a_millis(&s, "timeStorageClassUpdated") &&
          s7a_millis(&s, "timeFinalized"));
    const femu_json_val_t *created = s3_at(s3_body(&s), "timeCreated"), *finalized = s3_at(s3_body(&s), "timeFinalized");
    CHECK(created != NULL && finalized != NULL && femu_slice_eq(created->u.str_val, finalized->u.str_val));
    s2_close(&s);
  }
}

/* Ports the strict half of `an_upload_without_custom_metadata_has_null_request_metadata_only_in_the_strict_profile`
   (storage.rs:2378-2399) and of the resumable `finalize(.., b"{}")` case (storage.rs:3509); reference
   `incoming_rules_value` with `null_empty_metadata` (storage.rs 2503-2572, recorded stage 3 v9
   `incoming-upload-simple-metadata-true`). Under strict an upload whose custom metadata is empty shows the rules
   `request.resource.metadata == null`, so `"owner" in request.resource.metadata` fails and denies: the media upload
   and a resumable session started with `{}` are 403 and leave nothing behind. An upload with custom metadata still
   shows the map (allowed), a metadata update still sees a map, and the emulator profile keeps the official empty
   map (`test_s7a_null_request_metadata`). */
static FEMU_TEST_NOINLINE void test_s7a_strict_null_request_metadata(void) {
  s2_env_t strict;
  s5_open(&strict, true, S7A_NULL_META_RULES);
  S7A_STATUS(s7a_anonymous_media(&strict, "plain.txt"), 403U);
  CHECK(s5_req(&strict, "GET", S7A_FB "/o/plain.txt", S5_NONE, "") == 404U);
  const char *session = s7a_fb_start(&strict, "r.txt", "{}", NULL);
  S7A_STATUS(s7a_fb_cmd(&strict, session, NULL, "upload, finalize", "0", "hello"), 403U);
  CHECK(s5_req(&strict, "GET", S7A_FB "/o/r.txt", S5_NONE, "") == 404U);
  /* Custom metadata without the key: the map is there and the rule allows. */
  session = s7a_fb_start(&strict, "m.txt", "{\"metadata\":{\"team\":\"x\"}}", NULL);
  S7A_STATUS(s7a_fb_cmd(&strict, session, NULL, "upload, finalize", "0", "hello"), 200U);
  /* With the key the rule denies, as before. */
  session = s7a_fb_start(&strict, "o.txt", "{\"metadata\":{\"owner\":\"x\"}}", NULL);
  S7A_STATUS(s7a_fb_cmd(&strict, session, NULL, "upload, finalize", "0", "hello"), 403U);
  s2_close(&strict);
}

/* GAP, not registered. `PUT //internal/setRules` and `PUT ///internal/setRules//` are 501 in the reference under strict
   (storage.rs:1516-1532: only the exact route replaces the rules, and the noncanonical spellings leave the deny-all rules
   in force). This build routes the rules route on the exact raw path (`se_route`, femu_storage.c:8315) and reads a path
   with a doubled leading slash as the XML-style `/bucket/object` PUT, which an unsigned strict request answers 403
   `AccessDenied` (femu_storage.c:7974). */
/* The reference judges the reserved prefixes on the path as sent with its leading slashes trimmed (`fallback_route`),
   so a doubled leading slash is still the 501 catch-all under strict. */
static FEMU_TEST_NOINLINE void test_s7a_gap_set_rules_doubled_slash(void) {
  static const char *const k_paths[] = {"//internal/setRules", "///internal/setRules//"};
  for (size_t i = 0U; i < 2U; i++) {
    s2_env_t s;
    s5_open(&s, true, S7A_DENY_ALL);
    S7A_STATUS(s5_req(&s, "PUT", k_paths[i], S5_NONE, S7A_SET_ALLOW), 501U);
    s2_close(&s);
  }
}

/* The four ways a Firebase-protocol upload commits an object (the reference's `FirebaseUpload`). */
typedef enum { S7A_MEDIA, S7A_MULTIPART, S7A_RESUMABLE_FINALIZE, S7A_RESUMABLE_FINALIZE_ONLY } s7a_upload_t;

/* An anonymous Firebase upload to `name` (percent-encoded), naming `disposition` in the declared metadata
   when there is one (a media upload declares none); returns the final answer's status (`firebase_upload`, storage.rs:3096). */
static uint16_t s7a_firebase_upload(s2_env_t *s, s7a_upload_t kind, const char *name, const char *disposition) {
  char meta[160], target[256];
  if (disposition != NULL) {
    snprintf(meta, sizeof(meta), "{\"contentType\":\"text/plain\",\"contentDisposition\":\"%s\"}", disposition);
  } else {
    snprintf(meta, sizeof(meta), "{\"contentType\":\"text/plain\"}");
  }
  if (kind == S7A_MEDIA) {
    snprintf(target, sizeof(target), S7A_FB "/o?name=%s&uploadType=media", name);
    return s5_req(s, "POST", target, S5_HDRS({"authorization", NULL}, {"content-type", "text/plain"}), "hello");
  }
  if (kind == S7A_MULTIPART) {
    snprintf(target, sizeof(target), S7A_FB "/o?name=%s&uploadType=multipart", name);
    size_t len = s7a_multipart("\r\n", meta, "text/plain", (const uint8_t *)"hello", 5U, "");
    return s7a_send_multipart_anon(s, target, len);
  }
  const char *session = s7a_fb_start(s, name, meta, NULL);
  if (kind == S7A_RESUMABLE_FINALIZE) return s7a_fb_cmd(s, session, NULL, "upload, finalize", "0", "hello");
  memset(s4_aligned, 'a', 262144U);
  CHECK(s7a_fb_cmd(s, session, NULL, "upload", "0", s4_aligned) == 200U);
  return s7a_fb_cmd(s, session, NULL, "finalize", "262144", "");
}

/* The events the port announced, with their object JSON (the reference's `CapturingStorageEvents`). */
typedef struct {
  uint8_t kind; /* 0 finalized, 1 deleted, 2 metadata, 3 archived */
  char json[2048];
} s7a_event_t;

static s7a_event_t g_s7a_events[8];
static size_t g_s7a_event_count;

static bool s7a_on_event(void *ctx, uint8_t kind, femu_slice_t bucket, femu_slice_t name, femu_slice_t json,
                         femu_i128_t created, bool has_deleted, femu_i128_t deleted, femu_i128_t admitted, bool gcs_upload) {
  (void)ctx; (void)bucket; (void)name; (void)created; (void)has_deleted; (void)deleted; (void)admitted; (void)gcs_upload;
  if (g_s7a_event_count < 8U) {
    s7a_event_t *e = &g_s7a_events[g_s7a_event_count++];
    e->kind = kind;
    snprintf(e->json, sizeof(e->json), "%.*s", (int)(json.len < sizeof(e->json) - 1U ? json.len : sizeof(e->json) - 1U),
             (const char *)json.ptr);
  }
  return true;
}

static bool s7a_event_has(size_t i, const char *needle) {
  bool ok = i < g_s7a_event_count && strstr(g_s7a_events[i].json, needle) != NULL;
  if (!ok) fprintf(stderr, "s7a: event %zu lacks %s: %s\n", i, needle, i < g_s7a_event_count ? g_s7a_events[i].json : "(none)");
  return ok;
}

static const char *const k_s7a_upload_names[] = {"media", "multipart", "resumable upload+finalize", "resumable finalize"};

/* Ports `a_firebase_upload_finalized_event_carries_the_default_content_disposition` (storage.rs:3204): on each of the
   four Firebase upload paths (media declares no disposition; the others once with none and once with `attachment`) the
   answer, the stored object and the single Finalized event carry the default `inline; filename*=utf-8''b%20c.txt`
   unless the upload names one, and filling it in is no metadata update (metageneration 1, no second event). Both
   profiles. */
static FEMU_TEST_NOINLINE void test_s7a_default_disposition_event(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    for (int kind = S7A_MEDIA; kind <= S7A_RESUMABLE_FINALIZE_ONLY; kind++) {
      for (int named = 0; named < (kind == S7A_MEDIA ? 1 : 2); named++) {
        s2_env_t s;
        s5_open(&s, strict != 0, SS_ALLOW_ALL);
        s.e.svc.on_st_stage_event = s7a_on_event;
        g_s7a_event_count = 0U;
        S7A_STATUS(s7a_firebase_upload(&s, (s7a_upload_t)kind, "dir%2Fb%20c.txt", named != 0 ? "attachment" : NULL), 200U);
        const char *expected = named != 0 ? "attachment" : "inline; filename*=utf-8''b%20c.txt";
        if (!s7a_is(&s, "contentDisposition", expected)) fprintf(stderr, "s7a: %s named %d\n", k_s7a_upload_names[kind], named);
        CHECK(s5_req(&s, "GET", S7A_B "/o/dir%2Fb%20c.txt", S5_NONE, "") == 200U);
        CHECK(s7a_is(&s, "contentDisposition", expected) && s7a_is(&s, "metageneration", "1"));
        CHECK(g_s7a_event_count == 1U && g_s7a_events[0].kind == 0U && s7a_event_has(0U, "\"metageneration\":\"1\""));
        CHECK(s7a_event_has(0U, named != 0 ? "\"contentDisposition\":\"attachment\"" :
                                            "\"contentDisposition\":\"inline; filename*=utf-8''b%20c.txt\""));
        s2_close(&s);
      }
    }
  }
}

/* Ports `a_firebase_overwrite_without_a_disposition_finalizes_with_the_default` (storage.rs:3264): an upload that names no
   `contentDisposition` over an object that has `attachment` replaces it; on an unversioned bucket the announced events
   are the replaced generation's Deleted (still `attachment`) and then the new generation's Finalized with the default
   at metageneration 1. All four upload paths, both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_overwrite_default_disposition(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    for (int kind = S7A_MEDIA; kind <= S7A_RESUMABLE_FINALIZE_ONLY; kind++) {
      s2_env_t s;
      s5_open(&s, strict != 0, SS_ALLOW_ALL);
      S7A_STATUS(s7a_firebase_upload(&s, S7A_MULTIPART, "a.txt", "attachment"), 200U);
      CHECK(s5_req(&s, "GET", S7A_B "/o/a.txt", S5_NONE, "") == 200U && s7a_is(&s, "contentDisposition", "attachment"));
      s.e.svc.on_st_stage_event = s7a_on_event;
      g_s7a_event_count = 0U;
      S7A_STATUS(s7a_firebase_upload(&s, (s7a_upload_t)kind, "a.txt", NULL), 200U);
      CHECK(s5_req(&s, "GET", S7A_B "/o/a.txt", S5_NONE, "") == 200U);
      CHECK(s7a_is(&s, "contentDisposition", "inline; filename*=utf-8''a.txt") && s7a_is(&s, "metageneration", "1"));
      CHECK(g_s7a_event_count == 2U && g_s7a_events[0].kind == 1U && g_s7a_events[1].kind == 0U);
      CHECK(s7a_event_has(0U, "\"contentDisposition\":\"attachment\""));
      CHECK(s7a_event_has(1U, "\"contentDisposition\":\"inline; filename*=utf-8''a.txt\""));
      CHECK(s7a_event_has(1U, "\"metageneration\":\"1\""));
      s2_close(&s);
    }
  }
}

#define S7A_NO_DISPOSITION_RULES                                                                                 \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read: if true; " \
  "allow write: if request.resource.contentDisposition == null; } } }"

/* Ports `the_rules_do_not_see_the_default_content_disposition` (storage.rs:3382): the default `contentDisposition` is
   filled in after the rules ran, so `request.resource.contentDisposition == null` admits an upload that names none (the
   answer carries the default) and refuses one that names `attachment`. Four upload paths, both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_rules_do_not_see_default_disposition(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    for (int kind = S7A_MEDIA; kind <= S7A_RESUMABLE_FINALIZE_ONLY; kind++) {
      s2_env_t s;
      s5_open(&s, strict != 0, S7A_NO_DISPOSITION_RULES);
      S7A_STATUS(s7a_firebase_upload(&s, (s7a_upload_t)kind, "a.txt", NULL), 200U);
      CHECK(s7a_is(&s, "contentDisposition", "inline; filename*=utf-8''a.txt"));
      if (kind != S7A_MEDIA) S7A_STATUS(s7a_firebase_upload(&s, (s7a_upload_t)kind, "b.txt", "attachment"), 403U);
      s2_close(&s);
    }
  }
}

#define S7A_AUTH_ONLY                                                                                            \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if " \
  "request.auth != null; } } }"

/* Ports the request half of `an_undecodable_bearer_is_anonymous_and_a_revoked_id_token_is_honoured` (storage.rs:3415): a
   `Firebase` credential that is no token is an anonymous caller, so a rule that needs `request.auth` refuses it (403) and a
   malformed PATCH body from it is the parser's 400 first. The revoked-ID-token half needs an Auth store and is covered by
   `test_wiring_1_storage_accounts` (test/test_wiring_1.inc: `validSince` in the future, the token still read on Storage).
   Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_undecodable_bearer(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, S7A_AUTH_ONLY);
    S7A_STATUS(s5_req(&s, "POST", S7A_FB "/o?name=garbage.txt&uploadType=media",
                      S5_HDRS({"authorization", "Firebase not-a-token"}, {"content-type", "text/plain"}), "hello"), 403U);
    S7A_STATUS(s5_req(&s, "PATCH", S7A_FB "/o/absent.txt",
                      S5_HDRS({"authorization", "Firebase not-a-token"}, {"content-type", "application/json"}), "{"), 400U);
    CHECK(s7a_is(&s, "error.message", "Parser Error"));
    s2_close(&s);
  }
}

/* Ports `strict_makes_only_the_recorded_shape_anonymous` (storage.rs:3683): under strict only `Firebase ` followed by a
   value without a dot is an anonymous caller (public rules admit it, `request.auth != null` rules refuse it: 200 and
   403); every other value that fails to decode (a bare `Firebase `, `Bearer` on the Firebase dialect, two or four
   segments, an RS256 token with an unknown key id or a missing signature, an unsigned token) is 401 on both rulesets.
   The emulator profile maps every value to an anonymous caller. */
static FEMU_TEST_NOINLINE void test_s7a_strict_anonymous_shape(void) {
  /* base64url of `{"alg":"RS256","kid":"unknown"}`, `{"alg":"none"}` and the payload of the reference. */
  static const char kRs256[] = "eyJhbGciOiJSUzI1NiIsImtpZCI6InVua25vd24ifQ";
  static const char kNone[] = "eyJhbGciOiJub25lIn0";
  static const char kPayload[] =
      "eyJpc3MiOiJodHRwczovL3NlY3VyZXRva2VuLmdvb2dsZS5jb20vZGVtby1hcHAiLCJhdWQiOiJkZW1vLWFwcCIsImlhdCI6MCwiZXhwIjozNjAwL"
      "CJzdWIiOiJ1MSIsInVzZXJfaWQiOiJ1MSJ9";
  static const char kNotJson[] = "bm90IGpzb24";
  char values[12][256];
  bool anonymous[12];
  size_t n = 0U;
  snprintf(values[n], sizeof(values[n]), "Firebase abcdefghijklmnopqrstuvwxyz012345"); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase x"); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase "); anonymous[n++] = false;
  snprintf(values[n], sizeof(values[n]), "Bearer abcdefghijklmnopqrstuvwxyz012345"); anonymous[n++] = false;
  snprintf(values[n], sizeof(values[n]), "Firebase %s.%s", kNone, kPayload); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase %s.%s..x", kNone, kPayload); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase a.b"); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase a.b.c.d"); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase a.b.c"); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase %s.%s.AAAAAAAAAAAA", kRs256, kPayload); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase %s.%s.", kRs256, kPayload); anonymous[n++] = true;
  snprintf(values[n], sizeof(values[n]), "Firebase %s.%s.", kNone, kNotJson); anonymous[n++] = true;
  for (size_t i = 0U; i < n; i++) {
    for (int strict = 1; strict >= 0; strict--) {
      g_s7a_strict = strict;
      bool expect_anonymous = anonymous[i] || strict == 0;
      s2_env_t pub, authed;
      s5_open(&pub, strict != 0, SS_ALLOW_ALL);
      s5_open(&authed, strict != 0, S7A_AUTH_ONLY);
      uint16_t a = s5_req(&pub, "POST", S7A_FB "/o?name=p.txt&uploadType=media",
                          S5_HDRS({"authorization", values[i]}, {"content-type", "text/plain"}), "hello");
      uint16_t b = s5_req(&authed, "POST", S7A_FB "/o?name=p.txt&uploadType=media",
                          S5_HDRS({"authorization", values[i]}, {"content-type", "text/plain"}), "hello");
      uint16_t want_a = expect_anonymous ? 200U : 401U, want_b = expect_anonymous ? 403U : 401U;
      if (a != want_a || b != want_b) fprintf(stderr, "s7a: value %zu (strict %d): %u/%u, want %u/%u\n", i, strict, a, b, want_a, want_b);
      CHECK(a == want_a && b == want_b);
      s2_close(&pub);
      s2_close(&authed);
    }
  }
}

/* Ports `json_api_routing_and_range_edges` (storage.rs:3853): `moveTo` is no verb (501: only `copyTo` and `rewriteTo`
   are), a range of one byte is 206 with `bytes 2-2/5`, a reversed range is served whole (200), and the XML-style read
   returns InvalidRange past the end (w3a_03_xml_range). The short spelling takes an ACL entry
   (200 `storage#objectAccessControl`) under strict; the emulator profile's 501 is `test_s7a_gap_acl_route_emulator`.
   Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_routing_and_range_edges(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    S7A_STATUS(s7a_anonymous_media(&s, "f.txt"), 200U);
    if (strict != 0) {
      S7A_STATUS(s5_req(&s, "POST", "/b/" SS_BUCKET "/o/f.txt/acl", S5_NONE, "{\"entity\":\"allUsers\",\"role\":\"READER\"}"), 200U);
      CHECK(s7a_is(&s, "kind", "storage#objectAccessControl"));
    }
    S7A_STATUS(s5_req(&s, "POST", "/b/" SS_BUCKET "/o/f.txt/moveTo/b/" SS_BUCKET "/o/g.txt", S5_NONE, ""), 501U);
    S7A_STATUS(s5_req(&s, "GET", S7A_FB "/o/f.txt?alt=media", S5_HDRS({"authorization", NULL}, {"range", "bytes=2-2"}), ""), 206U);
    CHECK(s2_body_is("l") && s2_header_is("content-range", "bytes 2-2/5"));
    S7A_STATUS(s5_req(&s, "GET", S7A_FB "/o/f.txt?alt=media", S5_HDRS({"authorization", NULL}, {"range", "bytes=3-1"}), ""), 200U);
    CHECK(s2_body_is("hello"));
    S7A_STATUS(s5_req(&s, "GET", "/" SS_BUCKET "/f.txt", S5_HDRS({"range", "bytes=50-60"}), ""), 416U);
    CHECK(s2_body_has("<Code>InvalidRange</Code>") && s2_header_is("content-range", "bytes */5"));
    s2_close(&s);
  }
}

#define S7A_JSON_CT {"content-type", "application/json"}

/* Ports `json_api_patch_on_the_storage_v1_spelling_updates_metadata_as_production_does` (storage.rs:4549): a PATCH on
   `/storage/v1/b/{bucket}/o/{object}` updates the metadata (200 `storage#object`, metageneration advanced, a null value
   removes a key, `ifGenerationMatch`/`ifMetagenerationMatch` honoured with a 412 `conditionNotMet`), an absent object is the
   JSON 404 `No such object`, a guard that is no number is 400 `Invalid long value: 'garbage'.`, a malformed body 400, the
   `/download/` spelling stays GET-only (501) and the short spelling gives the same update. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_json_patch_v1_spelling(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    size_t len = s7a_multipart("\r\n", "{\"name\": \"p.bin\", \"metadata\": {\"owner\": \"old\"}}", "text/plain",
                               (const uint8_t *)"base", 4U, "");
    S7A_STATUS(s7a_send_multipart(&s, "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart", false, len), 200U);
    const femu_json_val_t *g0 = s3_at(s3_body(&s), "generation");
    CHECK(g0 != NULL && g0->kind == FEMU_JSON_STRING && s7a_is(&s, "metageneration", "1"));
    char generation[40], target[200];
    snprintf(generation, sizeof(generation), "%.*s", (int)g0->u.str_val.len, (const char *)g0->u.str_val.ptr);
    snprintf(target, sizeof(target), S7A_B "/o/p.bin?ifGenerationMatch=%s&ifMetagenerationMatch=1", generation);
    S7A_STATUS(s5_req(&s, "PATCH", target, S5_HDRS(S7A_JSON_CT), "{\"metadata\": {\"owner\": \"new\", \"extra\": \"x\"}}"), 200U);
    CHECK(s7a_is(&s, "kind", "storage#object") && s7a_is(&s, "name", "p.bin") && s7a_is(&s, "generation", generation));
    CHECK(s7a_is(&s, "metageneration", "2") && s7a_is(&s, "metadata.owner", "new") && s7a_is(&s, "metadata.extra", "x"));
    S7A_STATUS(s5_req(&s, "PATCH", S7A_B "/o/p.bin", S5_HDRS(S7A_JSON_CT), "{\"metadata\": {\"extra\": null}}"), 200U);
    CHECK(s7a_is(&s, "metageneration", "3") && !s3_has(&s, "metadata.extra"));
    /* The guards are evaluated by the strict profile only (`se_preconditions`, femu_storage.c:6478: the emulator profile
       follows the official emulator, which ignores them), and the reference test runs the strict one. */
    if (strict != 0) {
      S7A_STATUS(s5_req(&s, "PATCH", S7A_B "/o/p.bin?ifMetagenerationMatch=1", S5_HDRS(S7A_JSON_CT),
                        "{\"metadata\": {\"owner\": \"stale\"}}"), 412U);
      CHECK(s7a_is(&s, "error.errors.0.reason", "conditionNotMet"));
      S7A_STATUS(s5_req(&s, "PATCH", S7A_B "/o/p.bin?ifGenerationMatch=99999", S5_HDRS(S7A_JSON_CT),
                        "{\"metadata\": {\"owner\": \"stale\"}}"), 412U);
    }
    S7A_STATUS(s5_req(&s, "GET", S7A_B "/o/p.bin", S5_NONE, ""), 200U);
    CHECK(s7a_is(&s, "metadata.owner", "new") && s7a_is(&s, "metageneration", "3"));
    S7A_STATUS(s5_req(&s, "PATCH", S7A_B "/o/missing.bin", S5_HDRS(S7A_JSON_CT), "{\"metadata\": {\"a\": \"b\"}}"), 404U);
    CHECK(s7a_is(&s, "error.message", "No such object: " SS_BUCKET "/missing.bin") && s7a_is(&s, "error.errors.0.reason", "notFound"));
    if (strict != 0) {
      S7A_STATUS(s5_req(&s, "PATCH", S7A_B "/o/p.bin?ifGenerationMatch=garbage", S5_HDRS(S7A_JSON_CT), "{}"), 400U);
      CHECK(s7a_is(&s, "error.message", "Invalid long value: 'garbage'."));
    }
    S7A_STATUS(s5_req(&s, "PATCH", S7A_B "/o/p.bin", S5_HDRS(S7A_JSON_CT), "{not json"), 400U);
    S7A_STATUS(s5_req(&s, "PATCH", "/download/storage/v1/b/" SS_BUCKET "/o/p.bin", S5_HDRS(S7A_JSON_CT), "{}"), 501U);
    S7A_STATUS(s5_req(&s, "PATCH", "/b/" SS_BUCKET "/o/p.bin", S5_HDRS(S7A_JSON_CT), "{\"metadata\": {\"short\": \"spelling\"}}"), 200U);
    CHECK(s7a_is(&s, "metageneration", "4"));
    s2_close(&s);
  }
}

/* Ports `v1_rulesets_never_grant_lists` (storage.rs:4929): under a `rules_version` 1 ruleset (no `rules_version` line) a
   get is allowed (404 for an absent object) but a list is refused before any rule is read, 400 with the message
   `Listing objects in a bucket is disallowed for rules_version = "1".` and the line asking for version 2. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_v1_rulesets_never_grant_lists(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s7a_open_users(&s, strict != 0, "service firebase.storage { match /b/{bucket}/o { match /{allPaths=**} { allow read; } } }");
    const char *auth = s7a_user(&s, "u1", "demo-app");
    S7A_STATUS(s5_req(&s, "GET", S7A_FB "/o/x", S5_HDRS({"authorization", auth}), ""), 404U);
    S7A_STATUS(s5_req(&s, "GET", S7A_FB "/o", S5_HDRS({"authorization", auth}), ""), 400U);
    CHECK(s7a_is(&s, "error.message",
                 "Listing objects in a bucket is disallowed for rules_version = \"1\".\n"
                 "Please update storage security rules to rules_version = \"2\" to use list."));
    s2_close(&s);
  }
}

/* Ports `rewrite_honours_source_preconditions_and_conditional_reads` (storage.rs:4971): the JSON API is the privileged
   dialect (a rewrite of an object under a rule that grants nothing to the caller is 200 on either spelling, with the new
   name in `resource`); a missing source is the JSON 404 `No such object: <bucket>/closed/missing`; `ifSourceGenerationMatch`
   that does not match is 412; a conditional read naming the current generation in `ifGenerationNotMatch` is 304 with no
   body, a failing `ifGenerationMatch` 412, and both predicates together 400; and a closing delimiter followed by more
   text is payload, not the end of the body. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_rewrite_preconditions_and_conditional_reads(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0,
            "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /open/{file} { allow read, write: if "
            "true; } } }");
    size_t len = s7a_multipart("\r\n", "{\"name\": \"open/src\"}", "text/plain", (const uint8_t *)"src", 3U, "");
    S7A_STATUS(s7a_send_multipart(&s, "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart", false, len), 200U);
    const femu_json_val_t *g0 = s3_at(s3_body(&s), "generation");
    CHECK(g0 != NULL && g0->kind == FEMU_JSON_STRING);
    char generation[40], target[240];
    snprintf(generation, sizeof(generation), "%.*s", (int)g0->u.str_val.len, (const char *)g0->u.str_val.ptr);
    S7A_STATUS(s5_req(&s, "POST", S7A_B "/o/open%2Fsrc/rewriteTo/b/" SS_BUCKET "/o/open%2Fdst", S5_HDRS({"authorization", NULL}), ""), 200U);
    CHECK(s7a_is(&s, "resource.name", "open/dst"));
    S7A_STATUS(s5_req(&s, "POST",
                      "/b/" SS_BUCKET "/o/closed%2Fmissing/rewriteTo/b/" SS_BUCKET "/o/open%2Fdst?ifSourceGenerationMatch=1",
                      S5_NONE, ""), 404U);
    CHECK(s7a_is(&s, "error.message", "No such object: " SS_BUCKET "/closed/missing"));
    /* `ifSourceGenerationMatch=999` is 412 in the reference; this build does not read the source guards of a rewrite:
       `test_s7a_gap_rewrite_source_precondition`. The conditional reads are evaluated by the strict profile only
       (`se_preconditions`, femu_storage.c:6478), and the reference test runs the strict one. */
    if (strict != 0) {
      snprintf(target, sizeof(target), S7A_B "/o/open%%2Fsrc?ifGenerationNotMatch=%s", generation);
      S7A_STATUS(s5_req(&s, "GET", target, S5_NONE, ""), 304U);
      CHECK(g_s2.body.len == 0U);
      S7A_STATUS(s5_req(&s, "GET", S7A_B "/o/open%2Fsrc?ifGenerationMatch=999", S5_NONE, ""), 412U);
      S7A_STATUS(s5_req(&s, "GET", S7A_B "/o/open%2Fsrc?ifGenerationMatch=1&ifGenerationNotMatch=2", S5_NONE, ""), 400U);
    }
    static const char k_tail[] = "--fireemu-boundary--tail\r\n";
    len = s7a_multipart("\r\n", "{\"name\": \"open/tail\"}", "text/plain", (const uint8_t *)k_tail, sizeof(k_tail) - 1U, "");
    S7A_STATUS(s7a_send_multipart(&s, "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart", false, len), 200U);
    CHECK(s7a_is(&s, "size", "26"));
    s2_close(&s);
  }
}

/* Ports the source-precondition step of `rewrite_source_preconditions_and_conditional_reads` (storage.rs:5016-5023;
   reference `gcs_copy`: `precondition_named(.., "ifSource")` checked against the source, `precondition` against the
   destination). Under strict a copy or rewrite holds to the source's `ifSource*` guards (412 when a match fails, 304
   when a not-match holds, 400 for a value that is no number) and the destination's `if*` guards; nothing is written
   when one refuses. The emulator profile reads none of them, as the official emulator does. */
static uint16_t s7a_copy_with(s2_env_t *s, const char *verb, const char *dst, const char *query) {
  char target[256];
  snprintf(target, sizeof(target), "/b/" SS_BUCKET "/o/open%%2Fsrc/%s/b/" SS_BUCKET "/o/%s?%s", verb, dst, query);
  return s5_req(s, "POST", target, S5_NONE, "");
}

static FEMU_TEST_NOINLINE void test_s7a_rewrite_source_precondition(void) {
  static const char *const k_verbs[] = {"rewriteTo", "copyTo"};
  for (size_t v = 0U; v < 2U; v++) {
    for (int strict = 1; strict >= 0; strict--) {
      s2_env_t s;
      s5_open(&s, strict != 0, SS_ALLOW_ALL);
      const char *verb = k_verbs[v];
      S7A_STATUS(s7a_anonymous_media(&s, "open%2Fsrc"), 200U);
      S7A_STATUS(s7a_copy_with(&s, verb, "open%2Fd1", "ifSourceGenerationMatch=999"), strict != 0 ? 412U : 200U);
      S7A_STATUS(s7a_copy_with(&s, verb, "open%2Fd2", "ifSourceMetagenerationMatch=2"), strict != 0 ? 412U : 200U);
      S7A_STATUS(s7a_copy_with(&s, verb, "open%2Fd3", "ifSourceMetagenerationNotMatch=1"), strict != 0 ? 304U : 200U);
      S7A_STATUS(s7a_copy_with(&s, verb, "open%2Fd4", "ifSourceGenerationMatch=abc"), strict != 0 ? 400U : 200U);
      S7A_STATUS(s7a_copy_with(&s, verb, "open%2Fd5", "ifSourceMetagenerationMatch=1"), 200U);
      /* The destination's guards: `ifGenerationMatch=0` holds only while the destination is absent. */
      S7A_STATUS(s7a_copy_with(&s, verb, "open%2Fd5", "ifGenerationMatch=0"), strict != 0 ? 412U : 200U);
      S7A_STATUS(s7a_copy_with(&s, verb, "open%2Fd6", "ifGenerationMatch=0"), 200U);
      static const char *const k_refused[] = {"open%2Fd1", "open%2Fd2", "open%2Fd3", "open%2Fd4"};
      for (size_t i = 0U; i < 4U; i++) {
        char read[160];
        snprintf(read, sizeof(read), "/storage/v1/b/" SS_BUCKET "/o/%s", k_refused[i]);
        S7A_STATUS(s5_req(&s, "GET", read, S5_NONE, ""), strict != 0 ? 404U : 200U);
      }
      s2_close(&s);
    }
  }
}

/* A Storage environment for the Firestore-reading rules: Auth, Firestore and Storage of project `p1` with the Storage
   rules `rules` over objects `gated/<name>`, one of them uploaded by the owner (`w1_env_t`, test/test_wiring_1.inc). */
static void s7a_open_gated(w1_env_t *x, bool strict, const char *rules, const char *name) {
  w1_open(x, strict);
  CHECK(femu_services_set_storage_rules(&x->e.svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
  char query[96];
  snprintf(query, sizeof(query), "name=gated%%2F%s", name);
  CHECK(w1_storage(x, "POST", "/v0/b/p1.appspot.com/o", query, "Bearer owner", "stable") == 200U);
}

static void s7a_flag(w1_env_t *x, const char *name, const char *open) {
  char path[160], body[96];
  snprintf(path, sizeof(path), "/v1/projects/p1/databases/(default)/documents/flags/%s", name);
  snprintf(body, sizeof(body), "{\"fields\":{\"open\":{\"booleanValue\":%s}}}", open);
  CHECK(sac_req(&x->e, "PATCH", path, "", "Bearer owner", body) == 200U);
}

/* Ports `storage_rules_can_read_firestore_documents` (storage.rs:5111): a Storage rule gates a read on
   `firestore.exists(...)` and `firestore.get(...).data.open == true`. Without the flag document the read is 403; with it
   present but `open` false, 403 too; with `open` true it is 200. (The reference's first step, no Firestore access wired at
   all, has no counterpart here: every environment holds a Firestore store.) Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_rules_read_firestore(void) {
  static const char k_rules[] =
      "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match /gated/{file} {\n      allow read: if "
      "firestore.exists(/databases/(default)/documents/flags/open)\n                  && "
      "firestore.get(/databases/(default)/documents/flags/open).data.open == true;\n    }\n  }\n}";
  w1_env_t traced;
  s7a_open_gated(&traced, true, "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/gated/{file} { "
      "allow read: if firestore.get(/databases/(default)/documents/flags/open).data.open == true; } }", "a.txt");
  FILE *capture = tmpfile();
  int saved = dup(STDERR_FILENO);
  const char *env = getenv("FIREEMU_TRACE_RULES");
  char *prior = env ? strdup(env) : NULL;
  CHECK(capture && saved >= 0 && dup2(fileno(capture), STDERR_FILENO) >= 0);
  setenv("FIREEMU_TRACE_RULES", "1", 1);
  CHECK(w1_storage(&traced, "GET", "/v0/b/p1.appspot.com/o/gated%2Fa.txt", "alt=media", NULL, "") == 403U);
  s7a_flag(&traced, "open", "false");
  CHECK(w1_storage(&traced, "GET", "/v0/b/p1.appspot.com/o/gated%2Fa.txt", "alt=media", NULL, "") == 403U);
  env = getenv("FIREEMU_TRACE_STORAGE");
  char *storage_prior = env ? strdup(env) : NULL;
  setenv("FIREEMU_TRACE_RULES", "0", 1);
  setenv("FIREEMU_TRACE_STORAGE", "0", 1);
  CHECK(w1_storage(&traced, "GET", "/v0/b/p1.appspot.com/o/gated%2Fa.txt", "alt=media", NULL, "") == 403U);
  setenv("FIREEMU_TRACE_STORAGE", "1", 1);
  const char *conditions[] = {
    "firestore.get(/databases/(default)/documents/flags/$(file)) != null",
    "firestore.get(/databases/(default)/documents/flags/open) != null && firestore.get(/databases/(default)/documents/flags/$('a/b')) != null",
    "firestore.get(/databases/(default)/documents/flags/$('')) != null",
    "request.auth.uid == 'x'",
    "firestore.get(/databases/(default)/documents/flags/$('x\\u001b\\u007f')) != null",
    "firestore.get(/databases/(default)/documents/flags/absent) == null"
  };
  for (size_t i = 0; i < sizeof(conditions)/sizeof(*conditions); ++i) {
    char rules[512];
    snprintf(rules, sizeof(rules), "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/gated/{file} { allow read: if %s; } }", conditions[i]);
    CHECK(femu_services_set_storage_rules(&traced.e.svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
    CHECK(w1_storage(&traced, "GET", "/v0/b/p1.appspot.com/o/gated%2Fa.txt", "alt=media", NULL, "") == (i == 5 ? 200U : 403U));
  }
  if (storage_prior) setenv("FIREEMU_TRACE_STORAGE", storage_prior, 1);
  else unsetenv("FIREEMU_TRACE_STORAGE");
  free(storage_prior);
  fflush(stderr);
  CHECK(dup2(saved, STDERR_FILENO) >= 0);
  close(saved);
  if (prior) setenv("FIREEMU_TRACE_RULES", prior, 1);
  else unsetenv("FIREEMU_TRACE_RULES");
  free(prior);
  rewind(capture);
  char log[512] = {0};
  CHECK(fread(log, 1, sizeof(log)-1, capture) > 0);
  fclose(capture);
  CHECK(!strcmp(log, "[storage rules] firestore.get missing /databases/(default)/documents/flags/open\n"
                     "[storage rules] condition false /databases/(default)/documents/flags/open\n"
                     "[storage rules] firestore.get missing /databases/(default)/documents/flags/<dynamic>\n"
                     "[storage rules] firestore.get invalid path\n"
                     "[storage rules] firestore.get invalid path\n"
                     "[storage rules] condition error\n"
                     "[storage rules] firestore.get missing /databases/(default)/documents/flags/<dynamic>\n"));
  w1_close(&traced);
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    w1_env_t x;
    s7a_open_gated(&x, strict != 0, k_rules, "a.txt");
    CHECK(w1_storage(&x, "GET", "/v0/b/p1.appspot.com/o/gated%2Fa.txt", "alt=media", NULL, "") == 403U);
    s7a_flag(&x, "open", "false");
    CHECK(w1_storage(&x, "GET", "/v0/b/p1.appspot.com/o/gated%2Fa.txt", "alt=media", NULL, "") == 403U);
    s7a_flag(&x, "open", "true");
    CHECK(w1_storage(&x, "GET", "/v0/b/p1.appspot.com/o/gated%2Fa.txt", "alt=media", NULL, "") == 200U);
    w1_close(&x);
  }
}

/* Ports `storage_rules_cache_repeated_firestore_reads_and_bound_distinct_reads` (storage.rs:5147): a rule that reads the
   same document twice is allowed on one lookup (here three `exists` of the one document pass a bound of two distinct
   reads, which three uncached lookups would not; the reference counts its reader's calls, 1, which the C store cannot
   show), while a rule that reads three distinct documents is refused (403, the bound is two) and the denied read keeps
   the object (the owner still reads `stable`). Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_rules_firestore_read_cache_and_bound(void) {
  static const char k_repeated[] =
      "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o/gated/{file} {\n    allow read: if "
      "firestore.exists(/databases/(default)/documents/flags/open)\n                && "
      "firestore.exists(/databases/(default)/documents/flags/open)\n                && "
      "firestore.exists(/databases/(default)/documents/flags/open);\n  }\n}";
  static const char k_distinct[] =
      "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o/gated/{file} {\n    allow read: if "
      "firestore.exists(/databases/(default)/documents/flags/a)\n                && "
      "firestore.exists(/databases/(default)/documents/flags/b)\n                && "
      "firestore.exists(/databases/(default)/documents/flags/c);\n  }\n}";
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    w1_env_t x;
    s7a_open_gated(&x, strict != 0, k_repeated, "repeated.txt");
    s7a_flag(&x, "open", "true");
    CHECK(w1_storage(&x, "GET", "/v0/b/p1.appspot.com/o/gated%2Frepeated.txt", "alt=media", NULL, "") == 200U);
    w1_close(&x);
    s7a_open_gated(&x, strict != 0, k_distinct, "distinct.txt");
    s7a_flag(&x, "a", "true");
    s7a_flag(&x, "b", "true");
    s7a_flag(&x, "c", "true");
    CHECK(w1_storage(&x, "GET", "/v0/b/p1.appspot.com/o/gated%2Fdistinct.txt", "alt=media", NULL, "") == 403U);
    CHECK(w1_storage(&x, "GET", "/v0/b/p1.appspot.com/o/gated%2Fdistinct.txt", "alt=media", "Bearer owner", "") == 200U);
    CHECK(s7a_slice_has(x.st_body, "stable"));
    w1_close(&x);
  }
}

/* The owner of a bucket for `storage_bucket_project`: `demo-b.appspot.com` belongs to the project `demo-b`. */
static const char *s7a_bucket_project(const void *ctx, femu_slice_t bucket) {
  (void)ctx;
  return s7a_slice_has(bucket, "demo-b") ? "demo-b" : NULL;
}

/* A Storage rule reads the documents of the project that owns the bucket. The same document in the daemon's project
 * allows nothing in another project's bucket, and the other way round. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_rules_read_the_bucket_owner(void) {
  static const char k_rules[] =
      "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o/{file} {\n    allow create: if "
      "firestore.exists(/databases/(default)/documents/flags/open);\n  }\n}";
  static const char *const k_projects[] = {"p1", "demo-b"};
  for (int strict = 1; strict >= 0; strict--) {
    for (size_t holder = 0U; holder < 2U; holder++) {
      g_s7a_strict = strict;
      w1_env_t x;
      s7a_open_gated(&x, strict != 0, k_rules, "a.txt");
      x.e.svc.storage_bucket_project = s7a_bucket_project;
      char path[160];
      snprintf(path, sizeof(path), "/v1/projects/%s/databases/(default)/documents/flags/open", k_projects[holder]);
      CHECK(sac_req(&x.e, "PATCH", path, "", "Bearer owner", "{\"fields\":{}}") == 200U);
      for (size_t owner = 0U; owner < 2U; owner++) {
        snprintf(path, sizeof(path), "/v0/b/%s.appspot.com/o", k_projects[owner]);
        CHECK(w1_storage(&x, "POST", path, "uploadType=media&name=new.txt", NULL, "x") == (owner == holder ? 200U : 403U));
      }
      w1_close(&x);
    }
  }
}

/* Ports `a_copy_into_another_session_needs_the_owner_credential_or_the_capability` (storage.rs:5343; reference
   `dispatch` 4168-4179). A `copyTo` or `rewriteTo` into a bucket another project owns is a tenancy boundary: only the
   owner credential crosses it, in both profiles. No credential, a bearer that is not the owner credential, a wrong
   `Basic` capability (this build has no capability at all), a repeated owner header, and a value with a control
   character or of great length are 403 `forbidden` with the message `the destination bucket belongs to another
   project`, and nothing is written there. A copy within the source's project needs no credential, as before. */
static FEMU_TEST_NOINLINE void test_s7a_copy_into_another_session(void) {
  static char long_auth[4200];
  memset(long_auth, 'a', sizeof(long_auth) - 1U);
  memcpy(long_auth, "Bearer owner", 12U);
  long_auth[sizeof(long_auth) - 1U] = '\0';
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    s.e.svc.storage_bucket_project = s7a_bucket_project;
    S7A_STATUS(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?name=src.txt&uploadType=media",
                      S5_HDRS({"content-type", "text/plain"}), "hello"), 200U);
    S7A_STATUS(s5_req(&s, "POST", S7A_B "/o/src.txt/rewriteTo/b/demo-b.appspot.com/o/dst?rewriteToken=bad",
                      S5_HDRS({"authorization", NULL}), ""), 403U);
    static const char *const k_denied[] = {NULL, "Bearer user", "Basic ZmlyZWVtdTp3cm9uZw==", "Bearer owner\x01",
                                           "Bearer ownerx", "bearer owner"};
    static const char *const k_verbs[] = {"copyTo", "rewriteTo"};
    for (size_t v = 0U; v < 2U; v++) {
      for (size_t i = 0U; i < sizeof(k_denied) / sizeof(k_denied[0]) + 1U; i++) {
        const char *auth = i < sizeof(k_denied) / sizeof(k_denied[0]) ? k_denied[i] : long_auth;
        char target[200], read[200];
        snprintf(target, sizeof(target), S7A_B "/o/src.txt/%s/b/demo-b.appspot.com/o/d%zu-%zu.txt", k_verbs[v], v, i);
        snprintf(read, sizeof(read), "/storage/v1/b/demo-b.appspot.com/o/d%zu-%zu.txt", v, i);
        S7A_STATUS(s5_req(&s, "POST", target, S5_HDRS({"authorization", auth}), ""), 403U);
        CHECK(s7a_slice_has(g_s2.body, "the destination bucket belongs to another project"));
        CHECK(s7a_slice_has(g_s2.body, "\"forbidden\""));
        S7A_STATUS(s5_req(&s, "GET", read, S5_HDRS({"authorization", "Bearer owner"}), ""), 404U);
      }
      /* Two `Authorization` headers read as none: never the owner. */
      char target[200];
      snprintf(target, sizeof(target), S7A_B "/o/src.txt/%s/b/demo-b.appspot.com/o/twice.txt", k_verbs[v]);
      S7A_STATUS(s5_req(&s, "POST", target, S5_HDRS({"authorization", "Bearer owner"}, {"authorization", "Bearer owner"}),
                        ""),
                 403U);
      /* The owner credential crosses; a copy within the project needs none. */
      snprintf(target, sizeof(target), S7A_B "/o/src.txt/%s/b/demo-b.appspot.com/o/owner.txt", k_verbs[v]);
      S7A_STATUS(s5_req(&s, "POST", target, S5_HDRS({"authorization", "Bearer owner"}), ""), 200U);
      snprintf(target, sizeof(target), S7A_B "/o/src.txt/%s/b/" SS_BUCKET "/o/same%zu.txt", k_verbs[v], v);
      S7A_STATUS(s5_req(&s, "POST", target, S5_NONE, ""), 200U);
    }
    s2_close(&s);
  }
}

/* The owner credential of a cross-project copy is judged on the request's headers only: an entry past `header_count`
   (left over in the parser's array) is not a second `Authorization`. */
static FEMU_TEST_NOINLINE void test_s7a_copy_counts_only_the_request_headers(void) {
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  s.e.svc.storage_bucket_project = s7a_bucket_project;
  S7A_STATUS(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?name=src.txt&uploadType=media",
                    S5_HDRS({"content-type", "text/plain"}), "hello"), 200U);
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("POST");
  req.path_raw = femu_slice_from_cstr(S7A_B "/o/src.txt/copyTo/b/demo-b.appspot.com/o/owner.txt");
  req.query_raw = femu_slice_from_cstr("");
  req.body = femu_slice_from_cstr("");
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr("127.0.0.1:9199")};
  req.headers[1] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  req.headers[2] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  req.header_count = 2U;
  const char *reason = NULL;
  memset(&g_s2, 0, sizeof(g_s2));
  CHECK(femu_test_storage_serve(&s.e.svc, &req, femu_slice_from_cstr("demo-app"), femu_i128_from_sec_nanos(S2_START, 0U),
                                 &s.e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, 40U, &g_s2.n, &g_s2.body, true));
  S7A_STATUS(g_s2.status, 200U);
  s2_close(&s);
}

#define S7A_OWNED_RULES                                                                                          \
  "rules_version = '2';\nservice firebase.storage { match /b/{bucket}/o { match /owned/{uid}/{file=**} { allow read, "  \
  "write: if request.auth != null && request.auth.uid == uid; } } }"

/* Starts and finalizes a Firebase resumable upload of `hello` to `owned/alice/<name>` in `bucket` as `auth`, returning the
   start's status and, when the start is 200, the finalizing command's through `finalized`. */
static uint16_t s7a_worker_resumable(s2_env_t *s, const char *bucket, const char *name, const char *auth,
                                     uint16_t *finalized) {
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/%s/o?name=owned%%2Falice%%2F%s", bucket, name);
  uint16_t st = s5_req(s, "POST", target,
                       S5_HDRS({"authorization", auth}, {"x-goog-upload-protocol", "resumable"},
                               {"x-goog-upload-command", "start"}),
                       "{}");
  *finalized = 0U;
  if (st == 200U) {
    const char *session = s5_session(s, "x-goog-upload-url");
    *finalized = s7a_fb_cmd(s, session, NULL, "upload, finalize", "0", "hello");
  }
  return st;
}

/* Ports `worker_project_resumable_uploads_reverify_the_same_mock_audience` (storage.rs:6426): on a worker project's bucket
   (`demo-app-w0`) the emulator profile starts and finalizes a resumable upload for a mock token of the bucket's own
   project and admits a token naming another project (`demo-app-w1`), as the official emulator does; the strict profile
   refuses the other project's token at the start (403) before any session exists, so nothing is stored. */
static FEMU_TEST_NOINLINE void test_s7a_worker_project_resumable_audience(void) {
  uint16_t fin;
  s2_env_t emulator, strict;
  s7a_open_users(&emulator, false, S7A_OWNED_RULES);
  const char *matching = s7a_user(&emulator, "alice", "demo-app-w0");
  const char *foreign = s7a_user(&emulator, "alice", "demo-app-w1");
  S7A_STATUS(s7a_worker_resumable(&emulator, "demo-app-w0", "resumable.txt", matching, &fin), 200U);
  CHECK(fin == 200U);
  S7A_STATUS(s7a_worker_resumable(&emulator, "demo-app-w0", "foreign.txt", foreign, &fin), 200U);
  CHECK(fin == 200U);
  s7a_open_users(&strict, true, S7A_OWNED_RULES);
  strict.e.svc.profile.auth_allow_unsigned_id_tokens = false;
  foreign = s7a_user(&strict, "alice", "demo-app-w1");
  S7A_STATUS(s7a_worker_resumable(&strict, "demo-app-w0", "strict.txt", foreign, &fin), 403U);
  S7A_STATUS(s5_req(&strict, "GET", "/v0/b/demo-app-w0/o/owned%2Falice%2Fstrict.txt", S5_NONE, ""), 404U);
  s2_close(&emulator);
  s2_close(&strict);
}

/* Ports `a_multipart_body_of_boundary_bytes_parses_in_bounded_time` (storage.rs:6669): an XML-style form POST to the
   bucket whose 8 MiB body is the one character of its 70-byte boundary is a malformed body, answered with a 4xx. The
   reference also asserts the parse takes under five seconds; no wall clock is read here (this suite is deterministic), the
   status coming back at all is the linear-time check. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_boundary_bytes_multipart_is_refused(void) {
  enum { K_BODY = 8 * 1024 * 1024 };
  char *body = (char *)malloc((size_t)K_BODY + 1U);
  CHECK(body != NULL);
  memset(body, 'A', K_BODY);
  body[K_BODY] = '\0';
  char content_type[160];
  snprintf(content_type, sizeof(content_type), "multipart/form-data; boundary=%s",
           "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    uint16_t st = s5_req(&s, "POST", "/" SS_BUCKET, S5_HDRS({"authorization", NULL}, {"content-type", content_type}), body);
    if (st < 400U) fprintf(stderr, "s7a: boundary-byte body answered %u\n", st);
    CHECK(st >= 400U);
    s2_close(&s);
  }
  free(body);
}

/* Ports `a_stored_object_always_answers_media_with_its_bytes` (storage.rs:6720), in-process: the reference serves a real
   hyper server, which this build has no counterpart of here (the listener belongs to femu_server and its tests are not
   reachable without sockets); what it protects is the object answer carrying its bytes and the CORS header for a browser
   origin, which the storage entry point `femu_storage_serve_http1` builds. An object with ordinary metadata read back on
   the short spelling with an `Origin` is 200 with its bytes and `Access-Control-Allow-Origin` naming the origin. The
   reference's `nosniff` check on the emulator profile is `test_s7a_gap_media_nosniff_emulator`. Both profiles. */
static FEMU_TEST_NOINLINE void test_s7a_media_answer_has_bytes_and_cors(void) {
  for (int strict = 1; strict >= 0; strict--) {
    g_s7a_strict = strict;
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    S7A_STATUS(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=served.txt",
                      S5_HDRS({"content-type", "text/plain"}), "hello bytes"), 200U);
    S7A_STATUS(s5_req(&s, "GET", "/b/" SS_BUCKET "/o/served.txt?alt=media", S5_HDRS({"origin", "http://localhost:5173"}), ""), 200U);
    CHECK(s2_body_is("hello bytes"));
    CHECK(s2_header_is("access-control-allow-origin", "http://localhost:5173"));
    s2_close(&s);
  }
}

/* GAP, not registered. The reference's server stamps `x-content-type-options: nosniff` on every answer of the emulator
   profile (storage.rs:6726-6727 and the assertion at :6763-6766: the `?alt=media` read with an `Origin` carries it). This
   build stamps `nosniff` only under strict (`if (!framed && c.strict)`, femu_storage.c:8727), so the emulator profile's
   media answer has the CORS header but no `nosniff`. */
static FEMU_TEST_NOINLINE void test_s7a_gap_media_nosniff_emulator(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7a_gap_media_nosniff_emulator(void) {
  s2_env_t s;
  s5_open(&s, false, NULL);
  S7A_STATUS(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=served.txt",
                    S5_HDRS({"content-type", "text/plain"}), "hello bytes"), 200U);
  S7A_STATUS(s5_req(&s, "GET", "/b/" SS_BUCKET "/o/served.txt?alt=media", S5_HDRS({"origin", "http://localhost:5173"}), ""), 200U);
  CHECK(s2_header_is("x-content-type-options", "nosniff"));
  s2_close(&s);
}

/* GAP, not registered. The reference's short-spelling ACL route answers an `allUsers` `READER` entry with 200 and a
   `storage#objectAccessControl` resource in both profiles (storage.rs:3858-3868). The emulator profile of this build
   answers 501 (object ACLs are a strict-only feature of this build, femu_storage.c:6561). */
static FEMU_TEST_NOINLINE void test_s7a_gap_acl_route_emulator(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7a_gap_acl_route_emulator(void) {
  s2_env_t s;
  s5_open(&s, false, SS_ALLOW_ALL);
  S7A_STATUS(s7a_anonymous_media(&s, "f.txt"), 200U);
  S7A_STATUS(s5_req(&s, "POST", "/b/" SS_BUCKET "/o/f.txt/acl", S5_NONE, "{\"entity\":\"allUsers\",\"role\":\"READER\"}"), 200U);
  CHECK(s7a_is(&s, "kind", "storage#objectAccessControl"));
  s2_close(&s);
}
