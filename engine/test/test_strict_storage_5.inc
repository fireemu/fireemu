/* Cloud Storage under the strict profile, fifth part: the Storage capability's encoding, the terminal states of a
   resumable session (cancelled, finalized, refused, ended by a checksum), the name limit, the running checksums of a
   session and the project App Check judges a bucket under. test/test_main.c includes this file after
   test_strict_storage_4.inc (whose `a4_`, `s3_`, `s2_` and `ss_` helpers it uses); each suite here is listed in
   FEMU_TEST_SUITES_STRICT_STORAGE_5 and in test/suites/61-strict-storage-5.suite.

   Each test names the reference test it ports (`crates/fireemu-adapter-http/tests/storage.rs`). No test prints a
   capability or a token. */

#include "femu_storage_upload_type.h"
#include "femu_storage_parity.h"
#include "femu_storage_copy_empty.h"
#include "femu_storage_metadata_plan.h"

#define FEMU_TEST_SUITES_STRICT_STORAGE_5(X)          \
  X(test_strict_storage5_capability_encoding)         \
  X(test_strict_storage5_capability_replacement)      \
  X(test_strict_storage5_json_cancel_499)             \
  X(test_strict_storage5_json_finalized_session)      \
  X(test_strict_storage5_late_cancel)                 \
  X(test_strict_storage5_name_limit)                  \
  X(test_strict_storage5_terminal_chunks)             \
  X(test_strict_storage5_fb_recording)                \
  X(test_strict_storage5_own_bucket)                  \
  X(test_strict_storage5_finalized_status_check)      \
  X(test_strict_storage5_checksum_ends_session)       \
  X(test_strict_storage5_running_hashes)              \
  X(test_strict_storage5_running_hashes_dialects)     \
  X(test_strict_storage5_ac_bucket_project) \
  X(test_strict_storage5_finalizing_wrong_offset) \
  X(test_strict_storage5_missing_media) \
  X(test_strict_storage5_metadata_control_characters) \
  X(test_strict_storage5_multipart_boundary) \
  X(test_strict_storage5_fb_multipart_recording) \
  X(test_strict_storage5_gcs_part_types) \
  X(test_strict_storage5_gcs_object_class) \
  X(test_strict_storage5_gcs_custom_time) \
  X(test_strict_storage5_gcs_query_encoding) \
  X(test_strict_storage5_json_multipart_refusals) \
  X(test_strict_storage5_put_clears_cache_control) \
  X(test_strict_storage5_absent_and_malformed) \
  X(test_strict_storage5_session_origin) \
  X(test_strict_storage5_session_matrix) \
  X(test_strict_storage5_fb_crc32c_spelling) \
  X(test_strict_storage5_token_minted_on_metadata_read) \
  X(test_strict_storage5_fb_omits_empty_metadata) \
  X(test_strict_storage5_default_content_disposition) \
  X(test_strict_storage5_multipart_part_count) \
  X(test_strict_storage5_bare_word_metadata) \
  X(test_strict_storage5_fb_multipart_data_type) \
  X(test_strict_storage5_last_session_slot) \
  X(test_strict_storage5_multipart_gzip) \
  X(test_storage_shared_multipart_gzip) \
  X(test_strict_storage5_multipart_gzip_property) \
  X(test_strict_storage5_method_override) \
  X(test_strict_storage5_json_gzip) \
  X(test_strict_storage5_bucket_placement)

#ifndef FEMU_NO_ZLIB
#include <zlib.h>
#endif

#define S5_HDRS(...) ((const s2_hdr_t[]){__VA_ARGS__}), (sizeof((const s2_hdr_t[]){__VA_ARGS__}) / sizeof(s2_hdr_t))
#define S5_NONE NULL, 0U
#define S5_PLAIN "text/plain; charset=utf-8"

static const char kS5ClientClosed[] =
    "{\n  \"error\": {\n    \"code\": 499,\n    \"message\": \"clientClosedRequest\",\n    \"errors\": [\n      {\n        "
    "\"message\": \"clientClosedRequest\",\n        \"domain\": \"global\",\n        \"reason\": "
    "\"clientClosedRequest\"\n      }\n    ]\n  }\n}\n";

/* A Storage port in the given profile with `rules` loaded (none when NULL). */
static void s5_open(s2_env_t *s, bool strict, const char *rules) {
  s2_open(s, false, rules);
  if (!strict) {
    femu_profile_set(&s->e.svc.profile, FEMU_PROFILE_EMULATOR);
    femu_profile_set_production_exact(&s->e.svc.profile, false);
  }
}

/* `method target` with a text body, as the owner unless `extra` names an `Authorization`. */
static uint16_t s5_req(s2_env_t *s, const char *method, const char *target, const s2_hdr_t *extra, size_t extra_count,
                       const char *body) {
  return s2_send_body(s, S2_START, method, target, extra, extra_count, body, strlen(body));
}

/* The last answer's content type, wherever the handler put it. */
static bool s5_ct_is(const char *want) {
  const char *in_headers = s2_header("content-type");
  if (in_headers != NULL) return strcmp(in_headers, want) == 0;
  return g_s2.ct != NULL && strcmp(g_s2.ct, want) == 0;
}

/* The path and query of the session URL the last answer carries in `header`. */
static const char *s5_session(s2_env_t *s, const char *header) {
  const char *url = s2_header(header);
  CHECK(url != NULL);
  static const char k_prefix[] = "http://127.0.0.1:9199";
  if (url == NULL || strncmp(url, k_prefix, sizeof(k_prefix) - 1U) != 0) {
    CHECK(false);
    return "/missing";
  }
  size_t n = strlen(url + sizeof(k_prefix) - 1U);
  char *out = (char *)femu_arena_alloc(&s->e.arena, n + 1U);
  CHECK(out != NULL);
  memcpy(out, url + sizeof(k_prefix) - 1U, n + 1U);
  return out;
}

static uint16_t s5_fb_start(s2_env_t *s, const char *name, const char *metadata) {
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/" SS_BUCKET "/o?name=%s", name);
  return s5_req(s, "POST", target,
                S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"}), metadata);
}

/* A Firebase resumable command on `session` at `offset` (no offset header when NULL). */
static uint16_t s5_fb_command(s2_env_t *s, const char *session, const char *command, const char *offset,
                              const char *body) {
  return s5_req(s, "POST", session, S5_HDRS({"x-goog-upload-command", command}, {"x-goog-upload-offset", offset}), body);
}

static uint16_t s5_json_start(s2_env_t *s, const char *name, const char *metadata) {
  char target[256];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=%s", name);
  return s5_req(s, "POST", target, S5_HDRS({"content-type", "application/json"}), metadata);
}

static uint16_t s5_json_put(s2_env_t *s, const char *session, const char *range, const char *body) {
  return s5_req(s, "PUT", session, S5_HDRS({"content-range", range}), body);
}

static bool s5_stored(s2_env_t *s, const char *name) {
  s2_answer_t saved = g_s2;
  char target[256];
  snprintf(target, sizeof(target), "/storage/v1/b/" SS_BUCKET "/o/%s", name);
  uint16_t status = s5_req(s, "GET", target, S5_NONE, "");
  g_s2 = saved;
  return status == 200U;
}

static bool s5_is_client_closed(void) {
  return g_s2.status == 499U && s2_body_is(kS5ClientClosed) && s5_ct_is("application/json; charset=UTF-8");
}

/* --- The Storage capability --- */

/* `Basic base64("fireemu:" + capability)`, built with the library's arena encoder rather than the setter's own. */
static const char *s5_capability_header(a4_env_t *a, const uint8_t *capability, size_t len) {
  uint8_t plain[8U + 256U];
  memcpy(plain, "fireemu:", 8U);
  memcpy(plain + 8U, capability, len);
  femu_slice_t encoded;
  CHECK(femu_base64_std_encode(femu_slice_from_bytes(plain, 8U + len), &a->e.arena, &encoded) == FEMU_CRYPTO_OK);
  char *out = (char *)femu_arena_alloc(&a->e.arena, 6U + encoded.len + 1U);
  CHECK(out != NULL);
  memcpy(out, "Basic ", 6U);
  memcpy(out + 6U, encoded.ptr, encoded.len);
  out[6U + encoded.len] = '\0';
  return out;
}

/* Whether a JSON API list presenting `authorization` is admitted under `enforced` + `capability`. */
static bool s5_capability_admits(a4_env_t *a, const char *authorization) {
  uint16_t status =
      a4_req(a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"authorization", authorization}), NULL, "");
  if (status == 200U) return true;
  CHECK(a4_app_check_required(a));
  return false;
}

/* The capability's `Authorization` value is exactly `Basic base64("fireemu:" + capability)` (reference
 * `admin_storage_authenticated`, storage.rs) for every length class of the encoding (no padding, `=`, `==`), the
 * shortest and the longest capability and bytes with the high bit set: the exact header is admitted and a header
 * that differs in any one character, is one character shorter or one longer is refused. The previous unit's
 * surviving mutants of the setter's encoder are the reason for the per-character sweep. */
static FEMU_TEST_NOINLINE void test_strict_storage5_capability_encoding(void) {
  a4_env_t a;
  a4_open_with(&a, "enforced", "capability", true);
  static const size_t k_lens[] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 64U, 254U, 255U, 256U};
  for (size_t li = 0U; li < sizeof(k_lens) / sizeof(k_lens[0]); li++) {
    for (unsigned fill = 0U; fill < 3U; fill++) {
      size_t len = k_lens[li];
      uint8_t capability[256];
      /* Three fills: printable text, all bits set, and a pattern whose last bytes differ from the rest. */
      for (size_t i = 0U; i < len; i++) {
        capability[i] = fill == 0U ? (uint8_t)('a' + (i % 26U)) : fill == 1U ? 0xFFU : (uint8_t)(0x80U + ((i * 37U) & 0x7FU));
      }
      CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_bytes(capability, len)));
      const char *exact = s5_capability_header(&a, capability, len);
      size_t n = strlen(exact);
      CHECK(n == 6U + 4U * ((8U + len + 2U) / 3U));
      if (!s5_capability_admits(&a, exact)) {
        fprintf(stderr, "s5: capability of %zu bytes (fill %u) not admitted\n", len, fill);
        CHECK(false);
      }
      char altered[512];
      /* Every character of the header matters, the padding included. */
      for (size_t at = 0U; at < n; at++) {
        memcpy(altered, exact, n + 1U);
        altered[at] = altered[at] == 'A' ? 'B' : 'A';
        if (s5_capability_admits(&a, altered)) {
          fprintf(stderr, "s5: capability of %zu bytes admitted with character %zu changed\n", len, at);
          CHECK(false);
        }
      }
      memcpy(altered, exact, n + 1U);
      altered[n - 1U] = '\0';
      CHECK(!s5_capability_admits(&a, altered));
      snprintf(altered, sizeof(altered), "%sA", exact);
      CHECK(!s5_capability_admits(&a, altered));
      snprintf(altered, sizeof(altered), "%s=", exact);
      CHECK(!s5_capability_admits(&a, altered));
      /* The capability of one byte less or more is another capability. */
      if (len > 1U) CHECK(!s5_capability_admits(&a, s5_capability_header(&a, capability, len - 1U)));
      if (len < 256U) {
        uint8_t longer[256];
        memcpy(longer, capability, len);
        longer[len] = 0U;
        CHECK(!s5_capability_admits(&a, s5_capability_header(&a, longer, len + 1U)));
      }
    }
  }
  a4_close(&a);
}

/* Replacing the capability revokes the previous one at once, a refused replacement (over 256 bytes) keeps the current
 * one, clearing it leaves no `Basic` value that admits, and the capability admits writes as well as reads only on the
 * JSON API without browser evidence. */
static FEMU_TEST_NOINLINE void test_strict_storage5_capability_replacement(void) {
  a4_env_t a;
  a4_open_with(&a, "enforced", "capability", true);
  const char *first = s5_capability_header(&a, (const uint8_t *)"first-capability", 16U);
  const char *second = s5_capability_header(&a, (const uint8_t *)"second-capability", 17U);
  const char *empty = s5_capability_header(&a, (const uint8_t *)"", 0U);
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("first-capability")));
  CHECK(s5_capability_admits(&a, first));
  CHECK(!s5_capability_admits(&a, second));
  /* A write: admitted with the capability, refused (and nothing stored) with the other one. */
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=media&name=w.bin",
               A4_HDRS({"authorization", second}), NULL, "x") == 403U);
  CHECK(a4_app_check_required(&a));
  CHECK(!a4_exists(&a, "w.bin"));
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=media&name=w.bin",
               A4_HDRS({"authorization", first}), NULL, "x") == 200U);
  CHECK(a4_exists(&a, "w.bin"));
  /* The Firebase dialect is no privileged dialect, and browser evidence voids the capability. */
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/w.bin", A4_HDRS({"authorization", first}), NULL, "") == 403U);
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"authorization", first}, {"origin", "http://x"}),
               NULL, "") == 403U);
  CHECK(a4_req(&a, "DELETE", "/storage/v1/b/" A4_BUCKET "/o/w.bin", A4_HDRS({"authorization", second}), NULL, "") ==
        403U);
  CHECK(a4_exists(&a, "w.bin"));

  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("second-capability")));
  CHECK(!s5_capability_admits(&a, first));
  CHECK(s5_capability_admits(&a, second));
  char too_long[258];
  memset(too_long, 'z', 257U);
  too_long[257] = '\0';
  CHECK(!femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr(too_long)));
  CHECK(s5_capability_admits(&a, second));
  CHECK(!s5_capability_admits(&a, first));

  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("")));
  CHECK(!s5_capability_admits(&a, second));
  CHECK(!s5_capability_admits(&a, first));
  CHECK(!s5_capability_admits(&a, empty));
  CHECK(!s5_capability_admits(&a, "Basic "));
  CHECK(!s5_capability_admits(&a, "Basic"));
  CHECK(!s5_capability_admits(&a, ""));
  /* Set again after a clear. */
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("first-capability")));
  CHECK(s5_capability_admits(&a, first));
  CHECK(a4_req(&a, "DELETE", "/storage/v1/b/" A4_BUCKET "/o/w.bin", A4_HDRS({"authorization", first}), NULL, "") ==
        204U);
  CHECK(!a4_exists(&a, "w.bin"));
  a4_close(&a);
}

/* --- Terminal resumable sessions --- */

/* Ports `a_json_api_session_cancel_answers_the_recorded_499` (storage.rs:3525): cancelling a JSON API session answers
 * production's 499, a later status query or chunk the same, nothing is published and an unknown session is not
 * found, in both profiles. */
static FEMU_TEST_NOINLINE void test_strict_storage5_json_cancel_499(void) {
  CHECK(strlen(kS5ClientClosed) == 224U);
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=c.bin&ifGenerationMatch=0",
                 S5_NONE, "") == 200U);
    CHECK(g_s2.body.len == 0U);
    CHECK(s5_ct_is(S5_PLAIN));
    const char *location = s2_header("location");
    CHECK(location != NULL &&
          strstr(location, "?uploadType=resumable&name=c.bin&ifGenerationMatch=0&upload_id=") != NULL);
    const char *session = s5_session(&s, "location");
    CHECK(s5_req(&s, "PUT", session, S5_HDRS({"content-range", "bytes */4"}, {"content-length", "0"}), "") == 308U);
    CHECK(s2_header("range") == NULL);
    CHECK(g_s2.body.len == 0U);
    CHECK(s5_req(&s, "DELETE", session, S5_NONE, "") == 499U);
    CHECK(s5_is_client_closed());
    CHECK(s5_req(&s, "PUT", session, S5_HDRS({"content-range", "bytes */4"}, {"content-length", "0"}), "") == 499U);
    CHECK(s5_is_client_closed());
    /* A chunk into the cancelled session, and a second cancel, answer the same (`gcs_resumable_put`,
     * `cancel_upload`: a cancelled session cancels again). */
    CHECK(s5_json_put(&s, session, "bytes 0-3/4", "abcd") == 499U);
    CHECK(s5_is_client_closed());
    CHECK(s5_req(&s, "DELETE", session, S5_NONE, "") == 499U);
    CHECK(s5_is_client_closed());
    CHECK(!s5_stored(&s, "c.bin"));
    CHECK(s5_req(&s, "DELETE", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&upload_id=nope", S5_NONE,
                 "") == 404U);
    /* An empty form value is an unknown ID. Only its absence is a bad request. */
    static const char target[] = "/upload/storage/v1/b/" SS_BUCKET "/o";
    CHECK(s5_req(&s, "DELETE", target, S5_NONE, "") == 400U);
    CHECK(s2_body_is("Bad Request"));
    CHECK(s5_req(&s, "DELETE", "/upload/storage/v1/b/" SS_BUCKET "/o?upload_id=", S5_NONE, "") == 404U);
    CHECK(s2_body_is("Not Found"));
    CHECK(s5_req(&s, "DELETE", "/upload/storage/v1/b/" SS_BUCKET "/o?upload_id", S5_NONE, "") == 404U);
    CHECK(s2_body_is("Not Found"));
    femu_http1_req_t shared = {0};
    shared.method = femu_slice_from_cstr("DELETE");
    shared.path_raw = femu_slice_from_cstr(target);
    CHECK(femu_storage_request_needs_storage_handler(&s.e.svc, &shared, &s.e.arena));
    shared.query_raw = femu_slice_from_cstr("upload_id=");
    CHECK(femu_storage_request_needs_storage_handler(&s.e.svc, &shared, &s.e.arena));
    shared.path_raw = femu_slice_from_cstr("/storage/v1/b/" SS_BUCKET "/o/c.bin");
    CHECK(femu_storage_request_needs_storage_handler(&s.e.svc, &shared, &s.e.arena));
    s2_close(&s);
  }
}

/* Ports `a_finalized_json_api_session_answers_status_queries_and_refuses_chunks` (storage.rs:3612): a finalized JSON
 * API session answers a status query with the committed object and refuses a chunk with the bare 400, before the
 * bucket of the URL is compared. A cancel of the finalized session is refused and leaves the object (reference
 * `cancel_upload`: `UploadFinalized`). */
static FEMU_TEST_NOINLINE void test_strict_storage5_json_finalized_session(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=f.bin", S5_NONE, "") ==
          200U);
    const char *session = s5_session(&s, "location");
    CHECK(s5_json_put(&s, session, "bytes 0-3/4", "abcd") == 200U);
    CHECK(s5_json_put(&s, session, "bytes */4", "") == 200U);
    CHECK(s3_str_is(&s, "name", "f.bin"));
    CHECK(s5_json_put(&s, session, "bytes 0-3/4", "zzzz") == 400U);
    CHECK(s2_body_is("Bad Request"));
    CHECK(s5_ct_is(S5_PLAIN));
    /* The same chunk under another bucket's URL: the phase is judged first. */
    char other[512];
    const char *at = strstr(session, SS_BUCKET);
    CHECK(at != NULL);
    if (at != NULL) {
      snprintf(other, sizeof(other), "%.*sdemo-other.appspot.com%s", (int)(at - session), session,
               at + strlen(SS_BUCKET));
      CHECK(s5_json_put(&s, other, "bytes 0-3/4", "zzzz") == 400U);
      CHECK(s2_body_is("Bad Request"));
      /* A status query or a cancel under the other bucket's URL finds no session of that bucket. */
      CHECK(s5_json_put(&s, other, "bytes */4", "") == 404U);
      CHECK(s5_req(&s, "DELETE", other, S5_NONE, "") == 404U);
    }
    /* Cancelling the finalized session is refused; the object stays and the session still answers its status. */
    CHECK(s5_req(&s, "DELETE", session, S5_NONE, "") == 400U);
    CHECK(s2_body_has("upload already finalized"));
    CHECK(s5_stored(&s, "f.bin"));
    CHECK(s5_json_put(&s, session, "bytes */4", "") == 200U);
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/f.bin?alt=media", S5_NONE, "") == 200U);
    CHECK(s2_body_is("abcd"));
    s2_close(&s);
  }
}

/* Ports `resumable_start_has_no_body_and_a_late_cancel_says_why` (storage.rs:2894): the Firebase start answers no
 * body, a cancel of a session the rules refused at finalization answers the recorded text, and an active session
 * still cancels, in both profiles. */
static FEMU_TEST_NOINLINE void test_strict_storage5_late_cancel(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_DENY_ALL);
    CHECK(s5_fb_start(&s, "r.txt", "{}") == 200U);
    CHECK(g_s2.body.len == 0U);
    CHECK(s5_ct_is(S5_PLAIN));
    const char *session = s5_session(&s, "x-goog-upload-url");
    /* An anonymous caller is refused at finalization, which ends the session. */
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=a.txt",
                 S5_HDRS({"authorization", NULL}, {"x-goog-upload-protocol", "resumable"},
                         {"x-goog-upload-command", "start"}),
                 "{}") == 200U);
    const char *denied = s5_session(&s, "x-goog-upload-url");
    CHECK(s5_req(&s, "POST", denied,
                 S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "upload, finalize"},
                         {"x-goog-upload-offset", "0"}),
                 "hello") == 403U);
    CHECK(s2_header_is("x-goog-upload-status", "final"));
    /* A repeated finalize replays the refusal. A chunk into the refused session is the bare 400 in both profiles
     * (`append_upload_owned`: `UploadFinalized`; the official emulator's `continueResumableUpload` too). */
    CHECK(s5_req(&s, "POST", denied, S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "finalize"}), "") ==
          403U);
    CHECK(s2_header_is("x-goog-upload-status", "final"));
    static const char *const k_chunks[] = {"upload, finalize", "upload"};
    for (size_t i = 0U; i < 2U; i++) {
      CHECK(s5_req(&s, "POST", denied,
                   S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", k_chunks[i]}, {"x-goog-upload-offset", "5"}),
                   "more") == 400U);
      CHECK(s2_body_is("Bad Request"));
      CHECK(s2_header("x-goog-upload-status") == NULL);
    }
    for (int again = 0; again < 2; again++) {
      CHECK(s5_req(&s, "POST", denied, S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "cancel"}), "") ==
            400U);
      CHECK(s2_body_is("Upload has already been finalized."));
      CHECK(s5_ct_is(S5_PLAIN));
    }
    /* The refused session stays refused: the cancel did not reopen or relabel it. */
    CHECK(s5_req(&s, "POST", denied, S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "query"}), "") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "final"));
    CHECK(s5_req(&s, "POST", session, S5_HDRS({"x-goog-upload-command", "cancel"}), "") == 200U);
    CHECK(!s5_stored(&s, "a.txt"));
    CHECK(!s5_stored(&s, "r.txt"));
    s2_close(&s);
  }
}

/* Ports `a_name_of_exactly_the_limit_is_an_ordinary_object` (storage.rs:10818) and
 * `a_read_of_an_over_long_name_is_not_found` (:8596): a name of 1,024 bytes uploads and reads back on every route in
 * both profiles; one byte more is refused on upload and a 404 on every read. */
static FEMU_TEST_NOINLINE void test_strict_storage5_name_limit(void) {
  static const char *const k_reads[] = {"/storage/v1/b/" SS_BUCKET "/o/%s", "/storage/v1/b/" SS_BUCKET "/o/%s?alt=media",
                                        "/v0/b/" SS_BUCKET "/o/%s", "/v0/b/" SS_BUCKET "/o/%s?alt=media"};
  char name[1026], target[1200];
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    memset(name, 'n', 1024U);
    name[1024] = '\0';
    snprintf(target, sizeof(target), "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=%s", name);
    CHECK(s5_req(&s, "POST", target, S5_NONE, "x") == 200U);
    for (size_t i = 0U; i < 4U; i++) {
      snprintf(target, sizeof(target), k_reads[i], name);
      if (s5_req(&s, "GET", target, S5_NONE, "") != 200U) {
        fprintf(stderr, "s5: strict=%d a name at the limit reads %u on route %zu\n", strict, g_s2.status, i);
        CHECK(false);
      }
    }
    name[1024] = 'n';
    name[1025] = '\0';
    snprintf(target, sizeof(target), "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=%s", name);
    CHECK(s5_req(&s, "POST", target, S5_NONE, "x") == 400U);
    /* The other upload shapes refuse it too, and open no session. */
    snprintf(target, sizeof(target), "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=%s", name);
    CHECK(s5_req(&s, "POST", target, S5_NONE, "") == 400U);
    CHECK(s2_header("location") == NULL);
    snprintf(target, sizeof(target), "/v0/b/" SS_BUCKET "/o?name=%s", name);
    CHECK(s5_req(&s, "POST", target, S5_NONE, "x") == 400U);
    memset(name, 'x', 1025U);
    for (size_t i = 0U; i < 4U; i++) {
      snprintf(target, sizeof(target), k_reads[i], name);
      if (s5_req(&s, "GET", target, S5_NONE, "") != 404U) {
        fprintf(stderr, "s5: strict=%d an over-long name reads %u on route %zu\n", strict, g_s2.status, i);
        CHECK(false);
      }
    }
    s2_close(&s);
  }
}

/* Ports `firebase_finalizing_chunks_into_terminal_or_missing_sessions_keep_bare_errors` (storage.rs:9146): a
 * finalizing chunk sent into a finalized, cancelled or unknown Firebase session answers the bare status text, with
 * no upload status, and changes nothing. */
static FEMU_TEST_NOINLINE void test_strict_storage5_terminal_chunks(void) {
  for (int strict = 1; strict >= 0; strict--) {
    for (int phase = 0; phase < 3; phase++) {
      s2_env_t s;
      s5_open(&s, strict != 0, SS_ALLOW_ALL);
      CHECK(s5_fb_start(&s, "terminal-chunk.bin", "{}") == 200U);
      const char *session = s5_session(&s, "x-goog-upload-url");
      if (phase == 2) session = "/v0/b/" SS_BUCKET "/o?upload_id=missing";
      if (phase == 0) CHECK(s5_fb_command(&s, session, "upload, finalize", "0", "ab") == 200U);
      if (phase == 1) CHECK(s5_fb_command(&s, session, "cancel", "0", "") == 200U);
      uint16_t want = phase == 2 ? 404U : 400U;
      if (s5_fb_command(&s, session, "upload, finalize", "0", "zz") != want) {
        fprintf(stderr, "s5: strict=%d phase=%d got %u\n", strict, phase, g_s2.status);
        CHECK(false);
      }
      CHECK(s2_body_is(phase == 2 ? "Not Found" : "Bad Request"));
      CHECK(s5_ct_is(S5_PLAIN));
      CHECK(s2_header("x-goog-upload-status") == NULL);
      /* A chunk without the finalize is the same bare refusal (`append_upload_owned`: `UploadFinalized`,
       * `UploadNotFound`). */
      CHECK(s5_fb_command(&s, session, "upload", "0", "zz") == want);
      CHECK(s2_body_is(phase == 2 ? "Not Found" : "Bad Request"));
      CHECK(s2_header("x-goog-upload-status") == NULL);
      uint16_t read = s5_req(&s, "GET", "/v0/b/" SS_BUCKET "/o/terminal-chunk.bin?alt=media", S5_NONE, "");
      if (phase == 0) {
        CHECK(read == 200U);
        CHECK(s2_body_is("ab"));
      } else {
        CHECK(read == 404U);
      }
      s2_close(&s);
    }
  }
}

/* Ports `strict_firebase_resumable_answers_follow_the_recording` (storage.rs:9237): under strict the Firebase
 * resumable protocol answers with the recorded granularity, a control URL equal to the session URL, no
 * `x-gupload-uploadid`, empty bodies, a cancel that says `cancelled` and the wrong-offset text; the emulator profile
 * keeps the official emulator's answers. */
static FEMU_TEST_NOINLINE void test_strict_storage5_fb_recording(void) {
  CHECK(femu_storage_v0_bad_chunk(true, false, 0U));
  CHECK(femu_storage_v0_bad_chunk(true, false, 262143U));
  CHECK(femu_storage_v0_bad_chunk(true, false, 262145U));
  CHECK(!femu_storage_v0_bad_chunk(true, true, 0U));
  CHECK(!femu_storage_v0_bad_chunk(false, false, 0U));
  CHECK(femu_storage_select_generation(false, 0U));
  CHECK(!femu_storage_select_generation(true, 0U));
  CHECK(femu_storage_select_generation(true, 1U));
  CHECK(!femu_storage_skip_key(false, false, 0));
  CHECK(!femu_storage_skip_key(true, true, -1));
  CHECK(femu_storage_skip_key(false, true, 0));
  CHECK(!femu_storage_skip_key(false, true, 1));
  CHECK(femu_storage_bad_rewrite(false, true, false, true));
  CHECK(!femu_storage_bad_rewrite(false, false, false, false));
  CHECK(!femu_storage_tag_matches(true, 3U, 1U, false, true));
  CHECK(!femu_storage_tag_matches(true, 1U, 3U, false, true));
  CHECK(femu_storage_tag_matches(false, 1U, 3U, false, true));
  CHECK(femu_storage_tag_matches(true, 1U, 1U, false, true));
  CHECK(!femu_storage_tag_matches(true, 1U, 1U, false, false));
  CHECK(femu_storage_listing_cursor(true, 1U) == 1U);
  CHECK(femu_storage_listing_cursor(false, 1U) == 0U);
  FILE *matrix = fopen("verification/pict/StorageParity.tsv", "r");
  char line[96];
  CHECK(matrix != NULL);
  if (matrix == NULL) return;
  CHECK(fgets(line, sizeof(line), matrix) != NULL);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), matrix)) {
    unsigned strict, final;
    size_t bytes;
    CHECK(sscanf(line, "%u%u%zu", &strict, &final, &bytes) == 3 && bytes <= 524288U && bytes > 0U);
    static char payload[524289];
    memset(payload, 'a', bytes);
    payload[bytes] = 0;
    bool reject = strict && !final && bytes != 262144U && bytes != 524288U;
    bool short_json = strict && !final && bytes < 262144U;
    bool partial = strict && !final && (bytes == 262145U || bytes == 300000U);
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_fb_start(&s, "matrix.bin", "{}") == 200U);
    const char *fb = s5_session(&s, "x-goog-upload-url");
    CHECK(s5_fb_command(&s, fb, final ? "upload, finalize" : "upload", "0", payload) == (reject ? 400U : 200U));
    if (strict && !final && !reject) {
      CHECK(s5_fb_command(&s, fb, "upload", bytes == 262144U ? "262144" : "524288", "x") == 400U);
      CHECK(s5_fb_command(&s, fb, "query", NULL, "") == 200U);
      CHECK(s2_header_is("x-goog-upload-size-received", bytes == 262144U ? "262144" : "524288"));
    }
    if (partial) {
      if (bytes == 262145U)
        CHECK(s2_body_is("The client sent 262145 bytes, which is not a multiple of the 262144 byte chunk granularity."));
      CHECK(s5_fb_command(&s, fb, "query", NULL, "") == 200U);
      CHECK(s2_header_is("x-goog-upload-status", "active"));
      CHECK(s2_header_is("x-goog-upload-size-received", "262144"));
      payload[262144] = 0;
      CHECK(s5_fb_command(&s, fb, "upload", "262144", payload) == 200U);
      payload[262144] = 'a';
      CHECK(s5_fb_command(&s, fb, "query", NULL, "") == 200U);
      CHECK(s2_header_is("x-goog-upload-size-received", "524288"));
      CHECK(s5_fb_command(&s, fb, "upload, finalize", "524288", "z") == 200U);
      CHECK(s2_header_is("x-goog-upload-status", "final"));
    }
    CHECK(s5_json_start(&s, "json.bin", "{}") == 200U);
    const char *json = s5_session(&s, "location");
    char range[64];
    snprintf(range, sizeof(range), "bytes 0-%zu/%zu", bytes - 1U, partial && bytes == 262145U ? 300000U : bytes + (final ? 0U : 1U));
    CHECK(s5_json_put(&s, json, range, payload) == (short_json ? 400U : final ? 200U : 308U));
    if (partial) CHECK(s2_header_is("range", "bytes=0-262143"));
    if (!final) CHECK(s5_json_put(&s, json, "bytes */*", "") == (short_json ? 400U : 308U));
    if (partial) CHECK(s2_header_is("range", "bytes=0-262143"));
    if (strict && !final && !reject) {
      char cross[512];
      CHECK(s5_json_start(&s, "invalidate.bin", "{}") == 200U);
      json = s5_session(&s, "location");
      snprintf(range, sizeof(range), "bytes 0-%zu/*", bytes - 1U);
      CHECK(s5_json_put(&s, json, range, payload) == 308U);
      snprintf(cross, sizeof(cross), "/v0/b/" SS_BUCKET "/o?%s", strstr(json, "upload_id="));
      snprintf(range, sizeof(range), "bytes %zu-%zu/%zu", bytes, bytes, bytes + 2U);
      CHECK(s5_json_put(&s, json, range, "x") == 400U);
      size_t invalidated = 0U;
      for (size_t i = 0; i < s.e.svc.upload_capacity; ++i) {
        const femu_storage_upload_t *u = &s.e.svc.uploads[i];
        if (u->state != FEMU_ST_UPLOAD_INVALIDATED) continue;
        ++invalidated;
        CHECK(!u->has_declared_total && u->declared_total == 0U && u->received == 0U);
        CHECK(u->buf == NULL && u->cap == 0U && u->spill == NULL);
      }
      CHECK(invalidated == 1U);
      CHECK(s5_json_put(&s, json, "bytes */*", "") == 400U);
      CHECK(s5_fb_command(&s, cross, "query", NULL, "") == 400U);
      CHECK(s2_header("x-goog-upload-status") == NULL && s2_header("x-goog-upload-size-received") == NULL);
      CHECK(s5_fb_command(&s, cross, "upload", "0", "x") == 400U);
      CHECK(s5_fb_command(&s, cross, "finalize", "0", "") == 400U);
      CHECK(s5_req(&s, "DELETE", json, S5_NONE, "") == 400U && s2_body_is("Bad Request"));
    }
    s2_close(&s);
    rows++;
  }
  CHECK(fclose(matrix) == 0 && rows == 24U);
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=r.bin",
                 S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"},
                         {"content-type", "application/json"}),
                 "{\"name\":\"r.bin\",\"contentType\":\"application/octet-stream\"}") == 200U);
    CHECK(g_s2.body.len == 0U);
    const char *url = s2_header("x-goog-upload-url");
    CHECK(url != NULL);
    char kept_url[512];
    snprintf(kept_url, sizeof(kept_url), "%s", url != NULL ? url : "");
    CHECK((s2_header("x-gupload-uploadid") == NULL) == (strict != 0));
    if (strict != 0) {
      CHECK(s2_header_is("x-goog-upload-chunk-granularity", "262144"));
      CHECK(s2_header_is("x-goog-upload-control-url", kept_url));
    } else {
      CHECK(s2_header_is("x-goog-upload-chunk-granularity", "10000"));
    }
    const char *session = s5_session(&s, "x-goog-upload-url");
    CHECK(s5_req(&s, "POST", session, S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "query"}),
                 "") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "active"));
    CHECK((s2_header("x-goog-upload-chunk-granularity") != NULL) == (strict != 0));
    if (strict != 0) CHECK(s2_header_is("x-goog-upload-chunk-granularity", "262144"));
    CHECK(s2_header_is("x-goog-upload-size-received", "0"));
    CHECK((g_s2.body.len == 0U) == (strict != 0));
    CHECK(s5_req(&s, "POST", session,
                 S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "upload"},
                         {"x-goog-upload-offset", "1"}),
                 "x") == 400U);
    if (strict != 0) {
      CHECK(s2_body_is("Client uploaded to the wrong offset (1 instead of 0)."));
      CHECK(s5_ct_is(S5_PLAIN));
    }
    /* A chunk at the right offset, then the query names what is held. */
    CHECK(s5_fb_command(&s, session, "upload", "0", "abc") == (strict ? 400U : 200U));
    if (strict) CHECK(s2_body_is("The client sent 3 bytes, which is not a multiple of the 262144 byte chunk granularity."));
    CHECK(s5_fb_command(&s, session, "query", NULL, "") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "active"));
    CHECK(s2_header_is("x-goog-upload-size-received", strict ? "0" : "3"));
    CHECK(s5_req(&s, "POST", session, S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "cancel"}),
                 "") == 200U);
    CHECK((s2_header("x-goog-upload-status") != NULL) == (strict != 0));
    if (strict != 0) CHECK(s2_header_is("x-goog-upload-status", "cancelled"));
    CHECK((g_s2.body.len == 0U) == (strict != 0));
    /* A cancelled session answers a query with its status; under strict with no size and no granularity (recorded,
     * lean-v5). */
    CHECK(s5_fb_command(&s, session, "query", NULL, "") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "cancelled"));
    if (strict != 0) {
      CHECK(s2_header("x-goog-upload-size-received") == NULL);
      CHECK(s2_header("x-goog-upload-chunk-granularity") == NULL);
      CHECK(g_s2.body.len == 0U);
    }
    /* A finalized session answers its size and no granularity. */
    CHECK(s5_fb_start(&s, "done.bin", "{}") == 200U);
    session = s5_session(&s, "x-goog-upload-url");
    CHECK(s5_fb_command(&s, session, "upload, finalize", "0", "abcde") == 200U);
    CHECK(s5_fb_command(&s, session, "query", NULL, "") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "final"));
    CHECK(s2_header_is("x-goog-upload-size-received", "5"));
    CHECK(s2_header("x-goog-upload-chunk-granularity") == NULL);
    s2_close(&s);
  }
}

/* Ports `resumable_uploads_answer_only_under_their_own_bucket` (storage.rs:5479): a session's ID under another
 * bucket's URL is not that bucket's upload, and the refused request does not disturb the session. */
static FEMU_TEST_NOINLINE void test_strict_storage5_own_bucket(void) {
  s2_env_t s;
  s5_open(&s, true, NULL);
  CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=r.txt&uploadType=resumable",
               S5_HDRS({"content-type", "application/json"}, {"x-goog-upload-protocol", "resumable"},
                       {"x-goog-upload-command", "start"}, {"x-goog-upload-header-content-type", "text/plain"}),
               "{}") == 200U);
  const char *url = s2_header("x-goog-upload-url");
  const char *id = url != NULL ? strstr(url, "upload_id=") : NULL;
  CHECK(id != NULL);
  char upload_id[128], target[512];
  snprintf(upload_id, sizeof(upload_id), "%s", id != NULL ? id + strlen("upload_id=") : "");
  char *amp = strchr(upload_id, '&');
  if (amp != NULL) *amp = '\0';
  static const char *const k_commands[] = {"upload, finalize", "query", "cancel"};
  for (size_t i = 0U; i < 3U; i++) {
    snprintf(target, sizeof(target), "/v0/b/other-bucket/o?name=r.txt&upload_id=%s", upload_id);
    CHECK(s5_req(&s, "POST", target,
                 S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", k_commands[i]},
                         {"x-goog-upload-offset", "0"}),
                 i == 0U ? "hello" : "") == 404U);
  }
  snprintf(target, sizeof(target), "/v0/b/" SS_BUCKET "/o?name=r.txt&upload_id=%s", upload_id);
  CHECK(s5_req(&s, "POST", target,
               S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "upload, finalize"},
                       {"x-goog-upload-offset", "0"}),
               "hello") == 200U);
  CHECK(s5_req(&s, "GET", "/v0/b/" SS_BUCKET "/o/r.txt?alt=media", S5_NONE, "") == 200U);
  CHECK(s2_body_is("hello"));
  CHECK(s5_req(&s, "GET", "/v0/b/other-bucket/o/r.txt?alt=media", S5_NONE, "") == 404U);
  s2_close(&s);
}

/* Ports `a_status_check_of_a_finalized_resumable_upload_answers_the_committed_object` (storage.rs:6932): a status
 * check of a finalized session answers the committed object, exactly as the commit did; a chunk into it stays a
 * 400. */
static FEMU_TEST_NOINLINE void test_strict_storage5_finalized_status_check(void) {
  s2_env_t s;
  s5_open(&s, true, NULL);
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=recovered.bin",
               S5_HDRS({"content-type", "application/json"}, {"x-upload-content-type", "application/pdf"}), "{}") ==
        200U);
  const char *session = s5_session(&s, "location");
  CHECK(s5_json_put(&s, session, "bytes 0-2/6", "abc") == 400U);
  CHECK(s.e.svc.retained_upload_bytes == 0U);
  CHECK(s5_json_put(&s, session, "bytes */*", "") == 400U);
  CHECK(s2_body_is("Invalid request.  The number of bytes uploaded is required to be equal or greater than 262144, except for the final request (it's recommended to be the exact multiple of 262144).  The received request contained 3 bytes, which does not meet this requirement."));
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=recovered.bin",
               S5_HDRS({"content-type", "application/json"}, {"x-upload-content-type", "application/pdf"}), "{}") == 200U);
  session = s5_session(&s, "location");
  CHECK(s5_json_put(&s, session, "bytes 0-5/6", "abcdef") == 200U);
  char commit[4096];
  snprintf(commit, sizeof(commit), "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  static const char *const k_ranges[] = {"bytes */6", "bytes */*"};
  for (size_t i = 0U; i < 2U; i++) {
    if (s5_json_put(&s, session, k_ranges[i], "") != 200U) {
      fprintf(stderr, "s5: status check %s got %u\n", k_ranges[i], g_s2.status);
      CHECK(false);
      continue;
    }
    CHECK(s3_str_is(&s, "name", "recovered.bin"));
    CHECK(s3_str_is(&s, "size", "6"));
    CHECK(s3_str_is(&s, "contentType", "application/pdf"));
    CHECK(s2_body_is(commit));
  }
  CHECK(s5_json_put(&s, session, "bytes 0-2/6", "xyz") == 400U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/recovered.bin?alt=media", S5_NONE, "") == 200U);
  CHECK(s2_body_is("abcdef"));
  s2_close(&s);
}

/* A session ended by a checksum mismatch is the reference's `Aborted` (store.rs `commit_upload`): it holds no bytes,
 * reads as cancelled, refuses chunks as a cancelled session does and cancels again; nothing is published. The
 * mismatch is strict-only, so this is the strict profile's state. */
static FEMU_TEST_NOINLINE void test_strict_storage5_checksum_ends_session(void) {
  static const char k_wrong_md5[] = "{\"md5Hash\":\"AAAAAAAAAAAAAAAAAAAAAA==\"}";
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  /* JSON API: `gcs_resumable_put` answers a status query, a chunk and a cancel of a cancelled session with 499. */
  CHECK(s5_json_start(&s, "j.bin", k_wrong_md5) == 200U);
  const char *session = s5_session(&s, "location");
  CHECK(s5_json_put(&s, session, "bytes 0-4/5", "hello") == 400U);
  CHECK(s2_body_has("checksum mismatch: md5 AAAAAAAAAAAAAAAAAAAAAA== declared, XUFAKrxLKna5cZ2REBfFkg== received"));
  CHECK(s5_json_put(&s, session, "bytes */5", "") == 499U);
  CHECK(s5_is_client_closed());
  CHECK(s5_json_put(&s, session, "bytes */*", "") == 499U);
  CHECK(s5_json_put(&s, session, "bytes 0-4/5", "hello") == 499U);
  CHECK(s5_is_client_closed());
  CHECK(s5_req(&s, "PUT", session, S5_NONE, "hello") == 499U);
  CHECK(s5_req(&s, "DELETE", session, S5_NONE, "") == 499U);
  CHECK(s5_is_client_closed());
  CHECK(!s5_stored(&s, "j.bin"));
  /* The bytes are released with the session: a new upload of the name is unaffected. */
  CHECK(s.e.svc.retained_upload_bytes == 0U);
  CHECK(s5_json_start(&s, "j.bin", "{\"md5Hash\":\"XUFAKrxLKna5cZ2REBfFkg==\"}") == 200U);
  session = s5_session(&s, "location");
  CHECK(s5_req(&s, "PUT", session, S5_NONE, "hello") == 200U);
  CHECK(s5_stored(&s, "j.bin"));

  /* Firebase dialect (`fb_resumable`): the query says `cancelled` and no size, chunks and a finalize are the bare
   * 400, and a cancel is accepted. */
  CHECK(s5_fb_start(&s, "f.bin", k_wrong_md5) == 200U);
  session = s5_session(&s, "x-goog-upload-url");
  CHECK(s5_fb_command(&s, session, "upload, finalize", "0", "hello") == 400U);
  CHECK(s2_body_has("checksum mismatch: md5 AAAAAAAAAAAAAAAAAAAAAA== declared, XUFAKrxLKna5cZ2REBfFkg== received"));
  CHECK(s5_fb_command(&s, session, "query", NULL, "") == 200U);
  CHECK(s2_header_is("x-goog-upload-status", "cancelled"));
  CHECK(s2_header("x-goog-upload-size-received") == NULL);
  CHECK(g_s2.body.len == 0U);
  static const char *const k_commands[] = {"upload, finalize", "upload", "finalize"};
  for (size_t i = 0U; i < 3U; i++) {
    CHECK(s5_fb_command(&s, session, k_commands[i], "0", i == 2U ? "" : "hello") == 400U);
    CHECK(s2_body_is("Bad Request"));
    CHECK(s5_ct_is(S5_PLAIN));
    CHECK(s2_header("x-goog-upload-status") == NULL);
  }
  CHECK(s5_fb_command(&s, session, "cancel", NULL, "") == 200U);
  CHECK(s2_header_is("x-goog-upload-status", "cancelled"));
  CHECK(!s5_stored(&s, "f.bin"));
  CHECK(s.e.svc.retained_upload_bytes == 0U);
  /* The same in one request: the chunk and the finalize together. */
  CHECK(s5_fb_start(&s, "g.bin", "{\"crc32c\":\"AAAAAA==\"}") == 200U);
  session = s5_session(&s, "x-goog-upload-url");
  CHECK(s5_fb_command(&s, session, "upload, finalize", "0", "hello") == 400U);
  CHECK(s2_body_has("checksum mismatch: crc32c AAAAAA== declared, mnG7TA== received"));
  CHECK(s5_fb_command(&s, session, "query", NULL, "") == 200U);
  CHECK(s2_header_is("x-goog-upload-status", "cancelled"));
  CHECK(!s5_stored(&s, "g.bin"));
  s2_close(&s);
}

/* --- Running checksums --- */

typedef struct {
  size_t len;
  const char *md5_hex, *md5_b64, *crc_b64;
} s5_digest_t;

/* The digests of the first `len` bytes of `s5_payload` (computed with Python's hashlib and a bitwise CRC32C). */
static const s5_digest_t kS5Digests[] = {
    {1U, "89e74e640b8c46257a29de0616794d5d", "iedOZAuMRiV6Kd4GFnlNXQ==", "hrc3ug=="},
    {55U, "c9e512626618c9980ef21a96597af94c", "yeUSYmYYyZgO8hqWWXr5TA==", "2rSPpA=="},
    {56U, "ecde7caa08e9f5657c863df107cac60a", "7N58qgjp9WV8hj3xB8rGCg==", "hWO3rg=="},
    {63U, "2f0301069e1c40af7f6c8f843b1b13f2", "LwMBBp4cQK9/bI+EOxsT8g==", "1wEzUA=="},
    {64U, "b6bf87c24b1bc334e2541387a92b981b", "tr+HwksbwzTiVBOHqSuYGw==", "Kx1l2A=="},
    {65U, "f168246f08b6134d66bd2a10343fa9f1", "8Wgkbwi2E01mvSoQND+p8Q==", "HBu1fw=="},
    {119U, "d5dc3d8264de3aa24dee105910ee27fe", "1dw9gmTeOqJN7hBZEO4n/g==", "v+FCAw=="},
    {120U, "bcc139b3848923904860d1eefd6e5923", "vME5s4SJI5BIYNHu/W5ZIw==", "MAoV6g=="},
    {127U, "27670172396247fa5f68637f13f8933d", "J2cBcjliR/pfaGN/E/iTPQ==", "fpapxw=="},
    {128U, "3e85b70ffc8df5c735ecf2a8f14f1bee", "PoW3D/yN9cc17PKo8U8b7g==", "rltMeg=="},
    {129U, "e45ecac9930fe93de302f98ba673ba36", "5F7KyZMP6T3jAvmLpnO6Ng==", "HpUruw=="},
    {500U, "224ad71ce200b9ce674a2e949f7ec2d3", "IkrXHOIAuc5nSi6Un37C0w==", "QDUyFA=="},
    {999U, "17b6277e8e5448e4e3e6a5cae052c819", "F7Ynfo5USOTj5qXK4FLIGQ==", "Uu6X/w=="},
    {1000U, "2b1e78d5765de9e10495a01412a1cf22", "Kx541XZd6eEElaAUEqHPIg==", "/1Lulw=="},
};

static void s5_payload(uint8_t out[1000]) {
  for (size_t i = 0U; i < 1000U; i++) out[i] = (uint8_t)((i * 31U + 7U) & 0xFFU);
}

static const s5_digest_t *s5_digest_of(size_t len) {
  for (size_t i = 0U; i < sizeof(kS5Digests) / sizeof(kS5Digests[0]); i++) {
    if (kS5Digests[i].len == len) return &kS5Digests[i];
  }
  CHECK(false);
  return &kS5Digests[0];
}

/* Whether the last answer is the 308 of a session holding `len` bytes, with their checksums. */
static bool s5_is_incomplete(size_t len) {
  const s5_digest_t *d = s5_digest_of(len);
  char range[48], running[48];
  snprintf(range, sizeof(range), "bytes=0-%zu", len - 1U);
  snprintf(running, sizeof(running), "crc32c=%s", d->crc_b64);
  bool ok = g_s2.status == 308U && s2_header_is("range", range) && s2_header_is("x-goog-running-hash", running) &&
            s2_header_is("x-range-md5", d->md5_hex);
  if (!ok) {
    const char *got = s2_header("x-range-md5");
    fprintf(stderr, "s5: 308 at %zu: status %u md5 %s\n", len, g_s2.status, got != NULL ? got : "(none)");
  }
  return ok;
}

/* Seed sub-block digest boundaries and tiny quota fixtures through the emulator dialect.
 * Restore the original profile before probing or finalizing the retained session. */
#define S5_SEED_SHORT(env, expression) do { \
  femu_profile_kind_t saved_kind = (env)->e.svc.profile.kind; \
  (env)->e.svc.profile.kind = FEMU_PROFILE_EMULATOR; \
  CHECK(expression); \
  (env)->e.svc.profile.kind = saved_kind; \
} while (0)

/* A JSON API session's 308 carries the checksums of exactly the bytes held, whatever the chunking: cuts before, at
 * and after the MD5 block boundary (64) and its padding boundary (56), a status query between chunks (asked twice)
 * and the final object's checksums. The session keeps the running state, so each case must equal the digest of the
 * whole prefix (reference `upload_running_hashes`, storage.rs `running_hashes`; `incomplete`). */
static FEMU_TEST_NOINLINE void test_strict_storage5_running_hashes(void) {
  static const size_t k_cuts[][8] = {
      {64U, 128U, 500U, 1000U},          {1U, 63U, 65U, 127U, 129U, 999U, 1000U}, {63U, 64U, 128U, 1000U},
      {55U, 56U, 119U, 120U, 500U, 1000U}, {56U, 120U, 1000U},                      {1U, 1000U},
      {999U, 1000U},                      {1000U}};
  uint8_t payload[1000];
  s5_payload(payload);
  const s5_digest_t *whole = s5_digest_of(1000U);
  for (size_t ci = 0U; ci < sizeof(k_cuts) / sizeof(k_cuts[0]); ci++) {
    for (int declared = 0; declared < 3; declared++) {
      s2_env_t s;
      s5_open(&s, true, SS_ALLOW_ALL);
      char metadata[160], name[32];
      snprintf(name, sizeof(name), "run-%zu-%d.bin", ci, declared);
      /* No declaration, the right one, and a wrong CRC32C (found only at the last chunk). */
      if (declared == 0) snprintf(metadata, sizeof(metadata), "{}");
      if (declared == 1) snprintf(metadata, sizeof(metadata), "{\"md5Hash\":\"%s\",\"crc32c\":\"%s\"}", whole->md5_b64, whole->crc_b64);
      if (declared == 2) snprintf(metadata, sizeof(metadata), "{\"md5Hash\":\"%s\",\"crc32c\":\"AAAAAA==\"}", whole->md5_b64);
      CHECK(s5_json_start(&s, name, metadata) == 200U);
      const char *session = s5_session(&s, "location");
      size_t at = 0U;
      for (size_t k = 0U; k < 8U && k_cuts[ci][k] != 0U; k++) {
        size_t end = k_cuts[ci][k];
        char range[64];
        snprintf(range, sizeof(range), "bytes %zu-%zu/1000", at, end - 1U);
        if (end < 1000U) s.e.svc.profile.kind = FEMU_PROFILE_EMULATOR;
        uint16_t status = s2_send_body(&s, S2_START, "PUT", session, S5_HDRS({"content-range", range}),
                                       (const char *)payload + at, end - at);
        at = end;
        if (end < 1000U) {
          s.e.svc.profile.kind = FEMU_PROFILE_STRICT;
          CHECK(status == 308U);
          CHECK(s5_json_put(&s, session, "bytes */*", "") == 308U);
          CHECK(s5_is_incomplete(end));
          /* A status query reports the same, any number of times, and changes nothing. */
          for (int again = 0; again < 2; again++) {
            CHECK(s5_json_put(&s, session, "bytes */*", "") == 308U);
            CHECK(s5_is_incomplete(end));
          }
          continue;
        }
        if (declared == 2) {
          CHECK(status == 400U);
          char want[160];
          snprintf(want, sizeof(want), "checksum mismatch: crc32c AAAAAA== declared, %s received", whole->crc_b64);
          CHECK(s2_body_has(want));
          CHECK(!s5_stored(&s, name));
        } else {
          CHECK(status == 200U);
          CHECK(s3_str_is(&s, "md5Hash", whole->md5_b64));
          CHECK(s3_str_is(&s, "crc32c", whole->crc_b64));
          CHECK(s3_str_is(&s, "size", "1000"));
        }
      }
      s2_close(&s);
    }
  }
  /* A session holding nothing names no range and no checksum; the emulator profile never sends the checksums. */
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_json_start(&s, "none.bin", "{}") == 200U);
    const char *session = s5_session(&s, "location");
    CHECK(s5_json_put(&s, session, "bytes */*", "") == 308U);
    CHECK(s2_header("range") == NULL);
    CHECK(s2_header("x-goog-running-hash") == NULL);
    CHECK(s2_header("x-range-md5") == NULL);
    S5_SEED_SHORT(&s, s2_send_body(&s, S2_START, "PUT", session, S5_HDRS({"content-range", "bytes 0-63/1000"}),
                       (const char *)payload, 64U) == 308U);
    CHECK(s5_json_put(&s, session, "bytes */*", "") == 308U);
    CHECK(s2_header_is("range", "bytes=0-63"));
    CHECK((s2_header("x-goog-running-hash") != NULL) == (strict != 0));
    CHECK((s2_header("x-range-md5") != NULL) == (strict != 0));
    s2_close(&s);
  }
}

/* The running state follows the session, not the dialect or the slot: a session the Firebase dialect started and
 * fed continues on the JSON API with the checksums of everything held (strict: one store's session), two sessions
 * fed in turns keep their own state, and a slot reused after a cancel starts from nothing. */
static FEMU_TEST_NOINLINE void test_strict_storage5_running_hashes_dialects(void) {
  uint8_t payload[1000];
  s5_payload(payload);
  const s5_digest_t *whole = s5_digest_of(1000U);
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  /* Two JSON API sessions in turns. */
  const char *sessions[2];
  CHECK(s5_json_start(&s, "a.bin", "{}") == 200U);
  sessions[0] = s5_session(&s, "location");
  CHECK(s5_json_start(&s, "b.bin", "{}") == 200U);
  sessions[1] = s5_session(&s, "location");
  static const size_t k_a[] = {64U, 129U, 1000U}, k_b[] = {1U, 500U, 1000U};
  size_t at[2] = {0U, 0U};
  for (size_t k = 0U; k < 3U; k++) {
    for (size_t which = 0U; which < 2U; which++) {
      size_t end = which == 0U ? k_a[k] : k_b[k];
      char range[64];
      snprintf(range, sizeof(range), "bytes %zu-%zu/1000", at[which], end - 1U);
      if (end < 1000U) s.e.svc.profile.kind = FEMU_PROFILE_EMULATOR;
      uint16_t status = s2_send_body(&s, S2_START, "PUT", sessions[which], S5_HDRS({"content-range", range}),
                                     (const char *)payload + at[which], end - at[which]);
      at[which] = end;
      if (end < 1000U) {
        s.e.svc.profile.kind = FEMU_PROFILE_STRICT;
        CHECK(status == 308U && s5_json_put(&s, sessions[which], "bytes */*", "") == 308U);
        CHECK(s5_is_incomplete(end));
      } else {
        CHECK(status == 200U);
        CHECK(s3_str_is(&s, "md5Hash", whole->md5_b64));
      }
    }
  }
  /* A cancelled session's slot starts from nothing when it is used again: grow the table, cancel them, start anew. */
  for (int round = 0; round < 2; round++) {
    const char *slots[65U];
    for (size_t i = 0U; i < 65U; i++) {
      char name[32];
      snprintf(name, sizeof(name), "slot-%d-%zu.bin", round, i);
      CHECK(s5_json_start(&s, name, "{}") == 200U);
      slots[i] = s5_session(&s, "location");
      size_t first = round == 0 ? 129U : 65U;
      char range[64];
      snprintf(range, sizeof(range), "bytes 0-%zu/1000", first - 1U);
      S5_SEED_SHORT(&s, s2_send_body(&s, S2_START, "PUT", slots[i], S5_HDRS({"content-range", range}), (const char *)payload,
                         first) == 308U);
      CHECK(s5_json_put(&s, slots[i], "bytes */*", "") == 308U);
      CHECK(s5_is_incomplete(first));
    }
    for (size_t i = 0U; i < 65U; i++) CHECK(s5_req(&s, "DELETE", slots[i], S5_NONE, "") == 499U);
  }
  /* Firebase start and chunk, then the JSON API continues the session. */
  CHECK(s5_fb_start(&s, "x.bin", "{}") == 200U);
  const char *url = s2_header("x-goog-upload-url");
  const char *id = url != NULL ? strstr(url, "upload_id=") : NULL;
  CHECK(id != NULL);
  char upload_id[128], target[512];
  snprintf(upload_id, sizeof(upload_id), "%s", id != NULL ? id + strlen("upload_id=") : "");
  char *amp = strchr(upload_id, '&');
  if (amp != NULL) *amp = '\0';
  const char *fb = s5_session(&s, "x-goog-upload-url");
  S5_SEED_SHORT(&s, s2_send_body(&s, S2_START, "POST", fb, S5_HDRS({"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
                     (const char *)payload, 65U) == 200U);
  snprintf(target, sizeof(target), "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&upload_id=%s", upload_id);
  CHECK(s5_json_put(&s, target, "bytes */*", "") == 308U);
  CHECK(s5_is_incomplete(65U));
  S5_SEED_SHORT(&s, s2_send_body(&s, S2_START, "POST", fb,
                                  S5_HDRS({"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "65"}),
                                  (const char *)payload + 65U, 435U) == 200U);
  CHECK(s5_json_put(&s, target, "bytes */*", "") == 308U);
  CHECK(s5_is_incomplete(500U));
  s2_close(&s);
}

/* --- App Check: the project of a bucket --- */

/* Reference `project_of_bucket` (storage.rs:1050, tenancy.rs:184): without a registered session project every
 * bucket, the conventional name of another project included, belongs to the configured project, so App Check judges
 * a request on `demo-other.appspot.com` under `demo-app`: that project's app is admitted and the app registered for
 * `demo-other` is refused there as on the project's own bucket. */
static FEMU_TEST_NOINLINE void test_strict_storage5_ac_bucket_project(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  static const char *const k_buckets[] = {A4_BUCKET, "demo-other.appspot.com", "demo-other.firebasestorage.app",
                                          "unrelated-bucket"};
  for (size_t i = 0U; i < 4U; i++) {
    char list[160], upload[200];
    snprintf(list, sizeof(list), "/v0/b/%s/o", k_buckets[i]);
    snprintf(upload, sizeof(upload), "/v0/b/%s/o?name=p.txt", k_buckets[i]);
    CHECK(a4_req(&a, "GET", list, A4_NONE, a4_token(&a), "") != 403U || !a4_app_check_required(&a));
    CHECK(strcmp(a4_reason(&a), "APP_CHECK_REQUIRED") != 0 && strcmp(a4_reason(&a), "APP_CHECK_INVALID") != 0);
    CHECK(a4_req(&a, "GET", list, A4_NONE, a4_token_at(&a, "demo-other", A4_OTHER_APP, A4_START), "") == 403U);
    if (strncmp(a4_reason(&a), "APP_CHECK_", 10U) != 0) {
      fprintf(stderr, "s5: bucket %s admitted another project's app (%s)\n", k_buckets[i], a4_reason(&a));
      CHECK(false);
    }
    CHECK(a4_req(&a, "GET", list, A4_NONE, NULL, "") == 403U);
    CHECK(a4_app_check_required(&a));
    /* A refused write stores nothing in the bucket. */
    CHECK(a4_req(&a, "POST", upload, A4_NONE, a4_token_at(&a, "demo-other", A4_OTHER_APP, A4_START), "x") == 403U);
    char read[200];
    snprintf(read, sizeof(read), "/storage/v1/b/%s/o/p.txt", k_buckets[i]);
    CHECK(a4_req(&a, "GET", read, A4_HDRS(A4_OWNER), NULL, "") == 404U);
  }
  a4_close(&a);
}

/* --- More of the reference's Storage tests --- */

/* Ports `firebase_finalizing_chunk_wrong_offsets_preserve_each_profiles_error_contract` (storage.rs:9058): a
 * finalizing chunk at the wrong offset is refused in each profile's words, names no upload status and leaves the
 * session active with the bytes it held; the right offset then completes it. */
static FEMU_TEST_NOINLINE void test_strict_storage5_finalizing_wrong_offset(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_fb_start(&s, "finalizing-offset.bin", "{}") == 200U);
    const char *session = s5_session(&s, "x-goog-upload-url");
    S5_SEED_SHORT(&s, s5_fb_command(&s, session, "upload", "0", "ab") == 200U);
    CHECK(s5_fb_command(&s, session, "upload, finalize", "5", "cd") == 400U);
    if (strict != 0) {
      CHECK(s2_body_is("Client uploaded to the wrong offset (5 instead of 2)."));
      CHECK(s5_ct_is(S5_PLAIN));
    } else {
      CHECK(s3_str_is(&s, "error.message", "upload offset mismatch, expected 2"));
      const femu_json_val_t *code = s3_at(s3_body(&s), "error.code");
      CHECK(code != NULL && code->kind != FEMU_JSON_STRING);
      CHECK(s5_ct_is("application/json; charset=utf-8"));
    }
    CHECK(s2_header("x-goog-upload-status") == NULL);
    CHECK(s5_fb_command(&s, session, "query", "0", "") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "active"));
    CHECK(s2_header_is("x-goog-upload-size-received", "2"));
    CHECK(!s5_stored(&s, "finalizing-offset.bin"));
    CHECK(s5_fb_command(&s, session, "upload, finalize", "2", "cd") == 200U);
    CHECK(s5_req(&s, "GET", "/v0/b/" SS_BUCKET "/o/finalizing-offset.bin?alt=media", S5_NONE, "") == 200U);
    CHECK(s2_body_is("abcd"));
    s2_close(&s);
  }
}

/* Ports `a_missing_media_object_answers_text_html_as_production_does` (storage.rs:6550): a media read of an absent
 * object on the JSON API spellings and the XML-style path is production's text, typed as HTML. */
static FEMU_TEST_NOINLINE void test_strict_storage5_missing_media(void) {
  static const char *const k_paths[] = {"/b/" SS_BUCKET "/o/absent.txt?alt=media",
                                        "/storage/v1/b/" SS_BUCKET "/o/absent.txt?alt=media",
                                        "/download/storage/v1/b/" SS_BUCKET "/o/absent.txt?alt=media",
                                        "/" SS_BUCKET "/absent.txt?alt=media"};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    for (size_t i = 0U; i < 4U; i++) {
      if (s5_req(&s, "GET", k_paths[i], S5_NONE, "") != 404U ||
          !s5_ct_is(strict != 0 ? "text/html; charset=UTF-8" : "text/html; charset=utf-8") ||
          !s2_body_is("No such object: " SS_BUCKET "/absent.txt")) {
        fprintf(stderr, "s5: strict=%d %s: %u %s\n", strict, k_paths[i], g_s2.status, g_s2.ct != NULL ? g_s2.ct : "");
        CHECK(false);
      }
    }
    s2_close(&s);
  }
}

/* Ports the PATCH cases of `metadata_with_control_characters_is_refused_at_the_boundary` (storage.rs:6592): a
 * metadata string carrying a control character is refused at the input boundary on both dialects, so it is never
 * echoed into a response header, and the object keeps the metadata it had. Each field is also accepted without the
 * control character, so the refusal is the character's. */
static FEMU_TEST_NOINLINE void test_strict_storage5_metadata_control_characters(void) {
  static const struct {
    const char *path, *body;
    size_t body_len;
  } k_bad[] = {
      {"/v0/b/" SS_BUCKET "/o/x", "{\"contentType\": \"text/plain\r\nX-Injected: 1\"}", 0U},
      {"/b/" SS_BUCKET "/o/x", "{\"contentDisposition\": \"inline\r\nX-Injected: 1\"}", 0U},
      {"/v0/b/" SS_BUCKET "/o/x", "{\"metadata\": {\"k\": \"a\0b\"}}", 26U},
      {"/storage/v1/b/" SS_BUCKET "/o/x", "{\"cacheControl\": \"no-cache\\u0000\"}", 0U},
      {"/storage/v1/b/" SS_BUCKET "/o/x", "{\"contentLanguage\": \"en\\r\\nSet-Cookie: a=b\"}", 0U},
      {"/v0/b/" SS_BUCKET "/o/x", "{\"contentEncoding\": \"gzip\\u001f\"}", 0U},
      {"/v0/b/" SS_BUCKET "/o/x", "{\"contentDisposition\": \"inline\\u007f\"}", 0U},
  };
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=x",
                 S5_HDRS({"content-type", "text/plain"}), "hi") == 200U);
    for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
      size_t len = k_bad[i].body_len != 0U ? k_bad[i].body_len : strlen(k_bad[i].body);
      uint16_t status = s2_send_body(&s, S2_START, "PATCH", k_bad[i].path, S5_HDRS({"content-type", "application/json"}),
                                     k_bad[i].body, len);
      if (status != 400U) {
        fprintf(stderr, "s5: strict=%d control-character case %zu answered %u\n", strict, i, status);
        CHECK(false);
      }
      for (size_t h = 0U; h < g_s2.n; h++) {
        for (size_t k = 0U; k < g_s2.h[h].value.len; k++) CHECK(g_s2.h[h].value.ptr[k] >= 0x20U && g_s2.h[h].value.ptr[k] != 0x7FU);
      }
    }
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/x", S5_NONE, "") == 200U);
    CHECK(s3_str_is(&s, "contentType", "text/plain"));
    CHECK(!s3_has(&s, "contentDisposition") && !s3_has(&s, "cacheControl") && !s3_has(&s, "contentLanguage"));
    CHECK(!s3_has(&s, "metadata.k"));
    /* Without the control character each dialect accepts the field. */
    CHECK(s5_req(&s, "PATCH", "/v0/b/" SS_BUCKET "/o/x", S5_HDRS({"content-type", "application/json"}),
                 "{\"contentDisposition\": \"inline\", \"metadata\": {\"k\": \"ab\"}}") == 200U);
    CHECK(s5_req(&s, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/x", S5_HDRS({"content-type", "application/json"}),
                 "{\"cacheControl\": \"no-cache\"}") == 200U);
    CHECK(s3_str_is(&s, "cacheControl", "no-cache"));
    CHECK(s3_str_is(&s, "contentDisposition", "inline"));
    s2_close(&s);
  }
}

static uint16_t s5_multipart(s2_env_t *s, const char *route, const char *protocol, size_t boundary_len,
                             const char *metadata) {
  char boundary[9000], content_type[9100];
  static char body[28000];
  CHECK(boundary_len < sizeof(boundary));
  memset(boundary, 'b', boundary_len);
  boundary[boundary_len] = '\0';
  snprintf(content_type, sizeof(content_type), "multipart/related; boundary=%s", boundary);
  snprintf(body, sizeof(body),
           "--%s\r\nContent-Type: application/json\r\n\r\n%s\r\n--%s\r\nContent-Type: text/plain\r\n\r\nhello\r\n--%s--",
           boundary, metadata, boundary, boundary);
  return s5_req(s, "POST", route, S5_HDRS({"content-type", content_type}, {"x-goog-upload-protocol", protocol}), body);
}

/* Ports `a_multipart_boundary_is_limited_to_seventy_characters` (storage.rs:10862) and
 * `an_oversized_multipart_boundary_is_refused` (:6696): a boundary of 70 characters is accepted and one of 71, or of
 * 8 KiB, refused on both dialects, in both profiles; a refused upload stores nothing. */
static FEMU_TEST_NOINLINE void test_strict_storage5_multipart_boundary(void) {
  static const struct {
    const char *route, *protocol, *name;
  } k_routes[] = {{"/v0/b/" SS_BUCKET "/o?name=%s&uploadType=multipart", "multipart", "fb"},
                  {"/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=%s", NULL, "json"}};
  static const struct {
    size_t len;
    uint16_t want;
  } k_lens[] = {{1U, 200U}, {69U, 200U}, {70U, 200U}, {71U, 400U}, {72U, 400U}, {8192U, 400U}};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    for (size_t r = 0U; r < 2U; r++) {
      for (size_t i = 0U; i < sizeof(k_lens) / sizeof(k_lens[0]); i++) {
        char name[48], route[256];
        snprintf(name, sizeof(name), "m-%s-%zu.txt", k_routes[r].name, k_lens[i].len);
        snprintf(route, sizeof(route), k_routes[r].route, name);
        uint16_t status = s5_multipart(&s, route, k_routes[r].protocol, k_lens[i].len, "{}");
        if (status != k_lens[i].want) {
          fprintf(stderr, "s5: strict=%d %s boundary of %zu answered %u\n", strict, k_routes[r].name, k_lens[i].len,
                  status);
          CHECK(false);
        }
        CHECK(s5_stored(&s, name) == (k_lens[i].want == 200U));
      }
    }
    s2_close(&s);
  }
}

/* Ports `strict_firebase_multipart_follows_the_recording` (storage.rs:9335): under strict a Firebase multipart
 * upload whose metadata names no type takes the data part's, and a body that is not two parts is production's
 * plain-text refusal. */
static FEMU_TEST_NOINLINE void test_strict_storage5_fb_multipart_recording(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_multipart(&s, "/v0/b/" SS_BUCKET "/o?name=m.txt&uploadType=multipart", "multipart", 8U,
                       "{\"name\":\"m.txt\"}") == 200U);
    CHECK(s3_str_is(&s, "contentType", strict != 0 ? "text/plain" : "application/octet-stream"));
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=n.txt",
                 S5_HDRS({"x-goog-upload-protocol", "multipart"}, {"content-type", "multipart/related; boundary=b"}),
                 "--b\r\nContent-Type: application/json\r\n\r\n{}\r\n--b--") == 400U);
    if (strict != 0) {
      CHECK(s2_body_is("Multipart body does not contain 2 or 3 parts."));
      CHECK(s5_ct_is(S5_PLAIN));
    }
    CHECK(!s5_stored(&s, "n.txt"));
    s2_close(&s);
  }
}

static FEMU_TEST_NOINLINE void test_strict_storage5_gcs_part_types(void) {
  for (unsigned mask = 0; mask < 8U; ++mask) {
    CHECK(femu_storage_multipart_typed(mask & 1U, mask & 2U, mask & 4U) == (mask == 3U || mask == 5U || mask == 7U));
  }
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  const char *route = "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=lf";
  CHECK(s5_req(&s, "POST", route, S5_HDRS({"content-type", "multipart/related; boundary=b"}),
               "--b\nContent-Type: application/json\n\n{}\n--b\nContent-Type: text/plain\n\nABC\r\n--b--") == 200U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf?alt=media", S5_NONE, "") == 200U && s2_body_is("ABC\r"));
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf", S5_HDRS({"if-match", "\"wrong\""}), "") == 412U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf", S5_HDRS({"if-match", "*"}), "") == 200U);
  const femu_json_val_t *etag = s3_at(s3_body(&s), "etag");
  CHECK(etag && etag->kind == FEMU_JSON_STRING && etag->u.str_val.len < 40U);
  char weak[48];
  snprintf(weak, sizeof(weak), "W/\"%.*s\"", (int)etag->u.str_val.len, (const char *)etag->u.str_val.ptr);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf", S5_HDRS({"if-match", weak + 2}), "") == 200U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf", S5_HDRS({"if-match", weak}), "") == 412U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf",
               S5_HDRS({"if-match", "\"wrong\""}, {"if-none-match", "*"}), "") == 412U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf", S5_HDRS({"if-none-match", weak}), "") == 304U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf", S5_HDRS({"if-none-match", "\"other\""}), "") == 200U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf?alt=media", S5_HDRS({"if-match", "\"wrong\""}), "") == 412U);
  CHECK(s5_req(&s, "POST", route, S5_HDRS({"content-type", "multipart/related; boundary=b"}),
               "--b\r\nContent-Type: application/json\r\n\r\n{}\r\n--b\r\nContent-Type: text/plain\r\n\r\nABC\r\r\n--b--") == 200U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf?alt=media", S5_NONE, "") == 200U && s2_body_is("ABC\r"));
  CHECK(s5_req(&s, "POST", route, S5_HDRS({"content-type", "multipart/related; boundary=b"}),
               "--b\r\nContent-Type: application/json\r\n\r\n{}\r\n--b\nContent-Type: text/plain\n\nABC\r\n--b--") == 200U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf?alt=media", S5_NONE, "") == 200U && s2_body_is("ABC\r"));
  CHECK(s5_req(&s, "POST", route, S5_HDRS({"content-type", "multipart/related; boundary=b"}),
               "--b\nContent-Type: application/json\n\n{}\n--b\r\nContent-Type: text/plain\r\n\r\nABC\r\n--b--") == 200U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf?alt=media", S5_NONE, "") == 200U && s2_body_is("ABC"));
  s2_close(&s);
  s5_open(&s, false, SS_ALLOW_ALL);
  CHECK(s5_req(&s, "POST", route, S5_HDRS({"content-type", "multipart/related; boundary=b"}),
               "--b\nContent-Type: application/json\n\n{}\n--b\nContent-Type: text/plain\n\nABC\r\n--b--") == 200U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf?alt=media", S5_NONE, "") == 200U && s2_body_is("ABC"));
  CHECK(s5_req(&s, "POST", "/storage/v1/b/" SS_BUCKET "/o/lf/rewriteTo/b/" SS_BUCKET "/o/lenient?rewriteToken=bad", S5_NONE, "{}") == 200U);
  s2_close(&s);
  s5_open(&s, true, SS_ALLOW_ALL);
  (void)s3_upload(&s, "lf", "data");
  CHECK(s5_req(&s, "POST", "/storage/v1/b/" SS_BUCKET "/o/lf/copyTo/b/" SS_BUCKET "/o/other?rewriteToken=bad", S5_NONE, "{}") == 200U);
#define S5_REWRITE "/storage/v1/b/" SS_BUCKET "/o/lf/rewriteTo/b/" SS_BUCKET "/o/copy?"
  CHECK(s5_req(&s, "POST", S5_REWRITE "maxBytesRewrittenPerCall=bad", S5_NONE, "{}") == 400U);
  CHECK(s5_req(&s, "POST", S5_REWRITE "rewriteToken=bad", S5_NONE, "{}") == 400U);
  CHECK(s5_req(&s, "POST", S5_REWRITE "maxBytesRewrittenPerCall=0", S5_NONE, "{}") == 400U);
  CHECK(s5_req(&s, "POST", S5_REWRITE "maxBytesRewrittenPerCall=1048577", S5_NONE, "{}") == 400U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/copy", S5_NONE, "") == 404U);
  CHECK(s5_req(&s, "POST", S5_REWRITE "maxBytesRewrittenPerCall=1048576", S5_NONE, "{}") == 200U);
  CHECK(s5_req(&s, "POST", S5_REWRITE "maxBytesRewrittenPerCall=2097152", S5_NONE, "{}") == 200U);
#define S5_PAD "x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&"
  CHECK(s5_req(&s, "POST", S5_REWRITE "maxBytesRewrittenPerCall=9223372036854775808", S5_NONE, "{}") == 400U);
  CHECK(s5_req(&s, "POST", S5_REWRITE "maxBytesRewrittenPerCall=bad&" S5_PAD "maxBytesRewrittenPerCall=1048576&sourceGeneration=0", S5_NONE, "{}") == 200U);
  CHECK(s5_req(&s, "POST", S5_REWRITE S5_PAD "rewriteToken=bad", S5_NONE, "{}") == 400U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/lf?softDeleted=true&" S5_PAD "softDeleted=false", S5_NONE, "") == 200U);
#undef S5_PAD
#undef S5_REWRITE
  FILE *table = fopen("verification/pict/storage-gcs-part-types.tsv", "r");
  char line[96], body[256];
  CHECK(table && fgets(line, sizeof(line), table));
  unsigned rows = 0U;
  while (fgets(line, sizeof(line), table)) {
    unsigned meta, media, json;
    CHECK(sscanf(line, "%u%u%u", &meta, &media, &json) == 3);
    const char *metadata[] = {"{}", "{\"contentType\":\"image/png\"}", "{\"contentType\":\"\"}"};
    CHECK(json < 3U);
    snprintf(body, sizeof(body), "--b\r\n%s\r\n%s\r\n--b\r\n%s\r\nhello\r\n--b--",
             meta ? "Content-Type: application/json\r\n" : "", metadata[json],
             media ? "Content-Type: text/plain\r\n" : "");
    uint16_t status = s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=part",
                             S5_HDRS({"content-type", "multipart/related; boundary=b"}), body);
    CHECK(status == (meta ? 200U : 400U));
    if (meta) {
      const char *want = json == 2U ? "" : json == 1U ? "image/png" : media ? "text/plain" : NULL;
      CHECK(want ? s3_str_is(&s, "contentType", want) : !s3_has(&s, "contentType"));
      CHECK(s3_call(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/part", "") == 200U);
      CHECK(want ? s3_str_is(&s, "contentType", want) : !s3_has(&s, "contentType"));
      CHECK(s3_str_is(&s, "size", "5"));
      if (!want) {
        CHECK(s3_call(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/part?alt=media", "") == 200U);
        CHECK(s5_ct_is("application/octet-stream") && s2_body_is("hello"));
        CHECK(s3_call(&s, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/part", "{\"cacheControl\":\"private\"}") == 200U);
        CHECK(!s3_has(&s, "contentType"));
        CHECK(s3_call(&s, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/part", "{\"contentType\":\"\"}") == 200U);
        CHECK(s3_str_is(&s, "contentType", ""));
        CHECK(s3_call(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/part", "") == 200U);
        CHECK(s3_str_is(&s, "contentType", ""));
      }
    } else {
      CHECK(s3_str_is(&s, "error.message", "Parse Error"));
    }
    rows++;
  }
  fclose(table);
  CHECK(rows >= 7U);
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=part",
               S5_HDRS({"content-type", "multipart/related; boundary=b"}),
               "--b\r\nContent-Type: application/json\r\n\r\n{}\r\n--b\r\nContent-Type:\r\n\r\nhello\r\n--b--") == 200U);
  CHECK(s3_str_is(&s, "contentType", ""));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage5_gcs_object_class(void) {
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"cold-zone\",\"storageClass\":\"COLDLINE\"}") == 200U);
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/cold-zone/o?uploadType=media&name=plain", S5_NONE, "abc") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "COLDLINE"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/cold-zone/o/plain", "") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "COLDLINE"));
  CHECK(s5_multipart(&s, "/upload/storage/v1/b/cold-zone/o?uploadType=multipart&name=src", NULL, 1U,
                     "{\"storageClass\":\"ARCHIVE\",\"metadata\":{\"keep\":\"yes\"}}") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "ARCHIVE"));
  uint64_t generation = s3_gen_of(s3_body(&s));
  CHECK(s3_call(&s, "PATCH", "/storage/v1/b/cold-zone/o/src", "{\"storageClass\":\"STANDARD\"}") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "ARCHIVE") && s3_gen_of(s3_body(&s)) == generation);
  CHECK(s3_call(&s, "GET", "/storage/v1/b/cold-zone/o/src", "") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "ARCHIVE"));
  CHECK(s3_call(&s, "POST", "/storage/v1/b/cold-zone/o/src/rewriteTo/b/cold-zone/o/dst", "null") == 200U);
  CHECK(s3_str_is(&s, "resource.storageClass", "ARCHIVE"));
  CHECK(s3_str_is(&s, "resource.contentType", "text/plain"));
  CHECK(s3_str_is(&s, "resource.metadata.keep", "yes"));
  CHECK(s3_call(&s, "POST", "/storage/v1/b/cold-zone/o/src/rewriteTo/b/cold-zone/o/dst",
                "{\"storageClass\":\"NEARLINE\"}") == 200U);
  CHECK(s3_str_is(&s, "resource.storageClass", "NEARLINE"));
  CHECK(!s3_has(&s, "resource.metadata.keep") && !s3_has(&s, "resource.contentType"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/cold-zone/o/dst", "") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "NEARLINE") && !s3_has(&s, "contentType"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/cold-zone/o/dst?alt=media", "") == 200U);
  CHECK(s5_ct_is("application/octet-stream") && s2_body_is("hello"));
  femu_json_val_t saved;
  static const struct { const char *name, *json, *expected; } restores[] = {
      {"restored", "{\"storageClass\":\"STANDARD\"}", "STANDARD"},
      {"omitted", "{}", "COLDLINE"},
      {"null-class", "{\"storageClass\":null}", "COLDLINE"}};
  for (size_t i = 0; i < sizeof(restores) / sizeof(restores[0]); ++i) {
    char path[96];
    snprintf(path, sizeof(path), "/storage/v1/b/cold-zone/o/%s", restores[i].name);
    CHECK(femu_json_parse(femu_slice_from_cstr(restores[i].json), &s.e.arena, &saved) == FEMU_JSON_OK);
    CHECK(femu_storage_restore_object(&s.e.svc, femu_slice_from_cstr("demo-app"), femu_slice_from_cstr("cold-zone"),
                                      femu_slice_from_cstr(restores[i].name), femu_slice_from_cstr("abc"), &saved,
                                      femu_i128_from_sec_nanos(S2_START, 0U), &s.e.arena));
    CHECK(s3_call(&s, "GET", path, "") == 200U);
    CHECK(s3_str_is(&s, "storageClass", restores[i].expected));
  }
  /* A restored legacy class is ignored, not validated as a new GCS request. */
  char legacy[] = "{\"storageClass\":\"old class\"}";
  CHECK(femu_json_parse(femu_slice_from_cstr(legacy), &s.e.arena, &saved) == FEMU_JSON_OK);
  CHECK(femu_storage_restore_object(&s.e.svc, femu_slice_from_cstr("demo-app"), femu_slice_from_cstr(SS_BUCKET),
                                    femu_slice_from_cstr("legacy"), femu_slice_from_cstr("abc"), &saved,
                                    femu_i128_from_sec_nanos(S2_START, 0U), &s.e.arena));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/legacy", "") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "STANDARD"));
  CHECK(femu_btree_upsert(&s.e.svc.storage_store, femu_slice_from_cstr("bkt/" SS_BUCKET),
                         femu_slice_from_cstr("not-json"), NULL) == FEMU_STORE_OK);
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=broken", S5_NONE, "abc") == 500U);
  CHECK(!s5_stored(&s, "broken"));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage5_gcs_custom_time(void) {
  for (uint32_t kind = 0U; kind <= 5U; ++kind)
    CHECK(femu_storage_check_custom_time(kind) == (kind == 1U || kind == 3U));
  /* Compare the marker after every partial update with the original conditional assignment. */
  for (unsigned mask = 0U; mask < 128U; ++mask) {
    bool previous = mask & 1U, present = mask & 2U, replace = mask & 4U, copy = mask & 8U;
    bool preserve = mask & 16U, text = mask & 32U;
    size_t length = mask & 64U;
    bool want = previous;
    if (present || replace) want = femu_storage_empty_header(copy, preserve, text, length);
    CHECK(femu_storage_patch_empty(previous, present, replace, copy, preserve, text, length) == want);
  }
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  const char *upload = "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=timed";
  const char *path = "/storage/v1/b/" SS_BUCKET "/o/timed";
  CHECK(s5_multipart(&s, upload, NULL, 1U, "{}") == 200U);
  CHECK(!s3_has(&s, "customTime") && s3_str_is(&s, "storageClass", "STANDARD"));
  CHECK(s3_call(&s, "PATCH", path, "{\"customTime\":\"2026-09-01T00:00:00Z\"}") == 200U);
  CHECK(s3_str_is(&s, "customTime", "2026-09-01T00:00:00Z"));
  CHECK(s5_multipart(&s, upload, NULL, 1U, "{\"customTime\":\"2026-01-02T03:04:05Z\"}") == 200U);
  CHECK(s3_str_is(&s, "customTime", "2026-01-02T03:04:05Z"));
  CHECK(s3_call(&s, "PATCH", path, "{\"storageClass\":\"ARCHIVE\"}") == 200U);
  CHECK(s3_str_is(&s, "customTime", "2026-01-02T03:04:05Z"));
  CHECK(s3_call(&s, "PATCH", path, "{\"customTime\":\"2026-06-07T08:09:10Z\"}") == 200U);
  CHECK(s3_str_is(&s, "customTime", "2026-06-07T08:09:10Z"));
  uint64_t generation = s3_gen_of(s3_body(&s));
  CHECK(s3_call(&s, "PATCH", path, "{\"customTime\":\"2026-06-07T03:09:10-05:00\"}") == 200U);
  CHECK(s3_str_is(&s, "metageneration", "4"));
  CHECK(s3_call(&s, "PATCH", path, "{\"customTime\":\"2026-06-07T09:09:09.999999999+01:00\",\"contentType\":\"image/png\"}") == 400U);
  CHECK(s3_call(&s, "GET", path, "") == 200U);
  CHECK(s3_gen_of(s3_body(&s)) == generation && s3_str_is(&s, "metageneration", "4"));
  CHECK(s3_str_is(&s, "customTime", "2026-06-07T03:09:10-05:00") && s3_str_is(&s, "contentType", "text/plain"));
  CHECK(s3_str_is(&s, "storageClass", "STANDARD"));
  CHECK(s3_call(&s, "PUT", path, "{\"customTime\":\"2026-06-07T08:09:09.999999999Z\",\"contentType\":\"image/png\"}") == 400U);
  CHECK(s3_call(&s, "GET", path, "") == 200U);
  CHECK(s3_gen_of(s3_body(&s)) == generation && s3_str_is(&s, "metageneration", "4"));
  CHECK(s3_str_is(&s, "customTime", "2026-06-07T03:09:10-05:00") && s3_str_is(&s, "contentType", "text/plain"));
  const char *empty = "{\"contentDisposition\":\"\",\"cacheControl\":\"\"}";
  CHECK(s3_call(&s, "PATCH", path, empty) == 200U);
  CHECK(s3_str_is(&s, "cacheControl", "") && s3_str_is(&s, "contentDisposition", ""));
  CHECK(s3_call(&s, "PATCH", path, "{\"storageClass\":\"ARCHIVE\"}") == 200U);
  CHECK(s3_str_is(&s, "cacheControl", "") && s3_str_is(&s, "contentDisposition", ""));
  CHECK(s3_call(&s, "PATCH", path, "{\"contentDisposition\":null,\"cacheControl\":null}") == 200U);
  CHECK(!s3_has(&s, "cacheControl") && !s3_has(&s, "contentDisposition"));
  CHECK(s3_call(&s, "POST", "/storage/v1/b/" SS_BUCKET "/o/timed/copyTo/b/" SS_BUCKET "/o/copy", empty) == 200U);
  CHECK(s3_str_is(&s, "cacheControl", "") && s3_str_is(&s, "contentDisposition", ""));
  CHECK(s5_multipart(&s, "/v0/b/" SS_BUCKET "/o?name=fb&uploadType=multipart", "multipart", 8U,
                     "{\"name\":\"fb\",\"storageClass\":\"NEARLINE\",\"customTime\":\"2026-01-02T03:04:05Z\"}") == 200U);
  CHECK(!s3_has(&s, "customTime") && s3_str_is(&s, "storageClass", "STANDARD"));
  CHECK(s3_call(&s, "PATCH", path, "{\"customTime\":\"not-a-date\"}") == 400U);
  CHECK(s3_call(&s, "PATCH", path, "{\"storageClass\":\"A\\rB\"}") == 400U);
  CHECK(s3_call(&s, "GET", path, "") == 200U);
  CHECK(s3_str_is(&s, "customTime", "2026-06-07T03:09:10-05:00") && s3_str_is(&s, "storageClass", "STANDARD"));
  CHECK(s3_call(&s, "PATCH", path, "{\"customTime\":\"2026-06-07T02:09:10.000000001-06:00\"}") == 200U);
  CHECK(s3_str_is(&s, "customTime", "2026-06-07T02:09:10.000000001-06:00"));
  CHECK(s3_call(&s, "PUT", path, "{\"customTime\":\"2026-06-07T09:09:10.000000001+01:00\"}") == 200U);
  CHECK(s3_str_is(&s, "customTime", "2026-06-07T09:09:10.000000001+01:00"));
  CHECK(s3_call(&s, "PUT", path, "{\"customTime\":\"2026-06-07T08:09:10.000000002Z\"}") == 200U);
  CHECK(s3_str_is(&s, "customTime", "2026-06-07T08:09:10.000000002Z"));
  CHECK(s3_call(&s, "PUT", path, "{\"storageClass\":\"ARCHIVE\"}") == 200U);
  CHECK(s3_call(&s, "GET", path, "") == 200U);
  CHECK(s3_gen_of(s3_body(&s)) == generation && s3_str_is(&s, "storageClass", "STANDARD"));
  CHECK(s3_str_is(&s, "customTime", "2026-06-07T08:09:10.000000002Z"));
  CHECK(s3_call(&s, "POST", "/storage/v1/b/" SS_BUCKET "/o/timed/rewriteTo/b/" SS_BUCKET "/o/timed",
                "{\"customTime\":\"2025-01-01T00:00:00Z\"}") == 200U);
  CHECK(s3_str_is(&s, "resource.customTime", "2025-01-01T00:00:00Z"));
  CHECK(s3_call(&s, "GET", path, "") == 200U && s3_gen_of(s3_body(&s)) != generation);
  CHECK(s3_str_is(&s, "customTime", "2025-01-01T00:00:00Z") && s3_str_is(&s, "metageneration", "1"));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage5_gcs_query_encoding(void) {
  const size_t lengths[] = {0U, 1U, 2U, 255U, SIZE_MAX};
  for (size_t i = 0; i < sizeof(lengths) / sizeof(*lengths); ++i) {
    size_t n = lengths[i];
    CHECK(femu_storage_session_tail(false, n) == 0U);
    CHECK(femu_storage_session_tail(true, n) == (n > 1U ? n - 1U : 0U));
    for (unsigned mask = 0; mask < 8U; ++mask)
      CHECK(femu_storage_query_encoding(mask & 1U, mask & 2U, mask & 4U, n) == (n && mask >= 1U && mask <= 3U));
  }
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=a.gz&contentEncoding=gzip",
               S5_NONE, "abc") == 200U);
  CHECK(s3_str_is(&s, "contentEncoding", "gzip"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/a.gz", "") == 200U);
  CHECK(s3_str_is(&s, "contentEncoding", "gzip"));
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=bad&contentEncoding=a%0Ab",
               S5_NONE, "abc") == 400U);
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=bad&contentEncoding=a%09b",
               S5_NONE, "abc") == 400U);
  const char *start = "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=check&contentEncoding=gzip";
  CHECK(s5_req(&s, "POST", start, S5_NONE, "{\"md5Hash\":\"bad\"}") == 400U);
  CHECK(s.e.svc.retained_upload_bytes == 0U);
  s.e.svc.retained_upload_bytes = FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES;
  CHECK(s5_req(&s, "POST", start, S5_NONE, "{}") == 429U);
  s.e.svc.retained_upload_bytes = 0U;
  /* The original document fits, but copying its members into the session can exhaust the arena. */
  char padded[10000];
  memset(padded, ' ', sizeof(padded));
  memcpy(padded, "{\"x\":1", 6U);
  padded[sizeof(padded) - 2U] = '}';
  padded[sizeof(padded) - 1U] = '\0';
  femu_arena_t original = s.e.arena;
  CHECK(femu_arena_init_bounded(&s.e.arena, 16384U, 16384U));
  CHECK(s5_req(&s, "POST", start, S5_NONE, padded) == 500U);
  CHECK(s.e.arena.allocation_failed && s.e.svc.retained_upload_bytes == 0U);
  femu_arena_destroy(&s.e.arena);
  s.e.arena = original;
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=check&contentEncoding=a%0Ab",
               S5_NONE, "{\"contentEncoding\":\"br\"}") == 200U);
  CHECK(s5_multipart(&s, "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=multi&contentEncoding=gzip",
                     NULL, 1U, "{}") == 200U);
  CHECK(!s3_has(&s, "contentEncoding"));
  const char *bodies[] = {"", "{}", "{\"contentType\":\"text/plain\"}", "{\"contentEncoding\":\"br\"}", "[1]"};
  for (size_t i = 0; i < sizeof(bodies) / sizeof(*bodies); i++) {
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=b&contentEncoding=gzip",
                 S5_HDRS({"content-type", "application/json"}), bodies[i]) == 200U);
    const char *session = s5_session(&s, "location");
    size_t session_len = strlen(session);
    char session_buf[512];
    CHECK(session_len < sizeof(session_buf));
    memcpy(session_buf, session, session_len + 1U);
    char *encoding = strstr(session_buf, "contentEncoding=gzip");
    CHECK(encoding != NULL);
    memcpy(encoding + strlen("contentEncoding="), "test", 4U);
    CHECK(s5_json_put(&s, session_buf, "bytes 0-2/3", "abc") == 200U);
    CHECK(s3_str_is(&s, "contentEncoding", i == 3U ? "br" : "gzip"));
    if (i == 2U) CHECK(s3_str_is(&s, "contentType", "text/plain"));
  }
  s2_close(&s);
}

/* Ports `json_api_multipart_refusals_differ_between_the_profiles` (storage.rs:10905): the JSON API's refusals of a
 * multipart body. Strict says `invalidPayloadSize` with the part count and answers the one recorded malformed
 * metadata part with the parser's message; the emulator profile answers the official emulator's JSON for both. */
static FEMU_TEST_NOINLINE void test_strict_storage5_json_multipart_refusals(void) {
  static const char k_route[] = "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=m.bin";
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", k_route, S5_HDRS({"content-type", "multipart/related; boundary=b"}),
                 "--b\r\nContent-Type: application/json\r\n\r\n{}\r\n--b--") == 400U);
    if (strict != 0) {
      CHECK(s3_str_is(&s, "error.message", "Payload size invalid. Expected 2-3 payloads. Actual size: 1"));
      CHECK(s3_str_is(&s, "error.errors.0.reason", "invalidPayloadSize"));
    } else {
      CHECK(s3_str_is(&s, "error.message", "Unexpected number of parts in request body"));
    }
    CHECK(s5_multipart(&s, k_route, NULL, 1U, "{invalid-json") == 400U);
    CHECK(s5_ct_is("text/html; charset=UTF-8") == (strict != 0));
    static const char *const k_others[] = {"{", "{a b", "{\"a\":", "{a\"b", "[1"};
    for (size_t i = 0U; i < 5U; i++) {
      CHECK(s5_multipart(&s, k_route, NULL, 1U, k_others[i]) == 400U);
      CHECK(!s2_body_has("between key:value pair"));
    }
    CHECK(s5_multipart(&s, k_route, NULL, 1U, "{a_b-1") == 400U);
    CHECK(s2_body_has("a_b-1\\n") == (strict != 0));
    CHECK(!s5_stored(&s, "m.bin"));
    s2_close(&s);
  }
}

/* Ports `a_put_clears_the_cache_control_it_omits` (storage.rs:8615): a JSON API `PUT` clears the header-like fields
 * it omits and keeps the content type it names. */
static FEMU_TEST_NOINLINE void test_strict_storage5_put_clears_cache_control(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=g.bin",
                 S5_HDRS({"content-type", "application/octet-stream"}), "hello") == 200U);
    CHECK(s3_call(&s, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/g.bin", "{\"cacheControl\":\"private, max-age=0\"}") ==
          200U);
    CHECK(s3_str_is(&s, "cacheControl", "private, max-age=0"));
    CHECK(s3_call(&s, "PUT", "/storage/v1/b/" SS_BUCKET "/o/g.bin",
                  "{\"contentType\":\"text/plain\",\"metadata\":{\"marker\":\"second\"}}") == 200U);
    CHECK(!s3_has(&s, "cacheControl"));
    CHECK(s3_str_is(&s, "contentType", "text/plain"));
    CHECK(s3_str_is(&s, "metadata.marker", "second"));
    s2_close(&s);
  }
}

/* Ports `a_v0_patch_of_an_absent_object_answers_403_in_both_profiles` (storage.rs:2345),
 * `an_absent_firebase_object_answers_the_recorded_json_not_found` (:2816) and
 * `a_malformed_patch_body_answers_the_recorded_parser_errors` (:2841): the Firebase dialect's answers about an
 * absent object and both dialects' answers to a PATCH body that is not JSON, in both profiles. */
static FEMU_TEST_NOINLINE void test_strict_storage5_absent_and_malformed(void) {
  static const char k_not_found[] = "{\n  \"error\": {\n    \"code\": 404,\n    \"message\": \"Not Found.\"\n  }\n}";
  static const char k_firebase[] = "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Parser Error\"\n  }\n}";
  static const char k_gcs[] =
      "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Parse Error: Unexpected end of string. Expected an object "
      "key or }.\\n\\n^\",\n    \"errors\": [\n      {\n        \"message\": \"Parse Error: Unexpected end of string. "
      "Expected an object key or }.\\n\\n^\",\n        \"domain\": \"global\",\n        \"reason\": \"invalid\"\n      }\n    "
      "]\n  }\n}\n";
  CHECK(strlen(k_firebase) == 67U && strlen(k_gcs) == 318U);
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    for (int owner = 0; owner < 2; owner++) {
      const s2_hdr_t h[2] = {{"content-type", "application/json"}, {"authorization", owner != 0 ? "Bearer owner" : NULL}};
      CHECK(s5_req(&s, "PATCH", "/v0/b/" SS_BUCKET "/o/absent.txt", h, 2U, "{\"cacheControl\": \"no-cache\"}") == (strict ? 403U : 404U));
    }
    static const struct {
      const char *method, *path;
    } k_absent[] = {{"GET", "/v0/b/" SS_BUCKET "/o/absent.txt"},
                    {"GET", "/v0/b/" SS_BUCKET "/o/absent.txt?alt=media"},
                    {"DELETE", "/v0/b/" SS_BUCKET "/o/absent.txt"}};
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(s5_req(&s, k_absent[i].method, k_absent[i].path, S5_HDRS({"authorization", NULL}), "") == 404U);
      CHECK(s2_body_is(k_not_found));
      CHECK(s5_ct_is("application/json; charset=UTF-8"));
    }
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=p.txt", S5_HDRS({"authorization", NULL}), "x") == 200U);
    static const struct {
      const char *path;
      bool gcs;
    } k_patch[] = {{"/v0/b/" SS_BUCKET "/o/p.txt", false},
                   {"/v0/b/" SS_BUCKET "/o/absent.txt", false},
                   {"/storage/v1/b/" SS_BUCKET "/o/p.txt", true},
                   {"/storage/v1/b/" SS_BUCKET "/o/absent.txt", true}};
    for (size_t i = 0U; i < 4U; i++) {
      CHECK(s3_call(&s, "PATCH", k_patch[i].path, "{") == 400U);
      if (!s2_body_is(k_patch[i].gcs ? k_gcs : k_firebase)) {
        fprintf(stderr, "s5: strict=%d %s: %.*s\n", strict, k_patch[i].path, (int)g_s2.body.len,
                (const char *)g_s2.body.ptr);
        CHECK(false);
      }
      CHECK(s5_ct_is("application/json; charset=UTF-8"));
    }
    s2_close(&s);
  }
}

/* Reference `strict_v3_cancel_and_session_read_retain_the_initiating_origin` (storage_cors.rs; recorded,
 * STORAGE-STRICTNESS-OBS run-2, `V3-*-cancel` and `V3-*-session-read`): the 499 of a cancel and of a later status
 * check carries the CORS headers of the origin that started the session, though neither request names one. A
 * session started without an origin, and the emulator profile, carry none. */
/* `s2_header` answers from one buffer, so each header is compared before the next is read. */
static bool s5_header_is(const char *name, const char *want) {
  const char *got = s2_header(name);
  return got != NULL && strcmp(got, want) == 0;
}

static bool s5_cors_is(const char *origin) {
  if (origin == NULL) {
    return s2_header("access-control-allow-origin") == NULL && s2_header("access-control-allow-credentials") == NULL;
  }
  return s5_header_is("access-control-allow-origin", origin) &&
         s5_header_is("access-control-expose-headers", "Cache-Control, Content-Type, Date, Expires, Pragma, Vary") &&
         s5_header_is("access-control-allow-credentials", "true") && s5_header_is("vary", "Origin, X-Origin");
}

static FEMU_TEST_NOINLINE void test_strict_storage5_session_origin(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    const char *kept = strict != 0 ? "http://localhost:3000" : NULL;
    const char *start = "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=cancel.txt";
    CHECK(s5_req(&s, "POST", start, S5_HDRS({"origin", "http://localhost:3000"}), "") == 200U);
    const char *session = s5_session(&s, "location");
    if (!strict) {
      for (size_t i = 0; i < s.e.svc.upload_capacity; ++i) CHECK(s.e.svc.uploads[i].origin_len == 0U);
    }
    CHECK(s5_req(&s, "DELETE", session, S5_HDRS({"content-range", "bytes */*"}), "") == 499U);
    CHECK(s5_cors_is(kept));
    CHECK(s5_req(&s, "PUT", session, S5_HDRS({"content-range", "bytes */*"}), "") == 499U);
    CHECK(s5_cors_is(kept));
    /* A request that names its own origin is answered for that one in strict... */
    CHECK(s5_req(&s, "PUT", session, S5_HDRS({"content-range", "bytes */*"}, {"origin", "http://127.0.0.1:5000"}),
                 "") == 499U);
    if (strict != 0) CHECK(s5_cors_is("http://localhost:3000"));
    /* ...and a session started with no origin carries none. */
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=quiet.txt", S5_NONE,
                 "") == 200U);
    session = s5_session(&s, "location");
    CHECK(s5_req(&s, "DELETE", session, S5_NONE, "") == 499U);
    CHECK(s5_cors_is(NULL));
    CHECK(s5_req(&s, "PUT", session, S5_HDRS({"content-range", "bytes */*"}), "") == 499U);
    CHECK(s5_cors_is(NULL));
    CHECK(s5_req(&s, "POST", start, S5_HDRS({"origin", "bad\x7f"}), "") == 403U);
    /* The active session's answers are untouched by the stored origin. */
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=live.txt",
                 S5_HDRS({"origin", "http://localhost:3000"}), "") == 200U);
    session = s5_session(&s, "location");
    CHECK(s5_req(&s, "PUT", session, S5_HDRS({"content-range", "bytes */*"}), "") == 308U);
    CHECK(s2_header("access-control-allow-origin") == NULL);
    s2_close(&s);
  }
}

/* The session matrix (verification/pict/storage-session-commands.pict; the whole product is run, which contains
 * every row of the table): profile x dialect x the session's phase x the command sent into it. The expected
 * statuses are the reference's (`fb_resumable_command`, `gcs_resumable_put`, `gcs_upload` DELETE; store.rs
 * `append_upload_owned`, `cancel_upload`), and every refusal leaves the session and the store as they were. */
enum { S5_ACTIVE, S5_FINAL, S5_DENIED, S5_CANCELLED, S5_MISMATCHED, S5_MISSING, S5_PHASES };
enum { S5_CHUNK, S5_FINALIZE, S5_CHUNK_FINALIZE, S5_CANCEL, S5_QUERY, S5_COMMANDS };

static const s2_hdr_t kS5Anonymous = {"authorization", NULL};

/* One request of the Firebase dialect, as the owner or anonymously. */
static uint16_t s5_fb_as(s2_env_t *s, bool anonymous, const char *session, const char *command, const char *offset,
                         const char *body) {
  if (!anonymous) return s5_fb_command(s, session, command, offset, body);
  return s5_req(s, "POST", session,
                S5_HDRS(kS5Anonymous, {"x-goog-upload-command", command}, {"x-goog-upload-offset", offset}), body);
}

/* Brings a new session of `dialect` to `phase` and returns its URL; two bytes are held when it is active. */
static const char *s5_session_in(s2_env_t *s, bool json, int phase) {
  static const char k_wrong_md5[] = "{\"md5Hash\":\"AAAAAAAAAAAAAAAAAAAAAA==\"}";
  const char *metadata = phase == S5_MISMATCHED ? k_wrong_md5 : "{}";
  if (phase == S5_MISSING) {
    return json ? "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&upload_id=missing"
                : "/v0/b/" SS_BUCKET "/o?upload_id=missing";
  }
  if (json) {
    CHECK(s5_json_start(s, "m.bin", metadata) == 200U);
    const char *session = s5_session(s, "location");
    if (phase == S5_FINAL) {
      CHECK(s5_json_put(s, session, "bytes 0-3/4", "abcd") == 200U);
      return session;
    }
    S5_SEED_SHORT(s, s5_json_put(s, session, "bytes 0-1/4", "ab") == 308U);
    if (phase == S5_CANCELLED) CHECK(s5_req(s, "DELETE", session, S5_NONE, "") == 499U);
    if (phase == S5_MISMATCHED) CHECK(s5_json_put(s, session, "bytes 2-3/4", "cd") == 400U);
    return session;
  }
  bool anonymous = phase == S5_DENIED;
  CHECK(s5_req(s, "POST", "/v0/b/" SS_BUCKET "/o?name=m.bin",
               S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"},
                       {anonymous ? "authorization" : "x-unused", NULL}),
               metadata) == 200U);
  const char *session = s5_session(s, "x-goog-upload-url");
  if (phase == S5_FINAL) CHECK(s5_fb_as(s, false, session, "upload, finalize", "0", "abcd") == 200U);
  if (phase == S5_DENIED) CHECK(s5_fb_as(s, true, session, "upload, finalize", "0", "abcd") == 403U);
  if (phase == S5_ACTIVE || phase == S5_CANCELLED || phase == S5_MISMATCHED) {
    S5_SEED_SHORT(s, s5_fb_as(s, false, session, "upload", "0", "ab") == 200U);
  }
  if (phase == S5_CANCELLED) CHECK(s5_fb_as(s, false, session, "cancel", NULL, "") == 200U);
  if (phase == S5_MISMATCHED) CHECK(s5_fb_as(s, false, session, "finalize", NULL, "") == 400U);
  return session;
}

static uint16_t s5_session_command(s2_env_t *s, bool json, int phase, const char *session, int command) {
  if (json) {
    switch (command) {
      case S5_CHUNK: return s5_json_put(s, session, "bytes 2-2/4", "c");
      case S5_FINALIZE: return s5_json_put(s, session, "bytes 2-3/4", "cd");
      case S5_CHUNK_FINALIZE: return s5_json_put(s, session, "bytes 2-3/*", "cd");
      case S5_CANCEL: return s5_req(s, "DELETE", session, S5_NONE, "");
      default: return s5_json_put(s, session, "bytes */*", "");
    }
  }
  bool anonymous = phase == S5_DENIED;
  switch (command) {
    case S5_CHUNK: return s5_fb_as(s, anonymous, session, "upload", "2", "c");
    case S5_FINALIZE: return s5_fb_as(s, anonymous, session, "finalize", NULL, "");
    case S5_CHUNK_FINALIZE: return s5_fb_as(s, anonymous, session, "upload, finalize", "2", "cd");
    case S5_CANCEL: return s5_fb_as(s, anonymous, session, "cancel", NULL, "");
    default: return s5_fb_as(s, anonymous, session, "query", NULL, "");
  }
}

static uint16_t s5_session_expected(bool strict, bool json, int phase, int command) {
  if (strict && phase == S5_ACTIVE && (command == S5_CHUNK || (json && command == S5_CHUNK_FINALIZE))) return 400U;
  if (phase == S5_MISSING) return 404U;
  if (json) {
    if (phase == S5_CANCELLED || phase == S5_MISMATCHED) return 499U;
    if (phase == S5_ACTIVE) {
      if (command == S5_CANCEL) return 499U;
      return command == S5_FINALIZE ? 200U : 308U;
    }
    return command == S5_QUERY ? 200U : 400U; /* finalized */
  }
  if (phase == S5_ACTIVE) return 200U;
  if (command == S5_QUERY) return 200U;
  if (phase == S5_CANCELLED || phase == S5_MISMATCHED) return command == S5_CANCEL ? 200U : 400U;
  if (command == S5_CANCEL) return 400U;
  if (phase == S5_FINAL) return command == S5_FINALIZE ? 200U : 400U;
  /* Refused by the rules: the finalize replays the refusal; a chunk is the bare 400 in both profiles. */
  if (command == S5_FINALIZE) return 403U;
  return 400U;
}

static FEMU_TEST_NOINLINE void test_strict_storage5_session_matrix(void) {
  size_t mismatches = 0U, cells = 0U;
  for (int strict = 1; strict >= 0; strict--) {
    for (int json = 0; json < 2; json++) {
      for (int phase = 0; phase < S5_PHASES; phase++) {
        /* The JSON API is not under the rules, and only strict holds an upload to declared checksums. */
        if (phase == S5_DENIED && json != 0) continue;
        if (phase == S5_MISMATCHED && strict == 0) continue;
        for (int command = 0; command < S5_COMMANDS; command++) {
          s2_env_t s;
          s5_open(&s, strict != 0, SS_DENY_ALL);
          const char *session = s5_session_in(&s, json != 0, phase);
          bool was_stored = s5_stored(&s, "m.bin");
          uint16_t got = s5_session_command(&s, json != 0, phase, session, command);
          uint16_t want = s5_session_expected(strict != 0, json != 0, phase, command);
          cells++;
          if (got != want) {
            fprintf(stderr, "s5 matrix: strict=%d json=%d phase=%d command=%d: %u, expected %u\n", strict, json, phase,
                    command, got, want);
            mismatches++;
          }
          /* Only an active session's finalization publishes; nothing else changes what is stored. */
          bool publishes = phase == S5_ACTIVE && (command == S5_FINALIZE || command == S5_CHUNK_FINALIZE) &&
                           !(json != 0 && command == S5_CHUNK_FINALIZE);
          CHECK(s5_stored(&s, "m.bin") == (was_stored || publishes));
          /* A second cancel of anything but a finished session is accepted like the first. */
          if (command == S5_CANCEL && (got == 200U || got == 499U)) {
            CHECK(s5_session_command(&s, json != 0, phase, session, S5_CANCEL) == got);
          }
          s2_close(&s);
        }
      }
    }
  }
  CHECK(mismatches == 0U);
  CHECK(cells == 100U);
}

/* The last answer names a download token that is not empty. */
static bool s5_has_token(s2_env_t *s) {
  const femu_json_val_t *token = s3_at(s3_body(s), "downloadTokens");
  return token != NULL && token->kind == FEMU_JSON_STRING && token->u.str_val.len > 0U;
}

/* Ports `the_firebase_dialect_spells_crc32c_in_base64_on_every_answer` (storage.rs:2669; recorded, stage 3 v9): the
 * upload's answer, a metadata read and an update all spell `crc32c` in base64, in both profiles. */
static FEMU_TEST_NOINLINE void test_strict_storage5_fb_crc32c_spelling(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=c.txt&uploadType=media",
                 S5_HDRS({"authorization", NULL}, {"content-type", "text/plain"}), "abc") == 200U);
    CHECK(s3_str_is(&s, "crc32c", "Nks/tw=="));
    CHECK(s5_req(&s, "GET", "/v0/b/" SS_BUCKET "/o/c.txt", S5_HDRS({"authorization", NULL}), "") == 200U);
    CHECK(s3_str_is(&s, "crc32c", "Nks/tw=="));
    CHECK(s5_req(&s, "PATCH", "/v0/b/" SS_BUCKET "/o/c.txt",
                 S5_HDRS({"authorization", NULL}, {"content-type", "application/json"}),
                 "{\"cacheControl\": \"no-cache\"}") == 200U);
    CHECK(s3_str_is(&s, "crc32c", "Nks/tw=="));
    CHECK(s3_str_is(&s, "cacheControl", "no-cache"));
    s2_close(&s);
  }
}

/* Ports `only_a_metadata_read_mints_the_first_download_token` (storage.rs:2703; recorded, stage 3 v9): a Firebase
 * media read of an object without a token leaves it as it was; the first metadata read mints one and advances the
 * metageneration, once. */
static FEMU_TEST_NOINLINE void test_strict_storage5_token_minted_on_metadata_read(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?name=m.txt&uploadType=media",
                 S5_HDRS({"content-type", "text/plain"}), "hello") == 200U);
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/m.txt", S5_NONE, "") == 200U);
    CHECK(s3_str_is(&s, "metageneration", "1"));
    CHECK(s5_req(&s, "GET", "/v0/b/" SS_BUCKET "/o/m.txt?alt=media", S5_HDRS({"authorization", NULL}), "") == 200U);
    CHECK(s2_body_is("hello"));
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/m.txt", S5_NONE, "") == 200U);
    CHECK(s3_str_is(&s, "metageneration", "1"));
    CHECK(!s3_has(&s, "metadata"));
    CHECK(s5_req(&s, "GET", "/v0/b/" SS_BUCKET "/o/m.txt", S5_HDRS({"authorization", NULL}), "") == 200U);
    CHECK(s3_str_is(&s, "metageneration", "2"));
    CHECK(s5_has_token(&s));
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/m.txt", S5_NONE, "") == 200U);
    CHECK(s3_str_is(&s, "metageneration", "2"));
    /* A second metadata read finds the token and mints nothing. */
    CHECK(s5_req(&s, "GET", "/v0/b/" SS_BUCKET "/o/m.txt", S5_HDRS({"authorization", NULL}), "") == 200U);
    CHECK(s3_str_is(&s, "metageneration", "2"));
    s2_close(&s);
  }
}

/* Ports `the_firebase_dialect_omits_empty_metadata_and_absent_tokens` (storage.rs:2756; recorded, stage 3 v9): an
 * upload without custom metadata answers a token and no `metadata`; an update of an object never read answers no
 * `downloadTokens`; an empty map is never written. */
static FEMU_TEST_NOINLINE void test_strict_storage5_fb_omits_empty_metadata(void) {
  static const s2_hdr_t k_json[] = {{"authorization", NULL}, {"content-type", "application/json"}};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=e.txt&uploadType=media",
                 S5_HDRS({"authorization", NULL}, {"content-type", "text/plain"}), "hello") == 200U);
    CHECK(s5_has_token(&s));
    CHECK(!s3_has(&s, "metadata"));
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?name=g.txt&uploadType=media",
                 S5_HDRS({"content-type", "text/plain"}), "hello") == 200U);
    const char *target = "/v0/b/" SS_BUCKET "/o/g.txt";
    CHECK(s5_req(&s, "PATCH", target, k_json, 2U, "{\"metadata\": {\"owner\": \"new\"}}") == 200U);
    CHECK(!s3_has(&s, "downloadTokens"));
    CHECK(s3_str_is(&s, "metadata.owner", "new"));
    CHECK(s5_req(&s, "PATCH", target, k_json, 2U, "{\"metadata\": null}") == 200U);
    CHECK(!s3_has(&s, "metadata"));
    CHECK(s5_req(&s, "PATCH", target, k_json, 2U, "{\"metadata\": {}}") == 200U);
    CHECK(!s3_has(&s, "metadata"));
    s2_close(&s);
  }
}

/* Ports `a_firebase_upload_defaults_the_content_disposition_to_inline_with_the_file_name` (storage.rs:2996;
 * recorded, stage 3 v9) and `a_json_api_resumable_upload_gets_no_default_content_disposition` (:3324): a Firebase
 * upload that names no disposition gets `inline` with the last path segment as the file name, in the answer and on
 * later reads of both dialects; one it names is kept; a JSON API resumable upload gets none. */
static FEMU_TEST_NOINLINE void test_strict_storage5_default_content_disposition(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=object.bin&uploadType=media",
                 S5_HDRS({"authorization", NULL}, {"content-type", "text/plain"}), "hello") == 200U);
    CHECK(s3_str_is(&s, "contentDisposition", "inline; filename*=utf-8''object.bin"));
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=dir%2Fsub%20dir%2Fb%20c.txt&uploadType=media",
                 S5_HDRS({"authorization", NULL}, {"content-type", "text/plain"}), "hello") == 200U);
    CHECK(s3_str_is(&s, "contentDisposition", "inline; filename*=utf-8''b%20c.txt"));
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/object.bin", S5_NONE, "") == 200U);
    CHECK(s3_str_is(&s, "contentDisposition", "inline; filename*=utf-8''object.bin"));
    static const char k_body[] =
        "--b\r\nContent-Type: application/json\r\n\r\n{\"contentType\":\"text/plain\",\"contentDisposition\":"
        "\"attachment\"}\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--";
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=named.txt&uploadType=multipart",
                 S5_HDRS({"authorization", NULL}, {"content-type", "multipart/related; boundary=b"},
                         {"x-goog-upload-protocol", "multipart"}),
                 k_body) == 200U);
    CHECK(s3_str_is(&s, "contentDisposition", "attachment"));
    /* The download header: strict sends the stored value, the emulator profile the official shape. */
    CHECK(s5_req(&s, "GET", "/v0/b/" SS_BUCKET "/o/object.bin?alt=media", S5_HDRS({"authorization", NULL}), "") ==
          200U);
    CHECK(s2_header_is("content-disposition",
                       strict != 0 ? "inline; filename*=utf-8''object.bin" : "inline; filename*=object.bin"));
    /* The default belongs to the Firebase protocol. */
    CHECK(s5_json_start(&s, "res.bin", "{}") == 200U);
    const char *session = s5_session(&s, "location");
    CHECK(s5_json_put(&s, session, "bytes 0-2/3", "abc") == 200U);
    CHECK(!s3_has(&s, "contentDisposition"));
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/res.bin", S5_NONE, "") == 200U);
    CHECK(!s3_has(&s, "contentDisposition"));
    s2_close(&s);
  }
}

/* The part count strict reports for a JSON API multipart body that is not two parts (reference
 * `split_multipart_parts`, `find_delimiter`): a delimiter counts only at the start of a line and when a line break,
 * the end, or `--` and blanks follow it; line breaks may be bare LFs; a body that never closes has no parts. */
static FEMU_TEST_NOINLINE void test_strict_storage5_multipart_part_count(void) {
  static const char k_route[] = "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=m.bin";
  static const struct {
    const char *body;
    const char *count;
  } k_cases[] = {
      {"--b\nContent-Type: application/json\n\n{}\n--b\n\nB\n--b\n\nC\n--b--", "3"},
      {"--b\r\n\r\n{}\r\n--b\r\n\r\nB\r\n--b\r\n\r\nC\r\n--b-- \t\r\nepilogue", "3"},
      {"--b\r\n\r\n{}\r\n--b\r\n\r\nB\r\n--b\r\n\r\nC\r\n--b--", "3"},
      {"--b\r\n\r\n{}\r\n--b\r\n\r\nB\r\n--b\r\n\r\nC\r\n--b-- ", "3"},
      {"--b\r\n\r\n{}\r\n--b\r\n\r\nB\r\n--b\r\n\r\nC\r\n--b--x", "0"},
      {"--b\r\n\r\n{}\r\n--b\r\n\r\nB\r\n--b\r\n\r\nC\r\n--b", "0"},
      {"--b\r\n\r\n{}\r\n--bfalse\r\n\r\nB\r\n--b--", "1"},
      {"--b\r\n\r\n{} --b\r\n\r\nB\r\n--b--", "1"},
      {"preamble\r\n--b\r\n\r\n{}\r\n--b--\r\n", "1"},
      {"--b--", "0"},
      {"hello", "0"},
      {"", "0"},
  };
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    char want[96];
    snprintf(want, sizeof(want), "Payload size invalid. Expected 2-3 payloads. Actual size: %s", k_cases[i].count);
    uint16_t status =
        s5_req(&s, "POST", k_route, S5_HDRS({"content-type", "multipart/related; boundary=b"}), k_cases[i].body);
    if (status != 400U || !s3_str_is(&s, "error.message", want)) {
      fprintf(stderr, "s5: part-count case %zu answered %u\n", i, status);
      CHECK(false);
    }
    CHECK(s3_str_is(&s, "error.errors.0.reason", "invalidPayloadSize"));
    CHECK(!s5_stored(&s, "m.bin"));
  }
  s2_close(&s);
}

/* The one malformed metadata part strict words as the JSON API parser does (reference `bare_word_after_brace`,
 * `production_name_error`): `{` and a word of letters, digits, `-` and `_`. The message repeats the word and puts a
 * caret under its end; anything else keeps the official emulator's answer. */
static FEMU_TEST_NOINLINE void test_strict_storage5_bare_word_metadata(void) {
  static const char k_route[] = "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=m.bin";
  static const struct {
    const char *metadata;
    const char *message;
  } k_words[] = {
      {"{invalid-json",
       "Parse Error: Unexpected end of string. Expected : between key:value pair.\ninvalid-json\n            ^"},
      {"{a", "Parse Error: Unexpected end of string. Expected : between key:value pair.\na\n ^"},
      {" {azAZ09-_ ",
       "Parse Error: Unexpected end of string. Expected : between key:value pair.\nazAZ09-_\n        ^"},
  };
  static const char *const k_others[] = {"{a`", "{a{", "{a@", "{a[", "{a/", "{a:", "{invalid!", "{!a", "a{", "{"};
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  for (size_t i = 0U; i < sizeof(k_words) / sizeof(k_words[0]); i++) {
    CHECK(s5_multipart(&s, k_route, NULL, 1U, k_words[i].metadata) == 400U);
    CHECK(s5_ct_is("text/html; charset=UTF-8"));
    CHECK(s3_str_is(&s, "error.message", k_words[i].message));
    CHECK(s3_str_is(&s, "error.errors.0.message", k_words[i].message));
    CHECK(s3_str_is(&s, "error.errors.0.reason", "invalid"));
  }
  for (size_t i = 0U; i < sizeof(k_others) / sizeof(k_others[0]); i++) {
    if (s5_multipart(&s, k_route, NULL, 1U, k_others[i]) != 400U || s2_body_has("Parse Error") ||
        s5_ct_is("text/html; charset=UTF-8")) {
      fprintf(stderr, "s5: metadata %s was worded as a bare word\n", k_others[i]);
      CHECK(false);
    }
    CHECK(s3_str_is(&s, "error.message", "Unexpected number of parts in request body"));
  }
  CHECK(!s5_stored(&s, "m.bin"));
  s2_close(&s);
}

/* Strict types a Firebase multipart object by its data part only when the metadata names no type and the part's
 * type can be kept (reference `fb_upload`: `declared_content_type`). */
static FEMU_TEST_NOINLINE void test_strict_storage5_fb_multipart_data_type(void) {
  static char type255[256], type256[257], body[1024];
  memset(type255, 'x', 255U);
  memcpy(type255, "a/", 2U);
  memset(type256, 'x', 256U);
  memcpy(type256, "a/", 2U);
  const struct {
    const char *metadata, *part_type, *want;
  } k_cases[] = {
      {"{}", "text/plain", "text/plain"},
      {"{\"contentType\":\"image/png\"}", "text/plain", "image/png"},
      {"{}", NULL, NULL},
      {"{}", "", ""},
      {"{}", "x", "x"},
      {"{}", type255, type255},
      {"{}", type256, type256},
  };
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    char header[300] = "";
    if (k_cases[i].part_type != NULL) snprintf(header, sizeof(header), "Content-Type: %s\r\n", k_cases[i].part_type);
    snprintf(body, sizeof(body), "--b\r\nContent-Type: application/json\r\n\r\n%s\r\n--b\r\n%s\r\nhello\r\n--b--",
             k_cases[i].metadata, header);
    uint16_t status = s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=t.bin",
                             S5_HDRS({"x-goog-upload-protocol", "multipart"},
                                     {"content-type", "multipart/related; boundary=b"}),
                             body);
    if (k_cases[i].part_type == NULL) {
      CHECK(status == 400U);
      CHECK(s2_body_is("Failed to parse multipart request body part. Missing content type."));
      continue;
    }
    if (status != 200U || !s3_str_is(&s, "contentType", k_cases[i].want)) {
      fprintf(stderr, "s5: data-type case %zu answered %u\n", i, status);
      CHECK(false);
    }
  }
  s2_close(&s);
}

/* Every session slot is searched when a session is addressed under another bucket: the last slot, once finalized, refuses a chunk with the 400 of a finalized session, and an unknown id stays a 404. */
static FEMU_TEST_NOINLINE void test_strict_storage5_last_session_slot(void) {
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  const char *session = NULL;
  char name[32];
  CHECK(!s.e.svc.uploads && s.e.svc.upload_capacity == 0U);
  for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    femu_arena_reset_state(&s.e.arena);
    snprintf(name, sizeof(name), "slot-%zu.bin", i);
    CHECK(s5_json_start(&s, name, "{}") == 200U);
    session = s5_session(&s, "location");
  }
  CHECK(s.e.svc.upload_capacity == FEMU_MAX_STORAGE_UPLOADS);
  CHECK(s5_json_start(&s, "one-too-many.bin", "{}") == 429U);
  CHECK(s5_json_put(&s, session, "bytes 0-3/4", "abcd") == 200U);
  const char *id = strstr(session, "upload_id=");
  CHECK(id != NULL);
  char target[256];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/other-bucket/o?uploadType=resumable&%s", id);
  CHECK(s5_json_put(&s, target, "bytes 0-3/4", "abcd") == 400U);
  CHECK(s5_json_put(&s, "/upload/storage/v1/b/other-bucket/o?uploadType=resumable&upload_id=unknown", "bytes 0-3/4",
                    "abcd") == 404U);
  s2_close(&s);
}

/* The Java client sends `storage.update` as a POST that names PATCH in `X-HTTP-Method-Override`. The request is judged
 * and answered as one with that method, on the JSON API's bucket and object only. */
static FEMU_TEST_NOINLINE void test_strict_storage5_method_override(void) {
#define S5_OBJ "/storage/v1/b/" SS_BUCKET "/o/a.txt"
#define S5_OVER(m) S5_HDRS({"content-type", "application/json"}, {"X-HTTP-Method-Override", m})
  static const char *const k_patch[] = {"PATCH", "patch", "Patch"};
  static const char *const k_other[] = {"", "GET", "POST", "PATCHX", "PATC", "HEAD"};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    (void)s3_upload(&s, "a.txt", "hello");
    for (size_t i = 0U; i < 3U; i++) {
      char body[64];
      snprintf(body, sizeof(body), "{\"contentType\":\"text/x-%zu\"}", i);
      CHECK(s5_req(&s, "POST", S5_OBJ, S5_OVER(k_patch[i]), body) == 200U);
      snprintf(body, sizeof(body), "text/x-%zu", i);
      CHECK(s3_str_is(&s, "contentType", body));
      CHECK(s5_req(&s, "GET", S5_OBJ, S5_NONE, "") == 200U && s3_str_is(&s, "contentType", body));
    }
    /* Any other name leaves the POST as it was, and so does the header on another method. */
    uint16_t bare = s5_req(&s, "POST", S5_OBJ, S5_HDRS({"content-type", "application/json"}), "{}");
    CHECK(bare == 501U);
    for (size_t i = 0U; i < sizeof(k_other) / sizeof(k_other[0]); i++) {
      CHECK(s5_req(&s, "POST", S5_OBJ, S5_OVER(k_other[i]), "{}") == bare);
    }
    CHECK(s5_req(&s, "GET", S5_OBJ, S5_OVER("DELETE"), "") == 200U && s5_stored(&s, "a.txt"));
    /* A PUT is answered as the PUT itself is. */
    uint16_t put = s5_req(&s, "PUT", S5_OBJ, S5_HDRS({"content-type", "application/json"}), "{\"contentType\":\"text/x-p\"}");
    CHECK(s5_req(&s, "POST", S5_OBJ, S5_OVER("PUT"), "{\"contentType\":\"text/x-p\"}") == put);
    /* A copy is a POST of its own: the header does not turn it into anything else. */
    CHECK(s5_req(&s, "POST", S5_OBJ "/copyTo/b/" SS_BUCKET "/o/copy.txt", S5_OVER("DELETE"), "") == 200U);
    CHECK(s5_stored(&s, "copy.txt") && s5_stored(&s, "a.txt"));
    CHECK(s5_req(&s, "POST", S5_OBJ, S5_OVER("DELETE"), "") == 204U);
    CHECK(!s5_stored(&s, "a.txt"));
    /* A bucket: `versioning` and `labels` in both profiles. */
    const char *bucket = "/storage/v1/b/" SS_BUCKET;
    CHECK(s5_req(&s, "POST", bucket, S5_OVER("PATCH"), "{\"versioning\":{\"enabled\":true}}") == 200U);
    const femu_json_val_t *enabled = s3_at(s3_body(&s), "versioning.enabled");
    CHECK(enabled != NULL && enabled->kind == FEMU_JSON_BOOL && enabled->u.bool_val);
    CHECK(s5_req(&s, "POST", bucket, S5_OVER("PATCH"), "{\"labels\":{\"k\":\"2\"}}") == 200U);
    CHECK(s3_str_is(&s, "labels.k", "2"));
    if (strict) {
      CHECK(s5_req(&s, "POST", "/storage/v1/b", S5_OVER("PATCH"), "{\"name\":\"over-made\"}") == 200U);
      CHECK(s5_req(&s, "POST", "/storage/v1/b/over-made", S5_OVER("DELETE"), "") == 204U);
      CHECK(s5_req(&s, "GET", "/storage/v1/b/over-made", S5_NONE, "") == 404U);
    }
    s2_close(&s);
  }
#undef S5_OVER
#undef S5_OBJ
  /* App Check judges it as that method too: without a token nothing changes, with one it runs. */
  a4_env_t a;
  a4_open_with(&a, "enforced", "capability", true);
  (void)a4_seed(&a, "guarded.txt");
  static const char k_guarded[] = "/storage/v1/b/" A4_BUCKET "/o/guarded.txt";
  static const char *const k_both[] = {"PATCH", "DELETE"};
  for (size_t i = 0U; i < 2U; i++) {
    CHECK(a4_req(&a, "POST", k_guarded, A4_HDRS({"content-type", "application/json"}, {"x-http-method-override", k_both[i]}), NULL,
                 "{}") == 403U);
    CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  }
  CHECK(a4_req(&a, "POST", k_guarded, A4_HDRS(A4_OWNER, {"content-type", "application/json"}, {"x-http-method-override", "PATCH"}),
               a4_token(&a), "{\"contentType\":\"text/x-ok\"}") == 200U);
  a4_close(&a);
}

/* A creation's `location` and `storageClass` are answered as production spells them, with the location's type; a PATCH
 * may repeat the bucket's own name, as `storage.update(BucketInfo)` always does, and no other. */
static FEMU_TEST_NOINLINE void test_strict_storage5_bucket_placement(void) {
  static const struct {
    const char *location, *want, *type;
  } k_places[] = {
      {"US", "US", "multi-region"},           {"eu", "EU", "multi-region"},     {"Asia", "ASIA", "multi-region"},
      {"NAM4", "NAM4", "dual-region"},        {"eur4", "EUR4", "dual-region"},  {"ASIA1", "ASIA1", "dual-region"},
      {"us-central1", "US-CENTRAL1", "region"}, {"EUROPE-WEST12", "EUROPE-WEST12", "region"},
  };
  static const char *const k_bad[] = {
      "\"location\":\"\"",          "\"location\":1",      "\"location\":null",     "\"location\":\"nowhere\"",
      "\"location\":\"us-central\"", "\"location\":\"us1\"", "\"location\":\"a b-1\"", "\"storageClass\":\"\"",
      "\"storageClass\":{}",       "\"locationType\":7",  "\"location\":\"us-\\u0000-1\"", "\"somewhere\":\"US\""};
  s2_env_t s;
  s5_open(&s, true, SS_ALLOW_ALL);
  char target[96], body[256];
  for (size_t i = 0U; i < sizeof(k_places) / sizeof(k_places[0]); i++) {
    snprintf(body, sizeof(body), "{\"name\":\"place-%zu\",\"location\":\"%s\",\"locationType\":\"region\",\"storageClass\":\"nearline\"}",
             i, k_places[i].location);
    CHECK(s3_call(&s, "POST", "/storage/v1/b", body) == 200U);
    for (size_t again = 0U; again < 3U; again++) {
      CHECK(s3_str_is(&s, "location", k_places[i].want) && s3_str_is(&s, "locationType", k_places[i].type));
      CHECK(s3_str_is(&s, "storageClass", "NEARLINE"));
      /* Read back, and still there after an update. */
      snprintf(target, sizeof(target), "/storage/v1/b/place-%zu", i);
      snprintf(body, sizeof(body), "{\"name\":\"place-%zu\",\"labels\":{\"a\":\"b\"}}", i);
      CHECK(s3_call(&s, again == 0U ? "GET" : "PATCH", target, again == 0U ? "" : body) == 200U);
    }
  }
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"place-none\"}") == 200U);
  CHECK(s3_str_is(&s, "location", "US") && s3_str_is(&s, "locationType", "multi-region") && s3_str_is(&s, "storageClass", "STANDARD"));
  /* Java google-cloud-storage serializes `"retentionPolicy": null` on bucket creation; null means unset. */
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"place-null-rp\",\"location\":\"US\",\"retentionPolicy\":null}") == 200U);
  CHECK(s3_str_is(&s, "location", "US"));
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"place-rp\",\"retentionPolicy\":{\"retentionPeriod\":60}}") == 200U);
  CHECK(s3_str_is(&s, "retentionPolicy.retentionPeriod", "60"));
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    snprintf(body, sizeof(body), "{\"name\":\"place-bad\",%s}", k_bad[i]);
    uint16_t status = s3_call(&s, "POST", "/storage/v1/b", body);
    if (status != 400U) fprintf(stderr, "%s: %u\n", body, status);
    CHECK(status == 400U);
    CHECK(s3_call(&s, "GET", "/storage/v1/b/place-bad", "") == 404U);
  }
  static const char *const k_names[] = {"\"place-1\"", "\"place-\"", "\"\"", "null", "0"};
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    snprintf(body, sizeof(body), "{\"labels\":{\"a\":\"changed\"},\"name\":%s}", k_names[i]);
    CHECK(s3_call(&s, "PATCH", "/storage/v1/b/place-0", body) == 400U);
    CHECK(s3_str_is(&s, "error.message", "bucket name must be place-0"));
    CHECK(s3_call(&s, "GET", "/storage/v1/b/place-0", "") == 200U && s3_str_is(&s, "labels.a", "b"));
  }
  s2_close(&s);
}

/* --- A multipart request under `Content-Encoding: gzip` ---
 *
 * The Java client compresses the whole `multipart/related` request of `bucket.create(name, bytes, type)`. The parts are
 * those of the expanded body, and the object is stored as its data part says: nothing of the transfer coding stays. */
#ifndef FEMU_NO_ZLIB

/* `len` bytes at `src` as one gzip member at `out`; its size. */
static size_t s5_gzip(const char *src, size_t len, uint8_t *out, size_t cap) {
  z_stream z;
  memset(&z, 0, sizeof(z));
  CHECK(deflateInit2(&z, 9, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK);
  z.next_in = (Bytef *)(uintptr_t)src;
  z.avail_in = (uInt)len;
  z.next_out = out;
  z.avail_out = (uInt)cap;
  CHECK(deflate(&z, Z_FINISH) == Z_STREAM_END);
  size_t made = cap - z.avail_out;
  CHECK(deflateEnd(&z) == Z_OK);
  return made;
}

/* A two-part body around `data`; its size. */
static size_t s5_two_parts(char *out, size_t cap, const char *data, size_t len) {
  int head = snprintf(out, cap,
                      "--XB\r\nContent-Type: application/json\r\n\r\n{\"contentType\":\"text/x-gz\",\"metadata\":{\"k\":\"v\"}}\r\n"
                      "--XB\r\nContent-Type: text/plain\r\n\r\n");
  CHECK(head > 0 && (size_t)head + len + 16U < cap);
  memcpy(out + head, data, len);
  memcpy(out + (size_t)head + len, "\r\n--XB--\r\n", 10U);
  return (size_t)head + len + 10U;
}

typedef struct {
  const char *route;
  const char *protocol;
} s5_gzip_route_t;
static const s5_gzip_route_t k_s5_gzip_routes[] = {
    {"/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=%s", NULL},
    {"/v0/b/" SS_BUCKET "/o?uploadType=multipart&name=%s", "multipart"},
};

static uint16_t s5_gzip_send(s2_env_t *s, size_t route, const char *name, const char *coding, const void *body, size_t len) {
  char target[256];
  snprintf(target, sizeof(target), k_s5_gzip_routes[route].route, name);
  const s2_hdr_t headers[] = {{"content-type", "multipart/related; boundary=XB"},
                              {"x-goog-upload-protocol", k_s5_gzip_routes[route].protocol},
                              {"Content-Encoding", coding}};
  return s2_send_body(s, S2_START, "POST", target, headers, 3U, (const char *)body, len);
}

/* The stored bytes of `name` are `want`, and its type and encoding are those of the parts. */
static void s5_gzip_check(s2_env_t *s, const char *name, const char *want, size_t len) {
  char target[256];
  snprintf(target, sizeof(target), "/storage/v1/b/" SS_BUCKET "/o/%s", name);
  CHECK(s2_send(s, "GET", target, S5_NONE) == 200U);
  CHECK(s3_str_is(s, "contentType", "text/x-gz") && s3_str_is(s, "metadata.k", "v"));
  CHECK(!s3_has(s, "contentEncoding"));
  snprintf(target, sizeof(target), "/storage/v1/b/" SS_BUCKET "/o/%s?alt=media", name);
  CHECK(s2_send(s, "GET", target, S5_NONE) == 200U);
  CHECK(g_s2.body.len == len && (len == 0U || memcmp(g_s2.body.ptr, want, len) == 0));
}

static FEMU_TEST_NOINLINE void test_strict_storage5_multipart_gzip(void) {
  static char plain[4096];
  static uint8_t packed[8192];
  size_t n = s5_two_parts(plain, sizeof(plain), "Hello", 5U);
  for (int strict = 1; strict >= 0; strict--) {
    for (size_t r = 0U; r < 2U; r++) {
      s2_env_t s;
      s5_open(&s, strict != 0, SS_ALLOW_ALL);
      /* The coding's name in any case. */
      size_t z = s5_gzip(plain, n, packed, sizeof(packed));
      CHECK(s5_gzip_send(&s, r, "g.txt", "gzip", packed, z) == 200U);
      s5_gzip_check(&s, "g.txt", "Hello", 5U);
      CHECK(s5_gzip_send(&s, r, "g2.txt", "GZip", packed, z) == 200U);
      s5_gzip_check(&s, "g2.txt", "Hello", 5U);
      /* Two members, split inside a part, are one body. */
      size_t first = s5_gzip(plain, 70U, packed, sizeof(packed));
      size_t second = s5_gzip(plain + 70U, n - 70U, packed + first, sizeof(packed) - first);
      CHECK(s5_gzip_send(&s, r, "members.txt", "gzip", packed, first + second) == 200U);
      s5_gzip_check(&s, "members.txt", "Hello", 5U);
      /* A body that is not compressed at all is read as it is, whatever the header says. */
      CHECK(s5_gzip_send(&s, r, "plain.txt", "gzip", plain, n) == 200U);
      s5_gzip_check(&s, "plain.txt", "Hello", 5U);
      CHECK(s5_gzip_send(&s, r, "identity.txt", "identity", plain, n) == 200U);
      /* A compressed body without the header is no multipart body. */
      z = s5_gzip(plain, n, packed, sizeof(packed));
      CHECK(s5_gzip_send(&s, r, "bare.txt", NULL, packed, z) == 400U && !s5_stored(&s, "bare.txt"));
      /* Every truncation, a damaged checksum, length or block, and bytes after the end store nothing. */
      for (size_t cut = 2U; cut < z; cut++) {
        CHECK(s5_gzip_send(&s, r, "bad.txt", "gzip", packed, cut) == 400U);
      }
      for (size_t at = z - 8U; at < z; at += 4U) {
        packed[at] ^= 1U;
        CHECK(s5_gzip_send(&s, r, "bad.txt", "gzip", packed, z) == 400U);
        packed[at] ^= 1U;
      }
      packed[10] = 7U; /* a final block of the reserved type */
      CHECK(s5_gzip_send(&s, r, "bad.txt", "gzip", packed, z) == 400U);
      z = s5_gzip(plain, n, packed, sizeof(packed));
      packed[z] = 'x';
      CHECK(s5_gzip_send(&s, r, "bad.txt", "gzip", packed, z + 1U) == 400U);
      CHECK(!s5_stored(&s, "bad.txt"));
      s2_close(&s);
    }
  }
  /* What it expands to is bounded: an object of the limit is stored, one byte more is refused, and so is a small body
   * that expands far beyond the limit, which is never expanded in full. */
  const size_t k_limit = 100000U, k_bomb = 64U * 1024U * 1024U;
  char *big = (char *)calloc(1U, k_bomb);
  char *body = (char *)malloc(k_limit + 1024U);
  uint8_t *small = (uint8_t *)malloc(k_bomb / 512U);
  CHECK(big != NULL && body != NULL && small != NULL);
  for (int strict = 1; strict >= 0; strict--) {
    for (size_t r = 0U; r < 2U; r++) {
      s2_env_t s;
      s5_open(&s, strict != 0, SS_ALLOW_ALL);
      s.e.svc.profile.storage_max_object_bytes = k_limit;
      for (size_t over = 0U; over < 2U; over++) {
        size_t len = s5_two_parts(body, k_limit + 1024U, big, k_limit + over);
        size_t z = s5_gzip(body, len, small, k_bomb / 512U);
        const char *name = over == 0U ? "limit.bin" : "over.bin";
        CHECK(s5_gzip_send(&s, r, name, "gzip", small, z) == (over == 0U ? 200U : 413U));
        CHECK(s5_stored(&s, name) == (over == 0U));
      }
      size_t z = s5_gzip(big, k_bomb, small, k_bomb / 512U);
      CHECK(s5_gzip_send(&s, r, "bomb.bin", "gzip", small, z) == 413U && !s5_stored(&s, "bomb.bin"));
      s2_close(&s);
    }
  }
  free(small);
  free(body);
  free(big);
}

/* The Java client compresses its metadata documents and `uploadType=media` bodies too. */
static uint16_t s5_gzip_json(s2_env_t *s, const char *method, const char *target, const char *over, const void *body, size_t len) {
  const s2_hdr_t headers[] = {{"content-type", "application/json"}, {"Content-Encoding", "gzip"}, {"X-HTTP-Method-Override", over}};
  return s2_send_body(s, S2_START, method, target, headers, 3U, (const char *)body, len);
}

static FEMU_TEST_NOINLINE void test_strict_storage5_json_gzip(void) {
  static uint8_t packed[70000];
  static char big[1002];
  static const struct {
    const char *method, *target, *over, *body, *path, *want;
    bool strict_only;
  } k_rows[] = {
      {"PATCH", "/storage/v1/b/" SS_BUCKET "/o/a.txt", NULL, "{\"metadata\":{\"k\":\"1\"}}", "metadata.k", "1", false},
      {"POST", "/storage/v1/b/" SS_BUCKET "/o/a.txt", "PATCH", "{\"metadata\":{\"k\":\"2\"}}", "metadata.k", "2", false},
      {"POST", "/storage/v1/b/" SS_BUCKET "/o/a.txt/copyTo/b/" SS_BUCKET "/o/c.txt", NULL, "{\"metadata\":{\"k\":\"3\"}}",
       "metadata.k", "3", false},
      {"POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=m.txt", NULL, "{\"media\":1}", "size", "11", false},
      {"POST", "/storage/v1/b", NULL, "{\"name\":\"gz-made\",\"location\":\"EU\"}", "location", "EU", true},
      {"PATCH", "/storage/v1/b/gz-made", NULL, "{\"name\":\"gz-made\",\"labels\":{\"k\":\"4\"}}", "labels.k", "4", true},
      {"POST", "/storage/v1/b/gz-made", "PATCH", "{\"labels\":{\"k\":\"5\"}}", "labels.k", "5", true},
  };
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    (void)s3_upload(&s, "a.txt", "hello");
    s.e.svc.profile.storage_max_object_bytes = 1000U;
    for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
      if (k_rows[i].strict_only && !strict) continue;
      size_t len = strlen(k_rows[i].body);
      size_t z = s5_gzip(k_rows[i].body, len, packed, sizeof(packed));
#define S5_ROW(bytes, n) s5_gzip_json(&s, k_rows[i].method, k_rows[i].target, k_rows[i].over, (bytes), (n))
      /* A cut or damaged body changes nothing: the good one still finds the state it needs. */
      CHECK(S5_ROW(packed, z - 1U) == 400U);
      packed[z - 5U] ^= 1U;
      CHECK(S5_ROW(packed, z) == 400U);
      packed[z - 5U] ^= 1U;
      CHECK(S5_ROW(packed, z) == 200U && s3_str_is(&s, k_rows[i].path, k_rows[i].want));
      if (!strstr(k_rows[i].body, "gz-made\",\"location")) CHECK(S5_ROW(k_rows[i].body, len) == 200U);
      /* Far beyond the limit and the room for metadata: refused, never expanded in full. */
      const size_t k_bomb = 32U * 1024U * 1024U;
      char *zeros = (char *)calloc(1U, k_bomb);
      CHECK(zeros != NULL);
      z = s5_gzip(zeros, k_bomb, packed, sizeof(packed));
      free(zeros);
      CHECK(S5_ROW(packed, z) == 413U);
#undef S5_ROW
    }
    /* The stored media are the expanded bytes, with no transfer coding left on the object. */
    CHECK(s2_send(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/m.txt", S5_NONE) == 200U && !s3_has(&s, "contentEncoding"));
    CHECK(s2_send(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/m.txt?alt=media", S5_NONE) == 200U);
    CHECK(g_s2.body.len == 11U && memcmp(g_s2.body.ptr, "{\"media\":1}", 11U) == 0);
    /* An object at the limit is stored, one byte more is not. */
    memset(big, 'a', sizeof(big));
    for (size_t over = 0U; over < 2U; over++) {
      size_t z = s5_gzip(big, 1000U + over, packed, sizeof(packed));
      CHECK(s5_gzip_json(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=edge.txt", NULL, packed, z) ==
            (over == 0U ? 200U : 413U));
    }
    /* A compressed metadata document starts a resumable session. */
    size_t z = s5_gzip("{\"contentType\":\"text/x-r\"}", 26U, packed, sizeof(packed));
    CHECK(s5_gzip_json(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=r.txt", NULL, packed, z) == 200U);
    CHECK(s5_json_put(&s, s5_session(&s, "location"), "bytes 0-1/2", "ok") == 200U && s3_str_is(&s, "contentType", "text/x-r"));
    /* A caller who is not admitted is refused before the body is read, damaged or not. */
    if (strict) {
      femu_profile_set_production_exact(&s.e.svc.profile, true);
      const s2_hdr_t nobody[] = {{"authorization", "Bearer nobody"}, {"content-type", "application/json"}, {"content-encoding", "gzip"}};
      uint16_t plain = s2_send_body(&s, S2_START, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/a.txt", nobody, 2U, "{}", 2U);
      CHECK(plain == 401U || plain == 403U);
      CHECK(s2_send_body(&s, S2_START, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/a.txt", nobody, 3U, (const char *)packed, z - 1U) == plain);
    }
    s2_close(&s);
  }
}

/* The shared port reads the same bodies, on both upload paths, and refuses the same ones. */
static FEMU_TEST_NOINLINE void test_storage_shared_multipart_gzip(void) {
  static char plain[4096], big[2048];
  static uint8_t packed[8192];
  static const char *const k_paths[] = {"/upload/storage/v1/b/bkt/o", "/v0/b/bkt/o"};
  size_t n = s5_two_parts(plain, sizeof(plain), "Hello", 5U);
  for (size_t p = 0U; p < 2U; p++) {
    femu_cow_btree_t tree;
    femu_btree_init(&tree);
    femu_services_t svc;
    femu_arena_t arena;
    CHECK(femu_services_init(&svc, &tree) && femu_arena_init(&arena, 524288U));
    femu_i128_t now = femu_i128_from_sec_nanos(1700000000LL, 0U);
    femu_http_header_t xh[16];
    size_t xhc = 0U;
    femu_slice_t body;
    const femu_http_header_t headers[] = {
        {femu_slice_from_cstr("content-type"), femu_slice_from_cstr("multipart/related; boundary=XB")},
        kFixtureOwner,
        {femu_slice_from_cstr("content-encoding"), femu_slice_from_cstr("gzip")}};
#define S5_SHARED(name, bytes, len, count) \
  m6_dispatch_req(&svc, &arena, now, "POST", k_paths[p], "uploadType=multipart&name=" name, headers, (count), \
                  femu_slice_from_bytes((const uint8_t *)(bytes), (len)), xh, &xhc, &body)
    size_t z = s5_gzip(plain, n, packed, sizeof(packed));
    CHECK(S5_SHARED("g.txt", packed, z, 3U) == 200U);
    CHECK(memmem(body.ptr, body.len, "\"size\":\"5\"", 10U) != NULL);
    CHECK(S5_SHARED("plain.txt", plain, n, 3U) == 200U);
    CHECK(S5_SHARED("bare.txt", packed, z, 2U) == 400U);
    CHECK(S5_SHARED("cut.txt", packed, z - 1U, 3U) == 400U);
    svc.profile.storage_max_object_bytes = 1000U;
    /* The room beyond the object's limit is for the metadata part: an object past it is still refused. */
    memset(big, 'a', sizeof(big));
    size_t len = s5_two_parts(plain, sizeof(plain), big, 1001U);
    z = s5_gzip(plain, len, packed, sizeof(packed));
    CHECK(S5_SHARED("over.txt", packed, z, 3U) == 413U);
    /* A small body that expands past that room too keeps its own answer: it is not read as malformed parts. */
    const size_t k_bomb = 5U * 1024U * 1024U;
    char *zeros = (char *)calloc(1U, k_bomb);
    CHECK(zeros != NULL);
    z = s5_gzip(zeros, k_bomb, packed, sizeof(packed));
    free(zeros);
    CHECK(S5_SHARED("bomb.txt", packed, z, 3U) == 413U);
    n = s5_two_parts(plain, sizeof(plain), "Hello", 5U);
#undef S5_SHARED
    femu_arena_destroy(&arena);
    femu_services_destroy(&svc);
    femu_btree_destroy(&tree);
  }
}

/* Fixed-seed property: for data of any bytes and any split of the body into gzip members, the compressed request stores
 * what the plain one stores, and flipping a byte of it never stores anything else than the same data. */
static FEMU_TEST_NOINLINE void test_strict_storage5_multipart_gzip_property(void) {
  static char data[40000], plain[41000];
  static uint8_t packed[90000];
  uint64_t seed = 0x5f3759df9e3779b9ULL;
#define S5_NEXT() (seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17)
  for (unsigned round = 0U; round < 48U; round++) {
    s2_env_t s;
    s5_open(&s, round % 2U == 0U, SS_ALLOW_ALL);
    size_t len = (size_t)(S5_NEXT() % (round % 4U == 0U ? sizeof(data) : 64U));
    unsigned spread = round % 3U == 0U ? 256U : 3U;
    for (size_t i = 0U; i < len; i++) data[i] = (char)('A' + (int)(S5_NEXT() % spread));
    /* The data never holds the delimiter: a line cannot start with it. */
    for (size_t i = 0U; i < len; i++) data[i] = data[i] == '\n' ? '_' : data[i];
    size_t n = s5_two_parts(plain, sizeof(plain), data, len);
    size_t z = 0U, at = 0U;
    while (at < n) {
      size_t take = 1U + (size_t)(S5_NEXT() % n);
      if (take > n - at) take = n - at;
      z += s5_gzip(plain + at, take, packed + z, sizeof(packed) - z);
      at += take;
      if (z > sizeof(packed) - 45000U) break;
    }
    if (at < n) z += s5_gzip(plain + at, n - at, packed + z, sizeof(packed) - z);
    size_t route = round / 2U % 2U;
    CHECK(s5_gzip_send(&s, route, "p.bin", "gzip", packed, z) == 200U);
    s5_gzip_check(&s, "p.bin", data, len);
    size_t flip = (size_t)(S5_NEXT() % z);
    packed[flip] ^= (uint8_t)(1U << (S5_NEXT() % 8U));
    uint16_t status = s5_gzip_send(&s, route, "q.bin", "gzip", packed, z);
    CHECK(status == 200U || status == 400U);
    if (status == 200U) s5_gzip_check(&s, "q.bin", data, len); /* a header byte gzip does not check */
    else CHECK(!s5_stored(&s, "q.bin"));
    s2_close(&s);
  }
#undef S5_NEXT
}
#else
static FEMU_TEST_NOINLINE void test_strict_storage5_multipart_gzip(void) {}
static FEMU_TEST_NOINLINE void test_strict_storage5_json_gzip(void) {}
static FEMU_TEST_NOINLINE void test_storage_shared_multipart_gzip(void) {}
static FEMU_TEST_NOINLINE void test_strict_storage5_multipart_gzip_property(void) {}
#endif
