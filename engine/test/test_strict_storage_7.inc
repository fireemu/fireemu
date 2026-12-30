/* Cloud Storage, seventh part: `storage.maxStoredBytes`, the local bound on the object data the store retains (402).
   test/test_main.c includes this file after test_strict_storage_6.inc; it uses the `s2_`, `s3_` and `s5_` helpers of
   the earlier Storage files. Each suite here is listed in FEMU_TEST_SUITES_STRICT_STORAGE_7 and in
   test/suites/63-strict-storage-7.suite.

   Reference: core-storage `store.rs` `check_stored_bytes` 1765-1787 (a replacement is charged its difference, a write
   that does not grow the total always passes), `plan_put` 2335-2373 (a versioned bucket keeps the replaced generation,
   so the replacement frees nothing), `finalize_upload` 3924-3929 and `upload_chunk` 3986-4010 (a refused final chunk
   is taken back and the session stays open), adapter-http `storage.rs` 1640-1647 (402, no Retry-After,
   `storageCapacityExceeded`), fireemu `config.rs` 6709-6716 (a whole number of bytes, at least 1). Tests ported:
   core-storage `tests/stored_bytes.rs`, `tests/versioning.rs` `noncurrent_bytes_count_toward_the_stored_bytes_limit`,
   adapter-http `tests/storage.rs` 7938-8152 and 8337-8371, fireemu `config.rs` 8744-8760 and 9116-9130. */

#define FEMU_TEST_SUITES_STRICT_STORAGE_7(X) \
  X(test_strict_storage7_quota_config)       \
  X(test_strict_storage7_quota_unit)         \
  X(test_strict_storage7_quota_dialects)     \
  X(test_strict_storage7_quota_boundaries)   \
  X(test_strict_storage7_quota_over_limit)   \
  X(test_strict_storage7_quota_buckets)      \
  X(test_strict_storage7_quota_copies)       \
  X(test_strict_storage7_quota_fb_resumable) \
  X(test_strict_storage7_quota_json_resumable) \
  X(test_strict_storage7_quota_finalize_only) \
  X(test_strict_storage7_quota_versioned)    \
  X(test_strict_storage7_quota_memory)       \
  X(test_strict_storage7_quota_data_port)    \
  X(test_strict_storage7_denied_session_chunk) \
  X(test_strict_storage7_cancelled_query)      \
  X(test_strict_storage7_data_port_finalize_memory) \
  X(test_strict_storage7_quota_matrix)       \
  X(test_strict_storage7_quota_cache_matches_scan) \
  X(test_strict_storage7_quota_linear)       \
  X(test_strict_storage7_fields_mask_linear) \
  X(test_strict_storage7_signed_query_linear) \
  X(test_strict_storage7_media_headers)      \
  X(test_strict_storage7_media_headers_no_memory)

#include "femu_storage_quota.h"
#include "femu_storage_versions.h"
#include "femu_storage_xml.h"
#include <time.h>

#define S7_OTHER_BUCKET "other-bucket"

/* A Storage port with every write allowed, in the given profile, bounded at `limit` bytes (0: unbounded). */
static void s7_open(s2_env_t *s, bool strict, uint64_t limit) {
  s3_open_profile(s, strict);
  s->e.svc.profile.storage_max_stored_bytes = limit;
}

static uint64_t s7_total(s2_env_t *s) { return femu_storage_quota_stored_bytes(&s->e.svc.storage_store); }

/* The sizes of every live and noncurrent object, counted from the listings rather than from the store's records. */
static uint64_t s7_recount(s2_env_t *s, const char *bucket) {
  s2_answer_t saved = g_s2;
  char target[256];
  snprintf(target, sizeof(target), "/storage/v1/b/%s/o?versions=true", bucket);
  uint64_t sum = 0U;
  if (s3_call(s, "GET", target, "") == 200U) {
    const femu_json_val_t *items = s3_at(s3_body(s), "items");
    for (size_t i = 0U; items != NULL && items->kind == FEMU_JSON_ARRAY && i < items->u.array_val.count; i++) {
      const femu_json_val_t *size = s3_at(&items->u.array_val.items[i], "size");
      uint64_t n = 0U;
      if (size != NULL && size->kind == FEMU_JSON_STRING) (void)femu_svc_parse_u64_strict(size->u.str_val, &n);
      sum += n;
    }
  }
  g_s2 = saved;
  return sum;
}

/* A Firebase upload of `data` to `name` of the default bucket, as the owner. */
static uint16_t s7_fb_put(s2_env_t *s, const char *name, const char *data) {
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/" SS_BUCKET "/o?name=%s", name);
  return s5_req(s, "POST", target, S5_NONE, data);
}

/* A JSON API media upload of `data` to `bucket/name`, as the owner. */
static uint16_t s7_json_put(s2_env_t *s, const char *bucket, const char *name, const char *data) {
  char target[256];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/%s/o?uploadType=media&name=%s", bucket, name);
  return s5_req(s, "POST", target, S5_NONE, data);
}

static uint16_t s7_delete(s2_env_t *s, const char *bucket, const char *name) {
  char target[256];
  snprintf(target, sizeof(target), "/storage/v1/b/%s/o/%s", bucket, name);
  return s5_req(s, "DELETE", target, S5_NONE, "");
}

/* The object `bucket/name` and its size as a metadata read reports it (`false` when there is none). */
static bool s7_size_is(s2_env_t *s, const char *bucket, const char *name, uint64_t want) {
  s2_answer_t saved = g_s2;
  char target[256];
  snprintf(target, sizeof(target), "/storage/v1/b/%s/o/%s", bucket, name);
  bool ok = s5_req(s, "GET", target, S5_NONE, "") == 200U;
  if (ok) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)want);
    ok = s3_str_is(s, "size", buf);
  }
  g_s2 = saved;
  return ok;
}

static bool s7_absent(s2_env_t *s, const char *bucket, const char *name) {
  s2_answer_t saved = g_s2;
  char target[256];
  snprintf(target, sizeof(target), "/storage/v1/b/%s/o/%s", bucket, name);
  bool absent = s5_req(s, "GET", target, S5_NONE, "") == 404U;
  g_s2 = saved;
  return absent;
}

static const char kS7FbRefusal[] = "{\"error\":{\"code\":402,\"message\":\"storage.maxStoredBytes limit exceeded\"}}";

/* The last answer is the bound's refusal in the Firebase dialect: the minimal envelope (strict lays it out as
   production's framing does, the same members), no Retry-After. */
static bool s7_fb_refused_in(s2_env_t *s) {
  bool ok = g_s2.status == 402U && s2_header("retry-after") == NULL &&
            (s->e.svc.profile.kind == FEMU_PROFILE_STRICT ? s3_body_eq(s, kS7FbRefusal) : s2_body_is(kS7FbRefusal));
  if (!ok) fprintf(stderr, "fb refusal: %u %.*s\n", g_s2.status, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  return ok;
}

/* The last answer is the bound's refusal in the JSON API: its errors array with `storageCapacityExceeded`. */
static bool s7_json_refused(s2_env_t *s) {
  if (g_s2.status != 402U || s2_header("retry-after") != NULL) {
    fprintf(stderr, "json refusal: %u %.*s\n", g_s2.status, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
    return false;
  }
  const femu_json_val_t *code = s3_at(s3_body(s), "error.code");
  return code != NULL && code->kind == FEMU_JSON_INT64 && code->u.int64_val == 402 &&
         s3_str_is(s, "error.message", FEMU_STORAGE_QUOTA_MESSAGE) &&
         s3_str_is(s, "error.errors.0.reason", "storageCapacityExceeded") &&
         s3_str_is(s, "error.errors.0.message", FEMU_STORAGE_QUOTA_MESSAGE);
}

static char g_s7_notes[512];

static void s7_note(void *ctx, const char *text) {
  (void)ctx;
  size_t at = strlen(g_s7_notes);
  snprintf(g_s7_notes + at, sizeof(g_s7_notes) - at, "%s\n", text);
}

/* `storage.maxStoredBytes` is read in both profiles as a whole number of bytes, at least 1; unset bounds nothing
   (config.rs `storage_max_stored_bytes_bounds_nothing_unless_configured`, `..._accepts_exactly_the_positive_integers`). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_config(void) {
  static const char *const k_profiles[] = {"strict", "emulator"};
  for (size_t p = 0U; p < 2U; p++) {
    femu_config_t cfg;
    char err[512], doc[256];
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"profile\":\"%s\",\"storage\":{}}", k_profiles[p]);
    CHECK(s2_config(doc, &cfg, err, sizeof(err)));
    CHECK(cfg.profile.storage_max_stored_bytes == 0U);
    femu_config_destroy(&cfg);
    static const struct {
      const char *text;
      uint64_t bytes;
    } k_good[] = {{"1", 1U}, {"2", 2U}, {"1073741824", 1073741824U}, {"9223372036854775807", 9223372036854775807ULL}};
    for (size_t i = 0U; i < sizeof(k_good) / sizeof(k_good[0]); i++) {
      snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"profile\":\"%s\",\"storage\":{\"maxStoredBytes\":%s}}",
               k_profiles[p], k_good[i].text);
      g_s7_notes[0] = '\0';
      err[0] = '\0';
      CHECK(femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", &cfg, s7_note, NULL, err, sizeof(err)));
      CHECK(cfg.profile.storage_max_stored_bytes == k_good[i].bytes);
      /* The key is read, not noted as ignored. */
      CHECK(strstr(g_s7_notes, "maxStoredBytes") == NULL);
      femu_config_destroy(&cfg);
    }
    static const char *const k_bad[] = {"0", "-1", "-9223372036854775808", "1.5", "1.0", "\"1024\"", "null", "true",
                                        "[]", "{}"};
    for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
      snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"profile\":\"%s\",\"storage\":{\"maxStoredBytes\":%s}}",
               k_profiles[p], k_bad[i]);
      s2_config_refused(doc, "storage.maxStoredBytes must be a whole number of bytes, at least 1");
    }
  }
}

/* The pure parts: the admission rule at its boundaries, the record's size, the store's total. */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_unit(void) {
  /* No bound admits everything. */
  CHECK(femu_storage_quota_admits(0U, UINT64_MAX, 0U, UINT64_MAX));
  /* Exactly at the bound passes, one byte past it does not. */
  CHECK(femu_storage_quota_admits(10U, 6U, 0U, 4U));
  CHECK(!femu_storage_quota_admits(10U, 6U, 0U, 5U));
  CHECK(femu_storage_quota_admits(10U, 0U, 0U, 10U));
  CHECK(!femu_storage_quota_admits(10U, 0U, 0U, 11U));
  CHECK(femu_storage_quota_admits(1U, 0U, 0U, 1U));
  CHECK(!femu_storage_quota_admits(1U, 1U, 0U, 1U));
  /* A replacement is charged its difference. */
  CHECK(femu_storage_quota_admits(10U, 10U, 6U, 6U));
  CHECK(femu_storage_quota_admits(10U, 10U, 6U, 2U));
  CHECK(!femu_storage_quota_admits(10U, 10U, 6U, 7U));
  CHECK(femu_storage_quota_admits(10U, 8U, 6U, 8U));
  CHECK(!femu_storage_quota_admits(10U, 8U, 6U, 9U));
  /* Over the bound, a write that does not grow the total passes; one that grows it by a byte does not. */
  CHECK(femu_storage_quota_admits(8U, 10U, 6U, 6U));
  CHECK(femu_storage_quota_admits(8U, 10U, 6U, 5U));
  CHECK(femu_storage_quota_admits(8U, 10U, 0U, 0U));
  CHECK(!femu_storage_quota_admits(8U, 10U, 6U, 7U));
  CHECK(!femu_storage_quota_admits(8U, 10U, 0U, 1U));
  /* No overflow at the top of the range: the sum saturates and is refused unless the bound is the maximum. */
  CHECK(!femu_storage_quota_admits(UINT64_MAX - 1U, UINT64_MAX - 1U, 0U, 2U));
  CHECK(femu_storage_quota_admits(UINT64_MAX, UINT64_MAX - 1U, 0U, 1U));
  CHECK(femu_storage_quota_admits(UINT64_MAX, UINT64_MAX, 0U, UINT64_MAX));
  CHECK(!femu_storage_quota_admits(UINT64_MAX - 1U, UINT64_MAX, 0U, UINT64_MAX));
  /* A freed amount larger than the total (it cannot be) counts the total as 0, not as a wrapped value. */
  CHECK(femu_storage_quota_admits(10U, 3U, 5U, 10U));
  CHECK(!femu_storage_quota_admits(10U, 3U, 5U, 11U));

  /* The record's size: the first `"size":"` member, in both record spellings this build writes. */
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"name\":\"a\",\"size\":\"12\",\"x\":1}")) == 12U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"kind\":\"storage#object\",\"size\":\"0\"}")) == 0U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":\"18446744073709551615\"}")) == UINT64_MAX);
  /* A name that spells the key is escaped and does not count; the real member after it does. */
  CHECK(femu_storage_quota_record_size(
            femu_slice_from_cstr("{\"name\":\"\\\"size\\\":\\\"99\\\"\",\"size\":\"7\",\"metadata\":{\"size\":\"5\"}}")) == 7U);
  /* No member, an unterminated or non-decimal value, an overflow: 0. */
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"name\":\"a\"}")) == 0U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":\"12")) == 0U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":\"1x\"}")) == 0U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":\"\"}")) == 0U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":\"18446744073709551616\"}")) == 0U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":12}")) == 0U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("\"size\":\"3\"")) == 3U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_bytes(NULL, 0U)) == 0U);
  /* A record that ends at the closing quote of a value of two digits. */
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("\"size\":\"12\"")) == 12U);
  /* The record ends after the digits: the quote beyond it is not the record's. */
  static const char k_cut[] = "{\"size\":\"12\"}";
  CHECK(femu_storage_quota_record_size(femu_slice_from_bytes((const uint8_t *)k_cut, 11U)) == 0U);
  /* The characters on either side of the digits are not digits. */
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":\"/\"}")) == 0U);
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":\":\"}")) == 0U);
  /* An overflow on the last digit, whatever the wrapped value would be. */
  CHECK(femu_storage_quota_record_size(femu_slice_from_cstr("{\"size\":\"18446744073709551620\"}")) == 0U);

  /* The store's total: live and noncurrent records, nothing else (bucket configurations, keys that only share a
     prefix), saturating. */
  femu_cow_btree_t t;
  femu_btree_init(&t);
  CHECK(femu_storage_quota_stored_bytes(&t) == 0U);
  CHECK(femu_storage_quota_key_size(&t, femu_slice_from_cstr("obj/b/a")) == 0U);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("obj/b/a"), femu_slice_from_cstr("{\"size\":\"3\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("obj/c/a"), femu_slice_from_cstr("{\"size\":\"4\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("ver/b/a"), femu_slice_from_cstr("{\"size\":\"5\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("bkt/b"), femu_slice_from_cstr("{\"size\":\"100\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("obj0"), femu_slice_from_cstr("{\"size\":\"1000\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("obj."), femu_slice_from_cstr("{\"size\":\"2000\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("ver0"), femu_slice_from_cstr("{\"size\":\"3000\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("ver."), femu_slice_from_cstr("{\"size\":\"4000\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("uid/x"), femu_slice_from_cstr("{\"size\":\"5000\"}"), NULL) == FEMU_STORE_OK);
  CHECK(femu_storage_quota_stored_bytes(&t) == 12U);
  CHECK(femu_storage_quota_key_size(&t, femu_slice_from_cstr("obj/c/a")) == 4U);
  {
    /* The sum saturates and stays saturated: a total at the maximum does not wrap with the next record. */
    femu_cow_btree_t big;
    femu_btree_init(&big);
    CHECK(femu_btree_upsert(&big, femu_slice_from_cstr("obj/b/a"), femu_slice_from_cstr("{\"size\":\"18446744073709551615\"}"),
                            NULL) == FEMU_STORE_OK);
    CHECK(femu_btree_upsert(&big, femu_slice_from_cstr("obj/b/b"), femu_slice_from_cstr("{\"size\":\"1\"}"), NULL) == FEMU_STORE_OK);
    CHECK(femu_storage_quota_stored_bytes(&big) == UINT64_MAX);
    femu_btree_destroy(&big);
  }
  CHECK(femu_storage_quota_key_size(&t, femu_slice_from_cstr("obj/c/b")) == 0U);
  CHECK(femu_btree_upsert(&t, femu_slice_from_cstr("ver/c/a"), femu_slice_from_cstr("{\"size\":\"18446744073709551615\"}"),
                          NULL) == FEMU_STORE_OK);
  CHECK(femu_storage_quota_stored_bytes(&t) == UINT64_MAX);
  femu_btree_destroy(&t);
}

/* A write past the bound answers 402 without Retry-After in the Firebase dialect's minimal envelope and the JSON API's
   errors array; nothing is stored and no event is announced; the same in both profiles
   (storage.rs `a_write_past_the_stored_byte_limit_is_402_in_both_dialects`). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_dialects(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s7_open(&s, strict != 0, 8U);
    CHECK(s7_fb_put(&s, "a.bin", "12345") == 200U);
    (void)s3_drain();
    CHECK(s7_fb_put(&s, "b.bin", "6789") == 402U);
    CHECK(s7_fb_refused_in(&s));
    CHECK(s7_json_put(&s, SS_BUCKET, "c.bin", "6789") == 402U);
    CHECK(s7_json_refused(&s));
    /* The JSON API's multipart upload too. */
    static const char k_multipart[] =
        "--b7\r\nContent-Type: application/json\r\n\r\n{\"name\":\"d.bin\"}\r\n--b7\r\nContent-Type: text/plain\r\n\r\n6789\r\n--b7--\r\n";
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart",
                 S5_HDRS({"content-type", "multipart/related; boundary=b7"}), k_multipart) == 402U);
    CHECK(s7_json_refused(&s));
    CHECK(s3_events_are(""));
    CHECK(s7_total(&s) == 5U);
    CHECK(s7_absent(&s, SS_BUCKET, "b.bin") && s7_absent(&s, SS_BUCKET, "c.bin") && s7_absent(&s, SS_BUCKET, "d.bin"));
    /* What still fits is stored. */
    CHECK(s7_json_put(&s, SS_BUCKET, "e.bin", "678") == 200U);
    CHECK(s7_total(&s) == 8U && s7_recount(&s, SS_BUCKET) == 8U);
    s2_close(&s);
  }
}

/* Exactly at the bound is accepted and a byte more is refused; a replacement is charged its difference; a delete
   makes room (stored_bytes.rs `a_write_past_the_limit_is_refused_whole`, `a_replacement_is_charged_only_its_difference`). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_boundaries(void) {
  s2_env_t s;
  s7_open(&s, true, 10U);
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaaa") == 200U);
  CHECK(s7_json_put(&s, SS_BUCKET, "b", "bbbb") == 200U);
  CHECK(s7_total(&s) == 10U);
  (void)s3_drain();
  uint64_t next_gen = s.e.svc.next_storage_gen;
  CHECK(s7_json_put(&s, SS_BUCKET, "c", "c") == 402U && s7_json_refused(&s));
  CHECK(s3_events_are("") && s.e.svc.next_storage_gen == next_gen && s7_absent(&s, SS_BUCKET, "c"));
  /* An empty object adds nothing and is accepted at the bound. */
  CHECK(s7_json_put(&s, SS_BUCKET, "z", "") == 200U);
  /* Same size, then smaller. */
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "AAAAAA") == 200U);
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aa") == 200U);
  CHECK(s7_total(&s) == 6U);
  /* 4 + 7 is one byte past 10; 4 + 6 is exactly 10. */
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaaaa") == 402U && s7_json_refused(&s));
  CHECK(s7_size_is(&s, SS_BUCKET, "a", 2U));
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaaa") == 200U);
  CHECK(s7_total(&s) == 10U);
  /* Deleting b frees its 4 bytes: a may then hold all 10. */
  CHECK(s7_delete(&s, SS_BUCKET, "b") == 204U);
  CHECK(s7_total(&s) == 6U);
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaaaaaaaa") == 402U);
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaaaaaaa") == 200U);
  CHECK(s7_total(&s) == 10U && s7_recount(&s, SS_BUCKET) == 10U);
  /* A refused write followed by a delete and the same write again. */
  CHECK(s7_fb_put(&s, "n", "n") == 402U && s7_fb_refused_in(&s));
  CHECK(s7_delete(&s, SS_BUCKET, "a") == 204U);
  CHECK(s7_fb_put(&s, "n", "n") == 200U);
  CHECK(s7_total(&s) == 1U);
  /* Unbounded again: anything goes. */
  s.e.svc.profile.storage_max_stored_bytes = 0U;
  CHECK(s7_json_put(&s, SS_BUCKET, "big", "0123456789abcdef") == 200U);
  CHECK(s7_total(&s) == 17U);
  s2_close(&s);
}

/* A store can be over its bound (a lowered configuration, a restore): a write that does not grow the total passes
   then, one that grows it does not (stored_bytes.rs `over_the_limit_only_a_write_that_grows_the_total_is_refused`).
   The bound applies to later writes only. */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_over_limit(void) {
  s2_env_t s;
  s7_open(&s, true, 0U);
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaaa") == 200U);
  CHECK(s7_json_put(&s, SS_BUCKET, "b", "bbbb") == 200U);
  CHECK(femu_services_checkpoint(&s.e.svc, femu_slice_from_cstr("ten")) == FEMU_STORE_OK);
  s.e.svc.profile.storage_max_stored_bytes = 8U;
  CHECK(s7_total(&s) == 10U);
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaa") == 200U);
  CHECK(s7_total(&s) == 9U);
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "AAAAA") == 200U);
  CHECK(s7_json_put(&s, SS_BUCKET, "c", "") == 200U);
  CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaaa") == 402U);
  CHECK(s7_json_put(&s, SS_BUCKET, "d", "d") == 402U);
  CHECK(s7_total(&s) == 9U);
  /* A restore brings the store back over the bound without refusing; the count follows the store. */
  CHECK(femu_services_restore(&s.e.svc, femu_slice_from_cstr("ten"), NULL) == FEMU_STORE_OK);
  CHECK(s7_total(&s) == 10U && s7_recount(&s, SS_BUCKET) == 10U);
  CHECK(s7_json_put(&s, SS_BUCKET, "d", "d") == 402U);
  CHECK(s7_delete(&s, SS_BUCKET, "b") == 204U);
  CHECK(s7_json_put(&s, SS_BUCKET, "d", "dd") == 200U);
  CHECK(s7_total(&s) == 8U);
  /* A reset empties the store and the count with it. */
  CHECK(femu_services_reset_all(&s.e.svc));
  CHECK(s7_total(&s) == 0U);
  CHECK(s7_json_put(&s, SS_BUCKET, "e", "eeeeeeee") == 200U);
  s2_close(&s);
}

/* The bound is the store's, shared by every bucket (store.rs 1391). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_buckets(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s7_open(&s, strict != 0, 10U);
    CHECK(s7_json_put(&s, SS_BUCKET, "a", "aaaaaa") == 200U);
    CHECK(s7_json_put(&s, S7_OTHER_BUCKET, "a", "bbbbb") == 402U && s7_json_refused(&s));
    CHECK(s7_absent(&s, S7_OTHER_BUCKET, "a"));
    CHECK(s7_json_put(&s, S7_OTHER_BUCKET, "a", "bbbb") == 200U);
    CHECK(s7_total(&s) == 10U);
    CHECK(s7_recount(&s, SS_BUCKET) + s7_recount(&s, S7_OTHER_BUCKET) == 10U);
    /* The same object name in another bucket is not a replacement. */
    CHECK(s7_json_put(&s, S7_OTHER_BUCKET, "a", "bbbbbbbbbb") == 402U);
    CHECK(s7_fb_put(&s, "a", "a") == 200U);
    CHECK(s7_total(&s) == 5U);
    CHECK(s7_json_put(&s, S7_OTHER_BUCKET, "x", "xxxxx") == 200U);
    CHECK(s7_total(&s) == 10U);
    CHECK(s7_json_put(&s, S7_OTHER_BUCKET, "y", "y") == 402U);
    CHECK(s7_delete(&s, SS_BUCKET, "a") == 204U);
    CHECK(s7_json_put(&s, S7_OTHER_BUCKET, "y", "y") == 200U);
    CHECK(s7_total(&s) == 10U);
    s2_close(&s);
  }
}

/* A copy and a rewrite are charged like a new object; onto the source itself they free what they replace
   (stored_bytes.rs `a_copy_is_charged_like_a_new_object`, storage.rs `copies_rewrites_and_form_uploads_past_the_stored_byte_limit_are_402`). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_copies(void) {
  static const char *const k_verbs[] = {"copyTo", "rewriteTo"};
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s7_open(&s, strict != 0, 8U);
    CHECK(s7_fb_put(&s, "a.bin", "12345") == 200U);
    (void)s3_drain();
    char target[256];
    for (size_t v = 0U; v < 2U; v++) {
      snprintf(target, sizeof(target), "/storage/v1/b/" SS_BUCKET "/o/a.bin/%s/b/" SS_BUCKET "/o/%s.bin", k_verbs[v],
               k_verbs[v]);
      CHECK(s3_call(&s, "POST", target, "{}") == 402U);
      CHECK(s7_json_refused(&s));
      snprintf(target, sizeof(target), "%s.bin", k_verbs[v]);
      CHECK(s7_absent(&s, SS_BUCKET, target));
      /* Into another bucket: the same total. */
      snprintf(target, sizeof(target), "/storage/v1/b/" SS_BUCKET "/o/a.bin/%s/b/" S7_OTHER_BUCKET "/o/c.bin", k_verbs[v]);
      CHECK(s3_call(&s, "POST", target, "{}") == 402U);
      /* Onto itself: the replaced 5 bytes are freed. */
      snprintf(target, sizeof(target), "/storage/v1/b/" SS_BUCKET "/o/a.bin/%s/b/" SS_BUCKET "/o/a.bin", k_verbs[v]);
      CHECK(s3_call(&s, "POST", target, "{}") == 200U);
    }
    CHECK(s7_total(&s) == 5U);
    /* With room the copy goes through. */
    s.e.svc.profile.storage_max_stored_bytes = 10U;
    snprintf(target, sizeof(target), "/storage/v1/b/" SS_BUCKET "/o/a.bin/copyTo/b/" S7_OTHER_BUCKET "/o/c.bin");
    CHECK(s3_call(&s, "POST", target, "{}") == 200U);
    CHECK(s7_total(&s) == 10U);
    CHECK(s7_size_is(&s, S7_OTHER_BUCKET, "c.bin", 5U));
    s2_close(&s);
  }
}

/* A finalizing chunk the bound refuses does not advance the Firebase session; the same chunk finishes it once there
   is room (storage.rs `a_refused_finalizing_chunk_leaves_the_firebase_resumable_session_where_it_was`). The running
   checksums are taken back with the bytes: the object stored at the end holds exactly the bytes sent. */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_fb_resumable(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s7_open(&s, strict != 0, 8U);
    CHECK(s7_fb_put(&s, "a.bin", "12345") == 200U);
    CHECK(s5_fb_start(&s, "f.bin", "{}") == 200U);
    const char *session = s5_session(&s, "x-goog-upload-url");
    S5_SEED_SHORT(&s, s5_fb_command(&s, session, "upload", "0", "ab") == 200U);
    CHECK(s5_fb_command(&s, session, "upload, finalize", "2", "cd") == 402U);
    CHECK(s7_fb_refused_in(&s));
    CHECK(s5_fb_command(&s, session, "query", "0", "") == 200U);
    CHECK(strcmp(s2_header("x-goog-upload-size-received"), "2") == 0);
    CHECK(strcmp(s2_header("x-goog-upload-status"), "active") == 0);
    CHECK(s7_absent(&s, SS_BUCKET, "f.bin"));
    /* A second refusal does not move it either. */
    CHECK(s5_fb_command(&s, session, "upload, finalize", "2", "cd") == 402U);
    CHECK(s5_fb_command(&s, session, "upload, finalize", "4", "cd") == 400U);
    CHECK(s7_delete(&s, SS_BUCKET, "a.bin") == 204U);
    CHECK(s5_fb_command(&s, session, "upload, finalize", "2", "cd") == 200U);
    CHECK(s3_str_is(&s, "size", "4"));
    /* The MD5 the object carries is of `abcd` (running digests taken back with the refused chunk). */
    CHECK(s3_str_is(&s, "md5Hash", "4vxxTEcn7pOV8yTNLn8zHw=="));
    CHECK(s3_call(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/f.bin?alt=media", "") == 200U);
    CHECK(femu_slice_eq(g_s2.body, femu_slice_from_cstr("abcd")));
    CHECK(s7_total(&s) == 4U);
    s2_close(&s);
  }
}

/* The JSON API's resumable session behaves the same way (storage.rs
   `a_refused_finalizing_chunk_leaves_the_json_api_resumable_session_where_it_was`). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_json_resumable(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s7_open(&s, strict != 0, 8U);
    CHECK(s7_fb_put(&s, "a.bin", "12345") == 200U);
    CHECK(s5_json_start(&s, "g.bin", "{}") == 200U);
    const char *session = s5_session(&s, "location");
    S5_SEED_SHORT(&s, s5_json_put(&s, session, "bytes 0-1/*", "ab") == 308U);
    CHECK(s5_json_put(&s, session, "bytes 2-3/4", "cd") == 402U);
    CHECK(s7_json_refused(&s));
    CHECK(s5_json_put(&s, session, "bytes */*", "") == 308U);
    CHECK(strcmp(s2_header("range"), "bytes=0-1") == 0);
    CHECK(s7_absent(&s, SS_BUCKET, "g.bin"));
    /* The whole object in one open-ended request is refused and taken back too. */
    CHECK(s5_json_put(&s, session, "bytes 2-*/*", "cd") == 402U);
    CHECK(s5_json_put(&s, session, "bytes */*", "") == 308U);
    CHECK(strcmp(s2_header("range"), "bytes=0-1") == 0);
    CHECK(s7_delete(&s, SS_BUCKET, "a.bin") == 204U);
    CHECK(s5_json_put(&s, session, "bytes 2-3/4", "cd") == 200U);
    CHECK(s3_str_is(&s, "size", "4"));
    CHECK(s3_str_is(&s, "md5Hash", "4vxxTEcn7pOV8yTNLn8zHw=="));
    CHECK(s7_total(&s) == 4U);
    CHECK(s5_json_start(&s, "probe.bin", "{}") == 200U);
    session = s5_session(&s, "location");
    S5_SEED_SHORT(&s, s5_json_put(&s, session, "bytes 0-4/*", "hello") == 308U);
    CHECK(s5_json_put(&s, session, "bytes */5", "") == 402U);
    CHECK(s7_delete(&s, SS_BUCKET, "g.bin") == 204U);
    CHECK(s5_json_put(&s, session, "bytes */5", "") == 200U);
    CHECK(s3_str_is(&s, "md5Hash", "XUFAKrxLKna5cZ2REBfFkg=="));
    CHECK(s3_str_is(&s, "crc32c", "mnG7TA=="));
    CHECK(s3_call(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/probe.bin?alt=media", "") == 200U);
    CHECK(s2_body_is("hello"));
    s2_close(&s);
  }
}

/* A finalize without bytes that the bound refuses leaves the session open with what it holds; it finishes once there
   is room, and a repeated finalize answers the outcome; a refused session can still be cancelled (storage.rs
   `execute_firebase_pict_case` FinalizeOnly, stored_bytes.rs `a_refused_finalize_keeps_the_session_cancellable`). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_finalize_only(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s7_open(&s, strict != 0, 5U);
    CHECK(s7_fb_put(&s, "a.bin", "12345") == 200U);
    CHECK(s5_fb_start(&s, "f.bin", "{}") == 200U);
    const char *session = s5_session(&s, "x-goog-upload-url");
    S5_SEED_SHORT(&s, s5_fb_command(&s, session, "upload", "0", "ab") == 200U);
    CHECK(s5_fb_command(&s, session, "finalize", "0", "") == 402U && s7_fb_refused_in(&s));
    CHECK(s5_fb_command(&s, session, "query", "0", "") == 200U);
    CHECK(strcmp(s2_header("x-goog-upload-size-received"), "2") == 0);
    CHECK(s7_absent(&s, SS_BUCKET, "f.bin"));
    CHECK(s7_delete(&s, SS_BUCKET, "a.bin") == 204U);
    CHECK(s5_fb_command(&s, session, "finalize", "0", "") == 200U);
    CHECK(s3_str_is(&s, "size", "2"));
    CHECK(s5_fb_command(&s, session, "finalize", "0", "") == 200U);
    CHECK(strcmp(s2_header("x-goog-upload-status"), "final") == 0);

    /* Refused, then cancelled. */
    CHECK(s5_fb_start(&s, "g.bin", "{}") == 200U);
    session = s5_session(&s, "x-goog-upload-url");
    S5_SEED_SHORT(&s, s5_fb_command(&s, session, "upload", "0", "abcd") == 200U);
    CHECK(s5_fb_command(&s, session, "finalize", "0", "") == 402U);
    CHECK(s5_fb_command(&s, session, "cancel", "0", "") == 200U);
    CHECK(s5_fb_command(&s, session, "query", "0", "") == 200U);
    CHECK(strcmp(s2_header("x-goog-upload-status"), "cancelled") == 0);
    CHECK(s7_total(&s) == 2U);
    s2_close(&s);
  }
}

/* In a versioned bucket the replaced generation is kept, so a replacement frees nothing; a plain delete keeps the
   bytes as a noncurrent generation, and only deleting that generation frees them (versioning.rs
   `noncurrent_bytes_count_toward_the_stored_bytes_limit`). Versioning is strict only. */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_versioned(void) {
  for (int versioned = 1; versioned >= 0; versioned--) {
    s2_env_t s;
    s7_open(&s, true, 10U);
    s3_set_versioning(&s, versioned != 0);
    uint64_t first = s3_upload(&s, "o.txt", "123456");
    (void)s3_drain();
    char target[256];
    snprintf(target, sizeof(target), "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=o.txt");
    uint16_t st = s3_call(&s, "POST", target, "abcdef");
    if (versioned != 0) {
      CHECK(st == 402U && s7_json_refused(&s));
      CHECK(s3_events_are(""));
      CHECK(s7_total(&s) == 6U && s7_recount(&s, SS_BUCKET) == 6U);
      /* A 4-byte replacement fits beside the kept 6. */
      CHECK(s3_call(&s, "POST", target, "abcd") == 200U);
      CHECK(s7_total(&s) == 10U && s7_recount(&s, SS_BUCKET) == 10U);
      /* A plain delete archives: nothing is freed. */
      CHECK(s3_object(&s, "DELETE", "o.txt", "", "") == 204U);
      CHECK(s7_total(&s) == 10U);
      CHECK(s7_json_put(&s, SS_BUCKET, "p", "p") == 402U);
      /* Deleting the first generation for good frees its 6 bytes. */
      char q[64];
      CHECK(s3_object(&s, "DELETE", "o.txt", s3_gq(q, sizeof(q), first), "") == 204U);
      CHECK(s7_total(&s) == 4U);
      CHECK(s7_json_put(&s, SS_BUCKET, "p", "pppppp") == 200U);
      CHECK(s7_json_put(&s, SS_BUCKET, "q", "q") == 402U);
    } else {
      CHECK(st == 200U);
      CHECK(s7_total(&s) == 6U);
    }
    s2_close(&s);
  }
}

/* Out of memory at any point of a write leaves the count equal to what the store holds: the count is read from the
   store, so a write that failed half-way cannot leave it behind. Every allocation bound of the request arena is
   tried for a write that fits, a replacement and a write the bound refuses. */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_memory(void) {
  static const char *const k_names[] = {"new.bin", "a.bin", "big.bin"};
  static const char *const k_data[] = {"xy", "zzzz", "0123456789"};
  for (size_t w = 0U; w < 3U; w++) {
    size_t successes = 0U, failures = 0U;
    for (size_t cap = 512U; cap <= 64U * 1024U; cap += 256U) {
      s2_env_t s;
      s7_open(&s, true, 10U);
      CHECK(s7_fb_put(&s, "a.bin", "12345") == 200U);
      femu_arena_t saved = s.e.arena;
      femu_arena_t small;
      CHECK(femu_arena_init_bounded(&small, cap, cap));
      s.e.arena = small;
      uint16_t st = s7_json_put(&s, SS_BUCKET, k_names[w], k_data[w]);
      small = s.e.arena;
      s.e.arena = saved;
      femu_arena_destroy(&small);
      uint64_t total = s7_total(&s);
      uint64_t written = w == 0U ? 7U : 4U;
      CHECK(total == s7_recount(&s, SS_BUCKET));
      if (st == 200U) {
        successes++;
        CHECK(w != 2U);
        CHECK(total == written);
      } else {
        /* Refused before the store changed, or (an answer that ran out of memory after the write) stored whole:
           never a count between the two. */
        failures++;
        CHECK(st == 500U || (st == 402U && w == 2U));
        CHECK(total == 5U || (w != 2U && total == written));
        if (total == 5U && w == 0U) CHECK(s7_absent(&s, SS_BUCKET, k_names[w]));
        if (total == 5U && w == 1U) CHECK(s7_size_is(&s, SS_BUCKET, k_names[w], 5U));
      }
      /* The bound still holds exactly where it should. */
      CHECK(s7_json_put(&s, SS_BUCKET, "fill", "0123456789") == 402U);
      s2_close(&s);
    }
    CHECK(failures > 0U);
    CHECK(w == 2U ? successes == 0U : successes > 0U);
  }
}

/* `method target` on the shared data port's Storage routes (`femu_services_dispatch_http1`), as the owner, with
   `extra` headers (name, value pairs; NULL ends them). The answer lands in `g_s2`. */
static uint16_t s7_data(s2_env_t *s, const char *method, const char *target, const char *const *extra,
                        const char *body) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.body = femu_slice_from_cstr(body);
  const char *q = strchr(target, '?');
  req.path_raw = q != NULL ? femu_slice_from_bytes((const uint8_t *)target, (size_t)(q - target))
                           : femu_slice_from_cstr(target);
  req.query_raw = femu_slice_from_cstr(q != NULL ? q + 1 : "");
  size_t n = 0U;
  req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr("127.0.0.1:8080")};
  req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  for (size_t i = 0U; extra != NULL && extra[i] != NULL; i += 2U) {
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr(extra[i]), femu_slice_from_cstr(extra[i + 1U])};
  }
  req.header_count = n;
  const char *reason = NULL;
  memset(&g_s2, 0, sizeof(g_s2));
  (void)femu_services_dispatch_http1(&s->e.svc, &req, femu_slice_from_cstr("demo-app"),
                                     femu_i128_from_sec_nanos(S2_START, 0U), &s->e.arena, &g_s2.status, &reason,
                                     &g_s2.ct, g_s2.h, &g_s2.n, &g_s2.body);
  return g_s2.status;
}

/* The shared data port writes into the same store, so the bound holds there too: a simple upload, a JSON API upload
   and the finalizing request of a resumable session past it answer 402, and the session keeps what it held. */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_data_port(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s7_open(&s, strict != 0, 8U);
    CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=a.bin", NULL, "12345") == 200U);
    CHECK(s7_total(&s) == 5U);
    CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=b.bin", NULL, "6789") == 402U);
    CHECK(s3_body_eq(&s, kS7FbRefusal));
    CHECK(s7_data(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=c.bin", NULL, "6789") == 402U);
    CHECK(s3_str_is(&s, "error.errors.0.reason", "storageCapacityExceeded"));
    CHECK(s7_total(&s) == 5U);
    /* A replacement is charged its difference here too. */
    CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=a.bin", NULL, "12345678") == 200U);
    CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=a.bin", NULL, "123456789") == 402U);
    CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=a.bin", NULL, "12345") == 200U);
    CHECK(s7_total(&s) == 5U);

    static const char *const k_start[] = {"x-goog-upload-protocol", "resumable", "x-goog-upload-command", "start", NULL};
    CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=f.bin", k_start, "") == 200U);
    const char *url = s2_header("x-goog-upload-url");
    CHECK(url != NULL);
    char session[256];
    snprintf(session, sizeof(session), "%s", url != NULL && strstr(url, "/v0/") != NULL ? strstr(url, "/v0/") : "/v0/x");
    static const char *const k_upload[] = {"x-goog-upload-command", "upload", "x-goog-upload-offset", "0", NULL};
    static const char *const k_final[] = {"x-goog-upload-command", "upload, finalize", "x-goog-upload-offset", "2", NULL};
    static const char *const k_query[] = {"x-goog-upload-command", "query", NULL};
    CHECK(s7_data(&s, "POST", session, k_upload, "ab") == 200U);
    CHECK(s7_data(&s, "POST", session, k_final, "cd") == 402U);
    CHECK(s7_data(&s, "POST", session, k_query, "") == 200U);
    CHECK(strcmp(s2_header("x-goog-upload-size-received"), "2") == 0);
    CHECK(strcmp(s2_header("x-goog-upload-status"), "active") == 0);
    CHECK(s7_delete(&s, SS_BUCKET, "a.bin") == 204U);
    CHECK(s7_data(&s, "POST", session, k_final, "cd") == 200U);
    CHECK(s7_size_is(&s, SS_BUCKET, "f.bin", 4U));
    CHECK(s7_total(&s) == 4U);
    s2_close(&s);
    /* The smallest bound, 1, bounds the data port too. */
    s7_open(&s, strict != 0, 1U);
    CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=one.bin", NULL, "1") == 200U);
    CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=two.bin", NULL, "2") == 402U);
    CHECK(s7_total(&s) == 1U);
    s2_close(&s);
  }
}

/* The data port's resumable finalize under every arena size from 512 bytes up: an answer of 500 (out of memory), like
   the bound's 402, leaves the session as it was, so the same finalize succeeds once there is room; any other answer
   ends it. Both dialects (the Firebase `upload, finalize` command and the JSON API's last `PUT`). */
static FEMU_TEST_NOINLINE void test_strict_storage7_data_port_finalize_memory(void) {
  for (int json = 0; json < 2; json++) {
    size_t failures = 0U, successes = 0U;
    for (size_t cap = 512U; cap <= 32U * 1024U; cap += 256U) {
      s2_env_t s;
      s7_open(&s, true, 64U);
      char session[256];
      static const char *const k_fb_start[] = {"x-goog-upload-protocol", "resumable", "x-goog-upload-command", "start", NULL};
      if (json != 0) {
        CHECK(s7_data(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=r.bin", NULL, "") == 200U);
      } else {
        CHECK(s7_data(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=r.bin", k_fb_start, "") == 200U);
      }
      const char *url = s2_header(json != 0 ? "location" : "x-goog-upload-url");
      if (url == NULL) url = s2_header("Location");
      CHECK(url != NULL);
      const char *path = url != NULL ? strstr(url, json != 0 ? "/upload/" : "/v0/") : NULL;
      CHECK(path != NULL);
      snprintf(session, sizeof(session), "%s", path != NULL ? path : "/missing");
      static const char *const k_fb_upload[] = {"x-goog-upload-command", "upload", "x-goog-upload-offset", "0", NULL};
      static const char *const k_fb_final[] = {"x-goog-upload-command", "upload, finalize", "x-goog-upload-offset", "2", NULL};
      static const char *const k_json_first[] = {"content-range", "bytes 0-1/*", NULL};
      static const char *const k_json_last[] = {"content-range", "bytes 2-3/4", NULL};
      S5_SEED_SHORT(&s, s7_data(&s, json != 0 ? "PUT" : "POST", session, json != 0 ? k_json_first : k_fb_upload, "ab") ==
            (json != 0 ? 308U : 200U));
      femu_arena_t saved = s.e.arena;
      femu_arena_t small;
      CHECK(femu_arena_init_bounded(&small, cap, cap));
      s.e.arena = small;
      uint16_t st = s7_data(&s, json != 0 ? "PUT" : "POST", session, json != 0 ? k_json_last : k_fb_final, "cd");
      small = s.e.arena;
      s.e.arena = saved;
      femu_arena_destroy(&small);
      if (st == 200U) {
        successes++;
        CHECK(s7_size_is(&s, SS_BUCKET, "r.bin", 4U));
      } else {
        failures++;
        CHECK(st >= 500U);
        CHECK(s7_absent(&s, SS_BUCKET, "r.bin"));
        /* The session is still open at its offset: the same finalize now succeeds. */
        CHECK(s7_data(&s, json != 0 ? "PUT" : "POST", session, json != 0 ? k_json_last : k_fb_final, "cd") == 200U);
        CHECK(s7_size_is(&s, SS_BUCKET, "r.bin", 4U));
      }
      s2_close(&s);
    }
    CHECK(failures > 0U);
    CHECK(successes > 0U);
  }
}

/* A chunk into a Firebase session the rules refused at finalization is the bare 400 in both profiles: the reference
   (`fb_resumable_command` 5666-5670: `append_upload_owned` answers `UploadFinalized`, mapped to `plain_status(400)`;
   the plain `upload` command likewise at 5598) and the official emulator (firebase-tools 15.28.2
   `lib/emulator/storage/upload.js` `continueResumableUpload`: a session that is not active throws
   `UploadNotActiveError`, answered `sendStatus(400)` by `apis/firebase.js`) agree. A finalize alone still replays the
   refusal (403, `x-goog-upload-status: final`). The emulator profile used to replay the 403 for a chunk too. */
static FEMU_TEST_NOINLINE void test_strict_storage7_denied_session_chunk(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_DENY_ALL);
    CHECK(s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=d.txt",
                 S5_HDRS({"authorization", NULL}, {"x-goog-upload-protocol", "resumable"},
                         {"x-goog-upload-command", "start"}),
                 "{}") == 200U);
    const char *denied = s5_session(&s, "x-goog-upload-url");
    CHECK(s5_req(&s, "POST", denied,
                 S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "upload, finalize"},
                         {"x-goog-upload-offset", "0"}),
                 "hello") == 403U);
    static const char *const k_chunks[] = {"upload, finalize", "upload"};
    for (size_t i = 0U; i < 2U; i++) {
      CHECK(s5_req(&s, "POST", denied,
                   S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", k_chunks[i]}, {"x-goog-upload-offset", "5"}),
                   "more") == 400U);
      CHECK(s2_body_is("Bad Request"));
      CHECK(s2_header("x-goog-upload-status") == NULL);
    }
    CHECK(s5_req(&s, "POST", denied, S5_HDRS({"authorization", NULL}, {"x-goog-upload-command", "finalize"}), "") ==
          403U);
    CHECK(s2_header_is("x-goog-upload-status", "final"));
    s2_close(&s);
  }
}

/* A status query after a cancel. The emulator profile answers the bytes the session held before the cancel, as the
   official emulator does (firebase-tools 15.28.2 `upload.js` `cancelResumableUpload` only sets the status and keeps
   `upload.size`, which `apis/firebase.js` answers as `X-Goog-Upload-Size-Received`). The reference answers 0 there
   (`cancel_upload` empties `received`, store.rs 4065-4066): a known difference, kept on the official emulator's side.
   Strict answers only the status (recorded, lean-v5), as the reference does. */
static FEMU_TEST_NOINLINE void test_strict_storage7_cancelled_query(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    CHECK(s5_fb_start(&s, "c.bin", "{}") == 200U);
    const char *session = s5_session(&s, "x-goog-upload-url");
    S5_SEED_SHORT(&s, s5_fb_as(&s, false, session, "upload", "0", "abc") == 200U);
    CHECK(s5_fb_as(&s, false, session, "cancel", NULL, "") == 200U);
    CHECK(s5_fb_as(&s, false, session, "query", NULL, "") == 200U);
    CHECK(s2_header_is("x-goog-upload-status", "cancelled"));
    if (strict != 0) {
      CHECK(s2_header("x-goog-upload-size-received") == NULL);
    } else {
      CHECK(s2_header_is("x-goog-upload-size-received", "3"));
    }
    s2_close(&s);
  }
}

/* Every row of verification/pict/storage-quota.tsv: an operation (`op`) that grows the store by a known amount, where
   the bound is set just past (`under`), exactly at (`exact`) or one byte short of (`over`) the total it would reach, or
   the write adds nothing to a store already over its bound (`zero`). The source and the object replaced were written
   before the bound was set. Only `over` is refused: 402, nothing stored, the count unchanged, a resumable session
   still holding its first two bytes and finishing once the bound is lifted. */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_matrix(void) {
  static const char *const k_op[] = {"fb_upload", "json_media", "json_multipart", "fb_resumable",
                                     "json_resumable", "copy", "rewrite", "replace"};
  static const char *const k_size[] = {"under", "exact", "over", "zero"};
  static const char *const k_profile[] = {"strict", "emulator"};
  static const char *const k_bucket[] = {"same", "other"};
  FILE *fp = fopen("verification/pict/storage-quota.tsv", "r");
  CHECK(fp != NULL);
  if (fp == NULL) return;
  char line[256];
  char *cols[6];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, refused = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 6U) == 4U);
    int op = w1_pick(cols[0], k_op, 8U), size = w1_pick(cols[1], k_size, 4U);
    bool strict = w1_pick(cols[2], k_profile, 2U) == 0, other = w1_pick(cols[3], k_bucket, 2U) == 1;
    CHECK(op >= 0 && size >= 0);
    rows++;
    s2_env_t s;
    s7_open(&s, strict, 0U);
    const char *bucket = other ? S7_OTHER_BUCKET : SS_BUCKET;
    /* The store holds `base.bin` (6 bytes) and the 4-byte source a copy reads. */
    CHECK(s7_json_put(&s, SS_BUCKET, "base.bin", "bbbbbb") == 200U);
    const char *data = size == 3 ? "" : "wxyz";
    CHECK(s7_json_put(&s, SS_BUCKET, "src.bin", data) == 200U);
    uint64_t before = s7_total(&s);
    bool replace = op == 7;
    /* `replace` writes 10 bytes over base.bin (growth 4) or empties it (zero). */
    if (replace) data = size == 3 ? "" : "0123456789";
    const char *name = replace ? "base.bin" : "dst.bin";
    if (replace) bucket = SS_BUCKET;
    uint64_t growth = size == 3 ? 0U : 4U;
    uint64_t limit = size == 0 ? before + growth + 1U : size == 1 ? before + growth : before + growth - 1U;
    if (size == 3) limit = before - 1U;
    s.e.svc.profile.storage_max_stored_bytes = limit;
    (void)s3_drain();
    char target[320];
    const char *session = NULL;
    uint16_t st = 0U;
    switch (op) {
      case 0:
        snprintf(target, sizeof(target), "/v0/b/%s/o?name=%s", bucket, name);
        st = s5_req(&s, "POST", target, S5_NONE, data);
        break;
      case 1:
      case 7:
        st = s7_json_put(&s, bucket, name, data);
        break;
      case 2: {
        char body[256];
        snprintf(body, sizeof(body),
                 "--b7\r\nContent-Type: application/json\r\n\r\n{\"name\":\"%s\"}\r\n--b7\r\nContent-Type: text/plain\r\n\r\n%s\r\n--b7--\r\n",
                 name, data);
        snprintf(target, sizeof(target), "/upload/storage/v1/b/%s/o?uploadType=multipart", bucket);
        st = s5_req(&s, "POST", target, S5_HDRS({"content-type", "multipart/related; boundary=b7"}), body);
        break;
      }
      case 3: {
        snprintf(target, sizeof(target), "/v0/b/%s/o?name=%s", bucket, name);
        CHECK(s5_req(&s, "POST", target, S5_HDRS({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"}),
                     "{}") == 200U);
        session = s5_session(&s, "x-goog-upload-url");
        if (size == 3) {
          st = s5_fb_command(&s, session, "upload, finalize", "0", "");
        } else {
          S5_SEED_SHORT(&s, s5_fb_command(&s, session, "upload", "0", "wx") == 200U);
          st = s5_fb_command(&s, session, "upload, finalize", "2", "yz");
        }
        break;
      }
      case 4: {
        snprintf(target, sizeof(target), "/upload/storage/v1/b/%s/o?uploadType=resumable&name=%s", bucket, name);
        CHECK(s5_req(&s, "POST", target, S5_HDRS({"content-type", "application/json"}), "{}") == 200U);
        session = s5_session(&s, "location");
        if (size == 3) {
          st = s5_json_put(&s, session, "bytes 0-*/*", "");
        } else {
          S5_SEED_SHORT(&s, s5_json_put(&s, session, "bytes 0-1/*", "wx") == 308U);
          st = s5_json_put(&s, session, "bytes 2-3/4", "yz");
        }
        break;
      }
      default:
        snprintf(target, sizeof(target), "/storage/v1/b/" SS_BUCKET "/o/src.bin/%s/b/%s/o/%s",
                 op == 5 ? "copyTo" : "rewriteTo", bucket, name);
        st = s3_call(&s, "POST", target, "{}");
        break;
    }
    bool fb = op == 0 || op == 3;
    if (size == 2) {
      refused++;
      if (st != 402U) fprintf(stderr, "quota row %zu: %s", rows, cols[0]);
      CHECK(st == 402U);
      CHECK(fb ? s7_fb_refused_in(&s) : s7_json_refused(&s));
      CHECK(s3_events_are(""));
      CHECK(s7_total(&s) == before);
      if (replace) {
        CHECK(s7_size_is(&s, SS_BUCKET, "base.bin", 6U));
      } else {
        CHECK(s7_absent(&s, bucket, name));
      }
      if (session != NULL) {
        s.e.svc.profile.storage_max_stored_bytes = 0U;
        if (op == 3) {
          CHECK(s5_fb_command(&s, session, "query", "0", "") == 200U);
          CHECK(strcmp(s2_header("x-goog-upload-size-received"), "2") == 0);
          CHECK(s5_fb_command(&s, session, "upload, finalize", "2", "yz") == 200U);
        } else {
          CHECK(s5_json_put(&s, session, "bytes */*", "") == 308U);
          CHECK(strcmp(s2_header("range"), "bytes=0-1") == 0);
          CHECK(s5_json_put(&s, session, "bytes 2-3/4", "yz") == 200U);
        }
        CHECK(s7_size_is(&s, bucket, name, 4U));
      }
    } else {
      if (st != 200U) {
        fprintf(stderr, "quota row %zu: %u %.*s\n", rows, st, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
      }
      CHECK(st == 200U);
      CHECK(s7_total(&s) == (replace && size == 3 ? before - 6U : before + growth));
      CHECK(s7_size_is(&s, bucket, name, size == 3 ? 0U : (replace ? 10U : 4U)));
    }
    s2_close(&s);
  }
  fclose(fp);
  CHECK(rows >= 32U);
  CHECK(refused > 0U && refused < rows);
}

/* --- The stored total from the tree's cached sums (femu_btree_weight_sum) --- */

static bool s7_scan_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  (void)key;
  uint64_t *sum = (uint64_t *)ctx;
  uint64_t size = femu_storage_quota_record_size(val);
  *sum = size > UINT64_MAX - *sum ? UINT64_MAX : *sum + size;
  return true;
}

/* The total as it was read before the cache: a scan of `[obj/, obj0)` and `[ver/, ver0)`. */
static uint64_t s7_scan_total(const femu_cow_btree_t *store) {
  static const char *const k_ranges[2][2] = {{"obj/", "obj0"}, {"ver/", "ver0"}};
  uint64_t sum = 0U;
  for (size_t r = 0U; r < 2U; r++) {
    (void)femu_btree_range_scan(store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr(k_ranges[r][0])},
                                (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(k_ranges[r][1])}, false,
                                0U, 0U, s7_scan_cb, &sum);
  }
  return sum;
}

static uint64_t s7_rng = 0x9E3779B97F4A7C15ULL;
static uint64_t s7_next(void) {
  s7_rng ^= s7_rng << 13;
  s7_rng ^= s7_rng >> 7;
  s7_rng ^= s7_rng << 17;
  return s7_rng;
}

/* Random writes, removals, checkpoints, restores and staged forks: the cached total equals the scan after each, in
 * the live tree and in a fork (which shares the nodes and their sums). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_cache_matches_scan(void) {
  static const char *const k_prefixes[] = {"obj/", "ver/", "obj", "ob/", "upl/", "verx", "o", ""};
  femu_cow_btree_t tree, fork;
  femu_btree_init(&tree);
  /* Switching weight functions and overwriting an unshared leaf must invalidate the cached byte count. */
  femu_slice_t probe = femu_slice_from_cstr("key");
  CHECK(femu_btree_weight_sum(&tree, NULL) == 0U);
  CHECK(femu_btree_upsert(&tree, probe, femu_slice_from_cstr("one"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_weight_sum(&tree, NULL) == 6U);
  CHECK(femu_storage_quota_stored_bytes(&tree) == 0U);
  CHECK(femu_btree_weight_sum(&tree, NULL) == 6U);
  CHECK(femu_btree_upsert(&tree, probe, femu_slice_from_cstr("four"), NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_weight_sum(&tree, NULL) == 7U);
  femu_btree_fork_view(&tree, &fork);
  CHECK(femu_btree_remove(&tree, probe, NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_weight_sum(&tree, NULL) == 0U);
  CHECK(femu_btree_weight_sum(&fork, NULL) == 7U);
  femu_btree_destroy(&fork);
  for (unsigned step = 0U; step < 6000U; step++) {
    uint64_t r = s7_next();
    char key[32], val[64];
    snprintf(key, sizeof(key), "%s%u", k_prefixes[r % 8U], (unsigned)((r >> 8) % 300U));
    switch ((r >> 20) % 16U) {
      case 0U:
        (void)femu_btree_remove(&tree, femu_slice_from_cstr(key), NULL);
        break;
      case 1U:
        (void)femu_btree_checkpoint(&tree, femu_slice_from_cstr((r >> 30) % 2U ? "a" : "b"));
        break;
      case 2U:
        (void)femu_btree_restore(&tree, femu_slice_from_cstr((r >> 30) % 2U ? "a" : "b"));
        break;
      case 3U:
        femu_btree_fork_view(&tree, &fork);
        for (unsigned k = 0U; k < 5U; k++) {
          snprintf(key, sizeof(key), "obj/%u", (unsigned)(s7_next() % 300U));
          snprintf(val, sizeof(val), "{\"size\":\"%u\"}", (unsigned)(s7_next() % 1000U));
          CHECK(femu_btree_upsert(&fork, femu_slice_from_cstr(key), femu_slice_from_cstr(val), NULL) == FEMU_STORE_OK);
          CHECK(femu_storage_quota_stored_bytes(&fork) == s7_scan_total(&fork));
          CHECK(femu_storage_quota_stored_bytes(&tree) == s7_scan_total(&tree));
        }
        if ((r >> 30) % 2U) {
          femu_btree_adopt_fork(&tree, &fork);
        } else {
          femu_btree_destroy(&fork);
        }
        break;
      default:
        if ((r >> 40) % 7U == 0U) {
          snprintf(val, sizeof(val), "{\"name\":\"x\"}");
        } else if ((r >> 40) % 7U == 1U) {
          snprintf(val, sizeof(val), "{\"size\":\"18446744073709551615\"}");
        } else {
          snprintf(val, sizeof(val), "{\"bucket\":\"b\",\"size\":\"%u\"}", (unsigned)((r >> 44) % 100000U));
        }
        CHECK(femu_btree_upsert(&tree, femu_slice_from_cstr(key), femu_slice_from_cstr(val), NULL) == FEMU_STORE_OK);
        break;
    }
    CHECK(femu_storage_quota_stored_bytes(&tree) == s7_scan_total(&tree));
  }
  femu_btree_destroy(&tree);
}

/* CPU time of this process, not wall time, so that other work on the machine does not count. */
static double s7_cpu_seconds(void) {
  struct timespec at;
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &at);
  return (double)at.tv_sec + (double)at.tv_nsec / 1e9;
}

/* `n` objects written one by one, the total read after each write, as a store under `maxStoredBytes` does. */
static double s7_quota_write_seconds(unsigned n) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  double start = s7_cpu_seconds();
  uint64_t expected = 0U;
  for (unsigned i = 0U; i < n; i++) {
    char key[32];
    snprintf(key, sizeof(key), "obj/bucket/%08u", (i * 2654435761U) % 100000000U);
    CHECK(femu_btree_upsert(&tree, femu_slice_from_cstr(key), femu_slice_from_cstr("{\"size\":\"7\"}"), NULL) ==
          FEMU_STORE_OK);
    expected += 7U;
    CHECK(femu_storage_quota_stored_bytes(&tree) == expected);
  }
  double seconds = s7_cpu_seconds() - start;
  femu_btree_destroy(&tree);
  return seconds;
}

/* Reading the total after each write costs the written path, not the store: four times the objects take about four
 * times the CPU time (a scan per write took sixteen). */
static FEMU_TEST_NOINLINE void test_strict_storage7_quota_linear(void) {
  /* The best of three: on a machine under load the larger tree loses its cache and one run can look quadratic. */
  double small = 1e9, large = 1e9;
  for (int i = 0; i < 3; i++) {
    double a = s7_quota_write_seconds(32768U), b = s7_quota_write_seconds(131072U);
    if (a < small) small = a;
    if (b < large) large = b;
  }
  if (small < 0.005) small = 0.005;
  fprintf(stderr, "quota_linear: %.3fs for 32768 writes, %.3fs for 131072 (ratio %.1f)\n", small, large, large / small);
  CHECK(large / small < 10.0);
}

/* A `fields` list of distinct names, `bytes` long, projected from an object holding the same names. */
static double s7_fields_seconds(size_t bytes) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20));
  char *spec = (char *)malloc(bytes + 32U), *json = (char *)malloc(2U * bytes + 64U);
  CHECK(spec != NULL && json != NULL);
  size_t sl = 0U, jl = 0U, names = 0U;
  json[jl++] = '{';
  while (sl + 16U < bytes) {
    int n = snprintf(spec + sl, 32U, "%sf%zu", names > 0U ? "," : "", names);
    sl += (size_t)n;
    n = snprintf(json + jl, 48U, "%s\"f%zu\":1", names > 0U ? "," : "", names);
    jl += (size_t)n;
    names++;
  }
  json[jl++] = '}';
  double start = s7_cpu_seconds();
  femu_slice_t out = {0};
  CHECK(femu_st_fields_project(femu_slice_from_bytes((const uint8_t *)json, jl),
                               femu_slice_from_bytes((const uint8_t *)spec, sl), &arena, &out));
  double seconds = s7_cpu_seconds() - start;
  CHECK(out.len == jl); /* every member is kept */
  free(spec);
  free(json);
  femu_arena_destroy(&arena);
  return seconds;
}

/* Building the `fields` mask and projecting through it take time in proportion to the list (each name used to be
 * compared with every earlier one). */
static FEMU_TEST_NOINLINE void test_strict_storage7_fields_mask_linear(void) {
  double small = s7_fields_seconds(1U << 20), large = s7_fields_seconds(4U << 20);
  if (small < 0.005) small = 0.005;
  fprintf(stderr, "fields_mask_linear: %.3fs for 1 MiB, %.3fs for 4 MiB (ratio %.1f)\n", small, large, large / small);
  CHECK(large / small < 10.0);
}

static bool s7_host_header(void *ctx, femu_slice_t lower, femu_slice_t *out) {
  (void)ctx;
  if (!femu_slice_eq(lower, femu_slice_from_cstr("host"))) return false;
  *out = femu_slice_from_cstr("storage.googleapis.com");
  return true;
}

/* A signed URL whose query holds `bytes` of distinct parameters, in descending order, checked against one key. */
static double s7_signed_query_seconds(size_t bytes) {
  static femu_storage_settings_t keys;
  memset(&keys, 0, sizeof(keys));
  keys.key_count = 1U;
  char *query = (char *)malloc(bytes + 64U);
  CHECK(query != NULL);
  size_t n = (size_t)snprintf(query, 64U, "X-Goog-Signature=00");
  for (unsigned i = 9999999U; n + 16U < bytes; i--) n += (size_t)snprintf(query + n, 24U, "&p%07u=1", i);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20));
  femu_slice_t to_sign, canonical;
  double start = s7_cpu_seconds();
  femu_st_verdict_t verdict = femu_storage_verify_v4(&keys, femu_slice_from_cstr("GET"), femu_slice_from_cstr("/b/o"),
                                                     femu_slice_from_bytes((const uint8_t *)query, n), s7_host_header, NULL,
                                                     &arena, &to_sign, &canonical);
  double seconds = s7_cpu_seconds() - start;
  CHECK(verdict == FEMU_ST_VERDICT_MISMATCH);
  CHECK(canonical.len > bytes / 2U);
  free(query);
  femu_arena_destroy(&arena);
  return seconds;
}

/* The canonical query of a signed URL sorts its parameters in O(n log n) (an insertion sort took n squared). */
static FEMU_TEST_NOINLINE void test_strict_storage7_signed_query_linear(void) {
  double small = s7_signed_query_seconds(1U << 20), large = s7_signed_query_seconds(4U << 20);
  if (small < 0.005) small = 0.005;
  fprintf(stderr, "signed_query_linear: %.3fs for 1 MiB, %.3fs for 4 MiB (ratio %.1f)\n", small, large, large / small);
  CHECK(large / small < 10.0);
}

/* --- Media headers of an object with much custom metadata --- */

#define S7_MEDIA_BODY "0123456789"

/* The JSON API multipart upload of `S7_MEDIA_BODY` with `keys` custom metadata entries `k00`.. (`value-0`..). */
static size_t s7_media_upload_body(char *out, size_t cap, size_t keys, bool encoded, bool token) {
  size_t n = (size_t)snprintf(out, cap,
                              "--ssb\r\nContent-Type: application/json\r\n\r\n{\"contentType\":\"text/plain\"%s",
                              encoded ? ",\"contentEncoding\":\"br\"" : "");
  if (keys > 0U || token) {
    const char *sep = "";
    n += (size_t)snprintf(out + n, cap - n, ",\"metadata\":{");
    for (size_t i = 0U; i < keys; i++, sep = ",") {
      n += (size_t)snprintf(out + n, cap - n, "%s\"k%02zu\":\"value-%zu\"", sep, i, i);
    }
    if (token) n += (size_t)snprintf(out + n, cap - n, "%s\"firebaseStorageDownloadTokens\":\"tok-1\"", sep);
    n += (size_t)snprintf(out + n, cap - n, "}");
  }
  n += (size_t)snprintf(out + n, cap - n, "}\r\n--ssb\r\nContent-Type: text/plain\r\n\r\n" S7_MEDIA_BODY "\r\n--ssb--");
  CHECK(n < cap);
  return n;
}

static void s7_media_seed(s2_env_t *s, size_t keys, bool encoded, bool token) {
  char body[4096];
  size_t len = s7_media_upload_body(body, sizeof(body), keys, encoded, token);
  static const s2_hdr_t k_type[] = {{"content-type", "multipart/related; boundary=ssb"}};
  CHECK(s2_send_body(s, S2_START, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=multipart&name=m.txt", k_type, 1U,
                     body, len) == 200U);
}

/* Where the last answer's first header `name` (a prefix when `prefix`) stands; the header count when there is none. */
static size_t s7_header_at(const char *name, bool prefix) {
  size_t len = strlen(name), i = 0U;
  for (; i < g_s2.n; i++) {
    femu_slice_t got = g_s2.h[i].name;
    if (prefix ? got.len >= len && s2_ieq(femu_slice_from_bytes(got.ptr, len), name) : s2_ieq(got, name)) break;
  }
  return i;
}

/* The last answer carries `keys` entries of custom metadata, each once and with its value, and no other. */
static bool s7_custom_is(size_t keys, bool token) {
  size_t custom = 0U;
  for (size_t i = 0U; i < g_s2.n; i++) {
    femu_slice_t name = g_s2.h[i].name;
    if (name.len >= 12U && s2_ieq(femu_slice_from_bytes(name.ptr, 12U), "x-goog-meta-")) custom++;
  }
  bool ok = custom == keys + (token ? 1U : 0U) &&
            s2_header_is("x-goog-meta-firebasestoragedownloadtokens", token ? "tok-1" : NULL);
  for (size_t i = 0U; i < keys; i++) {
    char name[64], value[64];
    snprintf(name, sizeof(name), "x-goog-meta-k%02zu", i);
    snprintf(value, sizeof(value), "value-%zu", i);
    ok = ok && s2_header_is(name, value);
  }
  return ok;
}

typedef struct {
  size_t keys;
  bool window, unsatisfiable, encoded, origin, token, firebase;
} s7_media_row_t;

static uint16_t s7_media_read(s2_env_t *s, const s7_media_row_t *row) {
  const s2_hdr_t headers[] = {{"range", row->window ? "bytes=2-5" : row->unsatisfiable ? "bytes=50-60" : NULL},
                              {"origin", row->origin ? S2_ORIGIN : NULL}};
  return s2_send(s, "GET", row->firebase ? "/v0/b/" SS_BUCKET "/o/m.txt?alt=media" : "/storage/v1/b/" SS_BUCKET "/o/m.txt?alt=media",
                 headers, 2U);
}

/* Every header a media answer must have, whatever the object's metadata. */
static bool s7_media_complete(const s7_media_row_t *row) {
  bool ok = s2_header_is("content-range", row->window                           ? "bytes 2-5/10"
                                          : row->unsatisfiable && !row->firebase ? "bytes */10"
                                                                                 : NULL);
  if (row->unsatisfiable && !row->firebase) return ok && g_s2.status == 416U;
  ok = ok && g_s2.status == (row->window ? 206U : row->unsatisfiable ? 416U : 200U);
  if (row->unsatisfiable) return ok && s7_custom_is(row->keys, row->token);
  ok = ok && femu_slice_eq(g_s2.body, femu_slice_from_cstr(row->window ? "2345" : S7_MEDIA_BODY));
  ok = ok && g_s2.ct != NULL && strcmp(g_s2.ct, "text/plain") == 0;
  ok = ok && s2_header_is("content-encoding", row->encoded ? "br" : NULL);
  ok = ok && s2_header_is("x-goog-stored-content-encoding", row->encoded ? "br" : "identity");
  ok = ok && s2_header_is("x-goog-stored-content-length", "10") && s2_header("etag") != NULL;
  ok = ok && (row->firebase ? s7_custom_is(row->keys, row->token) : s7_header_at("x-goog-meta-", true) == g_s2.n);
  if (row->window && row->firebase) ok = ok && s7_header_at("content-range", false) <= s7_header_at("x-goog-meta-", true);
  if (row->origin) ok = ok && s2_header("access-control-allow-origin") != NULL;
  return ok;
}

/* Strict media answers keep `content-range`, the stored encoding, the CORS headers and every custom metadata entry
 * however many entries the object has. */
static FEMU_TEST_NOINLINE void test_strict_storage7_media_headers(void) {
  FILE *table = fopen("verification/pict/storage-media-headers.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Metadata\tRange\tEncoding\tOrigin\tTokens\tRead\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char range[16], encoding[8], origin[8], tokens[8], read[16];
    s7_media_row_t row = {0};
    CHECK(sscanf(line, "%zu %15s %7s %7s %7s %15s", &row.keys, range, encoding, origin, tokens, read) == 6);
    row.window = strcmp(range, "window") == 0;
    row.unsatisfiable = strcmp(range, "unsatisfiable") == 0;
    row.encoded = strcmp(encoding, "set") == 0;
    row.origin = strcmp(origin, "set") == 0;
    row.token = strcmp(tokens, "set") == 0;
    row.firebase = strcmp(read, "firebase") == 0;
    s2_env_t s;
    s2_open(&s, false, SS_ALLOW_ALL);
    s7_media_seed(&s, row.keys, row.encoded, row.token);
    (void)s7_media_read(&s, &row);
    bool ok = s7_media_complete(&row);
    if (!ok) {
      fprintf(stderr, "media headers row %s status %u\n", line, g_s2.status);
      for (size_t i = 0U; i < g_s2.n; i++) {
        fprintf(stderr, "  %.*s: %.*s\n", (int)g_s2.h[i].name.len, (const char *)g_s2.h[i].name.ptr,
                (int)g_s2.h[i].value.len, (const char *)g_s2.h[i].value.ptr);
      }
    }
    CHECK(ok);
    s2_close(&s);
    rows++;
  }
  CHECK(feof(table) && rows >= 30U);
  CHECK(fclose(table) == 0);
}

/* Whatever allocation of a media read fails, the answer is the whole one or a 500: never one that lost a header. (The
 * request path is decoded before any header is made; without memory for that the answer is a plain 400.) */
static FEMU_TEST_NOINLINE void test_strict_storage7_media_headers_no_memory(void) {
  static const s7_media_row_t k_rows[] = {
      {.keys = 32U, .window = true, .encoded = true, .origin = true, .token = true, .firebase = true},
      {.keys = 32U, .encoded = true, .origin = true, .token = true, .firebase = true},
      {.keys = 9U, .window = true, .firebase = true},
      {.window = true, .firebase = true}, /* `content-range` is the last value made */
      {.window = true}};
  for (size_t r = 0U; r < sizeof(k_rows) / sizeof(k_rows[0]); r++) {
    s2_env_t s;
    s2_open(&s, false, SS_ALLOW_ALL);
    s7_media_seed(&s, k_rows[r].keys, k_rows[r].encoded, k_rows[r].token);
    size_t limit = s.e.arena.max_total_bytes, before = s.e.arena.total_used;
    (void)s7_media_read(&s, &k_rows[r]);
    CHECK(s7_media_complete(&k_rows[r]));
    size_t need = s.e.arena.total_used - before, failed = 0U;
    for (size_t room = 0U; room <= need + 64U; room += 4U) {
      s.e.arena.max_total_bytes = s.e.arena.total_used + room;
      s.e.arena.allocation_failed = false;
      (void)s7_media_read(&s, &k_rows[r]);
      s.e.arena.max_total_bytes = limit;
      bool whole = s7_media_complete(&k_rows[r]);
      if (!whole) failed++;
      bool undecoded = g_s2.status == 400U && s2_body_is("Bad Request") && s7_header_at("x-goog-", true) == g_s2.n;
      if (!whole && !undecoded && g_s2.status != 500U) {
        fprintf(stderr, "row %zu, %zu of %zu bytes: status %u with %zu headers: %.*s\n", r, room, need, g_s2.status, g_s2.n,
                (int)g_s2.body.len, (const char *)g_s2.body.ptr);
      }
      CHECK(whole || undecoded || g_s2.status == 500U);
      if (room == 0U) CHECK(!whole);
    }
    CHECK(failed > 0U && s7_media_complete(&k_rows[r]));
    s.e.arena.allocation_failed = false;
    s2_close(&s);
  }
}
