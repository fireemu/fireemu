/* Cloud Storage under the strict profile, third part: object versioning and the bucket resource, the listing filters
   (`matchGlob`, `includeTrailingDelimiter`, the offsets) and the units behind them. test/test_main.c includes this file
   after test_strict_storage_2.inc (whose `ss_` and `s2_` helpers it uses); each suite here is listed in
   FEMU_TEST_SUITES_STRICT_STORAGE_3 and in test/suites/59-strict-storage-3.suite.

   Each test names the reference test it ports (`crates/fireemu-core-storage/src/glob.rs`,
   `crates/fireemu-adapter-http/tests/storage_versioning.rs`, `storage_obs_v41.rs`, `storage.rs`). */

#include "femu_storage_requests.h"

#define FEMU_TEST_SUITES_STRICT_STORAGE_3(X) \
  X(test_strict_storage3_glob_validate)      \
  X(test_strict_storage3_glob_double_star)   \
  X(test_strict_storage3_glob_constructs)    \
  X(test_storage_gcs_bucket_get)  \
  X(test_strict_storage3_bucket_versioning)  \
  X(test_strict_storage3_bucket_list_discovery) \
  X(test_strict_storage3_bucket_patch_refusals) \
  X(test_strict_storage3_versioned_overwrite)   \
  X(test_strict_storage3_upload_event_disposition) \
  X(test_strict_storage3_versioned_delete)      \
  X(test_strict_storage3_versioned_copy)        \
  X(test_strict_storage3_versioned_patch)       \
  X(test_storage_gcs_versioned_paging)          \
  X(test_storage_gcs_version_toggle)             \
  X(test_storage_gcs_version_read_delete)        \
  X(test_storage_gcs_numbered_delete)            \
  X(test_strict_storage3_versions_listing)      \
  X(test_strict_storage3_versions_filters)      \
  X(test_strict_storage3_list_filters)          \
  X(test_strict_storage3_gcs_zero_page) \
  X(test_strict_storage3_trailing_delimiter)    \
  X(test_strict_storage3_list_resume)           \
  X(test_strict_storage3_list_glob)             \
  X(test_strict_storage3_public_url)            \
  X(test_strict_storage3_acl_refusals)          \
  X(test_strict_storage3_acl_requests)          \
  X(test_strict_storage3_checksums)             \
  X(test_strict_storage3_token_cap)             \
  X(test_strict_storage3_listing_model)         \
  X(test_strict_storage3_bucket_shape)          \
  X(test_strict_storage3_bucket_lifecycle)      \
  X(test_strict_storage3_copy_content_type) \
  X(test_strict_storage3_copy_parse_error)      \
  X(test_strict_storage3_bucket_names)          \
  X(test_strict_storage3_cors_rules)            \
  X(test_strict_storage3_cors_decisions)        \
  X(test_strict_storage3_cors_route_edges)      \
  X(test_strict_storage3_key_edges)             \
  X(test_strict_storage3_query_occurrences)     \
  X(test_strict_storage3_signed_url_edges)      \
  X(test_strict_storage3_signing_parameters)    \
  X(test_strict_storage3_v4_canonical)          \
  X(test_strict_storage3_delete_framing)        \
  X(test_strict_storage3_bucket_spellings)      \
  X(test_strict_storage3_public_credentials)    \
  X(test_strict_storage3_xml_delete)            \
  X(test_strict_storage3_emulator_trailing)     \
  X(test_strict_storage3_range_generation)      \
  X(test_strict_storage3_md5_alphabet)          \
  X(test_strict_storage3_acl_short_entities)    \
  X(test_strict_storage3_bucket_patch_keeps)    \
  X(test_strict_storage3_list_many)             \
  X(test_strict_storage3_bucket_etag_units)     \
  X(test_strict_storage3_version_key_units)     \
  X(test_strict_storage3_version_cursor_units)  \
  X(test_strict_storage3_bucket_conf_units)     \
  X(test_strict_storage3_fields_units)          \
  X(test_strict_storage3_glob_units)

#include "femu_storage_glob.h"

static bool s3_glob(const char *pattern, const char *name) {
  femu_arena_t arena;
  femu_st_glob_t g;
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_st_glob_compile(femu_slice_from_cstr(pattern), &arena, &g));
  bool got = femu_st_glob_matches(&g, femu_slice_from_cstr(name));
  femu_arena_destroy(&arena);
  return got;
}

static bool s3_refused(const char *pattern, const char *want) {
  char msg[512];
  bool refused = femu_st_glob_refusal(femu_slice_from_cstr(pattern), msg, sizeof(msg));
  if (want == NULL) return !refused && msg[0] == '\0';
  if (!refused || strstr(msg, want) == NULL) fprintf(stderr, "glob refusal of %s: \"%s\"\n", pattern, msg);
  return refused && strstr(msg, want) != NULL;
}

/* Ports `validate_reports_the_recorded_refusals_and_accepts_everything_else` (glob.rs:563). */
static FEMU_TEST_NOINLINE void test_strict_storage3_glob_validate(void) {
  static const char *const k_ok[] = {"gl/*", "", "gl/a\\", "a}", "a,b", "\\[a", "\\{a", "gl/{a,b}", "gl/[a-c]",
                                     "[]]", "[!]]", "[a-]", "[\\]]"};
  for (size_t i = 0U; i < sizeof(k_ok) / sizeof(k_ok[0]); i++) CHECK(s3_refused(k_ok[i], NULL));
  CHECK(s3_refused("gl/[a",
                   "Glob pattern character class has no closing ']' for opening '[' at index 3. Either add a closing "
                   "']' or use '\\[' to match a literal '['."));
  CHECK(s3_refused("gl/{a,b",
                   "Glob pattern brace expansion opening '{' at index 3 has no closing '}'. Use '\\{' to match a "
                   "literal '{'."));
  /* The first unterminated opener is named; a closed pair inside does not hide it. */
  CHECK(s3_refused("{a,{b}", "index 0"));
  CHECK(s3_refused("x{a}{b", "index 4"));
  CHECK(s3_refused("a[b{c", "character class"));
  /* The index counts characters, not bytes. */
  CHECK(s3_refused("\xc3\xa9[", "at index 1."));
  CHECK(s3_refused("[", "at index 0."));
  CHECK(s3_refused("[!", "at index 0."));
  CHECK(s3_refused("[\\", "at index 0."));
  CHECK(s3_refused("[a-\\", "at index 0."));
  /* 1024 bytes pass, 1025 do not; the length counts bytes, and is checked first. */
  char big[1400];
  memset(big, 'a', 1024U);
  big[1024] = '\0';
  CHECK(s3_refused(big, NULL));
  big[1024] = 'a';
  big[1025] = '\0';
  CHECK(s3_refused(big,
                   "Maximum length of the glob pattern is 1024 bytes in UTF-8 encoding, but glob was 1025 bytes long."));
  for (size_t i = 0U; i < 342U; i++) memcpy(big + 3U * i, "\xe3\x81\x82", 3U);
  big[1026] = '\0';
  CHECK(s3_refused(big, "1026 bytes"));
  big[0] = '[';
  memset(big + 1, 'a', 1099U);
  big[1100] = '\0';
  CHECK(s3_refused(big, "Maximum length"));
  /* The reference over a small alphabet (glob.rs `reference_error`): every pattern of up to four characters. */
  static const char k_alpha[] = "a[]{},\\*/!-";
  size_t alpha = sizeof(k_alpha) - 1U, total = 1U, checked = 0U;
  for (size_t len = 0U; len <= 4U; len++, total *= alpha) {
    for (size_t code = 0U; code < total; code++) {
      char pat[8];
      size_t c = code;
      for (size_t k = 0U; k < len; k++, c /= alpha) pat[k] = k_alpha[c % alpha];
      pat[len] = '\0';
      /* `reference_error`: escapes skip one, classes may start with `]`, braces by depth. */
      bool bad = false;
      size_t depth = 0U;
      for (size_t at = 0U; at < len && !bad; at++) {
        if (pat[at] == '\\') {
          at++;
        } else if (pat[at] == '[') {
          size_t j = at + 1U;
          if (j < len && (pat[j] == '!' || pat[j] == '^')) j++;
          if (j >= len) {
            bad = true;
            break;
          }
          j += pat[j] == '\\' ? 2U : 1U;
          bool closed = false;
          while (j < len) {
            if (pat[j] == ']') {
              closed = true;
              break;
            }
            j += pat[j] == '\\' ? 2U : 1U;
          }
          if (!closed) bad = true;
          at = j;
        } else if (pat[at] == '{') {
          depth++;
        } else if (pat[at] == '}') {
          if (depth > 0U) depth--;
        }
      }
      if (depth > 0U) bad = true;
      char msg[512];
      bool refused = femu_st_glob_refusal(femu_slice_from_cstr(pat), msg, sizeof(msg));
      if (refused != bad) fprintf(stderr, "glob validate disagrees on \"%s\"\n", pat);
      CHECK(refused == bad);
      checked++;
    }
  }
  CHECK(checked > 15000U);
}

/* Ports `double_star_slash_matches_no_directory_one_or_many` (glob.rs:540) and
 * `double_star_slash_inserts_zero_or_more_directories` (glob.rs:595). */
static FEMU_TEST_NOINLINE void test_strict_storage3_glob_double_star(void) {
  static const struct {
    const char *name;
    bool want;
  } k_rows[] = {{"gl/c.txt", true},      {"gl/sub/c.txt", true}, {"gl/a/b/c.txt", true},
                {"gl/sub/d.txt", false}, {"gl/c.txtx", false},  {"glc.txt", false}};
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    CHECK(s3_glob("gl/**/c.txt", k_rows[i].name) == k_rows[i].want);
  }
  char chain[64] = "gl/";
  for (int i = 0; i < 8; i++) strcat(chain, "**/");
  strcat(chain, "c.txt");
  CHECK(s3_glob(chain, "gl/sub/c.txt") && s3_glob(chain, "gl/c.txt") && !s3_glob(chain, "gl/sub/d.txt"));
  /* Not followed by a slash, `**` keeps its meaning; an escaped slash after it counts as a slash. */
  CHECK(s3_glob("a**", "a/b/c"));
  CHECK(s3_glob("**\\/x", "x"));
  CHECK(s3_glob("{**/x,y}", "x"));
  CHECK(s3_glob("{**/x,y}", "y") && s3_glob("{**/x,y}", "a/b/x") && !s3_glob("{**/x,y}", "a/y"));
  /* Zero to three directories inserted between `p/` and `t`. */
  static const char *const k_dirs[] = {"a", "bc", "abc"};
  for (size_t n = 0U; n < 4U; n++) {
    char name[64] = "p/", longer[80], other[64];
    for (size_t d = 0U; d < n; d++) {
      strcat(name, k_dirs[d % 3U]);
      strcat(name, "/");
    }
    strcat(name, "t");
    snprintf(longer, sizeof(longer), "%sdef", name);
    snprintf(other, sizeof(other), "q/%s", name + 2);
    CHECK(s3_glob("p/**/t", name));
    CHECK(!s3_glob("p/**/t", longer));
    CHECK(!s3_glob("p/**/t", other));
  }
}

/* The constructs the module documents (glob.rs 1-15, `reused_matcher_keeps_its_buffers_after_every_exit` 502 and
 * `thread_generation_wrap_clears_old_marks` 671), each with a near miss. */
static FEMU_TEST_NOINLINE void test_strict_storage3_glob_constructs(void) {
  static const struct {
    const char *pattern, *name;
    bool want;
  } k_rows[] = {
      {"*", "a.txt", true},           {"*", "dir/a.txt", false},       {"*", "", true},
      {"**", "dir/a/b", true},        {"**", "", true},                {"a*", "ab.txt", true},
      {"a*", "b.txt", false},         {"dir/*", "dir/c.txt", true},    {"dir/*", "dir/sub/e.txt", false},
      {"dir/**", "dir/sub/e.txt", true}, {"dir/**", "dir2/f.txt", false}, {"*.txt", "a.txt", true},
      {"*.txt", "a.txtx", false},     {"*.txt", "d/a.txt", false},     {"?", "a", true},
      {"?", "/", false},              {"?", "ab", false},              {"?", "", false},
      {"[a-c]", "b", true},           {"[a-c]", "d", false},           {"[a-c]", "/", false},
      {"[!a-c]", "d", true},          {"[^a-c]", "a", false},          {"[!a]", "/", false},
      {"[]]", "]", true},             {"[]a]", "a", true},             {"[a-]", "-", true},
      {"[\\]]", "]", true},           {"[a\\-c]", "-", true},          {"[a\\-c]", "b", false},
      {"[\\]-a]", "^", true},         {"{a,b}", "a", true},            {"{a,b}", "b", true},
      {"{a,b}", "c", false},          {"{a,b}", "a,b", false},         {"x{a,b,c}y", "xcy", true},
      {"{a,{b,c}}d", "cd", true},     {"{a,{b,c}}d", "ad", true},      {"{a,{b,c}}d", "d", false},
      {"{}", "", true},               {"{,a}", "", true},              {"{,a}", "a", true},
      {"a}", "a}", true},             {"a,b", "a,b", true},            {"{a", "{a", true},
      {"{a,b", "{a,b", true},         {"x{a}{b", "xa{b", true},        {"\\*", "*", true},
      {"\\*", "a", false},            {"a\\", "a\\", true},            {"[a", "[a", true},
      {"\xf0\x9f\x8c\xb8", "\xf0\x9f\x8c\xb8", true}, {"?", "\xf0\x9f\x8c\xb8", true}, {"??", "\xc3\xa9", false},
      {"[\xc3\xa0-\xc3\xbf]", "\xc3\xa9", true},      {"a?c", "a\xff" "c", true},         {"{hello,**/\xf0\x9f\x8c\xb8,[!a-z]*}?", "hello!", true},
      {"{hello,**/\xf0\x9f\x8c\xb8,[!a-z]*}?", "a/\xf0\x9f\x8c\xb8x", true},
      {"{hello,**/\xf0\x9f\x8c\xb8,[!a-z]*}?", "no", false},
      {"{hello,**/\xf0\x9f\x8c\xb8,[!a-z]*}?", "hello/a", false},
      {"{hello,**/\xf0\x9f\x8c\xb8,[!a-z]*}?", "", false},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    bool got = s3_glob(k_rows[i].pattern, k_rows[i].name);
    if (got != k_rows[i].want) fprintf(stderr, "glob %s vs %s: got %d\n", k_rows[i].pattern, k_rows[i].name, got);
    CHECK(got == k_rows[i].want);
  }
  /* One compiled glob reused for many names, and across a wrap of its generation counter. */
  femu_arena_t arena;
  femu_st_glob_t g;
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_st_glob_compile(femu_slice_from_cstr("{hello,**/\xf0\x9f\x8c\xb8,[!a-z]*}?"), &arena, &g));
  for (int round = 0; round < 3; round++) {
    CHECK(femu_st_glob_matches(&g, femu_slice_from_cstr("hello!")));
    CHECK(!femu_st_glob_matches(&g, femu_slice_from_cstr("no")));
  }
  g.generation = UINT32_MAX - 1U;
  CHECK(femu_st_glob_matches(&g, femu_slice_from_cstr("hello!")));
  CHECK(!femu_st_glob_matches(&g, femu_slice_from_cstr("hello/a")));
  CHECK(femu_st_glob_matches(&g, femu_slice_from_cstr("A!")));
  femu_arena_destroy(&arena);
}

/* --- Versioning and the bucket resource (storage_versioning.rs, storage_obs_v41.rs) --- */

#define S3_BUCKET "demo-app.appspot.com"
#define S3_B "/storage/v1/b/" S3_BUCKET

typedef struct {
  uint8_t kind; /* 0 finalized, 1 deleted, 2 metadata, 3 archived */
  uint64_t generation;
  bool has_deleted;
  bool has_disposition;
  bool empty_disposition;
  bool has_md5;
  bool single_component;
  char md5[25];
} s3_event_t;

static s3_event_t g_s3_events[64];
static size_t g_s3_event_count;

static uint64_t s3_generation_in(femu_slice_t json) {
  static const char k_key[] = "\"generation\":\"";
  for (size_t i = 0U; i + sizeof(k_key) - 1U <= json.len; i++) {
    if (memcmp(json.ptr + i, k_key, sizeof(k_key) - 1U) != 0) continue;
    uint64_t g = 0ULL;
    for (size_t j = i + sizeof(k_key) - 1U; j < json.len && json.ptr[j] >= '0' && json.ptr[j] <= '9'; j++) {
      g = g * 10ULL + (uint64_t)(json.ptr[j] - '0');
    }
    return g;
  }
  return 0ULL;
}

static uint8_t g_s3_reject_event = UINT8_MAX;
static femu_arena_t *g_s3_bound_after_finalize;
static size_t g_s3_abort_count;
static size_t g_s3_commit_count;

static void s3_commit_events(void *ctx) {
  (void)ctx;
  g_s3_commit_count++;
}

static void s3_abort_events(void *ctx) {
  (void)ctx;
  g_s3_event_count = 0U;
  g_s3_abort_count++;
}

static bool s3_on_event(void *ctx, uint8_t kind, femu_slice_t bucket, femu_slice_t name, femu_slice_t json,
                        femu_i128_t created, bool has_deleted, femu_i128_t deleted, femu_i128_t admitted, bool gcs_upload) {
  (void)ctx;
  (void)bucket;
  (void)name;
  (void)created;
  (void)deleted;
  (void)admitted;
  (void)gcs_upload;
  if (kind == g_s3_reject_event) return false;
  if (kind == 0U && g_s3_bound_after_finalize != NULL) {
    g_s3_bound_after_finalize->max_total_bytes = g_s3_bound_after_finalize->total_used;
  }
  if (g_s3_event_count < 64U) {
    s3_event_t *event = &g_s3_events[g_s3_event_count++];
    *event = (s3_event_t){
        kind, s3_generation_in(json), has_deleted,
        memmem(json.ptr, json.len, "\"contentDisposition\":", 21U) != NULL,
        memmem(json.ptr, json.len, "\"contentDisposition\":\"\"", 23U) != NULL,
        memmem(json.ptr, json.len, "\"md5Hash\":", sizeof("\"md5Hash\":") - 1U) != NULL,
        memmem(json.ptr, json.len, "\"componentCount\":1,", sizeof("\"componentCount\":1,") - 1U) != NULL,
        {0},
    };
    const char key[] = "\"md5Hash\":\"";
    const uint8_t *field = memmem(json.ptr, json.len, key, sizeof(key) - 1U);
    const size_t size = sizeof(event->md5) - 1U;
    if (field != NULL && (size_t)((json.ptr + json.len) - field) >= sizeof(key) + size &&
        field[sizeof(key) - 1U + size] == '"') {
      memcpy(event->md5, field + sizeof(key) - 1U, size);
    }
  }
  return true;
}

/* The events announced since the last call, as `kind:generation` pairs joined with spaces. */
static const char *s3_drain(void) {
  static char out[1024];
  size_t at = 0U;
  static const char *const k_names[] = {"finalized", "deleted", "metadata", "archived"};
  out[0] = '\0';
  for (size_t i = 0U; i < g_s3_event_count && at < sizeof(out); i++) {
    at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%s:%" PRIu64, i > 0U ? " " : "",
                           g_s3_events[i].kind < 4U ? k_names[g_s3_events[i].kind] : "?", g_s3_events[i].generation);
  }
  g_s3_event_count = 0U;
  return out;
}

static bool s3_events_are(const char *want) {
  const char *got = s3_drain();
  if (strcmp(got, want) != 0) fprintf(stderr, "events: \"%s\", want \"%s\"\n", got, want);
  return strcmp(got, want) == 0;
}

static void s3_open_profile(s2_env_t *s, bool strict) {
  s2_open(s, false, SS_ALLOW_ALL);
  if (!strict) {
    femu_profile_set(&s->e.svc.profile, FEMU_PROFILE_EMULATOR);
    femu_profile_set_production_exact(&s->e.svc.profile, false);
  }
  s->e.svc.on_st_stage_event = s3_on_event;
  g_s3_event_count = 0U;
}

static void s3_open(s2_env_t *s) { s3_open_profile(s, true); }

/* `method target` as the owner with a JSON body (`call` in the reference tests). */
static uint16_t s3_call(s2_env_t *s, const char *method, const char *target, const char *body) {
  static const s2_hdr_t k_json[] = {{"Content-Type", "application/json"}};
  return s2_send_body(s, S2_START, method, target, k_json, 1U, body, strlen(body));
}

/* The last answer's body as JSON (NULL when it is not). */
static const femu_json_val_t *s3_body(s2_env_t *s) {
  femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(&s->e.arena, sizeof(*root));
  femu_slice_t copy = femu_svc_arena_dup(&s->e.arena, g_s2.body);
  if (root == NULL || copy.ptr == NULL || femu_json_parse(copy, &s->e.arena, root) != FEMU_JSON_OK) return NULL;
  return root;
}

/* The value at `path` (members split by `.`, array indexes as numbers) of `v`, or NULL. */
static const femu_json_val_t *s3_at(const femu_json_val_t *v, const char *path) {
  char part[64];
  while (v != NULL && *path != '\0') {
    size_t n = strcspn(path, ".");
    snprintf(part, sizeof(part), "%.*s", (int)n, path);
    path += n + (path[n] == '.' ? 1U : 0U);
    if (v->kind == FEMU_JSON_ARRAY) {
      size_t i = (size_t)strtoul(part, NULL, 10);
      v = i < v->u.array_val.count ? &v->u.array_val.items[i] : NULL;
    } else if (v->kind == FEMU_JSON_OBJECT) {
      v = femu_json_object_get(v, femu_slice_from_cstr(part));
    } else {
      v = NULL;
    }
  }
  return v;
}

static bool s3_str_is(s2_env_t *s, const char *path, const char *want) {
  const femu_json_val_t *v = s3_at(s3_body(s), path);
  bool ok = v != NULL && v->kind == FEMU_JSON_STRING && femu_slice_eq(v->u.str_val, femu_slice_from_cstr(want));
  if (!ok) fprintf(stderr, "%s is not \"%s\" in %.*s\n", path, want, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  return ok;
}

static bool s3_has(s2_env_t *s, const char *path) { return s3_at(s3_body(s), path) != NULL; }

/* Whether the last body equals the JSON `want`, as values. */
static bool s3_body_eq(s2_env_t *s, const char *want) {
  femu_json_val_t w;
  femu_slice_t copy = femu_svc_arena_dup(&s->e.arena, femu_slice_from_cstr(want));
  const femu_json_val_t *got = s3_body(s);
  bool eq = got != NULL && femu_json_parse(copy, &s->e.arena, &w) == FEMU_JSON_OK && femu_json_value_eq(got, &w);
  if (!eq) fprintf(stderr, "body: %.*s\nwant: %s\n", (int)g_s2.body.len, (const char *)g_s2.body.ptr, want);
  return eq;
}

/* The `generation` of `v` (a resource), 0 when absent. */
static uint64_t s3_gen_of(const femu_json_val_t *v) {
  const femu_json_val_t *g = s3_at(v, "generation");
  uint64_t out = 0ULL;
  if (g != NULL && g->kind == FEMU_JSON_STRING) (void)femu_svc_parse_u64_strict(g->u.str_val, &out);
  return out;
}

static uint64_t s3_upload_to(s2_env_t *s, const char *bucket, const char *name, const char *data) {
  char target[256];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/%s/o?uploadType=media&name=%s", bucket, name);
  CHECK(s3_call(s, "POST", target, data) == 200U);
  return s3_gen_of(s3_body(s));
}

static uint64_t s3_upload(s2_env_t *s, const char *name, const char *data) {
  return s3_upload_to(s, S3_BUCKET, name, data);
}

static void s3_set_versioning(s2_env_t *s, bool enabled) {
  CHECK(s3_call(s, "PATCH", S3_B,
                enabled ? "{\"versioning\":{\"enabled\":true}}" : "{\"versioning\":{\"enabled\":false}}") == 200U);
}

static uint16_t s3_object(s2_env_t *s, const char *method, const char *name, const char *query, const char *body) {
  char target[256];
  snprintf(target, sizeof(target), S3_B "/o/%s%s%s", name, query[0] != '\0' ? "?" : "", query);
  return s3_call(s, method, target, body);
}

static bool s3_media_is(s2_env_t *s, const char *name, const char *query, const char *want) {
  char q[128];
  snprintf(q, sizeof(q), "alt=media%s%s", query[0] != '\0' ? "&" : "", query);
  return s3_object(s, "GET", name, q, "") == 200U && femu_slice_eq(g_s2.body, femu_slice_from_cstr(want));
}

static const char *s3_gq(char *out, size_t cap, uint64_t generation) {
  snprintf(out, cap, "generation=%" PRIu64, generation);
  return out;
}

/* Ports `the_bucket_resource_reads_and_writes_versioning_only` (storage_versioning.rs:143) and
 * `the_fields_projection_selects_nested_fields` (737), strict. */
static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_versioning(void) {
  s2_env_t s;
  s3_open(&s);
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U);
  CHECK(s3_str_is(&s, "kind", "storage#bucket") && s3_str_is(&s, "name", S3_BUCKET));
  CHECK(!s3_has(&s, "versioning"));
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U && s3_body_eq(&s, "{}"));
  CHECK(s3_call(&s, "GET", "/b", "") == 200U);
  CHECK(s3_str_is(&s, "items.0.name", S3_BUCKET) && !s3_has(&s, "items.0.versioning"));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":true}}") == 200U);
  CHECK(s3_str_is(&s, "kind", "storage#bucket"));
  const femu_json_val_t *on = s3_at(s3_body(&s), "versioning.enabled");
  CHECK(on != NULL && on->kind == FEMU_JSON_BOOL && on->u.bool_val);
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"versioning\":{\"enabled\":true}}"));
  CHECK(s3_call(&s, "GET", "/b", "") == 200U);
  const femu_json_val_t *listed_on = s3_at(s3_body(&s), "items.0.versioning.enabled");
  CHECK(listed_on != NULL && listed_on->kind == FEMU_JSON_BOOL && listed_on->u.bool_val);
  /* Once disabled, the PATCH answer and every later read say so. */
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":false}}") == 200U);
  const femu_json_val_t *off = s3_at(s3_body(&s), "versioning.enabled");
  CHECK(off != NULL && off->kind == FEMU_JSON_BOOL && !off->u.bool_val);
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"versioning\":{\"enabled\":false}}"));
  /* Listed metadata belongs to each bucket, including a declared bucket with no objects. */
  ss_seed(&s.e, "live-bucket", "a.txt");
  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "empty-bucket");
  CHECK(s3_call(&s, "PATCH", "/storage/v1/b/empty-bucket", "{\"versioning\":{\"enabled\":true}}") == 200U);
  CHECK(s3_call(&s, "GET", "/b", "") == 200U);
  CHECK(s3_str_is(&s, "items.0.name", S3_BUCKET));
  const femu_json_val_t *listed_off = s3_at(s3_body(&s), "items.0.versioning.enabled");
  CHECK(listed_off != NULL && listed_off->kind == FEMU_JSON_BOOL && !listed_off->u.bool_val);
  CHECK(s3_str_is(&s, "items.1.name", "live-bucket") && !s3_has(&s, "items.1.versioning"));
  CHECK(s3_str_is(&s, "items.2.name", "empty-bucket"));
  const femu_json_val_t *listed_empty = s3_at(s3_body(&s), "items.2.versioning.enabled");
  CHECK(listed_empty != NULL && listed_empty->kind == FEMU_JSON_BOOL && listed_empty->u.bool_val);
  /* `fields` selects nested members. */
  s3_set_versioning(&s, true);
  static const struct {
    const char *fields, *want;
  } k_fields[] = {
      {"versioning%2Fenabled", "{\"versioning\":{\"enabled\":true}}"},
      {"versioning(enabled)", "{\"versioning\":{\"enabled\":true}}"},
      {"name,versioning(enabled)", "{\"name\":\"" S3_BUCKET "\",\"versioning\":{\"enabled\":true}}"},
      {"versioning(enabled,nothing),name", "{\"name\":\"" S3_BUCKET "\",\"versioning\":{\"enabled\":true}}"},
      {"name,versioning(nothing,enabled)", "{\"name\":\"" S3_BUCKET "\",\"versioning\":{\"enabled\":true}}"},
      {"versioning/nothing", "{\"versioning\":{}}"},
      {"nothing", "{}"},
      {"versioning,versioning/nothing", "{\"versioning\":{\"enabled\":true}}"},
      {"versioning/nothing,versioning", "{\"versioning\":{\"enabled\":true}}"},
      {"iamConfiguration/uniformBucketLevelAccess/enabled",
       "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":false}}}"},
      {"versioning/*", "{\"versioning\":{\"enabled\":true}}"},
      {"%20name%20,%20kind%20", "{\"name\":\"" S3_BUCKET "\",\"kind\":\"storage#bucket\"}"},
  };
  for (size_t i = 0U; i < sizeof(k_fields) / sizeof(k_fields[0]); i++) {
    char target[256];
    snprintf(target, sizeof(target), S3_B "?fields=%s", k_fields[i].fields);
    CHECK(s3_call(&s, "GET", target, "") == 200U);
    CHECK(s3_body_eq(&s, k_fields[i].want));
  }
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"publicAccessPrevention\":\"Enforced\"}}") == 400U);
  CHECK(s3_call(&s, "PATCH", S3_B "?fields=bad()", "{\"iamConfiguration\":{\"publicAccessPrevention\":\"enforced\"}}") == 400U);
  CHECK(s3_call(&s, "GET", S3_B "?fields=name&fields=", "") == 200U);
  CHECK(s3_str_is(&s, "iamConfiguration.publicAccessPrevention", "inherited"));
  s2_hdr_t invalid[] = {{"Authorization", "Bearer invalid"}};
  CHECK(s2_send(&s, "PATCH", S3_B "?fields=bad()", invalid, 1U) == 401U);
  CHECK(s3_call(&s, "PUT", S3_B "?fields=bad()", "{}") == 501U);
  static const char *const controls[] = {"%00", "%01", "%0B", "%0C", "%7F", "%20"};
  for (size_t i = 0; i < sizeof(controls) / sizeof(controls[0]); i++) {
    char target[128];
    snprintf(target, sizeof(target), S3_B "?fields=%s", controls[i]);
    CHECK(s3_call(&s, "GET", target, "") == 400U);
  }
  /* W19-02 pairwise matrix (method, value, response mask). */
  static const struct {
    const char *method, *value;
    bool nested;
  } cases[] = {
      {"POST", "enforced", false}, {"PATCH", "inherited", true}, {"PUT", "bad", false},
      {"PUT", "inherited", false}, {"POST", "inherited", true}, {"POST", "bad", true},
      {"PATCH", "bad", false}, {"PATCH", "enforced", true}, {"PUT", "enforced", true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char path[160], target[256], body[256];
    bool create = strcmp(cases[i].method, "POST") == 0;
    bool bad = strcmp(cases[i].value, "bad") == 0;
    snprintf(path, sizeof(path), "/storage/v1/b/pap-%zu", i);
    snprintf(body, sizeof(body), "{\"name\":\"pap-%zu\",\"iamConfiguration\":{\"publicAccessPrevention\":\"%s\"}}", i, cases[i].value);
    if (!create) {
      char initial[160];
      snprintf(initial, sizeof(initial), "{\"name\":\"pap-%zu\",\"iamConfiguration\":{\"publicAccessPrevention\":\"enforced\"}}", i);
      CHECK(s3_call(&s, "POST", "/storage/v1/b", initial) == 200U);
    }
    snprintf(target, sizeof(target), "%s%s", create ? "/storage/v1/b" : path,
             cases[i].nested ? "?fields=iamConfiguration(publicAccessPrevention)" : "");
    if (strcmp(cases[i].method, "PUT") == 0) {
      CHECK(s3_call(&s, "PUT", target, body) == 501U);
      CHECK(s3_call(&s, "GET", path, "") == 200U && s3_str_is(&s, "iamConfiguration.publicAccessPrevention", "enforced"));
      continue;
    }
    CHECK(s3_call(&s, cases[i].method, target, body) == (bad ? 400U : 200U));
    if (!bad) {
      CHECK(s3_str_is(&s, "iamConfiguration.publicAccessPrevention", cases[i].value));
      CHECK(s3_has(&s, "name") != cases[i].nested);
    }
    CHECK(s3_call(&s, "GET", path, "") == (bad && create ? 404U : 200U));
    if (!bad || !create) CHECK(s3_str_is(&s, "iamConfiguration.publicAccessPrevention", bad ? "enforced" : cases[i].value));
  }
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"publicAccessPrevention\":true}}") == 400U);
  CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=abc&fields=name", "abc") == 200U);
  CHECK(s3_body_eq(&s, "{\"name\":\"abc\"}"));
  CHECK(s3_call(&s, "PATCH", S3_B "/o/abc?fields=metadata/foo", "{\"metadata\":{\"foo\":\"a\",\"bar\":\"b\"}}") == 200U);
  CHECK(s3_body_eq(&s, "{\"metadata\":{\"foo\":\"a\"}}"));
  CHECK(s3_call(&s, "GET", S3_B "/o/abc", "") == 200U);
  char expected[64];
  CHECK(s2_header("etag") != NULL);
  snprintf(expected, sizeof(expected), "%s", s2_header("etag"));
  CHECK(s3_str_is(&s, "etag", expected));
  static const char *const masks[] = {S3_B "/o/abc?fields=etag", S3_B "/o/abc?fields=name,etag", S3_B "/o?fields=items(name,etag)"};
  for (size_t i = 0; i < 3; i++) {
    CHECK(s3_call(&s, "GET", masks[i], "") == 200U);
    const femu_json_val_t *tag = s3_at(s3_body(&s), i == 2 ? "items.0.etag" : "etag");
    CHECK(tag && tag->kind == FEMU_JSON_STRING && femu_slice_eq(tag->u.str_val, femu_slice_from_cstr(expected)));
    if (i != 2) CHECK(s2_header_is("etag", expected));
    char quoted[68];
    snprintf(quoted, sizeof(quoted), "\"%.*s\"", (int)tag->u.str_val.len, (const char *)tag->u.str_val.ptr);
    const s2_hdr_t match[] = {{"If-Match", quoted}};
    CHECK(s2_send(&s, "GET", S3_B "/o/abc", match, 1U) == 200U);
  }
  CHECK(s3_call(&s, "GET", S3_B "/o/abc?fields=missing", "") == 200U && s3_body_eq(&s, "{}"));
  CHECK(s3_call(&s, "GET", S3_B "/o/abc?fields=*&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&x&fields=name", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"name\":\"abc\"}"));
  CHECK(s3_call(&s, "GET", S3_B "/o/abc?fields=*", "") == 200U && s3_has(&s, "generation") && s3_has(&s, "name"));
  CHECK(s3_call(&s, "GET", S3_B "/o/abc?alt=media&fields=name", "") == 200U && s2_body_is("abc"));
  (void)s3_upload(&s, "xyz", "xyz");
  CHECK(s3_call(&s, "GET", S3_B "/o?maxResults=1&fields=items(name),nextPageToken", "") == 200U);
  CHECK(s3_has(&s, "nextPageToken") && s3_has(&s, "items.0.name") && !s3_has(&s, "items.0.size") && !s3_has(&s, "kind"));
  CHECK(s3_call(&s, "GET", S3_B "/o?fields=items(name,size,metadata/foo)", "") == 200U);
  CHECK(s3_str_is(&s, "items.0.metadata.foo", "a") && !s3_has(&s, "items.0.metadata.bar"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b", "") == 200U);
  CHECK(s3_str_is(&s, "items.2.name", "pap-0") && s3_str_is(&s, "items.2.iamConfiguration.publicAccessPrevention", "enforced"));
  CHECK(s3_call(&s, "GET", S3_B "/o?maxResults=0&fields=kind", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"kind\":\"storage#objects\"}"));
  char wide[2048] = S3_B "/o?fields=items(name";
  size_t used = strlen(wide);
  for (unsigned j = 0; j <= 70; j++) used += (size_t)snprintf(wide + used, sizeof(wide) - used, ",metadata/k%u", j);
  strcpy(wide + used, ")");
  CHECK(s3_call(&s, "GET", wide, "") == 200U && s3_has(&s, "items.0.name"));
  for (unsigned n = 64; n <= 65; n++) {
    char mixed[256] = S3_B "?fields=a/b(x,";
    for (unsigned j = 2; j < n; j++) strcat(mixed, "a/");
    strcat(mixed, "b)");
    CHECK(s3_call(&s, "GET", mixed, "") == (n == 64 ? 200U : 400U));
  }
  for (size_t n = 1; n <= 80; n++) {
    char target[512] = S3_B "?fields=";
    size_t pos = strlen(target);
    for (size_t j = 0; j < n; j++) { target[pos++] = 'x'; target[pos++] = '('; }
    target[pos++] = '*';
    memset(target + pos, ')', n);
    target[pos + n] = 0;
    CHECK(s3_call(&s, "GET", target, "") == (n <= 64 ? 200U : 400U));
    target[pos + n - 1] = 0;
    CHECK(s3_call(&s, "GET", target, "") == 400U);
  }
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning/", "") == 400U);
  CHECK(s3_call(&s, "GET", S3_B "?fields=name,,kind", "") == 400U);
  s2_close(&s);
  s3_open_profile(&s, false);
  CHECK(s3_call(&s, "GET", "/b/sample/missing?fields=bad()", "") == 404U);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"publicAccessPrevention\":\"enforced\",\"uniformBucketLevelAccess\":{\"enabled\":true}}}") == 400U);
  const char *typo = "{\"iamConfiguration\":{\"publicAccessPrevention\":\"enforced\",\"uniformBucketLevelAcces\":{\"enabled\":true}}}";
  CHECK(s3_call(&s, "PATCH", S3_B, typo) == 400U);
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_STRICT);
  CHECK(s3_call(&s, "PATCH", S3_B, typo) == 400U);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":true},\"extra\":1}}") == 400U);
  CHECK(s3_call(&s, "GET", S3_B "?fields=iamConfiguration(publicAccessPrevention,uniformBucketLevelAccess)", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"iamConfiguration\":{\"publicAccessPrevention\":\"inherited\",\"uniformBucketLevelAccess\":{\"enabled\":false}}}"));
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"publicAccessPrevention\":\"enforced\"}}") == 200U);
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_STRICT);
  CHECK(s3_call(&s, "GET", S3_B "?fields=iamConfiguration(publicAccessPrevention,uniformBucketLevelAccess)", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"iamConfiguration\":{\"publicAccessPrevention\":\"enforced\",\"uniformBucketLevelAccess\":{\"enabled\":false}}}"));
  s2_close(&s);
}

/* Ports `a_bucket_patch_refuses_anything_but_versioning_enabled` (storage_versioning.rs:199), strict (where
 * `labels` is accepted), and `a_bucket_that_does_not_exist_is_not_found_and_patching_it_stores_nothing` (688). */
static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_patch_refusals(void) {
  s2_env_t s;
  s3_open(&s);
  static const char *const k_bad[] = {"[]",
                                      "{\"versioning\": true}",
                                      "{\"versioning\": {\"enabled\": \"yes\"}}",
                                      "{\"versioning\": {\"enabled\": true, \"extra\": 1}}",
                                      "{\"versioning\": {\"enabled\": true}, \"location\": \"EU\"}",
                                      "not json",
                                      "{\"versioning\": {}}",
                                      "{\"versioning\": null}"};
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    CHECK(s3_call(&s, "PATCH", S3_B, k_bad[i]) == 400U);
    CHECK(s3_call(&s, "GET", S3_B, "") == 200U && !s3_has(&s, "versioning"));
    CHECK(s3_str_is(&s, "metageneration", "1"));
  }
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"location\":\"EU\"}") == 400U);
  CHECK(s3_str_is(&s, "error.message", "unsupported bucket field: location"));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":1}}") == 400U);
  CHECK(s3_str_is(&s, "error.message", "versioning must be an object with a boolean enabled"));
  CHECK(s3_str_is(&s, "error.errors.0.reason", "invalid"));
  /* An empty body changes nothing and succeeds. */
  CHECK(s3_call(&s, "PATCH", S3_B, "{}") == 200U && !s3_has(&s, "versioning"));
  CHECK(s3_call(&s, "PATCH", S3_B, "") == 200U && !s3_has(&s, "versioning"));

  /* A bucket nobody created is a 404 and a PATCH of it stores nothing. */
  CHECK(s3_call(&s, "GET", "/storage/v1/b/ghost-bucket", "") == 404U);
  CHECK(s3_call(&s, "PATCH", "/storage/v1/b/ghost-bucket", "{\"versioning\":{\"enabled\":true}}") == 404U);
  const femu_json_val_t *code = s3_at(s3_body(&s), "error.code");
  CHECK(code != NULL && code->kind == FEMU_JSON_INT64 && code->u.int64_val == 404);
  CHECK(s3_str_is(&s, "error.errors.0.reason", "notFound"));
  CHECK(s3_str_is(&s, "error.message", "The specified bucket does not exist."));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/ghost-bucket", "") == 404U);
  /* The project's default buckets exist from the start; a bucket holding an object, or configured earlier, too. */
  CHECK(s3_call(&s, "GET", "/storage/v1/b/demo-app.firebasestorage.app", "") == 200U);
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U);
  (void)s3_upload_to(&s, "other-bucket", "a.txt", "x");
  CHECK(s3_call(&s, "GET", "/storage/v1/b/other-bucket", "") == 200U);
  CHECK(s3_call(&s, "PATCH", "/storage/v1/b/other-bucket", "{\"versioning\":{\"enabled\":true}}") == 200U);
  /* Configured, the bucket outlives its last object. */
  /* w13_01_gcs_generation_0 */
  const char *zero = "/storage/v1/b/other-bucket/o/a.txt?generation=0";
  CHECK(s3_call(&s, "GET", zero, "") == 200U);
  CHECK(s3_call(&s, "PATCH", zero, "{\"contentType\":\"text/plain\"}") == 200U);
  CHECK(s3_call(&s, "DELETE", zero, "") == 204U);
  CHECK(s3_call(&s, "GET", zero, "") == 404U);
  CHECK(s3_call(&s, "GET", "/storage/v1/b/other-bucket", "") == 200U);
  /* Another bucket's configuration is its own. */
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U && s3_body_eq(&s, "{}"));
  s2_close(&s);
}

/* Ports `an_overwrite_in_a_versioned_bucket_archives_and_the_old_generation_is_readable_by_number`
 * (storage_versioning.rs:236) and `an_overwrite_in_an_unversioned_bucket_keeps_nothing_and_announces_no_archive`
 * (294). */
static FEMU_TEST_NOINLINE void test_strict_storage3_versioned_overwrite(void) {
  /* Only downloads still need a selector to distinguish inline reads. */
  for (uint32_t method = 1U; method <= 5U; method++) {
    for (unsigned selected = 0; selected < 2; selected++) {
      uint32_t kind = selected ? 1U : 2U;
      CHECK(femu_storage_handler_kind(method, 3U, false, selected) == 1U);
      CHECK(femu_storage_handler_kind(method, 3U, true, selected) == 1U);
      CHECK(femu_storage_handler_kind(method, 4U, true, selected) == (method >= 4U ? 3U : method == 3U ? 1U : 0U));
      CHECK(femu_storage_handler_kind(method, 4U, false, selected) == 0U);
      CHECK(femu_storage_handler_kind(method, 2U, true, selected) == (method >= 4U ? 3U : 0U));
      CHECK(femu_storage_handler_kind(method, 5U, false, selected) == (method <= 3U ? kind : 0U));
      CHECK(femu_storage_handler_kind(method, 2U, false, selected) == (method <= 2U ? 2U : method == 3U ? 1U : 3U));
    }
  }
  static const char *const uploads[] = {
      "/upload" S3_B "/o?uploadType=media&name=x", "/upload" S3_B "/o?uploadType=multipart&name=x",
      "/v0/b/" S3_BUCKET "/o?name=x"};
  static const char multipart[] = "--part\r\nContent-Type: application/json\r\n\r\n{\"name\":\"x\"}\r\n"
                                  "--part\r\nContent-Type: text/plain\r\n\r\nafter\r\n--part--\r\n";
  static const s2_hdr_t type[] = {{"Content-Type", "multipart/related; boundary=part"}};
  for (unsigned i = 0; i < 3; i++) {
    s2_env_t env;
    s3_open(&env);
    if (i == 0U) {
      femu_http1_req_t shared = {0};
      shared.method = femu_slice_from_cstr("POST");
      shared.path_raw = femu_slice_from_cstr("/upload" S3_B "/o");
      shared.query_raw = femu_slice_from_cstr("uploadType=media&name=x&fields=name");
      env.e.svc.profile.storage_spill_object_bytes = 0U;
      CHECK(femu_storage_request_needs_storage_handler(&env.e.svc, &shared, &env.e.arena));
      shared.method = femu_slice_from_cstr("GET");
      CHECK(!femu_storage_request_needs_storage_handler(&env.e.svc, &shared, &env.e.arena));
      shared.path_raw = femu_slice_from_cstr("/download" S3_B "/o/x");
      shared.method = femu_slice_from_cstr("POST");
      CHECK(!femu_storage_request_needs_storage_handler(&env.e.svc, &shared, &env.e.arena));
    }
    s3_set_versioning(&env, true);
    uint64_t old = s3_upload(&env, "x", "before");
    if (i == 0U) {
      femu_http1_req_t req = {0};
      req.method = femu_slice_from_cstr("GET");
      req.path_raw = femu_slice_from_cstr("/download" S3_B "/o/x");
      for (unsigned j = 0; j < 3; j++) {
        req.query_raw = femu_slice_from_cstr(j == 1 ? "fields=name" : "fields=bad()");
        req.header_count = j == 0 ? 0U : 1U;
        req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
        CHECK(femu_storage_request_needs_storage_handler(&env.e.svc, &req, &env.e.arena));
        const char *reason = NULL;
        CHECK(femu_test_storage_serve(&env.e.svc, &req, femu_slice_from_cstr("demo-app"), femu_i128_from_sec_nanos(S2_START, 0U),
                                      &env.e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, S2_MAX_HEADERS, &g_s2.n, &g_s2.body, false));
        CHECK(g_s2.status == (j == 0 ? 403U : j == 1 ? 200U : 400U));
        if (j == 1) CHECK(s3_body_eq(&env, "{\"name\":\"x\"}"));
      }
    }
    const char *del = i == 2 ? "/v0/b/" S3_BUCKET "/o/x" : S3_B "/o/x";
    const char *paths[] = {uploads[i], del, S3_B "/o?versions=true", S3_B, "/storage/v1/b",
                           "/upload/storage/v1/b/primary%2Ebucket/o"};
    for (unsigned j = 0; j < 6; j++) {
      femu_http1_req_t req = {0};
      req.method = femu_slice_from_cstr((j == 0 || j == 5) ? "POST" : j == 1 ? "DELETE" : "GET");
      req.path_raw = femu_slice_from_bytes((const uint8_t *)paths[j], strcspn(paths[j], "?"));
      CHECK(femu_storage_request_needs_storage_handler(&env.e.svc, &req, &env.e.arena));
    }
    if (i == 1) {
      CHECK(s2_send_body(&env, S2_START, "POST", uploads[i], type, 1U, multipart, sizeof(multipart) - 1U) == 200U);
    } else {
      CHECK(s3_call(&env, "POST", uploads[i], "after") == 200U);
    }
    uint64_t live = s3_gen_of(s3_body(&env));
    CHECK(old != live);
    CHECK(s3_call(&env, "DELETE", del, "") == 204U);
    char query[64];
    CHECK(s3_media_is(&env, "x", s3_gq(query, sizeof(query), old), "before"));
    CHECK(s3_media_is(&env, "x", s3_gq(query, sizeof(query), live), "after"));
    CHECK(s3_call(&env, "GET", paths[2], "") == 200U);
    CHECK(s3_has(&env, "items.1.generation") && !s3_has(&env, "items.2"));
    s2_close(&env);
  }
  static const char *const methods[] = {"DELETE", "GET", "PATCH"};
  for (unsigned spill = 0; spill < 2; spill++) {
    for (unsigned op = 0; op < 3; op++) {
      for (unsigned target = 0; target < 4; target++) {
        s2_env_t env;
        s3_open(&env);
        env.e.svc.profile.storage_spill_object_bytes = spill ? 2U : 0U;
        s3_set_versioning(&env, true);
        uint64_t old = s3_upload(&env, "sel", "before");
        uint64_t live = s3_upload(&env, "sel", "after");
        (void)s3_drain();
        char query[64];
        const char *selector = target == 3 ? "generation=x" : target == 2 ? "generation=18446744073709551615"
            : s3_gq(query, sizeof(query), target == 0 ? old : live);
        femu_http1_req_t req = {0};
        req.method = femu_slice_from_cstr(methods[op]);
        req.path_raw = femu_slice_from_cstr(S3_B "/o/sel");
        req.query_raw = femu_slice_from_cstr(selector);
        CHECK(femu_storage_request_needs_storage_handler(&env.e.svc, &req, &env.e.arena));
        uint16_t status = s3_object(&env, methods[op], "sel", selector, op == 2 ? "{\"contentType\":\"text/plain\"}" : "");
        CHECK(status == (target == 3 ? 400U : target == 2 ? 404U : op == 0 ? 204U : 200U));
        if (status == 200U) CHECK(s3_gen_of(s3_body(&env)) == (target == 0 ? old : live));
        if (status == 204U) {
          char event[64];
          snprintf(event, sizeof(event), "deleted:%" PRIu64, target == 0 ? old : live);
          CHECK(s3_events_are(event));
        }
        if (op != 0 || target != 1) CHECK(s3_media_is(&env, "sel", "", "after"));
        if (op != 0 || target != 0) CHECK(s3_media_is(&env, "sel", s3_gq(query, sizeof(query), old), "before"));
        s2_close(&env);
      }
    }
  }
  s2_env_t s;
  char q[64], want[128];
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t first = s3_upload(&s, "o.txt", "before");
  (void)s3_drain();
  uint64_t second = s3_upload(&s, "o.txt", "updated");
  CHECK(first != 0ULL && second > first);
  snprintf(want, sizeof(want), "finalized:%" PRIu64 " archived:%" PRIu64, second, first);
  CHECK(s3_events_are(want));
  CHECK(g_s3_events[1].has_deleted);
  /* Without a generation: the live one. By number: the noncurrent one, bytes and metadata with timeDeleted. */
  CHECK(s3_media_is(&s, "o.txt", "", "updated"));
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), first), "before"));
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), first), "") == 200U);
  CHECK(s3_gen_of(s3_body(&s)) == first && s3_has(&s, "timeDeleted"));
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), second), "") == 200U);
  CHECK(s3_gen_of(s3_body(&s)) == second && !s3_has(&s, "timeDeleted"));
  /* An unknown generation is not found, in the media and the metadata form. */
  CHECK(s3_object(&s, "GET", "o.txt", "generation=424242", "") == 404U);
  CHECK(s3_object(&s, "GET", "o.txt", "generation=424242&alt=media", "") == 404U);
  /* A generation that is no number is a 400. */
  CHECK(s3_object(&s, "GET", "o.txt", "generation=x1", "") == 400U);
  CHECK(s3_str_is(&s, "error.message", "invalid generation: \"x1\""));
  /* A third write archives the second; both old generations stay readable. */
  uint64_t third = s3_upload(&s, "o.txt", "third");
  snprintf(want, sizeof(want), "finalized:%" PRIu64 " archived:%" PRIu64, third, second);
  CHECK(s3_events_are(want));
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), first), "before"));
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), second), "updated"));
  /* Another bucket is not versioned: its overwrite keeps nothing. */
  uint64_t o1 = s3_upload_to(&s, "other-bucket", "o.txt", "x1");
  (void)s3_drain();
  uint64_t o2 = s3_upload_to(&s, "other-bucket", "o.txt", "x2");
  snprintf(want, sizeof(want), "deleted:%" PRIu64 " finalized:%" PRIu64, o1, o2);
  CHECK(s3_events_are(want));
  CHECK(!g_s3_events[0].has_deleted);
  CHECK(!g_s3_events[0].has_disposition && !g_s3_events[1].has_disposition);
  char target[160];
  snprintf(target, sizeof(target), "/storage/v1/b/other-bucket/o/o.txt?generation=%" PRIu64, o1);
  CHECK(s3_call(&s, "GET", target, "") == 404U);
  /* Disabling versioning keeps the generations already archived but archives nothing more. */
  s3_set_versioning(&s, false);
  uint64_t fourth = s3_upload(&s, "o.txt", "fourth");
  CHECK(strstr(s3_drain(), "archived") == NULL);
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), second), "updated"));
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), third), "") == 404U);
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), fourth), "fourth"));
  s2_close(&s);

  /* Unversioned (the emulator profile): the replaced generation is gone. */
  s3_open_profile(&s, false);
  first = s3_upload(&s, "o.txt", "before");
  (void)s3_drain();
  second = s3_upload(&s, "o.txt", "updated");
  CHECK(strstr(s3_drain(), "archived") == NULL);
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), first), "") == 404U);
  /* The short emulator route does not enable versioning. */
  CHECK(s3_call(&s, "PATCH", "/b/" S3_BUCKET, "{\"versioning\":{\"enabled\":true}}") == 501U);
  s2_close(&s);
}

/* Ports `deleting_by_number_is_permanent_and_a_plain_delete_of_a_versioned_object_archives_it` (storage_versioning.rs:315)
 * and `deleting_an_unknown_generation_is_not_found_and_changes_nothing` (516). */
static FEMU_TEST_NOINLINE void test_strict_storage3_versioned_delete(void) {
  s2_env_t s;
  char q[64], want[64];
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t first = s3_upload(&s, "o.txt", "one");
  uint64_t second = s3_upload(&s, "o.txt", "two");
  (void)s3_drain();
  /* An unknown generation: 404 and nothing changes. */
  CHECK(s3_object(&s, "DELETE", "o.txt", "generation=424242", "") == 404U);
  CHECK(s3_events_are(""));
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), second), "") == 200U);
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), first), "") == 200U);
  /* A noncurrent generation, by number: gone for good, a delete event. */
  CHECK(s3_object(&s, "DELETE", "o.txt", s3_gq(q, sizeof(q), first), "") == 204U);
  CHECK(s2_header_is("content-length", "0") && g_s2.body.len == 0U);
  snprintf(want, sizeof(want), "deleted:%" PRIu64, first);
  CHECK(s3_events_are(want));
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), first), "") == 404U);
  CHECK(s3_media_is(&s, "o.txt", "", "two"));
  /* A plain delete: the live one is archived, not removed, and no Deleted event. */
  CHECK(s3_object(&s, "DELETE", "o.txt", "", "") == 204U);
  CHECK(s2_header_is("content-length", "0"));
  snprintf(want, sizeof(want), "archived:%" PRIu64, second);
  CHECK(s3_events_are(want));
  CHECK(s3_object(&s, "GET", "o.txt", "", "") == 404U);
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), second), "two"));
  /* The bucket holds only a noncurrent generation: it still exists and cannot be deleted. */
  CHECK(s3_call(&s, "DELETE", S3_B, "") == 409U);
  CHECK(s3_str_is(&s, "error.errors.0.reason", "conflict"));
  /* A plain delete of a name with no live object is not found. */
  CHECK(s3_object(&s, "DELETE", "o.txt", "", "") == 404U);
  CHECK(s3_events_are(""));
  /* The archived generation can then be deleted by number; deleting it twice is a 404. */
  CHECK(s3_object(&s, "DELETE", "o.txt", s3_gq(q, sizeof(q), second), "") == 204U);
  snprintf(want, sizeof(want), "deleted:%" PRIu64, second);
  CHECK(s3_events_are(want));
  CHECK(s3_object(&s, "DELETE", "o.txt", s3_gq(q, sizeof(q), second), "") == 404U);
  /* A live generation by number is deleted for good, even in a versioned bucket. */
  uint64_t third = s3_upload(&s, "o.txt", "three");
  (void)s3_drain();
  CHECK(s3_object(&s, "DELETE", "o.txt", s3_gq(q, sizeof(q), third), "") == 204U);
  snprintf(want, sizeof(want), "deleted:%" PRIu64, third);
  CHECK(s3_events_are(want));
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), third), "") == 404U);
  /* Empty again: the bucket can go (204, zero length), and its configuration with it. */
  CHECK(s3_call(&s, "DELETE", S3_B, "") == 204U);
  CHECK(s2_header_is("content-length", "0"));
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U && s3_body_eq(&s, "{}"));
  /* A Firebase-dialect delete and an XML delete in a versioned bucket archive as well. */
  s3_set_versioning(&s, true);
  uint64_t fb = s3_upload(&s, "f.txt", "fire");
  (void)s3_drain();
  CHECK(s2_send(&s, "DELETE", "/v0/b/" S3_BUCKET "/o/f.txt", NULL, 0U) == 204U);
  snprintf(want, sizeof(want), "archived:%" PRIu64, fb);
  CHECK(s3_events_are(want));
  CHECK(s3_media_is(&s, "f.txt", s3_gq(q, sizeof(q), fb), "fire"));
  uint64_t xml = s3_upload(&s, "x.txt", "xml");
  (void)s3_drain();
  CHECK(s2_send(&s, "DELETE", "/" S3_BUCKET "/x.txt", NULL, 0U) == 204U);
  snprintf(want, sizeof(want), "archived:%" PRIu64, xml);
  CHECK(s3_events_are(want));
  CHECK(s3_media_is(&s, "x.txt", s3_gq(q, sizeof(q), xml), "xml"));
  s2_close(&s);
}

/* The Rust versioning suite restores a previous generation and rewrites the displaced one in both profiles. */
static void s3_copy_source_generation(bool strict) {
  s2_env_t s;
  char q[64], want[128], target[256];
  s3_open_profile(&s, strict);
  s3_set_versioning(&s, true);
  uint64_t one = s3_upload(&s, "o.txt", "one");
  uint64_t two = s3_upload(&s, "o.txt", "two");
  (void)s3_drain();

  /* An exhausted query arena must not turn a numbered copy into a live one. */
  char large[2048];
  size_t prefix = (size_t)snprintf(large, sizeof(large), S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/refused.txt?sourceGeneration=%" PRIu64, one);
  CHECK(prefix < sizeof(large));
  memset(large + prefix, '&', sizeof(large) - prefix - 1U);
  large[sizeof(large) - 1U] = '\0';
  uint64_t next = s.e.svc.next_storage_gen;
  femu_arena_t original = s.e.arena;
  CHECK(femu_arena_init_bounded(&s.e.arena, 16384U, 16384U));
  uint16_t status = s3_call(&s, "POST", large, "{}");
  CHECK(s.e.arena.allocation_failed);
  femu_arena_destroy(&s.e.arena);
  s.e.arena = original;
  CHECK(status == 500U && s3_events_are("") && s.e.svc.next_storage_gen == next);
  CHECK(s3_object(&s, "GET", "refused.txt", "", "") == 404U && s3_media_is(&s, "o.txt", "", "two"));

  /* A generation selector for an ordinary GET does not select the copy source. */
  snprintf(target, sizeof(target), S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/live.txt?generation=%" PRIu64, one);
  CHECK(s3_call(&s, "POST", target, "{}") == 200U && s3_media_is(&s, "live.txt", "", "two"));
  (void)s3_drain();

  /* Restore the archived contents over the live name. */
  snprintf(target, sizeof(target), S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/o.txt?sourceGeneration=%" PRIu64 "&other=1", one);
  CHECK(s3_call(&s, "POST", target, "{}") == 200U);
  uint64_t restored = s3_gen_of(s3_body(&s));
  CHECK(restored > two && !s3_has(&s, "timeDeleted"));
  CHECK(s3_media_is(&s, "o.txt", "", "one"));
  snprintf(want, sizeof(want), "finalized:%" PRIu64 " archived:%" PRIu64, restored, two);
  CHECK(s3_events_are(want));
  /* The source version is still there, and a rewrite reads it too. */
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), one), "one"));
  snprintf(target, sizeof(target), S3_B "/o/o.txt/rewriteTo/b/" S3_BUCKET "/o/copy.txt?sourceGeneration=%" PRIu64, two);
  CHECK(s3_call(&s, "POST", target, "{}") == 200U);
  CHECK(s3_str_is(&s, "kind", "storage#rewriteResponse") && s3_str_is(&s, "resource.size", "3"));
  CHECK(!s3_has(&s, "resource.timeDeleted"));
  CHECK(strict ? s3_str_is(&s, "resource.owner.entity", "user-fireemu") : !s3_has(&s, "resource.owner"));
  CHECK(s3_media_is(&s, "copy.txt", "", "two"));
  /* A generation that never existed is not found and changes nothing; one that is no number is a 400. */
  (void)s3_drain();
  CHECK(s3_call(&s, "POST", S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/x.txt?sourceGeneration=424242", "{}") == 404U);
  CHECK(s3_events_are(""));
  CHECK(s3_call(&s, "POST", S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/x.txt?sourceGeneration=-1", "{}") == 400U);
  CHECK(s3_str_is(&s, "error.message", "invalid sourceGeneration: \"-1\""));
  CHECK(s3_call(&s, "POST", S3_B "/o/o.txt/rewriteTo/b/" S3_BUCKET "/o/o.txt?sourceGeneration=", "{}") == 400U);
  CHECK(s3_events_are(""));
  CHECK(s3_object(&s, "GET", "x.txt", "", "") == 404U);
  CHECK(s3_object(&s, "GET", "o.txt", "", "") == 200U && s3_gen_of(s3_body(&s)) == restored);
  /* Without a live source, a numbered rewrite can still read the archived bytes. */
  CHECK(s3_object(&s, "DELETE", "o.txt", "", "") == 204U);
  CHECK(s3_call(&s, "POST", S3_B "/o/o.txt/rewriteTo/b/" S3_BUCKET "/o/copy.txt", "{}") == 404U);
  CHECK(s3_call(&s, "POST", target, "{}") == 200U);
  CHECK(s3_media_is(&s, "copy.txt", "", "two"));
  /* The last decoded sourceGeneration wins, even when an earlier value is invalid. */
  snprintf(target, sizeof(target), S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/copy.txt?sourceGeneration=-1&source%%47eneration=%" PRIu64, one);
  CHECK(s3_call(&s, "POST", target, "{}") == 200U);
  CHECK(s3_media_is(&s, "copy.txt", "", "one"));
  (void)s3_drain();
  CHECK(s3_call(&s, "POST", S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/copy.txt?sourceGeneration=1&sourceGeneration=%22%00", "{}") == 400U);
  CHECK(s3_str_is(&s, "error.message", "invalid sourceGeneration: \"\\\"\\0\""));
  CHECK(s3_events_are("") && s3_media_is(&s, "copy.txt", "", "one"));
  s2_close(&s);
}

/* Ports `copy_resumable_and_multipart_overwrites_archive_too` (storage_versioning.rs:424, strict). */
static FEMU_TEST_NOINLINE void test_strict_storage3_versioned_copy(void) {
  s2_env_t s;
  char want[128];
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t src = s3_upload(&s, "src.txt", "source");
  uint64_t dst1 = s3_upload(&s, "dst.txt", "old");
  (void)s3_drain();
  CHECK(s3_call(&s, "POST", S3_B "/o/src.txt/copyTo/b/" S3_BUCKET "/o/dst.txt", "{}") == 200U);
  uint64_t dst2 = s3_gen_of(s3_body(&s));
  CHECK(dst2 != src && dst2 > dst1);
  CHECK(s3_str_is(&s, "owner.entity", "user-fireemu"));
  snprintf(want, sizeof(want), "finalized:%" PRIu64 " archived:%" PRIu64, dst2, dst1);
  CHECK(s3_events_are(want));
  /* A multipart upload archives too. */
  static const s2_hdr_t k_multi[] = {{"Content-Type", "multipart/related; boundary=BB"}};
  static const char k_body[] = "--BB\r\nContent-Type: application/json\r\n\r\n{\"name\":\"dst.txt\"}\r\n"
                               "--BB\r\nContent-Type: text/plain\r\n\r\nmulti\r\n--BB--\r\n";
  CHECK(s2_send_body(&s, S2_START, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=multipart", k_multi, 1U,
                     k_body, sizeof(k_body) - 1U) == 200U);
  uint64_t dst3 = s3_gen_of(s3_body(&s));
  snprintf(want, sizeof(want), "finalized:%" PRIu64 " archived:%" PRIu64, dst3, dst2);
  CHECK(s3_events_are(want));
  s2_close(&s);

  s3_copy_source_generation(true);
  s3_copy_source_generation(false);

  /* The emulator profile: no owner member (`a_copy_or_rewrite_names_its_owner_in_strict_only`, 1292). */
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "src.txt", "source");
  CHECK(s3_call(&s, "POST", S3_B "/o/src.txt/copyTo/b/" S3_BUCKET "/o/dst.txt", "{}") == 200U);
  CHECK(!s3_has(&s, "owner"));
  CHECK(s3_call(&s, "POST", S3_B "/o/src.txt/rewriteTo/b/" S3_BUCKET "/o/dst.txt", "{}") == 200U);
  CHECK(!s3_has(&s, "resource.owner"));
  s2_close(&s);
}

/* Ports `patching_a_generation_changes_that_generation_and_never_the_live_object` (storage_versioning.rs:604) and
 * `patching_an_unknown_generation_is_not_found_in_strict_and_patches_the_live_object_in_the_emulator` (656). */
static FEMU_TEST_NOINLINE void test_strict_storage3_versioned_patch(void) {
  s2_env_t s;
  char q[64], want[64];
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t one = s3_upload(&s, "o.txt", "one");
  uint64_t two = s3_upload(&s, "o.txt", "two");
  (void)s3_drain();
  CHECK(s3_object(&s, "PATCH", "o.txt", s3_gq(q, sizeof(q), one), "{\"metadata\":{\"k\":\"v\"}}") == 200U);
  CHECK(s3_gen_of(s3_body(&s)) == one && s3_str_is(&s, "metageneration", "2") && s3_str_is(&s, "metadata.k", "v"));
  /* The live object is untouched. */
  CHECK(s3_object(&s, "GET", "o.txt", "", "") == 200U);
  CHECK(s3_gen_of(s3_body(&s)) == two && s3_str_is(&s, "metageneration", "1") && !s3_has(&s, "metadata"));
  /* The noncurrent version keeps the change, and its bytes. */
  CHECK(s3_object(&s, "GET", "o.txt", s3_gq(q, sizeof(q), one), "") == 200U);
  CHECK(s3_str_is(&s, "metageneration", "2") && s3_has(&s, "timeDeleted"));
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), one), "one"));
  CHECK(s3_events_are(""));
  /* The live generation by number patches the live object, as a plain patch does. */
  CHECK(s3_object(&s, "PATCH", "o.txt", s3_gq(q, sizeof(q), two), "{\"contentType\":\"text/x-live\"}") == 200U);
  CHECK(s3_str_is(&s, "metageneration", "2"));
  snprintf(want, sizeof(want), "metadata:%" PRIu64, two);
  CHECK(s3_events_are(want));
  /* An unknown generation is not found in strict and changes nothing. */
  CHECK(s3_object(&s, "PATCH", "o.txt", "generation=424242", "{\"contentType\":\"text/x\"}") == 404U);
  CHECK(s3_object(&s, "GET", "o.txt", "", "") == 200U && s3_str_is(&s, "metageneration", "2"));
  CHECK(s3_events_are(""));
  s2_close(&s);
  /* An unknown selector falls back to the live object in the emulator profile. */
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "o.txt", "one");
  CHECK(s3_object(&s, "PATCH", "o.txt", "generation=424242", "{\"contentType\":\"text/x\"}") == 200U);
  s2_close(&s);
}

/* --- Listing filters and versions listings --- */

/* The `name` members of `items` (or the strings of `prefixes`) of the last body, joined with commas. */
static const char *s3_names(s2_env_t *s, const char *key) {
  static char out[2048];
  size_t at = 0U;
  out[0] = '\0';
  const femu_json_val_t *list = s3_at(s3_body(s), key);
  if (list == NULL || list->kind != FEMU_JSON_ARRAY) return out;
  for (size_t i = 0U; i < list->u.array_val.count && at < sizeof(out); i++) {
    const femu_json_val_t *v = &list->u.array_val.items[i];
    if (v->kind == FEMU_JSON_OBJECT) v = femu_json_object_get(v, femu_slice_from_cstr("name"));
    if (v == NULL || v->kind != FEMU_JSON_STRING) continue;
    at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%.*s", i > 0U ? "," : "", (int)v->u.str_val.len,
                           (const char *)v->u.str_val.ptr);
  }
  return out;
}

static bool s3_names_are(s2_env_t *s, const char *key, const char *want) {
  const char *got = s3_names(s, key);
  if (strcmp(got, want) != 0) fprintf(stderr, "%s: \"%s\", want \"%s\"\n", key, got, want);
  return strcmp(got, want) == 0;
}

static void s3_bucket_list_discovery_row(const char *object, const char *declared, const char *uniform,
                                         const char *versioning) {
  s2_env_t s;
  s3_open(&s);
  bool has_object = strcmp(object, "absent") != 0;
  bool live = strcmp(object, "live") == 0;
  bool provisioned = strcmp(uniform, "absent") != 0;
  bool configured = strcmp(declared, "yes") == 0;
  bool has_versioning = strcmp(versioning, "unset") != 0;
  bool versioning_on = strcmp(versioning, "on") == 0;

  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "a-declared");
  if (configured) s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "sample");
  CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/sample-other/o?uploadType=media&name=a.txt", "a") == 200U);
  if (provisioned) {
    /* A declared bucket exists already, so its creation is a conflict and the setting comes from a patch. */
    const char *body = strcmp(uniform, "on") == 0
                           ? "{\"name\":\"sample\",\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":true}}}"
                           : "{\"name\":\"sample\"}";
    CHECK(s3_call(&s, "POST", "/storage/v1/b?project=demo-app", body) == (configured ? 409U : 200U));
    if (configured) {
      const char *patch = strcmp(uniform, "on") == 0
                              ? "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":true}}}"
                              : "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":false}}}";
      CHECK(s3_call(&s, "PATCH", "/storage/v1/b/sample", patch) == 200U);
    }
  }
  if (has_object) {
    CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/sample/o?uploadType=media&name=a.txt", "a") == 200U);
  }
  if (has_versioning) {
    const char *body = versioning_on ? "{\"versioning\":{\"enabled\":true}}" : "{\"versioning\":{\"enabled\":false}}";
    CHECK(s3_call(&s, "PATCH", "/storage/v1/b/sample", body) == 200U);
  }
  if (has_object && !live) {
    CHECK(s3_call(&s, "DELETE", "/storage/v1/b/sample/o/a.txt", "") == 204U);
  }
  CHECK(s3_call(&s, "GET", "/b", "") == 200U);
  bool store_listed = live || provisioned;
  const char *names = store_listed ? S3_BUCKET ",sample,sample-other,a-declared"
                                  : configured ? S3_BUCKET ",sample-other,a-declared,sample"
                                               : S3_BUCKET ",sample-other,a-declared";
  CHECK(s3_names_are(&s, "items", names));
  if (store_listed || configured) {
    const femu_json_val_t *entry = s3_at(s3_body(&s), store_listed ? "items.1" : "items.3");
    CHECK(entry != NULL);
    const femu_json_val_t *field = s3_at(entry, "versioning");
    if (has_versioning) {
      const femu_json_val_t *enabled = s3_at(field, "enabled");
      CHECK(enabled != NULL && enabled->kind == FEMU_JSON_BOOL && enabled->u.bool_val == versioning_on);
    } else {
      CHECK(field == NULL);
    }
  }
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_list_discovery(void) {
  FILE *table = fopen("verification/pict/storage-bucket-list-discovery.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Object\tDeclared\tUniform\tVersioning\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char object[16], declared[16], uniform[16], versioning[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", object, declared, uniform, versioning) == 4);
    s3_bucket_list_discovery_row(object, declared, uniform, versioning);
    rows++;
  }
  CHECK(feof(table) && rows >= 9U);
  CHECK(fclose(table) == 0);

  /* A list of distinct bucket names survives both growth steps beyond its initial allocation. */
  s2_env_t s;
  s3_open(&s);
  for (unsigned i = 0U; i < 33U; i++) {
    char name[32];
    snprintf(name, sizeof(name), "catalog-%02u", i);
    ss_seed(&s.e, name, "a.txt");
  }
  CHECK(s3_call(&s, "GET", "/b", "") == 200U);
  const femu_json_val_t *items = s3_at(s3_body(&s), "items");
  CHECK(items != NULL && items->kind == FEMU_JSON_ARRAY && items->u.array_val.count == 34U);
  for (unsigned i = 0U; i < 33U; i++) {
    char path[32], name[32];
    snprintf(path, sizeof(path), "items.%u.name", i + 1U);
    snprintf(name, sizeof(name), "catalog-%02u", i);
    CHECK(s3_str_is(&s, path, name));
  }
  s2_close(&s);
}

/* `nextPageToken` of the last body, URL-encoded for the next request, or "" at the end. */
static const char *s3_token(s2_env_t *s) {
  static char out[512];
  const femu_json_val_t *t = s3_at(s3_body(s), "nextPageToken");
  size_t at = 0U;
  out[0] = '\0';
  if (t == NULL || t->kind != FEMU_JSON_STRING) return out;
  for (size_t i = 0U; i < t->u.str_val.len && at + 4U < sizeof(out); i++) {
    uint8_t ch = t->u.str_val.ptr[i];
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
        ch == '-') {
      out[at++] = (char)ch;
    } else {
      at += (size_t)snprintf(out + at, sizeof(out) - at, "%%%02X", ch);
    }
  }
  out[at] = '\0';
  return out;
}

static uint16_t s3_list(s2_env_t *s, const char *query, const char *token) {
  static char target[10000];
  snprintf(target, sizeof(target), S3_B "/o?%s%s%s", query, token[0] != '\0' ? "&pageToken=" : "", token);
  return s3_call(s, "GET", target, "");
}

/* Every page of a listing joined: `name@generation` items (and prefixes after `|`), across pages. */
static const char *s3_walk(s2_env_t *s, const char *query) {
  static char out[4096];
  char prefixes[1024] = "";
  char token[512] = "";
  size_t at = 0U, pat = 0U;
  out[0] = '\0';
  for (int guard = 0; guard < 100; guard++) {
    CHECK(s3_list(s, query, token) == 200U);
    const femu_json_val_t *body = s3_body(s);
    const femu_json_val_t *items = s3_at(body, "items");
    for (size_t i = 0U; items != NULL && i < items->u.array_val.count; i++) {
      const femu_json_val_t *it = &items->u.array_val.items[i];
      const femu_json_val_t *n = s3_at(it, "name");
      at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%.*s@%" PRIu64, at > 0U ? "," : "", (int)n->u.str_val.len,
                             (const char *)n->u.str_val.ptr, s3_gen_of(it));
    }
    const femu_json_val_t *pre = s3_at(body, "prefixes");
    for (size_t i = 0U; pre != NULL && i < pre->u.array_val.count; i++) {
      pat += (size_t)snprintf(prefixes + pat, sizeof(prefixes) - pat, "%s%.*s", pat > 0U ? "," : "",
                              (int)pre->u.array_val.items[i].u.str_val.len,
                              (const char *)pre->u.array_val.items[i].u.str_val.ptr);
    }
    snprintf(token, sizeof(token), "%s", s3_token(s));
    if (token[0] == '\0') break;
  }
  if (pat > 0U) snprintf(out + at, sizeof(out) - at, "|%s", prefixes);
  return out;
}

static const char *const k_s3_filter_names[] = {"a.txt", "b.txt", "dir/c.txt", "dir/d.txt", "dir2/e.txt", "zz.txt"};

/* Uploads each of `k_s3_filter_names` twice (`upload_twice`), recording the generations. */
static void s3_upload_twice(s2_env_t *s, uint64_t gens[6][2]) {
  for (size_t round = 0U; round < 2U; round++) {
    for (size_t i = 0U; i < 6U; i++) {
      char target[160];
      snprintf(target, sizeof(target), "%s", k_s3_filter_names[i]);
      for (char *p = target; *p != '\0'; p++) {
        if (*p == '/') {
          memmove(p + 3, p + 1, strlen(p + 1) + 1U);
          memcpy(p, "%2F", 3U);
        }
      }
      gens[i][round] = s3_upload(s, target, round == 0U ? "1" : "22");
    }
  }
}

/* The expected walk of a versions listing over `gens` keeping the names `keep` selects (a bit per name). */
static const char *s3_expected(uint64_t gens[6][2], unsigned keep) {
  static char out[1024];
  size_t at = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < 6U; i++) {
    if ((keep & (1U << i)) == 0U) continue;
    for (size_t r = 0U; r < 2U; r++) {
      at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%s@%" PRIu64, at > 0U ? "," : "", k_s3_filter_names[i],
                             gens[i][r]);
    }
  }
  return out;
}

static bool s3_walk_is(s2_env_t *s, const char *query, const char *want) {
  const char *got = s3_walk(s, query);
  if (strcmp(got, want) != 0) fprintf(stderr, "%s:\n  got  %s\n  want %s\n", query, got, want);
  return strcmp(got, want) == 0;
}

static void s3_versioned_paging_row(bool strict, bool slash, const char *page) {
  s2_env_t s;
  s3_open_profile(&s, strict);
  if (strict) s3_set_versioning(&s, true);
  uint64_t old = s3_upload(&s, "tree%2Fa", "old");
  uint64_t live = s3_upload(&s, "tree%2Fa", "live");
  uint64_t x = s3_upload(&s, "tree%2Fbox%2Fx", "x");
  uint64_t y = s3_upload(&s, "tree%2Fbox%2Fy", "y");
  uint64_t last = s3_upload(&s, "tree%2Fz", "last");
  (void)s3_upload(&s, "outside", "outside");
  char query[128];
  const char *size = strcmp(page, "Zero") == 0 ? "&maxResults=0" : strcmp(page, "One") == 0 ? "&maxResults=1" : "";
  snprintf(query, sizeof(query), "versions=true&prefix=tree%%2F%s%s", slash ? "&delimiter=%2F" : "", size);
  if (strcmp(page, "Zero") == 0) {
    char token[96];
    snprintf(token, sizeof(token), "i:%" PRIu64 ":tree/a", live);
    CHECK(s3_list(&s, query, "") == 200U);
    CHECK(!s3_has(&s, "items") && !s3_has(&s, "prefixes"));
    CHECK(strict ? !s3_has(&s, "nextPageToken") : s3_str_is(&s, "nextPageToken", token));
    s2_close(&s);
    return;
  }

  char want[256];
  size_t used = strict ? (size_t)snprintf(want, sizeof(want), "tree/a@%" PRIu64 ",", old) : 0U;
  if (slash) {
    snprintf(want + used, sizeof(want) - used, "tree/a@%" PRIu64 ",tree/z@%" PRIu64 "|tree/box/", live, last);
  } else {
    snprintf(want + used, sizeof(want) - used, "tree/a@%" PRIu64 ",tree/box/x@%" PRIu64 ",tree/box/y@%" PRIu64
             ",tree/z@%" PRIu64, live, x, y, last);
  }
  CHECK(s3_walk_is(&s, query, want));
  if (!strict && slash && strcmp(page, "One") == 0) {
    CHECK(s3_list(&s, query, "") == 200U);
    CHECK(s3_str_is(&s, "nextPageToken", "p:tree/box/"));
    CHECK(s3_list(&s, query, "p%3Atree%2Fbox%2F") == 200U);
    CHECK(s3_names_are(&s, "prefixes", "tree/box/") && !s3_has(&s, "items"));
    char token[96];
    snprintf(token, sizeof(token), "i:%" PRIu64 ":tree/z", last);
    CHECK(s3_str_is(&s, "nextPageToken", token));
    CHECK(s3_list(&s, query, "tree%2Fbox%2F") == 400U && s3_str_is(&s, "error.message", "Invalid pageToken"));
    CHECK(s3_list(&s, "prefix=tree%2F&delimiter=%2F&maxResults=1", "") == 200U);
    CHECK(s3_str_is(&s, "nextPageToken", "tree/box/"));
    CHECK(s3_list(&s, "versions=true&prefix=tree%2F&startOffset=tree%2Fz&includeTrailingDelimiter=unsupported"
                      "&matchGlob=%5B&endOffset=tree%2Fa&delimiter=%2F&maxResults=1", "") == 200U);
    CHECK(s3_names_are(&s, "items", "tree/a"));
  }
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_storage_gcs_versioned_paging(void) {
  FILE *table = fopen("verification/pict/storage-gcs-version-list.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tDelimiter\tPage\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], delimiter[16], page[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, delimiter, page) == 3);
    s3_versioned_paging_row(strcmp(profile, "Strict") == 0, strcmp(delimiter, "Slash") == 0, page);
    rows++;
  }
  CHECK(feof(table) && rows >= 6U);
  CHECK(fclose(table) == 0);
}

static void s3_version_toggle_row(bool strict, const char *phase, bool versions) {
  s2_env_t s;
  s3_open_profile(&s, strict);
  s3_set_versioning(&s, true);
  const femu_json_val_t *flag = s3_at(s3_body(&s), "versioning.enabled");
  CHECK(flag != NULL && flag->kind == FEMU_JSON_BOOL && flag->u.bool_val);
  CHECK(strict ? s3_str_is(&s, "metageneration", "2") : s3_str_is(&s, "metageneration", "1"));
  CHECK(s3_has(&s, "iamConfiguration") == strict);
  if (!strict) {
    CHECK(s3_str_is(&s, "etag", "===="));
    if (strcmp(phase, "EnabledOverwrite") == 0) {
      CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":false},\"location\":\"EU\"}") == 400U);
      CHECK(s3_str_is(&s, "error.message", "unsupported bucket field: location"));
      CHECK(s3_call(&s, "PATCH", S3_B,
                    "{\"versioning\":{\"enabled\":false},\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":true}}}") ==
            400U);
      CHECK(s3_str_is(&s, "error.message", "unsupported bucket field: iamConfiguration"));
    }
  }
  uint64_t archived = s3_upload(&s, "history.txt", "archived");
  uint64_t live = s3_upload(&s, "history.txt", "live");
  if (strcmp(phase, "EnabledOverwrite") != 0) {
    CHECK(s3_call(&s, "PATCH", S3_B "?fields=versioning", "{\"versioning\":{\"enabled\":false}}") == 200U);
    flag = s3_at(s3_body(&s), "versioning.enabled");
    CHECK(flag != NULL && flag->kind == FEMU_JSON_BOOL && !flag->u.bool_val);
    CHECK(!s3_has(&s, "metageneration"));
    if (strcmp(phase, "DisabledOverwrite") == 0) live = s3_upload(&s, "history.txt", "latest");
  }
  const char *query = versions ? "prefix=history&versions=true" : "prefix=history";
  char expected[128];
  if (versions) {
    snprintf(expected, sizeof(expected), "history.txt@%" PRIu64 ",history.txt@%" PRIu64, archived, live);
  } else {
    snprintf(expected, sizeof(expected), "history.txt@%" PRIu64, live);
  }
  CHECK(s3_walk_is(&s, query, expected));
  CHECK(s3_has(&s, "items.0.timeDeleted") == versions);
  CHECK(!s3_has(&s, "items.1.timeDeleted"));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_storage_gcs_version_toggle(void) {
  FILE *table = fopen("verification/pict/storage-gcs-version-toggle.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tPhase\tListing\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], phase[32], listing[16];
    CHECK(sscanf(line, "%15s %31s %15s", profile, phase, listing) == 3);
    s3_version_toggle_row(strcmp(profile, "Strict") == 0, phase, strcmp(listing, "Versions") == 0);
    rows++;
  }
  CHECK(feof(table) && rows >= 6U);
  CHECK(fclose(table) == 0);
}

static void s3_check_archived(s2_env_t *s, uint64_t generation, const char *data, bool media) {
  char query[64];
  s3_gq(query, sizeof(query), generation);
  if (media) {
    CHECK(s3_media_is(s, "history.txt", query, data));
    return;
  }
  CHECK(s3_object(s, "GET", "history.txt", query, "") == 200U);
  CHECK(s3_gen_of(s3_body(s)) == generation && s3_has(s, "timeDeleted"));
}

static void s3_version_read_delete_row(bool strict, bool after_delete, bool media) {
  s2_env_t s;
  s3_open_profile(&s, strict);
  s3_set_versioning(&s, true);
  uint64_t old = s3_upload(&s, "history.txt", "old");
  uint64_t live = s3_upload(&s, "history.txt", "live");
  if (after_delete) {
    CHECK(s3_object(&s, "DELETE", "history.txt", "", "") == 204U && g_s2.body.len == 0U);
    CHECK(s3_object(&s, "GET", "history.txt", "", "") == 404U);
    CHECK(s3_object(&s, "DELETE", "history.txt", "", "") == 404U);
    char expected[112];
    snprintf(expected, sizeof(expected), "history.txt@%" PRIu64 ",history.txt@%" PRIu64, old, live);
    CHECK(s3_walk_is(&s, "prefix=history&versions=true", expected));
    CHECK(s3_has(&s, "items.0.timeDeleted") && s3_has(&s, "items.1.timeDeleted"));
    s3_check_archived(&s, live, "live", media);
  } else {
    CHECK(s3_object(&s, "GET", "history.txt", "", "") == 200U);
    CHECK(s3_gen_of(s3_body(&s)) == live && !s3_has(&s, "timeDeleted"));
  }
  s3_check_archived(&s, old, "old", media);
  if (!after_delete && !media) {
    CHECK(s3_object(&s, "GET", "history.txt", "generation=", "") == 400U);
    char query[64];
    uint64_t permanent = s3_upload(&s, "permanent.txt", "discard");
    CHECK(s3_object(&s, "DELETE", "permanent.txt", s3_gq(query, sizeof(query), permanent), "") == 204U);
    CHECK(s3_walk_is(&s, "prefix=permanent&versions=true", ""));
  }
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_storage_gcs_version_read_delete(void) {
  FILE *table = fopen("verification/pict/storage-gcs-version-read-delete.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tStage\tRead\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], stage[16], read[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, stage, read) == 3);
    s3_version_read_delete_row(strcmp(profile, "Strict") == 0, strcmp(stage, "AfterDelete") == 0,
                               strcmp(read, "Media") == 0);
    rows++;
  }
  CHECK(feof(table) && rows >= 5U);
  CHECK(fclose(table) == 0);
}

static void s3_numbered_delete_row(bool strict, bool enabled, const char *target) {
  s2_env_t s;
  s3_open_profile(&s, strict);
  s3_set_versioning(&s, true);
  uint64_t oldest = s3_upload(&s, "history.txt", "oldest");
  uint64_t middle = s3_upload(&s, "history.txt", "middle");
  uint64_t live = s3_upload(&s, "history.txt", "live");
  if (!enabled) s3_set_versioning(&s, false);
  bool delete_archive = strcmp(target, "Archived") == 0;
  bool delete_live = strcmp(target, "Live") == 0;
  char query[64];
  if (strcmp(target, "Invalid") == 0) {
    static const char *const k_invalid[] = {"generation=", "generation=invalid", "generation=-1",
                                           "generation=18446744073709551616"};
    for (size_t i = 0U; i < sizeof(k_invalid) / sizeof(k_invalid[0]); i++) {
      CHECK(s3_object(&s, "DELETE", "history.txt", k_invalid[i], "") == 400U);
      CHECK(s3_str_is(&s, "error.errors.0.reason", "invalid"));
    }
  } else if (strcmp(target, "Missing") == 0) {
    s3_gq(query, sizeof(query), UINT64_MAX);
    CHECK(s3_object(&s, "DELETE", "history.txt", query, "") == 404U);
    CHECK(s3_object(&s, "GET", "history.txt", query, "") == 404U);
    CHECK(s3_str_is(&s, "error.errors.0.reason", "notFound"));
    char media_query[96];
    snprintf(media_query, sizeof(media_query), "%s&alt=media", query);
    CHECK(s3_object(&s, "GET", "history.txt", media_query, "") == 404U);
    CHECK(femu_slice_eq(g_s2.body, femu_slice_from_cstr("No such object: " S3_BUCKET "/history.txt")));
    CHECK(s3_object(&s, "DELETE", "history.txt", media_query, "") == 404U);
    CHECK(s3_str_is(&s, "error.errors.0.reason", "notFound"));
    CHECK(s3_object(&s, "PATCH", "history.txt", "", "{\"metadata\":{\"tag\":\"kept\"}}") == 200U);
    CHECK(s3_str_is(&s, "metadata.tag", "kept"));
  } else {
    uint64_t selected = delete_archive ? middle : live;
    s3_gq(query, sizeof(query), selected);
    CHECK(s3_object(&s, "DELETE", "history.txt", query, "") == 204U && g_s2.body.len == 0U);
    CHECK(s3_object(&s, "GET", "history.txt", query, "") == 404U);
    CHECK(s3_object(&s, "DELETE", "history.txt", query, "") == 404U);
  }

  char want[172];
  size_t at = (size_t)snprintf(want, sizeof(want), "history.txt@%" PRIu64, oldest);
  if (!delete_archive) at += (size_t)snprintf(want + at, sizeof(want) - at, ",history.txt@%" PRIu64, middle);
  if (!delete_live) snprintf(want + at, sizeof(want) - at, ",history.txt@%" PRIu64, live);
  CHECK(s3_walk_is(&s, "prefix=history&versions=true", want));
  CHECK(s3_media_is(&s, "history.txt", s3_gq(query, sizeof(query), oldest), "oldest"));
  if (delete_live) {
    CHECK(s3_object(&s, "GET", "history.txt", "", "") == 404U);
  } else {
    CHECK(s3_media_is(&s, "history.txt", "", "live"));
  }
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_storage_gcs_numbered_delete(void) {
  FILE *table = fopen("verification/pict/storage-gcs-version-delete.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tFlag\tTarget\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], flag[16], target[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, flag, target) == 3);
    s3_numbered_delete_row(strcmp(profile, "Strict") == 0, strcmp(flag, "Enabled") == 0, target);
    rows++;
  }
  CHECK(feof(table) && rows >= 8U);
  CHECK(fclose(table) == 0);
}

/* Ports `versions_true_lists_every_generation_by_name_then_generation` (storage_versioning.rs:375),
 * `a_versions_listing_folds_prefixes_and_pages_through_every_generation` (471),
 * `a_versions_listing_refuses_a_page_token_it_cannot_read` (776),
 * `a_versions_page_token_is_a_cursor_that_survives_writes_between_pages` (804) and
 * `a_noncurrent_item_of_a_strict_versions_listing_carries_the_production_etag_of_its_generation` (1078). */
static FEMU_TEST_NOINLINE void test_strict_storage3_versions_listing(void) {
  s2_env_t s;
  char want[512];
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t a1 = s3_upload(&s, "a.txt", "1");
  uint64_t a2 = s3_upload(&s, "a.txt", "22");
  uint64_t c1 = s3_upload(&s, "c.txt", "3");
  snprintf(want, sizeof(want), "a.txt@%" PRIu64 ",c.txt@%" PRIu64, a2, c1);
  CHECK(s3_walk_is(&s, "", want));
  CHECK(s3_walk_is(&s, "versions=false", want));
  snprintf(want, sizeof(want), "a.txt@%" PRIu64 ",a.txt@%" PRIu64 ",c.txt@%" PRIu64, a1, a2, c1);
  CHECK(s3_walk_is(&s, "versions=true", want));
  CHECK(s3_list(&s, "versions=true", "") == 200U);
  CHECK(s3_has(&s, "items.0.timeDeleted") && !s3_has(&s, "items.1.timeDeleted"));
  /* Two generations of one object carry different etags. */
  const femu_json_val_t *body = s3_body(&s);
  CHECK(!femu_json_value_eq(s3_at(body, "items.0.etag"), s3_at(body, "items.1.etag")));
  snprintf(want, sizeof(want), "c.txt@%" PRIu64, c1);
  CHECK(s3_walk_is(&s, "versions=true&prefix=c", want));
  /* Paged one at a time, every generation once, in order. */
  snprintf(want, sizeof(want), "a.txt@%" PRIu64 ",a.txt@%" PRIu64 ",c.txt@%" PRIu64, a1, a2, c1);
  CHECK(s3_walk_is(&s, "versions=true&maxResults=1", want));
  CHECK(s3_list(&s, "versions=true&maxResults=1", "") == 200U);
  snprintf(want, sizeof(want), "i:%" PRIu64 ":a.txt", a2);
  CHECK(s3_str_is(&s, "nextPageToken", want));
  /* A token that does not read is a 400; an empty one is no token. */
  static const char *const k_bad[] = {"garbage", "3", "i%3Anotanumber%3Aa.txt", "i%3A12", "x%3A1%3Aa.txt", "i%3A-1%3Aa"};
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    CHECK(s3_list(&s, "versions=true", k_bad[i]) == 400U);
    CHECK(s3_str_is(&s, "error.message", "Invalid pageToken") && s3_str_is(&s, "error.errors.0.reason", "invalid"));
  }
  CHECK(s3_list(&s, "versions=true&pageToken=", "") == 200U);
  /* A `+` generation reads as Rust's `u64` does; a prefix cursor starts at that prefix. */
  snprintf(want, sizeof(want), "i%%3A%%2B%" PRIu64 "%%3Aa.txt", a2);
  CHECK(s3_list(&s, "versions=true", want) == 200U && s3_names_are(&s, "items", "a.txt,c.txt"));
  CHECK(s3_list(&s, "versions=true", "p%3Ab") == 200U && s3_names_are(&s, "items", "c.txt"));
  s2_close(&s);

  /* Folded and paged (471). */
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t d1 = s3_upload(&s, "dir%2Fa.txt", "1");
  uint64_t d2 = s3_upload(&s, "dir%2Fa.txt", "22");
  uint64_t d3 = s3_upload(&s, "dir%2Fb.txt", "3");
  uint64_t top = s3_upload(&s, "top.txt", "4");
  snprintf(want, sizeof(want), "top.txt@%" PRIu64 "|dir/", top);
  CHECK(s3_walk_is(&s, "versions=true&delimiter=%2F", want));
  CHECK(s3_walk_is(&s, "versions=true&delimiter=%2F&maxResults=1", want));
  CHECK(s3_list(&s, "versions=true&delimiter=%2F&maxResults=1", "") == 200U);
  snprintf(want, sizeof(want), "i:%" PRIu64 ":top.txt", top);
  CHECK(s3_str_is(&s, "nextPageToken", want) && s3_names_are(&s, "prefixes", "dir/") && !s3_has(&s, "items"));
  /* Unfolded, pages of two: every generation exactly once. */
  snprintf(want, sizeof(want), "dir/a.txt@%" PRIu64 ",dir/a.txt@%" PRIu64 ",dir/b.txt@%" PRIu64 ",top.txt@%" PRIu64, d1,
           d2, d3, top);
  CHECK(s3_walk_is(&s, "versions=true&maxResults=2", want));
  /* A page that ends before a prefix names the prefix as its cursor. */
  uint64_t b0 = s3_upload(&s, "b.txt", "5");
  CHECK(s3_list(&s, "versions=true&delimiter=%2F&maxResults=1", "") == 200U);
  CHECK(s3_str_is(&s, "nextPageToken", "p:dir/") && s3_names_are(&s, "items", "b.txt"));
  CHECK(s3_list(&s, "versions=true&delimiter=%2F&maxResults=1", "p%3Adir%2F") == 200U);
  CHECK(s3_names_are(&s, "prefixes", "dir/") && !s3_has(&s, "items"));
  snprintf(want, sizeof(want), "b.txt@%" PRIu64 ",top.txt@%" PRIu64 "|dir/", b0, top);
  CHECK(s3_walk_is(&s, "versions=true&delimiter=%2F&maxResults=1", want));
  s2_close(&s);

  /* The cursor survives writes between pages (804). */
  s3_open(&s);
  s3_set_versioning(&s, true);
  a1 = s3_upload(&s, "a.txt", "1");
  a2 = s3_upload(&s, "a.txt", "22");
  uint64_t b1 = s3_upload(&s, "b.txt", "3");
  c1 = s3_upload(&s, "c.txt", "4");
  CHECK(s3_list(&s, "versions=true&maxResults=1", "") == 200U);
  CHECK(s3_gen_of(s3_at(s3_body(&s), "items.0")) == a1);
  char token[256];
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  char q[64];
  CHECK(s3_object(&s, "DELETE", "a.txt", s3_gq(q, sizeof(q), a1), "") == 204U);
  char seen[512] = "";
  size_t at = 0U;
  while (token[0] != '\0') {
    CHECK(s3_list(&s, "versions=true&maxResults=1", token) == 200U);
    at += (size_t)snprintf(seen + at, sizeof(seen) - at, "%s%" PRIu64, at > 0U ? "," : "",
                           s3_gen_of(s3_at(s3_body(&s), "items.0")));
    snprintf(token, sizeof(token), "%s", s3_token(&s));
  }
  snprintf(want, sizeof(want), "%" PRIu64 ",%" PRIu64 ",%" PRIu64, a2, b1, c1);
  CHECK(strcmp(seen, want) == 0);
  s2_close(&s);
}

/* Ports `strict_versions_listing_honours_start_offset_end_offset_and_match_glob_on_every_generation`
 * (storage_versioning.rs:989) and `a_filtered_versions_page_token_resumes_inside_the_filtered_listing` (1052). */
static FEMU_TEST_NOINLINE void test_strict_storage3_versions_filters(void) {
  s2_env_t s;
  uint64_t gens[6][2];
  char query[256], want[512];
  s3_open(&s);
  s3_set_versioning(&s, true);
  s3_upload_twice(&s, gens);
  /* Names: a.txt b.txt dir/c.txt dir/d.txt dir2/e.txt zz.txt (bits 0..5). */
  static const struct {
    const char *extra;
    unsigned keep;
  } k_rows[] = {
      {"&startOffset=b.txt", 0x3EU},
      {"&endOffset=dir%2Fd.txt", 0x07U},
      {"&startOffset=b.txt&endOffset=zz.txt", 0x1EU},
      {"&matchGlob=dir%2F*", 0x0CU},
      {"&matchGlob=**.txt&startOffset=b&endOffset=dir2%2F", 0x0EU},
      {"", 0x3FU},
  };
  static const char *const k_paging[] = {"", "&maxResults=2", "&maxResults=1"};
  for (size_t p = 0U; p < 3U; p++) {
    for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
      snprintf(query, sizeof(query), "versions=true%s%s", k_rows[i].extra, k_paging[p]);
      CHECK(s3_walk_is(&s, query, s3_expected(gens, k_rows[i].keep)));
    }
  }
  CHECK(s3_walk_is(&s, "versions=true&delimiter=%2F&matchGlob=dir%2F%3F*", ""));
  /* A trailing star can match the empty suffix of a folded prefix. */
  CHECK(s3_walk_is(&s, "versions=true&delimiter=%2F&matchGlob=dir%2F*", "|dir/"));
  snprintf(want, sizeof(want), "%s|dir2/", s3_expected(gens, 0x20U));
  CHECK(s3_walk_is(&s, "versions=true&delimiter=%2F&startOffset=dir2%2F", want));
  /* A filtered page token resumes inside the filtered listing. */
  CHECK(s3_list(&s, "versions=true&matchGlob=dir%2F*&maxResults=1", "") == 200U);
  CHECK(s3_gen_of(s3_at(s3_body(&s), "items.0")) == gens[2][0]);
  char token[256];
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  CHECK(s3_list(&s, "versions=true&matchGlob=dir%2F*&maxResults=1", token) == 200U);
  CHECK(s3_gen_of(s3_at(s3_body(&s), "items.0")) == gens[2][1]);
  s2_close(&s);
}

/* Ports `strict_json_list_filters_follow_the_recorded_rows` (storage.rs:10446) and the `+N` page size (Rust's
 * `usize::from_str`). */
static FEMU_TEST_NOINLINE void test_strict_storage3_list_filters(void) {
  {
    s2_env_t s;
    s3_open(&s);
    CHECK(s3_list(&s, "versions=true&softDeleted=true&maxResults=0", "") == 400U);
    uint64_t root = s3_upload(&s, "root.txt", "x");
    (void)s3_upload(&s, "sub%2Fa.txt", "a");
    (void)s3_upload(&s, "other%2Fb.csv", "b");
    char item[64], query[128];
    snprintf(item, sizeof(item), "root.txt@%" PRIu64, root);
    const char *patterns[] = {"**%2F", "**.txt", "**%3F", "*%2F", "sub%2F*"};
    const char *expected[] = {"|other/,sub/", item, item, "|other/,sub/", "|sub/"};
    for (unsigned v = 0; v < 2; ++v) {
      for (size_t i = 0; i < 5; ++i) {
        snprintf(query, sizeof(query), "delimiter=%%2F&maxResults=1&matchGlob=%s%s", patterns[i], v ? "&versions=true" : "");
        CHECK(s3_list(&s, query, "") == 200U);
        CHECK(s3_has(&s, "nextPageToken") == (i == 0U || i == 3U));
        if (i == 0U || i == 3U) CHECK(s3_names_are(&s, "prefixes", "other/"));
        CHECK(s3_walk_is(&s, query, expected[i]));
      }
    }
    s2_close(&s);
  }
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    uint64_t gens[6][2];
    s3_open_profile(&s, strict != 0);
    s3_upload_twice(&s, gens);
    CHECK(s3_list(&s, "versions=true&includeFoldersAsPrefixes=true", "") == (strict ? 400U : 200U));
    CHECK(s3_list(&s, "versions=true&softDeleted=true", "") == (strict ? 400U : 200U));
    CHECK(s3_has(&s, "items") == !strict);
    if (strict) {
      CHECK(s3_list(&s, "includeFoldersAsPrefixes=false&softDeleted=false", "") == 200U && s3_has(&s, "items"));
      CHECK(s3_call(&s, "GET", S3_B "/o/a.txt?softDeleted=false", "") == 200U);
      CHECK(s3_list(&s, "matchGlob=*", "") == 200U && s3_names_are(&s, "items", "a.txt,b.txt,zz.txt"));
      CHECK(s3_list(&s, "softDeleted=true", "") == 200U && !s3_has(&s, "items"));
      CHECK(s3_call(&s, "GET", S3_B "/o/a.txt?softDeleted=true", "") == 404U);
      CHECK(s3_list(&s, "includeFoldersAsPrefixes=true", "") == 400U);
      CHECK(s3_list(&s, "includeFoldersAsPrefixes=true&delimiter=.", "") == 400U);
      CHECK(s3_list(&s, "includeFoldersAsPrefixes=true&delimiter=%2F&matchGlob=*%2F", "") == 200U);
      CHECK(s3_names_are(&s, "prefixes", "dir/,dir2/") && !s3_has(&s, "items"));
    }
    const char *all = "a.txt,b.txt,dir/c.txt,dir/d.txt,dir2/e.txt,zz.txt";
    CHECK(s3_list(&s, "startOffset=b.txt&endOffset=zz.txt", "") == 200U);
    CHECK(s3_names_are(&s, "items", strict ? "b.txt,dir/c.txt,dir/d.txt,dir2/e.txt" : all));
    CHECK(s3_list(&s, "matchGlob=dir%2F*", "") == 200U);
    CHECK(s3_names_are(&s, "items", strict ? "dir/c.txt,dir/d.txt" : all));
    CHECK(s3_list(&s, "matchGlob=**.txt", "") == 200U && s3_names_are(&s, "items", all));
    CHECK(s3_list(&s, "matchGlob=*.txt", "") == 200U);
    CHECK(s3_names_are(&s, "items", strict ? "a.txt,b.txt,zz.txt" : all));
    CHECK(s3_list(&s, "delimiter=%2F&matchGlob=dir2%2F%3F*", "") == 200U);
    CHECK(s3_has(&s, "prefixes") == !strict);
    /* Match the folded prefix itself. */
    CHECK(s3_list(&s, "delimiter=%2F&matchGlob=dir2%2F*", "") == 200U);
    CHECK(s3_names_are(&s, "prefixes", strict ? "dir2/" : "dir/,dir2/"));
    /* The offsets alone: the start is inclusive, the end exclusive. */
    CHECK(s3_list(&s, "startOffset=dir%2Fd.txt", "") == 200U);
    CHECK(s3_names_are(&s, "items", strict ? "dir/d.txt,dir2/e.txt,zz.txt" : all));
    CHECK(s3_list(&s, "endOffset=dir%2Fd.txt", "") == 200U);
    CHECK(s3_names_are(&s, "items", strict ? "a.txt,b.txt,dir/c.txt" : all));
    /* Without versioning, `versions=true` lists the live objects (filtered in strict). */
    CHECK(s3_list(&s, "versions=true&endOffset=b.txt", "") == 200U);
    CHECK(s3_names_are(&s, "items", strict ? "a.txt" : all));
    /* The page size: `+2` reads as 2 in both profiles; above 1000 is 1000; a size that is no number is the default. */
    CHECK(s3_list(&s, "maxResults=%2B2", "") == 200U);
    CHECK(s3_names_are(&s, "items", "a.txt,b.txt") && s3_str_is(&s, "nextPageToken", strict ? "b.txt" : "dir/c.txt"));
    CHECK(s3_list(&s, "maxResults=99999", "") == 200U && s3_names_are(&s, "items", all));
    CHECK(s3_list(&s, "maxResults=x", "") == 200U && s3_names_are(&s, "items", all));
    CHECK(s3_list(&s, "maxResults=%2B0", "") == 200U);
    CHECK(strict ? s2_body_is("{\n  \"kind\": \"storage#objects\"\n}\n") :
                   !s3_has(&s, "items") && s3_str_is(&s, "nextPageToken", "a.txt"));
    CHECK(s3_list(&s, "maxResults=2&prefix=dir", "") == 200U);
    CHECK(s3_names_are(&s, "items", "dir/c.txt,dir/d.txt") && s3_str_is(&s, "nextPageToken", strict ? "dir/d.txt" : "dir2/e.txt"));
    s2_close(&s);
  }
}

static void s3_put_names(s2_env_t *s, const char *const *names, size_t n) {
  for (size_t i = 0U; i < n; i++) {
    char target[160];
    size_t at = 0U;
    for (const char *p = names[i]; *p != '\0' && at + 4U < sizeof(target); p++) {
      if (*p == '/') {
        memcpy(target + at, "%2F", 3U);
        at += 3U;
      } else {
        target[at++] = *p;
      }
    }
    target[at] = '\0';
    (void)s3_upload(s, target, "fire");
  }
}

static void s3_gcs_zero_row(const char *objects, const char *delimiter, const char *cursor) {
  static const char *const k_direct[] = {"p/a", "p/d"};
  static const char *const k_nested[] = {"p/b/", "p/b/1", "p/b/2", "p/z/1"};
  bool direct = strcmp(objects, "direct") == 0 || strcmp(objects, "mixed") == 0;
  bool nested = strcmp(objects, "nested") == 0 || strcmp(objects, "mixed") == 0;
  bool slash = strcmp(delimiter, "slash") == 0;
  const char *query = slash ? "prefix=p%2F&maxResults=0&delimiter=%2F" : "prefix=p%2F&maxResults=0";
  const char *token = "";
  const char *next = direct ? "p/a" : nested && !slash ? "p/b/" : NULL;
  if (strcmp(cursor, "first") == 0) token = "p%2Fa";
  if (strcmp(cursor, "last") == 0) {
    token = "p%2Fd";
    if (direct) next = "p/d";
  }
  if (strcmp(cursor, "prefix") == 0) token = "p%2Fb%2F";
  if (strcmp(cursor, "nested") == 0) token = "p%2Fb%2F1";
  if (nested && !slash && strcmp(cursor, "prefix") == 0) next = "p/b/";
  if (nested && !slash && strcmp(cursor, "nested") == 0) next = "p/b/1";
  if (strcmp(cursor, "unknown") == 0) token = "p%2Fzz";

  s2_env_t s;
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "outside.txt", "x");
  if (direct) s3_put_names(&s, k_direct, sizeof(k_direct) / sizeof(k_direct[0]));
  if (nested) s3_put_names(&s, k_nested, sizeof(k_nested) / sizeof(k_nested[0]));
  CHECK(s3_list(&s, query, token) == 200U);
  CHECK(s3_str_is(&s, "kind", "storage#objects") && !s3_has(&s, "items"));
  if (slash && nested) CHECK(s3_names_are(&s, "prefixes", "p/b/,p/z/"));
  else CHECK(!s3_has(&s, "prefixes"));
  if (next != NULL) CHECK(s3_str_is(&s, "nextPageToken", next));
  else CHECK(!s3_has(&s, "nextPageToken"));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage3_gcs_zero_page(void) {
  FILE *table = fopen("verification/pict/storage-gcs-zero-page.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Objects\tDelimiter\tToken\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char objects[16], delimiter[16], token[16];
    CHECK(sscanf(line, "%15s %15s %15s", objects, delimiter, token) == 3);
    s3_gcs_zero_row(objects, delimiter, token);
    rows++;
  }
  CHECK(feof(table) && rows >= 11U);
  CHECK(fclose(table) == 0);

  /* Each stored object forms a distinct prefix, so the scan reaches the end of the allocation. */
  static const char *const k_names[] = {"p/b/1", "p/z/1"};
  s2_env_t s;
  s3_open_profile(&s, false);
  s3_put_names(&s, k_names, sizeof(k_names) / sizeof(k_names[0]));
  CHECK(s3_list(&s, "prefix=p%2F&maxResults=0&delimiter=%2F", "") == 200U);
  CHECK(s3_names_are(&s, "prefixes", "p/b/,p/z/") && !s3_has(&s, "nextPageToken") && !s3_has(&s, "items"));
  s2_close(&s);
}

static const char *const k_s3_trailing[] = {"tl/d1/", "tl/d1/a.txt", "tl/d2/a.txt", "tl/f.txt"};
static const char *const k_s3_paging[] = {"pg/a", "pg/b", "pg/c", "pg/d", "pg/e"};

/* Ports `strict_include_trailing_delimiter_lists_the_placeholder_as_item_and_prefix` (storage_obs_v41.rs:279),
 * `strict_pages_count_the_placeholder_and_its_prefix_once` (324), `the_emulator_profile_still_ignores_include_trailing_delimiter` (355; the no-delimiter case is in emulator_trailing) and
 * `strict_include_trailing_delimiter_works_with_a_match_glob` (997). */
static FEMU_TEST_NOINLINE void test_strict_storage3_trailing_delimiter(void) {
  s2_env_t s;
  s3_open(&s);
  s3_put_names(&s, k_s3_trailing, 4U);
  const char *base = "prefix=tl%2F&delimiter=%2F";
  char q[256];
  CHECK(s3_list(&s, base, "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/f.txt") && s3_names_are(&s, "prefixes", "tl/d1/,tl/d2/"));
  snprintf(q, sizeof(q), "%s&includeTrailingDelimiter=true", base);
  CHECK(s3_list(&s, q, "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/d1/,tl/f.txt") && s3_names_are(&s, "prefixes", "tl/d1/,tl/d2/"));
  /* Production writes `prefixes` before `items`. */
  const char *pre = strstr((const char *)g_s2.body.ptr, "\"prefixes\"");
  const char *its = strstr((const char *)g_s2.body.ptr, "\"items\"");
  CHECK(pre != NULL && its != NULL && pre < its);
  snprintf(q, sizeof(q), "%s&includeTrailingDelimiter=false", base);
  CHECK(s3_list(&s, q, "") == 200U && s3_names_are(&s, "items", "tl/f.txt"));
  /* Under the placeholder's own prefix the flag changes nothing. */
  CHECK(s3_list(&s, "prefix=tl%2Fd1%2F&delimiter=%2F", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/d1/,tl/d1/a.txt") && !s3_has(&s, "prefixes"));
  CHECK(s3_list(&s, "prefix=tl%2Fd1%2F&delimiter=%2F&includeTrailingDelimiter=true", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/d1/,tl/d1/a.txt") && !s3_has(&s, "prefixes"));
  /* The flag needs a delimiter (an empty one is none); any other value is refused. */
  CHECK(s3_list(&s, "prefix=tl%2F&includeTrailingDelimiter=true", "") == 400U);
  CHECK(s3_str_is(&s, "error.message", "delimiter field required if include_trailing_delimiter field is set to true"));
  CHECK(s3_str_is(&s, "error.errors.0.reason", "required"));
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=&includeTrailingDelimiter=true", "") == 400U);
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&includeTrailingDelimiter=TRUE", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/d1/,tl/f.txt"));
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&includeTrailingDelimiter=truee", "") == 400U);
  CHECK(s3_str_is(&s, "error.message", "unsupported JSON API list parameter: includeTrailingDelimiter"));
  CHECK(s3_str_is(&s, "error.errors.0.reason", "invalid"));
  CHECK(s3_list(&s, "prefix=tl%2F&includeTrailingDelimiter=1", "") == 400U);
  CHECK(s3_list(&s, "prefix=tl%2F&includeTrailingDelimiter=false", "") == 200U);
  /* Paged one entry at a time: the placeholder and its prefix are one entry. */
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&maxResults=1&includeTrailingDelimiter=true", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/d1/") && s3_names_are(&s, "prefixes", "tl/d1/"));
  CHECK(s3_str_is(&s, "nextPageToken", "tl/d1/"));
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&maxResults=1&includeTrailingDelimiter=true", "tl%2Fd1%2F") == 200U);
  CHECK(!s3_has(&s, "items") && s3_names_are(&s, "prefixes", "tl/d2/") && s3_str_is(&s, "nextPageToken", "tl/d2/"));
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&maxResults=1&includeTrailingDelimiter=true", "tl%2Fd2%2F") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/f.txt") && !s3_has(&s, "prefixes") && !s3_has(&s, "nextPageToken"));
  /* Without the flag the same prefix is one entry holding no item. */
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&maxResults=1", "") == 200U);
  CHECK(!s3_has(&s, "items") && s3_names_are(&s, "prefixes", "tl/d1/"));
  /* With a glob: the pair still lists; a rejected prefix also excludes its marker. */
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&matchGlob=tl%2F**&includeTrailingDelimiter=true", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/d1/,tl/f.txt") && s3_names_are(&s, "prefixes", "tl/d1/,tl/d2/"));
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&matchGlob=tl%2F**", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/f.txt"));
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&includeTrailingDelimiter=true&matchGlob=tl%2F*%2F%3F*", "") == 200U);
  CHECK(!s3_has(&s, "items") && !s3_has(&s, "prefixes"));
  /* A strict versions listing also includes the marker generation. */
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&includeTrailingDelimiter=true&versions=true", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/d1/,tl/f.txt"));
  s2_close(&s);

  /* A marker's later generations occupy separate slots without repeating its prefix. */
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t marker1 = s3_upload(&s, "dir%2F", "1");
  uint64_t marker2 = s3_upload(&s, "dir%2F", "2");
  (void)s3_upload(&s, "dir%2Fx", "3");
  const char *vq = "versions=true&delimiter=%2F&includeTrailingDelimiter=true&maxResults=1";
  CHECK(s3_list(&s, vq, "") == 200U);
  CHECK(s3_names_are(&s, "prefixes", "dir/") && s3_gen_of(s3_at(s3_body(&s), "items.0")) == marker1);
  char marker_token[128];
  snprintf(marker_token, sizeof(marker_token), "i%%3A%" PRIu64 "%%3Adir%%2F", marker2);
  char expected_token[128];
  snprintf(expected_token, sizeof(expected_token), "i:%" PRIu64 ":dir/", marker2);
  CHECK(s3_str_is(&s, "nextPageToken", expected_token));
  CHECK(s3_list(&s, vq, marker_token) == 200U);
  CHECK(!s3_has(&s, "prefixes") && !s3_has(&s, "nextPageToken"));
  CHECK(s3_gen_of(s3_at(s3_body(&s), "items.0")) == marker2);
  s2_close(&s);

  /* The emulator profile ignores the flag, whatever its value. */
  s3_open_profile(&s, false);
  s3_put_names(&s, k_s3_trailing, 4U);
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&includeTrailingDelimiter=true", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/f.txt"));
  CHECK(s3_list(&s, "prefix=tl%2F&includeTrailingDelimiter=true", "") == 200U);
  CHECK(s3_list(&s, "prefix=tl%2F&includeTrailingDelimiter=yes", "") == 200U);
  s2_close(&s);
}

static void s3_remove(s2_env_t *s, const char *name_enc) { CHECK(s3_object(s, "DELETE", name_enc, "", "") == 204U); }

/* Ports `strict_a_token_whose_entry_was_deleted_continues_after_it` (storage_obs_v41.rs:379),
 * `strict_a_token_naming_a_vanished_prefix_continues_after_it` (407) and
 * `strict_a_glob_listing_continues_after_a_deleted_token_entry` (422). */
static FEMU_TEST_NOINLINE void test_strict_storage3_list_resume(void) {
  s2_env_t s;
  char token[256];
  s3_open(&s);
  s3_put_names(&s, k_s3_paging, 5U);
  const char *q = "prefix=pg%2F&maxResults=2";
  CHECK(s3_list(&s, q, "") == 200U && s3_names_are(&s, "items", "pg/a,pg/b"));
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  CHECK(strcmp(token, "pg%2Fb") == 0);
  s3_remove(&s, "pg%2Fb");
  (void)s3_upload(&s, "pg%2Fbb", "inserted");
  CHECK(s3_list(&s, q, token) == 200U && s3_names_are(&s, "items", "pg/bb,pg/c"));
  s3_remove(&s, "pg%2Fbb");
  CHECK(s3_list(&s, q, token) == 200U && s3_names_are(&s, "items", "pg/c,pg/d"));
  /* The first entry of the next page is deleted. */
  CHECK(s3_list(&s, q, "") == 200U && s3_names_are(&s, "items", "pg/a,pg/c"));
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  s3_remove(&s, "pg%2Fd");
  CHECK(s3_list(&s, q, token) == 200U && s3_names_are(&s, "items", "pg/e") && !s3_has(&s, "nextPageToken"));
  /* Every entry after the page is deleted: an empty page, nothing is repeated. */
  CHECK(s3_list(&s, "prefix=pg%2F&maxResults=1", "") == 200U && s3_names_are(&s, "items", "pg/a"));
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  s3_remove(&s, "pg%2Fc");
  s3_remove(&s, "pg%2Fe");
  CHECK(s3_list(&s, "prefix=pg%2F&maxResults=1", token) == 200U && s3_body_eq(&s, "{\"kind\":\"storage#objects\"}"));
  /* A cursor beyond the prefix leaves no names. */
  CHECK(s3_list(&s, "prefix=pg%2F", "zz") == 200U && !s3_has(&s, "items"));
  CHECK(s3_list(&s, "prefix=pg%2F", "zzzz") == 200U && !s3_has(&s, "items"));
  CHECK(s3_list(&s, "prefix=pg%2F", "pg%2Fb") == 200U && !s3_has(&s, "items"));
  s2_close(&s);

  /* A prefix that vanished is skipped, not restarted. */
  s3_open(&s);
  s3_put_names(&s, k_s3_trailing, 4U);
  /* A glob resumes after the folded key. A skipped marker must not appear as an item. */
  const char *glob = "prefix=tl%2F&delimiter=%2F&matchGlob=tl%2F**&includeTrailingDelimiter=true&maxResults=1";
  CHECK(s3_list(&s, glob, "tl%2Fd1%2Fa.txt") == 200U);
  CHECK(s3_names_are(&s, "prefixes", "tl/d2/") && !s3_has(&s, "items") && strcmp(s3_token(&s), "tl%2Fd2%2F") == 0);
  CHECK(s3_list(&s, glob, "zz") == 200U && s3_body_eq(&s, "{\"kind\":\"storage#objects\"}"));
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&matchGlob=", "tl%2Fd1%2Fa.txt") == 200U);
  CHECK(s3_names_are(&s, "prefixes", "tl/d2/") && s3_names_are(&s, "items", "tl/f.txt"));
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&maxResults=1", "") == 200U);
  CHECK(s3_names_are(&s, "prefixes", "tl/d1/"));
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  s3_remove(&s, "tl%2Fd2%2Fa.txt");
  CHECK(s3_list(&s, "prefix=tl%2F&delimiter=%2F&maxResults=1", token) == 200U);
  CHECK(s3_names_are(&s, "items", "tl/f.txt") && !s3_has(&s, "prefixes") && !s3_has(&s, "nextPageToken"));
  s2_close(&s);

  /* The same holds with a glob. */
  s3_open(&s);
  s3_put_names(&s, k_s3_paging, 5U);
  CHECK(s3_list(&s, "matchGlob=pg%2F*&maxResults=2", "") == 200U);
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  s3_remove(&s, "pg%2Fc");
  CHECK(s3_list(&s, "matchGlob=pg%2F*&maxResults=2", token) == 200U && s3_names_are(&s, "items", "pg/d,pg/e"));
  s2_close(&s);

  /* The emulator accepts a current object or folded prefix as the next entry and restarts once it disappears. */
  s3_open_profile(&s, false);
  s3_put_names(&s, k_s3_paging, 5U);
  CHECK(s3_list(&s, q, "") == 200U && s3_names_are(&s, "items", "pg/a,pg/b"));
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  CHECK(s3_list(&s, q, token) == 200U && s3_names_are(&s, "items", "pg/c,pg/d"));
  s3_remove(&s, "pg%2Fc");
  CHECK(s3_list(&s, q, token) == 200U && s3_names_are(&s, "items", "pg/a,pg/b"));
  CHECK(s3_str_is(&s, "nextPageToken", "pg/d"));
  CHECK(s3_list(&s, q, "zz") == 200U && s3_names_are(&s, "items", "pg/a,pg/b"));

  const char *folded = "prefix=tl%2F&delimiter=%2F&maxResults=1";
  s3_put_names(&s, k_s3_trailing, 4U);
  CHECK(s3_list(&s, folded, "") == 200U && s3_names_are(&s, "prefixes", "tl/d1/"));
  snprintf(token, sizeof(token), "%s", s3_token(&s));
  CHECK(s3_list(&s, folded, token) == 200U && s3_names_are(&s, "prefixes", "tl/d2/"));
  s3_remove(&s, "tl%2Fd2%2Fa.txt");
  CHECK(s3_list(&s, folded, token) == 200U && s3_names_are(&s, "prefixes", "tl/d1/"));
  CHECK(s3_str_is(&s, "nextPageToken", "tl/f.txt"));
  CHECK(s3_list(&s, "prefix=missing%2F&maxResults=1", token) == 200U && s3_body_eq(&s, "{\"kind\":\"storage#objects\"}"));
  s2_close(&s);
}

/* Ports `strict_match_glob_longer_than_1024_bytes_is_refused` (storage_obs_v41.rs:468),
 * `strict_match_glob_with_an_unterminated_class_or_brace_is_refused` (508),
 * `strict_match_glob_double_star_slash_matches_zero_directories_and_empty_is_no_filter` (537) and
 * `the_emulator_profile_ignores_a_malformed_or_long_match_glob` (551). */
static FEMU_TEST_NOINLINE void test_strict_storage3_list_glob(void) {
  static const char *const k_names[] = {"gl/a.txt", "gl/ab.txt", "gl/sub/c.txt", "md/plain.txt"};
  static char query[9000];
  char want[200];
  s2_env_t s;
  s3_open(&s);
  s3_put_names(&s, k_names, 4U);
  static const size_t k_lengths[] = {1024U, 1025U, 2048U, 4096U, 8000U};
  for (size_t i = 0U; i < 5U; i++) {
    size_t at = (size_t)snprintf(query, sizeof(query), "matchGlob=gl%%2F");
    for (size_t k = 0U; k < k_lengths[i] - 3U; k++) query[at++] = 'a';
    query[at] = '\0';
    if (k_lengths[i] == 1024U) {
      CHECK(s3_list(&s, query, "") == 200U && s3_body_eq(&s, "{\"kind\":\"storage#objects\"}"));
    } else {
      CHECK(s3_list(&s, query, "") == 400U);
      snprintf(want, sizeof(want),
               "Maximum length of the glob pattern is 1024 bytes in UTF-8 encoding, but glob was %zu bytes long.",
               k_lengths[i]);
      CHECK(s3_str_is(&s, "error.message", want) && s3_str_is(&s, "error.errors.0.reason", "invalid"));
    }
  }
  /* Bytes, not characters: 400 characters of 3 bytes are 1200 bytes. */
  size_t at = (size_t)snprintf(query, sizeof(query), "matchGlob=");
  for (size_t k = 0U; k < 400U; k++) at += (size_t)snprintf(query + at, sizeof(query) - at, "%%E3%%81%%82");
  CHECK(s3_list(&s, query, "") == 400U);
  CHECK(s3_str_is(&s, "error.message",
                  "Maximum length of the glob pattern is 1024 bytes in UTF-8 encoding, but glob was 1200 bytes long."));
  CHECK(s3_list(&s, "matchGlob=gl%2F%5Ba", "") == 400U);
  CHECK(s3_str_is(&s, "error.message",
                  "Glob pattern character class has no closing ']' for opening '[' at index 3. Either add a closing ']' "
                  "or use '\\[' to match a literal '['."));
  CHECK(s3_list(&s, "matchGlob=gl%2F%7Ba%2Cb", "") == 400U);
  CHECK(s3_str_is(&s, "error.message",
                  "Glob pattern brace expansion opening '{' at index 3 has no closing '}'. Use '\\{' to match a literal "
                  "'{'."));
  CHECK(s3_str_is(&s, "error.errors.0.reason", "invalid"));
  /* A refused glob is refused before `maxResults=0` answers. */
  CHECK(s3_list(&s, "matchGlob=gl%2F%5Ba&maxResults=0", "") == 400U);
  /* A trailing escape is accepted and matches nothing. */
  CHECK(s3_list(&s, "matchGlob=gl%2Fa%5C", "") == 200U && s3_body_eq(&s, "{\"kind\":\"storage#objects\"}"));
  /* `**` followed by a slash may match no directory; an empty glob filters nothing. */
  at = (size_t)snprintf(query, sizeof(query), "matchGlob=gl%%2F");
  for (size_t k = 0U; k < 8U; k++) at += (size_t)snprintf(query + at, sizeof(query) - at, "**%%2F");
  snprintf(query + at, sizeof(query) - at, "c.txt");
  CHECK(s3_list(&s, query, "") == 200U && s3_names_are(&s, "items", "gl/sub/c.txt"));
  CHECK(s3_list(&s, "matchGlob=gl%2F**%2Fa.txt", "") == 200U && s3_names_are(&s, "items", "gl/a.txt"));
  CHECK(s3_list(&s, "matchGlob=", "") == 200U);
  CHECK(s3_names_are(&s, "items", "gl/a.txt,gl/ab.txt,gl/sub/c.txt,md/plain.txt"));
  CHECK(s3_list(&s, "matchGlob=gl%2Fa%7B,b%7D.txt", "") == 200U && s3_names_are(&s, "items", "gl/a.txt,gl/ab.txt"));
  /* The glob composes with the prefix: both must hold. */
  CHECK(s3_list(&s, "prefix=md&matchGlob=gl%2F**", "") == 200U && !s3_has(&s, "items"));
  s2_close(&s);

  /* The emulator profile ignores `matchGlob`, so none of its limits or syntax errors apply to it. */
  s3_open_profile(&s, false);
  s3_put_names(&s, k_names, 4U);
  CHECK(s3_list(&s, "matchGlob=gl%2F%5Ba", "") == 200U);
  CHECK(s3_names_are(&s, "items", "gl/a.txt,gl/ab.txt,gl/sub/c.txt,md/plain.txt"));
  at = (size_t)snprintf(query, sizeof(query), "matchGlob=");
  for (size_t k = 0U; k < 2000U; k++) query[at++] = 'a';
  query[at] = '\0';
  CHECK(s3_list(&s, query, "") == 200U);
  CHECK(s3_names_are(&s, "items", "gl/a.txt,gl/ab.txt,gl/sub/c.txt,md/plain.txt"));
  s2_close(&s);
}

/* --- Object ACLs, the public URL, declared checksums and the download-token cap --- */

/* `GET /{bucket}/{name}` (the public URL) with no credential at all. */
static uint16_t s3_anonymous_get(s2_env_t *s, const char *bucket, const char *name) {
  static const s2_hdr_t k_none[] = {{"Authorization", NULL}};
  char target[256];
  snprintf(target, sizeof(target), "/%s/%s", bucket, name);
  return s2_send(s, "GET", target, k_none, 1U);
}

static uint16_t s3_make_public(s2_env_t *s, const char *bucket, const char *name, bool long_spelling) {
  char target[256];
  snprintf(target, sizeof(target), "%s/b/%s/o/%s/acl", long_spelling ? "/storage/v1" : "", bucket, name);
  return s3_call(s, "POST", target, "{\"entity\":\"allUsers\",\"role\":\"READER\"}");
}

static bool s3_is_public(s2_env_t *s, const char *name) { return s3_anonymous_get(s, S3_BUCKET, name) == 200U; }

/* Ports `strict_refuses_an_anonymous_read_of_a_private_object_by_its_public_url` (storage_permissive_gaps.rs:547),
 * `the_emulator_profile_serves_the_public_url_to_anyone` (572),
 * `make_public_opens_the_public_url_until_the_object_is_overwritten` (581),
 * `only_all_users_reader_makes_an_object_public` (603) and `the_refusal_names_both_ways_to_make_an_object_public`
 * (853). Allow and deny, another object, another bucket, and a new generation. */
static FEMU_TEST_NOINLINE void test_strict_storage3_public_url(void) {
  for (int long_spelling = 0; long_spelling <= 1; long_spelling++) {
    s2_env_t s;
    char want[64];
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    (void)s3_upload_to(&s, "other-bucket", "a.txt", "other");
    /* Private: an anonymous read is refused, whether or not the object exists, and leaks no byte. */
    CHECK(s3_anonymous_get(&s, S3_BUCKET, "a.txt") == 403U);
    CHECK(s2_body_has("<Code>AccessDenied</Code>") && s2_body_has("storage.objects.get") && !s2_body_has("hello"));
    CHECK(s2_body_has("makePublic") && s2_body_has("storage.publicBuckets") && s2_body_has(S3_BUCKET));
    CHECK(g_s2.ct != NULL && strncmp(g_s2.ct, "application/xml", 15U) == 0);
    CHECK(s3_anonymous_get(&s, S3_BUCKET, "missing.txt") == 403U);
    /* A caller who proves who it is reads it. */
    CHECK(s2_send(&s, "GET", "/" S3_BUCKET "/a.txt", NULL, 0U) == 200U && s2_body_is("hello"));
    /* makePublic: the ACL entry answers, counts as a metadata update, and opens the public URL. */
    (void)s3_drain();
    CHECK(s3_make_public(&s, S3_BUCKET, "a.txt", long_spelling != 0) == 200U);
    CHECK(s3_str_is(&s, "kind", "storage#objectAccessControl") && s3_str_is(&s, "entity", "allUsers") &&
          s3_str_is(&s, "role", "READER") && s3_str_is(&s, "object", "a.txt") && s3_str_is(&s, "bucket", S3_BUCKET));
    CHECK(s3_str_is(&s, "selfLink", "http://127.0.0.1:9199/storage/v1/b/" S3_BUCKET "/o/a.txt/acl/allUsers"));
    uint64_t gen = s3_gen_of(s3_body(&s));
    snprintf(want, sizeof(want), "metadata:%" PRIu64, gen);
    CHECK(s3_events_are(want));
    CHECK(s3_object(&s, "GET", "a.txt", "", "") == 200U && s3_str_is(&s, "metageneration", "2"));
    CHECK(!s3_has(&s, "publicRead"));
    CHECK(s3_anonymous_get(&s, S3_BUCKET, "a.txt") == 200U && s2_body_is("hello"));
    /* Another object, and the same name in another bucket, stay private. */
    (void)s3_upload(&s, "b.txt", "bee");
    CHECK(s3_anonymous_get(&s, S3_BUCKET, "b.txt") == 403U);
    CHECK(s3_anonymous_get(&s, "other-bucket", "a.txt") == 403U && s2_body_has("AccessDenied"));
    /* A new generation of the object starts private again. */
    (void)s3_upload(&s, "a.txt", "hello2");
    CHECK(s3_anonymous_get(&s, S3_BUCKET, "a.txt") == 403U && !s2_body_has("hello"));
    s2_close(&s);
  }
  /* Only `allUsers` `READER` makes an object public. */
  static const char *const k_not_public[] = {"{\"entity\":\"allAuthenticatedUsers\",\"role\":\"READER\"}",
                                             "{\"entity\":\"user-alice@example.com\",\"role\":\"READER\"}",
                                             "{\"entity\":\"allUsers\",\"role\":\"OWNER\"}"};
  for (size_t i = 0U; i < 3U; i++) {
    s2_env_t s;
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    CHECK(s3_call(&s, "POST", "/b/" S3_BUCKET "/o/a.txt/acl", k_not_public[i]) == 200U);
    CHECK(!s3_is_public(&s, "a.txt"));
    s2_close(&s);
  }
  /* The emulator accepts the ACL insert without setting the public flag. */
  s2_env_t s;
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "a.txt", "hello");
  CHECK(s3_anonymous_get(&s, S3_BUCKET, "a.txt") == 200U && s2_body_is("hello"));
  CHECK(s3_make_public(&s, S3_BUCKET, "a.txt", false) == 200U);
  CHECK(s3_object(&s, "GET", "a.txt", "", "") == 200U && s3_str_is(&s, "metageneration", "2"));
  CHECK(s3_call(&s, "DELETE", "/b/" S3_BUCKET "/o/a.txt/acl/allUsers", "") == 501U);
  CHECK(s3_call(&s, "DELETE", S3_B "/o/a.txt/acl/allUsers", "") == 501U);
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_STRICT);
  CHECK(!s3_is_public(&s, "a.txt"));
  s2_close(&s);
}

/* Ports `an_acl_entry_cloud_storage_does_not_know_is_a_400_under_strict` (storage_permissive_gaps.rs:632) and the
 * uniform-access read of `strict_v3_ubla_acl_follows_bucket_creation_patch_reset_and_restore` (storage_cors.rs:1600),
 * with control characters and NUL in the entity. */
static FEMU_TEST_NOINLINE void test_strict_storage3_acl_refusals(void) {
  static const char *const k_invalid[] = {
      "{\"entity\":\"bogus\",\"role\":\"READER\"}",          "{\"entity\":\"allUsers\",\"role\":\"WRITER\"}",
      "{\"entity\":\"allUsers\",\"role\":\"reader\"}",       "{\"entity\":\"user-\",\"role\":\"READER\"}",
      "{\"entity\":\"project-owners-\",\"role\":\"READER\"}", "{\"entity\":\"project-admins-demo\",\"role\":\"READER\"}",
      "{\"entity\":\"allusers\",\"role\":\"READER\"}",       "{\"entity\":\"allUsers\\u0000\",\"role\":\"READER\"}",
      "{\"entity\":\"allUsers \",\"role\":\"READER\"}",      "{\"entity\":\"allUsers\",\"role\":\"READER\\n\"}",
      "{\"entity\":\"\",\"role\":\"READER\"}"};
  for (size_t i = 0U; i < sizeof(k_invalid) / sizeof(k_invalid[0]); i++) {
    s2_env_t s;
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    CHECK(s3_call(&s, "POST", "/b/" S3_BUCKET "/o/a.txt/acl", k_invalid[i]) == 400U);
    CHECK(s3_str_is(&s, "error.errors.0.reason", "invalid") && s3_str_is(&s, "error.message", "Invalid argument"));
    CHECK(!s3_is_public(&s, "a.txt"));
    CHECK(s3_object(&s, "GET", "a.txt", "", "") == 200U && s3_str_is(&s, "metageneration", "1"));
    s2_close(&s);
  }
  static const char *const k_missing[] = {"", "{}", "{\"entity\":\"allUsers\"}", "{\"role\":\"READER\"}", "not json",
                                          "[]", "{\"entity\":1,\"role\":\"READER\"}"};
  for (size_t i = 0U; i < sizeof(k_missing) / sizeof(k_missing[0]); i++) {
    s2_env_t s;
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    CHECK(s3_call(&s, "POST", "/b/" S3_BUCKET "/o/a.txt/acl", k_missing[i]) == 400U);
    CHECK(s3_str_is(&s, "error.errors.0.reason", "required") && s3_str_is(&s, "error.message", "Required"));
    s2_close(&s);
  }
  static const char *const k_entities[] = {"allUsers",
                                           "allAuthenticatedUsers",
                                           "user-alice@example.com",
                                           "group-team@example.com",
                                           "domain-example.com",
                                           "project-owners-demo-app",
                                           "project-editors-demo-app",
                                           "project-viewers-demo-app"};
  for (size_t i = 0U; i < sizeof(k_entities) / sizeof(k_entities[0]); i++) {
    s2_env_t s;
    char body[160];
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    snprintf(body, sizeof(body), "{\"entity\":\"%s\",\"role\":\"OWNER\"}", k_entities[i]);
    CHECK(s3_call(&s, "POST", "/b/" S3_BUCKET "/o/a.txt/acl", body) == 200U);
    CHECK(s3_str_is(&s, "entity", k_entities[i]) && s3_str_is(&s, "role", "OWNER"));
    s2_close(&s);
  }
  s2_env_t s;
  s3_open(&s);
  /* A missing object is a 404 before the entry is read; a name Cloud Storage cannot hold is refused. */
  CHECK(s3_call(&s, "POST", "/b/" S3_BUCKET "/o/missing.txt/acl", "{\"entity\":\"bogus\"}") == 404U);
  CHECK(s3_call(&s, "POST", "/b/Bad_Bucket/o/a.txt/acl", "{\"entity\":\"allUsers\",\"role\":\"READER\"}") == 400U);
  /* The legacy ACL read: refused under uniform bucket-level access, which a bucket PATCH turns on and off. */
  (void)s3_upload(&s, "a.txt", "hello");
  uint16_t plain = s3_call(&s, "GET", S3_B "/o/a.txt/acl", "");
  CHECK(plain != 400U);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":true}}}") == 200U);
  const femu_json_val_t *ubla = s3_at(s3_body(&s), "iamConfiguration.uniformBucketLevelAccess.enabled");
  CHECK(ubla != NULL && ubla->kind == FEMU_JSON_BOOL && ubla->u.bool_val);
  CHECK(s3_call(&s, "GET", S3_B "/o/a.txt/acl", "") == 400U);
  CHECK(s3_str_is(&s, "error.errors.0.reason", "invalid"));
  CHECK(s3_str_is(&s, "error.message",
                  "Cannot get legacy ACL for an object when uniform bucket-level access is enabled. Read more at "
                  "https://cloud.google.com/storage/docs/uniform-bucket-level-access"));
  /* Another bucket is not under uniform access. */
  (void)s3_upload_to(&s, "other-bucket", "a.txt", "x");
  CHECK(s3_call(&s, "GET", "/storage/v1/b/other-bucket/o/a.txt/acl", "") == plain);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":false}}}") == 200U);
  CHECK(s3_call(&s, "GET", S3_B "/o/a.txt/acl", "") == plain);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":true}}") == 400U);
  s2_close(&s);
}

static uint16_t s3_multipart(s2_env_t *s, const char *query, const char *resource, const char *data) {
  static const s2_hdr_t k_multi[] = {{"Content-Type", "multipart/related; boundary=BB"}};
  char target[256], body[1024];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=multipart%s", query);
  int n = snprintf(body, sizeof(body),
                   "--BB\r\nContent-Type: application/json\r\n\r\n%s\r\n--BB\r\nContent-Type: text/plain\r\n\r\n%s\r\n"
                   "--BB--\r\n",
                   resource, data);
  return s2_send_body(s, S2_START, "POST", target, k_multi, 1U, body, (size_t)n);
}

static void s3_upload_event_row(bool strict, const char *upload, const char *lifecycle) {
  bool replace = strcmp(lifecycle, "New") != 0;
  bool versioned = strcmp(lifecycle, "Versioned") == 0;
  bool media = strcmp(upload, "Media") == 0;
  bool empty = strcmp(upload, "MultipartEmpty") == 0;
  bool value = strcmp(upload, "MultipartValue") == 0;
  const char *resource = empty ? "{\"contentDisposition\":\"\"}" :
                         value ? "{\"contentDisposition\":\"attachment\"}" : "{}";
  s2_env_t s;
  s3_open_profile(&s, strict);
  if (versioned) s3_set_versioning(&s, true);
  uint64_t old = 0U;
  const char *name = "event-disposition.txt";
  if (replace) {
    CHECK(s3_multipart(&s, "&name=event-disposition.txt", "{\"contentDisposition\":\"\"}", "old") == 200U);
    old = s3_gen_of(s3_body(&s));
    CHECK(g_s3_event_count == 1U && g_s3_events[0].empty_disposition);
    (void)s3_drain();
  }
  if (replace) {
    s.e.svc.on_trigger_batch_abort = s3_abort_events;
    s.e.svc.on_trigger_batch_commit = s3_commit_events;
    for (size_t failure = 0U; failure < (versioned ? 3U : 1U); failure++) {
      g_s3_abort_count = 0U;
      g_s3_commit_count = 0U;
      g_s3_reject_event = failure == 0U ? 0U : failure == 1U ? 3U : UINT8_MAX;
      size_t original_limit = s.e.arena.max_total_bytes;
      if (failure == 2U) g_s3_bound_after_finalize = &s.e.arena;
      uint16_t status = s3_multipart(&s, "&name=event-disposition.txt", resource, "rejected");
      s.e.arena.max_total_bytes = original_limit;
      g_s3_bound_after_finalize = NULL;
      g_s3_reject_event = UINT8_MAX;
      if (failure == 2U) CHECK(s.e.arena.allocation_failed);
      CHECK(status == 500U && g_s3_event_count == 0U && g_s3_abort_count == 1U);
      CHECK(g_s3_commit_count == 0U);
      CHECK(s3_media_is(&s, name, "", "old"));
      CHECK(s3_object(&s, "GET", name, "", "") == 200U && s3_gen_of(s3_body(&s)) == old);
      CHECK(s.e.svc.next_storage_gen == old + 1U);
      CHECK(s3_list(&s, "versions=true", "") == 200U);
      CHECK(s3_names_are(&s, "items", name));
    }
  }
  uint64_t live;
  if (media) {
    live = s3_upload(&s, name, "new");
  } else {
    CHECK(s3_multipart(&s, "&name=event-disposition.txt", resource, "new") == 200U);
    live = s3_gen_of(s3_body(&s));
  }
  CHECK(live > old && g_s3_event_count == (replace ? 2U : 1U));
  s3_event_t finalized = g_s3_events[replace && !versioned ? 1U : 0U];
  CHECK(finalized.kind == 0U && finalized.generation == live);
  CHECK(strcmp(finalized.md5, "Iq9kXRhZy1ym2gxITx836g==") == 0);
  CHECK(finalized.has_disposition == (value || empty));
  CHECK(finalized.empty_disposition == empty);
  if (replace) {
    CHECK(g_s3_commit_count == 1U && live == old + 1U);
    s3_event_t replaced = g_s3_events[versioned ? 1U : 0U];
    CHECK(replaced.kind == (versioned ? 3U : 1U) && replaced.generation == old);
    CHECK(replaced.has_deleted == versioned && replaced.empty_disposition);
    CHECK(strcmp(replaced.md5, "FJYD5sA1FjYqjaI/Yk25RQ==") == 0);
  }
  s2_close(&s);
}

static void s3_version_config_oom(bool strict) {
  s2_env_t s;
  s3_open_profile(&s, strict);
  uint64_t old = s3_upload(&s, "config-oom.txt", "old");
  CHECK(old != 0U);

  /* A retained bucket configuration can require more arena space than a short upload. */
  char config[32768];
  const char prefix[] = "{\"versioning\":true,\"labels\":{\"saved\":\"";
  const char suffix[] = "\"}}";
  memcpy(config, prefix, sizeof(prefix) - 1U);
  memset(config + sizeof(prefix) - 1U, 'x', sizeof(config) - sizeof(prefix) - sizeof(suffix) + 1U);
  memcpy(config + sizeof(config) - sizeof(suffix), suffix, sizeof(suffix));
  CHECK(femu_btree_upsert(&s.e.svc.storage_store, femu_slice_from_cstr("bkt/" S3_BUCKET),
                         femu_slice_from_cstr(config), NULL) == FEMU_STORE_OK);
  (void)s3_drain();
  s.e.svc.on_trigger_batch_commit = s3_commit_events;
  g_s3_commit_count = 0U;

  femu_arena_t original = s.e.arena;
  CHECK(femu_arena_init_bounded(&s.e.arena, 16384U, 16384U));
  static const s2_hdr_t headers[] = {{"content-type", "text/plain"}};
  uint16_t status = s2_send_body(&s, S2_START, "POST",
      "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=config-oom.txt", headers, 1U, "replacement", 11U);
  CHECK(s.e.arena.allocation_failed);
  femu_arena_destroy(&s.e.arena);
  s.e.arena = original;

  CHECK(status == 500U && g_s3_event_count == 0U && g_s3_commit_count == 0U);
  CHECK(s.e.svc.next_storage_gen == old + 1U);
  CHECK(s3_media_is(&s, "config-oom.txt", "", "old"));
  uint64_t live = s3_upload(&s, "config-oom.txt", "replacement");
  CHECK(live == old + 1U && g_s3_commit_count == 1U);
  CHECK(g_s3_event_count == 2U && g_s3_events[1].kind == 3U);
  char query[64];
  CHECK(s3_media_is(&s, "config-oom.txt", s3_gq(query, sizeof(query), old), "old"));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage3_upload_event_disposition(void) {
  FILE *table = fopen("verification/pict/storage-gcs-upload-events.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tUpload\tLifecycle\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], upload[24], lifecycle[16];
    CHECK(sscanf(line, "%15s %23s %15s", profile, upload, lifecycle) == 3);
    s3_upload_event_row(strcmp(profile, "Strict") == 0, upload, lifecycle);
    rows++;
  }
  CHECK(feof(table) && rows >= 12U);
  CHECK(fclose(table) == 0);
  s3_version_config_oom(false);
  s3_version_config_oom(true);
}


/* Ports `predefined_acl_public_read_on_an_upload_makes_the_object_public` (storage_permissive_gaps.rs:728),
 * `a_copy_or_rewrite_is_private_unless_it_asks_for_a_public_destination` (1639),
 * `a_multipart_upload_whose_resource_carries_an_all_users_reader_acl_is_public` (1676) and
 * `make_private_and_a_deleted_all_users_entry_end_the_public_bit` (1740). */
static FEMU_TEST_NOINLINE void test_strict_storage3_acl_requests(void) {
  s2_env_t s;
  /* Token, destination and generation guard, including the three observed retries. */
  static const struct { const char *token, *name, *guard; unsigned status; } retries[] = {
      {"a", "one", "&ifGenerationMatch=0", 200}, {"b", "one", "&ifGenerationMatch=0", 412},
      {NULL, "one", "&ifGenerationMatch=0", 412}, {NULL, "two", "", 200}, {"b", "two", "", 200},
      {"a", "one", "", 200}, {"a", "two", "&ifGenerationMatch=0", 200}};
  for (size_t i = 0; i < sizeof(retries) / sizeof(retries[0]); ++i) {
    s3_open(&s);
    const char *base = "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=";
    char target[256];
    snprintf(target, sizeof(target), "%sone&ifGenerationMatch=0", base);
    s2_hdr_t token = {"X-Goog-GCS-Idempotency-Token", "a"};
    CHECK(s2_send_body(&s, S2_START, "POST", target, &token, 1, "data", 4) == 200U);
    uint64_t gen = s3_gen_of(s3_body(&s));
    token.value = retries[i].token;
    snprintf(target, sizeof(target), "%s%s%s", base, retries[i].name, retries[i].guard);
    CHECK(s2_send_body(&s, S2_START + 1, "POST", target, &token, 1, "data", 4) == retries[i].status);
    if (i == 0) {
      CHECK(gen && s3_gen_of(s3_body(&s)) == gen);
      strcat(target, "&ifMetagenerationMatch=99");
      CHECK(s2_send_body(&s, S2_START + 2, "POST", target, &token, 1, "data", 4) == 412U);
    }
    CHECK(g_s3_event_count == (i < 3 ? 1U : i == 5 ? 3U : 2U));
    s2_close(&s);
  }
  s3_open(&s);
  const s2_hdr_t start[] = {{"x-goog-resumable", "start"}, {"x-goog-if-generation-match", "0"},
                            {"x-goog-meta-note", "saved"}, {"Cache-Control", "no-cache"}, {"x-goog-storage-class", "NEARLINE"}};
  char path[1024];
  for (unsigned i = 0; i < 2; ++i) {
    CHECK(s2_send(&s, "POST", "/" S3_BUCKET "/folder/xml", start, 5U) == 201U);
    const char *url = s2_header("location");
    CHECK(url && strncmp(url, "http://127.0.0.1:9199/", 22) == 0);
    snprintf(path, sizeof(path), "%s", url + 21);
    CHECK(s3_call(&s, "PUT", path, i ? "overwrite" : "xmlresdata") == (i ? 412U : 200U));
  }
  CHECK(s3_call(&s, "GET", S3_B "/o/folder%2Fxml", "") == 200U);
  CHECK(s3_str_is(&s, "metadata.note", "saved") && s3_str_is(&s, "cacheControl", "no-cache"));
  CHECK(s3_str_is(&s, "storageClass", "NEARLINE"));
  CHECK(s3_call(&s, "GET", S3_B "/o/folder%2Fxml?alt=media", "") == 200U && s2_body_is("xmlresdata"));
  s2_close(&s);
  const struct { bool range, standard, conflict; } cases[] = {
      {0, 0, 1}, {0, 0, 0}, {1, 1, 0}, {0, 1, 1}, {1, 0, 1}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    s3_open(&s);
    CHECK(s3_call(&s, "PATCH", S3_B, "{\"storageClass\":\"NEARLINE\"}") == 200U);
    s2_hdr_t headers[4] = {start[0], start[1]};
    size_t count = 2U;
    if (cases[i].range) headers[count++] = (s2_hdr_t){"x-goog-content-length-range", "1,1000"};
    if (cases[i].standard) headers[count++] = (s2_hdr_t){"x-goog-storage-class", "STANDARD"};
    CHECK(s2_send(&s, "POST", "/" S3_BUCKET "/race", headers, count) == 201U);
    CHECK(s2_header("location") != NULL);
    snprintf(path, sizeof(path), "%s", s2_header("location") + 21);
    if (cases[i].conflict) {
      CHECK(s3_upload(&s, "race", "first"));
      CHECK(s3_call(&s, "PUT", path, "AAAA") == 412U);
      CHECK(s3_call(&s, "DELETE", S3_B "/o/race", "") == 204U);
    }
    CHECK(s3_call(&s, "PUT", path, "BBBB") == 200U);
    CHECK(s3_call(&s, "GET", S3_B "/o/race?alt=media", "") == 200U && s2_body_is("BBBB"));
    CHECK(s3_call(&s, "GET", S3_B "/o/race", "") == 200U);
    CHECK(s3_str_is(&s, "storageClass", cases[i].standard ? "STANDARD" : "NEARLINE"));
    s2_close(&s);
  }
  s3_open(&s);
  char large[257];
  memset(large, 'a', 256);
  large[256] = 0;
  const s2_hdr_t oversized[] = {start[0], {"Content-Type", large}};
  CHECK(s2_send(&s, "POST", "/" S3_BUCKET "/large", oversized, 2U) == 400U);
  s2_close(&s);

  s2_make_keys();
  s2_open_with_key(&s);
  s2_url_t signed_url;
  const s2_hdr_t signed_start[] = {{"host", S2_HOST}, start[0]};
  const s2_hdr_t sent[] = {{"authorization", NULL}, start[0], {"x-goog-content-length-range", "1,1000"}};
  s2_sign(&signed_url, &g_s2_key, S2_EMAIL, "POST", "signed", S2_DATE, "3600", signed_start, 2U);
  CHECK(s2_send(&s, "POST", signed_url.target, sent, 3U) == 201U);
  CHECK(s2_header("location") && !strncmp(s2_header("location"), "http://" S2_HOST "/", 22));
  snprintf(path, sizeof(path), "%s", s2_header("location") + 21);
  CHECK(s2_put(&s, path, NULL, 0U, "signed") == 200U);
  s2_close(&s);

  s3_open(&s);
  CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=media.txt&predefinedAcl=publicRead",
                "hello") == 200U);
  CHECK(s3_is_public(&s, "media.txt"));
  CHECK(s3_multipart(&s, "&name=multi.txt&predefinedAcl=publicRead", "{}", "hello") == 200U);
  CHECK(s3_is_public(&s, "multi.txt"));
  /* The resumable session URL repeats the start query, `predefinedAcl` included. */
  CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=resumable&name=resumable.txt&predefinedAcl=publicRead",
                "{}") == 200U);
  const char *location = s2_header("location");
  CHECK(location != NULL && strncmp(location, "http://127.0.0.1:9199", 21U) == 0);
  char session[512];
  snprintf(session, sizeof(session), "%s", location + 21);
  CHECK(s3_call(&s, "PUT", session, "hello") == 200U);
  CHECK(s3_is_public(&s, "resumable.txt"));
  CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=private.txt&predefinedAcl=private",
                "hello") == 200U);
  CHECK(!s3_is_public(&s, "private.txt"));
  CHECK(s3_call(&s, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=plain.txt", "hello") == 200U);
  CHECK(!s3_is_public(&s, "plain.txt"));
  /* A multipart resource's `acl`: public iff it holds `allUsers` `READER`; it wins over the query. */
  static const struct {
    const char *name, *resource;
    bool pub;
  } k_resources[] = {
      {"r-public.txt", "{\"acl\":[{\"entity\":\"allUsers\",\"role\":\"READER\"}]}", true},
      {"r-owner.txt", "{\"acl\":[{\"entity\":\"user-a@b.c\",\"role\":\"OWNER\"}]}", false},
      {"r-all-owner.txt", "{\"acl\":[{\"entity\":\"allUsers\",\"role\":\"OWNER\"}]}", false},
      {"r-user-reader.txt", "{\"acl\":[{\"entity\":\"user-a@b.c\",\"role\":\"READER\"}]}", false},
      {"r-mixed.txt", "{\"acl\":[7,{\"entity\":\"user-a@b.c\",\"role\":\"OWNER\"},{\"entity\":\"allUsers\",\"role\":\"READER\"}]}",
       true},
      {"r-plain.txt", "{}", false},
      {"r-not-array.txt", "{\"acl\":{\"entity\":\"allUsers\",\"role\":\"READER\"}}", false},
  };
  for (size_t i = 0U; i < sizeof(k_resources) / sizeof(k_resources[0]); i++) {
    char q[64];
    snprintf(q, sizeof(q), "&name=%s", k_resources[i].name);
    CHECK(s3_multipart(&s, q, k_resources[i].resource, "hello") == 200U);
    CHECK(s3_is_public(&s, k_resources[i].name) == k_resources[i].pub);
  }
  CHECK(s3_multipart(&s, "&name=r-wins.txt&predefinedAcl=publicRead", "{\"acl\":[]}", "hello") == 200U);
  CHECK(s3_is_public(&s, "r-wins.txt"));
  CHECK(s3_multipart(&s, "&name=r-not-array-q.txt&predefinedAcl=publicRead", "{\"acl\":\"x\"}", "hello") == 200U);
  CHECK(s3_is_public(&s, "r-not-array-q.txt"));
  s2_close(&s);

  /* A copy or rewrite is private unless it asks for a public destination. */
  static const char *const k_verbs[] = {"copyTo", "rewriteTo"};
  for (size_t v = 0U; v < 2U; v++) {
    char target[256];
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    CHECK(s3_make_public(&s, S3_BUCKET, "a.txt", false) == 200U);
    snprintf(target, sizeof(target), S3_B "/o/a.txt/%s/b/" S3_BUCKET "/o/private.txt", k_verbs[v]);
    CHECK(s3_call(&s, "POST", target, "") == 200U && !s3_is_public(&s, "private.txt"));
    snprintf(target, sizeof(target), S3_B "/o/a.txt/%s/b/" S3_BUCKET "/o/public.txt?destinationPredefinedAcl=publicRead",
             k_verbs[v]);
    CHECK(s3_call(&s, "POST", target, "") == 200U && s3_is_public(&s, "public.txt"));
    snprintf(target, sizeof(target), S3_B "/o/a.txt/%s/b/" S3_BUCKET "/o/other.txt?destinationPredefinedAcl=private",
             k_verbs[v]);
    CHECK(s3_call(&s, "POST", target, "") == 200U && !s3_is_public(&s, "other.txt"));
    snprintf(target, sizeof(target), S3_B "/o/a.txt/%s/b/" S3_BUCKET "/o/acl.txt", k_verbs[v]);
    CHECK(s3_call(&s, "POST", target, "{\"acl\":[{\"entity\":\"allUsers\",\"role\":\"READER\"}]}") == 200U);
    CHECK(s3_is_public(&s, "acl.txt"));
    /* A copy into another bucket is private there too. */
    snprintf(target, sizeof(target), S3_B "/o/a.txt/%s/b/other-bucket/o/a.txt", k_verbs[v]);
    CHECK(s3_call(&s, "POST", target, "") == 200U && s3_anonymous_get(&s, "other-bucket", "a.txt") == 403U);
    CHECK(s3_is_public(&s, "a.txt"));
    s2_close(&s);
  }

  /* makePrivate, a patched ACL without the entry, and a deleted `allUsers` entry end the public bit. */
  static const struct {
    const char *query, *body;
  } k_undo[] = {{"predefinedAcl=private", "{}"},
                {"predefinedAcl=projectPrivate", "{}"},
                {"", "{\"acl\":[]}"},
                {"", "{\"acl\":[{\"entity\":\"user-a@b.c\",\"role\":\"OWNER\"}]}"}};
  for (size_t i = 0U; i < 4U; i++) {
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    CHECK(s3_make_public(&s, S3_BUCKET, "a.txt", false) == 200U && s3_is_public(&s, "a.txt"));
    CHECK(s3_object(&s, "PATCH", "a.txt", k_undo[i].query, k_undo[i].body) == 200U);
    CHECK(!s3_is_public(&s, "a.txt"));
    s2_close(&s);
  }
  /* A patch that says nothing about the ACL leaves it; one that grants it makes the object public. */
  s3_open(&s);
  (void)s3_upload(&s, "a.txt", "hello");
  (void)s3_upload(&s, "b.txt", "hello");
  (void)s3_upload(&s, "c.txt", "hello");
  CHECK(s3_make_public(&s, S3_BUCKET, "a.txt", false) == 200U);
  CHECK(s3_object(&s, "PATCH", "a.txt", "", "{\"contentType\":\"text/x\"}") == 200U && s3_is_public(&s, "a.txt"));
  CHECK(s3_object(&s, "PATCH", "b.txt", "", "{\"acl\":[{\"entity\":\"allUsers\",\"role\":\"READER\"}]}") == 200U);
  CHECK(s3_is_public(&s, "b.txt"));
  CHECK(s3_object(&s, "PATCH", "c.txt", "predefinedAcl=publicRead", "{}") == 200U && s3_is_public(&s, "c.txt"));
  s2_close(&s);
  /* `DELETE .../acl/{entity}`: another entity's entry is not the public one; `allUsers` ends it; a missing object is a
   * 404. */
  for (int long_spelling = 0; long_spelling <= 1; long_spelling++) {
    const char *head = long_spelling != 0 ? "/storage/v1/b/" S3_BUCKET "/o/" : "/b/" S3_BUCKET "/o/";
    char target[256];
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    CHECK(s3_make_public(&s, S3_BUCKET, "a.txt", false) == 200U);
    (void)s3_drain();
    snprintf(target, sizeof(target), "%sa.txt/acl/user-a%%40b.c", head);
    CHECK(s3_call(&s, "DELETE", target, "") == 204U && s3_is_public(&s, "a.txt"));
    snprintf(target, sizeof(target), "%sa.txt/acl/allUsers", head);
    CHECK(s3_call(&s, "DELETE", target, "") == 204U && !s3_is_public(&s, "a.txt"));
    CHECK(s3_events_are(""));
    CHECK(s3_call(&s, "DELETE", target, "") == 204U && !s3_is_public(&s, "a.txt"));
    snprintf(target, sizeof(target), "%smissing.txt/acl/allUsers", head);
    CHECK(s3_call(&s, "DELETE", target, "") == 404U);
    s2_close(&s);
  }
}

/* The declared checksums of an upload (reference `verify_hashes`, `declared_hashes`, lean-v4 recordings): strict
 * refuses a mismatch before anything is stored; the emulator profile verifies nothing. */
static FEMU_TEST_NOINLINE void test_strict_storage3_checksums(void) {
  static const char *const k_media = "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=h.txt";
  static const struct {
    const char *header, *value;
    uint16_t status;
    const char *message;
  } k_rows[] = {
      {"X-Goog-Hash", "crc32c=mnG7TA==,md5=XUFAKrxLKna5cZ2REBfFkg==", 200U, NULL},
      {"X-Goog-Hash", " MD5 = XUFAKrxLKna5cZ2REBfFkg== , CRC32C = mnG7TA== ", 200U, NULL},
      {"X-Goog-Hash", "md5=XUFAKrxLKna5cZ2REBfFkg", 200U, NULL},
      {"X-Goog-Hash", "md5=XUFAKrxLKna5cZ2REBfFkg==,other=1,noequals", 200U, NULL},
      {"X-Goog-Hash", "md5=1B2M2Y8AsgTpgAmY7PhCfg==", 400U,
       "Provided MD5 hash \"1B2M2Y8AsgTpgAmY7PhCfg==\" doesn't match calculated MD5 hash \"XUFAKrxLKna5cZ2REBfFkg==\"."},
      {"X-Goog-Hash", "crc32c=AAAAAA==", 400U,
       "Provided CRC32C \"AAAAAA==\" doesn't match calculated CRC32C \"mnG7TA==\"."},
      {"X-Goog-Hash", "md5=abc", 400U, "Provided value (abc) is not a base64-encoded 128-bit MD5 hash."},
      {"X-Goog-Hash", "md5=XUFAKrxLKna5cZ2R*BfFkg==", 400U,
       "Provided value (XUFAKrxLKna5cZ2R*BfFkg==) is not a base64-encoded 128-bit MD5 hash."},
      {"X-Goog-Hash", "crc32c=AAAA", 400U, "Invalid argument."},
      {"X-Goog-Hash", "crc32c=AAAAAAAA", 400U, "Invalid argument."},
      {"X-Goog-Hash", "md5=abc,crc32c=AAAA", 400U, "Provided value (abc) is not a base64-encoded 128-bit MD5 hash."},
      {"X-Goog-Hash", "md5=1B2M2Y8AsgTpgAmY7PhCfg==,crc32c=AAAA", 400U, "Invalid argument."},
      {"Content-MD5", "XUFAKrxLKna5cZ2REBfFkg==", 200U, NULL},
      {"Content-MD5", "1B2M2Y8AsgTpgAmY7PhCfg==", 400U,
       "Provided MD5 hash \"1B2M2Y8AsgTpgAmY7PhCfg==\" doesn't match calculated MD5 hash \"XUFAKrxLKna5cZ2REBfFkg==\"."},
      {"X-Goog-Hash", "md5=XUFAKrxLKna5cZ2REBfFkg-=", 400U,
       "Provided value (XUFAKrxLKna5cZ2REBfFkg-=) is not a base64-encoded 128-bit MD5 hash."},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    s2_env_t s;
    s3_open(&s);
    s2_hdr_t h[] = {{k_rows[i].header, k_rows[i].value}};
    CHECK(s2_send_body(&s, S2_START, "POST", k_media, h, 1U, "hello", 5U) == k_rows[i].status);
    if (k_rows[i].message != NULL) {
      CHECK(s3_str_is(&s, "error.message", k_rows[i].message) && s3_str_is(&s, "error.errors.0.reason", "invalid"));
      /* Nothing is stored. */
      CHECK(s3_object(&s, "GET", "h.txt", "", "") == 404U);
      CHECK(s3_events_are(""));
    } else {
      CHECK(s3_str_is(&s, "md5Hash", "XUFAKrxLKna5cZ2REBfFkg=="));
    }
    s2_close(&s);
  }
  /* `Content-MD5` overrides the md5 of `X-Goog-Hash`; the metadata of a multipart upload overrides both. */
  s2_env_t s;
  s3_open(&s);
  s2_hdr_t both[] = {{"X-Goog-Hash", "md5=1B2M2Y8AsgTpgAmY7PhCfg=="}, {"Content-MD5", "XUFAKrxLKna5cZ2REBfFkg=="}};
  CHECK(s2_send_body(&s, S2_START, "POST", k_media, both, 2U, "hello", 5U) == 200U);
  CHECK(s3_multipart(&s, "&name=m.txt", "{\"md5Hash\":\"XUFAKrxLKna5cZ2REBfFkg==\",\"crc32c\":\"mnG7TA==\"}", "hello") ==
        200U);
  CHECK(s3_multipart(&s, "&name=m2.txt", "{\"md5Hash\":\"1B2M2Y8AsgTpgAmY7PhCfg==\"}", "hello") == 400U);
  CHECK(s3_object(&s, "GET", "m2.txt", "", "") == 404U);
  CHECK(s3_multipart(&s, "&name=m3.txt", "{\"crc32c\":\"AAAAAA==\"}", "hello") == 400U);
  CHECK(s3_str_is(&s, "error.message", "Provided CRC32C \"AAAAAA==\" doesn't match calculated CRC32C \"mnG7TA==\"."));
  CHECK(s3_multipart(&s, "&name=m4.txt", "{\"md5Hash\":7}", "hello") == 200U);
  /* An empty object's checksums. */
  s2_hdr_t empty[] = {{"X-Goog-Hash", "crc32c=AAAAAA==,md5=1B2M2Y8AsgTpgAmY7PhCfg=="}};
  CHECK(s2_send_body(&s, S2_START, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=e.txt", empty,
                     1U, "", 0U) == 200U);
  /* A repeated header reads as empty, which declares nothing it can decode: md5 `""` is no 16 bytes. */
  s2_hdr_t twice[] = {{"Content-MD5", "XUFAKrxLKna5cZ2REBfFkg=="}, {"Content-MD5", "XUFAKrxLKna5cZ2REBfFkg=="}};
  CHECK(s2_send_body(&s, S2_START, "POST", k_media, twice, 2U, "hello", 5U) == 400U);
  CHECK(s3_str_is(&s, "error.message", "Provided value () is not a base64-encoded 128-bit MD5 hash."));
  s2_close(&s);
  /* The emulator profile verifies nothing. */
  s3_open_profile(&s, false);
  s2_hdr_t wrong[] = {{"X-Goog-Hash", "md5=1B2M2Y8AsgTpgAmY7PhCfg==,crc32c=AAAA"}};
  CHECK(s2_send_body(&s, S2_START, "POST", k_media, wrong, 1U, "hello", 5U) == 200U);
  CHECK(s3_multipart(&s, "&name=m2.txt", "{\"md5Hash\":\"x\"}", "hello") == 200U);
  s2_close(&s);
}

/* The download-token cap (`MAX_DOWNLOAD_TOKENS`, `add_download_token`): strict answers the 33rd token with the store's
 * `MetadataTooLarge` 400 and changes nothing. */
static FEMU_TEST_NOINLINE void test_strict_storage3_token_cap(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s3_open_profile(&s, strict != 0);
    CHECK(s3_call(&s, "POST", "/v0/b/" S3_BUCKET "/o?name=t.txt&uploadType=media", "hello") == 200U);
    for (int i = 1; i < 32; i++) {
      CHECK(s3_call(&s, "POST", "/v0/b/" S3_BUCKET "/o/t.txt?create_token=true", "") == 200U);
    }
    const femu_json_val_t *tokens = s3_at(s3_body(&s), "downloadTokens");
    CHECK(tokens != NULL && tokens->kind == FEMU_JSON_STRING);
    size_t commas = 0U;
    for (size_t i = 0U; i < tokens->u.str_val.len; i++) commas += tokens->u.str_val.ptr[i] == ',' ? 1U : 0U;
    CHECK(commas == 31U);
    CHECK(s3_str_is(&s, "metageneration", "32"));
    uint16_t status = s3_call(&s, "POST", "/v0/b/" S3_BUCKET "/o/t.txt?create_token=true", "");
    if (strict != 0) {
      CHECK(status == 400U);
      CHECK(s3_str_is(&s, "error.message", "custom metadata too large") && s3_has(&s, "error.code"));
      CHECK(s3_call(&s, "GET", "/v0/b/" S3_BUCKET "/o/t.txt", "") == 200U && s3_str_is(&s, "metageneration", "32"));
    } else {
      CHECK(status == 200U);
    }
    s2_close(&s);
  }
}

/* --- The strict listing against a model, over the PICT rows of verification/pict/storage-strict-listing.pict --- */

typedef struct {
  bool versions;
  const char *prefix;
  bool delimiter;
  bool trailing;
  const char *glob, *start, *end;
  unsigned page;
} s3_listing_row_t;

/* The names of the model bucket and how many generations each gets; `gone.txt` keeps only noncurrent ones. */
static const char *const k_s3_pool[] = {"a.txt",         "ab.txt",     "b.txt",    "dir/", "dir/c.txt", "dir/d.txt",
                                        "dir/sub/e.txt", "dir2/f.txt", "gone.txt", "z.txt"};
static const unsigned k_s3_pool_gens[] = {2U, 1U, 2U, 1U, 2U, 1U, 1U, 2U, 2U, 1U};

/* The model's matcher for each glob of the PICT model, written apart from the implementation. */
static bool s3_model_glob(const char *glob, const char *name) {
  size_t n = strlen(name);
  if (strcmp(glob, "none") == 0 || strcmp(glob, "all") == 0) return true;
  if (strcmp(glob, "star") == 0) return strchr(name, '/') == NULL;
  if (strcmp(glob, "dirstar") == 0) return strncmp(name, "dir/", 4U) == 0 && strchr(name + 4, '/') == NULL;
  if (strcmp(glob, "dirall") == 0) return strncmp(name, "dir/", 4U) == 0;
  return n >= 4U && strcmp(name + n - 4U, ".txt") == 0 && strchr(name, '/') == NULL; /* txt */
}

static const char *s3_glob_param(const char *glob) {
  if (strcmp(glob, "star") == 0) return "*";
  if (strcmp(glob, "all") == 0) return "**";
  if (strcmp(glob, "dirstar") == 0) return "dir%2F*";
  if (strcmp(glob, "dirall") == 0) return "dir%2F**";
  if (strcmp(glob, "txt") == 0) return "*.txt";
  return NULL;
}

static void s3_param_encoded(char *out, size_t cap, size_t *at, const char *key, const char *value) {
  *at += (size_t)snprintf(out + *at, cap - *at, "&%s=", key);
  for (const char *p = value; *p != '\0' && *at + 4U < cap; p++) {
    if (*p == '/') {
      memcpy(out + *at, "%2F", 3U);
      *at += 3U;
    } else {
      out[(*at)++] = *p;
    }
  }
  out[*at] = '\0';
}

/* The expected walk of a row: the generations of the names that pass the prefix, the offsets and the glob, in name
 * then generation order, folded at the delimiter, with a placeholder listed too when the row asks for it. */
static const char *s3_model_walk(const s3_listing_row_t *row, uint64_t gens[10][2], const bool live[10]) {
  static char out[4096];
  char prefixes[512] = "", last[64] = "";
  size_t at = 0U, pat = 0U;
  out[0] = '\0';
  size_t plen = strlen(row->prefix);
  for (size_t i = 0U; i < 10U; i++) {
    const char *name = k_s3_pool[i];
    if (strncmp(name, row->prefix, plen) != 0) continue;
    if (row->start[0] != '\0' && strcmp(name, row->start) < 0) continue;
    if (row->end[0] != '\0' && strcmp(name, row->end) >= 0) continue;
    unsigned count = k_s3_pool_gens[i];
    unsigned first = row->versions ? 0U : count - 1U;
    if (!row->versions && !live[i]) continue;
    const char *slash = row->delimiter ? strchr(name + plen, '/') : NULL;
    if (slash != NULL) {
      char folded[64];
      snprintf(folded, sizeof(folded), "%.*s", (int)(slash - name + 1), name);
      if (!s3_model_glob(row->glob, folded)) continue;
      if (strcmp(folded, last) != 0) {
        pat += (size_t)snprintf(prefixes + pat, sizeof(prefixes) - pat, "%s%s", pat > 0U ? "," : "", folded);
        snprintf(last, sizeof(last), "%s", folded);
      }
      if (row->trailing && strcmp(folded, name) == 0) {
        for (unsigned g = first; g < count; g++) {
          at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%s@%" PRIu64, at > 0U ? "," : "", name, gens[i][g]);
        }
      }
      continue;
    }
    if (!s3_model_glob(row->glob, name)) continue;
    for (unsigned g = first; g < count; g++) {
      at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%s@%" PRIu64, at > 0U ? "," : "", name, gens[i][g]);
    }
  }
  if (pat > 0U) snprintf(out + at, sizeof(out) - at, "|%s", prefixes);
  return out;
}

/* The strict listing (`versions`, `prefix`, `delimiter`, `includeTrailingDelimiter`, `matchGlob`, the offsets and the
 * page size) equals the model on every row PICT generated for verification/pict/storage-strict-listing.pict (29 rows, every pair, and the
 * required rows of its seed.tsv), however the pages are cut; reference `a_filtered_versions_listing_equals_
 * the_reference_whatever_the_page_size` (storage_versioning.rs, proptest) over a pairwise table. */
static FEMU_TEST_NOINLINE void test_strict_storage3_listing_model(void) {
  static const s3_listing_row_t k_rows[] = {
      {false, "", false, false, "none", "", "", 1000U},
      {true, "", false, false, "none", "", "", 1000U},
      {false, "", true, true, "none", "", "", 1U},
      {true, "", true, true, "all", "", "", 1U},
      {false, "dir", true, true, "dirall", "", "", 2U},
      {true, "", false, false, "dirstar", "b.txt", "z.txt", 1U},
      {false, "", true, false, "txt", "dir/c.txt", "dir2/", 3U},
      {true, "dir", true, true, "dirall", "z.txt", "z.txt", 3U},
      {true, "dir", true, true, "star", "b.txt", "dir2/", 2U},
      {false, "dir", true, true, "txt", "z.txt", "z.txt", 1000U},
      {true, "dir", true, true, "dirstar", "dir/c.txt", "dir/d.txt", 2U},
      {false, "dir", false, false, "all", "z.txt", "dir2/", 1000U},
      {false, "", false, false, "none", "z.txt", "dir/d.txt", 2U},
      {false, "dir", false, false, "dirall", "dir/c.txt", "dir/d.txt", 1U},
      {false, "", true, true, "dirstar", "z.txt", "", 3U},
      {false, "dir", false, false, "none", "dir/c.txt", "z.txt", 3U},
      {false, "dir", true, true, "all", "dir/c.txt", "dir/d.txt", 3U},
      {false, "dir", true, true, "all", "b.txt", "z.txt", 2U},
      {true, "", true, true, "none", "b.txt", "dir/d.txt", 1000U},
      {false, "", false, false, "star", "", "z.txt", 3U},
      {true, "", true, true, "txt", "b.txt", "", 1U},
      {false, "", false, false, "star", "dir/c.txt", "", 1000U},
      {false, "", true, false, "dirall", "z.txt", "dir2/", 1U},
      {false, "dir", true, false, "dirstar", "", "dir2/", 1000U},
      {true, "", true, false, "dirall", "b.txt", "dir/d.txt", 1000U},
      {false, "", false, false, "none", "b.txt", "dir2/", 3U},
      {true, "", true, true, "star", "", "dir/d.txt", 1U},
      {true, "", false, false, "star", "z.txt", "dir/d.txt", 2U},
      {false, "dir", false, false, "txt", "", "dir/d.txt", 2U},
  };
  s2_env_t s;
  uint64_t gens[10][2];
  bool live[10];
  s3_open(&s);
  s3_set_versioning(&s, true);
  for (unsigned round = 0U; round < 2U; round++) {
    for (size_t i = 0U; i < 10U; i++) {
      if (round >= k_s3_pool_gens[i]) continue;
      char enc[64];
      size_t at = 0U;
      for (const char *p = k_s3_pool[i]; *p != '\0'; p++) {
        if (*p == '/') {
          memcpy(enc + at, "%2F", 3U);
          at += 3U;
        } else {
          enc[at++] = *p;
        }
      }
      enc[at] = '\0';
      gens[i][round] = s3_upload(&s, enc, round == 0U ? "1" : "22");
      live[i] = true;
    }
  }
  /* `gone.txt` (index 8): a plain delete archives its live generation. */
  CHECK(s3_object(&s, "DELETE", "gone.txt", "", "") == 204U);
  live[8] = false;
  for (size_t r = 0U; r < sizeof(k_rows) / sizeof(k_rows[0]); r++) {
    const s3_listing_row_t *row = &k_rows[r];
    char query[512];
    size_t at = (size_t)snprintf(query, sizeof(query), "maxResults=%u", row->page);
    if (row->versions) at += (size_t)snprintf(query + at, sizeof(query) - at, "&versions=true");
    if (row->prefix[0] != '\0') s3_param_encoded(query, sizeof(query), &at, "prefix", row->prefix);
    if (row->delimiter) at += (size_t)snprintf(query + at, sizeof(query) - at, "&delimiter=%%2F");
    if (row->trailing) at += (size_t)snprintf(query + at, sizeof(query) - at, "&includeTrailingDelimiter=true");
    const char *glob = s3_glob_param(row->glob);
    if (glob != NULL) at += (size_t)snprintf(query + at, sizeof(query) - at, "&matchGlob=%s", glob);
    if (row->start[0] != '\0') s3_param_encoded(query, sizeof(query), &at, "startOffset", row->start);
    if (row->end[0] != '\0') s3_param_encoded(query, sizeof(query), &at, "endOffset", row->end);
    char want[4096];
    snprintf(want, sizeof(want), "%s", s3_model_walk(row, gens, live));
    CHECK(s3_walk_is(&s, query, want));
  }
  s2_close(&s);
}

/* --- The bucket resource's recorded shape, labels, creation, deletion and spellings --- */

/* The member names of an object of the last body (the top level, or the object a top-level member `within` holds),
 * in the order written: a scan of the raw text, since the parsed object does not keep the order. */
static const char *s3_member_order(s2_env_t *s, const char *within) {
  static char out[1024];
  size_t at = 0U, i = 0U, n = g_s2.body.len;
  const char *t = (const char *)g_s2.body.ptr;
  (void)s;
  out[0] = '\0';
  if (within != NULL) {
    char key[64];
    snprintf(key, sizeof(key), "\"%s\":", within);
    size_t klen = strlen(key), k = 0U;
    while (k + klen <= n && memcmp(t + k, key, klen) != 0) k++;
    if (k + klen > n) return out;
    i = k + klen;
    while (i < n && t[i] == ' ') i++;
    if (i >= n || t[i] != '{') return out;
  }
  int depth = 0;
  bool expect_key = false;
  for (; i < n; i++) {
    char ch = t[i];
    if (ch == '"') {
      size_t start = ++i;
      while (i < n && t[i] != '"') i += t[i] == '\\' ? 2U : 1U;
      if (depth == 1 && expect_key) {
        at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%.*s", at > 0U ? "," : "", (int)(i - start), t + start);
        expect_key = false;
      }
    } else if (ch == '{' || ch == '[') {
      depth++;
      expect_key = ch == '{' && depth == 1;
    } else if (ch == '}' || ch == ']') {
      if (--depth == 0) break;
    } else if (ch == ',' && depth == 1) {
      expect_key = true;
    }
  }
  return out;
}

static bool s3_order_is(s2_env_t *s, const char *within, const char *want) {
  const char *got = s3_member_order(s, within);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "order: %s\nwant:  %s\nbody:  %.*s\n", got, want, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  }
  return strcmp(got, want) == 0;
}

/* Ports `strict_bucket_resource_has_the_recorded_members_order_and_headers` (storage_obs_v41.rs:710),
 * `strict_bucket_patch_accepts_labels` (765) and `the_emulator_profile_keeps_its_bucket_stub` (853). */
static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_shape(void) {
  s2_env_t s;
  s3_open(&s);
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U);
  CHECK(s3_order_is(&s, NULL,
                    "kind,selfLink,id,name,projectNumber,generation,metageneration,location,storageClass,etag,"
                    "timeCreated,updated,softDeletePolicy,iamConfiguration,locationType,satisfiesPZI"));
  CHECK(s3_order_is(&s, "iamConfiguration", "bucketPolicyOnly,uniformBucketLevelAccess,publicAccessPrevention"));
  CHECK(s3_str_is(&s, "etag", "CAE=") && s2_header_is("etag", "CAE="));
  const femu_json_val_t *pzi = s3_at(s3_body(&s), "satisfiesPZI");
  CHECK(pzi != NULL && pzi->kind == FEMU_JSON_BOOL && pzi->u.bool_val);
  CHECK(s3_str_is(&s, "softDeletePolicy.retentionDurationSeconds", "604800"));
  CHECK(s3_str_is(&s, "iamConfiguration.publicAccessPrevention", "inherited"));
  CHECK(s2_header_is("vary", "Origin, X-Origin"));
  CHECK(s2_header("access-control-expose-headers") == NULL);
  CHECK(s2_header_is("cache-control", "private, max-age=0, must-revalidate, no-transform"));
  char first[2048];
  snprintf(first, sizeof(first), "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  CHECK(s3_call(&s, "GET", S3_B "?projection=full", "") == 200U && s3_body_eq(&s, first));

  /* Labels: accepted, written after `updated`; each patch moves the metageneration and its etag on. */
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"labels\":{\"fireemu-obs\":\"v4\"}}") == 200U);
  CHECK(s3_str_is(&s, "labels.fireemu-obs", "v4"));
  CHECK(s3_str_is(&s, "metageneration", "2") && s3_str_is(&s, "etag", "CAI=") && s2_header_is("etag", "CAI="));
  CHECK(s2_header_is("cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  CHECK(strstr(s3_member_order(&s, NULL), "updated,labels,softDeletePolicy") != NULL);
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U && s3_str_is(&s, "labels.fireemu-obs", "v4"));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"labels\":{\"b\":\"2\",\"a\":\"1\"}}") == 200U);
  CHECK(s3_order_is(&s, "labels", "a,b,fireemu-obs") && s3_str_is(&s, "metageneration", "3"));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"labels\":{\"fireemu-obs\":null,\"a\":null,\"b\":null,\"never\":null}}") == 200U);
  CHECK(!s3_has(&s, "labels") && s3_str_is(&s, "metageneration", "4") && s3_str_is(&s, "etag", "CAQ="));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":true}}") == 200U);
  CHECK(s3_str_is(&s, "metageneration", "5"));
  /* A refused patch changes nothing. */
  static const char *const k_bad_labels[] = {"{\"labels\":{\"k\":1}}", "{\"labels\":[\"k\"]}", "{\"labels\":\"k\"}",
                                             "{\"labels\":{\"ok\":\"v\",\"k\":true}}"};
  for (size_t i = 0U; i < 4U; i++) {
    CHECK(s3_call(&s, "PATCH", S3_B, k_bad_labels[i]) == 400U);
    CHECK(s3_str_is(&s, "error.message", "labels must be an object of strings"));
  }
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"location\":\"EU\"}") == 400U);
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U && s3_str_is(&s, "metageneration", "5") && !s3_has(&s, "labels"));
  /* The labels of one bucket are its own. */
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"labels\":{\"k\":\"v\"}}") == 200U);
  CHECK(s3_call(&s, "GET", "/storage/v1/b/demo-app.firebasestorage.app", "") == 200U && !s3_has(&s, "labels"));
  CHECK(s3_str_is(&s, "metageneration", "1"));
  s2_close(&s);

  /* The canonical bucket GET in emulator mode serves the bucket stub. */
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "a.txt", "x");
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U);
  CHECK(s3_str_is(&s, "etag", "====") && s2_header("etag") == NULL);
  CHECK(!s3_has(&s, "satisfiesPZI"));
  s2_close(&s);
}

static void s3_bucket_get_row(bool strict, bool canonical, const char *name_kind) {
  s2_env_t s;
  s3_open_profile(&s, strict);
  bool object_backed = strcmp(name_kind, "ObjectBacked") == 0;
  bool missing = strcmp(name_kind, "Missing") == 0;
  const char *name = object_backed ? "other-bucket" : missing ? "missing-bucket" : S3_BUCKET;
  if (object_backed) (void)s3_upload_to(&s, name, "seed.txt", "x");
  char path[128];
  snprintf(path, sizeof(path), "%s/b/%s", canonical ? "/storage/v1" : "", name);
  uint16_t status = s3_call(&s, "GET", path, "");
  if (!strict && !canonical) {
    char message[128];
    snprintf(message, sizeof(message), "No such object: b/%s", name);
    CHECK(status == 404U && s3_str_is(&s, "error.message", message));
  } else if (missing) {
    CHECK(status == 404U && s3_str_is(&s, "error.message", "The specified bucket does not exist."));
  } else {
    CHECK(status == 200U && s3_str_is(&s, "name", name));
    CHECK(s3_str_is(&s, "etag", strict ? "CAE=" : "===="));
    CHECK(s3_has(&s, "satisfiesPZI") == strict);
    snprintf(path, sizeof(path), "%s/b/%s?fields=name&project=another-project", canonical ? "/storage/v1" : "", name);
    CHECK(s3_call(&s, "GET", path, "") == 200U && s3_str_is(&s, "name", name));
    CHECK(!s3_has(&s, "etag"));
  }
  if (!strict && canonical && object_backed) {
    CHECK(s3_call(&s, "GET", "/storage/v1/b/demo-app.firebasestorage.app", "") == 200U);
    CHECK(s3_str_is(&s, "name", "demo-app.firebasestorage.app"));
    CHECK(s3_call(&s, "GET", "/b?project=another-project&maxResults=0&pageToken=skip", "") == 200U);
    CHECK(s3_names_are(&s, "items", S3_BUCKET ",other-bucket") && !s3_has(&s, "nextPageToken"));
  }
  if (strict && !canonical && object_backed) {
    CHECK(s3_call(&s, "GET", "/b", "") == 200U);
    char lng[2048];
    snprintf(lng, sizeof(lng), "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
    CHECK(s3_call(&s, "GET", "/storage/v1/b", "") == 200U && s3_body_eq(&s, lng));
    CHECK(s3_call(&s, "GET", "/storage/v1/b?project=demo-app", "") == 200U && s3_body_eq(&s, lng));
    CHECK(s3_str_is(&s, "kind", "storage#buckets") && s3_names_are(&s, "items", S3_BUCKET ",other-bucket"));
  }
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_storage_gcs_bucket_get(void) {
  FILE *table = fopen("verification/pict/storage-gcs-bucket-get.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tSpelling\tName\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], spelling[16], name[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, spelling, name) == 3);
    s3_bucket_get_row(strcmp(profile, "Strict") == 0, strcmp(spelling, "Canonical") == 0, name);
    rows++;
  }
  CHECK(feof(table) && rows >= 5U);
  CHECK(fclose(table) == 0);
}

static uint16_t s3_shared(s2_env_t *s, const char *method, const char *body, bool multipart) {
  femu_http1_req_t req = {0};
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr("/storage/v1/b/iac-test/o/shared");
  femu_qparams_t qp = {0};
  char parts[512];
  if (multipart) {
    snprintf(parts, sizeof(parts), "--abc\r\nContent-Type: application/json\r\n\r\n%s\r\n--abc\r\nContent-Type: text/plain\r\n\r\ndata\r\n--abc--\r\n", body);
    body = parts;
    req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Content-Type"), femu_slice_from_cstr("multipart/related; boundary=abc")};
    req.header_count = 1;
    qp.keys[0] = femu_slice_from_cstr("uploadType");
    qp.vals[0] = femu_slice_from_cstr("multipart");
    qp.count = 1;
  }
  req.body = femu_slice_from_cstr(body);
  const char *reason, *ct;
  uint16_t status = 0;
  femu_http_header_t hdrs[16];
  size_t n = 0;
  femu_slice_t response;
  CHECK(femu_storage_dispatch_http1(&s->e.svc, &req, &qp, femu_slice_from_cstr("demo-app"), NULL, true,
                                    (femu_slice_t){0}, femu_i128_from_sec_nanos(S2_START, 0),
                                    &s->e.arena, &status, &reason, &ct, hdrs, &n, &response));
  return status;
}

/* Ports `strict_bucket_create_accepts_labels_without_a_patch` (storage_obs_v41.rs:947),
 * `strict_bucket_delete_answers_204_with_zero_length_and_json_type` (868),
 * `the_emulator_profile_keeps_its_bucket_delete_answer` (885) and
 * `strict_serves_the_bucket_resource_on_the_short_spelling_and_the_emulator_profile_keeps_the_official_answers`
 * (storage_versioning.rs:1350). */
static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_lifecycle(void) {
  s2_env_t s;
  s3_open(&s);
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U);
  char initial[48];
  femu_slice_t first = s3_at(s3_body(&s), "timeCreated")->u.str_val;
  CHECK(first.len < sizeof(initial));
  memcpy(initial, first.ptr, first.len);
  initial[first.len] = 0;
  CHECK(s3_str_is(&s, "updated", initial) && s3_str_is(&s, "softDeletePolicy.effectiveTime", initial));
  CHECK(s2_send_at(&s, S2_START + 10, "GET", S3_B, NULL, 0) == 200U);
  CHECK(s3_str_is(&s, "timeCreated", initial) && s3_str_is(&s, "updated", initial) &&
        s3_str_is(&s, "softDeletePolicy.effectiveTime", initial));
  CHECK(s3_call(&s, "PUT", "/b/" S3_BUCKET, "{}") == 501U);
  CHECK(s2_send_body(&s, S2_START + 20, "PATCH", S3_B, NULL, 0, "{}", 2) == 200U);
  CHECK(s3_str_is(&s, "timeCreated", initial) && s3_str_is(&s, "updated", "2026-08-29T12:01:20.000Z") &&
        s3_str_is(&s, "softDeletePolicy.effectiveTime", initial));
  /* Emulator profile with no event subscriber and no versioning must still enforce holds on overwrite & batch. */
  {
    s2_env_t emu;
    s3_open_profile(&emu, false);
    emu.e.svc.on_st_stage_event = NULL;
    CHECK(s3_upload(&emu, "eheld", "v1") > 0U);
    CHECK(s3_call(&emu, "PATCH", S3_B "/o/eheld", "{\"temporaryHold\":true}") == 200U);
    CHECK(s3_call(&emu, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=eheld", "v2") == 403U);
    CHECK(s3_object(&emu, "DELETE", "eheld", "", "") == 403U);
    femu_slice_t enames[] = {femu_slice_from_cstr("eother"), femu_slice_from_cstr("eheld")};
    femu_slice_t edata[] = {femu_slice_from_cstr("v3"), femu_slice_from_cstr("v4")};
    femu_i128_t enow = femu_i128_from_sec_nanos(S2_START, 0);
    CHECK(!femu_storage_managed_put_batch(&emu.e.svc, femu_slice_from_cstr("demo-app"),
                                          femu_slice_from_cstr(S3_BUCKET), enames, edata, 2U, enow, &emu.e.arena));
    CHECK(s3_object(&emu, "GET", "eother", "", "") == 404U);
    CHECK(s3_call(&emu, "PATCH", S3_B "/o/eheld", "{\"temporaryHold\":false}") == 200U);
    CHECK(s3_object(&emu, "DELETE", "eheld", "", "") == 204U);
    s2_close(&emu);
  }

  uint64_t original = s3_upload(&s, "held", "old");
  const char *xml = "/" S3_BUCKET "/held";
  CHECK(s3_call(&s, "PATCH", S3_B "/o/held", "{\"temporaryHold\":true}") == 200U);
  CHECK(s3_call(&s, "POST", S3_B "/o/held/copyTo/b/" S3_BUCKET "/o/free", "") == 200U);
  CHECK(s3_object(&s, "DELETE", "free", "", "") == 204U);
  const s2_hdr_t source[] = {{"x-goog-copy-source", "/" S3_BUCKET "/held"}};
  CHECK(s2_send(&s, "PUT", "/" S3_BUCKET "/free", source, 1) == 200U);
  CHECK(s3_object(&s, "DELETE", "free", "", "") == 204U);
  for (unsigned i = 0; i < 2; ++i) {
    CHECK(s3_call(&s, i ? "DELETE" : "PUT", xml, i ? "" : "new") == 403U);
    CHECK(strncmp(g_s2.ct, "application/xml", 15) == 0 && s2_body_has("<Error><Code>AccessDenied</Code>"));
    CHECK(s3_call(&s, i ? "DELETE" : "POST", i ? "/v0/b/" S3_BUCKET "/o/held" : "/v0/b/" S3_BUCKET "/o?name=held&uploadType=media", i ? "" : "new") == 403U);
    CHECK(s3_has(&s, "error.code") && s2_body_has("Temporary hold") && !s3_has(&s, "error.errors"));
  }
  CHECK(s3_call(&s, "POST", "/" S3_BUCKET "/held?uploads", "") == 200U);
  char complete[256], part[280];
  snprintf(complete, sizeof(complete), "%s?uploadId=%s", xml, s.e.svc.uploads[0].upload_id);
  snprintf(part, sizeof(part), "%s&partNumber=1", complete);
  CHECK(s3_call(&s, "PUT", part, "abc") == 200U);
  const char *manifest = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&quot;900150983cd24fb0d6963f7d28e17f72&quot;</ETag></Part></CompleteMultipartUpload>";
  CHECK(s3_call(&s, "POST", complete, manifest) == 403U);
  CHECK(strncmp(g_s2.ct, "application/xml", 15) == 0 && s2_body_has("<Error><Code>AccessDenied</Code>"));
  CHECK(s3_object(&s, "GET", "held", "", "") == 200U && s3_gen_of(s3_body(&s)) == original);
  CHECK(s3_media_is(&s, "held", "", "old"));
  CHECK(s3_object(&s, "PATCH", "held", "", "{\"temporaryHold\":false}") == 200U);
  CHECK(s3_call(&s, "POST", complete, manifest) == 200U);
  CHECK(s3_media_is(&s, "held", "", "abc"));

  femu_slice_t project = femu_slice_from_cstr("demo-app");
  femu_i128_t now = femu_i128_from_sec_nanos(S2_START, 0);
  for (unsigned v = 0; v < 2; ++v) {
    s3_set_versioning(&s, v != 0);
    for (unsigned h = 0; h < 2; ++h) {
      CHECK(s3_object(&s, "PATCH", "held", "", h ? "{\"eventBasedHold\":true,\"temporaryHold\":false}" : "{\"temporaryHold\":true,\"eventBasedHold\":false}") == 200U);
      femu_slice_t names[] = {femu_slice_from_cstr("other"), femu_slice_from_cstr("held")};
      femu_slice_t data[] = {femu_slice_from_cstr("one"), femu_slice_from_cstr("two")};
      uint64_t gen = s.e.svc.next_storage_gen;
      CHECK(!femu_storage_managed_put_batch(&s.e.svc, project, femu_slice_from_cstr(S3_BUCKET), names, data, 2, now, &s.e.arena));
      CHECK(s.e.svc.next_storage_gen == gen && s3_object(&s, "GET", "other", "", "") == 404U);
      CHECK(s3_media_is(&s, "held", "", "abc"));
      const char *verbs[] = {"PATCH", "PUT", "DELETE"};
      for (unsigned j = 0; j < 3; ++j) {
        femu_http1_req_t req = {0};
        req.method = femu_slice_from_cstr(verbs[j]);
        req.path_raw = femu_slice_from_cstr(S3_B "/o/held");
        req.body = femu_slice_from_cstr(j == 0 ? "{\"contentType\":\"text/plain\"}" : j == 1 ? "new" : "");
        femu_qparams_t qp = {0};
        const char *reason, *ct;
        uint16_t status;
        femu_http_header_t hdrs[16];
        size_t n = 0;
        femu_slice_t response;
        CHECK(femu_storage_dispatch_http1(&s.e.svc, &req, &qp, project, NULL, true, (femu_slice_t){0}, now,
                                          &s.e.arena, &status, &reason, &ct, hdrs, &n, &response));
        CHECK(status == (j ? 403U : 200U));
      }
      CHECK(s3_object(&s, "GET", "held", "", "") == 200U && s3_str_is(&s, "contentType", "text/plain"));
      CHECK(s3_has(&s, "temporaryHold") && s3_at(s3_body(&s), "temporaryHold")->u.bool_val == !h);
      CHECK(s3_has(&s, "eventBasedHold") && s3_at(s3_body(&s), "eventBasedHold")->u.bool_val == !!h);
      CHECK(s3_media_is(&s, "held", "", "abc"));
    }
  }
  s2_close(&s);
  s3_open(&s);
  const char *bucket = "/storage/v1/b/iac-test";
  const char *object = "/storage/v1/b/iac-test/o/key";
  const char *upload = "/upload/storage/v1/b/iac-test/o?uploadType=media&name=key";
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"iac-test\",\"defaultEventBasedHold\":true,"
                "\"retentionPolicy\":{\"retentionPeriod\":10},\"website\":{\"mainPageSuffix\":\"index.html\"},"
                "\"lifecycle\":{\"rule\":[{\"action\":{\"type\":\"Delete\"},\"condition\":{\"age\":30}}]}}") == 200U);
  CHECK(s3_str_is(&s, "metageneration", "1"));
  char created[48];
  femu_slice_t stamp = s3_at(s3_body(&s), "timeCreated")->u.str_val;
  CHECK(stamp.len < sizeof(created));
  memcpy(created, stamp.ptr, stamp.len);
  created[stamp.len] = 0;
  CHECK(s3_str_is(&s, "updated", created));
  CHECK(s2_send_at(&s, S2_START + 3600, "GET", bucket, NULL, 0) == 200U);
  CHECK(s3_str_is(&s, "timeCreated", created) && s3_str_is(&s, "updated", created));
  CHECK(s3_call(&s, "PATCH", bucket, "{\"storageClass\":\"COLDLINE\",\"softDeletePolicy\":{\"retentionDurationSeconds\":\"0\"}}") == 200U);
  CHECK(s3_call(&s, "GET", bucket, "") == 200U);
  CHECK(s3_str_is(&s, "timeCreated", created) && !femu_slice_eq(s3_at(s3_body(&s), "updated")->u.str_val, femu_slice_from_cstr(created)) && s3_str_is(&s, "metageneration", "2"));
  CHECK(s3_str_is(&s, "retentionPolicy.retentionPeriod", "10") && s3_str_is(&s, "retentionPolicy.effectiveTime", created));
  CHECK(s3_str_is(&s, "website.mainPageSuffix", "index.html") && s3_str_is(&s, "lifecycle.rule.0.action.type", "Delete"));
  CHECK(!s3_has(&s, "softDeletePolicy.effectiveTime"));
  CHECK(s3_call(&s, "PATCH", bucket, "{\"storageClass\":\"BOGUS\"}") == 400U);
  CHECK(s3_call(&s, "PATCH", bucket, "{\"retentionPolicy\":{\"retentionPeriod\":-1}}") == 400U);
  CHECK(s3_call(&s, "PATCH", bucket, "{\"softDeletePolicy\":{\"retentionDurationSeconds\":604799}}") == 400U);
  const char *shared = "/storage/v1/b/iac-test/o/shared";
  const char *replace = "/upload/storage/v1/b/iac-test/o?uploadType=media&name=shared";
  const char *metadata[] = {NULL, "{\"temporaryHold\":true,\"eventBasedHold\":false}", "{\"eventBasedHold\":true}", "{\"eventBasedHold\":false}"};
  for (unsigned i = 0; i < 4; ++i) {
    CHECK(s3_shared(&s, "PUT", metadata[i] ? metadata[i] : "data", metadata[i] != NULL) == 200U);
    CHECK(s3_call(&s, "GET", shared, "") == 200U);
    CHECK(s3_has(&s, "eventBasedHold") && s3_at(s3_body(&s), "eventBasedHold")->u.bool_val == (i == 0 || i == 2));
    if (i == 1) CHECK(s3_has(&s, "temporaryHold") && s3_at(s3_body(&s), "temporaryHold")->u.bool_val);
    if (i < 3) {
      CHECK(s3_shared(&s, "DELETE", "", false) == 403U);
      CHECK(s3_shared(&s, "PUT", "new", false) == 403U);
      CHECK(s3_call(&s, "DELETE", shared, "") == 403U);
      CHECK(s3_call(&s, "POST", replace, "new") == 403U);
      CHECK(s3_shared(&s, "PATCH", "{\"temporaryHold\":false,\"eventBasedHold\":false}", false) == 200U);
    }
    CHECK(s3_call(&s, "DELETE", shared, "") == 204U);
  }
  const unsigned combinations[][3] = {{0,0,0},{0,1,1},{1,0,0},{1,1,0},{1,1,1},{0,0,1},{1,0,1},{0,1,0}};
  for (unsigned i = 0; i < 8; ++i) {
    const unsigned *row = combinations[i];
    CHECK(s3_shared(&s, "PUT", metadata[3], true) == 200U);
    CHECK(s3_shared(&s, "PUT", "{\"temporaryHold\":1}", true) == 400U);
    char patch[96];
    snprintf(patch, sizeof(patch), "{\"temporaryHold\":%s,\"eventBasedHold\":%s}", row[0] ? "true" : "false", row[1] ? "true" : "false");
    CHECK(s3_shared(&s, "PATCH", patch, false) == 200U);
    CHECK(s3_shared(&s, "PATCH", "{\"temporaryHold\":false,\"eventBasedHold\":1}", false) == 400U);
    CHECK(s3_call(&s, "GET", shared, "") == 200U && s3_str_is(&s, "metageneration", "2"));
    CHECK(s3_has(&s, "temporaryHold") && s3_at(s3_body(&s), "temporaryHold")->u.bool_val == row[0]);
    CHECK(s3_has(&s, "eventBasedHold") && s3_at(s3_body(&s), "eventBasedHold")->u.bool_val == row[1]);
    CHECK(s3_shared(&s, row[2] ? "DELETE" : "PUT", "", false) == (row[0] || row[1] ? 403 : row[2] ? 204 : 200));
    if (row[0] || row[1] || !row[2]) {
      CHECK(s3_shared(&s, "PATCH", "{\"temporaryHold\":false,\"eventBasedHold\":false}", false) == 200U);
      CHECK(s3_call(&s, "DELETE", shared, "") == 204U);
    }
  }
  CHECK(s3_call(&s, "POST", upload, "data") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "COLDLINE") && s3_has(&s, "eventBasedHold"));
  CHECK(s3_call(&s, "DELETE", object, "") == 403U);
  CHECK(s3_str_is(&s, "error.message", "Object 'iac-test/key' is under active Event-Based hold and cannot be deleted, overwritten or archived until hold is removed."));
  CHECK(s3_call(&s, "PATCH", bucket, "{\"retentionPolicy\":null,\"website\":null,\"lifecycle\":{},\"defaultEventBasedHold\":false,"
                "\"softDeletePolicy\":{\"retentionDurationSeconds\":7776000}}") == 200U);
  CHECK(!s3_has(&s, "retentionPolicy") && !s3_has(&s, "website") && !s3_has(&s, "lifecycle"));
  CHECK(s3_has(&s, "softDeletePolicy.effectiveTime") && s3_str_is(&s, "metageneration", "3"));
  CHECK(s3_call(&s, "PATCH", bucket, "{\"lifecycle\":{\"rule\":[{\"action\":{\"type\":\"SetStorageClass\",\"storageClass\":\"COLDLINE\"},\"condition\":{\"age\":90}}]},"
                "\"website\":{\"notFoundPage\":\"404.html\"},\"retentionPolicy\":{\"retentionPeriod\":\"0\"}}") == 200U);
  CHECK(s3_call(&s, "GET", bucket, "") == 200U);
  CHECK(s3_str_is(&s, "lifecycle.rule.0.action.type", "SetStorageClass") && s3_str_is(&s, "website.notFoundPage", "404.html"));
  CHECK(s3_str_is(&s, "retentionPolicy.retentionPeriod", "0"));
  CHECK(s3_call(&s, "PATCH", bucket, "{\"lifecycle\":null}") == 200U && !s3_has(&s, "lifecycle"));
  CHECK(s3_call(&s, "PATCH", object, "{\"temporaryHold\":1}") == 400U);
  CHECK(s3_call(&s, "PATCH", object, "{\"eventBasedHold\":\"false\"}") == 400U);
  const unsigned holds[][3] = {{0,0,0}, {1,0,1}, {0,1,0}, {1,0,0}, {1,1,1}, {0,1,1}, {1,1,0}, {0,0,1}};
  for (size_t i = 0; i < sizeof(holds)/sizeof(holds[0]); ++i) {
    char patch[96];
    snprintf(patch, sizeof(patch), "{\"temporaryHold\":%s,\"eventBasedHold\":%s}", holds[i][0] ? "true" : "false", holds[i][1] ? "true" : "false");
    CHECK(s3_call(&s, "PATCH", object, patch) == 200U);
    CHECK(s3_str_is(&s, "metageneration", "2"));
    CHECK(s3_call(&s, "GET", object, "") == 200U);
    CHECK(s3_has(&s, "temporaryHold") && s3_at(s3_body(&s), "temporaryHold")->u.bool_val == holds[i][0]);
    CHECK(s3_has(&s, "eventBasedHold") && s3_at(s3_body(&s), "eventBasedHold")->u.bool_val == holds[i][1]);
    bool blocked = holds[i][0] || holds[i][1];
    CHECK((holds[i][2] ? s3_call(&s, "DELETE", object, "") : s3_call(&s, "POST", upload, "new")) == (blocked ? 403 : holds[i][2] ? 204 : 200));
    if (blocked) {
      CHECK(s3_str_is(&s, "error.errors.0.reason", "forbidden"));
      if (holds[i][0] && !holds[i][1]) CHECK(s3_str_is(&s, "error.message", "Object 'iac-test/key' is under active Temporary hold and cannot be deleted, overwritten or archived until hold is removed."));
      CHECK(s3_call(&s, "PATCH", object, "{\"temporaryHold\":false,\"eventBasedHold\":false}") == 200U);
      CHECK(s3_call(&s, "DELETE", object, "") == 204U);
    }
    CHECK(s3_call(&s, "POST", upload, "data") == 200U);
  }
  CHECK(s3_call(&s, "DELETE", object, "") == 204U);
  const char *classes[] = {"STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE", "MULTI_REGIONAL", "REGIONAL", "DURABLE_REDUCED_AVAILABILITY"};
  for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); ++i) {
    char body[96];
    snprintf(body, sizeof(body), "{\"storageClass\":\"%s\"}", classes[i]);
    CHECK(s3_call(&s, "PATCH", bucket, body) == 200U);
    CHECK(s3_call(&s, "POST", upload, "class") == 200U && s3_str_is(&s, "storageClass", classes[i]));
    CHECK(s3_call(&s, "DELETE", object, "") == 204U);
  }
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"defaultEventBasedHold\":true,\"storageClass\":\"NEARLINE\"}") == 200U);
  CHECK(s3_multipart(&s, "&name=explicit", "{\"eventBasedHold\":false}", "abc") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "NEARLINE"));
  CHECK(s3_call(&s, "POST", S3_B "/o/explicit/copyTo/b/" S3_BUCKET "/o/defaulted", "") == 200U);
  CHECK(s3_object(&s, "DELETE", "defaulted", "", "") == 403U);
  const s2_hdr_t explicit_source[] = {{"x-goog-copy-source", "/" S3_BUCKET "/explicit"}};
  CHECK(s2_send(&s, "PUT", "/" S3_BUCKET "/xml-defaulted", explicit_source, 1) == 200U);
  CHECK(s3_object(&s, "DELETE", "xml-defaulted", "", "") == 403U);
  CHECK(s3_object(&s, "DELETE", "explicit", "", "") == 204U);
  CHECK(s3_multipart(&s, "&name=implicit", "{\"storageClass\":\"ARCHIVE\"}", "abc") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "ARCHIVE"));
  CHECK(s3_object(&s, "DELETE", "implicit", "", "") == 403U);
  CHECK(s3_object(&s, "PATCH", "implicit", "", "{\"eventBasedHold\":false}") == 200U);
  CHECK(s3_object(&s, "DELETE", "implicit", "", "") == 204U);
  CHECK(s3_multipart(&s, "&name=override", "{\"eventBasedHold\":false,\"temporaryHold\":true,\"storageClass\":\"ARCHIVE\"}", "abc") == 200U);
  CHECK(s3_str_is(&s, "storageClass", "ARCHIVE") && s3_has(&s, "eventBasedHold") && !s3_at(s3_body(&s), "eventBasedHold")->u.bool_val);
  CHECK(s3_object(&s, "DELETE", "override", "", "") == 403U);
  CHECK(s3_object(&s, "PATCH", "override", "", "{\"temporaryHold\":false}") == 200U);
  CHECK(s3_object(&s, "DELETE", "override", "", "") == 204U);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"defaultEventBasedHold\":false,\"storageClass\":\"STANDARD\"}") == 200U);
  CHECK(s3_call(&s, "DELETE", bucket, "") == 204U);
  s2_close(&s);
  s3_open(&s);
  CHECK(s3_call(&s, "POST", "/storage/v1/b?project=demo-app", "{\"name\":\"new-one.appspot.com\",\"labels\":{\"k\":null}}") ==
        400U);
  CHECK(s3_str_is(&s, "error.message", "labels must be an object of strings"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/new-one.appspot.com", "") == 404U);
  CHECK(s3_call(&s, "POST", "/storage/v1/b?project=demo-app", "{\"name\":\"new-two.appspot.com\",\"labels\":{\"k\":\"v\"}}") ==
        200U);
  CHECK(s3_str_is(&s, "labels.k", "v") && s3_str_is(&s, "metageneration", "1") && s3_str_is(&s, "etag", "CAE="));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/new-two.appspot.com", "") == 200U && s3_str_is(&s, "labels.k", "v"));
  /* The provisioning body production's tools send. */
  CHECK(s3_call(&s, "POST", "/storage/v1/b",
                "{\"name\":\"created-ubla\",\"location\":\"US-CENTRAL1\",\"iamConfiguration\":{\"uniformBucketLevelAccess\":"
                "{\"enabled\":true}},\"softDeletePolicy\":{\"retentionDurationSeconds\":0}}") == 200U);
  const femu_json_val_t *ubla = s3_at(s3_body(&s), "iamConfiguration.uniformBucketLevelAccess.enabled");
  CHECK(ubla != NULL && ubla->kind == FEMU_JSON_BOOL && ubla->u.bool_val);
  CHECK(s3_call(&s, "POST", "/storage/v1/b",
                "{\"name\":\"created-string\",\"softDeletePolicy\":{\"retentionDurationSeconds\":\"0\"}}") == 200U);
  CHECK(s3_str_is(&s, "softDeletePolicy.retentionDurationSeconds", "0"));
  CHECK(s3_call(&s, "POST", "/storage/v1/b",
                "{\"name\":\"created-days\",\"softDeletePolicy\":{\"retentionDurationSeconds\":864000}}") == 200U);
  CHECK(s3_call(&s, "GET", "/storage/v1/b/created-days", "") == 200U);
  CHECK(s3_str_is(&s, "softDeletePolicy.retentionDurationSeconds", "864000"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/created-ubla", "") == 200U);
  CHECK(s3_str_is(&s, "softDeletePolicy.retentionDurationSeconds", "0"));
  CHECK(s3_call(&s, "PATCH", "/storage/v1/b/created-ubla", "{\"labels\":{\"k\":\"v\"}}") == 200U);
  CHECK(s3_str_is(&s, "softDeletePolicy.retentionDurationSeconds", "0"));
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"bad-soft\",\"softDeletePolicy\":{\"retentionDurationSeconds\":1}}") ==
        400U);
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"bad-loc\",\"location\":\"nowhere\"}") == 400U);
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"labels\":{}}") == 400U && s3_str_is(&s, "error.message", "Required"));
  CHECK(s3_str_is(&s, "error.errors.0.reason", "required"));
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"Bad_Name\"}") == 400U);
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "not json") == 400U);
  /* A bucket's DELETE: 204 with an explicit zero length and a JSON type; a bucket with an object is a 409. */
  CHECK(s3_call(&s, "DELETE", "/storage/v1/b/new-two.appspot.com", "") == 204U);
  CHECK(s2_header_is("content-length", "0") && g_s2.body.len == 0U);
  CHECK(g_s2.ct != NULL && strcmp(g_s2.ct, "application/json") == 0);
  CHECK(s2_header_is("vary", "Origin, X-Origin"));
  CHECK(s2_header_is("cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/new-two.appspot.com", "") == 404U);
  (void)s3_upload(&s, "a.txt", "x");
  CHECK(s3_call(&s, "DELETE", S3_B, "") == 409U);
  CHECK(s3_str_is(&s, "error.message", "The bucket you tried to delete is not empty."));
  CHECK(s3_call(&s, "DELETE", "/storage/v1/b/ghost-bucket", "") == 404U);
  /* The short spelling: the same resource and state. */
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U);
  char lng[2048];
  snprintf(lng, sizeof(lng), "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  CHECK(s3_call(&s, "GET", "/b/" S3_BUCKET, "") == 200U && s3_body_eq(&s, lng));
  CHECK(s3_call(&s, "PATCH", "/b/" S3_BUCKET, "{\"versioning\":{\"enabled\":true}}") == 200U);
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"versioning\":{\"enabled\":true}}"));
  CHECK(s3_call(&s, "GET", "/b/ghost-bucket", "") == 404U);
  CHECK(s3_str_is(&s, "error.message", "The specified bucket does not exist."));
  CHECK(s3_call(&s, "PATCH", "/b/ghost-bucket", "{\"versioning\":{\"enabled\":true}}") == 404U);
  /* Its creation, listing and deletion are those of the long one: the clients that take a host without a path, such as
   * the Node.js client with `apiEndpoint`, send them. */
  CHECK(s3_call(&s, "DELETE", "/b/" S3_BUCKET, "") == 409U);
  CHECK(s3_str_is(&s, "error.message", "The bucket you tried to delete is not empty."));
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U);
  CHECK(s3_call(&s, "DELETE", "/b/ghost-bucket", "") == 404U);
  CHECK(s3_call(&s, "POST", "/b?project=demo-app", "{\"name\":\"x-bucket\",\"labels\":{\"k\":\"v\"}}") == 200U);
  CHECK(s3_str_is(&s, "kind", "storage#bucket") && s3_str_is(&s, "name", "x-bucket") && s3_str_is(&s, "labels.k", "v"));
  CHECK(s3_call(&s, "GET", "/storage/v1/b/x-bucket", "") == 200U && s3_str_is(&s, "labels.k", "v"));
  CHECK(s3_call(&s, "POST", "/b", "{\"labels\":{}}") == 400U && s3_str_is(&s, "error.message", "Required"));
  /* A name that is taken: a created, a default and an implicitly made bucket, on both spellings. Nothing changes. */
  (void)s3_upload_to(&s, "implicit-bucket", "a.txt", "x");
  static const char *const k_taken[] = {"x-bucket", S3_BUCKET, "implicit-bucket"};
  static const char *const k_create[] = {"/b?project=demo-app", "/storage/v1/b?project=demo-app"};
  for (size_t i = 0U; i < sizeof(k_taken) / sizeof(k_taken[0]); i++) {
    for (size_t j = 0U; j < 2U; j++) {
      char body[128];
      snprintf(body, sizeof(body), "{\"name\":\"%s\",\"labels\":{\"k\":\"changed\"}}", k_taken[i]);
      CHECK(s3_call(&s, "POST", k_create[j], body) == 409U);
      CHECK(s3_str_is(&s, "error.errors.0.reason", "conflict") && s3_str_is(&s, "error.errors.0.domain", "global"));
      CHECK(s3_str_is(&s, "error.message",
                      "Your previous request to create the named bucket succeeded and you already own it."));
    }
  }
  CHECK(s3_call(&s, "GET", "/b/x-bucket", "") == 200U && s3_str_is(&s, "labels.k", "v"));
  /* Deleting it frees the name. */
  CHECK(s3_call(&s, "DELETE", "/b/x-bucket", "") == 204U && g_s2.body.len == 0U);
  CHECK(s3_call(&s, "GET", "/b/x-bucket", "") == 404U);
  CHECK(s3_call(&s, "POST", "/b", "{\"name\":\"x-bucket\"}") == 200U && !s3_has(&s, "labels"));
  /* No other method has a meaning on the collection, and a bucket is not made by PUT. */
  CHECK(s3_call(&s, "PATCH", "/b", "{}") >= 400U && s3_call(&s, "DELETE", "/storage/v1/b", "") >= 400U);
  CHECK(s3_call(&s, "PUT", "/storage/v1/b/y-bucket", "{}") >= 400U);
  CHECK(s3_call(&s, "GET", "/b/y-bucket", "") == 404U);
  s2_close(&s);

  /* Booleans of a listing are read whatever their case, as the Python client writes them (`versions=True`). */
  s3_open(&s);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":true}}") == 200U);
  (void)s3_upload(&s, "d/a.txt", "one");
  (void)s3_upload(&s, "d/a.txt", "two");
  (void)s3_upload(&s, "d/", "marker");
  static const struct {
    const char *text;
    bool on;
  } k_flags[] = {{"true", true}, {"True", true}, {"TRUE", true}, {"tRuE", true}, {"false", false}, {"False", false}};
  for (size_t i = 0U; i < sizeof(k_flags) / sizeof(k_flags[0]); i++) {
    char path[160];
    snprintf(path, sizeof(path), S3_B "/o?prefix=d%%2Fa&versions=%s", k_flags[i].text);
    CHECK(s3_call(&s, "GET", path, "") == 200U);
    CHECK(s3_has(&s, "items.0") && s3_has(&s, "items.1") == k_flags[i].on);
    snprintf(path, sizeof(path), S3_B "/o?delimiter=%%2F&includeTrailingDelimiter=%s", k_flags[i].text);
    CHECK(s3_call(&s, "GET", path, "") == 200U);
    CHECK(s3_has(&s, "prefixes.0") && s3_has(&s, "items") == k_flags[i].on);
  }
  CHECK(s3_call(&s, "GET", S3_B "/o?delimiter=%2F&includeTrailingDelimiter=Truee", "") == 400U);
  CHECK(s3_call(&s, "GET", S3_B "/o?delimiter=%2F&includeTrailingDelimiter=1", "") == 400U);
  s2_close(&s);

  /* The emulator profile: the official emulator's answers, and nothing stored. */
  s3_open_profile(&s, false);
  CHECK(s3_call(&s, "GET", "/b/" S3_BUCKET, "") == 404U);
  CHECK(s3_str_is(&s, "error.message", "No such object: b/" S3_BUCKET));
  CHECK(s3_call(&s, "PATCH", "/b/" S3_BUCKET, "{\"versioning\":{\"enabled\":true}}") == 501U);
  CHECK(s3_call(&s, "GET", S3_B, "") == 200U && !s3_has(&s, "versioning"));
  /* Nothing was stored: a strict server on the same store would still see no versioning (the PATCH was refused). */
  (void)s3_upload(&s, "a.txt", "one");
  (void)s3_upload(&s, "a.txt", "two");
  CHECK(s3_call(&s, "GET", S3_B "/o?versions=true", "") == 200U && s3_str_is(&s, "items.0.name", "a.txt"));
  CHECK(!s3_has(&s, "items.1"));
  CHECK(s3_call(&s, "DELETE", S3_B, "") == 409U);
  CHECK(!s2_header_is("content-length", "0"));
  /* The bucket collection is served in both profiles: the server client libraries create and list buckets. */
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"x-bucket\"}") == 200U);
  CHECK(s3_call(&s, "GET", "/storage/v1/b", "") == 200U && s3_str_is(&s, "kind", "storage#buckets"));
  CHECK(s3_call(&s, "POST", "/b", "{\"name\":\"x-bucket\"}") != 200U);
  CHECK(s3_call(&s, "DELETE", "/storage/v1/b/x-bucket", "") == 204U);
  CHECK(s3_call(&s, "DELETE", "/b/" S3_BUCKET, "") == 501U);
  s2_close(&s);
}

/* Ports `strict_copy_to_with_an_empty_text_body_is_a_parse_error` (storage_obs_v41.rs:567) and
 * `the_emulator_profile_still_copies_with_an_empty_body` (694). */
static FEMU_TEST_NOINLINE void test_strict_storage3_copy_content_type(void) {
  FILE *table = fopen("verification/pict/storage-copy-content-type.tsv", "r");
  CHECK(table != NULL);
  char row[80];
  CHECK(fgets(row, sizeof(row), table) != NULL && strcmp(row, "Profile\tMethod\tOverride\n") == 0);
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[16], method[16], override[16];
    CHECK(sscanf(row, "%15s %15s %15s", profile, method, override) == 3);
    bool strict = strcmp(profile, "Strict") == 0;
    bool rewrite = strcmp(method, "Rewrite") == 0;
    CHECK(strict || strcmp(profile, "Emulator") == 0);
    CHECK(rewrite || strcmp(method, "Copy") == 0);
    s2_env_t s;
    s3_open_profile(&s, strict);
    CHECK(s3_upload(&s, "source", "data") != 0U);
    char content[1025], body[1100], target[256];
    const char *expected = "application/json";
    const char *request = body;
    size_t length = 0U;
    bool accepted = true;
    if (strcmp(override, "Omit") == 0) request = "{}";
    else if (strcmp(override, "Empty") == 0) expected = "";
    else if (strcmp(override, "Short") == 0) expected = "image/png";
    else if (strcmp(override, "Max255") == 0) length = 255U;
    else if (strcmp(override, "Len256") == 0) length = 256U;
    else if (strcmp(override, "Long") == 0) length = sizeof(content) - 1U;
    else if (strcmp(override, "Null") == 0) {
      request = "{\"contentType\":null}";
      expected = "application/octet-stream";
    } else if (strcmp(override, "Number") == 0) {
      request = "{\"contentType\":32}";
      expected = "application/octet-stream";
    } else {
      CHECK(strcmp(override, "Control") == 0);
      request = "{\"contentType\":\"text/plain\\ninvalid\"}";
      accepted = false;
    }
    if (length > 0U) {
      memset(content, 'x', length);
      content[length] = '\0';
      expected = content;
    }
    if (request == body) snprintf(body, sizeof(body), "{\"contentType\":\"%s\"}", expected);
    snprintf(target, sizeof(target), S3_B "/o/source/%s/b/" S3_BUCKET "/o/copy", rewrite ? "rewriteTo" : "copyTo");
    CHECK(s3_call(&s, "POST", target, request) == (accepted ? 200U : 400U));
    if (accepted) {
      CHECK(s3_str_is(&s, rewrite ? "resource.contentType" : "contentType", expected));
      CHECK(s3_object(&s, "GET", "copy", "", "") == 200U);
      CHECK(s3_str_is(&s, "contentType", expected));
      CHECK(s3_media_is(&s, "copy", "", "data"));
    } else {
      CHECK(s3_object(&s, "GET", "copy", "", "") == 404U);
    }
    CHECK(s3_object(&s, "GET", "source", "", "") == 200U);
    CHECK(s3_str_is(&s, "contentType", "application/json"));
    s2_close(&s);
  }
  CHECK(!ferror(table));
  fclose(table);

  s2_env_t s;
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t old = s3_upload(&s, "source", "version-one");
  CHECK(s3_object(&s, "PATCH", "source", "", "{\"contentType\":\"\"}") == 200U);
  CHECK(s3_upload(&s, "source", "version-two") != old);
  char target[256], query[64];
  snprintf(target, sizeof(target), S3_B "/o/source/rewriteTo/b/" S3_BUCKET "/o/archived?sourceGeneration=%" PRIu64, old);
  CHECK(s3_call(&s, "POST", target, "{}") == 200U);
  CHECK(s3_str_is(&s, "resource.contentType", ""));
  CHECK(s3_object(&s, "GET", "archived", "", "") == 200U);
  CHECK(s3_str_is(&s, "contentType", ""));
  CHECK(s3_media_is(&s, "archived", "", "version-one"));
  CHECK(s3_object(&s, "GET", "source", s3_gq(query, sizeof(query), old), "") == 200U);
  CHECK(s3_str_is(&s, "contentType", ""));
  CHECK(s3_object(&s, "GET", "source", "", "") == 200U);
  CHECK(s3_str_is(&s, "contentType", "application/json"));

  /* PUT preserves an omitted long type and accepts new types on both sides of the upload header boundary. */
  char long_type[257], request[300];
  memset(long_type, 'x', sizeof(long_type) - 1U);
  long_type[sizeof(long_type) - 1U] = '\0';
  snprintf(request, sizeof(request), "{\"contentType\":\"%s\"}", long_type);
  CHECK(s3_call(&s, "POST", S3_B "/o/source/copyTo/b/" S3_BUCKET "/o/long", request) == 200U);
  CHECK(s3_object(&s, "PUT", "long", "", "{}") == 200U);
  CHECK(s3_object(&s, "GET", "long", "", "") == 200U);
  CHECK(s3_str_is(&s, "contentType", long_type));
  long_type[0] = 'y';
  snprintf(request, sizeof(request), "{\"contentType\":\"%s\"}", long_type);
  CHECK(s3_object(&s, "PUT", "long", "", request) == 200U);
  CHECK(s3_str_is(&s, "contentType", long_type));
  CHECK(s3_object(&s, "GET", "long", "", "") == 200U);
  CHECK(s3_str_is(&s, "contentType", long_type));
  long_type[255] = '\0';
  snprintf(request, sizeof(request), "{\"contentType\":\"%s\"}", long_type);
  CHECK(s3_object(&s, "PUT", "long", "", request) == 200U);
  CHECK(s3_str_is(&s, "contentType", long_type));
  CHECK(s3_object(&s, "PUT", "long", "", "{\"contentType\":\"\"}") == 200U);
  CHECK(s3_str_is(&s, "contentType", ""));
  CHECK(s3_object(&s, "GET", "long", "", "") == 200U);
  CHECK(s3_str_is(&s, "contentType", ""));

  static const char *const fields[] = {"contentDisposition", "contentEncoding", "contentLanguage", "cacheControl"};
  for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    snprintf(request, sizeof(request), "{\"%s\":\"invalid\\nvalue\"}", fields[i]);
    CHECK(s3_call(&s, "POST", S3_B "/o/source/rewriteTo/b/" S3_BUCKET "/o/refused", request) == 400U);
    CHECK(s3_object(&s, "GET", "refused", "", "") == 404U);
  }
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_strict_storage3_copy_parse_error(void) {
  static const char *const k_refused[] = {"text/plain;charset=UTF-8", "TEXT/PLAIN", "text/plain; charset=utf-8",
                                          " Text/Plain ;Charset=UTF-8", "text/plain; charset =utf-8",
                                          "text/plain;charset= UTF-8"};
  static const char *const k_served[] = {"application/json",
                                         "text/plain;charset=utf-8;charset=utf-8",
                                         "text/plain; ;charset=utf-8",
                                         "text/plain;charset=utf-8;",
                                         "text/plain-extra",
                                         "text/plainx;charset=UTF-8",
                                         "text/plain; charset=latin1",
                                         "text/plain; format=flowed",
                                         "text/plain; charset=utf-8; format=flowed",
                                         "text/plain; utf-8",
                                         "text/plain; charset"};
  const char *copy = S3_B "/o/a.txt/copyTo/b/" S3_BUCKET "/o/copy.txt";
  s2_env_t s;
  s3_open(&s);
  (void)s3_upload(&s, "a.txt", "hello");
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    s2_hdr_t h[] = {{"Content-Type", k_refused[i]}};
    CHECK(s2_send_body(&s, S2_START, "POST", copy, h, 1U, "", 0U) == 400U);
    CHECK(s3_str_is(&s, "error.message", "Parse Error") && s3_str_is(&s, "error.errors.0.reason", "parseError"));
    CHECK(s3_object(&s, "GET", "copy.txt", "", "") == 404U);
  }
  for (size_t i = 0U; i < sizeof(k_served) / sizeof(k_served[0]); i++) {
    s2_hdr_t h[] = {{"Content-Type", k_served[i]}};
    CHECK(s2_send_body(&s, S2_START, "POST", copy, h, 1U, "", 0U) == 200U);
  }
  /* No content type, a body, and a rewrite are served. */
  CHECK(s2_send_body(&s, S2_START, "POST", copy, NULL, 0U, "", 0U) == 200U);
  s2_hdr_t text[] = {{"Content-Type", "text/plain;charset=UTF-8"}};
  CHECK(s2_send_body(&s, S2_START, "POST", copy, text, 1U, "{}", 2U) == 200U);
  CHECK(s2_send_body(&s, S2_START, "POST", S3_B "/o/a.txt/rewriteTo/b/" S3_BUCKET "/o/r.txt", text, 1U, "", 0U) == 200U);
  s2_close(&s);
  /* The emulator profile copies. */
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "a.txt", "hello");
  CHECK(s2_send_body(&s, S2_START, "POST", copy, text, 1U, "", 0U) == 200U);
  CHECK(s2_send_body(&s, S2_START, "POST", copy, NULL, 0U, "", 0U) == 200U);
  s2_close(&s);
}

/* --- femu_storage_config.c at its boundaries (mutation survivors of the first run) --- */

static const char k_s3_len_min[] = "a bucket name has at least 3 characters";
static const char k_s3_len_max[] = "a bucket name has at most 222 characters";
static const char k_s3_alphabet[] = "a bucket name uses lowercase letters, digits, '-', '_' and '.' only";
static const char k_s3_ends[] = "a bucket name starts and ends with a letter or a digit";
static const char k_s3_component[] = "each dot-separated component of a bucket name has 1 to 63 characters";
static const char k_s3_goog[] = "a bucket name does not start with 'goog' or contain 'google'";
static const char k_s3_ip[] = "a bucket name is not shaped like an IP address";

/* `n` copies of `ch`, then `tail`, in a static buffer per slot. */
static const char *s3_repeat(unsigned slot, char ch, size_t n, const char *tail) {
  static char bufs[4][300];
  char *b = bufs[slot];
  memset(b, ch, n);
  snprintf(b + n, sizeof(bufs[0]) - n, "%s", tail);
  return b;
}

/* `bucket_name_violation` (reference `name.rs`) at each boundary of its alphabet, lengths, components and shapes. */
static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_names(void) {
  char len222[260], len223[260];
  /* 63 + 1 + 63 + 1 + 63 + 1 + 30 = 222 characters, every component within 63. */
  CHECK((size_t)snprintf(len222, sizeof(len222), "%s.%s.%s.%s", s3_repeat(0, 'a', 63U, ""), s3_repeat(1, 'b', 63U, ""),
           s3_repeat(2, 'c', 63U, ""), s3_repeat(3, 'd', 30U, "")) < sizeof(len222));
  CHECK((size_t)snprintf(len223, sizeof(len223), "%se", len222) < sizeof(len223));
  const struct {
    const char *name;
    const char *want; /* NULL: a valid name */
  } k_cases[] = {
      {"ab", k_s3_len_min},
      {"abc", NULL},
      {len222, NULL},
      {len223, k_s3_len_max},
      {s3_repeat(0, 'a', 63U, ""), NULL},
      {s3_repeat(1, 'a', 64U, ""), k_s3_component},
      {s3_repeat(2, 'a', 64U, ".b"), k_s3_component},
      {"a..b", k_s3_component},
      /* The alphabet, in the middle: each edge of each range, and the byte beside it. */
      {"a0b", NULL},
      {"a9b", NULL},
      {"aab", NULL},
      {"azb", NULL},
      {"a-b", NULL},
      {"a_b", NULL},
      {"a/b", k_s3_alphabet},
      {"a:b", k_s3_alphabet},
      {"a`b", k_s3_alphabet},
      {"a{b", k_s3_alphabet},
      {"aAb", k_s3_alphabet},
      {"a b", k_s3_alphabet},
      /* The last byte is checked against the alphabet before the ends are. */
      {"abC", k_s3_alphabet},
      {"ab/", k_s3_alphabet},
      /* The first and the last: a letter or a digit, each edge. */
      {"0ab", NULL},
      {"9ab", NULL},
      {"zab", NULL},
      {"ab0", NULL},
      {"ab9", NULL},
      {"aba", NULL},
      {"abz", NULL},
      {"-ab", k_s3_ends},
      {"_ab", k_s3_ends},
      {".ab", k_s3_ends},
      {"ab-", k_s3_ends},
      {"ab_", k_s3_ends},
      {"ab.", k_s3_ends},
      /* `goog` at the start (exactly four characters too) and `google` anywhere (at the very end too). */
      {"goog", k_s3_goog},
      {"googx", k_s3_goog},
      {"agoogle", k_s3_goog},
      {"agoogl", NULL},
      {"gooa", NULL},
      /* An IP address: four parts of decimal digits up to 255, each digit's edge. */
      {"1.2.3.4", k_s3_ip},
      {"1.2.3.0", k_s3_ip},
      {"1.2.3.9", k_s3_ip},
      {"0.9.90.255", k_s3_ip},
      {"1.2.3.256", NULL},
      {"1.2.3", NULL},
      {"1.2.3.4.5", NULL},
      {"1.2.3.4a", NULL},
      {"1.2.3a.4", NULL},
      {"a.b.c.d", NULL},
      {"1.2.3.-4", NULL},
      {"1.2.3._4", NULL},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    const char *got = femu_storage_bucket_name_violation(femu_slice_from_cstr(k_cases[i].name));
    bool ok = k_cases[i].want == NULL ? got == NULL : got != NULL && strcmp(got, k_cases[i].want) == 0;
    if (!ok) fprintf(stderr, "bucket name %s: %s\n", k_cases[i].name, got != NULL ? got : "(valid)");
    CHECK(ok);
  }
}

/* `storage.cors` for one bucket from `json`; `false` (with the message in `err`) when refused. */
static bool s3_cors(femu_storage_settings_t *s, const char *json, char *err, size_t cap) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_json_val_t root;
  CHECK(femu_json_parse(femu_slice_from_cstr(json), &arena, &root) == FEMU_JSON_OK);
  err[0] = '\0';
  bool ok = femu_storage_settings_set_cors(s, femu_slice_from_cstr("bk"), &root, err, cap);
  femu_arena_destroy(&arena);
  return ok;
}

/* The CORS rule parser at each edge of the origin, method and header alphabets, the age range and the quoting of an
 * unknown key (reference `storage_cors.rs` `parse_rule`). */
static FEMU_TEST_NOINLINE void test_strict_storage3_cors_rules(void) {
  static const struct {
    const char *json;
    const char *want; /* NULL: accepted */
  } k_cases[] = {
      /* Origins: printable ASCII from `!` to `~`, without `\`. */
      {"[{\"origin\":[\"!\"]}]", NULL},
      {"[{\"origin\":[\"~\"]}]", NULL},
      {"[{\"origin\":[\"a\\\"b\"]}]", NULL},
      {"[{\"origin\":[\"a b\"]}]", "[0]: origin holds an entry that is not valid"},
      {"[{\"origin\":[\"ab \"]}]", "[0]: origin holds an entry that is not valid"},
      {"[{\"origin\":[\"a\\u001fb\"]}]", "[0]: origin holds an entry that is not valid"},
      {"[{\"origin\":[\"a\\u007fb\"]}]", "[0]: origin holds an entry that is not valid"},
      {"[{\"origin\":[\"a\\\\b\"]}]", "[0]: origin holds an entry that is not valid"},
      /* Methods: `A` to `Z` and `-`. */
      {"[{\"method\":[\"AZ-\"]}]", NULL},
      {"[{\"method\":[\"A@\"]}]", "[0]: method holds an entry that is not valid"},
      {"[{\"method\":[\"A[\"]}]", "[0]: method holds an entry that is not valid"},
      {"[{\"method\":[\"GEt\"]}]", "[0]: method holds an entry that is not valid"},
      /* Header names: an HTTP token. */
      {"[{\"responseHeader\":[\"azAZ09!#$%&'*+-.^_`|~\"]}]", NULL},
      {"[{\"responseHeader\":[\"a@\"]}]", "[0]: responseHeader holds an entry that is not valid"},
      {"[{\"responseHeader\":[\"a[\"]}]", "[0]: responseHeader holds an entry that is not valid"},
      {"[{\"responseHeader\":[\"a{\"]}]", "[0]: responseHeader holds an entry that is not valid"},
      {"[{\"responseHeader\":[\"a/\"]}]", "[0]: responseHeader holds an entry that is not valid"},
      {"[{\"responseHeader\":[\"a:\"]}]", "[0]: responseHeader holds an entry that is not valid"},
      {"[{\"responseHeader\":[\"a\\u0000\"]}]", "[0]: responseHeader holds an entry that is not valid"},
      /* The age: a whole number from 0 to 2^32 - 1. */
      {"[{\"maxAgeSeconds\":0}]", NULL},
      {"[{\"maxAgeSeconds\":4294967295}]", NULL},
      {"[{\"maxAgeSeconds\":-1}]", "[0]: maxAgeSeconds must be a non-negative whole number"},
      {"[{\"maxAgeSeconds\":4294967296}]", "[0]: maxAgeSeconds must be a non-negative whole number"},
      /* An unknown key is quoted as Rust's `{:?}` does: control characters escaped, a space and `!` kept. */
      {"[{\"a\\u001f b!\":1}]",
       "[0]: has an unknown key \"a\\u{1f} b!\" (expected origin, method, responseHeader, maxAgeSeconds)"},
      {"[{\"\\u007f\\u0001\\\"\\\\\\t\\n\\r\\u0000\":1}]",
       "[0]: has an unknown key \"\\u{7f}\\u{1}\\\"\\\\\\t\\n\\r\\0\" (expected origin, method, responseHeader, "
       "maxAgeSeconds)"},
  };
  char err[512];
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    femu_storage_settings_t *s = femu_storage_settings_new();
    CHECK(s != NULL);
    bool ok = s3_cors(s, k_cases[i].json, err, sizeof(err));
    bool want = k_cases[i].want == NULL ? ok : !ok && strcmp(err, k_cases[i].want) == 0;
    if (!want) fprintf(stderr, "cors %s: %s\n", k_cases[i].json, ok ? "(accepted)" : err);
    CHECK(want);
    femu_storage_settings_free(s);
  }
  /* The ages kept. */
  femu_storage_settings_t *s = femu_storage_settings_new();
  CHECK(s != NULL && s3_cors(s, "[{\"maxAgeSeconds\":4294967295},{\"maxAgeSeconds\":0},{}]", err, sizeof(err)));
  const femu_storage_bucket_cors_t *c = femu_storage_settings_cors(s, femu_slice_from_cstr("bk"));
  CHECK(c != NULL && c->rule_count == 3U && c->rules[0].max_age_seconds == 4294967295U);
  CHECK(c->rules[1].max_age_seconds == 0U && c->rules[2].max_age_seconds == 3600U);
  femu_storage_settings_free(s);
  /* A long unknown key is cut inside its quotes: 157 of its characters fit the 160-byte buffer. */
  char json[400], want[400];
  snprintf(json, sizeof(json), "[{\"%s\":1}]", s3_repeat(0, 'x', 200U, ""));
  snprintf(want, sizeof(want), "[0]: has an unknown key \"%s\" (expected origin, method, responseHeader, maxAgeSeconds)",
           s3_repeat(1, 'x', 157U, ""));
  s = femu_storage_settings_new();
  CHECK(s != NULL && !s3_cors(s, json, err, sizeof(err)));
  if (strcmp(err, want) != 0) fprintf(stderr, "long key: %s\n", err);
  CHECK(strcmp(err, want) == 0);
  femu_storage_settings_free(s);
}

static const char *s3_cors_header(const femu_storage_cors_headers_t *h, const char *name) {
  static char value[256];
  for (size_t i = 0U; i < h->count; i++) {
    if (femu_slice_eq(h->name[i], femu_slice_from_cstr(name))) {
      snprintf(value, sizeof(value), "%.*s", (int)h->value[i].len, (const char *)h->value[i].ptr);
      return value;
    }
  }
  return NULL;
}

static bool s3_cors_header_is(const femu_storage_cors_headers_t *h, const char *name, const char *want) {
  const char *got = s3_cors_header(h, name);
  if (got == NULL || strcmp(got, want) != 0) fprintf(stderr, "%s: %s, want %s\n", name, got ? got : "(none)", want);
  return got != NULL && strcmp(got, want) == 0;
}

/* The CORS decisions (reference `BucketCors::actual`, `BucketCors::preflight`): header names compare without case at
 * each edge of `A`-`Z`, every name of a rule is looked at, lists join with commas, and the answer keeps all its
 * headers. */
static FEMU_TEST_NOINLINE void test_strict_storage3_cors_decisions(void) {
  femu_storage_settings_t *s = femu_storage_settings_new();
  char err[256];
  CHECK(s != NULL && s3_cors(s,
                             "[{\"origin\":[\"https://a.test\"],\"method\":[\"GET\",\"PUT\"],"
                             "\"responseHeader\":[\"x-AZ\",\"az\",\"q\",\"`\",\"ab\"],\"maxAgeSeconds\":7},"
                             "{\"origin\":[\"https://b.test\"],\"method\":[\"GET\"]},"
                             "{\"origin\":[\"https://c.test\"],\"method\":[\"GET\"],\"responseHeader\":[\"a\",\"b\"]},"
                             "{\"origin\":[\"*\"],\"method\":[\"*\"],\"responseHeader\":[\"*\"]}]",
                             err, sizeof(err)));
  const femu_storage_bucket_cors_t *c = femu_storage_settings_cors(s, femu_slice_from_cstr("bk"));
  CHECK(c != NULL && femu_storage_settings_cors(s, femu_slice_from_cstr("other")) == NULL);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_storage_cors_headers_t h;
  femu_slice_t a = femu_slice_from_cstr("https://a.test");
  femu_slice_t get = femu_slice_from_cstr("GET");
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  /* Each case of `A`-`Z`, on the rule's side and on the request's; the last character counts. */
  static const struct {
    const char *request;
    const char *allowed; /* NULL: the first rule refuses (the wildcard rule then answers) */
  } k_names[] = {
      {"X-az", "x-AZ"},
      {"x-AZ", "x-AZ"},
      {"AZ", "az"},
      {"Az, aZ", "az"},
      {"x-ay", NULL},
      {"aY", NULL},
      {"@", NULL},
      {"Q", "q"},
      {"AB", "ab"},
      {"ac", NULL},
      {"q, ,ab", "q,ab"},
      {"\tq ,\r\nab\x0b,\x0c", "q,ab"},
      {"x-az,q,`,ab", "x-AZ,q,`,ab"},
  };
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    CHECK(femu_storage_cors_preflight(c, a, get, true, femu_slice_from_cstr(k_names[i].request), &arena, &h));
    if (k_names[i].allowed != NULL) {
      CHECK(s3_cors_header_is(&h, "access-control-allow-origin", "https://a.test"));
      CHECK(s3_cors_header_is(&h, "access-control-allow-headers", k_names[i].allowed));
      CHECK(s3_cors_header_is(&h, "access-control-allow-methods", "GET,PUT"));
      CHECK(s3_cors_header_is(&h, "access-control-max-age", "7"));
      CHECK(s3_cors_header_is(&h, "vary", "Origin") && h.count == 5U);
    } else {
      CHECK(s3_cors_header_is(&h, "access-control-allow-origin", "*") && s3_cors_header(&h, "vary") == NULL);
      CHECK(s3_cors_header_is(&h, "access-control-allow-headers", k_names[i].request));
    }
  }
  /* The wildcard rule echoes one requested header, and answers a preflight that requests none. */
  femu_slice_t z = femu_slice_from_cstr("https://z.test");
  CHECK(femu_storage_cors_preflight(c, z, get, true, femu_slice_from_cstr("x-one"), &arena, &h));
  CHECK(s3_cors_header_is(&h, "access-control-allow-headers", "x-one") && h.count == 4U);
  CHECK(femu_storage_cors_preflight(c, z, get, false, none, &arena, &h));
  CHECK(s3_cors_header_is(&h, "access-control-allow-headers", "") && s3_cors_header_is(&h, "access-control-max-age", "3600"));
  CHECK(femu_storage_cors_preflight(c, a, get, false, none, &arena, &h));
  CHECK(s3_cors_header_is(&h, "access-control-allow-headers", "") && h.count == 5U);
  /* The last name of a rule is looked at too, and an actual answer joins the names with commas. */
  femu_slice_t cc = femu_slice_from_cstr("https://c.test");
  CHECK(femu_storage_cors_preflight(c, cc, get, true, femu_slice_from_cstr("b"), &arena, &h));
  CHECK(s3_cors_header_is(&h, "access-control-allow-origin", "https://c.test"));
  CHECK(s3_cors_header_is(&h, "access-control-allow-headers", "b"));
  CHECK(femu_storage_cors_actual(c, cc, get, &arena, &h));
  CHECK(s3_cors_header_is(&h, "access-control-expose-headers", "a,b") && h.count == 3U);
  /* A rule without response headers exposes none. */
  femu_slice_t b = femu_slice_from_cstr("https://b.test");
  CHECK(femu_storage_cors_actual(c, b, get, &arena, &h));
  CHECK(h.count == 2U && s3_cors_header(&h, "access-control-expose-headers") == NULL);
  CHECK(s3_cors_header_is(&h, "access-control-allow-origin", "https://b.test"));
  CHECK(femu_storage_cors_actual(c, a, get, &arena, &h));
  CHECK(s3_cors_header_is(&h, "access-control-expose-headers", "x-AZ,az,q,`,ab"));
  /* No rule: nothing at all. */
  CHECK(!femu_storage_cors_actual(NULL, a, get, &arena, &h) && h.count == 0U);
  CHECK(!femu_storage_cors_preflight(NULL, a, get, false, none, &arena, &h) && h.count == 0U);
  femu_arena_destroy(&arena);
  femu_storage_settings_free(s);
}

/* The router's view of a path (reference `storage.rs` `route`, `decode_segment`, `fallthrough`, `cors_bucket`): each
 * edge of the percent escapes' hex digits, UTF-8 of one byte, the fifth method of a list, the last character of a later
 * segment, and paths that name no bucket for any method. */
static FEMU_TEST_NOINLINE void test_strict_storage3_cors_route_edges(void) {
  static const struct {
    const char *method, *path;
    bool json_api_endpoint, has_bucket;
    const char *bucket;
    bool firebase, json_api_route;
  } k_cases[] = {
      {"GET", "/v0/b/%30%39%3a%3f%3A%3F%0a%7f/o", false, true, "09:?:?\n\x7f", true, false},
      {"GET", "/v0/b/%c2%a0%C2%A0%f0%9f%98%80%F0%9F%98%80%ef%bf%bd/o", false, true,
       "\xc2\xa0\xc2\xa0\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xef\xbf\xbd", true, false},
      {"GET", "/v0/b/a%41/o", false, true, "aA", true, false},
      {"GET", "/v0/b/%3g/o", false, false, NULL, false, false},
      {"GET", "/v0/b/%3G/o", false, false, NULL, false, false},
      {"GET", "/v0/b/%3:/o", false, false, NULL, false, false},
      {"GET", "/v0/b/%3`/o", false, false, NULL, false, false},
      {"GET", "/v0/b/%3@/o", false, false, NULL, false, false},
      {"GET", "/v0/b/%g3/o", false, false, NULL, false, false},
      {"GET", "/v0/b/%G3/o", false, false, NULL, false, false},
      {"GET", "/v0/b/%ff/o", false, false, NULL, false, false},
      {"GET", "/v0/b/%c3/o", false, false, NULL, false, false},
      {"GET", "/v0/b/a%4/o", false, false, NULL, false, false},
      {"DELETE", "/v0/b/bk/o/obj", false, true, "bk", true, false},
      {"PATCH", "/v0/b/bk/o/obj", false, true, "bk", true, false},
      {"DELETE", "/v0/b/bk/o", false, false, NULL, false, false},
      /* The XML-style route: every later segment decodes, the last character of the last one included. */
      {"GET", "/bk/a%41", false, true, "bk", false, false},
      {"GET", "/bk/a/b%41", false, true, "bk", false, false},
      {"GET", "/bk/a%4", false, false, NULL, false, false},
      {"GET", "/bk/a%ff/b", false, false, NULL, false, false},
      /* A JSON-API path that is no route, and an OPTIONS naming no bucket for any method. */
      {"GET", "/storage/v1/zzz", false, true, "storage", false, false},
      {"OPTIONS", "/", false, false, NULL, false, false},
      {"OPTIONS", "/v0", false, true, "v0", false, false},
      {"OPTIONS", "/storage/v1/zzz", false, true, "storage", false, false},
      {"OPTIONS", "/storage/v1/b/bk/o/x", true, true, "bk", false, true},
      {"GET", "/storage/v1/b/", true, true, "storage", false, false},
      {"GET", "//storage/v1/b//", true, true, "storage", false, false},
      {"GET", "/storage/v1/b/bk", true, true, "bk", false, true},
      {"PATCH", "/b/bk", true, true, "bk", false, true},
  };
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    femu_storage_cors_route_t r;
    CHECK(femu_storage_cors_route(femu_slice_from_cstr(k_cases[i].method), femu_slice_from_cstr(k_cases[i].path),
                                  &arena, &r));
    bool ok = r.json_api_endpoint == k_cases[i].json_api_endpoint && r.has_bucket == k_cases[i].has_bucket &&
              (!r.has_bucket || (femu_slice_eq(r.bucket, femu_slice_from_cstr(k_cases[i].bucket)) &&
                                 r.firebase == k_cases[i].firebase && r.json_api_route == k_cases[i].json_api_route));
    if (!ok) {
      fprintf(stderr, "cors route %s %s: json %d bucket %d fb %d jr %d\n", k_cases[i].method, k_cases[i].path,
              r.json_api_endpoint, r.has_bucket, r.firebase, r.json_api_route);
    }
    CHECK(ok);
  }
  femu_arena_destroy(&arena);
}

/* `INTEGER` of `content` (a leading zero octet added when `sign` is set) at `out`; the size written. */
static size_t s3_der_int(uint8_t *out, const uint8_t *content, size_t len, bool sign) {
  uint8_t tmp[300];
  size_t n = 0U;
  if (sign) tmp[n++] = 0U;
  memcpy(tmp + n, content, len);
  return s2_der(out, 0x02U, tmp, n + len);
}

/* One key file from raw DER `der` under `label`, with the given newline; its registration's message ("" when it
 * registers). */
static const char *s3_key_from_der(const uint8_t *der, size_t len, const char *label, const char *newline) {
  static char pem[2048], err[256];
  s2_pem(femu_slice_from_bytes(der, len), label, newline, pem, sizeof(pem));
  femu_storage_settings_t *s = femu_storage_settings_new();
  CHECK(s != NULL);
  bool ok = s2_add_key(s, pem, strlen(pem), err, sizeof(err));
  if (ok) err[0] = '\0';
  femu_storage_settings_free(s);
  return err;
}

static const char *s3_key_text(const char *text) {
  static char err[256];
  femu_storage_settings_t *s = femu_storage_settings_new();
  CHECK(s != NULL);
  bool ok = s2_add_key(s, text, strlen(text), err, sizeof(err));
  if (ok) err[0] = '\0';
  femu_storage_settings_free(s);
  return err;
}

static bool s3_str_eq(const char *got, const char *want) {
  if (strcmp(got, want) != 0) fprintf(stderr, "got \"%s\", want \"%s\"\n", got, want);
  return strcmp(got, want) == 0;
}

/* The key reader at the edges of DER lengths, INTEGER magnitudes, the PEM framing, the JWK's base64url alphabet and a
 * service account's email (reference `storage_signature.rs` `SignerKeys`, main.rs `load_signer_keys`). */
static FEMU_TEST_NOINLINE void test_strict_storage3_key_edges(void) {
  static const char k_not_a_key[] =
      "a signing key file is not an RSA public or private key in PEM form, a service-account JSON or an RSA JWK";
  static const char k_bad_json[] = "a signing key JSON is neither a service account nor an RSA JWK";
  static const char k_short[] = "a signing key is shorter than 2048 bits";
  static const char k_unsupported[] =
      "a signing key is not a 2048-bit RSA key with exponent 65537, the only kind femu_cli verifies";
  s2_make_keys();
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&g_s2_key, n_be);
  static const uint8_t k_e[] = {0x01U, 0x00U, 0x01U};
  uint8_t inner[800], der[820];
  size_t at, total;

  /* `RSA PUBLIC KEY` with the outer length in two, three and four octets. */
  at = s3_der_int(inner, n_be, sizeof(n_be), true);
  at += s3_der_int(inner + at, k_e, sizeof(k_e), false);
  total = s2_der(der, 0x30U, inner, at);
  CHECK(s3_str_eq(s3_key_from_der(der, total, "RSA PUBLIC KEY", "\n"), ""));
  uint8_t long3[830];
  long3[0] = 0x30U;
  long3[1] = 0x83U;
  long3[2] = 0x00U;
  long3[3] = (uint8_t)(at >> 8U);
  long3[4] = (uint8_t)at;
  memcpy(long3 + 5, inner, at);
  CHECK(s3_str_eq(s3_key_from_der(long3, at + 5U, "RSA PUBLIC KEY", "\n"), ""));
  uint8_t long4[830];
  long4[0] = 0x30U;
  long4[1] = 0x84U;
  long4[2] = 0x00U;
  long4[3] = 0x00U;
  long4[4] = (uint8_t)(at >> 8U);
  long4[5] = (uint8_t)at;
  memcpy(long4 + 6, inner, at);
  CHECK(s3_str_eq(s3_key_from_der(long4, at + 6U, "RSA PUBLIC KEY", "\n"), k_not_a_key));
  /* The same `RSA PRIVATE KEY` (version, n, e), and a PEM whose Base64 runs up to the END line. */
  uint8_t priv_inner[800], priv[820];
  static const uint8_t k_version[] = {0x02U, 0x01U, 0x00U};
  memcpy(priv_inner, k_version, sizeof(k_version));
  memcpy(priv_inner + sizeof(k_version), inner, at);
  size_t priv_len = s2_der(priv, 0x30U, priv_inner, sizeof(k_version) + at);
  CHECK(s3_str_eq(s3_key_from_der(priv, priv_len, "RSA PRIVATE KEY", "\n"), ""));
  CHECK(s3_str_eq(s3_key_from_der(der, total, "RSA PUBLIC KEY", ""), ""));

  /* An exponent of 127 octets (short-form length 0x7F) is read, and is not 65537; a length octet of 0x80 (the
   * indefinite form) is not DER. */
  uint8_t big_e[128];
  memset(big_e, 0, sizeof(big_e));
  big_e[0] = 0x01U;
  big_e[126] = 0x01U;
  at = s3_der_int(inner, n_be, sizeof(n_be), true);
  at += s3_der_int(inner + at, big_e, 127U, false);
  total = s2_der(der, 0x30U, inner, at);
  CHECK(s3_str_eq(s3_key_from_der(der, total, "RSA PUBLIC KEY", "\n"), k_unsupported));
  at = s3_der_int(inner, n_be, sizeof(n_be), true);
  inner[at++] = 0x02U;
  inner[at++] = 0x80U;
  memcpy(inner + at, big_e, 128U);
  at += 128U;
  total = s2_der(der, 0x30U, inner, at);
  CHECK(s3_str_eq(s3_key_from_der(der, total, "RSA PUBLIC KEY", "\n"), k_not_a_key));

  /* A zero modulus, in one octet or two, is not a key; one bit short is short. */
  static const uint8_t k_zero1[] = {0x30U, 0x06U, 0x02U, 0x01U, 0x00U, 0x02U, 0x01U, 0x03U};
  static const uint8_t k_zero2[] = {0x30U, 0x07U, 0x02U, 0x02U, 0x00U, 0x00U, 0x02U, 0x01U, 0x03U};
  CHECK(s3_str_eq(s3_key_from_der(k_zero1, sizeof(k_zero1), "RSA PUBLIC KEY", "\n"), k_not_a_key));
  CHECK(s3_str_eq(s3_key_from_der(k_zero2, sizeof(k_zero2), "RSA PUBLIC KEY", "\n"), k_not_a_key));
  uint8_t n2047[FEMU_RSA2048_BYTES];
  memcpy(n2047, n_be, sizeof(n2047));
  n2047[0] = 0x40U;
  at = s3_der_int(inner, n2047, sizeof(n2047), false);
  at += s3_der_int(inner + at, k_e, sizeof(k_e), false);
  total = s2_der(der, 0x30U, inner, at);
  CHECK(s3_str_eq(s3_key_from_der(der, total, "RSA PUBLIC KEY", "\n"), k_short));

  /* JWKs: padding dropped, leading zero octets of the modulus dropped, an all-zero modulus refused, and each byte beside
   * the base64url alphabet's ranges refused. */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  uint8_t padded_n[1U + FEMU_RSA2048_BYTES];
  padded_n[0] = 0U;
  memcpy(padded_n + 1, n_be, sizeof(n_be));
  femu_slice_t n64, n64z;
  CHECK(femu_base64url_encode(femu_slice_from_bytes(n_be, sizeof(n_be)), &arena, &n64) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_bytes(padded_n, sizeof(padded_n)), &arena, &n64z) == FEMU_CRYPTO_OK);
  static char jwk[1024];
  static const struct {
    bool zero_n;
    const char *e;
    const char *want;
  } k_jwks[] = {
      {false, "AQAB", ""},       {false, "AQAB=", ""},          {true, "AQAB", ""},
      {false, "AAEAAQ", ""},     {false, "AQA@", k_bad_json},   {false, "AQA[", k_bad_json},
      {false, "AQA`", k_bad_json}, {false, "AQA{", k_bad_json}, {false, "AQA/", k_bad_json},
      {false, "AQA:", k_bad_json}, {false, "AQAZ", k_unsupported}, {false, "AQAz", k_unsupported},
      {false, "AQA9", k_unsupported},
  };
  for (size_t i = 0U; i < sizeof(k_jwks) / sizeof(k_jwks[0]); i++) {
    femu_slice_t n = k_jwks[i].zero_n ? n64z : n64;
    snprintf(jwk, sizeof(jwk), "{\"kty\":\"RSA\",\"n\":\"%.*s\",\"e\":\"%s\"}", (int)n.len, (const char *)n.ptr,
             k_jwks[i].e);
    if (strcmp(s3_key_text(jwk), k_jwks[i].want) != 0) fprintf(stderr, "jwk e=%s\n", k_jwks[i].e);
    CHECK(s3_str_eq(s3_key_text(jwk), k_jwks[i].want));
  }
  CHECK(s3_str_eq(s3_key_text("{\"kty\":\"RSA\",\"n\":\"AA\",\"e\":\"AQAB\"}"), k_bad_json));
  CHECK(s3_str_eq(s3_key_text("{\"kty\":\"RSA\",\"n\":\"AAAA\",\"e\":\"AQAB\"}"), k_bad_json));
  /* One byte that is not UTF-8, and a lone `{`. */
  CHECK(s3_str_eq(s3_key_text("\xff"), "a signing key file is not UTF-8 text"));
  CHECK(s3_str_eq(s3_key_text("{"), k_bad_json));
  CHECK(s3_str_eq(s3_key_text(" \t{ "), k_bad_json));

  /* A service account's email: 1 to 256 characters without `/`, CR or LF, or the key registers without it. */
  static char account[4096];
  char email[300];
  static const struct {
    size_t len;
    const char *tail;
    bool kept;
  } k_emails[] = {{0U, "", false},    {0U, "a", true},    {255U, "a", true}, {256U, "a", false},
                  {0U, "ab/", false}, {0U, "/ab", false}, {0U, "a/b", false}, {0U, "ab\\r", false},
                  {0U, "ab\\n", false}};
  for (size_t i = 0U; i < sizeof(k_emails) / sizeof(k_emails[0]); i++) {
    snprintf(email, sizeof(email), "%s", s3_repeat(0, 'e', k_emails[i].len, k_emails[i].tail));
    s2_service_account(&g_s2_key, email, account, sizeof(account));
    femu_storage_settings_t *s = femu_storage_settings_new();
    char err[256];
    CHECK(s != NULL && s2_add_key(s, account, strlen(account), err, sizeof(err)));
    if (s->keys[0].has_email != k_emails[i].kept) fprintf(stderr, "email %s\n", email);
    CHECK(s->key_count == 1U && s->keys[0].has_email == k_emails[i].kept);
    if (k_emails[i].kept) CHECK(s->keys[0].email_len == strlen(email) && strcmp(s->keys[0].email, email) == 0);
    femu_storage_settings_free(s);
  }
  femu_arena_destroy(&arena);
}

/* --- femu_storage_xml.c at its boundaries (mutation survivors of the first run) --- */

/* The decoded occurrences of `query` as `name:value|...`. */
static const char *s3_occurrences(const char *query) {
  static char out[512];
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_st_query_t q;
  CHECK(femu_storage_query_occurrences(femu_slice_from_cstr(query), &arena, &q));
  size_t at = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < q.count; i++) {
    at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%.*s:%.*s", i > 0U ? "|" : "", (int)q.names[i].len,
                           (const char *)q.names[i].ptr, (int)q.values[i].len, (const char *)q.values[i].ptr);
  }
  femu_arena_destroy(&arena);
  return out;
}

/* `query_occurrences` (reference `storage_xml.rs`): `&` splits, the first `=` divides, `+` is a space, and the escapes
 * decode only when all are well formed (each edge of the hex digits) and the bytes are UTF-8. */
static FEMU_TEST_NOINLINE void test_strict_storage3_query_occurrences(void) {
  static const struct {
    const char *query, *want;
  } k_cases[] = {
      {"a=1&&b", "a:1|b:"},
      {"ab", "ab:"},
      {"=v&", ":v"},
      {"a=b=c", "a:b=c"},
      {"a+b=c+d", "a b:c d"},
      {"%30%39%41%46%61%66=%0a", "09AFaf:\n"},
      {"a=a%41", "a:aA"},
      {"a=%c3%a9", "a:\xc3\xa9"},
      {"%2B=%2b", "+:+"},
      {"a=%ff", "a:%ff"},
      {"a=%41%", "a:%41%"},
      {"a=%4", "a:%4"},
      {"a=%3/", "a:%3/"},
      {"a=%3:", "a:%3:"},
      {"a=%3@", "a:%3@"},
      {"a=%3G", "a:%3G"},
      {"a=%3`", "a:%3`"},
      {"a=%3g", "a:%3g"},
      {"a=%g0", "a:%g0"},
      {"a=%/0", "a:%/0"},
      {"a=%:0", "a:%:0"},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    const char *got = s3_occurrences(k_cases[i].query);
    if (strcmp(got, k_cases[i].want) != 0) fprintf(stderr, "occurrences %s: %s\n", k_cases[i].query, got);
    CHECK(strcmp(got, k_cases[i].want) == 0);
  }
}

static femu_st_signed_url_t s3_signed(const char *query, int64_t now, const char **details) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_st_query_t q;
  CHECK(femu_storage_query_occurrences(femu_slice_from_cstr(query), &arena, &q));
  femu_st_signed_url_t got = femu_storage_check_signed_url(&q, now, details);
  femu_arena_destroy(&arena);
  return got;
}

/* `check_signed_url` (reference `storage_xml.rs` 60-140) at the edges of the lifetime, the clock skew, the expiry,
 * the integer forms Rust's `from_str` reads and the case of the names. */
static FEMU_TEST_NOINLINE void test_strict_storage3_signed_url_edges(void) {
  static const char k_date_bad[] = "X-Goog-Date is missing or is not YYYYMMDDTHHMMSSZ.";
  static const char k_whole[] = "X-Goog-Expires is missing or is not a whole number.";
  static const char k_range[] = "X-Goog-Expires must be between 1 and 604800 seconds.";
  static const char k_unix[] = "Expires is missing or is not a Unix time.";
  const int64_t date = 1704067200; /* 20240101T000000Z */
  static const struct {
    const char *query;
    int64_t now;
    femu_st_signed_url_t want;
    const char *details;
  } k_cases[] = {
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=604800", 1704067200, FEMU_ST_SIGNED_VALID, ""},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=604801", 1704067200, FEMU_ST_SIGNED_INVALID, k_range},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=0", 1704067200, FEMU_ST_SIGNED_INVALID, k_range},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=1", 1704067201, FEMU_ST_SIGNED_VALID, ""},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=1", 1704067202, FEMU_ST_SIGNED_EXPIRED, ""},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=%2B5", 1704067200, FEMU_ST_SIGNED_VALID, ""},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=", 1704067200, FEMU_ST_SIGNED_INVALID, k_whole},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=%2B", 1704067200, FEMU_ST_SIGNED_INVALID, k_whole},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=-1", 1704067200, FEMU_ST_SIGNED_INVALID, k_whole},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=1/", 1704067200, FEMU_ST_SIGNED_INVALID, k_whole},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=1:", 1704067200, FEMU_ST_SIGNED_INVALID, k_whole},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=18446744073709551615", 1704067200,
       FEMU_ST_SIGNED_INVALID, k_range},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=18446744073709551616", 1704067200,
       FEMU_ST_SIGNED_INVALID, k_whole},
      /* Fifteen minutes of skew, not one second more. */
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=60", 1704067200 - 900, FEMU_ST_SIGNED_VALID, ""},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=60", 1704067200 - 901, FEMU_ST_SIGNED_INVALID,
       FEMU_STORAGE_SIGNED_DATE_IN_THE_FUTURE},
      /* A clock at the end of time saturates instead of wrapping. */
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=60", INT64_MAX - 899, FEMU_ST_SIGNED_EXPIRED, ""},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=60", INT64_MAX, FEMU_ST_SIGNED_EXPIRED, ""},
      /* The date: every digit, the T and the Z. */
      {"X-Goog-Signature=0&X-Goog-Date=20240101T00000xZ&X-Goog-Expires=60", 1704067200, FEMU_ST_SIGNED_INVALID, k_date_bad},
      {"X-Goog-Signature=0&X-Goog-Date=2024010/T000000Z&X-Goog-Expires=60", 1704067200, FEMU_ST_SIGNED_INVALID, k_date_bad},
      {"X-Goog-Signature=0&X-Goog-Date=2024010:T000000Z&X-Goog-Expires=60", 1704067200, FEMU_ST_SIGNED_INVALID, k_date_bad},
      {"X-Goog-Signature=0&X-Goog-Date=20240101X000000Z&X-Goog-Expires=60", 1704067200, FEMU_ST_SIGNED_INVALID, k_date_bad},
      {"X-Goog-Signature=0&X-Goog-Date=20240101T000000&X-Goog-Expires=60", 1704067200, FEMU_ST_SIGNED_INVALID, k_date_bad},
      /* Any case of a name; its last character counts. */
      {"x-goog-signature=0&x-goog-date=20240101T000000Z&X-GOOG-EXPIRES=60", 1704067200, FEMU_ST_SIGNED_VALID, ""},
      {"X-Goog-SignaturX=0&X-Goog-Date=20240101T000000Z&X-Goog-Expires=60", 1704067200, FEMU_ST_SIGNED_ABSENT, ""},
      /* V2: `Expires` is a signed Unix time, inclusive. */
      {"Signature=x&Expires=100", 100, FEMU_ST_SIGNED_VALID, ""},
      {"Signature=x&Expires=100", 101, FEMU_ST_SIGNED_EXPIRED, ""},
      {"Signature=x&Expires=-5", -5, FEMU_ST_SIGNED_VALID, ""},
      {"Signature=x&Expires=%2B5", 5, FEMU_ST_SIGNED_VALID, ""},
      {"Signature=x&Expires=9223372036854775807", INT64_MAX, FEMU_ST_SIGNED_VALID, ""},
      {"Signature=x&Expires=9223372036854775806", INT64_MAX, FEMU_ST_SIGNED_EXPIRED, ""},
      {"Signature=x&Expires=9223372036854775808", 0, FEMU_ST_SIGNED_INVALID, k_unix},
      {"Signature=x&Expires=-9223372036854775808", INT64_MIN, FEMU_ST_SIGNED_VALID, ""},
      {"Signature=x&Expires=-9223372036854775809", 0, FEMU_ST_SIGNED_INVALID, k_unix},
      {"Signature=x&Expires=-", 0, FEMU_ST_SIGNED_INVALID, k_unix},
      {"Signature=x&Expires=", 0, FEMU_ST_SIGNED_INVALID, k_unix},
      {"Signature=x", 0, FEMU_ST_SIGNED_INVALID, k_unix},
      {"a=1", 0, FEMU_ST_SIGNED_ABSENT, ""},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    const char *details = NULL;
    femu_st_signed_url_t got = s3_signed(k_cases[i].query, k_cases[i].now, &details);
    bool ok = got == k_cases[i].want && details != NULL && strcmp(details, k_cases[i].details) == 0;
    if (!ok) fprintf(stderr, "signed url %s at %lld: %d %s\n", k_cases[i].query, (long long)k_cases[i].now, (int)got, details);
    CHECK(ok);
  }
  (void)date;
}

/* `v4_signature_missing`, `conflicting_signing_parameter` and `v4_expiry_details` (reference `storage_xml.rs`). */
static FEMU_TEST_NOINLINE void test_strict_storage3_signing_parameters(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  static const struct {
    const char *query;
    bool missing, conflicting;
    const char *expiry; /* "" when it cannot be read */
  } k_cases[] = {
      {"X-Goog-Algorithm=a&X-Goog-Credential=c&X-Goog-Date=20240101T000000Z&X-Goog-Expires=3600&X-Goog-SignedHeaders=host",
       true, false, "The provided token has expired. Request signature expired at: 2024-01-01T01:00:00+00:00"},
      {"x-goog-algorithm=a&x-goog-credential=c&x-goog-date=20240101T000000Z&x-goog-expires=-3600&x-goog-signedheaders=h",
       true, false, "The provided token has expired. Request signature expired at: 2023-12-31T23:00:00+00:00"},
      {"X-Goog-Algorithm=a&X-Goog-Credential=c&X-Goog-Date=20240101T000000Z&X-Goog-Expires=0", false, false,
       "The provided token has expired. Request signature expired at: 2024-01-01T00:00:00+00:00"},
      {"X-Goog-Algorithm=a&X-Goog-Credential=c&X-Goog-Date=20240101T000000Z&X-Goog-Expires=1&X-Goog-SignedHeaders=h&"
       "X-Goog-Signature=0",
       false, false, "The provided token has expired. Request signature expired at: 2024-01-01T00:00:01+00:00"},
      {"X-Goog-Date=20240101T000000Z&X-Goog-Expires=9223372036854775807", false, false, ""},
      {"X-Goog-Date=20240101T000000Z&X-Goog-Expires=-9223372036854775808", false, false, ""},
      {"X-Goog-Date=20240101T000000Z&X-Goog-Expires=x", false, false, ""},
      {"X-Goog-Expires=60", false, false, ""},
      {"Expires=1&expires=2", false, true, ""},
      {"Expires=1&expires=1", false, false, ""},
      {"x-goog-date=20240101T000000Z&X-Goog-Date=20240101T000001Z&X-Goog-Expires=1", false, true,
       "The provided token has expired. Request signature expired at: 2024-01-01T00:00:02+00:00"},
      {"X-Goog-Expires=1&x-goog-expires=2", false, true, ""},
      {"X-Goog-Expires=1&x-goog-expireS=1&a=1&a=2", false, false, ""},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    femu_st_query_t q;
    CHECK(femu_storage_query_occurrences(femu_slice_from_cstr(k_cases[i].query), &arena, &q));
    femu_slice_t expiry = femu_storage_v4_expiry_details(&q, &arena);
    bool ok = femu_storage_v4_signature_missing(&q) == k_cases[i].missing &&
              femu_storage_conflicting_signing_parameter(&q) == k_cases[i].conflicting &&
              femu_slice_eq(expiry, femu_slice_from_cstr(k_cases[i].expiry));
    if (!ok) fprintf(stderr, "parameters %s: expiry %.*s\n", k_cases[i].query, (int)expiry.len, (const char *)expiry.ptr);
    CHECK(ok);
  }
  /* `host_without_port`: a numeric port goes, anything else stays; an IPv6 literal keeps its brackets. */
  static const struct {
    const char *host, *want;
  } k_hosts[] = {{"h:80", "h"},       {"h:0", "h"},           {"h:9", "h"},          {":80", ""},
                 {"h:", "h:"},        {"h:x", "h:x"},         {"h:8x", "h:8x"},      {"h:x8", "h:x8"},
                 {"h:/", "h:/"},      {"h", "h"},             {"[::1]:80", "[::1]"}, {"::1", "::1"},
                 {"a:b:80", "a:b:80"}, {"[::1]", "[::1]"}};
  for (size_t i = 0U; i < sizeof(k_hosts) / sizeof(k_hosts[0]); i++) {
    femu_slice_t got = femu_storage_host_without_port(femu_slice_from_cstr(k_hosts[i].host));
    if (!femu_slice_eq(got, femu_slice_from_cstr(k_hosts[i].want))) fprintf(stderr, "host %s\n", k_hosts[i].host);
    CHECK(femu_slice_eq(got, femu_slice_from_cstr(k_hosts[i].want)));
  }
  femu_slice_t esc = femu_storage_xml_escape(femu_slice_from_cstr("a&b<c>d\"'&&<<>>"), &arena);
  CHECK(femu_slice_eq(esc, femu_slice_from_cstr("a&amp;b&lt;c&gt;d\"'&amp;&amp;&lt;&lt;&gt;&gt;")));
  femu_arena_destroy(&arena);
}

typedef struct {
  const char *name, *value;
} s3_hdr_t;

static bool s3_header_fn(void *ctx, femu_slice_t lower_name, femu_slice_t *out) {
  for (const s3_hdr_t *h = (const s3_hdr_t *)ctx; h->name != NULL; h++) {
    if (femu_slice_eq(lower_name, femu_slice_from_cstr(h->name))) {
      *out = femu_slice_from_cstr(h->value);
      return true;
    }
  }
  return false;
}

/* `verify_v4`'s canonical request (reference `storage_signature.rs` `canonical_request`), read back from a mismatch:
 * the path re-encoded, every parameter but the signature encoded and sorted by name then value (the last one too), the
 * signed header names lower-cased at each edge of `A`-`Z`, their values' whitespace collapsed, a missing header empty;
 * and a query that does not read is a mismatch only when it names the signature. */
static FEMU_TEST_NOINLINE void test_strict_storage3_v4_canonical(void) {
  s2_make_keys();
  static char pem[1024];
  s2_public_pem(&g_s2_key, pem, sizeof(pem));
  femu_storage_settings_t *keys = femu_storage_settings_new();
  char err[256];
  CHECK(keys != NULL && s2_add_key(keys, pem, strlen(pem), err, sizeof(err)));
  static const s3_hdr_t k_headers[] = {{"host", "h.test:8080"}, {"x-az", "  a \t b  "}, {"x-@[", "v"},
                                       {"x-sp", " c"},          {"x-one", "x y"},       {NULL, NULL}};
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_slice_t to_sign, canonical;
  femu_slice_t get = femu_slice_from_cstr("GET");
  CHECK(femu_storage_verify_v4(keys, get, femu_slice_from_cstr("/bk/a%20b/%7e"),
                               femu_slice_from_cstr("b=2&ab=1&X-Goog-Signature=00&a=2&a=1&X-Goog-SignedHeaders="
                                                    "HOST%3Bx-AZ%3Bx-%40%5B%3Bx-missing%3B%3Bx-sp%3BX-ONE&"
                                                    "v=AZaz09-_.~%5B%60%7B%3A%40%2F%20"),
                               s3_header_fn, (void *)k_headers, &arena, &to_sign, &canonical) == FEMU_ST_VERDICT_MISMATCH);
  static const char k_want[] =
      "GET\n/bk/a%20b/~\n"
      "X-Goog-SignedHeaders=HOST%3Bx-AZ%3Bx-%40%5B%3Bx-missing%3B%3Bx-sp%3BX-ONE&a=1&a=2&ab=1&b=2&"
      "v=AZaz09-_.~%5B%60%7B%3A%40%2F%20\n"
      "host:h.test:8080\nx-az:a b\nx-@[:v\nx-missing:\nx-sp:c\nx-one:x y\n\n"
      "HOST;x-AZ;x-@[;x-missing;;x-sp;X-ONE\nUNSIGNED-PAYLOAD";
  if (!femu_slice_eq(canonical, femu_slice_from_cstr(k_want))) {
    fprintf(stderr, "canonical:\n%.*s\n", (int)canonical.len, (const char *)canonical.ptr);
  }
  CHECK(femu_slice_eq(canonical, femu_slice_from_cstr(k_want)));
  CHECK(to_sign.len > 0U && strncmp((const char *)to_sign.ptr, "GOOG4-RSA-SHA256\n", 17U) == 0);
  /* Single-character names sort by name before value; a pair already in order stays. */
  CHECK(femu_storage_verify_v4(keys, get, femu_slice_from_cstr("/bk/o"), femu_slice_from_cstr("b=1&a=2&X-Goog-Signature=0"),
                               s3_header_fn, (void *)k_headers, &arena, &to_sign, &canonical) == FEMU_ST_VERDICT_MISMATCH);
  CHECK(femu_slice_eq(canonical, femu_slice_from_cstr("GET\n/bk/o\na=2&b=1\n\n\nUNSIGNED-PAYLOAD")));
  /* A malformed path escape keeps the path as it came. */
  CHECK(femu_storage_verify_v4(keys, get, femu_slice_from_cstr("/bk/%zz"), femu_slice_from_cstr("X-Goog-Signature=0&a=1"),
                               s3_header_fn, (void *)k_headers, &arena, &to_sign, &canonical) == FEMU_ST_VERDICT_MISMATCH);
  CHECK(femu_slice_eq(canonical, femu_slice_from_cstr("GET\n/bk/%zz\na=1\n\n\nUNSIGNED-PAYLOAD")));
  /* Queries that do not read: a mismatch when any part names the signature (the last one, with or without `=`). */
  static const struct {
    const char *query;
    femu_st_verdict_t want;
  } k_unreadable[] = {
      {"a=%zz&X-Goog-Signature=1", FEMU_ST_VERDICT_MISMATCH},
      {"a=%zz&X-Goog-Signature", FEMU_ST_VERDICT_MISMATCH},
      {"a=%zz&x-goog-signature=", FEMU_ST_VERDICT_MISMATCH},
      {"X-Goog-%53ignature=1&a=%zz", FEMU_ST_VERDICT_MISMATCH},
      {"a=%zz&b=1", FEMU_ST_VERDICT_NOT_V4},
      {"a=%zz&X-Goog-Signatur", FEMU_ST_VERDICT_NOT_V4},
      {"a=1", FEMU_ST_VERDICT_NOT_V4},
  };
  for (size_t i = 0U; i < sizeof(k_unreadable) / sizeof(k_unreadable[0]); i++) {
    femu_st_verdict_t got =
        femu_storage_verify_v4(keys, get, femu_slice_from_cstr("/bk/o"), femu_slice_from_cstr(k_unreadable[i].query),
                               s3_header_fn, (void *)k_headers, &arena, &to_sign, &canonical);
    if (got != k_unreadable[i].want) fprintf(stderr, "unreadable %s: %d\n", k_unreadable[i].query, (int)got);
    CHECK(got == k_unreadable[i].want);
  }
  /* No key: never a V4 verdict. */
  CHECK(femu_storage_verify_v4(NULL, get, femu_slice_from_cstr("/bk/o"), femu_slice_from_cstr("X-Goog-Signature=0"),
                               s3_header_fn, (void *)k_headers, &arena, &to_sign, &canonical) == FEMU_ST_VERDICT_NOT_V4);
  femu_arena_destroy(&arena);
  femu_storage_settings_free(keys);
}

/* --- Delete framing and the bucket spellings over many names --- */

static bool s3_zero_204(void) {
  bool ok = g_s2.status == 204U && g_s2.body.len == 0U && s2_header_is("content-length", "0");
  if (!ok) fprintf(stderr, "delete: %u, %zu bytes\n", (unsigned)g_s2.status, g_s2.body.len);
  return ok;
}

/* Ports `every_outcome_of_an_object_delete_answers_204_with_a_zero_content_length` (storage_versioning.rs:1236): a
 * removal, a delete by generation and an archive all answer 204 with `content-length: 0` and no body in strict. The
 * emulator profile has no versioning in the C port, so only its removal is checked there. */
static FEMU_TEST_NOINLINE void test_strict_storage3_delete_framing(void) {
  for (int strict = 0; strict < 2; strict++) {
    s2_env_t s;
    s3_open_profile(&s, strict != 0);
    (void)s3_upload(&s, "plain.txt", "1");
    /* The emulator profile's 204 carries no explicit length in the C port (the reference adds one in both). */
    CHECK(s3_call(&s, "DELETE", S3_B "/o/plain.txt", "") == 204U && g_s2.body.len == 0U);
    CHECK(strict == 0 ? s2_header("content-length") == NULL : s3_zero_204());
    CHECK(s3_object(&s, "GET", "plain.txt", "", "") == 404U);
    if (strict != 0) {
      s3_set_versioning(&s, true);
      uint64_t first = s3_upload(&s, "o.txt", "1");
      (void)s3_upload(&s, "o.txt", "22");
      char target[128];
      snprintf(target, sizeof(target), S3_B "/o/o.txt?generation=%" PRIu64, first);
      CHECK(s3_call(&s, "DELETE", target, "") == 204U && s3_zero_204());
      CHECK(s3_call(&s, "DELETE", S3_B "/o/o.txt", "") == 204U && s3_zero_204());
      /* Both generations are gone from the live view; the archived one is still listed as a version. */
      CHECK(s3_object(&s, "GET", "o.txt", "", "") == 404U);
      CHECK(s3_call(&s, "GET", S3_B "/o?versions=true", "") == 200U && s3_names_are(&s, "items", "o.txt"));
    }
    s2_close(&s);
  }
}

/* Ports `the_spellings_agree_and_only_declared_buckets_exist` and `the_emulator_profile_never_serves_the_short_spelling`
 * (storage_versioning.rs:1490, 1507, proptest) over a fixed set of names: in strict both spellings answer alike and
 * exactly the declared (`storage.buckets`) and default buckets exist; the emulator profile never serves the short one. */
static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_spellings(void) {
  static const char *const k_names[] = {"abc", "a-1", "zz9-bucket", "q0123456789abcdefghij", "m-m-m"};
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    for (int declared = 0; declared < 2; declared++) {
      char long_path[96], short_path[96];
      snprintf(long_path, sizeof(long_path), "/storage/v1/b/%s", k_names[i]);
      snprintf(short_path, sizeof(short_path), "/b/%s", k_names[i]);
      s2_env_t s;
      s3_open(&s);
      if (declared != 0) s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, k_names[i]);
      unsigned long_status = s3_call(&s, "GET", long_path, "");
      char long_body[2048];
      snprintf(long_body, sizeof(long_body), "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
      CHECK(long_status == (declared != 0 ? 200U : 404U));
      CHECK(s3_call(&s, "GET", short_path, "") == long_status && s3_body_eq(&s, long_body));
      s2_close(&s);

      s3_open_profile(&s, false);
      if (declared != 0) s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, k_names[i]);
      CHECK(s3_call(&s, "GET", short_path, "") == 404U);
      CHECK(s3_call(&s, "PATCH", short_path, "{\"versioning\":{\"enabled\":true}}") == 501U);
      s2_close(&s);
    }
  }
}

/* --- The public URL's credentials, download tokens, public buckets and the emulator's ACL entry delete --- */

/* Ports `only_a_non_empty_bearer_counts_as_a_credential_on_the_public_url`,
 * `a_firebase_download_token_url_does_not_need_the_public_bit`,
 * `a_public_bucket_serves_every_object_to_a_credential_less_read` and
 * `deleting_an_acl_entry_is_the_official_emulators_501_outside_strict` (storage_permissive_gaps.rs). */
static FEMU_TEST_NOINLINE void test_strict_storage3_public_credentials(void) {
  s2_env_t s;
  s3_open(&s);
  (void)s3_upload(&s, "a.txt", "hello");
  static const char *const k_served[] = {"Bearer owner", "Bearer ya29.a0AfH6", "Bearer x"};
  static const char *const k_refused[] = {"", "Bearer", "Bearer ", "Basic dXNlcjpwdw==", "Firebase abc.def.ghi",
                                          "bearer x"};
  for (size_t i = 0U; i < sizeof(k_served) / sizeof(k_served[0]); i++) {
    s2_hdr_t h[] = {{"Authorization", k_served[i]}};
    if (s2_send(&s, "GET", "/" S3_BUCKET "/a.txt", h, 1U) != 200U) fprintf(stderr, "served %s\n", k_served[i]);
    CHECK(g_s2.status == 200U && s2_body_is("hello"));
  }
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    s2_hdr_t h[] = {{"Authorization", k_refused[i]}};
    if (s2_send(&s, "GET", "/" S3_BUCKET "/a.txt", h, 1U) != 403U) fprintf(stderr, "refused \"%s\"\n", k_refused[i]);
    CHECK(g_s2.status == 403U && !s2_body_has("hello"));
  }

  /* A Firebase download-token URL reads a private object without credentials. */
  s2_hdr_t text[] = {{"Content-Type", "text/plain"}};
  CHECK(s2_send_body(&s, S2_START, "POST", "/v0/b/" S3_BUCKET "/o?name=token.txt&uploadType=media", text, 1U, "hello",
                     5U) == 200U);
  char token[128];
  CHECK(s3_str_is(&s, "name", "token.txt"));
  const femu_json_val_t *t = s3_at(s3_body(&s), "downloadTokens");
  CHECK(t != NULL && t->kind == FEMU_JSON_STRING && t->u.str_val.len > 0U && t->u.str_val.len < sizeof(token));
  snprintf(token, sizeof(token), "%.*s", (int)t->u.str_val.len, (const char *)t->u.str_val.ptr);
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/" S3_BUCKET "/o/token.txt?alt=media&token=%s", token);
  static const s2_hdr_t k_none[] = {{"Authorization", NULL}};
  CHECK(s2_send(&s, "GET", target, k_none, 1U) == 200U && s2_body_is("hello"));
  /* The public URL still needs the bit (the Firebase API's read is the rules' to decide; these allow everything). */
  CHECK(s3_anonymous_get(&s, S3_BUCKET, "token.txt") == 403U);
  s2_close(&s);

  /* A public bucket serves every object of its own, and only its own. */
  s3_open(&s);
  s2_list(&s, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, S3_BUCKET);
  (void)s3_upload(&s, "a.txt", "hello");
  (void)s3_upload_to(&s, "demo-app.firebasestorage.app", "a.txt", "private");
  CHECK(s3_anonymous_get(&s, S3_BUCKET, "a.txt") == 200U && s2_body_is("hello"));
  CHECK(s3_anonymous_get(&s, "demo-app.firebasestorage.app", "a.txt") == 403U && !s2_body_has("private"));
  CHECK(s3_anonymous_get(&s, S3_BUCKET, "missing.txt") == 404U);
  s2_close(&s);

  /* The emulator profile: deleting an ACL entry is the official emulator's 501 on both spellings. */
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "a.txt", "hello");
  CHECK(s3_call(&s, "DELETE", "/b/" S3_BUCKET "/o/a.txt/acl/allUsers", "") == 501U);
  CHECK(s3_call(&s, "DELETE", S3_B "/o/a.txt/acl/allUsers", "") == 501U);
  CHECK(s3_object(&s, "GET", "a.txt", "alt=media", "") == 200U && s2_body_is("hello"));
  s2_close(&s);
}

/* --- The XML API's DELETE and the routes it must not capture --- */

/* Ports `strict_xml_delete_removes_an_object_and_repeats_as_no_such_key`,
 * `the_emulator_profile_keeps_the_501_for_an_xml_delete` and `strict_unrelated_deletes_and_unknown_routes_keep_their_501_and_their_unframed_headers`
 * (storage_obs_v41.rs:897-990). */
static FEMU_TEST_NOINLINE void test_strict_storage3_xml_delete(void) {
  s2_env_t s;
  s3_open(&s);
  (void)s3_upload(&s, "gl%2Fa.txt", "hello");
  CHECK(s3_call(&s, "DELETE", "/" S3_BUCKET "/gl/a.txt", "") == 204U && g_s2.body.len == 0U);
  CHECK(s2_header_is("content-length", "0") && g_s2.ct == NULL);
  CHECK(s2_header_is("vary", "Origin") && s2_header_is("cache-control", "private, max-age=0"));
  CHECK(s2_header("expires") != NULL);
  CHECK(s3_object(&s, "GET", "gl%2Fa.txt", "", "") == 404U);
  CHECK(s3_call(&s, "DELETE", "/" S3_BUCKET "/gl/a.txt", "") == 404U);
  CHECK(g_s2.ct != NULL && strcmp(g_s2.ct, "application/xml; charset=UTF-8") == 0);
  CHECK(s2_header_is("vary", "Origin") && s2_header_is("cache-control", "private, max-age=0"));
  CHECK(s2_body_is("<?xml version='1.0' encoding='UTF-8'?><Error><Code>NoSuchKey</Code><Message>The specified key does "
                   "not exist.</Message><Details>No such object: " S3_BUCKET "/gl/a.txt</Details></Error>"));
  CHECK(s3_call(&s, "PUT", "/storage/v1/b/" S3_BUCKET, "{\"cors\":[]}") == 501U);
  CHECK(s3_call(&s, "POST", "/storage/v1/b", "{\"name\":\"cors-created\",\"cors\":[]}") == 200U);
  CHECK(s3_call(&s, "GET", "/storage/v1/b/cors-created", "") == 200U);
  CHECK(s2_body_has("\"cors\": []"));
  /* Routes the XML DELETE must not capture keep their 501, unframed; the object survives all of them. */
  (void)s3_upload(&s, "gl%2Fa.txt", "hello");
  static const struct {
    const char *method, *path;
  } k_routes[] = {
      {"DELETE", "/download/storage/v1/b/" S3_BUCKET "/o/gl%2Fa.txt"},
      {"DELETE", "/" S3_BUCKET},
      {"DELETE", "/storage/v1/b/" S3_BUCKET "/o"},
      {"DELETE", "/upload/storage/v1/b/" S3_BUCKET "/o/x"},
      {"PATCH", "/upload/storage/v1/b/" S3_BUCKET "/o"},
      {"PUT", "/storage/v1/b/" S3_BUCKET "/unsupported"},
  };
  for (size_t i = 0U; i < sizeof(k_routes) / sizeof(k_routes[0]); i++) {
    unsigned st = s3_call(&s, k_routes[i].method, k_routes[i].path, "");
    /* Unframed: no `pragma` or `etag`, and the server's stamps without an `Origin` header (`vary: Origin`). */
    bool ok = st == 501U && s2_header("pragma") == NULL && s2_header("etag") == NULL && s2_header_is("vary", "Origin");
    if (!ok) {
      fprintf(stderr, "%s %s: %u vary %s\n", k_routes[i].method, k_routes[i].path, st,
              s2_header("vary") != NULL ? s2_header("vary") : "-");
    }
    CHECK(ok);
  }
  CHECK(s3_object(&s, "GET", "gl%2Fa.txt", "alt=media", "") == 200U && s2_body_is("hello"));
  s2_close(&s);
  /* The official emulator has no XML DELETE route. */
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "gl%2Fa.txt", "hello");
  CHECK(s3_call(&s, "DELETE", "/" S3_BUCKET "/gl/a.txt", "") == 501U);
  CHECK(s3_object(&s, "GET", "gl%2Fa.txt", "alt=media", "") == 200U && s2_body_is("hello"));
  s2_close(&s);
}

/* Ports `the_emulator_profile_still_ignores_include_trailing_delimiter` (storage_obs_v41.rs): the emulator profile
 * answers the parameter, with or without a delimiter, and lists no placeholder for it. */
static FEMU_TEST_NOINLINE void test_strict_storage3_emulator_trailing(void) {
  s2_env_t s;
  s3_open_profile(&s, false);
  static const char *const k_names[] = {"tl%2Fd1%2F", "tl%2Fd1%2Fa.txt", "tl%2Fd2%2Fa.txt", "tl%2Ff.txt"};
  for (size_t i = 0U; i < 4U; i++) (void)s3_upload(&s, k_names[i], "x");
  CHECK(s3_call(&s, "GET", S3_B "/o?prefix=tl%2F&includeTrailingDelimiter=true", "") == 200U);
  CHECK(s3_call(&s, "GET", S3_B "/o?prefix=tl%2F&delimiter=%2F&includeTrailingDelimiter=true", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/f.txt") && s3_names_are(&s, "prefixes", "tl/d1/,tl/d2/"));
  /* Strict lists the placeholder as an item too. */
  s2_close(&s);
  s3_open(&s);
  for (size_t i = 0U; i < 4U; i++) (void)s3_upload(&s, k_names[i], "x");
  CHECK(s3_call(&s, "GET", S3_B "/o?prefix=tl%2F&delimiter=%2F&includeTrailingDelimiter=true", "") == 200U);
  CHECK(s3_names_are(&s, "items", "tl/d1/,tl/f.txt") && s3_names_are(&s, "prefixes", "tl/d1/,tl/d2/"));
  s2_close(&s);
}

/* Ports `a_gcs_range_reads_the_selected_noncurrent_spilled_generation` (storage.rs; the spill to disk has no C
 * counterpart): a range read of a noncurrent generation reads that generation's bytes and names it. */
static FEMU_TEST_NOINLINE void test_strict_storage3_range_generation(void) {
  s2_env_t s;
  s3_open(&s);
  s3_set_versioning(&s, true);
  uint64_t old = s3_upload(&s, "versions.bin", "old-body");
  uint64_t current = s3_upload(&s, "versions.bin", "latest-version");
  char target[160], gen[32];
  static const s2_hdr_t k_range[] = {{"range", "bytes=1-3"}};
  snprintf(target, sizeof(target), S3_B "/o/versions.bin?alt=media&generation=%" PRIu64, old);
  snprintf(gen, sizeof(gen), "%" PRIu64, old);
  CHECK(s2_send(&s, "GET", target, k_range, 1U) == 206U && s2_body_is("ld-"));
  CHECK(s2_header_is("x-goog-generation", gen) && s2_header_is("content-range", "bytes 1-3/8"));
  snprintf(gen, sizeof(gen), "%" PRIu64, current);
  CHECK(s2_send(&s, "GET", S3_B "/o/versions.bin?alt=media", k_range, 1U) == 206U && s2_body_is("ate"));
  CHECK(s2_header_is("x-goog-generation", gen) && s2_header_is("content-range", "bytes 1-3/14"));
  /* A generation the object never had is a 404, ranged or not. */
  snprintf(target, sizeof(target), S3_B "/o/versions.bin?alt=media&generation=%" PRIu64, current + 1U);
  CHECK(s2_send(&s, "GET", target, k_range, 1U) == 404U && !s2_body_has("ate"));
  s2_close(&s);
}

/* --- Edges the final mutation run found untested --- */

/* A declared MD5 is decoded character by character: every class boundary of the alphabet ('0', '9', 'z', '/') decodes
 * to the digest it names, and a neighbour just outside a class ('@', '[', '`', '{', ':') is no base64 at all. */
static FEMU_TEST_NOINLINE void test_strict_storage3_md5_alphabet(void) {
  static const char k_target[] = "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=h.txt";
  static const char k_md5[] = "ika/1RGmnmmORh03xz9r3Q=="; /* md5("p149") */
  s2_env_t s;
  s3_open(&s);
  s2_hdr_t good[] = {{"Content-MD5", k_md5}};
  CHECK(s2_send_body(&s, S2_START, "POST", k_target, good, 1U, "p149", 4U) == 200U);
  CHECK(s3_str_is(&s, "md5Hash", k_md5));
  static const char k_outside[] = {'@', '[', '`', '{', ':'};
  for (size_t i = 0U; i < sizeof(k_outside); i++) {
    char bad[sizeof(k_md5)], want[128];
    memcpy(bad, k_md5, sizeof(k_md5));
    bad[5] = k_outside[i];
    s2_hdr_t h[] = {{"Content-MD5", bad}};
    CHECK(s2_send_body(&s, S2_START, "POST", k_target, h, 1U, "p149", 4U) == 400U);
    snprintf(want, sizeof(want), "Provided value (%s) is not a base64-encoded 128-bit MD5 hash.", bad);
    CHECK(s3_str_is(&s, "error.message", want));
  }
  s2_close(&s);
}

/* An ACL entity is a known prefix and at least one character after it. */
static FEMU_TEST_NOINLINE void test_strict_storage3_acl_short_entities(void) {
  static const char *const k_short[] = {"user-a", "group-g", "domain-d", "project-owners-p", "project-editors-e",
                                        "project-viewers-v"};
  for (size_t i = 0U; i < sizeof(k_short) / sizeof(k_short[0]); i++) {
    s2_env_t s;
    char body[96];
    s3_open(&s);
    (void)s3_upload(&s, "a.txt", "hello");
    snprintf(body, sizeof(body), "{\"entity\":\"%s\",\"role\":\"READER\"}", k_short[i]);
    CHECK(s3_call(&s, "POST", "/b/" S3_BUCKET "/o/a.txt/acl", body) == 200U && s3_str_is(&s, "entity", k_short[i]));
    CHECK(!s3_is_public(&s, "a.txt"));
    s2_close(&s);
  }
}

static bool s3_bucket_flags_are(s2_env_t *s, bool ubla, int versioning) {
  if (s3_call(s, "GET", S3_B, "") != 200U) return false;
  const femu_json_val_t *u = s3_at(s3_body(s), "iamConfiguration.uniformBucketLevelAccess.enabled");
  const femu_json_val_t *v = s3_at(s3_body(s), "versioning.enabled");
  if (u == NULL || u->kind != FEMU_JSON_BOOL || u->u.bool_val != ubla) return false;
  if (versioning < 0) return v == NULL;
  return v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val == (versioning > 0);
}

/* A bucket PATCH changes only the settings it names: uniform access and versioning each keep their value across a
 * patch of the other, and an explicit `false` reads back as `false`. */
static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_patch_keeps(void) {
  s2_env_t s;
  s3_open(&s);
  (void)s3_upload(&s, "a.txt", "x");
  CHECK(s3_bucket_flags_are(&s, false, -1));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":true}}}") == 200U);
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":true}}") == 200U);
  CHECK(s3_bucket_flags_are(&s, true, 1));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":false}}}") == 200U);
  CHECK(s3_bucket_flags_are(&s, false, 1));
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":false}}") == 200U);
  CHECK(s3_bucket_flags_are(&s, false, 0));
  CHECK(s3_call(&s, "PATCH", S3_B, "{}") == 200U);
  CHECK(s3_bucket_flags_are(&s, false, 0));
  s2_close(&s);
}

/* A strict listing of more names than the first scan buffer holds (32) keeps every name, in order. */
static FEMU_TEST_NOINLINE void test_strict_storage3_list_many(void) {
  s2_env_t s;
  s3_open(&s);
  char want[40 * 8] = "";
  size_t at = 0U;
  for (unsigned i = 0U; i < 40U; i++) {
    char name[16];
    snprintf(name, sizeof(name), "n%02u", i);
    (void)s3_upload(&s, name, "x");
    at += (size_t)snprintf(want + at, sizeof(want) - at, "%s%s", i == 0U ? "" : ",", name);
  }
  CHECK(s3_call(&s, "GET", S3_B "/o", "") == 200U && s3_names_are(&s, "items", want));
  s2_close(&s);
}

/* --- femu_storage_versions.c and femu_storage_glob.c, unit by unit (edges the final mutation run found untested) --- */

#include "femu_storage_versions.h"

static bool s3_slice_is(femu_slice_t got, const char *want) {
  bool ok = got.len == strlen(want) && memcmp(got.ptr, want, got.len) == 0;
  if (!ok) fprintf(stderr, "got \"%.*s\", want \"%s\"\n", (int)got.len, (const char *)got.ptr, want);
  return ok;
}

/* The bucket etag is the base64 of a protobuf varint field 1 holding the metageneration, cut to what `cap` holds. */
static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_etag_units(void) {
  static const struct {
    uint64_t mg;
    const char *etag;
  } k_cases[] = {{1U, "CAE="},         {127U, "CH8="},      {128U, "CIAB"}, {129U, "CIEB"},
                 {16383U, "CP9/"}, {16384U, "CICAAQ=="}, {UINT64_MAX, "CP///////////wE="}};
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    char out[32];
    size_t n = femu_st_bucket_etag(k_cases[i].mg, out, sizeof(out));
    CHECK(n == strlen(k_cases[i].etag) && strcmp(out, k_cases[i].etag) == 0);
  }
  /* A group of four is written only with room for it and the terminator. */
  char out[16];
  memset(out, 'X', sizeof(out));
  CHECK(femu_st_bucket_etag(128U, out, 4U) == 0U && out[0] == '\0');
  CHECK(femu_st_bucket_etag(128U, out, 5U) == 4U && strcmp(out, "CIAB") == 0);
  memset(out, 'X', sizeof(out));
  CHECK(femu_st_bucket_etag(16384U, out, 8U) == 4U && strcmp(out, "CICA") == 0);
  CHECK(femu_st_bucket_etag(16384U, out, 9U) == 8U && strcmp(out, "CICAAQ==") == 0);
  memset(out, 'X', sizeof(out));
  CHECK(femu_st_bucket_etag(1U, out, 1U) == 0U && out[0] == '\0');
  memset(out, 'X', sizeof(out));
  CHECK(femu_st_bucket_etag(1U, out, 0U) == 0U && out[0] == 'X');
}

static FEMU_TEST_NOINLINE void test_strict_storage3_version_key_units(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_slice_t bucket = femu_slice_from_cstr("b"), key, name;
  uint64_t gen = 0U;
  /* Round trips, an empty name (the shortest key) and a generation of nines included. */
  static const char *const k_names[] = {"", "a", "dir/x.txt"};
  static const uint64_t k_gens[] = {0U, 9U, 99999999999999999ULL, UINT64_MAX};
  for (size_t i = 0U; i < 3U; i++) {
    for (size_t j = 0U; j < 4U; j++) {
      CHECK(femu_st_version_key(bucket, femu_slice_from_cstr(k_names[i]), k_gens[j], &arena, &key));
      CHECK(femu_st_version_key_split(key, bucket, &name, &gen));
      CHECK(s3_slice_is(name, k_names[i]) && gen == k_gens[j]);
      CHECK(!femu_st_version_key_split(femu_slice_from_bytes(key.ptr, key.len - 1U), bucket, &name, &gen));
    }
  }
  /* A digit outside `0`..`9` (`/` and `:` are its neighbours) is no key. */
  static const char k_bad[] = {'/', ':'};
  for (size_t i = 0U; i < sizeof(k_bad); i++) {
    uint8_t raw[40];
    memcpy(raw, "ver/b/a\0" "00000000000000000001", 28U);
    raw[27] = k_bad[i];
    CHECK(!femu_st_version_key_split(femu_slice_from_bytes(raw, 28U), bucket, &name, &gen));
    raw[27] = '9';
    CHECK(femu_st_version_key_split(femu_slice_from_bytes(raw, 28U), bucket, &name, &gen) && gen == 9U);
  }
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_strict_storage3_version_cursor_units(void) {
  femu_st_version_cursor_t c;
  CHECK(femu_st_version_cursor_parse(femu_slice_from_cstr("p:"), &c) && c.prefix && c.name.len == 0U);
  CHECK(femu_st_version_cursor_parse(femu_slice_from_cstr("p:dir/"), &c) && c.prefix && s3_slice_is(c.name, "dir/"));
  CHECK(femu_st_version_cursor_parse(femu_slice_from_cstr("i:5:"), &c) && !c.prefix && c.generation == 5U &&
        c.name.len == 0U);
  CHECK(femu_st_version_cursor_parse(femu_slice_from_cstr("i:+7:a:b"), &c) && c.generation == 7U &&
        s3_slice_is(c.name, "a:b"));
  CHECK(femu_st_version_cursor_parse(femu_slice_from_cstr("i:18446744073709551615:n"), &c) &&
        c.generation == UINT64_MAX);
  static const char *const k_refused[] = {"",   "p",    "i",    "i:",   "i:5",  "i::n", "i:+:n",
                                          "i:1/:n", "i:/:n", "i:-1:n", "i:18446744073709551616:n", "x:1:n", "i:99999999999999999999:n"};
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    CHECK(!femu_st_version_cursor_parse(femu_slice_from_cstr(k_refused[i]), &c));
  }
}

static FEMU_TEST_NOINLINE void test_strict_storage3_bucket_conf_units(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  femu_st_bucket_conf_t conf;
  femu_slice_t out;
  CHECK(femu_st_bucket_conf_parse(femu_slice_from_cstr("{\"timeCreated\":1,\"defaultEventBasedHold\":1}"), &arena, &conf));
  CHECK(conf.created.ptr == NULL && !conf.default_hold);
  CHECK(femu_st_bucket_conf_parse(femu_slice_from_cstr("{\"defaultEventBasedHold\":false}"), &arena, &conf));
  CHECK(!conf.default_hold);
  const femu_json_val_t invalid_json = {.kind = FEMU_JSON_DOUBLE, .u.double_val = NAN};
  conf.website = &invalid_json;
  CHECK(!femu_st_bucket_conf_write(&conf, &arena, &out));
  /* Only a positive stored metageneration is taken. */
  CHECK(femu_st_bucket_conf_parse(femu_slice_from_cstr("{\"metageneration\":0}"), &arena, &conf) &&
        conf.metageneration == 1U);
  CHECK(femu_st_bucket_conf_parse(femu_slice_from_cstr("{\"metageneration\":-1}"), &arena, &conf) &&
        conf.metageneration == 1U);
  CHECK(femu_st_bucket_conf_parse(femu_slice_from_cstr("{\"metageneration\":2}"), &arena, &conf) &&
        conf.metageneration == 2U);
  /* Settings never named are left out; an explicit `false` is written and makes the bucket known. */
  femu_st_bucket_conf_init(&conf);
  CHECK(!femu_st_bucket_conf_known(&conf));
  conf.public_access_prevention = femu_slice_from_cstr("enforced");
  CHECK(femu_st_bucket_conf_known(&conf));
  femu_st_bucket_conf_init(&conf);
  CHECK(femu_st_bucket_conf_write(&conf, &arena, &out) && s3_slice_is(out, "{\"metageneration\":1,\"labels\":{}}"));
  conf.versioning = 0;
  CHECK(femu_st_bucket_conf_known(&conf));
  CHECK(femu_st_bucket_conf_write(&conf, &arena, &out) &&
        s3_slice_is(out, "{\"metageneration\":1,\"versioning\":false,\"labels\":{}}"));
  conf.versioning = -1;
  conf.uniform_access = 0;
  CHECK(femu_st_bucket_conf_known(&conf));
  CHECK(femu_st_bucket_conf_write(&conf, &arena, &out) &&
        s3_slice_is(out, "{\"metageneration\":1,\"uniformAccess\":false,\"labels\":{}}"));
  /* Labels stay sorted past the first block of eight; an empty key or value is a label too; removal closes the gap. */
  femu_st_bucket_conf_init(&conf);
  static const char *const k_keys[] = {"k5", "k1", "k9", "k3", "k7", "k2", "k8", "k4", "k6", "k0"};
  for (size_t i = 0U; i < 10U; i++) {
    CHECK(femu_st_bucket_conf_label(&conf, femu_slice_from_cstr(k_keys[i]), femu_slice_from_cstr(k_keys[i]), false,
                                    &arena));
  }
  CHECK(femu_st_bucket_conf_label(&conf, femu_slice_from_cstr(""), femu_slice_from_cstr(""), false, &arena));
  CHECK(femu_st_bucket_conf_label(&conf, femu_slice_from_cstr("k4"), femu_slice_from_cstr(""), false, &arena));
  CHECK(femu_st_bucket_conf_label(&conf, femu_slice_from_cstr("k5"), femu_slice_from_cstr(""), true, &arena));
  CHECK(femu_st_bucket_conf_label(&conf, femu_slice_from_cstr("zz"), femu_slice_from_cstr(""), true, &arena));
  CHECK(femu_st_bucket_conf_write(&conf, &arena, &out) &&
        s3_slice_is(out, "{\"metageneration\":1,\"labels\":{\"\":\"\",\"k0\":\"k0\",\"k1\":\"k1\",\"k2\":\"k2\",\"k3\":"
                         "\"k3\",\"k4\":\"\",\"k6\":\"k6\",\"k7\":\"k7\",\"k8\":\"k8\",\"k9\":\"k9\"}}"));
  femu_arena_destroy(&arena);
}

static bool s3_fields_is(const char *json, const char *spec, const char *want) {
  femu_arena_t arena;
  femu_slice_t out;
  CHECK(femu_arena_init(&arena, 16384U));
  bool ok = femu_st_fields_project(femu_slice_from_cstr(json), femu_slice_from_cstr(spec), &arena, &out) &&
            s3_slice_is(out, want);
  femu_arena_destroy(&arena);
  return ok;
}

static FEMU_TEST_NOINLINE void test_strict_storage3_fields_units(void) {
  /* More than four names (the mask grows); a blank part selects nothing; a stray `)` closes nothing. */
  CHECK(s3_fields_is("{\"a\":1,\"b\":2,\"c\":3,\"d\":4,\"e\":5,\"f\":6}", "a,b,c,d,e", "{\"a\":1,\"b\":2,\"c\":3,\"d\":4,\"e\":5}"));
  CHECK(s3_fields_is("{\" \":1,\"a\":2}", "a, ", "{\"a\":2}"));
  CHECK(s3_fields_is("{\"a)\":1,\"b\":2,\"c\":3}", "a),b", "{\"a)\":1,\"b\":2}"));
  /* `name()` selects no member of it, not one named `)`. */
  CHECK(s3_fields_is("{\"a\":{\")\":1,\"x\":2},\"b\":3}", "a()", "{\"a\":{}}"));
  CHECK(s3_fields_is("{\"a\":{\"x\":1,\"y\":2},\"b\":3}", "a(x)", "{\"a\":{\"x\":1}}"));
}

/* Glob edges: an escaped range end, characters that differ only in their last continuation byte, and a range whose
 * end is a three-byte character with the lead byte's bit 3 set. */
static FEMU_TEST_NOINLINE void test_strict_storage3_glob_units(void) {
  CHECK(s3_refused("[a-\\b]", NULL));
  CHECK(s3_glob("[a-\\b]", "b") && s3_glob("[a-\\b]", "a") && !s3_glob("[a-\\b]", "c"));
  CHECK(!s3_glob("\xe3\x82\xa2", "\xe3\x82\xa4"));             /* U+30A2, U+30A4 */
  CHECK(!s3_glob("\xc3\xa9", "\xc3\xa8"));                     /* é, è */
  CHECK(!s3_glob("\xf0\x9f\x8c\xb8", "\xf0\x9f\x8c\xba"));     /* 🌸, 🌺 */
  CHECK(s3_glob("[\xe3\x81\x81-\xe8\xaa\x9e]", "\xe3\x82\xa2")); /* [U+3041-U+8A9E] holds U+30A2 */
  CHECK(!s3_glob("[\xe3\x81\x81-\xe8\xaa\x9e]", "a"));
  CHECK(s3_glob("[a-\xd0\xa8]", "b") && !s3_glob("[a-\xd0\xa8]", "\xd1\x89")); /* [a-Ш] holds b, not щ */
  /* The message buffer: untouched with no room, emptied with room for the terminator only. */
  char msg[4] = {'X', 'X', 'X', 'X'};
  CHECK(!femu_st_glob_refusal(femu_slice_from_cstr("a"), msg, 0U) && msg[0] == 'X');
  CHECK(!femu_st_glob_refusal(femu_slice_from_cstr("a"), msg, 1U) && msg[0] == '\0');
}
