/* Cloud Storage under the strict profile, third part: object versioning and the bucket resource, the listing filters
   (`matchGlob`, `includeTrailingDelimiter`, the offsets) and the units behind them. test/test_main.c includes this file
   after test_strict_storage_2.inc (whose `ss_` and `s2_` helpers it uses); each suite here is listed in
   FEMU_TEST_SUITES_STRICT_STORAGE_3 and in test/suites/59-strict-storage-3.suite.

   Each test names the reference test it ports (`crates/fireemu-core-storage/src/glob.rs`,
   `crates/fireemu-adapter-http/tests/storage_versioning.rs`, `storage_obs_v41.rs`, `storage.rs`). */

#define FEMU_TEST_SUITES_STRICT_STORAGE_3(X) \
  X(test_strict_storage3_glob_validate)      \
  X(test_strict_storage3_glob_double_star)   \
  X(test_strict_storage3_glob_constructs)    \
  X(test_strict_storage3_bucket_versioning)  \
  X(test_strict_storage3_bucket_patch_refusals) \
  X(test_strict_storage3_versioned_overwrite)   \
  X(test_strict_storage3_versioned_delete)      \
  X(test_strict_storage3_versioned_copy)        \
  X(test_strict_storage3_versioned_patch)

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

static bool s3_on_event(void *ctx, uint8_t kind, femu_slice_t bucket, femu_slice_t name, femu_slice_t json,
                        femu_i128_t created, bool has_deleted, femu_i128_t deleted, femu_i128_t admitted) {
  (void)ctx;
  (void)bucket;
  (void)name;
  (void)created;
  (void)deleted;
  (void)admitted;
  if (g_s3_event_count < 64U) {
    g_s3_events[g_s3_event_count++] = (s3_event_t){kind, s3_generation_in(json), has_deleted};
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
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":true}}") == 200U);
  CHECK(s3_str_is(&s, "kind", "storage#bucket"));
  const femu_json_val_t *on = s3_at(s3_body(&s), "versioning.enabled");
  CHECK(on != NULL && on->kind == FEMU_JSON_BOOL && on->u.bool_val);
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"versioning\":{\"enabled\":true}}"));
  /* Once disabled, the PATCH answer and every later read say so. */
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":false}}") == 200U);
  const femu_json_val_t *off = s3_at(s3_body(&s), "versioning.enabled");
  CHECK(off != NULL && off->kind == FEMU_JSON_BOOL && !off->u.bool_val);
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U);
  CHECK(s3_body_eq(&s, "{\"versioning\":{\"enabled\":false}}"));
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
      {"versioning/", "{\"versioning\":{}}"},
      {"iamConfiguration/uniformBucketLevelAccess/enabled",
       "{\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":false}}}"},
      {"versioning/*", "{\"versioning\":{\"enabled\":true}}"},
      {"versioning(enabled", "{\"versioning\":{\"enabled\":true}}"},
      {"%20name%20,%20kind%20", "{\"name\":\"" S3_BUCKET "\",\"kind\":\"storage#bucket\"}"},
  };
  for (size_t i = 0U; i < sizeof(k_fields) / sizeof(k_fields[0]); i++) {
    char target[256];
    snprintf(target, sizeof(target), S3_B "?fields=%s", k_fields[i].fields);
    CHECK(s3_call(&s, "GET", target, "") == 200U);
    CHECK(s3_body_eq(&s, k_fields[i].want));
  }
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
  CHECK(s3_call(&s, "DELETE", "/storage/v1/b/other-bucket/o/a.txt?generation=0", "") == 404U);
  /* Another bucket's configuration is its own. */
  CHECK(s3_call(&s, "GET", S3_B "?fields=versioning", "") == 200U && s3_body_eq(&s, "{}"));
  s2_close(&s);
}

/* Ports `an_overwrite_in_a_versioned_bucket_archives_and_the_old_generation_is_readable_by_number`
 * (storage_versioning.rs:236) and `an_overwrite_in_an_unversioned_bucket_keeps_nothing_and_announces_no_archive`
 * (294). */
static FEMU_TEST_NOINLINE void test_strict_storage3_versioned_overwrite(void) {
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
  (void)s3_upload_to(&s, "other-bucket", "o.txt", "x2");
  (void)s3_drain();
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
  /* The emulator profile keeps the official emulator's bucket answers: no versioning to switch on. */
  CHECK(s3_call(&s, "PATCH", S3_B, "{\"versioning\":{\"enabled\":true}}") != 200U);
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

/* Ports `copy_resumable_and_multipart_overwrites_archive_too` (storage_versioning.rs:424, strict) and
 * `copy_and_rewrite_can_read_a_noncurrent_source_generation` (550). */
static FEMU_TEST_NOINLINE void test_strict_storage3_versioned_copy(void) {
  s2_env_t s;
  char q[64], want[128], target[256];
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

  /* Restoring an old generation: copy it over the live name. */
  uint64_t one = s3_upload(&s, "o.txt", "one");
  uint64_t two = s3_upload(&s, "o.txt", "two");
  (void)s3_drain();
  snprintf(target, sizeof(target), S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/o.txt?sourceGeneration=%" PRIu64, one);
  CHECK(s3_call(&s, "POST", target, "{}") == 200U);
  uint64_t restored = s3_gen_of(s3_body(&s));
  CHECK(restored != one && !s3_has(&s, "timeDeleted"));
  CHECK(s3_media_is(&s, "o.txt", "", "one"));
  snprintf(want, sizeof(want), "finalized:%" PRIu64 " archived:%" PRIu64, restored, two);
  CHECK(s3_events_are(want));
  /* The source version is still there, and a rewrite reads it too. */
  CHECK(s3_media_is(&s, "o.txt", s3_gq(q, sizeof(q), one), "one"));
  snprintf(target, sizeof(target), S3_B "/o/o.txt/rewriteTo/b/" S3_BUCKET "/o/copy.txt?sourceGeneration=%" PRIu64, two);
  CHECK(s3_call(&s, "POST", target, "{}") == 200U);
  CHECK(s3_str_is(&s, "kind", "storage#rewriteResponse") && s3_str_is(&s, "resource.size", "3"));
  CHECK(s3_str_is(&s, "resource.owner.entity", "user-fireemu"));
  CHECK(s3_media_is(&s, "copy.txt", "", "two"));
  /* A generation that never existed is not found and changes nothing; one that is no number is a 400. */
  (void)s3_drain();
  CHECK(s3_call(&s, "POST", S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/x.txt?sourceGeneration=424242", "{}") == 404U);
  CHECK(s3_events_are(""));
  CHECK(s3_call(&s, "POST", S3_B "/o/o.txt/copyTo/b/" S3_BUCKET "/o/x.txt?sourceGeneration=-1", "{}") == 400U);
  CHECK(s3_str_is(&s, "error.message", "invalid sourceGeneration: \"-1\""));
  CHECK(s3_object(&s, "GET", "x.txt", "", "") == 404U);
  s2_close(&s);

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
 * `patching_an_unknown_generation_is_not_found_in_strict_...` (656). */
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
  /* The reference's emulator profile completes this patch (the official emulator never reads `generation` on one);
   * the C emulator profile keeps the answer it gave before this unit (a 404), as the strict addendum asks. */
  s3_open_profile(&s, false);
  (void)s3_upload(&s, "o.txt", "one");
  CHECK(s3_object(&s, "PATCH", "o.txt", "generation=424242", "{\"contentType\":\"text/x\"}") == 404U);
  s2_close(&s);
}
