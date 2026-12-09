/* Cloud Storage under the strict profile, third part: object versioning and the bucket resource, the listing filters
   (`matchGlob`, `includeTrailingDelimiter`, the offsets) and the units behind them. test/test_main.c includes this file
   after test_strict_storage_2.inc (whose `ss_` and `s2_` helpers it uses); each suite here is listed in
   FEMU_TEST_SUITES_STRICT_STORAGE_3 and in test/suites/59-strict-storage-3.suite.

   Each test names the reference test it ports (`crates/fireemu-core-storage/src/glob.rs`,
   `crates/fireemu-adapter-http/tests/storage_versioning.rs`, `storage_obs_v41.rs`, `storage.rs`). */

#define FEMU_TEST_SUITES_STRICT_STORAGE_3(X) \
  X(test_strict_storage3_glob_validate)      \
  X(test_strict_storage3_glob_double_star)   \
  X(test_strict_storage3_glob_constructs)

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
