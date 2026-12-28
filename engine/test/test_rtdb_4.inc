/* Realtime Database unit 4: JSON in and out (reading request bodies, rendering answers).
   test/test_main.c includes this file after test_rtdb_2.inc; each suite here is listed in FEMU_TEST_SUITES_RTDB_4 and
   in test/suites/103-rtdb-4.suite. Expected texts are the reference's (fireemu-adapter-database/tests/json_text.rs,
   invalid_utf8.rs, member_order.rs) and the official emulator's recorded answers (the tables in test/data/rtdb). */

#include "femu_rtdb_json.h"
#include "femu_rtdb_json_script.h"

#define FEMU_TEST_SUITES_RTDB_4(X)    \
  X(test_rtdb_4_parse_reference)      \
  X(test_rtdb_4_numbers)              \
  X(test_rtdb_4_strings)              \
  X(test_rtdb_4_lone_surrogates)      \
  X(test_rtdb_4_key_positions)        \
  X(test_rtdb_4_members_official)     \
  X(test_rtdb_4_members_union)        \
  X(test_rtdb_4_java_double)          \
  X(test_rtdb_4_render)               \
  X(test_rtdb_4_tree_answers)         \
  X(test_rtdb_4_body_decode)          \
  X(test_rtdb_4_body_read)            \
  X(test_rtdb_4_push_fits)            \
  X(test_rtdb_4_limits)               \
  X(test_rtdb_4_tsv_member_order)     \
  X(test_rtdb_4_tsv_member_tables)    \
  X(test_rtdb_4_tsv_invalid_utf8)     \
  X(test_rtdb_4_golden)

/* --- Helpers --- */

#define RT4_COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define RT4_NOW 1700000000000LL

/* The compact (or pretty) text of `json`, NUL-terminated; the caller frees it. */
static char *rt4_text(const femu_rtdb_json_t *json, femu_rtdb_json_style_t style) {
  femu_rtdb_text_t text = {NULL, 0U, 0U};
  CHECK(femu_rtdb_json_render(json, style, &text));
  CHECK(femu_rtdb_text_append(&text, (const uint8_t *)"", 1U));
  return (char *)text.bytes;
}

/* Reads `len` bytes under the script's mode letter and returns the compact text, or "ERR". */
static char *rt4_read_bytes(char mode, const void *text, size_t len, femu_rtdb_json_read_t *out_read,
                            femu_arena_t *arena) {
  femu_rtdb_json_read_opts_t opts;
  femu_rtdb_json_read_t read;
  CHECK(femu_rtdb_json_script_opts(mode, &opts));
  femu_rtdb_json_read_err_t err = femu_rtdb_json_read((const uint8_t *)text, len, &opts, arena, &read);
  if (out_read != NULL) *out_read = read;
  if (err != FEMU_RTDB_JSON_READ_OK) {
    char *refused = (char *)malloc(4U);
    CHECK(err == FEMU_RTDB_JSON_READ_SYNTAX && refused != NULL);
    CHECK(read.json == NULL && read.keys == NULL && read.consumed == 0U);
    memcpy(refused, "ERR", 4U);
    return refused;
  }
  return rt4_text(read.json, FEMU_RTDB_JSON_COMPACT);
}

static void rt4_expect_bytes(char mode, const void *text, size_t len, const char *want) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  char *got = rt4_read_bytes(mode, text, len, NULL, &arena);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-4 read %c: %.300s\n  want: %.600s\n  got:  %.600s\n", mode, (const char *)text, want, got);
    CHECK(!"read answer");
  }
  free(got);
  femu_arena_destroy(&arena);
}

/* `text` read under `mode` renders as `want` ("ERR" when it is refused). */
static void rt4_expect(char mode, const char *text, const char *want) { rt4_expect_bytes(mode, text, strlen(text), want); }

static void rt4_refused(const char *text) { rt4_expect('p', text, "ERR"); }

/* `count` copies of `unit` followed by `tail`; the caller frees it. */
static char *rt4_repeat(const char *head, const char *unit, size_t count, const char *tail) {
  size_t head_len = strlen(head), unit_len = strlen(unit), tail_len = strlen(tail);
  char *text = (char *)malloc(head_len + unit_len * count + tail_len + 1U);
  CHECK(text != NULL);
  memcpy(text, head, head_len);
  for (size_t i = 0U; i < count; i++) memcpy(text + head_len + i * unit_len, unit, unit_len);
  memcpy(text + head_len + unit_len * count, tail, tail_len + 1U);
  return text;
}

static char *rt4_concat(const char *a, const char *b, const char *c) {
  size_t al = strlen(a), bl = strlen(b), cl = strlen(c);
  char *text = (char *)malloc(al + bl + cl + 1U);
  CHECK(text != NULL);
  memcpy(text, a, al);
  memcpy(text + al, b, bl);
  memcpy(text + al + bl, c, cl + 1U);
  return text;
}

/* Every `from` in `text` replaced by `to`; the caller frees the result (and `text` is freed). */
static char *rt4_replace(char *text, const char *from, const char *to) {
  size_t from_len = strlen(from), to_len = strlen(to), count = 0U;
  for (const char *p = text; (p = strstr(p, from)) != NULL; p += from_len) count++;
  char *out = (char *)malloc(strlen(text) + count * to_len + 1U);
  CHECK(out != NULL);
  char *w = out;
  const char *p = text;
  for (const char *hit; (hit = strstr(p, from)) != NULL; p = hit + from_len) {
    memcpy(w, p, (size_t)(hit - p));
    w += hit - p;
    memcpy(w, to, to_len);
    w += to_len;
  }
  strcpy(w, p);
  free(text);
  return out;
}

static char *rt4_hex(const void *bytes, size_t len) {
  femu_rtdb_json_script_out_t out = {NULL, 0U, 0U, false};
  femu_rtdb_json_script_puts(&out, "");
  femu_rtdb_json_script_put_hex(&out, (const uint8_t *)bytes, len);
  CHECK(!out.failed);
  return out.text;
}

static size_t rt4_unhex(const char *hex, uint8_t *out, size_t cap) {
  size_t n = strlen(hex) / 2U;
  CHECK(strlen(hex) % 2U == 0U && n <= cap);
  for (size_t i = 0U; i < n; i++) {
    int high = femu_rtdb_json_script_nibble(hex[2U * i]);
    int low = femu_rtdb_json_script_nibble(hex[2U * i + 1U]);
    CHECK(high >= 0 && low >= 0);
    out[i] = (uint8_t)(high * 16 + low);
  }
  return n;
}

/* Runs one line of the JSON script; the caller frees the answer. */
static char *rt4_script(const char *line) {
  femu_rtdb_json_script_out_t out = {NULL, 0U, 0U, false};
  char *copy = (char *)malloc(strlen(line) + 1U);
  CHECK(copy != NULL);
  strcpy(copy, line);
  femu_rtdb_json_script_puts(&out, "");
  femu_rtdb_json_script_line(copy, &out);
  free(copy);
  CHECK(!out.failed && out.text != NULL);
  return out.text;
}

static void rt4_script_expect(const char *line, const char *want) {
  char *got = rt4_script(line);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-4 script: %.300s\n  want: %.600s\n  got:  %.600s\n", line, want, got);
    CHECK(!"script answer");
  }
  free(got);
}

/* --- A miniature of the REST writes (rest.rs put, post, patch), enough to replay the recorded tables. The REST
   surface itself is a later unit; the texts and the order of the checks here are the reference's. --- */

#define RT4_PARSE_TEXT "Invalid data; couldn't parse JSON object, array, or value."
#define RT4_PATCH_TEXT \
  "Invalid data; couldn't parse JSON object. Are you sending a JSON object with valid key names?"
#define RT4_PUSH_ID "-Rt4PushIdAbcdefghij"

typedef struct {
  femu_rtdb_tree_t tree;
  char error[256];
} rt4_db_t;

static void rt4_db_open(rt4_db_t *db) {
  memset(db, 0, sizeof(*db));
  CHECK(femu_rtdb_tree_init(&db->tree, NULL));
}

static void rt4_db_close(rt4_db_t *db) { femu_rtdb_tree_destroy(&db->tree); }

static int rt4_refuse(rt4_db_t *db, const char *text) {
  (void)snprintf(db->error, sizeof(db->error), "%s", text);
  return 400;
}

/* The refusal of a write the tree did not accept (`change_refusal` with `key_refusal`, or the PATCH text). */
static int rt4_tree_refusal(rt4_db_t *db, femu_rtdb_err_t err, const femu_rtdb_body_t *body, bool patch) {
  CHECK(err != FEMU_RTDB_ERR_OOM);
  if (err == FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE) return rt4_refuse(db, "could not set priority on non-existent node");
  if (patch) return rt4_refuse(db, RT4_PATCH_TEXT);
  if (!body || !body->has_refused_key) return rt4_refuse(db, RT4_PARSE_TEXT);
  (void)snprintf(db->error, sizeof(db->error),
                 "Invalid data; couldn't parse key beginning at %zu:%zu. Key value can't be empty or contain $ # [ ] / or .",
                 body->refused_line, body->refused_column);
  return 400;
}

static const femu_rtdb_json_t *rt4_member_bytes(const femu_rtdb_json_t *json, const uint8_t *key, size_t key_len) {
  for (size_t i = 0U; i < json->count; i++) {
    if (json->members[i].key_len == key_len && memcmp(json->members[i].key, key, key_len) == 0) {
      return json->members[i].value;
    }
  }
  return NULL;
}

/* A write of `body` by `method` (p PUT, o POST, a PATCH) at `path`: the status, with the text of a refusal in
   `db->error`. A POST names its child RT4_PUSH_ID. */
static int rt4_write(rt4_db_t *db, bool strict, char method, const char *path_text, const void *bytes, size_t len) {
  femu_arena_t arena;
  femu_rtdb_path_t path;
  femu_rtdb_body_t body;
  femu_rtdb_sv_context_t context = {RT4_NOW};
  const femu_rtdb_limits_t *limits = femu_rtdb_tree_limits(&db->tree);
  int status = 200;
  db->error[0] = '\0';
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_rtdb_path_parse((const uint8_t *)path_text, strlen(path_text), limits, &path) == FEMU_RTDB_OK);
  femu_rtdb_body_method_t reading =
    method == 'o' ? FEMU_RTDB_BODY_POST : (method == 'a' ? FEMU_RTDB_BODY_PATCH : FEMU_RTDB_BODY_PUT);
  femu_rtdb_body_err_t read = femu_rtdb_body_read((const uint8_t *)bytes, len, reading, strict, &arena, &body);
  CHECK(read != FEMU_RTDB_BODY_OOM);
  if (method == 'o' && femu_rtdb_path_is_priority(&path)) {
    status = rt4_refuse(db, "Invalid path");
  } else if (read == FEMU_RTDB_BODY_EMPTY) {
    status = rt4_refuse(db, "No data supplied.");
  } else if (read == FEMU_RTDB_BODY_NOT_UTF8) {
    status = rt4_refuse(db, method == 'a' ? RT4_PATCH_TEXT : RT4_PARSE_TEXT);
  } else if (method == 'a') {
    if (body.json == NULL || body.json->kind != FEMU_RTDB_JSON_OBJECT) {
      status = rt4_refuse(db, RT4_PATCH_TEXT);
    } else {
      /* The members in the order they were sent (a repeated key at its first place). */
      femu_rtdb_update_entry_t *entries =
        (femu_rtdb_update_entry_t *)femu_arena_calloc(&arena, body.order_count + 1U, sizeof(*entries));
      size_t count = 0U;
      CHECK(entries != NULL);
      for (size_t i = 0U; i < body.order_count && status == 200; i++) {
        femu_rtdb_path_t relative;
        bool seen = false;
        for (size_t j = 0U; j < count; j++) {
          seen = seen || (entries[j].path_len == body.order[i].key_len &&
                          memcmp(entries[j].path, body.order[i].key, entries[j].path_len) == 0);
        }
        if (seen) continue;
        entries[count].path = body.order[i].key;
        entries[count].path_len = body.order[i].key_len;
        entries[count].value = rt4_member_bytes(body.json, body.order[i].key, body.order[i].key_len);
        CHECK(entries[count].value != NULL);
        if (femu_rtdb_path_parse(entries[count].path, entries[count].path_len, limits, &relative) != FEMU_RTDB_OK ||
            femu_rtdb_path_is_root(&relative) || femu_rtdb_path_is_info(&relative)) {
          status = rt4_refuse(db, RT4_PATCH_TEXT);
        }
        count++;
      }
      CHECK(status != 200 || count == body.json->count);
      if (status == 200) {
        femu_rtdb_err_t err = femu_rtdb_tree_update(&db->tree, &path, entries, count, context);
        if (err != FEMU_RTDB_OK) status = rt4_tree_refusal(db, err, &body, true);
      }
    }
  } else if (body.json == NULL) {
    status = rt4_refuse(db, RT4_PARSE_TEXT);
  } else if (method == 'o') {
    size_t id_len = sizeof(RT4_PUSH_ID) - 1U;
    if (!femu_rtdb_body_push_fits(body.json, &path, id_len, limits) ||
        (body.measured != NULL && !femu_rtdb_body_push_fits(body.measured, &path, id_len, limits))) {
      status = rt4_refuse(db, RT4_PARSE_TEXT);
    } else {
      femu_rtdb_err_t err =
        femu_rtdb_tree_set_child(&db->tree, &path, (const uint8_t *)RT4_PUSH_ID, id_len, body.json, context, NULL);
      if (err != FEMU_RTDB_OK) status = rt4_tree_refusal(db, err, NULL, false);
    }
  } else {
    femu_rtdb_err_t err = femu_rtdb_tree_set(&db->tree, &path, body.json, context, NULL);
    if (err != FEMU_RTDB_OK) status = rt4_tree_refusal(db, err, &body, false);
  }
  femu_arena_destroy(&arena);
  return status;
}

static int rt4_write_text(rt4_db_t *db, bool strict, char method, const char *path, const char *body) {
  return rt4_write(db, strict, method, path, body, strlen(body));
}

/* A GET of `path`: the compact text, the push id as `ID` and the server time as `"TS"` (a priority is stored as a
   double, so the server time reads `1.7E12` there). The caller frees it. */
static char *rt4_get(rt4_db_t *db, const char *path_text, femu_rtdb_format_t format) {
  femu_arena_t arena;
  femu_rtdb_path_t path;
  const femu_rtdb_json_t *json = NULL;
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_rtdb_path_parse((const uint8_t *)path_text, strlen(path_text), femu_rtdb_tree_limits(&db->tree), &path) ==
        FEMU_RTDB_OK);
  CHECK(femu_rtdb_json_output(&db->tree, &path, format, &arena, &json) == FEMU_RTDB_OK);
  char *text = rt4_text(json, FEMU_RTDB_JSON_COMPACT);
  femu_arena_destroy(&arena);
  text = rt4_replace(text, "1700000000000", "\"TS\"");
  text = rt4_replace(text, "1.7E12", "\"TS\"");
  return rt4_replace(text, RT4_PUSH_ID, "ID");
}

/* `text` parsed and rendered again, so that two texts of the same value compare equal. */
static char *rt4_canonical(const char *text) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  char *out = rt4_read_bytes('p', text, strlen(text), NULL, &arena);
  CHECK(strcmp(out, "ERR") != 0);
  femu_arena_destroy(&arena);
  return out;
}

static void rt4_expect_get(rt4_db_t *db, const char *path, femu_rtdb_format_t format, const char *want,
                           const char *label) {
  char *got = rt4_get(db, path, format);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-4 stored: %.300s\n  want: %.600s\n  got:  %.600s\n", label, want, got);
    CHECK(!"stored value");
  }
  free(got);
}

/* As rt4_expect_get, compared as values (the recorded members are sorted by their bytes). */
static void rt4_expect_get_value(rt4_db_t *db, const char *path, const char *want, const char *label) {
  char *canonical = rt4_canonical(want);
  rt4_expect_get(db, path, FEMU_RTDB_FORMAT_EXPORT, canonical, label);
  free(canonical);
}

static void rt4_expect_status(int got, int want, const rt4_db_t *db, const char *label) {
  if (got != want) {
    fprintf(stderr, "rtdb-4 status: %.300s\n  want: %d\n  got:  %d %s\n", label, want, got, db->error);
    CHECK(!"status");
  }
}

/* The next row of a recorded table split at its tabs into `cols` (the header row is skipped by the caller). */
static bool rt4_next_row(FILE *fp, char *line, size_t cap, char **cols, size_t want) {
  if (fgets(line, (int)cap, fp) == NULL) return false;
  size_t len = strlen(line);
  while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
  size_t n = 0U;
  char *p = line;
  cols[n++] = p;
  while ((p = strchr(p, '\t')) != NULL && n < want) {
    *p++ = '\0';
    cols[n++] = p;
  }
  CHECK(n == want);
  return true;
}

/* --- O1: tests/json_text.rs, the reading half --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_parse_reference(void) {
  /* parse_keeps_integers_and_doubles */
  rt4_expect('p', "9007199254740993", "9007199254740993");
  rt4_expect('p', "-0", "0");
  rt4_expect('p', "1.5", "1.5");
  rt4_expect('p', "12345678901234567890", "1.2345678901234567E19");
  rt4_expect('p', "1e300", "1.0E300");
  rt4_refused("{bad json");
  rt4_refused("");
  rt4_refused("1 2");
  /* the_parser_follows_the_json_grammar */
  static const char *const bad[] = {"01", "1.", ".5", "-", "1e", "+1", "[1,]", "{\"a\":1,}", "{a:1}", "'a'",
                                    "\"\\x\"", "\"a\nb\"", "nul", "tru", "[", "{", "\"\\ud83d\"", "\"\\ud83dx\"",
                                    "{\"a\" 1}", "[1 2]"};
  for (size_t i = 0U; i < RT4_COUNT(bad); i++) rt4_refused(bad[i]);
  rt4_expect('p', " \t\r\n[ ]\n", "[]");
  rt4_expect('p', "{\"a\":1,\"a\":2}", "{\"a\":2}");
  rt4_expect('p', "-9223372036854775808", "-9223372036854775808");
  rt4_expect('p', "9223372036854775808", "9.223372036854776E18");
  rt4_expect('p', "2.5E-3", "0.0025");
  {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    const char *text = "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00e9\\ud83d\\ude00\"";
    const char *want = "\"\\/\b\f\n\r\t\xc3\xa9\xf0\x9f\x98\x80";
    CHECK(femu_arena_init(&arena, 4096U));
    CHECK(femu_rtdb_json_read((const uint8_t *)text, strlen(text), NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    CHECK(read.json->kind == FEMU_RTDB_JSON_STRING && read.json->text_len == strlen(want));
    CHECK(memcmp(read.json->text, want, strlen(want)) == 0);
    CHECK(read.consumed == strlen(text) && !read.replaced && !read.irregular && !read.mixed && read.key_count == 0U);
    /* Integers and doubles keep their kind. */
    CHECK(femu_rtdb_json_read((const uint8_t *)"7", 1U, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    CHECK(read.json->kind == FEMU_RTDB_JSON_NUMBER && !read.json->number.is_double && read.json->number.i == 7);
    CHECK(femu_rtdb_json_read((const uint8_t *)"7.0", 3U, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    CHECK(read.json->kind == FEMU_RTDB_JSON_NUMBER && read.json->number.is_double && read.json->number.d == 7.0);
    CHECK(femu_rtdb_json_read((const uint8_t *)"true", 4U, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    CHECK(read.json->kind == FEMU_RTDB_JSON_BOOL && read.json->boolean);
    CHECK(femu_rtdb_json_read((const uint8_t *)"false", 5U, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    CHECK(read.json->kind == FEMU_RTDB_JSON_BOOL && !read.json->boolean);
    CHECK(femu_rtdb_json_read((const uint8_t *)"null", 4U, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    CHECK(read.json->kind == FEMU_RTDB_JSON_NULL);
    femu_arena_destroy(&arena);
  }
  /* nesting_is_limited_for_arrays_and_objects_alike: the outermost value is level 0; 512 levels below it are read. */
  static const struct {
    const char *open;
    const char *middle;
    const char *close;
    size_t levels;
    bool accepted;
  } nests[] = {{"[", "", "]", 100U, true},        {"[", "", "]", 513U, true},        {"[", "", "]", 514U, false},
               {"[", "", "]", 600U, false},       {"{\"a\":", "1", "}", 512U, true}, {"{\"a\":", "1", "}", 513U, false},
               {"{\"a\":", "1", "}", 600U, false}};
  for (size_t i = 0U; i < RT4_COUNT(nests); i++) {
    char *head = rt4_repeat("", nests[i].open, nests[i].levels, nests[i].middle);
    char *text = rt4_repeat(head, nests[i].close, nests[i].levels, "");
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 4096U));
    char *got = rt4_read_bytes('p', text, strlen(text), NULL, &arena);
    CHECK((strcmp(got, "ERR") != 0) == nests[i].accepted);
    /* What is read is rendered again as it was sent. */
    CHECK(!nests[i].accepted || strcmp(got, text) == 0);
    femu_arena_destroy(&arena);
    free(got);
    free(text);
    free(head);
  }
  /* out_of_range_numbers_parse_as_infinity_strings */
  char *huge = rt4_repeat("1", "0", 400U, "");
  char *negative = rt4_concat("-", huge, "");
  rt4_expect('p', huge, "\"Infinity\"");
  rt4_expect('p', negative, "\"-Infinity\"");
  rt4_expect('p', "1e400", "\"Infinity\"");
  rt4_expect('p', "-1e400", "\"-Infinity\"");
  /* An underflow is an ordinary zero. */
  rt4_expect('p', "1e-400", "0.0");
  free(negative);
  free(huge);
  /* A prefix read stops after the first value. */
  rt4_script_expect("R\tx\t20205b315d2c32", "[1]\t----\t5\t-");
  rt4_script_expect("R\tx\t7b7d7b7d", "{}\t----\t2\t-");
  rt4_script_expect("R\tx\t3132206162", "12\t----\t2\t-");
  rt4_script_expect("R\tx\t2c", "ERR");
  rt4_script_expect("R\tp\t5b315d20", "[1]\t----\t4\t-");
  rt4_script_expect("R\tz\t31", "?");
  rt4_script_expect("R\tp\t3", "?");
  rt4_script_expect("Q\t31", "?");
}

/* --- O2: numbers, accepted and refused --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_numbers(void) {
  static const char *const cases[][2] = {
    {"0", "0"},
    {"-0.0", "-0.0"},
    {"0.0", "0.0"},
    {"0e5", "0.0"},
    {"-0e5", "-0.0"},
    {"0E-5", "0.0"},
    {"1E2", "100.0"},
    {"1e+2", "100.0"},
    {"1e-2", "0.01"},
    {"1.0", "1.0"},
    {"10", "10"},
    {"-10", "-10"},
    {"9223372036854775807", "9223372036854775807"},
    {"-9223372036854775807", "-9223372036854775807"},
    {"-9223372036854775809", "-9.223372036854776E18"},
    {"9223372036854775810", "9.223372036854776E18"},
    {"92233720368547758070", "9.223372036854776E19"},
    {"-92233720368547758080", "-9.223372036854776E19"},
    {"18446744073709551616", "1.8446744073709552E19"},
    {"123456789012345678", "123456789012345678"},
    {"0.1", "0.1"},
    {"0.30000000000000004", "0.30000000000000004"},
    {"123.456e3", "123456.0"},
    {"0.000123", "1.23E-4"},
    {"100e-2", "1.0"},
    {"0.5e1", "5.0"},
    /* Halfway between two doubles: to even, and any digit beyond tips it. */
    {"9007199254740993.0", "9.007199254740992E15"},
    {"9007199254740993.0000000000000000000000000000001", "9.007199254740994E15"},
    {"9007199254740995.0", "9.007199254740996E15"},
    /* The smallest and the largest. */
    {"4.9e-324", "4.9E-324"},
    {"5e-324", "4.9E-324"},
    {"2.4703282292062328e-324", "4.9E-324"},
    {"2.4703282292062327e-324", "0.0"},
    {"-2.4703282292062327e-324", "-0.0"},
    {"1.7976931348623157e308", "1.7976931348623157E308"},
    {"1.7976931348623158e308", "1.7976931348623157E308"},
    {"1.7976931348623159e308", "\"Infinity\""},
    {"-1.7976931348623159e308", "\"-Infinity\""},
    {"2.2250738585072014e-308", "2.2250738585072014E-308"},
    {"2.2250738585072011e-308", "2.225073858507201E-308"},
    /* Exponents no integer holds. */
    {"1e99999999999999999999", "\"Infinity\""},
    {"-1e99999999999999999999", "\"-Infinity\""},
    {"1e-99999999999999999999", "0.0"},
    {"0e99999999999999999999", "0.0"},
    {"0.0e-99999999999999999999", "0.0"},
    {"1e100001", "\"Infinity\""},
    {"1e-100001", "0.0"},
    {"[1,1.0,-1,1e0]", "[1,1.0,-1,1.0]"},
  };
  for (size_t i = 0U; i < RT4_COUNT(cases); i++) rt4_expect('p', cases[i][0], cases[i][1]);
  static const char *const bad[] = {"00",   "-01", "1.e1", "1e+",  "1e-",      "--1", "0x1", "1.5.5", "1..5", "-.5",
                                    "1e1.5", "1ee1", "NaN",  "Infinity", "-Infinity", "-a",  "1a",  "0b1",   "1_000", "١"};
  for (size_t i = 0U; i < RT4_COUNT(bad); i++) rt4_refused(bad[i]);
  /* The bytes on either side of the digits (`/` and `:`) are not digits, wherever a digit may stand. */
  static const char *const beside[] = {"-/", "1/", "1./", "1.5/", "1e/", "1e5/", "/", ":", "-:", "1:", "1.:", "1e:"};
  for (size_t i = 0U; i < RT4_COUNT(beside); i++) rt4_refused(beside[i]);
  /* Long digit strings: the digits kept decide the value, a digit dropped after them only tips a tie. */
  {
    char *zeros = rt4_repeat("9007199254740993.", "0", 900U, "");
    char *tipped = rt4_concat(zeros, "1", "");
    char *tipped_exponent = rt4_concat(zeros, "1e0", "");
    rt4_expect('p', zeros, "9.007199254740992E15");
    rt4_expect('p', tipped, "9.007199254740994E15");
    rt4_expect('p', tipped_exponent, "9.007199254740994E15");
    free(tipped_exponent);
    free(tipped);
    free(zeros);
    /* Exactly 800 digits are kept: the 801st only tips. */
    char *kept = rt4_repeat("9007199254740993", "0", 783U, "1e-784");
    char *dropped = rt4_repeat("9007199254740993", "0", 784U, "1e-785");
    char *dropped_zero = rt4_repeat("9007199254740993", "0", 784U, "0e-785");
    rt4_expect('p', kept, "9.007199254740994E15");
    rt4_expect('p', dropped, "9.007199254740994E15");
    rt4_expect('p', dropped_zero, "9.007199254740992E15");
    free(dropped_zero);
    free(dropped);
    free(kept);
  }
  {
    char *small = rt4_repeat("0.", "0", 300U, "1");
    char *smaller = rt4_repeat("0.", "0", 400U, "1");
    char *restored = rt4_repeat("0.", "0", 400U, "1e401");
    char *scaled = rt4_repeat("1", "0", 1000U, "e-1000");
    char *scaled_fraction = rt4_repeat("1", "0", 1000U, ".5e-1000");
    char *long_fraction = rt4_repeat("1.", "0", 1000U, "5e3");
    char *leading = rt4_repeat("0.", "0", 1000U, "25e1002");
    rt4_expect('p', small, "1.0E-301");
    rt4_expect('p', smaller, "0.0");
    rt4_expect('p', restored, "1.0");
    rt4_expect('p', scaled, "1.0");
    rt4_expect('p', scaled_fraction, "1.0");
    rt4_expect('p', long_fraction, "1000.0");
    rt4_expect('p', leading, "25.0");
    free(leading);
    free(long_fraction);
    free(scaled_fraction);
    free(scaled);
    free(restored);
    free(smaller);
    free(small);
  }
  {
    /* A megabyte of digits is read in one pass. */
    char *nines = rt4_repeat("", "9", 1U << 20, "");
    char *tiny = rt4_repeat("0.", "0", 1U << 20, "1");
    char *negative = rt4_concat("-", nines, "");
    rt4_expect('p', nines, "\"Infinity\"");
    rt4_expect('p', negative, "\"-Infinity\"");
    rt4_expect('p', tiny, "0.0");
    free(negative);
    free(tiny);
    free(nines);
  }
  /* `parse_claims`: an `iat` is a number unless it is an integer beyond the i64 range. */
  static const char *const claims[][2] = {
    {"{\"iat\":1}", "1"},
    {"{\"iat\":1.5}", "1"},
    {"{\"iat\":1e400}", "1"},
    {"{\"iat\":9223372036854775807}", "1"},
    {"{\"iat\":9223372036854775808}", "0"},
    {"{\"iat\":-9223372036854775809}", "0"},
    {"{\"iat\":\"1\"}", "0"},
    {"{\"iat\":true}", "0"},
    {"{\"iat\":null}", "0"},
    {"{\"iat\":[1]}", "0"},
    {"{\"iat\":{\"a\":1}}", "0"},
    {"{\"a\":1}", "0"},
    {"{\"a\":{\"iat\":1}}", "0"},
    {"[{\"iat\":1}]", "0"},
    {"{\"iat\":1,\"iat\":\"x\"}", "0"},
    {"{\"iat\":\"x\",\"iat\":1}", "1"},
    {"{\"iat\":1,\"b\":9223372036854775808}", "1"},
    {"{\"b\":1,\"iat\":\"x\"}", "0"},
    {"1", "0"},
  };
  for (size_t i = 0U; i < RT4_COUNT(claims); i++) {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    CHECK(femu_arena_init(&arena, 4096U));
    char *text = rt4_read_bytes('c', claims[i][0], strlen(claims[i][0]), &read, &arena);
    if (read.iat_is_number != (claims[i][1][0] == '1')) {
      fprintf(stderr, "rtdb-4 iat: %s\n", claims[i][0]);
      CHECK(!"iat");
    }
    free(text);
    femu_arena_destroy(&arena);
  }
}

/* --- O3: strings, accepted and refused --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_strings(void) {
  static const char *const cases[][2] = {
    {"\"\"", "\"\""},
    {"\"a b\"", "\"a b\""},
    {"\"\\u0041\\u00E9\\u00e9\\uFFFF\"", "\"A\xc3\xa9\xc3\xa9\xef\xbf\xbf\""},
    {"\"\\u0000\"", "\"\\u0000\""},
    {"\"\\u001f\\u007f\"", "\"\\u001f\x7f\""},
    {"\"\x7f\"", "\"\x7f\""},
    {"\"\\b\\f\\n\\r\\t\\\"\\\\\\/\"", "\"\\b\\f\\n\\r\\t\\\"\\\\/\""},
    {"\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\"", "\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\""},
    {"\"\\ud83d\\ude00\"", "\"\xf0\x9f\x98\x80\""},
    {"\"\\uD800\\uDC00\\uDBFF\\uDFFF\"", "\"\xf0\x90\x80\x80\xf4\x8f\xbf\xbf\""},
    {"\"\\ud7ff\\ue000\"", "\"\xed\x9f\xbf\xee\x80\x80\""},
    {"{\"\\u0041\\n\":\"\\u0042\"}", "{\"A\\n\":\"B\"}"},
    {"{\"\":1}", "{\"\":1}"},
    {"[\"a\",\"b\"]", "[\"a\",\"b\"]"},
    {"\"\xef\xbb\xbf\"", "\"\xef\xbb\xbf\""},
  };
  for (size_t i = 0U; i < RT4_COUNT(cases); i++) rt4_expect('p', cases[i][0], cases[i][1]);
  static const char *const bad[] = {
    "\"abc",          "\"abc\\",       "\"\\\"",         "\"\\x41\"",      "\"\\u12\"",          "\"\\u12G4\"",
    "\"\\u 123\"",    "\"\\U0041\"",   "\"\\a\"",        "\"\\0\"",        "\"\\'\"",            "\"\\u\"",
    "\"\\u004\"",     "\"\\ud83d\"",   "\"\\ude00\"",    "\"\\ud83d\\u0041\"", "\"\\ud83d\\ud83d\"", "\"\\ude00\\ud83d\"",
    "\"\\ud83d\\n\"", "\"\\ud83d\\u\"", "\"\\ud83d\\ude0\"", "\"a\tb\"",    "\"a\rb\"",           "\"a\x01"
                                                                                              "b\"",
    "\"a\x1f"
    "b\"",
    "\"\xff\"",       "\"\xc3\"",      "\"\xe2\x82\"",   "\"\xc0\x80\"",   "\"\xed\xa0\x80\"",   "\"\xf5\x80\x80\x80\"",
    "\"\xf4\x90\x80\x80\"", "\"\x80\"", "\"\xc3\x28\"",  "{\"\xff\":1}",   "\xc3\xa9",           "\xef\xbb\xbf"
                                                                                              "1",
    "[1,\xc2\xa0"
    "2]",
    "\"a\" \"b\"",    "{\"a\":\"b\" \"c\":1}",
  };
  for (size_t i = 0U; i < RT4_COUNT(bad); i++) rt4_refused(bad[i]);
  /* The hex digits in both cases, and the bytes on either side of each range, which are not. */
  rt4_expect('p', "\"\\u000A\\u00aF\\u0a0f\\u0009\"", "\"\\n\xc2\xaf\xe0\xa8\x8f\\t\"");
  static const char *const not_hex[] = {"\"\\u000/\"", "\"\\u000:\"", "\"\\u:000\"", "\"\\u000@\"", "\"\\u000G\"",
                                        "\"\\u000`\"", "\"\\u000g\"", "\"\\u@000\"", "\"\\u`000\""};
  for (size_t i = 0U; i < RT4_COUNT(not_hex); i++) rt4_refused(not_hex[i]);
  /* Two low surrogates are two lone ones, not a pair. */
  rt4_refused("\"\\uDC00\\uDC00\"");
  rt4_refused("\"\\udc00\\udfff\"");
  /* A NUL byte: refused raw (in a string, in a key, outside), stored when escaped. */
  rt4_expect_bytes('p', "\"a\0b\"", 5U, "ERR");
  rt4_expect_bytes('p', "{\"a\0\":1}", 9U, "ERR");
  rt4_expect_bytes('p', "1\0", 2U, "ERR");
  rt4_expect_bytes('p', "\0" "1", 2U, "ERR");
  rt4_expect_bytes('p', "[1,\0" "2]", 6U, "ERR");
  rt4_expect('p', "{\"a\\u0000\":\"\\u0000b\"}", "{\"a\\u0000\":\"\\u0000b\"}");
  /* Text cut inside a multi-byte character or an escape. */
  rt4_expect_bytes('p', "\"\xe2\x82\xac\"", 4U, "ERR");
  rt4_expect_bytes('p', "\"\xe2\x82\xac\"", 3U, "ERR");
  rt4_expect_bytes('p', "\"\\u00e9\"", 7U, "ERR");
  rt4_expect_bytes('p', "\"\\u00e9\"", 6U, "ERR");
  rt4_expect_bytes('p', "\"\\u00e9\"", 2U, "ERR");
  rt4_expect_bytes('p', "\"\\ud83d\\ude00\"", 13U, "ERR");
  rt4_expect_bytes('p', "nullx", 4U, "null");
  rt4_expect_bytes('p', "nullx", 3U, "ERR");
  rt4_expect_bytes('p', "truex", 4U, "true");
  rt4_expect_bytes('p', "falsex", 5U, "false");
  rt4_expect_bytes('p', "falsex", 4U, "ERR");
  /* A long string keeps every byte. */
  {
    size_t n = 3U << 20;
    char *text = rt4_repeat("\"", "\xe2\x82\xac", n / 3U, "\"");
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    CHECK(femu_arena_init(&arena, 4096U));
    char *got = rt4_read_bytes('p', text, strlen(text), &read, &arena);
    CHECK(read.json->kind == FEMU_RTDB_JSON_STRING && read.json->text_len == n);
    CHECK(memcmp(read.json->text, text + 1, n) == 0);
    CHECK(strcmp(got, text) == 0);
    free(got);
    femu_arena_destroy(&arena);
    free(text);
  }
  /* A long run of escapes decodes into fewer bytes than it takes. */
  {
    char *text = rt4_repeat("\"", "\\ud83d\\ude00\\n\\u00e9", 5000U, "\"");
    char *want = rt4_repeat("\"", "\xf0\x9f\x98\x80\\n\xc3\xa9", 5000U, "\"");
    rt4_expect('p', text, want);
    free(want);
    free(text);
  }
}

/* --- O4: lone surrogate escapes under each reading --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_lone_surrogates(void) {
  const size_t offsets[] = {0, 3, 15, 16, 31, 64, 4096};
  const char *tails[] = {"", "\\n", "日本語😀", "\\ud800", "\xc0\x80", "\x01"};
  for (size_t i = 0; i < RT4_COUNT(offsets); i++) {
    for (size_t j = 0; j < RT4_COUNT(tails); j++) {
      char text[4140];
      text[0] = '"';
      memset(text + 1, 'a', offsets[i]);
      strcpy(text + 1 + offsets[i], tails[j]);
      strcat(text, "\"");
      femu_arena_t arena;
      CHECK(femu_arena_init(&arena, 4096U));
      char *got = rt4_read_bytes('p', text, strlen(text), NULL, &arena);
      CHECK(strcmp(got, j < 3 ? text : "ERR") == 0);
      free(got);
      femu_arena_destroy(&arena);
    }
  }
  static const struct {
    char mode;
    const char *text;
    const char *want;
    bool replaced;
  } cases[] = {
    /* Refused unless asked for. */
    {'p', "\"a\\ud83d\"", "ERR", false},
    {'k', "\"\\udc00\"", "ERR", false},
    {'c', "{\"a\":\"\\udc00\"}", "ERR", false},
    /* In a value: one replacement for each lone unit; what follows a high surrogate is read afresh. */
    {'r', "\"a\\ud83d\"", "\"a?\"", true},
    {'r', "\"\\udc00\"", "\"?\"", true},
    {'r', "\"\\ud83d\\ud83d\\ude00\"", "\"?\xf0\x9f\x98\x80\"", true},
    {'r', "\"\\ud83d\\u0041\"", "\"?A\"", true},
    {'r', "\"\\ud83dx\"", "\"?x\"", true},
    {'r', "\"\\ud83d\\n\"", "\"?\\n\"", true},
    {'r', "\"\\ude00\\ud83d\"", "\"??\"", true},
    {'r', "\"\\ud83d\\ud83d\"", "\"??\"", true},
    {'r', "\"\\udbff\\ue000\"", "\"?\xee\x80\x80\"", true},
    {'r', "\"\\ud800\\udbff\"", "\"??\"", true},
    {'r', "\"\\udfff\"", "\"?\"", true},
    {'r', "\"\\ud7ff\"", "\"\xed\x9f\xbf\"", false},
    {'r', "\"\\ue000\"", "\"\xee\x80\x80\"", false},
    {'r', "\"\\ud83d\\ude00\"", "\"\xf0\x9f\x98\x80\"", false},
    {'r', "[\"\\ud83d\",\"ok\"]", "[\"?\",\"ok\"]", true},
    {'r', "{\"a\":\"\\ud83d\"}", "{\"a\":\"?\"}", true},
    {'r', "\"\\ud83d\\u12\"", "ERR", false},
    {'r', "\"\\ud83d\\x\"", "ERR", false},
    {'r', "\"\\ud83d", "ERR", false},
    /* A key holding one is still refused. */
    {'r', "{\"\\ud83d\":1}", "ERR", false},
    {'r', "{\"a\":{\"k\\udc00\":1}}", "ERR", false},
    {'u', "{\"\\ud83d\":1}", "ERR", false},
    {'o', "{\"\\ud83d\":1}", "ERR", false},
    {'n', "{\"\\ud83d\":1}", "ERR", false},
    {'u', "{\"a\":\"\\ud83d\"}", "{\"a\":\"?\"}", true},
    {'o', "{\"a\":\"\\ud83d\"}", "{\"a\":\"?\"}", true},
    /* Everywhere. */
    {'a', "{\"\\ud83d\":1}", "{\"?\":1}", true},
    {'a', "{\"k\\udc00\":\"\\ud83dv\"}", "{\"k?\":\"?v\"}", true},
    {'a', "{\"a\":1}", "{\"a\":1}", false},
    /* A frame: `?` in a value, U+0000 in a key and in the path `d.b.p`, refused inside `d.b.authvar`. */
    {'f', "\"\\ud83d\"", "\"?\"", true},
    {'f', "{\"d\":{\"b\":{\"p\":\"/a\\ud83d\",\"d\":\"\\ud83d\"}}}", "{\"d\":{\"b\":{\"d\":\"?\",\"p\":\"/a\\u0000\"}}}", true},
    {'f', "{\"d\":{\"b\":{\"d\":{\"k\\ud83d\":1}}}}", "{\"d\":{\"b\":{\"d\":{\"k\\u0000\":1}}}}", true},
    {'f', "{\"\\ud83d\":1}", "{\"\\u0000\":1}", true},
    {'f', "{\"d\":{\"b\":{\"p\":[\"\\ud83d\"]}}}", "{\"d\":{\"b\":{\"p\":[\"?\"]}}}", true},
    {'f', "{\"d\":{\"b\":{\"p\":{\"x\":\"\\ud83d\"}}}}", "{\"d\":{\"b\":{\"p\":{\"x\":\"?\"}}}}", true},
    {'f', "{\"d\":{\"b\":{\"q\":{\"p\":\"\\ud83d\"}}}}", "{\"d\":{\"b\":{\"q\":{\"p\":\"?\"}}}}", true},
    {'f', "{\"d\":{\"p\":\"\\ud83d\"}}", "{\"d\":{\"p\":\"?\"}}", true},
    {'f', "{\"p\":\"\\ud83d\"}", "{\"p\":\"?\"}", true},
    {'f', "{\"x\":{\"b\":{\"p\":\"\\ud83d\"}}}", "{\"x\":{\"b\":{\"p\":\"?\"}}}", true},
    {'f', "{\"d\":{\"x\":{\"p\":\"\\ud83d\"}}}", "{\"d\":{\"x\":{\"p\":\"?\"}}}", true},
    {'f', "[{\"b\":{\"p\":\"\\ud83d\"}}]", "[{\"b\":{\"p\":\"?\"}}]", true},
    {'f', "{\"d\":[{\"p\":\"\\ud83d\"}]}", "{\"d\":[{\"p\":\"?\"}]}", true},
    {'f', "{\"d\":{\"b\":[\"\\ud83d\"]}}", "{\"d\":{\"b\":[\"?\"]}}", true},
    {'f', "{\"d\":{\"b\":{\"p\":\"/x\"},\"c\":\"\\ud83d\"}}", "{\"d\":{\"b\":{\"p\":\"/x\"},\"c\":\"?\"}}", true},
    {'f', "{\"d\":{\"b\":{\"p\":\"/x\"}},\"e\":{\"b\":{\"p\":\"\\ud83d\"}}}",
     "{\"d\":{\"b\":{\"p\":\"/x\"}},\"e\":{\"b\":{\"p\":\"?\"}}}", true},
    {'f', "{\"d\":{\"b\":{\"authvar\":\"\\ud83d\"}}}", "ERR", false},
    {'f', "{\"d\":{\"b\":{\"authvar\":{\"uid\":\"\\ud83d\"}}}}", "ERR", false},
    {'f', "{\"d\":{\"b\":{\"authvar\":{\"k\\ud83d\":1}}}}", "ERR", false},
    {'f', "{\"d\":{\"b\":{\"authvar\":{\"a\":[{\"b\":\"\\ud83d\"}]}}}}", "ERR", false},
    {'f', "{\"d\":{\"b\":{\"authvar\":{\"uid\":\"u\"},\"p\":\"\\ud83d\"}}}",
     "{\"d\":{\"b\":{\"authvar\":{\"uid\":\"u\"},\"p\":\"\\u0000\"}}}", true},
    {'f', "{\"d\":{\"b\":{\"authvarx\":\"\\ud83d\"}}}", "{\"d\":{\"b\":{\"authvarx\":\"?\"}}}", true},
    {'f', "{\"d\":{\"authvar\":\"\\ud83d\"}}", "{\"d\":{\"authvar\":\"?\"}}", true},
    {'F', "{\"d\":{\"b\":{\"p\":\"\\ud83d\"}}}", "{\"d\":{\"b\":{\"p\":\"\\u0000\"}}}", true},
    {'f', "{\"d\":{\"b\":{\"p\":\"/ok\"}}}", "{\"d\":{\"b\":{\"p\":\"/ok\"}}}", false},
  };
  for (size_t i = 0U; i < RT4_COUNT(cases); i++) {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    CHECK(femu_arena_init(&arena, 4096U));
    char *got = rt4_read_bytes(cases[i].mode, cases[i].text, strlen(cases[i].text), &read, &arena);
    if (strcmp(got, cases[i].want) != 0 || read.replaced != cases[i].replaced) {
      fprintf(stderr, "rtdb-4 lone %c: %s\n  want: %s %d\n  got:  %s %d\n", cases[i].mode, cases[i].text,
              cases[i].want, cases[i].replaced, got, read.replaced);
      CHECK(!"lone surrogate");
    }
    free(got);
    femu_arena_destroy(&arena);
  }
  /* The replacement is any scalar value: one, two, three and four bytes of UTF-8. */
  static const struct {
    uint32_t with;
    const char *want;
  } scalars[] = {{0x3FU, "?"}, {0x7FU, "\x7f"}, {0x80U, "\xc2\x80"}, {0x7FFU, "\xdf\xbf"}, {0x800U, "\xe0\xa0\x80"},
                 {0xFFFDU, "\xef\xbf\xbd"}, {0xFFFFU, "\xef\xbf\xbf"}, {0x10000U, "\xf0\x90\x80\x80"},
                 {0x10FFFFU, "\xf4\x8f\xbf\xbf"}};
  for (size_t i = 0U; i < RT4_COUNT(scalars); i++) {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    femu_rtdb_json_read_opts_t opts = {FEMU_RTDB_JSON_LONE_REPLACE_ALL, scalars[i].with, FEMU_RTDB_JSON_MEMBERS_LAST,
                                       0U, false, false};
    const char *text = "{\"\\udc00\":\"a\\ud83d\"}";
    CHECK(femu_arena_init(&arena, 4096U));
    CHECK(femu_rtdb_json_read((const uint8_t *)text, strlen(text), &opts, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    size_t n = strlen(scalars[i].want);
    CHECK(read.replaced && read.json->count == 1U && read.json->members[0].key_len == n);
    CHECK(memcmp(read.json->members[0].key, scalars[i].want, n) == 0);
    CHECK(read.json->members[0].value->text_len == n + 1U && read.json->members[0].value->text[0] == 'a');
    CHECK(memcmp(read.json->members[0].value->text + 1, scalars[i].want, n) == 0);
    CHECK(femu_utf8_validate(read.json->members[0].key, n));
    femu_arena_destroy(&arena);
  }
}

/* --- O5: where keys start --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_key_positions(void) {
  /* the_parser_follows_the_json_grammar: the depth counts the objects and arrays around the key's object. */
  char *hex = rt4_hex("{\"a\":{\n  \"b\xc3\xa9\" : [ {\"c\":1} ] }}", 31U);
  char *line = rt4_concat("R\tk\t", hex, "");
  rt4_script_expect(line, "{\"a\":{\"b\xc3\xa9\":[{\"c\":1}]}}\t----\t31\t61:1:2:0,62c3a9:2:3:1,63:2:13:3");
  free(line);
  free(hex);
  static const struct {
    const char *text;
    const char *keys;
  } cases[] = {
    {"{}", "-"},
    {"[1,\"a\"]", "-"},
    {"{\"a\":1}", "61:1:2:0"},
    {" {\"a\":1}", "61:1:3:0"},
    {"\n{\"a\":1}", "61:2:2:0"},
    {"\r\n{\"a\":1}", "61:2:2:0"},
    {"\r{\"a\":1}", "61:1:3:0"},
    {"\t{\"a\":1}", "61:1:3:0"},
    {"{\n\"a\":1,\n\n \"b\":2}", "61:2:1:0,62:4:2:0"},
    {"{\"a\":1,\"b\":2,\"a\":3}", "61:1:2:0,62:1:8:0,61:1:14:0"},
    /* Columns count characters, not bytes: two, three and four bytes are one column each. */
    {"{\"\xc3\xa9\":1,\"b\":2}", "c3a9:1:2:0,62:1:8:0"},
    {"{\"\xe2\x82\xac\":1,\"b\":2}", "e282ac:1:2:0,62:1:8:0"},
    {"{\"\xf0\x9f\x98\x80\":1,\"b\":2}", "f09f9880:1:2:0,62:1:8:0"},
    {"{\"a\":\"\xf0\x9f\x98\x80\xc3\xa9\",\"b\":2}", "61:1:2:0,62:1:11:0"},
    /* An escape takes the columns of its text. */
    {"{\"\\u0041\":1,\"b\":2}", "41:1:2:0,62:1:13:0"},
    {"{\"a\":\"\\n\",\"b\":2}", "61:1:2:0,62:1:11:0"},
    {"[{\"a\":1},[{\"b\":{\"c\":2}}]]", "61:1:3:1,62:1:12:2,63:1:17:3"},
    {"{\"a\":{\"b\":{\"c\":{}}},\"d\":1}", "61:1:2:0,62:1:7:1,63:1:12:2,64:1:21:0"},
    {"{\"\":1}", ":1:2:0"},
  };
  for (size_t i = 0U; i < RT4_COUNT(cases); i++) {
    femu_rtdb_json_script_out_t out = {NULL, 0U, 0U, false};
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    CHECK(femu_arena_init(&arena, 4096U));
    char *text = rt4_read_bytes('k', cases[i].text, strlen(cases[i].text), &read, &arena);
    femu_rtdb_json_script_puts(&out, "");
    femu_rtdb_json_script_put_keys(&out, read.keys, read.key_count, true);
    if (strcmp(out.text, cases[i].keys) != 0) {
      fprintf(stderr, "rtdb-4 keys: %s\n  want: %s\n  got:  %s\n", cases[i].text, cases[i].keys, out.text);
      CHECK(!"key positions");
    }
    free(out.text);
    free(text);
    /* Without the request no key is listed. */
    text = rt4_read_bytes('p', cases[i].text, strlen(cases[i].text), &read, &arena);
    CHECK(read.keys == NULL && read.key_count == 0U);
    free(text);
    femu_arena_destroy(&arena);
  }
  /* Many keys: the list grows, and each position is counted from the one before it. */
  {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    char *body = rt4_repeat("{\"k\":0", ",\n\"k\":1", 1000U, "}");
    CHECK(femu_arena_init(&arena, 4096U));
    char *text = rt4_read_bytes('k', body, strlen(body), &read, &arena);
    CHECK(strcmp(text, "{\"k\":1}") == 0 && read.key_count == 1001U);
    CHECK(read.keys[0].line == 1U && read.keys[0].column == 2U);
    for (size_t i = 1U; i <= 1000U; i++) {
      CHECK(read.keys[i].line == i + 1U && read.keys[i].column == 1U && read.keys[i].depth == 0U);
      CHECK(read.keys[i].key_len == 1U && read.keys[i].key[0] == 'k');
    }
    free(text);
    femu_arena_destroy(&arena);
    free(body);
  }
}

/* --- O6: the official emulator's member-by-member reading --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_members_official(void) {
  static const struct {
    char mode;
    const char *text;
    const char *want;
  } cases[] = {
    /* `.priority` keeps its last value and is refused as it is read. */
    {'o', "{\".priority\":1,\".priority\":2,\"c\":1}", "{\".priority\":2,\"c\":1}"},
    {'o', "{\".priority\":true,\".priority\":7}", "ERR"},
    {'o', "{\".priority\":7,\".priority\":true}", "ERR"},
    {'o', "{\".priority\":[1],\"c\":1}", "ERR"},
    {'o', "{\".priority\":{\"x\":1},\"c\":1}", "ERR"},
    {'o', "{\".priority\":false,\"c\":1}", "ERR"},
    {'o', "{\".priority\":null,\"c\":1}", "{\".priority\":null,\"c\":1}"},
    {'o', "{\".priority\":\"p\",\"c\":1}", "{\".priority\":\"p\",\"c\":1}"},
    {'o', "{\".priority\":1.5,\"c\":1}", "{\".priority\":1.5,\"c\":1}"},
    {'o', "{\".priority\":{\".sv\":\"timestamp\"},\"c\":1}", "{\".priority\":{\".sv\":\"timestamp\"},\"c\":1}"},
    {'o', "{\".priority\":{\".sv\":\"bogus\"},\"c\":1}", "ERR"},
    /* `.value` and `.sv` make the object a leaf, the later of them winning. */
    {'o', "{\".value\":1,\".value\":2}", "{\".value\":2}"},
    {'o', "{\".value\":1,\".sv\":\"timestamp\"}", "{\".sv\":\"timestamp\"}"},
    {'o', "{\".sv\":\"timestamp\",\".value\":1}", "{\".value\":1}"},
    {'o', "{\".value\":7,\".priority\":3}", "{\".value\":7,\".priority\":3}"},
    {'o', "{\".priority\":3,\".value\":7}", "{\".value\":7,\".priority\":3}"},
    {'o', "{\".value\":null}", "ERR"},
    {'o', "{\".value\":{}}", "ERR"},
    {'o', "{\".value\":[]}", "ERR"},
    {'o', "{\".value\":{\"a\":1}}", "ERR"},
    {'o', "{\".value\":[1]}", "ERR"},
    {'o', "{\".value\":\"s\"}", "{\".value\":\"s\"}"},
    {'o', "{\".value\":false}", "{\".value\":false}"},
    {'o', "{\"x\":1,\".value\":2}", "ERR"},
    {'o', "{\"x\":null,\".value\":1}", "{\".value\":1}"},
    {'o', "{\"x\":{},\".value\":1}", "{\".value\":1}"},
    {'o', "{\"x\":[null,{}],\".value\":1}", "{\".value\":1}"},
    {'o', "{\"x\":[null,0],\".value\":1}", "ERR"},
    {'o', "{\"x\":{\"y\":{\"z\":false}},\".value\":1}", "ERR"},
    {'o', "{\"x\":\"\",\".value\":1}", "ERR"},
    {'o', "{\".value\":1,\"x\":null}", "ERR"},
    {'o', "{\".value\":1,\"x\":1}", "ERR"},
    /* `.sv` is accepted after children, which are then dropped, and refused when it names no server value. */
    {'o', "{\"x\":1,\".sv\":\"timestamp\"}", "{\".sv\":\"timestamp\"}"},
    {'o', "{\"x\":1,\".sv\":{\"increment\":2}}", "{\".sv\":{\"increment\":2}}"},
    {'o', "{\".sv\":\"timestamp\",\"x\":1}", "ERR"},
    {'o', "{\".sv\":\"timestamp\",\"x\":null}", "ERR"},
    {'o', "{\".sv\":\"bogus\",\".value\":7}", "ERR"},
    {'o', "{\".sv\":\"timestamps\"}", "ERR"},
    {'o', "{\".sv\":\"timestam\"}", "ERR"},
    {'o', "{\".sv\":1}", "ERR"},
    {'o', "{\".sv\":null}", "ERR"},
    {'o', "{\".sv\":true}", "ERR"},
    {'o', "{\".sv\":[\"timestamp\"]}", "ERR"},
    {'o', "{\".sv\":{}}", "ERR"},
    {'o', "{\".sv\":{\"increment\":\"1\"}}", "ERR"},
    {'o', "{\".sv\":{\"increment\":1,\"x\":2}}", "ERR"},
    {'o', "{\".sv\":{\"x\":1}}", "ERR"},
    {'o', "{\".sv\":{\"increment\":1.5}}", "{\".sv\":{\"increment\":1.5}}"},
    /* A child that writes nothing does not replace an earlier child of the same key; any other does. */
    {'o', "{\"a\":1,\"a\":null}", "{\"a\":1}"},
    {'o', "{\"a\":null,\"a\":1}", "{\"a\":1}"},
    {'o', "{\"a\":1,\"a\":2}", "{\"a\":2}"},
    {'o', "{\"a\":1,\"a\":{}}", "{\"a\":1}"},
    {'o', "{\"a\":1,\"a\":[null]}", "{\"a\":1}"},
    {'o', "{\"a\":1,\"a\":{\"b\":null}}", "{\"a\":1}"},
    {'o', "{\"a\":1,\"a\":{\".priority\":null}}", "{\"a\":1}"},
    {'o', "{\"a\":null,\"a\":{}}", "{\"a\":null}"},
    {'o', "{\"a\":{},\"a\":null}", "{\"a\":{}}"},
    {'o', "{\"a\":1,\"a\":null,\"a\":3,\"a\":{}}", "{\"a\":3}"},
    {'o', "{\"a\":1,\"a\":false}", "{\"a\":false}"},
    {'o', "{\"a\":1,\"a\":\"\"}", "{\"a\":\"\"}"},
    {'o', "{\"a\":1,\"a\":0}", "{\"a\":0}"},
    {'o', "{\"a\":1,\"a\":[0]}", "{\"a\":[0]}"},
    {'o', "{\"b\":1,\"a\":1,\"b\":null,\"a\":2,\"c\":null}", "{\"a\":2,\"b\":1,\"c\":null}"},
    {'o', "{\"a\":{\"x\":1},\"a\":{\"y\":2}}", "{\"a\":{\"y\":2}}"},
    {'o', "{\"n\":{\"a\":1,\"a\":null}}", "{\"n\":{\"a\":1}}"},
    {'o', "[{\"a\":1,\"a\":null}]", "[{\"a\":1}]"},
    {'o', "{\"a\":{\".value\":null}}", "ERR"},
    {'o', "[[{\".value\":null}]]", "ERR"},
    {'o', "{}", "{}"},
    {'o', "{\"a\":1,\"b\":{\"c\":[1,{\"d\":null}]}}", "{\"a\":1,\"b\":{\"c\":[1,{\"d\":null}]}}"},
    /* From depth 1 (a PATCH): the outermost object keeps the last value of a key, deeper ones are read as above. */
    {'O', "{\"a\":1,\"a\":null}", "{\"a\":null}"},
    {'O', "{\".value\":null,\"x\":1}", "{\".value\":null,\"x\":1}"},
    {'O', "{\".sv\":\"bogus\"}", "{\".sv\":\"bogus\"}"},
    {'O', "{\".priority\":true}", "{\".priority\":true}"},
    {'O', "{\"k\":{\"a\":1,\"a\":null}}", "{\"k\":{\"a\":1}}"},
    {'O', "{\"k\":1,\"k\":{\"a\":1,\"a\":null}}", "{\"k\":{\"a\":1}}"},
    {'O', "{\"k\":{\".value\":null}}", "ERR"},
    {'O', "{\"k\":{\".sv\":\"bogus\",\".value\":7}}", "ERR"},
    {'O', "{\"k\":{\".priority\":true,\".priority\":7}}", "ERR"},
    {'O', "[{\"a\":1,\"a\":null}]", "[{\"a\":1}]"},
  };
  for (size_t i = 0U; i < RT4_COUNT(cases); i++) rt4_expect(cases[i].mode, cases[i].text, cases[i].want);
  /* Bodies the official reading can differ on are noted (`irregular`), those production was recorded reading the
     same way as well (`mixed`). */
  static const struct {
    const char *text;
    const char *flags; /* irregular, mixed */
  } noted[] = {
    {"{\"a\":1}", "00"},
    {"{}", "00"},
    {"[1]", "00"},
    {"{\"a\":1,\"a\":2}", "11"},
    {"{\"n\":{\"a\":1,\"a\":2}}", "11"},
    {"[{\"a\":1,\"a\":2}]", "11"},
    {"{\".value\":1}", "00"},
    {"{\".sv\":\"timestamp\"}", "00"},
    {"{\".value\":1,\".priority\":2}", "00"},
    {"{\".sv\":\"timestamp\",\".priority\":2}", "00"},
    {"{\".value\":1,\"x\":2}", "11"},
    {"{\".sv\":\"timestamp\",\"x\":2}", "11"},
    {"{\".value\":1,\".sv\":\"timestamp\"}", "11"},
    {"{\".value\":1,\".priority\":2,\"x\":null}", "11"},
    {"{\".priority\":2,\"x\":1}", "00"},
    {"{\"x\":1,\"y\":2}", "00"},
    {"{\".value\":null}", "10"},
    {"{\".value\":null,\".priority\":1}", "10"},
    {"{\"w\":{\".value\":null},\"keep\":1}", "10"},
    {"{\".value\":null,\"x\":1}", "11"},
    {"{\".value\":0}", "00"},
    {"{\".value\":false}", "00"},
    {"{\".value\":\"\"}", "00"},
    {"{\".value\":{}}", "00"},
  };
  for (size_t i = 0U; i < RT4_COUNT(noted); i++) {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    CHECK(femu_arena_init(&arena, 4096U));
    char *text = rt4_read_bytes('n', noted[i].text, strlen(noted[i].text), &read, &arena);
    if (read.irregular != (noted[i].flags[0] == '1') || read.mixed != (noted[i].flags[1] == '1')) {
      fprintf(stderr, "rtdb-4 noted: %s irregular=%d mixed=%d\n", noted[i].text, read.irregular, read.mixed);
      CHECK(!"irregular");
    }
    free(text);
    femu_arena_destroy(&arena);
  }
  /* writes_nothing, also deeper than the reader builds (taken to write something rather than walked). */
  {
    static const char *const nothing[] = {"null", "{}", "[]", "[null,{}]", "{\"a\":null,\"b\":[[]]}",
                                          "{\".priority\":null}", "[[[[{\"a\":{\"b\":[null]}}]]]]"};
    static const char *const something[] = {"0", "false", "\"\"", "[null,0]", "{\"a\":null,\"b\":[[false]]}",
                                            "{\".priority\":1}", "{\".value\":null,\"x\":\"\"}"};
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    CHECK(femu_arena_init(&arena, 4096U));
    for (size_t i = 0U; i < RT4_COUNT(nothing); i++) {
      CHECK(femu_rtdb_json_read((const uint8_t *)nothing[i], strlen(nothing[i]), NULL, &arena, &read) ==
            FEMU_RTDB_JSON_READ_OK);
      CHECK(femu_rtdb_json_writes_nothing(read.json));
    }
    for (size_t i = 0U; i < RT4_COUNT(something); i++) {
      CHECK(femu_rtdb_json_read((const uint8_t *)something[i], strlen(something[i]), NULL, &arena, &read) ==
            FEMU_RTDB_JSON_READ_OK);
      CHECK(!femu_rtdb_json_writes_nothing(read.json));
    }
    char *deepest = rt4_repeat("", "[", 513U, "");
    char *deepest_text = rt4_repeat(deepest, "]", 513U, "");
    CHECK(femu_rtdb_json_read((const uint8_t *)deepest_text, strlen(deepest_text), NULL, &arena, &read) ==
          FEMU_RTDB_JSON_READ_OK);
    CHECK(femu_rtdb_json_writes_nothing(read.json));
    /* One level more than the reader builds. */
    femu_rtdb_json_t outer;
    const femu_rtdb_json_t *inner = read.json;
    memset(&outer, 0, sizeof(outer));
    outer.kind = FEMU_RTDB_JSON_ARRAY;
    outer.items = &inner;
    outer.count = 1U;
    CHECK(femu_rtdb_json_writes_nothing(&outer));
    femu_rtdb_json_t outermost = outer;
    const femu_rtdb_json_t *outer_item = &outer;
    outermost.items = &outer_item;
    CHECK(!femu_rtdb_json_writes_nothing(&outermost));
    free(deepest_text);
    free(deepest);
    /* The member lookup. */
    const char *object = "{\"a\":1,\".sv\":2,\"ab\":3}";
    CHECK(femu_rtdb_json_read((const uint8_t *)object, strlen(object), NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    CHECK(femu_rtdb_json_member(read.json, "a")->number.i == 1 && femu_rtdb_json_member(read.json, ".sv")->number.i == 2);
    CHECK(femu_rtdb_json_member(read.json, "ab")->number.i == 3 && femu_rtdb_json_member(read.json, "b") == NULL);
    CHECK(femu_rtdb_json_member(read.json, "") == NULL && femu_rtdb_json_member(read.json->members[0].value, "a") == NULL);
    femu_arena_destroy(&arena);
  }
  /* A deep run of members that write nothing is judged without walking each level again. */
  {
    char *head = rt4_repeat("", "{\"a\":1,\"a\":", 500U, "[null]");
    char *text = rt4_repeat(head, "}", 500U, "");
    char *want_head = rt4_repeat("", "{\"a\":", 500U, "1");
    char *want = rt4_repeat(want_head, "}", 500U, "");
    rt4_expect('o', text, want);
    free(want);
    free(want_head);
    free(text);
    free(head);
  }
}

/* --- O7: the union of every value a key was given --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_members_union(void) {
  /* A left fold copies about 200 million members here and exhausts this arena. */
  {
    char *text = malloc(600000U);
    CHECK(text != NULL);
    text[0] = '{';
    size_t n = 1;
    for (unsigned i = 0; i < 20000; ++i)
      n += (size_t)snprintf(text + n, 30, "\"a\":{\".p%u\":1},", i);
    strcpy(text + n, "\"a\":{\".value\":1},\"a\":{\"child\":2}}");
    femu_arena_t arena;
    CHECK(femu_arena_init_bounded(&arena, 32U << 20, 32U << 20));
    femu_rtdb_json_read_opts_t opts = {FEMU_RTDB_JSON_LONE_REPLACE, '?', FEMU_RTDB_JSON_MEMBERS_UNION, 0, false, false};
    femu_rtdb_json_read_t read;
    CHECK(femu_rtdb_json_read((const uint8_t *)text, strlen(text), &opts, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    const femu_rtdb_json_t *a = femu_rtdb_json_member(read.json, "a");
    CHECK(a && a->count == 20001 && femu_rtdb_json_member(a, "child") && !femu_rtdb_json_member(a, ".value"));
    femu_arena_destroy(&arena);
    free(text);
  }
  static const char *const cases[][2] = {
    {"{\"a\":1}", "{\"a\":1}"},
    {"{\"a\":1,\"a\":2}", "{\"a\":2}"},
    {"{\"a\":1,\"a\":null}", "{\"a\":null}"},
    /* An object or an array is kept over a leaf. */
    {"{\"a\":{\"b\":1},\"a\":0}", "{\"a\":{\"b\":1}}"},
    {"{\"a\":0,\"a\":{\"b\":1}}", "{\"a\":{\"b\":1}}"},
    {"{\"a\":[1],\"a\":0}", "{\"a\":[1]}"},
    {"{\"a\":0,\"a\":[1]}", "{\"a\":[1]}"},
    {"{\"a\":{},\"a\":null}", "{\"a\":{}}"},
    {"{\"a\":[],\"a\":\"s\"}", "{\"a\":[]}"},
    /* Objects merge member by member. */
    {"{\"a\":{\"b\":1},\"a\":{\"c\":2}}", "{\"a\":{\"b\":1,\"c\":2}}"},
    {"{\"a\":{\"c\":2},\"a\":{\"b\":1}}", "{\"a\":{\"b\":1,\"c\":2}}"},
    {"{\"a\":{\"b\":1,\"d\":4},\"a\":{\"c\":2,\"b\":3}}", "{\"a\":{\"b\":3,\"c\":2,\"d\":4}}"},
    {"{\"a\":{\"x\":{\"c\":1}},\"a\":{\"x\":{\"bbb\":1}},\"a\":0}", "{\"a\":{\"x\":{\"bbb\":1,\"c\":1}}}"},
    {"{\"a\":{\"b\":{\"c\":1}},\"a\":{\"b\":2}}", "{\"a\":{\"b\":{\"c\":1}}}"},
    {"{\"a\":{},\"a\":{\"b\":1}}", "{\"a\":{\"b\":1}}"},
    {"{\"a\":{\"b\":1},\"a\":{}}", "{\"a\":{\"b\":1}}"},
    /* A leaf beside children would hide the children from the limit: `.value` and `.sv` go. */
    {"{\"a\":{\".value\":0},\"a\":{\"b\":1}}", "{\"a\":{\"b\":1}}"},
    {"{\"a\":{\"b\":1},\"a\":{\".value\":0}}", "{\"a\":{\"b\":1}}"},
    {"{\"a\":{\"b\":1},\"a\":{\".sv\":\"timestamp\"}}", "{\"a\":{\"b\":1}}"},
    {"{\"a\":{\".sv\":\"timestamp\",\".priority\":1},\"a\":{\"b\":1}}", "{\"a\":{\".priority\":1,\"b\":1}}"},
    {"{\"a\":{\".sv\":\"timestamp\",\".priority\":1},\"a\":{\".priority\":2}}",
     "{\"a\":{\".priority\":2,\".sv\":\"timestamp\"}}"},
    {"{\"a\":{\".value\":0},\"a\":{\".sv\":\"timestamp\"}}", "{\"a\":{\".value\":0,\".sv\":\"timestamp\"}}"},
    {"{\"a\":{\".value\":0},\"a\":{\"\":1}}", "{\"a\":{\"\":1}}"},
    {"{\"a\":{\".value\":0},\"a\":{\"-\":1}}", "{\"a\":{\"-\":1}}"},
    {"{\"a\":{\".value\":0},\"a\":{\"/\":1}}", "{\"a\":{\"/\":1}}"},
    /* One object alone is not merged with anything, so nothing goes. */
    {"{\"a\":{\".value\":0,\"b\":1}}", "{\"a\":{\".value\":0,\"b\":1}}"},
    {"{\".value\":0,\"b\":1,\"b\":2}", "{\".value\":0,\"b\":2}"},
    /* Arrays merge item by item. */
    {"{\"a\":[0],\"a\":[0,{\"b\":1}]}", "{\"a\":[0,{\"b\":1}]}"},
    {"{\"a\":[{\"b\":1},0],\"a\":[0]}", "{\"a\":[{\"b\":1},0]}"},
    {"{\"a\":[{\"b\":1}],\"a\":[{\"c\":2}]}", "{\"a\":[{\"b\":1,\"c\":2}]}"},
    {"{\"a\":[1,2,3],\"a\":[4]}", "{\"a\":[4,2,3]}"},
    {"{\"a\":[],\"a\":[1]}", "{\"a\":[1]}"},
    {"{\"a\":[1],\"a\":[]}", "{\"a\":[1]}"},
    /* An object and an array: the array as the object of its indexes. */
    {"{\"a\":[{\"x\":1}],\"a\":{\"c\":1}}", "{\"a\":{\"0\":{\"x\":1},\"c\":1}}"},
    {"{\"a\":{\"c\":1},\"a\":[{\"x\":1}]}", "{\"a\":{\"0\":{\"x\":1},\"c\":1}}"},
    {"{\"a\":{\"0\":{\"y\":2}},\"a\":[{\"x\":1},5]}", "{\"a\":{\"0\":{\"x\":1,\"y\":2},\"1\":5}}"},
    {"{\"a\":[0,1,2,3,4,5,6,7,8,9,{\"q\":1}],\"a\":{\"10\":{\"r\":2},\"2\":{\"s\":3},\"z\":1}}",
     "{\"a\":{\"0\":0,\"1\":1,\"2\":{\"s\":3},\"3\":3,\"4\":4,\"5\":5,\"6\":6,\"7\":7,\"8\":8,\"9\":9,"
     "\"10\":{\"q\":1,\"r\":2},\"z\":1}}"},
    {"{\"a\":{\"10\":{\"r\":2},\"9\":{\"s\":3}},\"a\":[0,1,2,3,4,5,6,7,8,{\"t\":9},{\"q\":1}]}",
     "{\"a\":{\"0\":0,\"1\":1,\"2\":2,\"3\":3,\"4\":4,\"5\":5,\"6\":6,\"7\":7,\"8\":8,\"9\":{\"s\":3,\"t\":9},"
     "\"10\":{\"q\":1,\"r\":2}}}"},
    {"{\"a\":[],\"a\":{}}", "{\"a\":{}}"},
    {"{\"a\":{\".value\":1},\"a\":[5]}", "{\"a\":{\"0\":5}}"},
    /* Three values, and members that repeat at several levels. */
    {"{\"a\":{\"c\":1},\"a\":{\"bbb\":1},\"a\":0}", "{\"a\":{\"bbb\":1,\"c\":1}}"},
    {"{\"a\":[0],\"a\":[0,{\"b\":1}],\"a\":0}", "{\"a\":[0,{\"b\":1}]}"},
    {"{\"a\":{\"b\":1,\"b\":{\"c\":1}},\"a\":{\"b\":{\"d\":2}}}", "{\"a\":{\"b\":{\"c\":1,\"d\":2}}}"},
    {"{\"b\":1,\"a\":{\"x\":1},\"b\":2,\"a\":{\"y\":1},\"c\":3}", "{\"a\":{\"x\":1,\"y\":1},\"b\":2,\"c\":3}"},
    {"[{\"a\":{\"b\":1},\"a\":0}]", "[{\"a\":{\"b\":1}}]"},
  };
  for (size_t i = 0U; i < RT4_COUNT(cases); i++) rt4_expect('u', cases[i][0], cases[i][1]);
  rt4_expect('u', "{\"a\":1,}", "ERR");
  /* The union never notes a body as irregular: that is the plain reading's. */
  {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    CHECK(femu_arena_init(&arena, 4096U));
    char *text = rt4_read_bytes('u', "{\"a\":1,\"a\":2}", 13U, &read, &arena);
    CHECK(!read.irregular && !read.mixed);
    free(text);
    text = rt4_read_bytes('o', "{\"a\":1,\"a\":2}", 13U, &read, &arena);
    CHECK(!read.irregular && !read.mixed);
    free(text);
    femu_arena_destroy(&arena);
  }
}

/* --- O8: Java's Double.toString --- */

static void rt4_expect_double(double value, const char *want) {
  char text[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
  size_t n = femu_rtdb_java_double(value, text);
  if (n != strlen(want) || strcmp(text, want) != 0) {
    fprintf(stderr, "rtdb-4 double %.17g: want %s got %s\n", value, want, text);
    CHECK(!"java double");
  }
}

static FEMU_TEST_NOINLINE void test_rtdb_4_java_double(void) {
  /* doubles_print_in_java_form, integral_doubles_keep_their_point_zero, java_double_is_total */
  static const struct {
    double value;
    const char *text;
  } cases[] = {
    {1e300, "1.0E300"},
    {1.5, "1.5"},
    {-2.5, "-2.5"},
    {1e20, "1.0E20"},
    {1e-5, "1.0E-5"},
    {0.0001, "1.0E-4"},
    {0.001, "0.001"},
    {1e7, "1.0E7"},
    {12345678.9, "1.23456789E7"},
    {0.1, "0.1"},
    {1.2345678901234567e19, "1.2345678901234567E19"},
    {9999999.5, "9999999.5"},
    {-1e-300, "-1.0E-300"},
    {0.0, "0.0"},
    {-0.0, "-0.0"},
    {123.456, "123.456"},
    {1234.0, "1234.0"},
    {100.0, "100.0"},
    {-5.0, "-5.0"},
    /* The boundaries of the plain notation: [10^-3, 10^7). */
    {1e10, "1.0E10"},
    {9999999.0, "9999999.0"},
    {9999999.999999998, "9999999.999999998"},
    {10000000.000000002, "1.0000000000000002E7"},
    {1.0000001e7, "1.0000001E7"},
    {1000000.0, "1000000.0"},
    {1234567.0, "1234567.0"},
    {123456.7, "123456.7"},
    {0.00123, "0.00123"},
    {0.0010000000000000002, "0.0010000000000000002"},
    {0.0009999999999999998, "9.999999999999998E-4"},
    {0.01, "0.01"},
    {0.012, "0.012"},
    {0.5, "0.5"},
    {1.0, "1.0"},
    {10.0, "10.0"},
    {10.5, "10.5"},
    {12.0, "12.0"},
    {120.0, "120.0"},
    {-1e7, "-1.0E7"},
    {-0.001, "-0.001"},
    {-0.0001, "-1.0E-4"},
    {1.2e-4, "1.2E-4"},
    /* The extremes, and exponents of one, two and three digits. */
    {4.9e-324, "4.9E-324"},
    {-4.9e-324, "-4.9E-324"},
    {1e-323, "9.9E-324"},
    {2.2250738585072014e-308, "2.2250738585072014E-308"},
    {1.7976931348623157e308, "1.7976931348623157E308"},
    {-1.7976931348623157e308, "-1.7976931348623157E308"},
    {1e9, "1.0E9"},
    {1e-9, "1.0E-9"},
    {1e99, "1.0E99"},
    {1e-99, "1.0E-99"},
    {1e100, "1.0E100"},
    {1e-100, "1.0E-100"},
    {1.25e100, "1.25E100"},
    {1e22, "1.0E22"},
    {1e23, "1.0E23"},
    /* The shortest digits that read back. */
    {0.3, "0.3"},
    {0.1 + 0.2, "0.30000000000000004"},
    {2.0 / 3.0, "0.6666666666666666"},
    {1.0 / 3.0, "0.3333333333333333"},
    {5e-324 * 3.0, "1.5E-323"},
    {9007199254740992.0, "9.007199254740992E15"},
    {9007199254740994.0, "9.007199254740994E15"},
    {123456789012345680.0, "1.2345678901234568E17"},
    {4503599627370496.5, "4.503599627370496E15"},
    {0.1234567890123456, "0.1234567890123456"},
    {1.0e-3 * 1.0000000001, "0.0010000000001"},
  };
  for (size_t i = 0U; i < RT4_COUNT(cases); i++) rt4_expect_double(cases[i].value, cases[i].text);
  rt4_expect_double((double)INFINITY, "Infinity");
  rt4_expect_double(-(double)INFINITY, "-Infinity");
  rt4_expect_double((double)NAN, "NaN");
  /* The kernels: the plain range, and the length of every layout. */
  CHECK(!femu_rtdb_java_double_is_plain(-4) && femu_rtdb_java_double_is_plain(-3));
  CHECK(femu_rtdb_java_double_is_plain(0) && femu_rtdb_java_double_is_plain(6) && !femu_rtdb_java_double_is_plain(7));
  for (size_t count = 1U; count <= FEMU_RTDB_JAVA_DOUBLE_MAX_DIGITS; count++) {
    for (int32_t exponent = -330; exponent <= 310; exponent++) {
      char text[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
      size_t n = femu_rtdb_java_double_layout(false, "12345678901234567", count, exponent, text);
      CHECK(n == strlen(text) && n == femu_rtdb_java_double_length((uint32_t)count, exponent));
      size_t signed_n = femu_rtdb_java_double_layout(true, "12345678901234567", count, exponent, text);
      CHECK(signed_n == n + 1U && text[0] == '-' && signed_n < FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES);
    }
  }
  static const struct {
    const char *digits;
    int32_t exponent;
    const char *text;
  } layouts[] = {
    {"1", 0, "1.0"},          {"1", 6, "1000000.0"},   {"1", 7, "1.0E7"},        {"1", -3, "0.001"},
    {"1", -4, "1.0E-4"},      {"12", 0, "1.2"},        {"12", 1, "12.0"},        {"12", 2, "120.0"},
    {"123", 1, "12.3"},       {"12", -1, "0.12"},      {"12", -2, "0.012"},      {"12", -3, "0.0012"},
    {"12", 10, "1.2E10"},     {"12", 99, "1.2E99"},    {"12", 100, "1.2E100"},   {"12", -10, "1.2E-10"},
    {"12", -99, "1.2E-99"},   {"12", -100, "1.2E-100"}, {"1234567", 6, "1234567.0"}, {"12345678", 6, "1234567.8"},
    {"12", 9, "1.2E9"},       {"12", -9, "1.2E-9"},    {"5", 308, "5.0E308"},    {"49", -324, "4.9E-324"},
    {"1", 205, "1.0E205"},    {"1", 250, "1.0E250"},   {"1", 13, "1.0E13"},      {"1", 30, "1.0E30"},
  };
  for (size_t i = 0U; i < RT4_COUNT(layouts); i++) {
    char text[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
    size_t n = femu_rtdb_java_double_layout(false, layouts[i].digits, strlen(layouts[i].digits), layouts[i].exponent, text);
    if (strcmp(text, layouts[i].text) != 0 || n != strlen(layouts[i].text)) {
      fprintf(stderr, "rtdb-4 layout %s e%d: want %s got %s\n", layouts[i].digits, layouts[i].exponent, layouts[i].text, text);
      CHECK(!"layout");
    }
  }
}

/* --- O9: rendering --- */

/* The tree holding `text` at its root. */
static void rt4_stored(rt4_db_t *db, const char *text) {
  rt4_db_open(db);
  rt4_expect_status(rt4_write_text(db, false, 'p', "/", text), 200, db, text);
}

static void rt4_expect_render(const char *text, femu_rtdb_json_style_t style, const char *want) {
  femu_arena_t arena;
  femu_rtdb_json_read_t read;
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_rtdb_json_read((const uint8_t *)text, strlen(text), NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
  char *got = rt4_text(read.json, style);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-4 render: %s\n  want: %s\n  got:  %s\n", text, want, got);
    CHECK(!"render");
  }
  free(got);
  femu_arena_destroy(&arena);
}

/* The plain (or export) answer of the root of `db`, compact or pretty. */
static void rt4_expect_answer(rt4_db_t *db, femu_rtdb_format_t format, femu_rtdb_json_style_t style, const char *want) {
  femu_arena_t arena;
  femu_rtdb_path_t root;
  const femu_rtdb_json_t *json = NULL;
  femu_rtdb_path_root(&root);
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_rtdb_json_output(&db->tree, &root, format, &arena, &json) == FEMU_RTDB_OK);
  char *got = rt4_text(json, style);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-4 answer:\n  want: %s\n  got:  %s\n", want, got);
    CHECK(!"answer");
  }
  free(got);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_rtdb_4_render(void) {
  rt4_db_t db;
  /* compact_output_orders_keys_like_the_server */
  rt4_stored(&db, "{\"z\":1,\"-1\":2,\"01\":3,\"1\":4,\"a\":5,\".priority\":\"p\"}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_EXPORT, FEMU_RTDB_JSON_COMPACT,
                    "{\"-1\":2,\"1\":4,\"01\":3,\".priority\":\"p\",\"a\":5,\"z\":1}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_PLAIN, FEMU_RTDB_JSON_COMPACT, "{\"-1\":2,\"1\":4,\"01\":3,\"a\":5,\"z\":1}");
  rt4_db_close(&db);
  /* numbers_and_strings_render_like_the_server */
  rt4_stored(&db, "{\"b\":1.5,\"c\":9007199254740993,\"e\":1e300,\"f\":12345678901234567890,"
                  "\"s\":\"\\u0000x\xf0\x9f\x98\x80\\\"/\"}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_PLAIN, FEMU_RTDB_JSON_COMPACT,
                    "{\"b\":1.5,\"c\":9007199254740993,\"e\":1.0E300,\"f\":1.2345678901234567E19,"
                    "\"s\":\"\\u0000x\xf0\x9f\x98\x80\\\"/\"}");
  rt4_db_close(&db);
  /* pretty_output_follows_the_server_layout */
  rt4_stored(&db, "{\"w\":3,\"x\":1,\"y\":{\"z\":\"t\"}}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_PLAIN, FEMU_RTDB_JSON_PRETTY,
                    "{\n  \"w\" : 3,\n  \"x\" : 1,\n  \"y\" : {\n    \"z\" : \"t\"\n  }\n}");
  rt4_db_close(&db);
  rt4_stored(&db, "{\"l\":[\"a\",{\"b\":1}]}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_PLAIN, FEMU_RTDB_JSON_PRETTY, "{\n  \"l\" : [ \"a\", {\n    \"b\" : 1\n  } ]\n}");
  rt4_db_close(&db);
  rt4_stored(&db, "[1,[2,3]]");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_PLAIN, FEMU_RTDB_JSON_PRETTY, "[ 1, [ 2, 3 ] ]");
  rt4_db_close(&db);
  rt4_expect_render("{}", FEMU_RTDB_JSON_PRETTY, "{ }");
  rt4_expect_render("[]", FEMU_RTDB_JSON_PRETTY, "[ ]");
  rt4_expect_render("null", FEMU_RTDB_JSON_PRETTY, "null");
  rt4_expect_render("{}", FEMU_RTDB_JSON_COMPACT, "{}");
  rt4_expect_render("[]", FEMU_RTDB_JSON_COMPACT, "[]");
  rt4_expect_render("[true,false,null,1,-1.5,\"s\"]", FEMU_RTDB_JSON_PRETTY, "[ true, false, null, 1, -1.5, \"s\" ]");
  rt4_expect_render("[true,false,null,1,-1.5,\"s\"]", FEMU_RTDB_JSON_COMPACT, "[true,false,null,1,-1.5,\"s\"]");
  rt4_expect_render("[[],{},[{}],{\"a\":[]}]", FEMU_RTDB_JSON_PRETTY, "[ [ ], { }, [ { } ], {\n  \"a\" : [ ]\n} ]");
  rt4_expect_render("{\"a\":{\"b\":{\"c\":{}}},\"d\":[{\"e\":{\"f\":1}}]}", FEMU_RTDB_JSON_PRETTY,
                    "{\n  \"a\" : {\n    \"b\" : {\n      \"c\" : { }\n    }\n  },\n  \"d\" : [ {\n    \"e\" : {\n"
                    "      \"f\" : 1\n    }\n  } ]\n}");
  /* The key order: integer keys in numeric order, then the rest in UTF-16 order; `.value` first. */
  rt4_expect_render("{\"b\":1,\"a\":2,\"10\":3,\"9\":4,\"-5\":5,\"\xf0\x9f\x98\x80\":6,\"\xee\x80\x80\":7,\"B\":8}",
                    FEMU_RTDB_JSON_COMPACT,
                    "{\"-5\":5,\"9\":4,\"10\":3,\"B\":8,\"a\":2,\"b\":1,\"\xf0\x9f\x98\x80\":6,\"\xee\x80\x80\":7}");
  rt4_expect_render("{\".priority\":1.0,\".value\":\"a\"}", FEMU_RTDB_JSON_COMPACT, "{\".value\":\"a\",\".priority\":1.0}");
  rt4_expect_render("{\".sv\":1,\".value\":\"a\",\".a\":2,\"0\":3}", FEMU_RTDB_JSON_COMPACT,
                    "{\".value\":\"a\",\"0\":3,\".a\":2,\".sv\":1}");
  rt4_expect_render("{\".priority\":1.0,\".value\":\"a\"}", FEMU_RTDB_JSON_PRETTY,
                    "{\n  \".value\" : \"a\",\n  \".priority\" : 1.0\n}");
  rt4_expect_render("{\".valu\":1,\".value\":2,\".values\":3,\"!\":4}", FEMU_RTDB_JSON_COMPACT,
                    "{\".value\":2,\"!\":4,\".valu\":1,\".values\":3}");
  /* Strings: the quote, the backslash and the control characters are escaped, nothing else. */
  rt4_expect_render("\"\\u0001\\u0008\\u0009\\u000a\\u000b\\u000c\\u000d\\u000e\\u001f \\u007f\\u0080\\\"\\\\/\"",
                    FEMU_RTDB_JSON_COMPACT, "\"\\u0001\\b\\t\\n\\u000b\\f\\r\\u000e\\u001f \x7f\xc2\x80\\\"\\\\/\"");
  rt4_expect_render("{\"k\\n\\u0010\":\"\\u0000\"}", FEMU_RTDB_JSON_PRETTY, "{\n  \"k\\n\\u0010\" : \"\\u0000\"\n}");
  rt4_expect_render("\"a\\u0000b\\u0000\"", FEMU_RTDB_JSON_COMPACT, "\"a\\u0000b\\u0000\"");
  rt4_expect_render("\"\\u0000\\u0000a\"", FEMU_RTDB_JSON_COMPACT, "\"\\u0000\\u0000a\"");
  /* Numbers. */
  rt4_expect_render("[0,-0,0.0,-0.0,1e7,123456789,-9223372036854775808,1e-7]", FEMU_RTDB_JSON_COMPACT,
                    "[0,0,0.0,-0.0,1.0E7,123456789,-9223372036854775808,1.0E-7]");
  /* Ordered members: the order given at each level, values in the server's order. */
  {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    femu_rtdb_text_t text = {NULL, 0U, 0U};
    const char *value = "{\"b\":1,\"a\":[2]}";
    CHECK(femu_arena_init(&arena, 4096U));
    CHECK(femu_rtdb_json_read((const uint8_t *)value, strlen(value), NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    femu_rtdb_json_ordered_t leaf = {read.json, NULL, 0U};
    femu_rtdb_json_ordered_t empty = {NULL, NULL, 0U};
    femu_rtdb_json_ordered_member_t inner_members[] = {{(const uint8_t *)"z", 1U, &leaf}, {(const uint8_t *)"b", 1U, &empty}};
    femu_rtdb_json_ordered_t inner = {NULL, inner_members, 2U};
    femu_rtdb_json_ordered_member_t members[] = {
      {(const uint8_t *)"y", 1U, &inner}, {(const uint8_t *)"10", 2U, &leaf}, {(const uint8_t *)"a\n", 2U, &empty}};
    femu_rtdb_json_ordered_t ordered = {NULL, members, 3U};
    CHECK(femu_rtdb_json_render_ordered(&ordered, FEMU_RTDB_JSON_COMPACT, &text));
    const char *compact = "{\"y\":{\"z\":{\"a\":[2],\"b\":1},\"b\":{}},\"10\":{\"a\":[2],\"b\":1},\"a\\n\":{}}";
    CHECK(text.len == strlen(compact) && memcmp(text.bytes, compact, text.len) == 0);
    text.len = 0U;
    CHECK(femu_rtdb_json_render_ordered(&ordered, FEMU_RTDB_JSON_PRETTY, &text));
    const char *pretty = "{\n  \"y\" : {\n    \"z\" : {\n      \"a\" : [ 2 ],\n      \"b\" : 1\n    },\n    \"b\" : { }\n  },\n"
                         "  \"10\" : {\n    \"a\" : [ 2 ],\n    \"b\" : 1\n  },\n  \"a\\n\" : { }\n}";
    CHECK(text.len == strlen(pretty) && memcmp(text.bytes, pretty, text.len) == 0);
    text.len = 0U;
    CHECK(femu_rtdb_json_render_ordered(&leaf, FEMU_RTDB_JSON_COMPACT, &text));
    CHECK(text.len == 15U && memcmp(text.bytes, "{\"a\":[2],\"b\":1}", 15U) == 0);
    text.len = 0U;
    CHECK(femu_rtdb_json_render_ordered(&empty, FEMU_RTDB_JSON_PRETTY, &text));
    CHECK(text.len == 3U && memcmp(text.bytes, "{ }", 3U) == 0);
    /* Rendering appends. */
    CHECK(femu_rtdb_json_render(read.json, FEMU_RTDB_JSON_COMPACT, &text));
    CHECK(text.len == 18U && memcmp(text.bytes, "{ }{\"a\":[2],\"b\":1}", 18U) == 0);
    femu_rtdb_text_free(&text);
    CHECK(text.bytes == NULL && text.len == 0U && text.cap == 0U);
    /* Ordered members nested deeper than a value may nest are refused, not walked. */
    enum { RT4_DEEP = FEMU_RTDB_JSON_MAX_NESTING + 3U };
    static femu_rtdb_json_ordered_t levels[RT4_DEEP];
    static femu_rtdb_json_ordered_member_t links[RT4_DEEP];
    for (size_t i = 0U; i < RT4_DEEP; i++) {
      links[i].key = (const uint8_t *)"k";
      links[i].key_len = 1U;
      links[i].value = i + 1U < RT4_DEEP ? &levels[i + 1U] : &empty;
      levels[i].value = NULL;
      levels[i].members = &links[i];
      levels[i].count = 1U;
    }
    CHECK(!femu_rtdb_json_render_ordered(&levels[0], FEMU_RTDB_JSON_COMPACT, &text));
    femu_rtdb_text_free(&text);
    /* 512 levels of members above a value are written (the value is at level 512). */
    CHECK(femu_rtdb_json_render_ordered(&levels[3], FEMU_RTDB_JSON_COMPACT, &text));
    femu_rtdb_text_free(&text);
    CHECK(!femu_rtdb_json_render_ordered(&levels[2], FEMU_RTDB_JSON_COMPACT, &text));
    femu_rtdb_text_free(&text);
    femu_arena_destroy(&arena);
  }
  /* The text buffer grows by what is appended. */
  {
    femu_rtdb_text_t text = {NULL, 0U, 0U};
    static uint8_t block[1000];
    memset(block, 'x', sizeof(block));
    CHECK(femu_rtdb_text_append(&text, block, 0U) && text.len == 0U);
    CHECK(femu_rtdb_text_append(&text, block, 1U) && text.len == 1U && text.cap >= 1U);
    CHECK(femu_rtdb_text_append(&text, block, 127U) && text.len == 128U && text.cap == 128U);
    CHECK(femu_rtdb_text_append(&text, block, 1U) && text.len == 129U && text.cap == 256U);
    CHECK(femu_rtdb_text_append(&text, block, 1000U) && text.len == 1129U && text.cap == 2048U);
    for (size_t i = 0U; i < text.len; i++) CHECK(text.bytes[i] == 'x');
    femu_rtdb_text_free(&text);
  }
  /* A wide object with many keys of every kind comes out in the key order. */
  {
    femu_rtdb_json_script_out_t body = {NULL, 0U, 0U, false};
    femu_rtdb_json_script_out_t want = {NULL, 0U, 0U, false};
    char member[64];
    femu_rtdb_json_script_puts(&body, "{");
    femu_rtdb_json_script_puts(&want, "{");
    for (int i = 2999; i >= 0; i--) {
      (void)snprintf(member, sizeof(member), "%s\"%d\":%d,\"k%04d\":%d", i == 2999 ? "" : ",", i, i, i, i);
      femu_rtdb_json_script_puts(&body, member);
    }
    for (int i = 0; i < 3000; i++) {
      (void)snprintf(member, sizeof(member), "%s\"%d\":%d", i == 0 ? "" : ",", i, i);
      femu_rtdb_json_script_puts(&want, member);
    }
    for (int i = 0; i < 3000; i++) {
      (void)snprintf(member, sizeof(member), ",\"k%04d\":%d", i, i);
      femu_rtdb_json_script_puts(&want, member);
    }
    femu_rtdb_json_script_puts(&body, "}");
    femu_rtdb_json_script_puts(&want, "}");
    rt4_expect_render(body.text, FEMU_RTDB_JSON_COMPACT, want.text);
    free(want.text);
    free(body.text);
  }
  /* `:` (the byte after `9`) is not a digit of an index: read as one it would be 10, below twice the six children. */
  rt4_stored(&db, "{\"0\":0,\"1\":1,\"2\":2,\"3\":3,\"4\":4,\":\":5}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_PLAIN, FEMU_RTDB_JSON_COMPACT,
                    "{\"0\":0,\"1\":1,\"2\":2,\"3\":3,\"4\":4,\":\":5}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_EXPORT, FEMU_RTDB_JSON_COMPACT,
                    "{\"0\":0,\"1\":1,\"2\":2,\"3\":3,\"4\":4,\":\":5}");
  rt4_db_close(&db);
  rt4_stored(&db, "{\"0\":0,\"1\":1,\"2\":2,\"3\":3,\"4\":4,\"1:\":5}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_PLAIN, FEMU_RTDB_JSON_COMPACT,
                    "{\"0\":0,\"1\":1,\"2\":2,\"3\":3,\"4\":4,\"1:\":5}");
  rt4_expect_answer(&db, FEMU_RTDB_FORMAT_EXPORT, FEMU_RTDB_JSON_COMPACT,
                    "{\"0\":0,\"1\":1,\"2\":2,\"3\":3,\"4\":4,\"1:\":5}");
  rt4_db_close(&db);
}

/* --- O10: the answers read from the tree --- */

static void rt4_expect_at(rt4_db_t *db, char kind, const char *path_text, const char *want) {
  femu_arena_t arena;
  femu_rtdb_path_t path;
  const femu_rtdb_json_t *json = NULL;
  femu_rtdb_err_t err = FEMU_RTDB_ERR_OOM;
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_rtdb_path_parse((const uint8_t *)path_text, strlen(path_text), femu_rtdb_tree_limits(&db->tree), &path) ==
        FEMU_RTDB_OK);
  switch (kind) {
    case 'p': err = femu_rtdb_json_output(&db->tree, &path, FEMU_RTDB_FORMAT_PLAIN, &arena, &json); break;
    case 'e': err = femu_rtdb_json_output(&db->tree, &path, FEMU_RTDB_FORMAT_EXPORT, &arena, &json); break;
    case 'w': err = femu_rtdb_json_wire(&db->tree, &path, &arena, &json); break;
    case 'P': err = femu_rtdb_json_priority_at(&db->tree, &path, &arena, &json); break;
    case 'W': err = femu_rtdb_json_written_priority_at(&db->tree, &path, &arena, &json); break;
    default: err = femu_rtdb_json_value_at(&db->tree, &path, &arena, &json); break;
  }
  CHECK(err == FEMU_RTDB_OK);
  char *got = rt4_text(json, FEMU_RTDB_JSON_COMPACT);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-4 tree answer %c %s:\n  want: %s\n  got:  %s\n", kind, path_text, want, got);
    CHECK(!"tree answer");
  }
  free(got);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_rtdb_4_tree_answers(void) {
  rt4_db_t db;
  /* integer_keyed_children_render_as_arrays_when_dense_enough, a_sparse_index_key_stays_an_object */
  static const char *const plain[][2] = {
    {"[\"a\",\"b\",null,\"d\"]", "[\"a\",\"b\",null,\"d\"]"},
    {"{\"0\":\"a\",\"3\":\"d\"}", "[\"a\",null,null,\"d\"]"},
    {"{\"0\":\"a\",\"4\":\"d\"}", "{\"0\":\"a\",\"4\":\"d\"}"},
    {"{\"01\":\"a\",\"1\":\"d\"}", "{\"1\":\"d\",\"01\":\"a\"}"},
    {"{\"2\":{\"h\":5},\"10\":{\"h\":5}}", "{\"2\":{\"h\":5},\"10\":{\"h\":5}}"},
    {"{\"2\":\"x\"}", "{\"2\":\"x\"}"},
    {"{\"1\":\"x\"}", "[null,\"x\"]"},
    {"{\"0\":\"x\"}", "[\"x\"]"},
    {"{\"0\":\"x\",\"2\":\"y\"}", "[\"x\",null,\"y\"]"},
    /* usize_max_child_key_renders_as_an_object */
    {"{\"18446744073709551615\":\"child\"}", "{\"18446744073709551615\":\"child\"}"},
    {"{\"18446744073709551616\":\"child\"}", "{\"18446744073709551616\":\"child\"}"},
    {"{\"99999999999999999999999999\":\"child\"}", "{\"99999999999999999999999999\":\"child\"}"},
    {"null", "null"},
    {"7", "7"},
  };
  for (size_t i = 0U; i < RT4_COUNT(plain); i++) {
    rt4_stored(&db, plain[i][0]);
    rt4_expect_at(&db, 'p', "/", plain[i][1]);
    rt4_db_close(&db);
  }
  /* In the export a list is an array as well, unless it carries its own priority. */
  rt4_stored(&db, "{\"l\":{\"0\":{\".value\":\"a\",\".priority\":1},\"1\":\"b\"}}");
  rt4_expect_at(&db, 'e', "/", "{\"l\":[{\".value\":\"a\",\".priority\":1.0},\"b\"]}");
  rt4_expect_at(&db, 'p', "/", "{\"l\":[\"a\",\"b\"]}");
  rt4_expect_at(&db, 'w', "/", "{\"l\":{\"0\":{\".value\":\"a\",\".priority\":1.0},\"1\":\"b\"}}");
  rt4_expect_at(&db, 'e', "/l", "[{\".value\":\"a\",\".priority\":1.0},\"b\"]");
  rt4_expect_at(&db, 'e', "/l/0", "{\".value\":\"a\",\".priority\":1.0}");
  rt4_expect_at(&db, 'e', "/l/1", "\"b\"");
  rt4_expect_at(&db, 'e', "/l/2", "null");
  rt4_expect_at(&db, 'w', "/l/2", "null");
  rt4_expect_at(&db, 'v', "/l", "{\"0\":{\".value\":\"a\",\".priority\":1.0},\"1\":\"b\"}");
  rt4_db_close(&db);
  /* an_array_with_its_own_priority_stays_an_object_in_the_export */
  rt4_stored(&db, "{\"l\":{\"0\":\"a\",\".priority\":2}}");
  rt4_expect_at(&db, 'e', "/", "{\"l\":{\"0\":\"a\",\".priority\":2.0}}");
  rt4_expect_at(&db, 'p', "/", "{\"l\":[\"a\"]}");
  rt4_expect_at(&db, 'w', "/", "{\"l\":{\"0\":\"a\",\".priority\":2.0}}");
  rt4_db_close(&db);
  /* Lists nested in lists and in objects, sparse and dense, in the export. */
  rt4_stored(&db, "{\"a\":[[1,2],{\"0\":3,\"5\":4}],\"b\":{\"1\":{\"1\":[5]}},\"c\":{\"0\":0,\"1\":1,\"3\":3,\"x\":9}}");
  rt4_expect_at(&db, 'e', "/", "{\"a\":[[1,2],{\"0\":3,\"5\":4}],\"b\":[null,[null,[5]]],\"c\":{\"0\":0,\"1\":1,\"3\":3,\"x\":9}}");
  rt4_expect_at(&db, 'p', "/", "{\"a\":[[1,2],{\"0\":3,\"5\":4}],\"b\":[null,[null,[5]]],\"c\":{\"0\":0,\"1\":1,\"3\":3,\"x\":9}}");
  rt4_expect_at(&db, 'w', "/", "{\"a\":{\"0\":{\"0\":1,\"1\":2},\"1\":{\"0\":3,\"5\":4}},\"b\":{\"1\":{\"1\":{\"0\":5}}},"
                               "\"c\":{\"0\":0,\"1\":1,\"3\":3,\"x\":9}}");
  rt4_db_close(&db);
  /* The array rule at its edge: the largest index is below twice the number of children. */
  rt4_stored(&db, "{\"a\":{\"0\":0,\"1\":1,\"5\":5},\"b\":{\"0\":0,\"1\":1,\"6\":6},\"c\":{\"3\":3,\"2\":2},\"d\":{\"4\":4,\"2\":2},"
                  "\"e\":{\"-0\":1},\"f\":{\"00\":1},\"g\":{\"1\":1,\"1a\":2},\"h\":{\"10\":1,\"9\":2,\"8\":3,\"7\":4,\"6\":5,\"5\":6}}");
  rt4_expect_at(&db, 'e', "/a", "[0,1,null,null,null,5]");
  rt4_expect_at(&db, 'e', "/b", "{\"0\":0,\"1\":1,\"6\":6}");
  rt4_expect_at(&db, 'e', "/c", "[null,null,2,3]");
  rt4_expect_at(&db, 'e', "/d", "{\"2\":2,\"4\":4}");
  rt4_expect_at(&db, 'e', "/e", "{\"-0\":1}");
  rt4_expect_at(&db, 'e', "/f", "{\"00\":1}");
  rt4_expect_at(&db, 'e', "/g", "{\"1\":1,\"1a\":2}");
  rt4_expect_at(&db, 'e', "/h", "[null,null,null,null,null,6,5,4,3,2,1]");
  rt4_expect_at(&db, 'p', "/h", "[null,null,null,null,null,6,5,4,3,2,1]");
  rt4_db_close(&db);
  /* Priorities. A `.priority` member is stored as a double; one written to `<location>/.priority` keeps its type,
     and the priority of a leaf reads as a double all the same. */
  rt4_stored(&db, "{\"leaf\":\"v\",\"node\":{\"c\":1},\"text\":{\".value\":2,\".priority\":\"p\"},\"dbl\":{\".value\":3,\".priority\":1.5},"
                  "\"plain\":true}");
  rt4_expect_status(rt4_write_text(&db, false, 'p', "/leaf/.priority", "5"), 200, &db, "leaf priority");
  rt4_expect_status(rt4_write_text(&db, false, 'p', "/node/.priority", "6"), 200, &db, "node priority");
  rt4_expect_at(&db, 'e', "/", "{\"dbl\":{\".value\":3,\".priority\":1.5},\"leaf\":{\".value\":\"v\",\".priority\":5.0},"
                               "\"node\":{\".priority\":6,\"c\":1},\"plain\":true,\"text\":{\".value\":2,\".priority\":\"p\"}}");
  rt4_expect_at(&db, 'w', "/", "{\"dbl\":{\".value\":3,\".priority\":1.5},\"leaf\":{\".value\":\"v\",\".priority\":5.0},"
                               "\"node\":{\".priority\":6,\"c\":1},\"plain\":true,\"text\":{\".value\":2,\".priority\":\"p\"}}");
  rt4_expect_at(&db, 'p', "/", "{\"dbl\":3,\"leaf\":\"v\",\"node\":{\"c\":1},\"plain\":true,\"text\":2}");
  rt4_expect_at(&db, 'e', "/leaf", "{\".value\":\"v\",\".priority\":5.0}");
  rt4_expect_at(&db, 'w', "/leaf", "{\".value\":\"v\",\".priority\":5.0}");
  rt4_expect_at(&db, 'e', "/node", "{\".priority\":6,\"c\":1}");
  rt4_expect_at(&db, 'P', "/leaf/.priority", "5.0");
  rt4_expect_at(&db, 'W', "/leaf/.priority", "5");
  rt4_expect_at(&db, 'v', "/leaf/.priority", "5");
  rt4_expect_at(&db, 'P', "/node/.priority", "6");
  rt4_expect_at(&db, 'W', "/node/.priority", "6");
  rt4_expect_at(&db, 'P', "/text/.priority", "\"p\"");
  rt4_expect_at(&db, 'W', "/text/.priority", "\"p\"");
  rt4_expect_at(&db, 'P', "/dbl/.priority", "1.5");
  rt4_expect_at(&db, 'W', "/dbl/.priority", "1.5");
  rt4_expect_at(&db, 'P', "/plain/.priority", "null");
  rt4_expect_at(&db, 'W', "/plain/.priority", "null");
  rt4_expect_at(&db, 'P', "/absent/.priority", "null");
  rt4_expect_at(&db, 'W', "/absent/.priority", "null");
  rt4_expect_at(&db, 'v', "/absent/.priority", "null");
  rt4_expect_at(&db, 'P', "/.priority", "null");
  rt4_expect_at(&db, 'v', "/node", "{\".priority\":6,\"c\":1}");
  rt4_expect_at(&db, 'v', "/plain", "true");
  rt4_expect_at(&db, 'v', "/absent", "null");
  rt4_expect_status(rt4_write_text(&db, false, 'p', "/.priority", "\"root\""), 200, &db, "root priority");
  rt4_expect_at(&db, 'P', "/.priority", "\"root\"");
  rt4_expect_at(&db, 'W', "/.priority", "\"root\"");
  rt4_db_close(&db);
  /* A list whose items carry priorities, and a prioritized leaf holding an index key's worth of data. */
  rt4_stored(&db, "{\"0\":{\".value\":0,\".priority\":0},\"1\":{\"0\":true,\".priority\":\"p\"},\"2\":{\"0\":{\".value\":\"x\",\".priority\":9}}}");
  rt4_expect_at(&db, 'e', "/", "[{\".value\":0,\".priority\":0.0},{\"0\":true,\".priority\":\"p\"},[{\".value\":\"x\",\".priority\":9.0}]]");
  rt4_expect_at(&db, 'p', "/", "[0,[true],[\"x\"]]");
  rt4_db_close(&db);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O11: bodies that are not UTF-8 --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_body_decode(void) {
  static const struct {
    const char *bytes; /* hex */
    const char *text;  /* hex; NULL: the bytes themselves (UTF-8) */
    size_t first;      /* the malformed length at the start */
  } cases[] = {
    {"", NULL, 0U},
    {"61", NULL, 0U},
    {"7f", NULL, 0U},
    {"c2a0", NULL, 0U},
    {"dfbf", NULL, 0U},
    {"e0a080", NULL, 0U},
    {"ed9fbf", NULL, 0U},
    {"ee8080", NULL, 0U},
    {"efbfbf", NULL, 0U},
    {"f0908080", NULL, 0U},
    {"f48fbfbf", NULL, 0U},
    {"61c3a9e282acf09f988062", NULL, 0U},
    /* A byte that starts nothing. */
    {"ff", "efbfbd", 1U},
    {"fe", "efbfbd", 1U},
    {"80", "efbfbd", 1U},
    {"bf", "efbfbd", 1U},
    {"8080", "efbfbdefbfbd", 1U},
    {"c0", "efbfbd", 1U},
    {"c1", "efbfbd", 1U},
    {"c080", "efbfbdefbfbd", 1U},
    {"c1bf", "efbfbdefbfbd", 1U},
    {"f5", "efbfbd", 1U},
    {"f5808080", "efbfbdefbfbdefbfbdefbfbd", 1U},
    {"f8", "efbfbd", 1U},
    /* Two bytes. */
    {"c2", "efbfbd", 1U},
    {"c3", "efbfbd", 1U},
    {"df", "efbfbd", 1U},
    {"c328", "efbfbd28", 1U},
    {"c2c2a0", "efbfbdc2a0", 1U},
    {"c27f", "efbfbd7f", 1U},
    {"c2c0", "efbfbdefbfbd", 1U},
    /* Three bytes: the second byte has its own range for E0 and ED. */
    {"e2", "efbfbd", 1U},
    {"e282", "efbfbd", 2U},
    {"e28228", "efbfbd28", 2U},
    {"e228", "efbfbd28", 1U},
    {"e2c0", "efbfbdefbfbd", 1U},
    {"e27f", "efbfbd7f", 1U},
    {"e0", "efbfbd", 1U},
    {"e080", "efbfbdefbfbd", 1U},
    {"e09f80", "efbfbdefbfbdefbfbd", 1U},
    {"e0a0", "efbfbd", 2U},
    {"e0a041", "efbfbd41", 2U},
    {"e0bf", "efbfbd", 2U},
    {"e1", "efbfbd", 1U},
    {"e180", "efbfbd", 2U},
    {"e1bf41", "efbfbd41", 2U},
    {"e17f", "efbfbd7f", 1U},
    {"ec80", "efbfbd", 2U},
    {"ee80", "efbfbd", 2U},
    {"ef", "efbfbd", 1U},
    {"efbf", "efbfbd", 2U},
    {"efbf41", "efbfbd41", 2U},
    {"efc0", "efbfbdefbfbd", 1U},
    /* A surrogate code point in three bytes is one sequence for Java; its first two bytes are when the third is not a
       continuation byte. */
    {"ed", "efbfbd", 1U},
    {"ed80", "efbfbd", 2U},
    {"ed9f", "efbfbd", 2U},
    {"ed9f41", "efbfbd41", 2U},
    {"eda080", "efbfbd", 3U},
    {"edbfbf", "efbfbd", 3U},
    {"edb080", "efbfbd", 3U},
    {"eda0", "efbfbd", 2U},
    {"edbf", "efbfbd", 2U},
    {"eda041", "efbfbd41", 2U},
    {"eda0c0", "efbfbdefbfbd", 2U},
    {"eda0bd", "efbfbd", 3U},
    {"eda0bdedb880", "efbfbdefbfbd", 3U},
    {"ed41", "efbfbd41", 1U},
    {"edc0", "efbfbdefbfbd", 1U},
    {"ed7f", "efbfbd7f", 1U},
    {"eda080eda0", "efbfbdefbfbd", 3U},
    /* Four bytes: the second byte has its own range for F0 and F4. */
    {"f0", "efbfbd", 1U},
    {"f09f", "efbfbd", 2U},
    {"f09f98", "efbfbd", 3U},
    {"f09f9841", "efbfbd41", 3U},
    {"f09f41", "efbfbd41", 2U},
    {"f028", "efbfbd28", 1U},
    {"f08f8080", "efbfbdefbfbdefbfbdefbfbd", 1U},
    {"f090", "efbfbd", 2U},
    {"f0bf", "efbfbd", 2U},
    {"f09080", "efbfbd", 3U},
    {"f0908041", "efbfbd41", 3U},
    {"f09080c0", "efbfbdefbfbd", 3U},
    {"f1", "efbfbd", 1U},
    {"f180", "efbfbd", 2U},
    {"f1bf80", "efbfbd", 3U},
    {"f17f", "efbfbd7f", 1U},
    {"f1c0", "efbfbdefbfbd", 1U},
    {"f3bfbf", "efbfbd", 3U},
    {"f4", "efbfbd", 1U},
    {"f48f", "efbfbd", 2U},
    {"f48fbf", "efbfbd", 3U},
    {"f490", "efbfbdefbfbd", 1U},
    {"f4908080", "efbfbdefbfbdefbfbdefbfbd", 1U},
    {"f47f", "efbfbd7f", 1U},
    {"f480c0", "efbfbdefbfbd", 2U},
    /* In the middle of text. */
    {"61ff62", "61efbfbd62", 0U},
    {"22c322", "22efbfbd22", 0U},
    {"c3a9ffc3a9", "c3a9efbfbdc3a9", 0U},
    {"e282ace282", "e282acefbfbd", 0U},
    {"fffefd", "efbfbdefbfbdefbfbd", 1U},
  };
  for (size_t i = 0U; i < RT4_COUNT(cases); i++) {
    uint8_t bytes[32], want[64];
    femu_arena_t arena;
    const uint8_t *text = NULL;
    size_t text_len = 99U;
    bool utf8 = false;
    size_t n = rt4_unhex(cases[i].bytes, bytes, sizeof(bytes));
    size_t want_len = cases[i].text != NULL ? rt4_unhex(cases[i].text, want, sizeof(want)) : n;
    CHECK(femu_arena_init(&arena, 4096U));
    CHECK(femu_rtdb_body_decode(bytes, n, &arena, &text, &text_len, &utf8));
    bool same = text_len == want_len && memcmp(text, cases[i].text != NULL ? want : bytes, want_len) == 0;
    size_t first = femu_rtdb_body_malformed_len(bytes, n);
    if (!same || utf8 != (cases[i].text == NULL) || first != cases[i].first || (utf8 && text != bytes)) {
      char *got = rt4_hex(text, text_len);
      fprintf(stderr, "rtdb-4 decode %s: got %s utf8=%d first=%zu\n", cases[i].bytes, got, utf8, first);
      free(got);
      CHECK(!"decode");
    }
    CHECK(femu_utf8_validate(text, text_len));
    femu_arena_destroy(&arena);
  }
  /* The bytes after a short sequence at the end of the buffer are not read. */
  {
    static const uint8_t tail[] = {0xE2, 0x82, 0xAC, 0x80};
    CHECK(femu_rtdb_body_malformed_len(tail, 1U) == 1U && femu_rtdb_body_malformed_len(tail, 2U) == 2U);
    CHECK(femu_rtdb_body_malformed_len(tail, 3U) == 0U && femu_rtdb_body_malformed_len(tail, 0U) == 0U);
    static const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
    CHECK(femu_rtdb_body_malformed_len(surrogate, 1U) == 1U && femu_rtdb_body_malformed_len(surrogate, 2U) == 2U);
    CHECK(femu_rtdb_body_malformed_len(surrogate, 3U) == 3U);
    static const uint8_t four[] = {0xF0, 0x9F, 0x98, 0x80};
    CHECK(femu_rtdb_body_malformed_len(four, 1U) == 1U && femu_rtdb_body_malformed_len(four, 2U) == 2U);
    CHECK(femu_rtdb_body_malformed_len(four, 3U) == 3U && femu_rtdb_body_malformed_len(four, 4U) == 0U);
  }
  /* Every pair of bytes decodes to valid UTF-8 of one replacement for each malformed sequence. */
  for (unsigned a = 0U; a < 256U; a++) {
    for (unsigned b = 0U; b < 256U; b += 3U) {
      uint8_t bytes[3] = {(uint8_t)a, (uint8_t)b, 0x80U};
      femu_arena_t arena;
      const uint8_t *text = NULL;
      size_t text_len = 0U;
      bool utf8 = false;
      CHECK(femu_arena_init(&arena, 4096U));
      CHECK(femu_rtdb_body_decode(bytes, sizeof(bytes), &arena, &text, &text_len, &utf8));
      CHECK(femu_utf8_validate(text, text_len) && utf8 == femu_utf8_validate(bytes, sizeof(bytes)));
      femu_arena_destroy(&arena);
    }
  }
  /* A megabyte of malformed bytes: three bytes of text for each. */
  {
    size_t n = 1U << 20;
    uint8_t *bytes = (uint8_t *)malloc(n);
    femu_arena_t arena;
    const uint8_t *text = NULL;
    size_t text_len = 0U;
    bool utf8 = true;
    CHECK(bytes != NULL && femu_arena_init(&arena, 4096U));
    memset(bytes, 0xFF, n);
    CHECK(femu_rtdb_body_decode(bytes, n, &arena, &text, &text_len, &utf8));
    CHECK(!utf8 && text_len == 3U * n && text[0] == 0xEFU && text[3U * n - 1U] == 0xBDU);
    femu_arena_destroy(&arena);
    /* Memory that runs out is reported, not written past. */
    CHECK(femu_arena_init_bounded(&arena, 4096U, 65536U));
    CHECK(!femu_rtdb_body_decode(bytes, n, &arena, &text, &text_len, &utf8));
    femu_rtdb_body_t body;
    CHECK(femu_rtdb_body_read(bytes, n, FEMU_RTDB_BODY_PUT, false, &arena, &body) == FEMU_RTDB_BODY_OOM);
    femu_arena_destroy(&arena);
    free(bytes);
  }
}

/* --- O12: a write body as the REST surface reads it --- */

static void rt4_expect_body(char method, bool strict, const void *bytes, size_t len, const char *want) {
  char *hex = rt4_hex(bytes, len);
  char head[16];
  (void)snprintf(head, sizeof(head), "B\t%c\t%d\t", method, strict ? 1 : 0);
  char *line = rt4_concat(head, len == 0U ? "-" : hex, "");
  rt4_script_expect(line, want);
  free(line);
  free(hex);
}

static void rt4_expect_body_text(char method, bool strict, const char *text, const char *want) {
  rt4_expect_body(method, strict, text, strlen(text), want);
}

static FEMU_TEST_NOINLINE void test_rtdb_4_body_read(void) {
  static const char methods[] = {'p', 'o', 'a'};
  for (size_t m = 0U; m < RT4_COUNT(methods); m++) {
    for (int strict = 0; strict <= 1; strict++) {
      char method = methods[m];
      /* No body, and bodies every profile reads alike. */
      rt4_expect_body(method, strict != 0, "", 0U, "empty");
      rt4_expect_body_text(method, strict != 0, "1", "1\t-\t-\t-\t10");
      rt4_expect_body_text(method, strict != 0, " {\"b\":1,\n\"a\":{\"c\":2}} ", "{\"a\":{\"c\":2},\"b\":1}\t-\t62,61\t-\t10");
      rt4_expect_body_text(method, strict != 0, "[{\"a\":1}]", "[{\"a\":1}]\t-\t-\t-\t10");
      rt4_expect_body_text(method, strict != 0, "{bad", "ERR\t-\t-\t-\t10");
      rt4_expect_body_text(method, strict != 0, "{\"a\":\"\\x\"}", "ERR\t-\t-\t-\t10");
      /* The first key a write refuses: empty, or holding a forbidden character; `.priority`, `.value` and `.sv` are
         not keys. */
      rt4_expect_body_text(method, strict != 0, "{\"ok\":1,\n \"a.b\":2,\"c#\":3}", "{\"a.b\":2,\"c#\":3,\"ok\":1}\t-\t6f6b,612e62,6323\t2:2\t10");
      rt4_expect_body_text(method, strict != 0, "{\"a\":{\".priority\":1,\"\":3}}", "{\"a\":{\"\":3,\".priority\":1}}\t-\t61\t1:21\t10");
      rt4_expect_body_text(method, strict != 0, "{\"a\":{\".value\":2,\".priority\":1}}", "{\"a\":{\".value\":2,\".priority\":1}}\t-\t61\t-\t10");
      rt4_expect_body_text(method, strict != 0, "{\"a\":{\".sv\":\"timestamp\"},\"b/c\":1}", "{\"a\":{\".sv\":\"timestamp\"},\"b/c\":1}\t-\t61,622f63\t1:26\t10");
      rt4_expect_body_text(method, strict != 0, "{\".info\":1}", "{\".info\":1}\t-\t2e696e666f\t1:2\t10");
      rt4_expect_body_text(method, strict != 0, "{\"a\\u007f\":1}", "{\"a\x7f\":1}\t-\t617f\t1:2\t10");
      rt4_expect_body_text(method, strict != 0, "[[{\"$a\":1}]]", "[[{\"$a\":1}]]\t-\t-\t1:4\t10");
      /* A key holding a lone surrogate escape refuses the body in both profiles. */
      rt4_expect_body_text(method, strict != 0, "{\"\\ud83d\":1}", "ERR\t-\t-\t-\t10");
    }
    /* A value holding a lone surrogate escape: `?` in the emulator profile, refused in the strict one. */
    rt4_expect_body_text(methods[m], false, "{\"a\":\"x\\ud83d\"}", "{\"a\":\"x?\"}\t-\t61\t-\t11");
    rt4_expect_body_text(methods[m], true, "{\"a\":\"x\\ud83d\"}", "ERR\t-\t61\t-\t11");
    /* Bytes that are not UTF-8: U+FFFD in the emulator profile, refused before they are read in the strict one. */
    rt4_expect_body(methods[m], false, "{\"k\xff\":\"\xfe\xfe\"}", 11U, "{\"k\xef\xbf\xbd\":\"\xef\xbf\xbd\xef\xbf\xbd\"}\t-\t6befbfbd\t-\t00");
    rt4_expect_body(methods[m], true, "{\"k\xff\":\"\xfe\xfe\"}", 11U, "not-utf8");
    rt4_expect_body(methods[m], false, "\xff", 1U, "ERR\t-\t-\t-\t00");
    rt4_expect_body(methods[m], true, "\xff", 1U, "not-utf8");
    rt4_expect_body(methods[m], false, "1\xc3", 2U, "ERR\t-\t-\t-\t00");
  }
  /* A body that repeats a key or mixes `.value` or `.sv` with other members is read as the official emulator reads
     it in both profiles; a POST also gets the union of its members to measure. */
  for (int strict = 0; strict <= 1; strict++) {
    rt4_expect_body_text('p', strict != 0, "{\"a\":1,\"a\":null}", "{\"a\":1}\t-\t61,61\t-\t10");
    rt4_expect_body_text('o', strict != 0, "{\"a\":1,\"a\":null}", "{\"a\":1}\t{\"a\":null}\t61,61\t-\t10");
    rt4_expect_body_text('a', strict != 0, "{\"a\":1,\"a\":null}", "{\"a\":null}\t-\t61,61\t-\t10");
    rt4_expect_body_text('a', strict != 0, "{\"k\":{\"a\":1,\"a\":null}}", "{\"k\":{\"a\":1}}\t-\t6b\t-\t10");
    rt4_expect_body_text('o', strict != 0, "{\"a\":{\"bbb\":1},\"a\":0}", "{\"a\":0}\t{\"a\":{\"bbb\":1}}\t61,61\t-\t10");
    rt4_expect_body_text('p', strict != 0, "{\"x\":null,\".value\":1}", "{\".value\":1}\t-\t78,2e76616c7565\t-\t10");
    rt4_expect_body_text('o', strict != 0, "{\"x\":null,\".value\":1}", "{\".value\":1}\t{\".value\":1,\"x\":null}\t78,2e76616c7565\t-\t10");
    rt4_expect_body_text('p', strict != 0, "{\".value\":1,\"x\":null}", "ERR\t-\t2e76616c7565,78\t-\t10");
    rt4_expect_body_text('o', strict != 0, "{\".value\":1,\"x\":null}", "ERR\t{\".value\":1,\"x\":null}\t2e76616c7565,78\t-\t10");
    rt4_expect_body_text('a', strict != 0, "{\".value\":1,\"x\":null}", "{\".value\":1,\"x\":null}\t-\t2e76616c7565,78\t-\t10");
    rt4_expect_body_text('p', strict != 0, "{\"x\":1,\".sv\":\"timestamp\"}", "{\".sv\":\"timestamp\"}\t-\t78,2e7376\t-\t10");
    rt4_expect_body_text('p', strict != 0, "{\".sv\":\"bogus\",\".value\":7}", "ERR\t-\t2e7376,2e76616c7565\t-\t10");
    rt4_expect_body_text('a', strict != 0, "{\"k\":{\".sv\":\"bogus\",\".value\":7}}", "ERR\t-\t6b\t-\t10");
    rt4_expect_body_text('p', strict != 0, "{\".value\":null,\".value\":1}", "ERR\t-\t2e76616c7565,2e76616c7565\t-\t10");
    rt4_expect_body_text('p', strict != 0, "{\"w\":{\".value\":null},\"keep\":1,\"keep\":2}", "ERR\t-\t77,6b656570,6b656570\t-\t10");
    /* A repeated key whose first value holds a lone surrogate escape. */
    rt4_expect_body_text('p', strict != 0, "{\"a\":\"\\ud800\",\"a\":null}", strict != 0 ? "ERR\t-\t61,61\t-\t11" : "{\"a\":\"?\"}\t-\t61,61\t-\t11");
  }
  /* Both profiles refuse a lone null .value. */
  rt4_expect_body_text('p', false, "{\".value\":null}", "ERR\t-\t2e76616c7565\t-\t10");
  rt4_expect_body_text('p', true, "{\".value\":null}", "ERR\t-\t2e76616c7565\t-\t10");
  rt4_expect_body_text('o', false, "{\".value\":null}", "ERR\t{\".value\":null}\t2e76616c7565\t-\t10");
  rt4_expect_body_text('o', true, "{\".value\":null}", "ERR\t{\".value\":null}\t2e76616c7565\t-\t10");
  rt4_expect_body_text('p', false, "{\"w\":{\".value\":null},\"keep\":1}", "ERR\t-\t77,6b656570\t-\t10");
  rt4_expect_body_text('p', true, "{\"w\":{\".value\":null},\"keep\":1}", "ERR\t-\t77,6b656570\t-\t10");
  rt4_expect_body_text('a', false, "{\"w\":{\".value\":null},\"keep\":1}", "ERR\t-\t77,6b656570\t-\t10");
  rt4_expect_body_text('a', false, "{\".value\":null}", "{\".value\":null}\t-\t2e76616c7565\t-\t10");
  static const struct {
    char method;
    const char *body;
    int emulator;
    const char *emulator_export;
    int strict;
    const char *strict_export;
  } lone[] = {
    {'p', "{\".value\":null}", 400, "{\"old\":1}", 400, "{\"old\":1}"},
    {'o', "{\".value\":null}", 400, "{\"old\":1}", 400, "{\"old\":1}"},
    {'p', "{\"w\":{\".value\":null},\"keep\":1}", 400, "{\"old\":1}", 400, "{\"old\":1}"},
    {'p', "{\".priority\":3,\".value\":null}", 400, "{\"old\":1}", 400, "{\"old\":1}"},
    {'p', "{\".value\":null,\".value\":1}", 400, "{\"old\":1}", 400, "{\"old\":1}"},
    {'p', "{\"w\":{\".value\":null},\"keep\":1,\"keep\":2}", 400, "{\"old\":1}", 400, "{\"old\":1}"},
    {'p', "{\"x\":null,\".value\":null}", 400, "{\"old\":1}", 400, "{\"old\":1}"},
  };
  for (size_t i = 0U; i < RT4_COUNT(lone); i++) {
    for (int strict = 0; strict <= 1; strict++) {
      rt4_db_t db;
      rt4_stored(&db, "{\"old\":1}");
      int status = rt4_write_text(&db, strict != 0, lone[i].method, "/", lone[i].body);
      rt4_expect_status(status, strict != 0 ? lone[i].strict : lone[i].emulator, &db, lone[i].body);
      CHECK(status == 200 || strcmp(db.error, RT4_PARSE_TEXT) == 0);
      rt4_expect_get(&db, "/", FEMU_RTDB_FORMAT_EXPORT, strict != 0 ? lone[i].strict_export : lone[i].emulator_export,
                     lone[i].body);
      rt4_db_close(&db);
    }
  }
  /* the_recorded_member_order_rows_answer_as_production_in_both_profiles */
  static const struct {
    const char *body;
    int status;
    const char *stored;
  } recorded[] = {
    {"{\"a\":1,\"a\":2}", 200, "{\"a\":2}"},
    {"{\"a\":{\"b\":1},\"a\":{\"c\":2}}", 200, "{\"a\":{\"c\":2}}"},
    {"{\"a\":{\".priority\":1,\"b\":2},\"a\":0}", 200, "{\"a\":0}"},
    {"{\"x\":null,\".value\":1}", 200, "1"},
    {"{\".value\":1,\"x\":null}", 400, "null"},
    {"{\"x\":1,\".value\":2}", 400, "null"},
    {"{\".value\":2,\"x\":1}", 400, "null"},
    {"{\"x\":1,\".sv\":\"timestamp\"}", 200, "\"TS\""},
    {"{\".sv\":\"timestamp\",\"x\":1}", 400, "null"},
    {"{\".sv\":\"bogus\",\".value\":7}", 400, "null"},
    {"{\"c\":{\".priority\":null},\"d\":1}", 200, "{\"d\":1}"},
  };
  for (int strict = 0; strict <= 1; strict++) {
    rt4_db_t db;
    rt4_db_open(&db);
    for (size_t i = 0U; i < RT4_COUNT(recorded); i++) {
      char path[32];
      (void)snprintf(path, sizeof(path), "/mo/r%zu", i);
      int status = rt4_write_text(&db, strict != 0, 'p', path, recorded[i].body);
      rt4_expect_status(status, recorded[i].status, &db, recorded[i].body);
      CHECK(status == 200 || strcmp(db.error, RT4_PARSE_TEXT) == 0);
      rt4_expect_get(&db, path, FEMU_RTDB_FORMAT_EXPORT, recorded[i].stored, recorded[i].body);
    }
    /* The miniature's own refusals. */
    CHECK(rt4_write_text(&db, strict != 0, 'p', "/e", "") == 400 && strcmp(db.error, "No data supplied.") == 0);
    CHECK(rt4_write_text(&db, strict != 0, 'o', "/e/.priority", "1") == 400 && strcmp(db.error, "Invalid path") == 0);
    CHECK(rt4_write_text(&db, strict != 0, 'p', "/none/.priority", "1") == 400 &&
          strcmp(db.error, "could not set priority on non-existent node") == 0);
    CHECK(rt4_write_text(&db, strict != 0, 'a', "/e", "[1]") == 400 && strcmp(db.error, RT4_PATCH_TEXT) == 0);
    CHECK(rt4_write_text(&db, strict != 0, 'a', "/e", "{\"/\":1}") == 400 && strcmp(db.error, RT4_PATCH_TEXT) == 0);
    CHECK(rt4_write_text(&db, strict != 0, 'a', "/e", "{\".info/x\":1}") == 400 && strcmp(db.error, RT4_PATCH_TEXT) == 0);
    CHECK(rt4_write_text(&db, strict != 0, 'a', "/e", "{\"a/b\":1,\"c\":{\"d\":2}}") == 200);
    rt4_expect_get(&db, "/e", FEMU_RTDB_FORMAT_EXPORT, "{\"a\":{\"b\":1},\"c\":{\"d\":2}}", "patch");
    rt4_db_close(&db);
  }
}

/* --- O13: the length a push may have --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_push_fits(void) {
  /* extra_key_bytes */
  static const char *const extras[][2] = {
    {"null", "-"},
    {"1", "0"},
    {"\"s\"", "0"},
    {"false", "0"},
    {"{}", "-"},
    {"[]", "-"},
    {"{\"a\":null}", "-"},
    {"[null,{}]", "-"},
    {"{\".priority\":1}", "-"},
    {"{\".priority\":null,\"abc\":null}", "-"},
    {"{\".value\":1}", "0"},
    {"{\".value\":1,\"longlonglong\":2}", "0"},
    {"{\".sv\":\"timestamp\"}", "0"},
    {"{\".sv\":\"timestamp\",\".priority\":1}", "0"},
    {"{\"a\":1}", "1"},
    {"{\"abc\":1}", "3"},
    {"{\"abc\":1,\"d\":2}", "3"},
    {"{\"abc\":null,\"d\":2}", "1"},
    {"{\"a\":1,\".priority\":2}", "9"},
    {"{\"a\":1,\".priority\":null}", "9"},
    {"{\"abcdefghij\":1,\".priority\":2}", "10"},
    {"{\"abcdefghi\":1,\".priority\":2}", "9"},
    /* A key one byte shorter than `.priority`, before it and after it. */
    {"{\"-abcdefg\":1,\".priority\":2}", "9"},
    {"{\"abcdefgh\":1,\".priority\":2}", "9"},
    {"{\"a\":{\"bcd\":1}}", "4"},
    /* The two maxima are taken separately, even when they come from different children. */
    {"{\"long\":1,\"b\":{\"cde\":1}}", "7"},
    {"{\"a\":{\"b\":{\"c\":{\"d\":1}}}}", "4"},
    {"{\"a\":{\"b\":null},\"cc\":1}", "2"},
    {"{\"a\":{\".value\":1}}", "1"},
    {"{\"a\":{\".sv\":\"timestamp\"}}", "1"},
    {"[1]", "1"},
    {"[null,1]", "1"},
    {"[1,2,3,4,5,6,7,8,9]", "1"},
    {"[1,2,3,4,5,6,7,8,9,10]", "2"},
    {"[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,"
     "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]",
     "3"},
    {"[{\"abc\":1}]", "4"},
    {"[{\"abc\":1},{\"defgh\":null},{\"ij\":[5]}]", "4"},
    {"{\"k\":[[1]]}", "3"},
    {"[[],[{}],null]", "-"},
  };
  for (size_t i = 0U; i < RT4_COUNT(extras); i++) {
    char *hex = rt4_hex(extras[i][0], strlen(extras[i][0]));
    char *line = rt4_concat("X\t", hex, "");
    rt4_script_expect(line, extras[i][1]);
    free(line);
    free(hex);
  }
  rt4_script_expect("X\t7b", "ERR");
  /* the_recorded_push_length_rows_answer_as_production_in_both_profiles: a POST whose generated child has a path of
     `total` bytes (the parent key, a separator and the 20-byte push id). */
  static const struct {
    size_t total;
    const char *body;
    int status;
  } recorded[] = {
    {766U, "{\"x\":1}", 200},    {766U, "{\"x\":null}", 200}, {766U, "{\"a\":{\"b\":2},\"a\":0}", 400},
    {768U, "1", 200},            {768U, "null", 200},         {768U, "{}", 200},
    {768U, "{\"x\":null}", 400}, {768U, "{\"x\":1}", 400},    {769U, "1", 400},
    {769U, "null", 200},         {769U, "{}", 400},           {769U, "{\"x\":null}", 400},
    {769U, "{\"x\":1}", 400},    {767U, "{\"x\":1}", 400},    {767U, "1", 200},
    {765U, "{\"xy\":1}", 200},   {765U, "{\"xyz\":1}", 400},  {764U, "{\"x\":{\"y\":1}}", 200},
    {765U, "{\"x\":{\"y\":1}}", 400},
  };
  for (int strict = 0; strict <= 1; strict++) {
    for (size_t i = 0U; i < RT4_COUNT(recorded); i++) {
      rt4_db_t db;
      char *parent = rt4_repeat("/", "k", recorded[i].total - 21U, "");
      rt4_db_open(&db);
      int status = rt4_write_text(&db, strict != 0, 'o', parent, recorded[i].body);
      if (status != recorded[i].status) {
        fprintf(stderr, "rtdb-4 push %zu %s: %d\n", recorded[i].total, recorded[i].body, status);
        CHECK(!"push length");
      }
      CHECK(status == 200 || strcmp(db.error, RT4_PARSE_TEXT) == 0);
      rt4_db_close(&db);
      free(parent);
    }
    /* a_branch_replaced_by_a_server_value_still_counts_for_the_push_length_limit */
    static const char *const replacements[] = {"0", "{\".sv\":\"timestamp\"}", "{\".value\":0}"};
    for (size_t n = 7U; n <= 8U; n++) {
      for (size_t r = 0U; r < RT4_COUNT(replacements); r++) {
        rt4_db_t db;
        char *parent = rt4_repeat("/", "k", 737U, "");
        char *branch = rt4_repeat("{\"a\":{\"", "b", n, "\":1},\"a\":");
        char *body = rt4_concat(branch, replacements[r], "}");
        rt4_db_open(&db);
        CHECK(rt4_write_text(&db, strict != 0, 'o', parent, body) == (n == 7U ? 200 : 400));
        rt4_db_close(&db);
        free(body);
        free(branch);
        free(parent);
      }
    }
  }
  /* At the root and below several keys: the keys are summed without their separators for one measure, with them
     for the other. */
  {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    femu_rtdb_limits_t limits = femu_rtdb_limits_production();
    femu_rtdb_path_t root, deep;
    femu_rtdb_path_root(&root);
    CHECK(femu_arena_init(&arena, 4096U));
    CHECK(femu_rtdb_path_parse((const uint8_t *)"/aa/bb/cc", 9U, &limits, &deep) == FEMU_RTDB_OK);
    CHECK(femu_rtdb_json_read((const uint8_t *)"{\"xyz\":1}", 9U, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    /* Root: the child is 20 bytes, the member 3 more and a separator. */
    limits.max_path_bytes = 24U;
    CHECK(femu_rtdb_body_push_fits(read.json, &root, 20U, &limits));
    limits.max_path_bytes = 23U;
    CHECK(!femu_rtdb_body_push_fits(read.json, &root, 20U, &limits));
    /* Below `aa/bb/cc`: 8 + 1 + 20 bytes for the child, then `/xyz`. */
    limits.max_path_bytes = 33U;
    CHECK(femu_rtdb_body_push_fits(read.json, &deep, 20U, &limits));
    limits.max_path_bytes = 32U;
    CHECK(!femu_rtdb_body_push_fits(read.json, &deep, 20U, &limits));
    /* A null is measured by its keys alone, without separators: 6 + 20. */
    CHECK(femu_rtdb_json_read((const uint8_t *)"null", 4U, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    limits.max_path_bytes = 26U;
    CHECK(femu_rtdb_body_push_fits(read.json, &deep, 20U, &limits));
    limits.max_path_bytes = 25U;
    CHECK(!femu_rtdb_body_push_fits(read.json, &deep, 20U, &limits));
    /* At the root there is no separator to take away: the 20 bytes of the child alone. */
    limits.max_path_bytes = 20U;
    CHECK(femu_rtdb_body_push_fits(read.json, &root, 20U, &limits));
    limits.max_path_bytes = 19U;
    CHECK(!femu_rtdb_body_push_fits(read.json, &root, 20U, &limits));
    /* A leaf is measured by both: the keys without separators (26) and the path with them (29). */
    CHECK(femu_rtdb_json_read((const uint8_t *)"1", 1U, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    limits.max_path_bytes = 29U;
    CHECK(femu_rtdb_body_push_fits(read.json, &deep, 20U, &limits));
    limits.max_path_bytes = 28U;
    CHECK(!femu_rtdb_body_push_fits(read.json, &deep, 20U, &limits));
    /* An array's index digits count without a separator in the first measure: 20 + 2 + 1 at the root; the written
       path `<child>/10/a` is 25 bytes. */
    const char *array = "[0,1,2,3,4,5,6,7,8,9,{\"a\":1}]";
    CHECK(femu_rtdb_json_read((const uint8_t *)array, strlen(array), NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    limits.max_path_bytes = 25U;
    CHECK(femu_rtdb_body_push_fits(read.json, &root, 20U, &limits));
    limits.max_path_bytes = 24U;
    CHECK(!femu_rtdb_body_push_fits(read.json, &root, 20U, &limits));
    femu_arena_destroy(&arena);
  }
}

/* --- O14: limits: deep nesting, memory, sizes --- */

static FEMU_TEST_NOINLINE void test_rtdb_4_limits(void) {
  /* A hundred thousand levels are refused without descending into them. */
  static const char *const openers[] = {"[", "{\"a\":", "[{\"a\":", " [ "};
  static const char modes[] = {'p', 'k', 'f', 'u', 'o', 'n', 'x'};
  for (size_t i = 0U; i < RT4_COUNT(openers); i++) {
    char *text = rt4_repeat("", openers[i], 100000U, "");
    for (size_t m = 0U; m < RT4_COUNT(modes); m++) rt4_expect(modes[m], text, "ERR");
    rt4_expect_body_text('p', false, text, "ERR\t-\t-\t-\t10");
    free(text);
  }
  /* The deepest value read is rendered, pretty as well. */
  {
    femu_arena_t arena;
    femu_rtdb_json_read_t read;
    femu_rtdb_text_t out = {NULL, 0U, 0U};
    char *head = rt4_repeat("", "{\"a\":", 512U, "[]");
    char *text = rt4_repeat(head, "}", 512U, "");
    CHECK(femu_arena_init(&arena, 4096U));
    CHECK(femu_rtdb_json_read((const uint8_t *)text, strlen(text), NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
    CHECK(femu_rtdb_json_render(read.json, FEMU_RTDB_JSON_PRETTY, &out));
    /* 512 members at one more level of indentation each, the innermost closing brace at 511 levels. */
    CHECK(out.len > 512U * 512U && out.bytes[out.len - 1U] == '}' && out.bytes[out.len - 2U] == '\n');
    femu_rtdb_text_free(&out);
    /* A value built deeper than the reader builds is refused by the renderer rather than walked. */
    femu_rtdb_json_t outer;
    const femu_rtdb_json_t *inner = read.json;
    memset(&outer, 0, sizeof(outer));
    outer.kind = FEMU_RTDB_JSON_ARRAY;
    outer.items = &inner;
    outer.count = 1U;
    CHECK(!femu_rtdb_json_render(&outer, FEMU_RTDB_JSON_COMPACT, &out));
    femu_rtdb_text_free(&out);
    femu_rtdb_member_t member = {(const uint8_t *)"k", 1U, read.json};
    outer.kind = FEMU_RTDB_JSON_OBJECT;
    outer.items = NULL;
    outer.members = &member;
    CHECK(!femu_rtdb_json_render(&outer, FEMU_RTDB_JSON_PRETTY, &out));
    femu_rtdb_text_free(&out);
    femu_arena_destroy(&arena);
    free(text);
    free(head);
  }
  /* Memory that runs out is reported for every kind of value, and nothing is left behind. */
  {
    static const char *const units[] = {"1,", "\"abcdefghijklmnopqrstuvwxyz\",", "{\"k\":[null,true]},", "1.5e3,", "{\"a\":1,\"a\":{\"b\":2},\"a\":[3]},"};
    static const char members[] = {'p', 'u', 'o', 'k'};
    for (size_t i = 0U; i < RT4_COUNT(units); i++) {
      char *text = rt4_repeat("[", units[i], 20000U, "0]");
      for (size_t m = 0U; m < RT4_COUNT(members); m++) {
        femu_arena_t arena;
        femu_rtdb_json_read_opts_t opts;
        femu_rtdb_json_read_t read;
        CHECK(femu_rtdb_json_script_opts(members[m], &opts));
        for (size_t budget = 4096U; budget <= 4096U * 64U; budget *= 4U) {
          CHECK(femu_arena_init_bounded(&arena, 4096U, budget));
          CHECK(femu_rtdb_json_read((const uint8_t *)text, strlen(text), &opts, &arena, &read) == FEMU_RTDB_JSON_READ_OOM);
          CHECK(read.json == NULL && read.keys == NULL && read.key_count == 0U);
          femu_arena_destroy(&arena);
        }
        CHECK(femu_arena_init(&arena, 4096U));
        CHECK(femu_rtdb_json_read((const uint8_t *)text, strlen(text), &opts, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
        CHECK(read.json->kind == FEMU_RTDB_JSON_ARRAY && read.json->count == 20001U);
        femu_arena_destroy(&arena);
      }
      free(text);
    }
    /* One long string, one long key, and a body of nothing but keys. */
    char *string = rt4_repeat("\"", "s", 100000U, "\"");
    char *key = rt4_repeat("{\"", "k", 100000U, "\":1}");
    char *keys = rt4_repeat("{\"k\":0", ",\"k\":0", 20000U, "}");
    const char *bodies[] = {string, key, keys};
    for (size_t i = 0U; i < 3U; i++) {
      femu_arena_t arena;
      femu_rtdb_json_read_opts_t opts;
      femu_rtdb_json_read_t read;
      femu_rtdb_body_t body;
      CHECK(femu_rtdb_json_script_opts('k', &opts));
      CHECK(femu_arena_init_bounded(&arena, 4096U, 65536U));
      CHECK(femu_rtdb_json_read((const uint8_t *)bodies[i], strlen(bodies[i]), &opts, &arena, &read) == FEMU_RTDB_JSON_READ_OOM);
      femu_arena_destroy(&arena);
      CHECK(femu_arena_init_bounded(&arena, 4096U, 65536U));
      CHECK(femu_rtdb_body_read((const uint8_t *)bodies[i], strlen(bodies[i]), FEMU_RTDB_BODY_POST, false, &arena, &body) ==
            FEMU_RTDB_BODY_OOM);
      femu_arena_destroy(&arena);
    }
    free(keys);
    free(key);
    free(string);
  }
  /* The answers from the tree report memory that runs out. */
  {
    rt4_db_t db;
    femu_arena_t arena;
    femu_rtdb_path_t root, priority;
    const femu_rtdb_json_t *json = NULL;
    char *body = rt4_repeat("{\"a\":{\"0\":{\".value\":1,\".priority\":1}", ",\"k\":{\"0\":2}", 1U, "}}");
    femu_rtdb_path_root(&root);
    rt4_stored(&db, body);
    rt4_expect_status(rt4_write_text(&db, false, 'p', "/a/0/.priority", "\"a long priority, longer than the arena\""), 200, &db, "priority");
    CHECK(femu_rtdb_path_parse((const uint8_t *)"/a/0/.priority", 14U, femu_rtdb_tree_limits(&db.tree), &priority) == FEMU_RTDB_OK);
    size_t refused = 0U;
    for (size_t budget = 16U; budget <= 4096U; budget += 16U) {
      femu_rtdb_err_t errs[5];
      CHECK(femu_arena_init_bounded(&arena, 16U, budget));
      errs[0] = femu_rtdb_json_output(&db.tree, &root, FEMU_RTDB_FORMAT_EXPORT, &arena, &json);
      femu_arena_destroy(&arena);
      CHECK(femu_arena_init_bounded(&arena, 16U, budget));
      errs[1] = femu_rtdb_json_wire(&db.tree, &root, &arena, &json);
      femu_arena_destroy(&arena);
      CHECK(femu_arena_init_bounded(&arena, 16U, budget));
      errs[2] = femu_rtdb_json_priority_at(&db.tree, &priority, &arena, &json);
      femu_arena_destroy(&arena);
      CHECK(femu_arena_init_bounded(&arena, 16U, budget));
      errs[3] = femu_rtdb_json_written_priority_at(&db.tree, &priority, &arena, &json);
      femu_arena_destroy(&arena);
      CHECK(femu_arena_init_bounded(&arena, 16U, budget));
      errs[4] = femu_rtdb_json_value_at(&db.tree, &root, &arena, &json);
      femu_arena_destroy(&arena);
      for (size_t i = 0U; i < 5U; i++) {
        CHECK(errs[i] == FEMU_RTDB_OK || errs[i] == FEMU_RTDB_ERR_OOM);
        refused += errs[i] == FEMU_RTDB_ERR_OOM ? 1U : 0U;
      }
    }
    CHECK(refused > 20U);
    rt4_db_close(&db);
    free(body);
  }
  /* An object of many members, most of them repeated: the last of each key, in every reading. */
  {
    femu_rtdb_json_script_out_t body = {NULL, 0U, 0U, false};
    char member[48];
    femu_rtdb_json_script_puts(&body, "{");
    for (int round = 0; round < 3; round++) {
      for (int i = 0; i < 5000; i++) {
        (void)snprintf(member, sizeof(member), "%s\"k%d\":%d", round + i == 0 ? "" : ",", (i * 7919) % 5000, round);
        femu_rtdb_json_script_puts(&body, member);
      }
    }
    femu_rtdb_json_script_puts(&body, "}");
    static const char readings[] = {'p', 'o', 'u'};
    for (size_t m = 0U; m < RT4_COUNT(readings); m++) {
      femu_arena_t arena;
      femu_rtdb_json_read_t read;
      CHECK(femu_arena_init(&arena, 4096U));
      char *text = rt4_read_bytes(readings[m], body.text, body.len, &read, &arena);
      CHECK(read.json->count == 5000U);
      for (size_t i = 0U; i < 5000U; i++) {
        CHECK(read.json->members[i].value->number.i == 2);
        CHECK(i == 0U || femu_slice_cmp(femu_slice_from_bytes(read.json->members[i - 1U].key, read.json->members[i - 1U].key_len),
                                        femu_slice_from_bytes(read.json->members[i].key, read.json->members[i].key_len)) < 0);
      }
      free(text);
      femu_arena_destroy(&arena);
    }
    free(body.text);
  }
  /* A body in a heap block of exactly its length: the reader does not look past the end (seen by the sanitizer). */
  {
    static const char *const exact[][2] = {
      {"1.5", "1.5"},         {"1e5", "100000.0"}, {"-2.5E-3", "-0.0025"}, {"12", "12"},     {"\"abc\"", "\"abc\""},
      {"[1.5]", "[1.5]"},     {"\"abc", "ERR"},     {"\"ab\\", "ERR"},     {"\"\\u00", "ERR"}, {"\"\\ud83d\\u", "ERR"},
      {"tru", "ERR"},         {"-", "ERR"},        {"1.", "ERR"},          {"1e", "ERR"},    {"[1,", "ERR"},
      {"{\"a\"", "ERR"},      {"{\"a\":", "ERR"},  {"\"", "ERR"},          {"\\", "ERR"},
    };
    for (size_t i = 0U; i < RT4_COUNT(exact); i++) {
      size_t len = strlen(exact[i][0]);
      uint8_t *block = (uint8_t *)malloc(len);
      CHECK(block != NULL);
      memcpy(block, exact[i][0], len);
      rt4_expect_bytes('p', block, len, exact[i][1]);
      free(block);
    }
  }
  /* The members of an object in a heap block of exactly their size: a lookup that misses stops at the last one. */
  {
    static const femu_rtdb_json_t value = {FEMU_RTDB_JSON_BOOL, true, {false, 0, 0.0}, NULL, 0U, NULL, NULL, 0U};
    femu_rtdb_member_t *members = (femu_rtdb_member_t *)calloc(2U, sizeof(*members));
    femu_rtdb_json_t object;
    CHECK(members != NULL);
    memset(&object, 0, sizeof(object));
    members[0].key = (const uint8_t *)"a";
    members[0].key_len = 1U;
    members[0].value = &value;
    members[1].key = (const uint8_t *)"b";
    members[1].key_len = 1U;
    members[1].value = &value;
    object.kind = FEMU_RTDB_JSON_OBJECT;
    object.members = members;
    object.count = 2U;
    CHECK(femu_rtdb_json_member(&object, "b") == &value);
    CHECK(femu_rtdb_json_member(&object, "c") == NULL);
    CHECK(femu_rtdb_json_member(&value, "a") == NULL);
    free(members);
  }
  /* Many members of a few keys, the same key often twice in a row: the last of each wins in every mode that keeps
   * one. */
  {
    femu_rtdb_json_script_out_t body = {NULL, 0U, 0U, false};
    char want[160];
    long last[7] = {0, 0, 0, 0, 0, 0, 0};
    femu_rtdb_json_script_puts(&body, "{");
    for (long i = 0; i < 600; i++) {
      char member[48];
      long key = (i / 2 + i / 9) % 7;
      (void)snprintf(member, sizeof(member), "%s\"k%ld\":%ld", i == 0 ? "" : ",", key, i);
      femu_rtdb_json_script_puts(&body, member);
      last[key] = i;
    }
    femu_rtdb_json_script_puts(&body, "}");
    (void)snprintf(want, sizeof(want), "{\"k0\":%ld,\"k1\":%ld,\"k2\":%ld,\"k3\":%ld,\"k4\":%ld,\"k5\":%ld,\"k6\":%ld}",
                   last[0], last[1], last[2], last[3], last[4], last[5], last[6]);
    rt4_expect('p', body.text, want);
    rt4_expect('u', body.text, want);
    rt4_expect('o', body.text, want);
    free(body.text);
  }
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O15: member-order.official-4.11.2.tsv --- */

/* The member a letter of the recorded sequences stands for, at `index`. */
static void rt4_member(femu_rtdb_json_script_out_t *out, char kind, size_t index) {
  char text[48];
  switch (kind) {
    case 'N': (void)snprintf(text, sizeof(text), "\"n%zu\":null", index); break;
    case 'C': (void)snprintf(text, sizeof(text), "\"c%zu\":%zu", index, index + 1U); break;
    case 'V': (void)snprintf(text, sizeof(text), "\".value\":7"); break;
    case 'S': (void)snprintf(text, sizeof(text), "\".sv\":\"timestamp\""); break;
    case 'P': (void)snprintf(text, sizeof(text), "\".priority\":3"); break;
    case 'E': (void)snprintf(text, sizeof(text), "\"e%zu\":{}", index); break;
    case 'W': (void)snprintf(text, sizeof(text), "\".value\":null"); break;
    default: CHECK(!"member kind"); return;
  }
  femu_rtdb_json_script_puts(out, text);
}

static FEMU_TEST_NOINLINE void test_rtdb_4_tsv_member_order(void) {
  static char line[1 << 12];
  for (int strict = 0; strict <= 1; strict++) {
    FILE *fp = rt1_open_corpus("member-order.official-4.11.2.tsv");
    char *cols[3];
    rt4_db_t db;
    size_t checked = 0U, row = 0U;
    rt4_db_open(&db);
    CHECK(rt4_next_row(fp, line, sizeof(line), cols, 3U) && strcmp(cols[0], "members") == 0);
    for (; rt4_next_row(fp, line, sizeof(line), cols, 3U); row++) {
      femu_rtdb_json_script_out_t object = {NULL, 0U, 0U, false};
      femu_rtdb_json_script_puts(&object, "{");
      for (size_t i = 0U; cols[0][i] != '\0'; i++) {
        if (i > 0U) femu_rtdb_json_script_puts(&object, ",");
        rt4_member(&object, cols[0][i], i);
      }
      femu_rtdb_json_script_puts(&object, "}");
      CHECK(strcmp(cols[1], "200") == 0 || strcmp(cols[1], "400") == 0);
      bool accepted = strcmp(cols[1], "200") == 0;
      const char *stored = cols[2];
      for (int post = 0; post <= 1; post++) {
        for (int nested = 0; nested <= 1; nested++) {
          char path[64], at[96], label[256];
          (void)snprintf(path, sizeof(path), "/r%zu%s%d", row, post != 0 ? "POST" : "PUT", nested);
          (void)snprintf(at, sizeof(at), "%s%s", path, post != 0 ? "/" RT4_PUSH_ID : "");
          (void)snprintf(label, sizeof(label), "strict=%d %s %s nested=%d %.150s", strict, cols[0], post != 0 ? "POST" : "PUT",
                         nested, object.text);
          char *body = nested != 0 ? rt4_concat("{\"w\":", object.text, ",\"keep\":1}") : rt4_concat(object.text, "", "");
          int status = rt4_write_text(&db, strict != 0, post != 0 ? 'o' : 'p', path, body);
          free(body);
          checked++;
          if (!accepted) {
            rt4_expect_status(status, 400, &db, label);
            CHECK(strcmp(db.error, RT4_PARSE_TEXT) == 0);
            rt4_expect_get(&db, path, FEMU_RTDB_FORMAT_PLAIN, "null", label);
            continue;
          }
          rt4_expect_status(status, 200, &db, label);
          char *expected = nested == 0 ? rt4_concat(stored, "", "")
                                       : (strcmp(stored, "null") == 0 ? rt4_concat("{\"keep\":1}", "", "")
                                                                      : rt4_concat("{\"keep\":1,\"w\":", stored, "}"));
          rt4_expect_get(&db, at, FEMU_RTDB_FORMAT_PLAIN, expected, label);
          free(expected);
        }
      }
      free(object.text);
    }
    fclose(fp);
    rt4_db_close(&db);
    CHECK(row == 399U && checked == 399U * 4U);
  }
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O16: member-odd, member-sv, member-extra and member-extra2 --- */

/* The body of a `len` row: a branch of `n` key bytes in the recorded shape. */
static char *rt4_length_body(const char *shape, size_t n) {
  static const struct {
    const char *shape;
    const char *format; /* B stands for the branch, Z for a key of n + 4 bytes */
  } shapes[] = {
    {"dup-first", "{\"a\":B,\"a\":0}"},
    {"dup-last", "{\"a\":0,\"a\":B}"},
    {"plain", "{\"a\":B}"},
    {"dup-null", "{\"a\":B,\"a\":null}"},
    {"other-key", "{\"a\":B,\"z\":0}"},
    {"dup-sv", "{\"a\":B,\"a\":{\".sv\":\"timestamp\"}}"},
    {"dup-value", "{\"a\":B,\"a\":{\".value\":0}}"},
    {"arr-dup", "{\"a\":[B],\"a\":[0]}"},
    {"arr-plain", "{\"a\":[B]}"},
    {"obj-merge", "{\"a\":B,\"a\":{\"c\":1}}"},
    {"arr-longer", "{\"a\":[0],\"a\":[0,B]}"},
    {"arr-scalar", "{\"a\":[B],\"a\":0}"},
    {"sv-first", "{\"a\":{\".sv\":\"timestamp\"},\"a\":B}"},
    {"obj3", "{\"a\":{\"c\":1},\"a\":B,\"a\":0}"},
    {"obj3-nested", "{\"a\":{\"x\":{\"c\":1}},\"a\":{\"x\":B},\"a\":0}"},
    {"arr3-longer", "{\"a\":[0],\"a\":[0,B],\"a\":0}"},
    {"arr3-same", "{\"a\":[0],\"a\":[B],\"a\":0}"},
    {"arr3-first", "{\"a\":[B,0],\"a\":[0],\"a\":0}"},
    {"arr-then-obj", "{\"a\":[B],\"a\":{\"c\":1}}"},
    {"obj-then-arr", "{\"a\":B,\"a\":[0]}"},
    {"value-then-obj", "{\"a\":{\".value\":0},\"a\":B,\"a\":0}"},
    {"long-other", "{\"a\":B,\"a\":{\".value\":0},\"Z\":0}"},
  };
  char *branch = rt4_repeat("{\"", "b", n, "\":1}");
  char *other = rt4_repeat("", "z", n + 4U, "");
  for (size_t i = 0U; i < RT4_COUNT(shapes); i++) {
    if (strcmp(shapes[i].shape, shape) == 0) {
      char *body = rt4_concat(shapes[i].format, "", "");
      body = rt4_replace(body, "B", branch);
      body = rt4_replace(body, "Z", other);
      free(other);
      free(branch);
      return body;
    }
  }
  fprintf(stderr, "rtdb-4 length shape: %s\n", shape);
  CHECK(!"length shape");
  return NULL;
}

/* A `len <shape> n=<n>` row: a POST below a 737-byte key. */
static void rt4_length_row(bool strict, const char *row, const char *status) {
  char shape[32];
  size_t n = 0U;
  rt4_db_t db;
  CHECK(sscanf(row, "len %31s n=%zu", shape, &n) == 2);
  char *parent = rt4_repeat("/", "k", 737U, "");
  char *body = rt4_length_body(shape, n);
  rt4_db_open(&db);
  rt4_expect_status(rt4_write_text(&db, strict, 'o', parent, body), atoi(status), &db, row);
  rt4_db_close(&db);
  free(body);
  free(parent);
}

/* Whether `body` holds a lone surrogate escape (the recorded bodies hold no pairs). */
static bool rt4_has_surrogate_escape(const char *body) {
  for (const char *p = body; (p = strstr(p, "\\ud")) != NULL; p += 3) {
    if (p[3] >= '8' && (p[3] <= '9' || (p[3] >= 'a' && p[3] <= 'f'))) return true;
  }
  return false;
}

/* A body sent by PUT, POST and PATCH (below `k`), as member-odd and member-sv record it. */
static void rt4_three_methods(rt4_db_t *db, bool strict, const char *prefix, size_t row, const char *body,
                              const char *status, const char *exported, bool as_values) {
  static const char methods[] = {'p', 'o', 'a'};
  for (size_t m = 0U; m < RT4_COUNT(methods); m++) {
    char path[64], label[256];
    (void)snprintf(path, sizeof(path), "/%s%zu%c", prefix, row, methods[m]);
    (void)snprintf(label, sizeof(label), "strict=%d %c %.200s", strict ? 1 : 0, methods[m], body);
    char *sent = methods[m] == 'a' ? rt4_concat("{\"k\":", body, "}") : rt4_concat(body, "", "");
    int answered = rt4_write_text(db, strict, methods[m], path, sent);
    free(sent);
    if (strcmp(status, "200") != 0) {
      /* The recording holds the status only; a PATCH refusal carries the official emulator's PATCH text. */
      rt4_expect_status(answered, 400, db, label);
      CHECK(strcmp(db->error, methods[m] == 'a' ? RT4_PATCH_TEXT : RT4_PARSE_TEXT) == 0);
      rt4_expect_get(db, path, FEMU_RTDB_FORMAT_PLAIN, "null", label);
      continue;
    }
    rt4_expect_status(answered, 200, db, label);
    char *expected = methods[m] == 'o' ? rt4_concat("{\"ID\":", exported, "}")
                                       : (methods[m] == 'a' ? rt4_concat("{\"k\":", exported, "}") : rt4_concat(exported, "", ""));
    if (as_values) {
      rt4_expect_get_value(db, path, expected, label);
    } else {
      rt4_expect_get(db, path, FEMU_RTDB_FORMAT_EXPORT, expected, label);
    }
    free(expected);
  }
}

static FEMU_TEST_NOINLINE void test_rtdb_4_tsv_member_tables(void) {
  static char line[1 << 13];
  char *cols[3];
  for (int strict = 0; strict <= 1; strict++) {
    /* member-odd: repeated keys, odd metadata values, and the path-length limit over a replaced member. */
    FILE *fp = rt1_open_corpus("member-odd.official-4.11.2.tsv");
    rt4_db_t db;
    size_t bodies = 0U, lengths = 0U;
    rt4_db_open(&db);
    CHECK(rt4_next_row(fp, line, sizeof(line), cols, 3U) && strcmp(cols[0], "body") == 0);
    for (size_t row = 0U; rt4_next_row(fp, line, sizeof(line), cols, 3U); row++) {
      if (strncmp(cols[0], "len ", 4U) == 0) {
        rt4_length_row(strict != 0, cols[0], cols[1]);
        lengths++;
      } else {
        rt4_three_methods(&db, strict != 0, "q", row, cols[0], cols[1], cols[2], true);
        bodies++;
      }
    }
    fclose(fp);
    CHECK(bodies == 71U && lengths == 45U);
    /* member-sv: a `.sv` that is not a server value is refused before a later member replaces it. */
    fp = rt1_open_corpus("member-sv.official-4.11.2.tsv");
    bodies = 0U;
    CHECK(rt4_next_row(fp, line, sizeof(line), cols, 3U) && strcmp(cols[0], "body") == 0);
    for (size_t row = 0U; rt4_next_row(fp, line, sizeof(line), cols, 3U); row++) {
      rt4_three_methods(&db, strict != 0, "v", row, cols[0], cols[1], cols[2], false);
      bodies++;
    }
    fclose(fp);
    rt4_db_close(&db);
    CHECK(bodies == 25U);
    /* member-extra: a PATCH whose own members repeat, children that write nothing, the push length limit over
       replaced branches. member-extra2: lone surrogates read member by member, a method override, three-fold keys. */
    static const char *const tables[] = {"member-extra.official-4.11.2.tsv", "member-extra2.official-4.11.2.tsv"};
    static const size_t counts[] = {96U, 104U};
    for (size_t t = 0U; t < RT4_COUNT(tables); t++) {
      size_t rows = 0U;
      fp = rt1_open_corpus(tables[t]);
      CHECK(rt4_next_row(fp, line, sizeof(line), cols, 3U) && strcmp(cols[0], "case") == 0);
      for (; rt4_next_row(fp, line, sizeof(line), cols, 3U); rows++) {
        const char *body = strchr(cols[0], ' ');
        CHECK(body != NULL);
        body++;
        if (strncmp(cols[0], "len ", 4U) == 0) {
          rt4_length_row(strict != 0, cols[0], cols[1]);
          continue;
        }
        rt4_db_open(&db);
        if (strncmp(cols[0], "patch-root ", 11U) == 0) {
          CHECK(rt4_write_text(&db, strict != 0, 'p', "/r", "{\"a\":5,\"b\":6}") == 200);
          rt4_expect_status(rt4_write_text(&db, strict != 0, 'a', "/r", body), atoi(cols[1]), &db, cols[0]);
          rt4_expect_get_value(&db, "/r", cols[2], cols[0]);
        } else if (strncmp(cols[0], "put ", 4U) == 0) {
          int answered = rt4_write_text(&db, strict != 0, 'p', "/r", body);
          if (strict != 0 && rt4_has_surrogate_escape(body)) {
            /* The strict profile refuses a value holding a lone surrogate escape wherever the member stands. */
            rt4_expect_status(answered, 400, &db, cols[0]);
            CHECK(strcmp(db.error, RT4_PARSE_TEXT) == 0);
          } else {
            rt4_expect_status(answered, atoi(cols[1]), &db, cols[0]);
            if (answered == 200) rt4_expect_get_value(&db, "/r", cols[2], cols[0]);
          }
        } else if (strncmp(cols[0], "override ", 9U) == 0) {
          /* A POST handled as the method it names: the body is read as that method reads it. */
          const char *sent = strchr(body, ' ');
          CHECK(sent != NULL && (body[0] == 'p' || body[0] == 'P') && (body[1] == 'a' || body[1] == 'A' || body[1] == 'u' || body[1] == 'U'));
          char method = body[1] == 'a' || body[1] == 'A' ? 'a' : 'p';
          CHECK(rt4_write_text(&db, strict != 0, 'p', "/r", "{\"a\":5,\"b\":6}") == 200);
          rt4_expect_status(rt4_write_text(&db, strict != 0, method, "/r", sent + 1), atoi(cols[1]), &db, cols[0]);
          rt4_expect_get_value(&db, "/r", cols[2], cols[0]);
        } else {
          fprintf(stderr, "rtdb-4 extra: %s\n", cols[0]);
          CHECK(!"unknown case");
        }
        rt4_db_close(&db);
      }
      fclose(fp);
      CHECK(rows == counts[t]);
    }
  }
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O17: invalid-utf8.official-4.11.2.tsv --- */

typedef struct {
  int status;
  char *text; /* the export read of the path, or the text of the refusal */
} rt4_answer_t;

/* What a new database answers to `method` of `body` at `path`. */
static rt4_answer_t rt4_answer(bool strict, char method, const char *path, const uint8_t *body, size_t len) {
  rt4_db_t db;
  rt4_answer_t answer;
  rt4_db_open(&db);
  answer.status = rt4_write(&db, strict, method, path, body, len);
  char *stored = rt4_get(&db, path, FEMU_RTDB_FORMAT_EXPORT);
  if (answer.status == 200) {
    answer.text = stored;
  } else {
    /* A refused write stores nothing. */
    CHECK(strcmp(stored, "null") == 0);
    free(stored);
    answer.text = rt4_concat(db.error, "", "");
  }
  rt4_db_close(&db);
  return answer;
}

static FEMU_TEST_NOINLINE void test_rtdb_4_tsv_invalid_utf8(void) {
  /* Rows where the reference answers otherwise than the official emulator for a reason that holds for valid UTF-8
     too (invalid_utf8.rs KNOWN_DIFFERENCES): (shape, sequence or `*`, method, whether the status is the same). These
     rows are checked to answer exactly as the valid UTF-8 body of the same text does. */
  static const struct {
    const char *shape;
    const char *sequence;
    const char *method;
    bool same_status;
  } known[] = {{"keylen-root", "a765+ff", "PUT", false}, {"keylen-u", "a764+ff", "PATCH", false}, {"forbidden", "*", "POST", true}};
  static char line[1 << 15];
  static uint8_t body[1 << 13];
  FILE *fp = rt1_open_corpus("invalid-utf8.official-4.11.2.tsv");
  char *cols[7];
  size_t rows = 0U, matched = 0U, differing = 0U;
  bool seen[3] = {false, false, false};
  CHECK(rt4_next_row(fp, line, sizeof(line), cols, 7U) && strcmp(cols[0], "shape") == 0);
  for (; rt4_next_row(fp, line, sizeof(line), cols, 7U); rows++) {
    char method = strcmp(cols[2], "PUT") == 0 ? 'p' : (strcmp(cols[2], "POST") == 0 ? 'o' : 'a');
    CHECK(method != 'a' || strcmp(cols[2], "PATCH") == 0);
    CHECK(strcmp(cols[3], "/") == 0 || strcmp(cols[3], "/u") == 0);
    size_t len = rt4_unhex(cols[4], body, sizeof(body));
    int status = atoi(cols[5]);
    CHECK(!femu_utf8_validate(body, len));
    /* The emulator profile answers as the official emulator does. */
    rt4_answer_t got = rt4_answer(false, method, cols[3], body, len);
    /* Every body answers as the valid UTF-8 body of its decoded text does: the decoded keys and strings are
       measured and validated as any other. */
    femu_arena_t arena;
    const uint8_t *text = NULL;
    size_t text_len = 0U;
    bool utf8 = true;
    CHECK(femu_arena_init(&arena, 4096U));
    CHECK(femu_rtdb_body_decode(body, len, &arena, &text, &text_len, &utf8) && !utf8);
    rt4_answer_t valid = rt4_answer(false, method, cols[3], text, text_len);
    CHECK(got.status == valid.status && strcmp(got.text, valid.text) == 0);
    free(valid.text);
    femu_arena_destroy(&arena);
    int difference = -1;
    for (size_t k = 0U; k < RT4_COUNT(known); k++) {
      if (strcmp(known[k].shape, cols[0]) == 0 && (known[k].sequence[0] == '*' || strcmp(known[k].sequence, cols[1]) == 0) &&
          strcmp(known[k].method, cols[2]) == 0) {
        difference = (int)k;
        seen[k] = true;
      }
    }
    if (difference < 0) {
      if (got.status != status || strcmp(got.text, cols[6]) != 0) {
        fprintf(stderr, "rtdb-4 invalid-utf8 %s %s %s: want %d %.200s\n  got %d %.200s\n", cols[0], cols[1], cols[2], status,
                cols[6], got.status, got.text);
        CHECK(!"invalid utf8 row");
      }
      matched++;
    } else {
      CHECK(!known[difference].same_status || got.status == status);
      differing++;
    }
    free(got.text);
    /* The strict profile refuses every body that is not UTF-8. */
    rt4_answer_t refused = rt4_answer(true, method, cols[3], body, len);
    CHECK(refused.status == 400 && strcmp(refused.text, method == 'a' ? RT4_PATCH_TEXT : RT4_PARSE_TEXT) == 0);
    free(refused.text);
  }
  fclose(fp);
  CHECK(rows == 260U && seen[0] && seen[1] && seen[2]);
  CHECK(matched + differing == rows && differing == 18U);
  /* a_decoded_key_is_measured_as_the_valid_key_of_the_same_text: at every length around the 768-byte path limit. */
  static const char *const paths[] = {"/", "/u", "/u/v"};
  static const char methods[] = {'p', 'o', 'a'};
  for (size_t p = 0U; p < RT4_COUNT(paths); p++) {
    for (size_t length = 755U; length <= 770U; length++) {
      for (size_t m = 0U; m < RT4_COUNT(methods); m++) {
        char *malformed = rt4_repeat("{\"", "a", length, "\xff\":1}");
        char *valid = rt4_repeat("{\"", "a", length, "\xef\xbf\xbd\":1}");
        rt4_answer_t a = rt4_answer(false, methods[m], paths[p], (const uint8_t *)malformed, strlen(malformed));
        rt4_answer_t b = rt4_answer(false, methods[m], paths[p], (const uint8_t *)valid, strlen(valid));
        CHECK(a.status == b.status && strcmp(a.text, b.text) == 0);
        free(b.text);
        free(a.text);
        free(valid);
        free(malformed);
      }
    }
  }
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O18: answers of the reference, recorded by the differential oracle --- */

#include "rtbdata_script.inc"

/* test/data/rtdb/json-cases.golden: one line of the JSON script and the reference's answer per row, separated by
   ` => `: the rows of verification/pict/rtdb-json-read.tsv and rtdb-java-double.tsv, then random bodies. */
static FEMU_TEST_NOINLINE void test_rtdb_4_golden(void) {
  rt4_script_columns();
  FILE *fp = rt1_open_corpus("json-cases.golden");
  static char line[1 << 16];
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
    if (len == 0U || line[0] == '#') continue;
    char *want = strstr(line, " => ");
    CHECK(want != NULL);
    *want = '\0';
    rt4_script_expect(line, want + 4);
    rows++;
  }
  fclose(fp);
  CHECK(rows >= 1000U);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}
