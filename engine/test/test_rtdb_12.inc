/* Realtime Database unit 12: reading a rules file, the syntax of its expressions and the static check.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_RTDB_12 and in
   test/suites/112-rtdb-12.suite.

   The expected answers are the official emulator's and production's (test/data/rtdb/rules-load-records.tsv, written
   by verification/rtdb-rules/gen_load_records.py from the reference's fixtures) and the reference's
   (test/data/rtdb/rules-load-cases.tsv, recorded by verification/rtdb-rules/record_cases.py). */

#include "femu_rtdb_rules.h"
#include "femu_rtdb_rules_script.h"

#define FEMU_TEST_SUITES_RTDB_12(X)          \
  X(test_rtdb_12_kernels)                    \
  X(test_rtdb_12_structural_errors)          \
  X(test_rtdb_12_accepted_files)             \
  X(test_rtdb_12_recorded_answers)           \
  X(test_rtdb_12_reference_cases)            \
  X(test_rtdb_12_expression_trees)           \
  X(test_rtdb_12_rule_places)                \
  X(test_rtdb_12_diagnostics)                \
  X(test_rtdb_12_depth_bounds)               \
  X(test_rtdb_12_hostile_text)               \
  X(test_rtdb_12_lexical_edges)              \
  X(test_rtdb_12_java_classes)               \
  X(test_rtdb_12_regex_guard)                \
  X(test_rtdb_12_regex_steps)                \
  X(test_rtdb_12_descend)                    \
  X(test_rtdb_12_oom)                        \
  X(test_rtdb_12_pict)

/* --- Helpers --- */

static femu_rtdb_rules_t *rt12_load(const char *text) {
  femu_rtdb_rules_t *rules = femu_rtdb_rules_load((const uint8_t *)text, strlen(text));
  CHECK(rules != NULL);
  return rules;
}

/* The length of the last answer (a message may hold a NUL of the file). */
static size_t rt12_answer_len;

/* The outcome of loading `text`: "ok", or the text of the 400 (valid until the next call). */
static const char *rt12_answer_bytes(const uint8_t *text, size_t len) {
  static char *last;
  free(last);
  last = NULL;
  femu_rtdb_rules_t *rules = femu_rtdb_rules_load(text, len);
  CHECK(rules != NULL && rules->status == FEMU_RTDB_OK);
  if (rules->ok) {
    CHECK(rules->root != NULL && rules->error == NULL && rules->diagnostic_count == 0U);
    femu_rtdb_rules_free(rules);
    rt12_answer_len = 2U;
    return "ok";
  }
  CHECK(rules->error != NULL);
  CHECK(femu_rtdb_rules_error_detail(rules, &last, &rt12_answer_len));
  CHECK(last[rt12_answer_len] == '\0');
  femu_rtdb_rules_free(rules);
  return last;
}

static const char *rt12_answer(const char *text) { return rt12_answer_bytes((const uint8_t *)text, strlen(text)); }

static void rt12_expect(const char *text, const char *want) {
  const char *got = rt12_answer(text);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-12 rules: %.400s\n  want: %.600s\n  got:  %.600s\n", text, want, got);
    CHECK(!"rules answer");
  }
}

/* Expects the file refused with the one error `want` (`line:column: message`). */
static void rt12_expect_error(const char *text, const char *want) {
  char line[1024];
  snprintf(line, sizeof(line), "%s\n", want);
  rt12_expect(text, line);
}

/* The dump of a loaded file (femu_rtdb_rules_script.h), valid until the next call. */
static const char *rt12_dump(const char *text) {
  static femu_rtdb_rules_script_out_t out;
  out.len = 0U;
  femu_rtdb_rules_script_puts(&out, "");
  femu_rtdb_rules_t *rules = rt12_load(text);
  if (rules->status != FEMU_RTDB_OK || !rules->ok) {
    femu_rtdb_rules_script_outcome(&out, rules);
  } else {
    femu_rtdb_rules_script_dump(&out, rules);
  }
  femu_rtdb_rules_free(rules);
  CHECK(!out.failed && out.text != NULL);
  return out.text;
}

static void rt12_expect_dump(const char *text, const char *want) {
  const char *got = rt12_dump(text);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-12 dump: %.400s\n  want: %.900s\n  got:  %.900s\n", text, want, got);
    CHECK(!"rules dump");
  }
}

/* The rules file whose `.read` at the root is `expr` (which needs no JSON escape). */
static const char *rt12_read_rule(const char *expr) {
  static char text[70000];
  int n = snprintf(text, sizeof(text), "{\"rules\":{\".read\":\"%s\"}}", expr);
  CHECK(n > 0 && (size_t)n < sizeof(text));
  return text;
}

/* Undoes the escapes of a table field in place (`\\`, `\t`, `\n`, `\r`, `\xHH`); the new length. */
static size_t rt12_unescape(char *field) {
  size_t out = 0U;
  for (size_t i = 0U; field[i] != '\0'; i++) {
    if (field[i] != '\\') {
      field[out++] = field[i];
      continue;
    }
    char c = field[++i];
    if (c == 'x') {
      unsigned value = 0U;
      CHECK(sscanf(field + i + 1U, "%2X", &value) == 1);
      field[out++] = (char)value;
      i += 2U;
    } else {
      CHECK(c == '\\' || c == 't' || c == 'n' || c == 'r');
      field[out++] = c == 't' ? '\t' : c == 'n' ? '\n' : c == 'r' ? '\r' : '\\';
    }
  }
  field[out] = '\0';
  return out;
}

typedef struct {
  size_t rows;
  size_t loaded;
  size_t refused;
  size_t marked;
} rt12_tally_t;

/* Replays a table of rules files (source, case, mark, status, rules, detail): every file the record refuses is
   refused here, with the recorded text unless the row is marked; every file it loads is loaded. */
static FEMU_TEST_NOINLINE rt12_tally_t rt12_replay(const char *path) {
  rt12_tally_t tally = {0U, 0U, 0U, 0U};
  FILE *fp = fopen(path, "r");
  CHECK(fp != NULL);
  char *line = NULL;
  size_t cap = 0U;
  while (getline(&line, &cap, fp) > 0) {
    char *cols[6];
    size_t n = 0U;
    char *p = line;
    size_t len = strlen(line);
    if (len > 0U && line[len - 1U] == '\n') line[len - 1U] = '\0';
    cols[n++] = p;
    while (n < 6U && (p = strchr(p, '\t')) != NULL) {
      *p++ = '\0';
      cols[n++] = p;
    }
    CHECK(n == 6U);
    const char *mark = cols[2];
    bool loads = strcmp(cols[3], "200") == 0;
    CHECK(loads || strcmp(cols[3], "400") == 0);
    size_t rules_len = rt12_unescape(cols[4]);
    size_t detail_len = rt12_unescape(cols[5]);
    const char *got = rt12_answer_bytes((const uint8_t *)cols[4], rules_len);
    /* (A refusal's text ends with a line feed, so it is never these two letters.) */
    bool ok = rt12_answer_len == 2U && memcmp(got, "ok", 2U) == 0;
    bool same;
    if (mark[0] == '\0') {
      same = loads ? ok : !ok && rt12_answer_len == detail_len && memcmp(got, cols[5], detail_len) == 0;
    } else {
      /* `refuses`: refused here with another text. `open`: the reference answers otherwise than the record;
         what the record refuses is still refused. */
      CHECK(strcmp(mark, "refuses") == 0 || strcmp(mark, "open") == 0);
      same = loads ? true : !ok;
      tally.marked++;
    }
    if (!same) {
      fprintf(stderr, "rtdb-12 %s %s/%s: %.300s\n  want: %s %.400s\n  got:  %.400s\n", path, cols[0], cols[1], cols[4],
              cols[3], cols[5], got);
      CHECK(!"recorded answer");
    }
    tally.rows++;
    if (ok) {
      tally.loaded++;
    } else {
      tally.refused++;
    }
  }
  free(line);
  fclose(fp);
  return tally;
}

/* `count` copies of `unit` between `head` and `tail`, as a new string. */
static char *rt12_repeat(const char *head, const char *unit, size_t count, const char *tail) {
  size_t head_len = strlen(head), unit_len = strlen(unit), tail_len = strlen(tail);
  char *text = (char *)malloc(head_len + unit_len * count + tail_len + 1U);
  CHECK(text != NULL);
  memcpy(text, head, head_len);
  for (size_t i = 0U; i < count; i++) memcpy(text + head_len + i * unit_len, unit, unit_len);
  memcpy(text + head_len + count * unit_len, tail, tail_len + 1U);
  return text;
}

/* --- The pure kernels --- */

static void test_rtdb_12_kernels(void) {
  CHECK(femu_rtdb_rules_utf16_len(0U) == 1U);
  CHECK(femu_rtdb_rules_utf16_len(0xFFFFU) == 1U);
  CHECK(femu_rtdb_rules_utf16_len(0x10000U) == 2U);
  CHECK(femu_rtdb_rules_utf16_len(0x10FFFFU) == 2U);
  CHECK(femu_rtdb_rules_column_advance(1U, 1U) == 2U);
  CHECK(femu_rtdb_rules_column_advance(7U, 2U) == 9U);
  CHECK(femu_rtdb_rules_column_advance(7U, 0U) == 7U);
  CHECK(femu_rtdb_rules_column_advance(UINT32_MAX - 2U, 2U) == UINT32_MAX);
  CHECK(femu_rtdb_rules_column_advance(UINT32_MAX - 1U, 2U) == UINT32_MAX);
  CHECK(femu_rtdb_rules_column_advance(UINT32_MAX - 1U, 1U) == UINT32_MAX);
  CHECK(femu_rtdb_rules_column_advance(UINT32_MAX, 1U) == UINT32_MAX);
  CHECK(femu_rtdb_rules_column_advance(UINT32_MAX, 0U) == UINT32_MAX);
  CHECK(femu_rtdb_rules_surrogate_pair(0xD800U, 0xDC00U) == 0x10000U);
  CHECK(femu_rtdb_rules_surrogate_pair(0xD83DU, 0xDE00U) == 0x1F600U);
  CHECK(femu_rtdb_rules_surrogate_pair(0xD800U, 0xDC01U) == 0x10001U);
  CHECK(femu_rtdb_rules_surrogate_pair(0xD801U, 0xDC00U) == 0x10400U);
  CHECK(femu_rtdb_rules_surrogate_pair(0xDBFFU, 0xDFFFU) == 0x10FFFFU);
  for (uint32_t c = 0U; c < 300U; c++) {
    uint32_t want = 16U;
    if (c >= '0' && c <= '9') want = c - '0';
    if (c >= 'a' && c <= 'f') want = c - 'a' + 10U;
    if (c >= 'A' && c <= 'F') want = c - 'A' + 10U;
    CHECK(femu_rtdb_rules_hex_value(c) == want);
  }
  CHECK(femu_rtdb_rules_hex_value(0xFF10U) == 16U); /* a full-width digit is no hex digit */
  CHECK(femu_rtdb_rules_hex_value(UINT32_MAX) == 16U);
  CHECK(strcmp(femu_rtdb_rules_method_name(FEMU_RTDB_RULES_M_NONE), "") == 0);
  CHECK(strcmp(femu_rtdb_rules_method_name(FEMU_RTDB_RULES_M_VAL), "val") == 0);
  CHECK(strcmp(femu_rtdb_rules_method_name(FEMU_RTDB_RULES_M_MATCHES), "matches") == 0);
  CHECK(strcmp(femu_rtdb_rules_method_name(FEMU_RTDB_RULES_M_ENCODE_URL), "encodeURL") == 0);
  CHECK(strcmp(femu_rtdb_rules_method_name(FEMU_RTDB_RULES_M_COUNT), "") == 0);
}

/* --- The reader: the reference's own table (rules_file.rs:654-748), the official emulator's answers --- */

static void test_rtdb_12_structural_errors(void) {
  /* The script distinguishes a missing file, a failed load, success and the diagnostic of a refused file. */
  femu_rtdb_rules_script_out_t out = {0};
  femu_rtdb_rules_t unavailable = {.status = FEMU_RTDB_ERR_OOM};
  femu_rtdb_rules_t *accepted = rt12_load("{\"rules\":{}}");
  femu_rtdb_rules_t *refused = rt12_load("not json");
  femu_rtdb_rules_script_outcome(&out, NULL);
  femu_rtdb_rules_script_outcome(&out, &unavailable);
  femu_rtdb_rules_script_outcome(&out, accepted);
  femu_rtdb_rules_debug_fail_at(1U);
  femu_rtdb_rules_script_outcome(&out, refused);
  femu_rtdb_rules_debug_fail_at(0U);
  CHECK(!out.failed && out.len == 11U && strcmp(out.text, "oomoomokoom") == 0);
  free(out.text);
  femu_rtdb_rules_free(accepted);
  femu_rtdb_rules_free(refused);
  rt12_expect_dump("not json", "err\t1:2: Parse error.\n\t1:2: Parse error.");

#define RT12_INVALID_RULE "Invalid rule expression.  Expected 'true', 'false', or an expression string."
#define RT12_INVALID_KEY "String can't contain \".\", \"#\", \"$\", \"/\", \"[\", or \"]\""
  static const char *const cases[][2] = {
      {"{}", "1:2: Expected 'rules' property."},
      {"{\"x\":1}", "1:2: Expected 'rules' property."},
      {"{\"rules\":", "1:10: Unexpected EOF."},
      {"not json", "1:2: Parse error."},
      {"[1]", "1:1: Expected '{'."},
      {"{\"rules\":true}", "1:10: Expected '{'."},
      {"{\"rules\":{\"a\":1}}", "1:15: Expected '{'."},
      {"{\"rules\":{\".read\":1}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":null}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":\"true\",\"t\":{\".foo\":true}}}", "1:38: Expected '{'."},
      {"{\"rules\":{\".indexOn\":[1]}}", "1:23: Invalid indexOn expression. Expected ']'"},
      {"{\"rules\":{\".indexOn\":{}}}",
       "1:22: Invalid indexOn expression. Must be either a string or an array of strings"},
      {"{\"rules\":{\"t\":{\"$a\":{},\"$b\":{}}}}", "1:30: Cannot have multiple default rules ('$a' and '$b')."},
      {"{\"rules\":{\"$a\":{\".read\":true},\"$a2\":{\".read\":true}}}",
       "1:50: Cannot have multiple default rules ('$a' and '$a2')."},
      {"{\"rules\":{\"t\":{\"$a\":{\"x\":{}},\"$b\":{\"y\":{}}}}}",
       "1:42: Cannot have multiple default rules ('$a' and '$b')."},
      {"{\n  \"rules\": {\n    \"$a\": {},\n    \"$b\": {\n      \".read\": true\n    }\n  }\n}",
       "6:5: Cannot have multiple default rules ('$a' and '$b')."},
      {"{\"rules\":{\".read\":true},\"x\":1}", "1:25: Expected '}'."},
      {"{\"rules\":{\".read\":true}}x", "1:25: Parse error."},
      {"{\"rules\":{\n\".read\":true,\n\"a\":5}}", "3:5: Expected '{'."},
      {"{\"rules\":{\"a\":{\".foo\":{}}}}", "1:24: " RT12_INVALID_KEY},
      {"{\"rules\":{\"a.b\":{}}}", "1:18: " RT12_INVALID_KEY},
      {"{\"rules\":{\".value\":{}}}", "1:21: " RT12_INVALID_KEY},
      {"{\"rules\": {\"t\": {\"$x\\u0001\": {\".read\": \"$x\\u0001 == 'k'\"}}}}", "1:57: " RT12_INVALID_KEY},
      {"{\"rules\":{\"\":{}}}", "1:11: Unexpected empty string."},
      {"{\"rules\":{\".read\":\"\\\"a\\\" == 1 +\"}}", "1:32: Unexpected end of expression"},
      {"{\"rules\":{\".read\":\"'\xC3\xA9' == 1 +\"}}", "1:30: Unexpected end of expression"},
      {"{\"rules\":{\n  \".read\":\n    \"auth.x ===\"\n}}", "3:16: Unexpected end of expression"},
      {"{ /x \"rules\": {} }", "1:4: Expected '/' or '*'."},
      {"{\"rules\": {}} /", "1:16: Expected '/' or '*'."},
      {"{\"rules\": {} /", "1:15: Expected '/' or '*'."},
      {"{\"rules\": /* open", "1:18: Unexpected EOF."},
      {"tru", "1:4: Unexpected EOF."},
      {"trux", "1:4: Parse error."},
      {"nul", "1:4: Unexpected EOF."},
      {"nulx", "1:4: Parse error."},
      {"fx", "1:2: Parse error."},
      {"x", "1:1: Parse error."},
      {"true", "1:1: Expected '{'."},
      {"null", "1:1: Expected '{'."},
      {"false", "1:1: Expected '{'."},
      {"  tru", "1:6: Unexpected EOF."},
      {"t", "1:2: Unexpected EOF."},
      {"falsy", "1:5: Parse error."},
      {"  x", "1:3: Parse error."},
      {"1", "1:1: Expected '{'."},
      {"\"s\"", "1:1: Expected '{'."},
      {"{\"rules\"", "1:9: Expected ':'."},
      {"{\"rules\" ", "1:10: Expected ':'."},
      {"{\"rules\":{\".read\": }}", "1:20: Missing value."},
      {"{\"rules\":{\".read\":", "1:19: Unexpected EOF."},
      {"{\"rules\":{\".read\":\"\\u0074ru\"}}", "1:25: Unknown variable 'tru'."},
      {"{\"rules\":{\".read\":\"\\u0061uth.x(\"}}", "1:32: Unexpected end of expression"},
      {"{\"rules\":{\".read\":true,\"x\":[1,{\"a\":1},\"s\"]}}", "1:28: Expected '{'."},
      {"{\"rules\":{\"x\":[1,2", "1:15: Expected '{'."},
      {"{\"rules\":{\"x\":[}}", "1:15: Expected '{'."},
      {"{\"rules\":{\"x\":[1 2]}}", "1:15: Expected '{'."},
      {"{\"rules\":{\"x\":[,]}}", "1:15: Expected '{'."},
      {"{\"rules\":{\"x\":[{\"a\":}]}}", "1:15: Expected '{'."},
      {"{\"rules\":{\".indexOn\":[\"a\"", "1:26: Unexpected EOF."},
      {"{\"rules\":{\".indexOn\":[\"a\",", "1:27: Unexpected EOF."},
      {"{\"rules\":{}", "1:12: Unexpected EOF."},
      {"{\"rules\":{\".read\":true}", "1:24: Unexpected EOF."},
      {"{\"rules\":{\"x\":\"s\"}}", "1:15: Expected '{'."},
      {"{\"rules\":{\"x\":[]}}", "1:15: Expected '{'."},
      {"{\"rules\":{\".read\":[1,2]}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[1", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[{\"a\":1}]}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[1 2]}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":{\"a\":1}}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":{}}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[{\"a\":}]}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":tru}}", "1:22: Parse error."},
      {"{\"rules\":{\".read\":-1}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[,]}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[[1]]}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[\"a\",]}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[x]}}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":[{\"a\":1}", "1:19: " RT12_INVALID_RULE},
      {"{\"rules\":{\".read\":truex}}", "1:23: Expected ',' or '}'."},
      {"{\"rules\":{\".read\":nul}}", "1:22: Parse error."},
      {"{\"rules\":{\".read\":[ ]}}", "1:19: " RT12_INVALID_RULE},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) rt12_expect_error(cases[i][0], cases[i][1]);
}

static void test_rtdb_12_accepted_files(void) {
  static const char *const cases[] = {
      "{\"rules\":{\".read\":true,}}",
      "// c\n{\"rules\":{\".read\":true}}",
      "{\"rules\":{\".read\":true /* c */}}",
      "{\"rules\":{\".read\":\"true\"/*c*/,\".write\":false}}",
      "{\"rules\":{\".indexOn\":\"n\"}}",
      "{\"rules\":{\".indexOn\":[\"n\",\"m\"]}}",
      "{\"rules\":{\".validate\":true,\".indexOn\":[\"a\",\".value\"]}}",
      "{\"rules\":{\"$a\":{\"$b\":{\".read\":\"$a == $b\"}}}}",
      "{\"rules\":{\".read\":\"true\"}} ",
      "{\"rules\": {\".read\": true} } // c",
      "{\"rules\":{\".read\":\"\\u0074rue\"}}",
      "{\"rules\":{\".read\":true /* a * b */}}",
      "{\"rules\":{\".read\":true /** c **/}}",
      "/* x */{\"rules\":{}}",
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) rt12_expect(cases[i], "ok");
  /* Depth counts nesting, not width: 1,100 sibling levels beside a 900-deep one load. */
  char *deep = rt12_repeat("", "{\"a\":", 900U, "{}");
  char *closed = rt12_repeat(deep, "}", 900U, "");
  size_t cap = strlen(closed) + 1100U * 16U + 64U;
  char *wide = (char *)malloc(cap);
  CHECK(wide != NULL);
  size_t at = (size_t)snprintf(wide, cap, "{\"rules\":{\"d\":%s", closed);
  for (int i = 0; i < 1100; i++) at += (size_t)snprintf(wide + at, cap - at, ",\"k%d\":{}", i);
  snprintf(wide + at, cap - at, "}}");
  rt12_expect(wide, "ok");
  free(wide);
  free(closed);
  free(deep);
  /* What a loaded file hands over. */
  rt12_expect_dump("{\"rules\":{\"q\":{\".indexOn\":[\"n\",\"m\"]}}}", "{\"q\":{.indexOn=[n,m]}}");
  rt12_expect_dump("{\"rules\":{}}", "{}");
  rt12_expect_dump("{\"rules\":{\".indexOn\":\"a/b\"}}", "{.indexOn=[a/b]}");
  rt12_expect_dump("{\"rules\":{\".indexOn\":[]}}", "{}");
  rt12_expect_dump("{\"rules\":{\".indexOn\":[\"a\",,\"a\",]}}", "{.indexOn=[a,a]}");
  rt12_expect_dump("{\"rules\":{\"b\":{},\"$w\":{\"z\":{}},\"a\":{},\"B\":{}}}", "{\"$w\":{\"z\":{}};\"B\":{};\"a\":{};\"b\":{}}");
}

/* --- The official emulator's and production's recorded answers --- */

static void test_rtdb_12_recorded_answers(void) {
  rt12_tally_t tally = rt12_replay("test/data/rtdb/rules-load-records.tsv");
  /* Every row of the table was read (a short read would pass silently otherwise). */
  CHECK(tally.rows == 22590U);
  CHECK(tally.marked == 19U);
  CHECK(tally.loaded + tally.refused == tally.rows);
  CHECK(tally.loaded == 15939U);
}

/* The reference's answers to files no record covers: hostile text, nesting at the bounds, the diagnostics'
   limits, regular expressions around the determinization guard. */
static void test_rtdb_12_reference_cases(void) {
  rt12_tally_t tally = rt12_replay("test/data/rtdb/rules-load-cases.tsv");
  CHECK(tally.rows == 1282U);
  CHECK(tally.marked == 0U);
  CHECK(tally.loaded == 455U);
}

/* --- What a loaded file hands to the evaluation: the trees, their types, the places --- */

static void test_rtdb_12_expression_trees(void) {
  rt12_expect_dump("{\"rules\":{\".read\":true,\".write\":false,\".validate\":\"true\"}}",
                   "{.read=true;.write=false;.validate=true}");
  rt12_expect_dump("{\"rules\":{\".read\":\"  true  \"}}", "{.read=true}");
  rt12_expect_dump("{\"rules\":{\".read\":\"auth != null && auth.uid == 'u'\"}}",
                   "{.read=(&&* @0:B (!= @0:B v:auth null) (== @16:B (.uid @16:SNBJE v:auth) s:\"u\"))}");
  /* A wildcard in scope is a variable; methods carry what they were resolved to. */
  rt12_expect_dump(
      "{\"rules\":{\"$k\":{\".write\":\"$k == auth.uid || root.child('admins').child(auth.uid).exists()\"}}}",
      "{\"$k\":{.write=(||* @0:B (== @0:B v:$k (.uid @6:SNBJE v:auth)) (call=exists @18:B (.exists @18:m=exists "
      "(call=child @18:D (.child @18:m=child (call=child @18:D (.child @18:m=child v:root) s:\"admins\")) "
      "(.uid @45:SNBJE v:auth)))))}}");
  rt12_expect_dump(
      "{\"rules\":{\".validate\":\"newData.isString() && newData.val().length < 100 && "
      "newData.val().matches(/^[a-z]+$/i)\"}}",
      "{.validate=(&&* @0:B (call=isString @0:B (.isString @0:m=isString v:newData)) (< @22:B (.length @22:N "
      "(call=val @22:SNB0V (.val @22:m=val v:newData))) n:100) (call=matches @52:B (.matches @52:m=matches "
      "(call=val @52:SNB0V (.val @52:m=val v:newData))) re:/^[a-z]+$/i))}");
  /* A string compared with an ordering becomes the path it names. */
  rt12_expect_dump("{\"rules\":{\".read\":\"query.orderByChild == 'n' && query.limitToFirst <= 10\"}}",
                   "{.read=(&&* @0:B (== @0:B (.orderByChild @0:O v:query) ord:\"n\") (<= @29:B (.limitToFirst @29:N "
                   "v:query) n:10))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"data.child('a').val() < 'b'\"}}",
                   "{.read=(< @0:B (call=val @0:SNB0V (.val @0:m=val (call=child @0:D (.child @0:m=child v:data) "
                   "s:\"a\"))) s:\"b\")}");
  /* Precedence, and a sum kept flat. */
  rt12_expect_dump("{\"rules\":{\".read\":\"(1 + 2) * 3 - 4 / 5 % 6 >= -now\"}}",
                   "{.read=(>= @1:B (- @1:N (* @1:N (+* @1:SN n:1 n:2) n:3) (% @14:N (/ @14:N n:4 n:5) n:6)) "
                   "(neg @27:N v:now))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'a' + 'b' + auth.uid == 'x'\"}}",
                   "{.read=(== @0:B (+* @0:S s:\"a\" s:\"b\" (.uid @12:SNBJE v:auth)) s:\"x\")}");
  /* `a['b']` is the member `b`. */
  rt12_expect_dump(
      "{\"rules\":{\".read\":\"auth.token['email'] === data.parent().child(auth[\\\"uid\\\"]).val()\"}}",
      "{.read=(== @0:B (.email @0:SNBJE (.token @0:SNBJE v:auth)) (call=val @24:SNB0V (.val @24:m=val (call=child "
      "@24:D (.child @24:m=child (call=parent @24:D (.parent @24:m=parent v:data))) (.uid @44:SNBJE v:auth)))))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"data.hasChildren(['a', 'b']) || data.getPriority() != null\"}}",
                   "{.read=(||* @0:B (call=hasChildren @0:B (.hasChildren @0:m=hasChildren v:data) (array @17: "
                   "s:\"a\" s:\"b\")) (!= @32:B (call=getPriority @32:SN0 (.getPriority @32:m=getPriority v:data)) "
                   "null))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'a'.replace('a', 'b').toUpperCase().beginsWith('B')\"}}",
                   "{.read=(call=beginsWith @0:B (.beginsWith @0:m=beginsWith (call=toUpperCase @0:S (.toUpperCase "
                   "@0:m=toUpperCase (call=replace @0:S (.replace @0:m=replace s:\"a\") s:\"a\" s:\"b\")))) s:\"B\")}");
  /* A surrogate written alone in the file is U+FFFD in the expression. */
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\ud83d' == 'a'\"}}", "{.read=(== @0:B s:\"\\xEF\\xBF\\xBD\" s:\"a\")}");
  /* A named key that holds one is kept (its rules are checked) under a key no path spells. */
  rt12_expect_dump("{\"rules\":{\"\\ud800\":{\".read\":true},\"x\":{}}}",
                   "{\"x\":{};!\"\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
}

static void test_rtdb_12_rule_places(void) {
  /* Each character of the expression keeps the place of the last character of the file that spells it: an escape
     is six columns, a character above the Basic Multilingual Plane two, a pair of escapes twelve. */
  femu_rtdb_rules_t *rules =
      rt12_load("{\n \"rules\": {\n  \".write\": \"\\u0074rue && '\xF0\x9F\x98\x80' != '\\ud83d\\ude00x'\"\n }\n}");
  CHECK(rules->status == FEMU_RTDB_OK && rules->ok);
  const femu_rtdb_rules_level_t *root = rules->root;
  CHECK(root->read == NULL && root->validate == NULL && root->write != NULL);
  const femu_rtdb_rules_rule_t *rule = root->write;
  CHECK(rule->kind == FEMU_RTDB_RULES_KIND_WRITE);
  CHECK(rule->check_error == NULL);
  CHECK(rule->text_len == 19U);
  CHECK(rule->text[0] == 't' && rule->text[9] == 0x1F600U && rule->text[16] == 0x1F600U && rule->text[17] == 'x');
  CHECK(rule->anchor.line == 3U && rule->anchor.column == 14U); /* just after the opening quote */
  CHECK(rule->places[0].line == 3U && rule->places[0].column == 19U); /* the end of `\u0074` */
  CHECK(rule->places[1].column == 20U);
  CHECK(rule->places[8].column == 27U); /* the quote before the emoji */
  CHECK(rule->places[9].column == 28U);
  CHECK(rule->places[10].column == 30U); /* two UTF-16 units later */
  CHECK(rule->places[15].column == 35U);
  CHECK(rule->places[16].column == 41U); /* the end of the first escape of the pair */
  CHECK(rule->places[17].column == 48U);
  CHECK(rule->places[19].line == 3U && rule->places[19].column == 50U); /* just after the last character */
  for (uint32_t i = 0U; i <= rule->text_len; i++) CHECK(rule->places[i].line == 3U);
  CHECK(rule->second_unit_count == 1U);
  CHECK(rule->second_units[0].index == 16U);
  CHECK(rule->second_units[0].place.line == 3U && rule->second_units[0].place.column == 47U);
  /* The tree's offsets count characters of the expression. */
  const femu_rtdb_rules_expr_t *top = &rule->nodes[rule->root];
  CHECK(top->kind == FEMU_RTDB_RULES_EXPR_CHAIN && top->op == FEMU_RTDB_RULES_OP_AND && top->child_count == 2U);
  CHECK(top->start == 0U && top->end == 19U);
  CHECK(top->types.values == FEMU_RTDB_RULES_T_BOOL && top->types.methods == 0U);
  const femu_rtdb_rules_expr_t *first = &rule->nodes[top->first_child];
  CHECK(first->kind == FEMU_RTDB_RULES_EXPR_BOOL && first->boolean == 1U && first->start == 0U && first->end == 4U);
  const femu_rtdb_rules_expr_t *second = &rule->nodes[first->next_sibling];
  CHECK(top->last_child == first->next_sibling && second->next_sibling == FEMU_RTDB_RULES_NONE);
  CHECK(second->kind == FEMU_RTDB_RULES_EXPR_BINARY && second->op == FEMU_RTDB_RULES_OP_NE);
  CHECK(second->start == 8U && second->end == 19U && second->at == 8U);
  const femu_rtdb_rules_expr_t *left = &rule->nodes[second->first_child];
  CHECK(left->kind == FEMU_RTDB_RULES_EXPR_STR && left->text_len == 4U);
  CHECK(memcmp(rule->pool + left->text_off, "\xF0\x9F\x98\x80", 4U) == 0);
  CHECK(left->types.values == FEMU_RTDB_RULES_T_STR);
  const femu_rtdb_rules_expr_t *right = &rule->nodes[second->last_child];
  CHECK(right->text_len == 5U && memcmp(rule->pool + right->text_off, "\xF0\x9F\x98\x80x", 5U) == 0);
  femu_rtdb_rules_free(rules);

  /* An error's place comes from the same table: on a later line, after escapes and wide characters. */
  rt12_expect_error("{\n \"rules\": {\n  \".write\": \"\\u0074rue && '\xF0\x9F\x98\x80' != '\\ud83d\\ude00x' && foo\"\n }\n}",
                    "3:54: Unknown variable 'foo'.");
  rt12_expect_error("{\"rules\":{\".read\":\"'\xF0\x9F\x98\x80' == \xF0\x9F\x98\x80\"}}", "1:29: illegal character");
  /* A number keeps its value, a regular expression its pattern and flag. */
  rules = rt12_load("{\"rules\":{\".read\":\"1.5e3 == 0x10 || 'a'.matches(/b\\\\/c/i)\"}}");
  CHECK(rules->ok);
  rule = rules->root->read;
  size_t numbers = 0U, patterns = 0U;
  for (uint32_t i = 0U; i < rule->node_count; i++) {
    const femu_rtdb_rules_expr_t *node = &rule->nodes[i];
    if (node->kind == FEMU_RTDB_RULES_EXPR_NUMBER) {
      CHECK(node->number == 1500.0 || node->number == 16.0);
      CHECK(node->types.values == FEMU_RTDB_RULES_T_NUM);
      numbers++;
    }
    if (node->kind == FEMU_RTDB_RULES_EXPR_REGEX) {
      CHECK(node->boolean == 1U && node->text_len == 4U && memcmp(rule->pool + node->text_off, "b\\/c", 4U) == 0);
      CHECK(node->types.values == FEMU_RTDB_RULES_T_REGEX);
      patterns++;
    }
    if (node->kind == FEMU_RTDB_RULES_EXPR_CALL) CHECK(node->method == FEMU_RTDB_RULES_M_MATCHES);
  }
  CHECK(numbers == 2U && patterns == 1U);
  femu_rtdb_rules_free(rules);
}

/* --- Diagnostics: every check error in the official emulator's order, bounded --- */

static void test_rtdb_12_diagnostics(void) {
  /* One syntax error is the whole answer, whatever else is wrong and wherever. */
  rt12_expect("{\"rules\":{\"a\":{\".read\":\"foo\"},\"b\":{\".read\":\"bar\"},\"c\":{\".read\":\"1 +\"}}}",
              "1:68: Unexpected end of expression\n");
  /* Check errors: the level's own rules, then its named children by where each first fails, the wildcard last. */
  rt12_expect("{\"rules\":{\"z\":{\".read\":\"foo\"},\"a\":{\".read\":\"bar\"},\"$w\":{\".read\":\"baz\"},"
              "\"m\":{\".read\":\"qux\"}}}",
              "1:25: Unknown variable 'foo'.\n1:45: Unknown variable 'bar'.\n1:86: Unknown variable 'qux'.\n"
              "1:66: Unknown variable 'baz'.\n");
  /* The load error is the first in compile order (children by key), not the first diagnostic. */
  femu_rtdb_rules_t *rules = rt12_load("{\"rules\":{\"z\":{\".read\":\"foo\"},\"a\":{\".read\":\"bar\"}}}");
  CHECK(rules->status == FEMU_RTDB_OK && !rules->ok && rules->root != NULL);
  CHECK(rules->error->line == 1U && rules->error->column == 45U);
  CHECK(strcmp(rules->error->message, "Unknown variable 'bar'.") == 0);
  CHECK(rules->error->message_len == strlen("Unknown variable 'bar'."));
  CHECK(rules->diagnostic_count == 2U && !rules->diagnostics_truncated);
  CHECK(rules->diagnostics[0]->column == 25U && rules->diagnostics[1]->column == 45U);
  CHECK(rules->root->children[0].level->read->check_error == rules->diagnostics[1]);
  femu_rtdb_rules_free(rules);
  /* A file that could not be read has no tree and no diagnostics. */
  rules = rt12_load("{\"rules\":{\"a\":{\".read\":\"1 +\"}}}");
  CHECK(!rules->ok && rules->root == NULL && rules->diagnostic_count == 0U && !rules->diagnostics_truncated);
  CHECK(rules->error->column == 28U);
  femu_rtdb_rules_free(rules);

  /* 64 errors are reported; a 65th truncates. */
  for (int count = 63; count <= 66; count++) {
    char text[8192];
    size_t at = (size_t)snprintf(text, sizeof(text), "{\"rules\":{");
    for (int i = 0; i < count; i++) {
      at += (size_t)snprintf(text + at, sizeof(text) - at, "%s\"k%02d\":{\".read\":\"foo\"}", i == 0 ? "" : ",", i);
    }
    snprintf(text + at, sizeof(text) - at, "}}");
    rules = rt12_load(text);
    CHECK(!rules->ok);
    CHECK(rules->diagnostic_count == (size_t)(count < 64 ? count : 64));
    CHECK(rules->diagnostics_truncated == (count > 64));
    char *detail = NULL;
    size_t detail_len = 0U;
    CHECK(femu_rtdb_rules_error_detail(rules, &detail, &detail_len));
    const char *note = "Additional diagnostics were truncated.\n";
    bool noted = detail_len >= strlen(note) && strcmp(detail + detail_len - strlen(note), note) == 0;
    CHECK(noted == (count > 64));
    size_t lines = 0U;
    for (size_t i = 0U; i < detail_len; i++) lines += detail[i] == '\n' ? 1U : 0U;
    CHECK(lines == (size_t)(count <= 64 ? count : 65));
    free(detail);
    femu_rtdb_rules_free(rules);
  }
  /* A file that loaded has no detail. */
  rules = rt12_load("{\"rules\":{}}");
  char *none = NULL;
  size_t none_len = 7U;
  CHECK(rules->ok && !femu_rtdb_rules_error_detail(rules, &none, &none_len));
  femu_rtdb_rules_free(rules);
}

/* --- Nesting: bounded by the reference's limits, never by the stack --- */

static void test_rtdb_12_depth_bounds(void) {
  /* 1,000 levels below `rules` load; the 1,001st is refused where it opens. */
  for (size_t depth = 999U; depth <= 1002U; depth++) {
    char *opened = rt12_repeat("{\"rules\":", "{\"a\":", depth, "{\".read\":true}");
    char *text = rt12_repeat(opened, "}", depth, "}");
    if (depth <= 1000U) {
      rt12_expect(text, "ok");
    } else {
      rt12_expect(text, "1:5015: Parse error.\n");
    }
    free(text);
    free(opened);
  }
  /* Far past every bound: an answer, not a crash. */
  static const char *const units[][2] = {
      {"{\"a\":", "{\"rules\":"}, {"[", "{\"rules\":{\".read\":"}, {"[", "{\"rules\":{\"x\":"},
      {"{", "{\"rules\":"},       {"[", ""},                         {"{\"rules\":", ""},
      {"/*", "{\"rules\":"},      {"(", "{\"rules\":{\".read\":\""}, {"!", "{\"rules\":{\".read\":\""},
      {"[", "{\"rules\":{\".indexOn\":"},
  };
  for (size_t i = 0U; i < sizeof(units) / sizeof(units[0]); i++) {
    char *text = rt12_repeat(units[i][1], units[i][0], 200000U, "");
    const char *got = rt12_answer(text);
    CHECK(strcmp(got, "ok") != 0);
    free(text);
  }
  /* An expression nests 599 deep; the 600th level is refused as the reference refuses it. */
  static const char *const empty = "1:20: Rule expression may not be empty.\n";
  for (size_t depth = 598U; depth <= 601U; depth++) {
    char *opened = rt12_repeat("{\"rules\":{\".read\":\"", "(", depth, "true");
    char *text = rt12_repeat(opened, ")", depth, "\"}}");
    rt12_expect(text, depth <= 599U ? "ok" : empty);
    free(text);
    free(opened);
    text = rt12_repeat("{\"rules\":{\".read\":\"", "!", depth, "true\"}}");
    rt12_expect(text, depth <= 599U ? "ok" : empty);
    free(text);
  }
  /* A chain is flat: its length is no depth. So is the nesting of a regular expression's groups. */
  char *chain = rt12_repeat("{\"rules\":{\".read\":\"true", " && true", 20000U, "\"}}");
  rt12_expect(chain, "ok");
  free(chain);
  char *groups = rt12_repeat("{\"rules\":{\".read\":\"'x'.matches(/", "(", 20000U, "a");
  char *closed = rt12_repeat(groups, ")", 20000U, "/)\"}}");
  rt12_expect(closed, "ok");
  free(closed);
  free(groups);
}

/* --- Hostile text: NUL, control characters, bytes that are not UTF-8, escapes, surrogates, size --- */

static void test_rtdb_12_hostile_text(void) {
  /* NUL and control characters: data inside a string literal or a comment, refused everywhere else. */
  static const uint8_t nul_literal[] = "{\"rules\":{\".read\":\"'a\0b' == 'a'\"}}";
  CHECK(strcmp(rt12_answer_bytes(nul_literal, sizeof(nul_literal) - 1U), "ok") == 0);
  static const uint8_t nul_comment[] = "{\"rules\":/* \0 */{\".read\":true}} // \0";
  CHECK(strcmp(rt12_answer_bytes(nul_comment, sizeof(nul_comment) - 1U), "ok") == 0);
  static const uint8_t nul_expression[] = "{\"rules\":{\".read\":\"auth \0!= null\"}}";
  CHECK(strcmp(rt12_answer_bytes(nul_expression, sizeof(nul_expression) - 1U), "1:26: illegal character\n") == 0);
  static const uint8_t nul_key[] = "{\"rules\":{\"a\0b\":{\".read\":true}}}";
  CHECK(strcmp(rt12_answer_bytes(nul_key, sizeof(nul_key) - 1U), "1:30: " RT12_INVALID_KEY "\n") == 0);
  static const uint8_t nul_between[] = "{\"rules\":\0{\".read\":true}}";
  CHECK(strcmp(rt12_answer_bytes(nul_between, sizeof(nul_between) - 1U), "1:10: Expected '{'.\n") == 0);
  static const uint8_t nul_first[] = "\0{\"rules\":{}}";
  CHECK(strcmp(rt12_answer_bytes(nul_first, sizeof(nul_first) - 1U), "1:1: Expected '{'.\n") == 0);
  static const uint8_t nul_last[] = "{\"rules\":{}}\0";
  CHECK(strcmp(rt12_answer_bytes(nul_last, sizeof(nul_last) - 1U), "1:13: Parse error.\n") == 0);
  /* A NUL in a message is kept, with its length. */
  static const uint8_t nul_name[] = "{\"rules\":{\".read\":\"au\0th != null\"}}";
  const char *got = rt12_answer_bytes(nul_name, sizeof(nul_name) - 1U);
  static const char nul_name_want[] = "1:20: Unknown variable 'au\0th'.\n";
  CHECK(rt12_answer_len == sizeof(nul_name_want) - 1U && memcmp(got, nul_name_want, rt12_answer_len) == 0);
  static const uint8_t nul_index[] = "{\"rules\":{\".indexOn\":\"a\0b\"}}";
  got = rt12_answer_bytes(nul_index, sizeof(nul_index) - 1U);
  static const char nul_index_want[] =
      "1:22: Invalid key: a\0b. Index must be either .value or declared on a valid path\n";
  CHECK(rt12_answer_len == sizeof(nul_index_want) - 1U && memcmp(got, nul_index_want, rt12_answer_len) == 0);
  rt12_expect("{\"rules\":{\"a\\u0000b\":{\".read\":true}}}", "1:35: " RT12_INVALID_KEY "\n");
  rt12_expect("{\"rules\":{\"$a\\u0000b\":{\".read\":true}}}", "1:36: " RT12_INVALID_KEY "\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\x1F' == 'a'\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"auth \\u0000!= null\"}}", "1:31: illegal character\n");

  /* Bytes that are not UTF-8 read as U+FFFD: data in a literal, and two keys that differ only in such bytes are
     one key. */
  rt12_expect("{\"rules\":{\".read\":\"'a\xFF' 'b' == 'a' && foo\"}}", "1:28: missing ; before statement\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\xFF" "b' == 'a' && foo\"}}", "1:36: Unknown variable 'foo'.\n");
  rt12_expect("{\"rules\":{\"a\xFF" "b\":{\".read\":\"foo\"}}}", "1:27: Unknown variable 'foo'.\n");
  rt12_expect("{\"rules\":{\"a\xFF\":{},\"a\xFF\":{}}}", "1:25: 'a\xEF\xBF\xBD' occurs multiple times.\n");
  rt12_expect("{\"rules\":{\"a\xFF\":{},\"a\xFE\":{}}}", "1:25: 'a\xEF\xBF\xBD' occurs multiple times.\n");
  rt12_expect("{\"rules\":\xFF{\".read\":true}}", "1:10: Expected '{'.\n");

  /* Escapes JSON does not have are the character itself; a short or malformed `\u` is refused. */
  rt12_expect("{\"rules\":{\".read\":\"'a\\x41b' == 'a' && foo\"}}", "1:39: Unknown variable 'foo'.\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\\/b' == 'a' && foo\"}}", "1:37: Unknown variable 'foo'.\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\\u12b' == 'a' && foo\"}}", "1:27: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\\'b' == 'a' && foo\"}}", "1:26: missing ; before statement\n");
  /* The refusal stands on the first character that is no digit, or at the end. */
  rt12_expect("{\"rules\":{\".read\":\"'a\\ux2b4' == 'a'\"}}", "1:24: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\\u1xb4' == 'a'\"}}", "1:25: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\\u12x4' == 'a'\"}}", "1:26: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\\u12bx' == 'a'\"}}", "1:27: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\\u", "1:24: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'a\\u12b", "1:27: Parse error.\n");
  /* After a high surrogate the second escape is only looked at (no refusal there): one that is no low surrogate is read
     again as its own character, and a malformed one is refused at its own place then, once. */
  rt12_expect("{\"rules\":{\".read\":\"'\\ud83d\\uxe00' == 'a'\"}}", "1:29: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'\\ud83d\\udx00' == 'a'\"}}", "1:30: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'\\ud83d\\udex0' == 'a'\"}}", "1:31: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'\\ud83d\\ude0x' == 'a'\"}}", "1:32: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'\\ud83d\\ude0", "1:32: Parse error.\n");
  rt12_expect("{\"rules\":{\".read\":\"'\\ud83d\\u0041' == 'a' && foo\"}}", "1:45: Unknown variable 'foo'.\n");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\ud83d\\u0041' == 'a'\"}}", "{.read=(== @0:B s:\"\\xEF\\xBF\\xBDA\" s:\"a\")}");

  /* Surrogates written alone: U+FFFD in text, yet two different ones are two keys, and the same one twice is a
     duplicate. */
  rt12_expect("{\"rules\":{\".read\":\"'\\ud800' == 'a'\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'\\ud800' == 'a' && foo\"}}", "1:39: Unknown variable 'foo'.\n");
  rt12_expect("{\"rules\":{\"\\ud800\":{},\"\\ud801\":{}}}", "ok");
  rt12_expect("{\"rules\":{\"\\ud800\":{},\"\xEF\xBF\xBD\":{}}}", "ok");
  rt12_expect("{\"rules\":{\"k\\ud800\":{},\"k\\ud800\":{}}}", "1:35: 'k\xEF\xBF\xBD' occurs multiple times.\n");
  rt12_expect("{\"rules\":{\"k\\ud800\":{\".read\":\"foo\"}}}", "1:31: Unknown variable 'foo'.\n");

  /* Size: a file past the bound is refused unread; one at the bound is read to its end. */
  size_t big = (size_t)FEMU_RTDB_RULES_MAX_BYTES + 1U;
  uint8_t *huge = (uint8_t *)malloc(big);
  CHECK(huge != NULL);
  memset(huge, ' ', big);
  memcpy(huge, "{\"rules\":{}}", 12U);
  CHECK(strcmp(rt12_answer_bytes(huge, big), "1:1: " FEMU_RTDB_RULES_TOO_LARGE_TEXT "\n") == 0);
  CHECK(strcmp(rt12_answer_bytes(huge, big - 1U), "ok") == 0);
  huge[big - 2U] = 'x';
  got = rt12_answer_bytes(huge, big - 1U);
  char want[64];
  snprintf(want, sizeof(want), "1:%zu: Parse error.\n", big - 1U);
  CHECK(strcmp(got, want) == 0);
  free(huge);
  rt12_expect("", "1:1: Expected '{'.\n");
  CHECK(strcmp(rt12_answer_bytes(NULL, 0U), "1:1: Expected '{'.\n") == 0);
  rt12_expect(" \n ", "2:2: Expected '{'.\n");
  /* One very long literal and one very long name. */
  char *literal = rt12_repeat("{\"rules\":{\".read\":\"'", "a", 2000000U, "' == 'a'\"}}");
  rt12_expect(literal, "ok");
  free(literal);
  char *name = rt12_repeat("{\"rules\":{\".read\":\"", "a", 100000U, " == 1\"}}");
  got = rt12_answer(name);
  CHECK(strncmp(got, "1:20: Unknown variable 'aaaa", 28U) == 0 && rt12_answer_len == 100000U + 27U);
  free(name);
}

/* --- The Java character classes of the official emulator's reader, for the whole Basic Multilingual Plane --- */

static void test_rtdb_12_java_classes(void) {
  static uint8_t member[4][65536];
  static const char *const names[4] = {"identifier_start", "identifier_part", "space_separator", "format"};
  memset(member, 0, sizeof(member));
  FILE *fp = fopen("test/data/rtdb/java21-chars.txt", "r");
  CHECK(fp != NULL);
  char *line = NULL;
  size_t cap = 0U;
  size_t seen = 0U;
  while (getline(&line, &cap, fp) > 0) {
    char *space = strchr(line, ' ');
    if (space == NULL) continue;
    *space = '\0';
    for (size_t which = 0U; which < 4U; which++) {
      if (strcmp(line, names[which]) != 0) continue;
      seen++;
      char *p = space + 1;
      while (*p != '\0' && *p != '\n') {
        char *end = NULL;
        unsigned long lo = strtoul(p, &end, 16);
        CHECK(end != p && *end == '-');
        p = end + 1;
        unsigned long hi = strtoul(p, &end, 16);
        CHECK(end != p && lo <= hi && hi <= 0xFFFFUL);
        for (unsigned long c = lo; c <= hi; c++) member[which][c] = 1U;
        p = end;
        while (*p == ' ') p++;
      }
    }
  }
  free(line);
  fclose(fp);
  CHECK(seen == 4U);
  size_t counts[4] = {0U, 0U, 0U, 0U};
  for (uint32_t c = 0U; c <= 0xFFFFU; c++) {
    CHECK(femu_rtdb_rules_java_identifier_start(c) == (member[0][c] != 0U));
    CHECK(femu_rtdb_rules_java_identifier_part(c) == (member[1][c] != 0U));
    CHECK(femu_rtdb_rules_java_space_separator(c) == (member[2][c] != 0U));
    CHECK(femu_rtdb_rules_java_format(c) == (member[3][c] != 0U));
    for (size_t which = 0U; which < 4U; which++) counts[which] += member[which][c];
  }
  CHECK(counts[0] > 40000U && counts[1] > counts[0] && counts[2] > 0U && counts[3] > 0U);
  /* Nothing above the plane: the reader sees those characters as two units, neither of which is in a class. */
  static const uint32_t above[] = {0x10000U, 0x10400U, 0x1D400U, 0x20000U, 0xE0001U, 0x10FFFFU, UINT32_MAX};
  for (size_t i = 0U; i < sizeof(above) / sizeof(above[0]); i++) {
    CHECK(!femu_rtdb_rules_java_identifier_start(above[i]) && !femu_rtdb_rules_java_identifier_part(above[i]));
    CHECK(!femu_rtdb_rules_java_space_separator(above[i]) && !femu_rtdb_rules_java_format(above[i]));
  }
  /* What that decides in a file. */
  rt12_expect_error(rt12_read_rule("\xC3\xA9t\xC3\xA9 == 1"), "1:20: Unknown variable '\xC3\xA9t\xC3\xA9'.");
  rt12_expect(rt12_read_rule("auth\xC2\xA0!= null"), "ok"); /* U+00A0 is a space */
  rt12_expect_error(rt12_read_rule("\xF0\x90\x90\x80 == 1"), "1:21: illegal character"); /* U+10400 */
}

/* --- Regular expressions: the determinization guard, and this implementation's own bounds --- */

static const char *rt12_admit(const char *pattern, bool ignore_case) {
  uint32_t units[8192];
  size_t len = 0U;
  for (const unsigned char *p = (const unsigned char *)pattern; *p != '\0'; p++) {
    CHECK(len < sizeof(units) / sizeof(units[0]) && *p < 0x80U);
    units[len++] = *p;
  }
  bool oom = false;
  femu_rtdb_rules_regex_begin_load();
  const char *refused = femu_rtdb_rules_regex_admit(units, len, ignore_case, &oom);
  CHECK(!oom);
  return refused == NULL ? "" : refused;
}

static void test_rtdb_12_regex_guard(void) {
  static const char *const guard = "Illegal regular expression, could not determinize efficiently";
  static const char *const grammar =
      "Could not check regular expression: admission grammar disagrees with the literal parser";
  /* A count of 4,999 walks 5,001 subsets and passes; 5,000 does not. No count is unfolded. */
  CHECK(strcmp(rt12_admit("^a{4999}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^a{5000}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^(ab){2499}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^(ab){2500}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^a{2147483647}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^(a?){2147483647}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^a{2147483647,}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^(a*){2147483647,}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^a{2147483648}$", false), grammar) == 0);
  CHECK(strcmp(rt12_admit("^a{0}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^a{3,2}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^a{70}{70}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^a{71}{71}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^((a{10}){10}){50}$", false), guard) == 0);
  /* The classic blow-up, anchored and not. */
  CHECK(strcmp(rt12_admit("(a|b)*a(a|b){12}", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^(a|b)*a(a|b){11}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("", false), "") == 0);
  CHECK(strcmp(rt12_admit("^$", false), "") == 0);
  CHECK(strcmp(rt12_admit(".*", true), "") == 0);
  /* A literal word alone is no automaton: its length is not guarded. Beside anything else it is. */
  char *word = rt12_repeat("{\"rules\":{\".read\":\"'x'.matches(/^", "a", 5002U, "$/)\"}}");
  rt12_expect(word, "ok");
  free(word);
  word = rt12_repeat("{\"rules\":{\".read\":\"'x'.matches(/", "a", 5000U, "/)\"}}");
  rt12_expect(word, "1:32: Illegal regular expression, could not determinize efficiently\n");
  free(word);
  rt12_expect(rt12_read_rule("'x'.matches(/^[a-\\uffff]$/)"), "ok");
  rt12_expect(rt12_read_rule("'x'.matches(/^[a-\\uffff]$/i)"),
              "1:32: Could not check regular expression: case-insensitive range ends at U+FFFF\n");
  /* A range written backwards holds no unit, with or without /i (the run walk of 4c73a47 walked it to U+FFFF and
     answered with the bound: the reference loads these). */
  rt12_expect(rt12_read_rule("'x'.matches(/^[\\ud7ff-\\u017f]$/i)"), "ok");
  rt12_expect(rt12_read_rule("'x'.matches(/^[z-a]?b$/i)"), "ok");
  CHECK(strcmp(rt12_admit("^[\\ud7ff-\\u017f]([a-`].\\ud7ff{3}){1957}$", true), "") == 0);
  /* The six literals of rtdb-12b that 4c73a47 answered with the bound (the reference loads them). */
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^0?\\ud7ff*\\\\D(\\\\(){3,}|\\uffff([b-\\\\]][^`-Z~]{1}\\\\\\\\){1}\\\\W\\\\n{2,2498}$/i)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^\\u0130*((\\\\\\\\{0}[^\\ue000]?|[\\ud7ff-\\u017f])([a-`].\\ud7ff{3}){1957}A-{2494})?/i)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^(([\\\\\\\\\\uffff-A]*|\\\\d.*\\u4e2d?{3}[\\uff41-\\ud7ff{-`]|\\u0000{3} +{0}+)*()(@0|_*[^!-_\\\\\\\\]+*?[@@]|a!+)*?[^ -\\u017f]*|.(.*)*|[^aa-`]+{1}?b?{1}\\\\/9{2506})*\\ud7ff*??.{1}9/i)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^\\\\.[c]*.?[\\\\d]|[^\\ufffe]{0,2}\\uffff9?[\\u017f-{]{4990}|\\ufffe\\\\D??*\\\\D*$/i)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^[{]{2147483647,2}*{1}K\\ue000|(\\uff41*|.?|()?.{1,}.){1}|((.+)\\u4e2d.)?[^\\u007f][c-Z\\u4e2d]?{132}/i)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^([\\ud7ff-\\ue000]+[\\u0000K\\ufffe-~][^\\\\^a]{3}\\\\W)|\\u0130?+{2,}\\ufffe*{2,3}9{2}.{1}?|~?(\\\\n[\\u00e9\\u0130\\\\w]{2,21}[\\ud83d\\ude00\\ufffe]|.)\\\\W{8,}{1}+(9{29}?[b-`\\ud83d\\ude00]\\\\(?z{1203}{1,2})/i)\"}}", "ok");

  /* A homogeneous optional chain has a compact representation. A mixed chain still uses the bounded graph. */
  char *optionals = rt12_repeat("^", "a?", 1200U, "$");
  CHECK(strcmp(rt12_admit(optionals, false), "") == 0);
  free(optionals);
  CHECK(strcmp(rt12_admit("^(a?a?a?a?){1}b{4995}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^(a?[a]?a?[a]?){1}b{4996}$", false), guard) == 0);
  /* The compact chain still counts the empty subset against the guard. */
  optionals = rt12_repeat("{\"rules\":{\".read\":\"'x'.matches(/^", "a?", 4999U, "$/)\"}}");
  rt12_expect(optionals, "ok");
  free(optionals);
  optionals = rt12_repeat("{\"rules\":{\".read\":\"'x'.matches(/^", "a?", 5000U, "$/)\"}}");
  rt12_expect_error(optionals, "1:32: Illegal regular expression, could not determinize efficiently");
  free(optionals);
  /* Reject an oversized required word before constructing its explicit graph. */
  word = rt12_repeat("^b?", "a", 5002U, "$");
  CHECK(strcmp(rt12_admit(word, false), guard) == 0);
  CHECK(femu_rtdb_rules_regex_debug_load_work() < 100U);
  free(word);
  optionals = rt12_repeat("^b?", "a?", 1200U, "$");
  CHECK(strcmp(rt12_admit(optionals, false), FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0);
  free(optionals);
  optionals = rt12_repeat("^", "a?", 300U, "$");
  CHECK(strcmp(rt12_admit(optionals, false), "") == 0);
  free(optionals);
  /* Counted children with a longest word must visit all its prefixes and a dead subset. */
  CHECK(strcmp(rt12_admit(".{1,20}{5,570}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit(".{1,50}{5,570}$", true), guard) == 0);
  CHECK(strcmp(rt12_admit(".(a|aa){5000}c", true), guard) == 0);
  CHECK(strcmp(rt12_admit("b(a|aa){2500,5001}.$", true), guard) == 0);
  CHECK(strcmp(rt12_admit("^[a-a]{5,4999}{1,5}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^([^\\W]\\DA*\\w*){5002}\\W$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^(a+){5001,}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^(a*){5001,}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^[b-a]{5001,}$", false), "") == 0);
  /* Indexed prefixes survive shorter accepted alternatives. Only a lower bound is available for an unbounded tail. */
  CHECK(strcmp(rt12_admit("^(a|b){100,2499}{5,}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^.{4999,}$", false), "") == 0);
  CHECK(strcmp(rt12_admit("^.{5000,}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^a{4999,}$", false), guard) == 0);
  CHECK(strcmp(rt12_admit("^(a|aa){0,}$", true), "") == 0);
  /* Long runs of identical edge labels admit both fixed jumps and edges to the next state. */
  rt12_expect_error("{\"rules\":{\"$id\":{\"$other\":{\".read\":\"'x'.matches(/Z+{4999}ａ{16,50}$/i)\",\".indexOn\":[\"m\"]}}}}", "1:49: Illegal regular expression, could not determinize efficiently");
  rt12_expect_error("{\"rules\":{\"$id\":{\".validate\":\"auth.uid.matches(/\\\\^{100,2500}\\\\W[😀]/i)\"}}}", "1:48: Illegal regular expression, could not determinize efficiently");
  rt12_expect_error("{\"rules\":{\".write\":\"data.val().matches(/(\\\\^{5,4998})[^a-z]/i)\"}}", "1:40: Illegal regular expression, could not determinize efficiently");
  rt12_expect_error("{\"rules\":{\".read\":\"'x'.matches(/^.*\\\\w{4998}/)\"}}", "1:32: Illegal regular expression, could not determinize efficiently");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^.*\\\\w{4998}(b|c)$/)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^.*a?{4997}/i)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/^.*(a{0,2}){2498}(b|c)$/i)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/.(a+){4997}c$/i)\"}}", "ok");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/(a|aa){2499}(a|aa){0,}c$/i)\"}}", "ok");
  rt12_expect_error("{\"rules\":{\".read\":\"'x'.matches(/\\\\w{0,2503}c$/i)\"}}", "1:32: Illegal regular expression, could not determinize efficiently");
  rt12_expect_error("{\"rules\":{\".read\":\"'x'.matches(/.\\\\w{4998}\\\\w{3,}$/i)\"}}", "1:32: Illegal regular expression, could not determinize efficiently");
  rt12_expect("{\"rules\":{\".read\":\"'x'.matches(/.(a|aa){2497}c$/i)\"}}", "ok");
  /* A reduced work budget still distinguishes the proof from an expensive subset walk. */
  femu_rtdb_rules_regex_debug_max_work(10000U);
  CHECK(strcmp(rt12_admit("^(a|aa){2500,}$", true), guard) == 0);
  CHECK(strcmp(rt12_admit("^(a|aa){2499,}$", true), FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0);
  CHECK(strcmp(rt12_admit("^(a?){5000,}$", false), FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0);
  CHECK(strcmp(rt12_admit("^(a|aa){2500}$", true), guard) == 0);
  CHECK(strcmp(rt12_admit("^(a|aa){2499}$", true), FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0);
  CHECK(strcmp(rt12_admit("^(.+){5000}$", false), FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0);
  CHECK(strcmp(rt12_admit("^(a+){5001,}$", false), guard) == 0);
  femu_rtdb_rules_regex_debug_max_work(0U);
  /* Splitting a block of the minimization costs what moves, not the whole block: twenty long optional runs side by
     side are admitted, as the reference admits them in 0.2 s (scanning each block whole took 98 million steps). */
  char alternatives[512];
  size_t alt_len = (size_t)snprintf(alternatives, sizeof(alternatives), "^");
  for (unsigned i = 0U; i < 20U; i++) {
    alt_len += (size_t)snprintf(alternatives + alt_len, sizeof(alternatives) - alt_len, "%s(a?){%u}",
                                i == 0U ? "" : "|", 4900U + i);
  }
  snprintf(alternatives + alt_len, sizeof(alternatives) - alt_len, "$");
  CHECK(strcmp(rt12_admit(alternatives, false), "") == 0);
  CHECK(strlen(FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) < 200U);
  CHECK(strstr(FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT, "250000 automaton states") != NULL);
  CHECK(strstr(FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT, "1000000 transitions") != NULL);
  CHECK(strstr(FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT, "160000000 steps") != NULL);
  /* The steps are counted over one load: literals that each pass alone are refused once the file as a whole has
     taken the budget, and the next load starts afresh. */
  char *one = rt12_repeat("{\"rules\":{\"k\":{\".read\":\"'x'.matches(/^b?", "a?", 500U, "$/)\"}}}");
  rt12_expect(one, "ok");
  free(one);
  char *unit = rt12_repeat(",\"k\":{\".read\":\"'x'.matches(/^b?", "a?", 500U, "$/)\"}");
  size_t unit_len = strlen(unit);
  char *file = (char *)malloc(unit_len * 3U + 64U);
  CHECK(file != NULL);
  size_t at = (size_t)snprintf(file, 64U, "{\"rules\":{\"j\":{}");
  for (int i = 0; i < 3; i++) {
    memcpy(file + at, unit, unit_len);
    file[at + 2U] = (char)('k' + i);
    at += unit_len;
  }
  memcpy(file + at, "}}", 3U);
  const char *got = rt12_answer(file);
  CHECK(strstr(got, FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) != NULL);
  CHECK(strncmp(got, "1:", 2U) == 0 && rt12_answer_len < 250U);
  uint64_t peaks[3];
  femu_rtdb_rules_regex_debug_peaks(peaks);
  CHECK(peaks[0] <= 160000000ULL && peaks[1] <= 250000ULL && peaks[2] <= 1000000ULL);
  free(file);
  free(unit);
  rt12_expect(rt12_read_rule("'x'.matches(/^a{4999}$/)"), "ok");
  /* The test hook that lowers the step bound (the fuzz target's): a lower bound only turns admitted literals into
     undecided ones, and 0 restores the bound. */
  femu_rtdb_rules_regex_debug_max_work(1000U);
  CHECK(strcmp(rt12_admit("^(a|b)*a(a|b){11}$", false), FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0);
  CHECK(strcmp(rt12_admit("(a|b)*a(a|b){12}", false), FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0);
  femu_rtdb_rules_regex_debug_max_work(0U);
  CHECK(strcmp(rt12_admit("^(a|b)*a(a|b){11}$", false), "") == 0);
  rt12_expect(rt12_read_rule("'x'.matches(/^a{4999}$/)"), "ok");
}

/* --- Finding the rules of a path --- */

static void test_rtdb_12_descend(void) {
  femu_rtdb_rules_t *rules = rt12_load("{\"rules\":{\"a\":{\"b\":{\".read\":true},\"$w\":{\".write\":true}},"
                                       "\"\\ud800\":{\".read\":true},\"ab\":{}}}");
  CHECK(rules->ok);
  const femu_rtdb_rules_level_t *root = rules->root;
  const femu_rtdb_rules_child_t *wildcard = (const femu_rtdb_rules_child_t *)rules;
  const femu_rtdb_rules_level_t *a = femu_rtdb_rules_descend(root, (const uint8_t *)"a", 1U, &wildcard);
  CHECK(a != NULL && wildcard == NULL && a->child_count == 2U);
  CHECK(root->wildcard_index == SIZE_MAX && a->wildcard_index == 0U);
  CHECK(femu_rtdb_rules_descend(root, (const uint8_t *)"ab", 2U, &wildcard) != a);
  CHECK(femu_rtdb_rules_descend(root, (const uint8_t *)"ab", 1U, &wildcard) == a); /* the length decides */
  CHECK(femu_rtdb_rules_descend(root, (const uint8_t *)"b", 1U, &wildcard) == NULL && wildcard == NULL);
  CHECK(femu_rtdb_rules_descend(root, (const uint8_t *)"", 0U, &wildcard) == NULL);
  CHECK(femu_rtdb_rules_descend(root, (const uint8_t *)"A", 1U, &wildcard) == NULL);
  /* The exact key wins over the wildcard; anything else takes the wildcard and says which. */
  const femu_rtdb_rules_level_t *b = femu_rtdb_rules_descend(a, (const uint8_t *)"b", 1U, &wildcard);
  CHECK(b != NULL && b->read != NULL && wildcard == NULL);
  const femu_rtdb_rules_level_t *other = femu_rtdb_rules_descend(a, (const uint8_t *)"zz", 2U, &wildcard);
  CHECK(other != NULL && other != b && other->write != NULL && wildcard != NULL);
  CHECK(wildcard->wildcard && !wildcard->unmatchable && wildcard->key_len == 2U);
  CHECK(memcmp(wildcard->key, "$w", 2U) == 0 && wildcard->level == other);
  /* A key that holds a lone surrogate matches no path: not the U+FFFD it reads as, not its stored key. */
  size_t unmatchable = 0U;
  for (size_t i = 0U; i < root->child_count; i++) {
    const femu_rtdb_rules_child_t *child = &root->children[i];
    if (!child->unmatchable) continue;
    unmatchable++;
    CHECK(femu_rtdb_rules_descend(root, child->key, child->key_len, &wildcard) == NULL);
    CHECK(child->level->read != NULL);
  }
  CHECK(unmatchable == 1U);
  CHECK(femu_rtdb_rules_descend(root, (const uint8_t *)"\xEF\xBF\xBD", 3U, &wildcard) == NULL);
  femu_rtdb_rules_free(rules);
  femu_rtdb_rules_free(NULL);
}

/* --- The edges of each character class the readers test: whitespace, comments, the first letter, surrogate pairs,
   string escapes (what each decodes to) --- */

static void test_rtdb_12_lexical_edges(void) {
  /* Whitespace is `char::is_whitespace`: U+0009..U+000D and U+2000..U+200A, not the units beside them. A `/` at
     the end is not a comment; a comment left open ends the file. The first letter of a file that is not an object
     chooses the word. */
  rt12_expect_error("\x08""{\"rules\":{}}", "1:1: Expected '{'.");
  rt12_expect_dump("\x09""{\"rules\":{}}", "{}");
  rt12_expect_dump("\x0D""{\"rules\":{}}", "{}");
  rt12_expect_error("\x0E""{\"rules\":{}}", "1:1: Expected '{'.");
  rt12_expect_error("\xE1""\xBF""\xBF""{\"rules\":{}}", "1:1: Expected '{'.");
  rt12_expect_dump("\xE2""\x80""\x80""{\"rules\":{}}", "{}");
  rt12_expect_dump("\xE2""\x80""\x8A""{\"rules\":{}}", "{}");
  rt12_expect_error("\xE2""\x80""\x8B""{\"rules\":{}}", "1:1: Expected '{'.");
  rt12_expect_error("{\"rules\":{}}/", "1:14: Expected '/' or '*'.");
  rt12_expect_error("{\"rules\":{}} /", "1:15: Expected '/' or '*'.");
  rt12_expect_error("{\"rules\":{}} /* *", "1:18: Unexpected EOF.");
  rt12_expect_error("{\"rules\":{}} /*", "1:16: Unexpected EOF.");
  rt12_expect_dump("{\"rules\":{}} //", "{}");
  rt12_expect_dump("{\"rules\":{\"\\ud800\\udc00\":{}}}", "{\"\\xF0\\x90\\x80\\x80\":{}}");
  rt12_expect_dump("{\"rules\":{\"\xED""\x9F""\xBF""\\udc00\":{\".read\":true}}}", "{!\"\\xED\\x9F\\xBF\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud800\\udbff\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\xF4""\x8F""\xBF""\xBF""\":{\".read\":true}}}", "{\"\\xF4\\x8F\\xBF\\xBF\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\udbff\xEE""\x80""\x80""\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\xEE\\x80\\x80\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\udc00\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\udfff\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\xED""\x9F""\xBF""\":{\".read\":true}}}", "{\"\\xED\\x9F\\xBF\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\xEE""\x80""\x80""\":{\".read\":true}}}", "{\"\\xEE\\x80\\x80\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\xF0""\x90""\x80""\x80""\":{\".read\":true}}}", "{\"\\xF0\\x90\\x80\\x80\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud800\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud800x\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBDx\\x000\":{.read=true}}");
  /* String escapes decode as JavaScript's do: the six letters, `\x` and `\u` with their digits (or the letter
     itself when the digits are short), legacy octal up to \377, anything else as itself. */
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\n\\\\t\\\\r\\\\b\\\\f\\\\v' == auth.uid\"}}", "{.read=(== @0:B s:\"\\x0A\\x09\\x0D\\x08\\x0C\\x0B\" (.uid @18:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\x41\\\\u0042\\\\x4g\\\\u12' == auth.uid\"}}", "{.read=(== @0:B s:\"ABx4gu12\" (.uid @24:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\x' == auth.uid\"}}", "{.read=(== @0:B s:\"x\" (.uid @8:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\u004' == auth.uid\"}}", "{.read=(== @0:B s:\"u004\" (.uid @11:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\101\\\\7\\\\377\\\\400\\\\08\\\\1234\\\\3777\\\\4000' == auth.uid\"}}", "{.read=(== @0:B s:\"A\\x07\\xC3\\xBF 0\\x008S4\\xC3\\xBF7 00\" (.uid @38:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\q\\\\'\\\\\\\"' == auth.uid\"}}", "{.read=(== @0:B s:\"q'\\x22\" (.uid @12:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\0' == auth.uid\"}}", "{.read=(== @0:B s:\"\\x00\" (.uid @8:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\8\\\\9' == auth.uid\"}}", "{.read=(== @0:B s:\"89\" (.uid @10:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\/' == auth.uid\"}}", "{.read=(== @0:B s:\"/\" (.uid @8:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\uD800\\\\uDC00' == auth.uid\"}}", "{.read=(== @0:B s:\"\\xF0\\x90\\x80\\x80\" (.uid @18:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\uFFFF\\\\uffff\\\\xFF\\\\xfF' == auth.uid\"}}", "{.read=(== @0:B s:\"\\xEF\\xBF\\xBF\\xEF\\xBF\\xBF\\xC3\\xBF\\xC3\\xBF\" (.uid @26:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\u00Ag' == auth.uid\"}}", "{.read=(== @0:B s:\"u00Ag\" (.uid @12:SNBJE v:auth))}");
  rt12_expect_error("`", "1:1: Expected '{'.");
  rt12_expect_error("@", "1:1: Expected '{'.");
  rt12_expect_error("[", "1:1: Expected '{'.");
  rt12_expect_error("{", "1:2: Expected 'rules' property.");
  rt12_expect_error("a", "1:1: Parse error.");
  rt12_expect_error("z", "1:1: Parse error.");
  rt12_expect_error("A", "1:1: Parse error.");
  rt12_expect_error("Z", "1:1: Parse error.");
  rt12_expect_error("t", "1:2: Unexpected EOF.");
  /* Names: the first letter (and the characters beside the ranges), `\u` escapes in a name (a surrogate decodes to
     U+FFFD in the message). Strings: surrogate pairs at the edges of both halves, and halves left alone. Regular
     expressions: anchors, counts left open. Where an expression ends, and the line and column of the end. All of
     these answers were checked against the reference (rtdb-rules-answers of the differential oracle). */
  rt12_expect_error("{\"rules\":{\".read\":\"a\"}}", "1:20: Unknown variable 'a'.");
  rt12_expect_error("{\"rules\":{\".read\":\"z\"}}", "1:20: Unknown variable 'z'.");
  rt12_expect_error("{\"rules\":{\".read\":\"A\"}}", "1:20: Unknown variable 'A'.");
  rt12_expect_error("{\"rules\":{\".read\":\"Z\"}}", "1:20: Unknown variable 'Z'.");
  rt12_expect_error("{\"rules\":{\".read\":\"`\"}}", "1:21: illegal character");
  rt12_expect_error("{\"rules\":{\".read\":\"{\"}}", "1:21: missing } in compound statement");
  rt12_expect_error("{\"rules\":{\".read\":\"@\"}}", "1:21: missing name after .@");
  rt12_expect_error("{\"rules\":{\".read\":\"[\"}}", "1:21: missing ] after element list");
  rt12_expect_dump("{\"rules\":{\".read\":\"\\\\u0061uth != null\"}}", "{.read=(!= @0:B v:auth null)}");
  rt12_expect_dump("{\"rules\":{\".read\":\"a\\\\u0075th != null\"}}", "{.read=(!= @0:B v:auth null)}");
  rt12_expect_error("{\"rules\":{\".read\":\"\\\\uD800 != null\"}}", "1:21: Unknown variable '\xEF""\xBF""\xBD""'.");
  rt12_expect_error("{\"rules\":{\".read\":\"\\\\uDFFF != null\"}}", "1:21: Unknown variable '\xEF""\xBF""\xBD""'.");
  rt12_expect_error("{\"rules\":{\".read\":\"\\\\uD7FF != null\"}}", "1:21: Unknown variable '\xED""\x9F""\xBF""'.");
  rt12_expect_error("{\"rules\":{\".read\":\"\\\\uE000 != null\"}}", "1:21: Unknown variable '\xEE""\x80""\x80""'.");
  rt12_expect_error("{\"rules\":{\".read\":\"\\\\u004F != null\"}}", "1:21: Unknown variable 'O'.");
  rt12_expect_error("{\"rules\":{\".read\":\"\\\\u004f != null\"}}", "1:21: Unknown variable 'O'.");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\uD7FF\\\\uD800' == auth.uid\"}}", "{.read=(== @0:B u:\"\\xED\\x9F\\xBF\\xED\\xA0\\x80\" (.uid @18:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\uDBFF\\\\uDC00\\\\uDBFF\\\\uDFFF' == auth.uid\"}}", "{.read=(== @0:B s:\"\\xF4\\x8F\\xB0\\x80\\xF4\\x8F\\xBF\\xBF\" (.uid @30:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\uDBFF\\\\uE000' == auth.uid\"}}", "{.read=(== @0:B u:\"\\xED\\xAF\\xBF\\xEE\\x80\\x80\" (.uid @18:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\uDC00\\\\uDFFF\\\\uE000' == auth.uid\"}}", "{.read=(== @0:B u:\"\\xED\\xB0\\x80\\xED\\xBF\\xBF\\xEE\\x80\\x80\" (.uid @24:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'x\\\\uD800' == auth.uid\"}}", "{.read=(== @0:B u:\"x\\xED\\xA0\\x80\" (.uid @13:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"'\\\\uD800\\\\uDBFF' == auth.uid\"}}", "{.read=(== @0:B u:\"\\xED\\xA0\\x80\\xED\\xAF\\xBF\" (.uid @18:SNBJE v:auth))}");
  rt12_expect_dump("{\"rules\":{\".read\":\"auth.uid.matches(/$/)\"}}", "{.read=(call=matches @0:B (.matches @0:SNBJEm=matches (.uid @0:SNBJE v:auth)) re:/$/)}");
  rt12_expect_dump("{\"rules\":{\".read\":\"auth.uid.matches(/^/)\"}}", "{.read=(call=matches @0:B (.matches @0:SNBJEm=matches (.uid @0:SNBJE v:auth)) re:/^/)}");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a$$/)\"}}", "1:37: Illegal regular expression, unescaped ^, ^ can only appear at the end of regular expressions");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/^^a/)\"}}", "1:37: Illegal regular expression, unescaped ^, ^ can only appear at the end of regular expressions");
  rt12_expect_dump("{\"rules\":{\".read\":\"auth.uid.matches(/a{2}/)\"}}", "{.read=(call=matches @0:B (.matches @0:SNBJEm=matches (.uid @0:SNBJE v:auth)) re:/a{2}/)}");
  rt12_expect_dump("{\"rules\":{\".read\":\"auth.uid.matches(/a{2}$/)\"}}", "{.read=(call=matches @0:B (.matches @0:SNBJEm=matches (.uid @0:SNBJE v:auth)) re:/a{2}$/)}");
  rt12_expect_dump("{\"rules\":{\".read\":\"auth.uid.matches(/a{2,}/)\"}}", "{.read=(call=matches @0:B (.matches @0:SNBJEm=matches (.uid @0:SNBJE v:auth)) re:/a{2,}/)}");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a{/)\"}}", "1:37: Illegal regular expression, integer expected at position 4");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a{2/)\"}}", "1:37: Illegal regular expression, expected '}' at position 5");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a{2,/)\"}}", "1:37: Illegal regular expression, expected '}' at position 6");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(//)\"}}", "1:40: Unexpected end of expression");
  rt12_expect_dump("{\"rules\":{\".read\":\"auth.uid.matches(/a/)\\n\"}}", "{.read=(call=matches @0:B (.matches @0:SNBJEm=matches (.uid @0:SNBJE v:auth)) re:/a/)}");
  rt12_expect_error("{\"rules\":{\".read\":\"true &&\"}}", "1:27: Unexpected end of expression");
  rt12_expect_error("{\"rules\":{\".read\":\"true &&\\n\"}}", "1:28: Unexpected end of expression");
  rt12_expect_error("{\"rules\":{\".read\":\"\\ntrue &&\"}}", "1:28: Unexpected end of expression");
  rt12_expect_error("{\"rules\":{\".read\":\"true\\n&&\\n\"}}", "1:22: Unexpected end of expression");
  rt12_expect_error("{\"rules\":{\".read\":\"(true\"}}", "1:25: missing ) in parenthetical");
  rt12_expect_error("{\"rules\":{\".read\":\"x\\ny\"}}", "1:23: Rule expressions may not contain multiple expressions.");
  /* Flags after a regular expression: letters other than i are refused as flags; the characters beside the letter
     ranges end the literal. Keys: `\u` escapes at the edges of both surrogate halves (checked against the reference
     as above). */
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/a)\"}}", "1:41: invalid flag after regular expression");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/z)\"}}", "1:41: invalid flag after regular expression");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/A)\"}}", "1:41: invalid flag after regular expression");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/Z)\"}}", "1:41: invalid flag after regular expression");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/`)\"}}", "1:41: illegal character");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/{)\"}}", "1:41: missing ) after argument list");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/@)\"}}", "1:41: missing ) after argument list");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/[)\"}}", "1:42: syntax error");
  rt12_expect_dump("{\"rules\":{\".read\":\"auth.uid.matches(/a/i)\"}}", "{.read=(call=matches @0:B (.matches @0:SNBJEm=matches (.uid @0:SNBJE v:auth)) re:/a/i)}");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/ia)\"}}", "1:42: invalid flag after regular expression");
  rt12_expect_error("{\"rules\":{\".read\":\"auth.uid.matches(/a/b)\"}}", "1:41: invalid flag after regular expression");
  rt12_expect_dump("{\"rules\":{\"\\ud7ff\\udc00\":{\".read\":true}}}", "{!\"\\xED\\x9F\\xBF\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud800\\udc00\":{\".read\":true}}}", "{\"\\xF0\\x90\\x80\\x80\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\udbff\\udc00\":{\".read\":true}}}", "{\"\\xF4\\x8F\\xB0\\x80\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\udc00\\udc00\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud800\\udbff\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud800\\udfff\":{\".read\":true}}}", "{\"\\xF0\\x90\\x8F\\xBF\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud800\\ue000\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\xEE\\x80\\x80\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud800\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ud7ff\":{\".read\":true}}}", "{\"\\xED\\x9F\\xBF\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\udfff\":{\".read\":true}}}", "{!\"\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"\\ue000\":{\".read\":true}}}", "{\"\\xEE\\x80\\x80\":{.read=true}}");
  rt12_expect_dump("{\"rules\":{\"x\\ud800\":{\".read\":true}}}", "{!\"x\\xEF\\xBF\\xBD\\x000\":{.read=true}}");
}

/* --- The steps of the regex check: pinned, so a sort or a split that costs more (or less) is seen --- */

/* The count is part of what the check promises: a file is refused at the same step on every platform (the check
   uses its own sorts, not qsort, whose comparisons differ between macOS and glibc). The numbers were measured on
   macOS; the first seventeen were checked on Linux too. */
static void test_rtdb_12_regex_steps(void) {
  static const struct {
    const char *pattern;
    bool ignore_case;
    uint64_t steps;
  } cases[] = {
      /* Identical optional operands use the compact chain and charge for building it. */
      {"^a?a?$", false, 220U},
      {"^.?.?$", false, 252U},
      /* A differing endpoint or shape keeps the general concatenation's work accounting. */
      {"^a?b?$", false, 296U},
      {"^[a-c]?[a-d]?$", false, 504U},
      {"^[b-d]?[a-d]?$", false, 505U},
      {"^[a-c]?[a-c]$", false, 423U},
      {"^[a-ce-g]?[a-c]?$", false, 766U},
      {"^[a-c]?([a-c]b?)*$", false, 1111U},
      {"^(a|b)*a(a|b){11}$", false, 934577U},
      {"^[a-z]+@[a-z]+\\.(com|org|net)$", false, 1980U},
      {"(ab|cd|ef)*g{3,7}", false, 6784U},
      {"^[^aeiou]{2,9}[0-9]+$", true, 12183U},
      {"^(foo|bar|baz|qux)+$", true, 7734U},
      {".*abc.*", false, 2156U},
      {"^(a?){40}a{40}$", false, 24781U},
      {"[a-f0-9]{8}-[a-f0-9]{4}", false, 8679U},
      {"^(x|xy|xyz|y|yz|z)*$", false, 1033U},
      {"^[A-Za-z_][A-Za-z0-9_]{0,30}$", true, 9706U},
      {"^[a-z]{4997}c", true, 887856U},
      {"Mixed|CASE|wOrDs", true, 11090U},
      {".{1,20}{5,40}", false, 4807594U},
      {"a[ab]{6}", false, 49029U},
      {"^(ab|a)(bc|c)?(d|cd)*$", false, 1914U},
      {"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", true, 13994U},
      {"^((a|b)(c|d)|e{2,4})+f$", false, 2736U},
      /* Case-insensitive ranges across the edges of the letter runs (one step per run). */
      {"[0-z]{3}", true, 2475U},
      {"[@-`]x", true, 2228U},
      {"[Z-a]y", true, 2066U},
      {"[a-b]", true, 1354U},
      {"[A-Z0-9_]+", true, 2260U},
      {"^[\\u00b5-\\u00c0]+$", true, 1422U},
      {"^[\\u00aa-\\u00ba]{2}$", true, 1017U},
      {"^[\\u0100-\\u02ff]$", true, 1171U},
      {"^[\\u0370-\\u03ff]+$", true, 1388U},
      {"^[\\u2000-\\u2200]$", true, 1017U},
      {"^[!-\\u00ff]*$", true, 1074U},
      {"^[\\u00df-\\u00f7]$", true, 729U},
      {"^[\\u00c0-\\u00d6]$", true, 1216U},
      {"^[\\uffd0-\\ufffe]$", true, 1246U},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    CHECK(strcmp(rt12_admit(cases[i].pattern, cases[i].ignore_case), "") == 0);
    uint64_t steps = femu_rtdb_rules_regex_debug_load_work();
    if (steps != cases[i].steps) fprintf(stderr, "steps of %s: %llu\n", cases[i].pattern, (unsigned long long)steps);
    CHECK(steps == cases[i].steps);
  }
  /* The literals of one load share the count. */
  femu_rtdb_rules_regex_begin_load();
  CHECK(femu_rtdb_rules_regex_debug_load_work() == 0U);
}

/* --- Memory: every allocation of a load may fail --- */

static void test_rtdb_12_oom(void) {
  static const char *const texts[] = {
      "{\"rules\":{\".read\":\"auth != null && data.child('a').val() == 'b'\",\"$k\":{\".indexOn\":[\"a\",\"b\"],"
      "\".validate\":\"newData.isString() && $k.matches(/^[a-c]{1,3}x?$/i)\"},\"n\":{\".write\":\"query.orderByChild "
      "== 'a/b'\"}}}",
      "{\"rules\":{\"a\":{\".read\":\"foo\"},\"b\":{\".write\":\"bar\"},\"\\ud800\":{\".read\":\"'\\ud800' == baz\"}}}",
      "{\"rules\":{\"a\":{\".read\":\"1 +\"}}}",
      "{\"rules\":{\"a\":{},\"a\":{}}}",
      "{\"rules\":{\".read\":\"'x'.matches(/(a|b)*a(a|b){12}/)\"}}",
      "{\"rules\":{\".indexOn\":\"a\\u0000b\"}}",
  };
  for (size_t i = 0U; i < sizeof(texts) / sizeof(texts[0]); i++) {
    char *want = strdup(rt12_answer(texts[i]));
    CHECK(want != NULL);
    size_t failed = 0U;
    /* (The guard's walk allocates thousands of times: every allocation of the first 300, then every 7th.) */
    for (size_t n = 1U;; n += n < 300U ? 1U : 7U) {
      femu_rtdb_rules_debug_fail_at(n);
      femu_rtdb_rules_t *rules = femu_rtdb_rules_load((const uint8_t *)texts[i], strlen(texts[i]));
      size_t allocs = femu_rtdb_rules_debug_allocs();
      femu_rtdb_rules_debug_fail_at(0U);
      if (allocs < n) {
        /* The load ended before the failing allocation: it is the whole answer. */
        CHECK(rules != NULL && rules->status == FEMU_RTDB_OK);
        femu_rtdb_rules_free(rules);
        break;
      }
      /* Out of memory is never a loaded file. */
      if (rules == NULL) {
        failed++;
      } else {
        CHECK(rules->status == FEMU_RTDB_ERR_OOM && !rules->ok && rules->root == NULL && rules->error == NULL);
        CHECK(rules->diagnostic_count == 0U);
        char *detail = (char *)rules;
        size_t detail_len = 0U;
        CHECK(!femu_rtdb_rules_error_detail(rules, &detail, &detail_len));
        failed++;
        femu_rtdb_rules_free(rules);
      }
      CHECK(n < 2000000U);
    }
    CHECK(failed > 10U);
    CHECK(strcmp(rt12_answer(texts[i]), want) == 0);
    free(want);
  }
}

/* --- The pairwise table of verification/pict/rtdb-rules-load.pict, with the reference's answers --- */

static void test_rtdb_12_pict(void) {
  rt12_tally_t tally = rt12_replay("test/data/rtdb/rules-load-pict.tsv");
  CHECK(tally.rows == 44U);
  CHECK(tally.marked == 0U);
  CHECK(tally.loaded == 7U);
}
