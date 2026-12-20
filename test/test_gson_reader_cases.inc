#include "femu_gson_reader.h"

static FEMU_TEST_NOINLINE void test_gson_reader_cases(void) {
  static const struct { const char *kind, *token, *json; } tokens[] = {
    {"Word", "foo", "\"foo\""}, {"Null", "nUlL", "null"}, {"Truth", "TrUe", "true"}, {"False", "FaLsE", "false"},
    {"Number", "-12.5e+2", "-12.5e+2"}, {"Escape", "'\\b\\f\\n\\r\\t\\u001F\\\"\\\\\\/'", "\"\\b\\f\\n\\r\\t\\u001f\\\"\\\\/\""},
    {"Pair", "'\\ud83d\\ude00'", "\"\xf0\x9f\x98\x80\""}, {"Line", "'\\u2028\\u2029'", "\"\\u2028\\u2029\""},
    {"Slots", "[,;]", "[null,null,null]"}, {"Empty", "''", "\"\""}
  };
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  FILE *fp = fopen("verification/pict/gson-reader.tsv", "r");
  char line[512];
  CHECK(fp && fgets(line, sizeof(line), fp));
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp)) {
    char prefix[16], space[16], context[16], name[16], separator[16], delimiter[16], token[16], tail[16];
    CHECK(sscanf(line, "%15s%15s%15s%15s%15s%15s%15s%15s", prefix, space, context, name, separator, delimiter, token, tail) == 8);
    size_t i = 0U;
    while (i < sizeof(tokens) / sizeof(tokens[0]) && strcmp(token, tokens[i].kind)) i++;
    CHECK(i < sizeof(tokens) / sizeof(tokens[0]));
    bool bom = !strcmp(prefix, "Bom") || !strcmp(prefix, "Both");
    bool guard = !strcmp(prefix, "Guard") || !strcmp(prefix, "Both");
    bool nested = !strcmp(context, "Nested");
    bool array = nested || !strcmp(context, "Array");
    bool object = nested || !strcmp(context, "Object");
    const char *gap = !strcmp(space, "None") ? "" : !strcmp(space, "Mixed") ? " \t\r\n" : !strcmp(space, "Hash") ? "#x\n" :
                      !strcmp(space, "Line") ? "//x\n" : "/*x*/";
    const char *key = !strcmp(name, "Bare") ? "k" : !strcmp(name, "Single") ? "'k'" : !strcmp(name, "Double") ? "\"k\"" : "'\\u006b'";
    const char *join = !strcmp(separator, "Colon") ? ":" : !strcmp(separator, "Equals") ? "=" : "=>";
    const char *sep = !strcmp(delimiter, "Comma") ? "," : ";";
    const char *extra = !strcmp(tail, "Clean") ? "" : !strcmp(tail, "White") ? " \n\t" : !strcmp(tail, "Junk") ? " !" : "/*x*/";
    char input[256], output[256];
    int n = snprintf(input, sizeof(input), "%s%s%s%s%s%s%s%s%s%s%s%s%s", bom ? "\xef\xbb\xbf" : "", guard ? ")]}'\n" : "",
                     gap, array ? "[0" : "", array ? sep : "", object ? "{a:0" : "", object ? sep : "", object ? key : "",
                     object ? join : "", tokens[i].token, object ? "}" : "", array ? "]" : "", extra);
    CHECK(n > 0 && (size_t)n < sizeof(input));
    int m = snprintf(output, sizeof(output), "%s%s%s%s%s", array ? "[0," : "", object ? "{\"a\":0,\"k\":" : "", tokens[i].json,
                     object ? "}" : "", array ? "]" : "");
    CHECK(m > 0 && (size_t)m < sizeof(output));
    femu_gson_result_t result = femu_gson_read(femu_slice_from_cstr(input), &arena);
    if ((*extra == '/' || (extra[0] == ' ' && extra[1] == '!')) && strcmp(output, "null")) {
      CHECK(result.kind == FEMU_GSON_MALFORMED);
      CHECK(!strcmp(result.reason, "Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON"));
      CHECK(femu_slice_eq(result.path, femu_slice_from_cstr("$")));
      bool newline = strchr(gap, '\n') != NULL;
      size_t start = (bom ? 3U : 0U) + (newline ? strlen(gap) + (guard ? 5U : 0U) : 0U);
      CHECK(result.line == (newline ? 2U : 1U) && result.column == (size_t)n - strlen(extra) - start + (*extra == '/' ? 2U : 3U));
    } else {
      CHECK(result.kind == FEMU_GSON_VALUE && femu_slice_eq(result.json, femu_slice_from_cstr(output)));
    }
    femu_arena_reset_state(&arena);
    rows++;
  }
  CHECK(rows >= 12U && !ferror(fp));
  CHECK(fclose(fp) == 0);

  CHECK(femu_slice_eq(femu_gson_read(femu_slice_from_cstr("#first\r//second\n /**/ /*x*/ [ 'a' ]"), &arena).json, femu_slice_from_cstr("[\"a\"]")));
  CHECK(femu_slice_eq(femu_gson_read(femu_slice_from_cstr("#line\r"), &arena).json, femu_slice_from_cstr("null")));
  CHECK(femu_slice_eq(femu_gson_read(femu_slice_from_cstr("//\r\n#\n/**/null X"), &arena).json, femu_slice_from_cstr("null")));

  CHECK(femu_slice_eq(femu_gson_read(femu_slice_from_cstr("foo!"), &arena).json, femu_slice_from_cstr("\"foo!\"")));
  static const struct {
    const char *input, *reason, *path, *quoted;
    size_t line, column;
  } failures[] = {
    {"/*", "Unterminated comment", "$", "", 1, 3},
    {" \t//x\r\n/**/#y\n/*", "Unterminated comment", "$", "", 3, 3},
    {"\xef\xbb\xbf//a\n/*\xf0\x9f\x98\x80", "Unterminated comment", "$", "", 2, 4},
    {"/*\xf0\x9f\x98\x80", "Unterminated comment", "$", "", 1, 4},
    {" /*\n\xe3\x81\x82", "Unterminated comment", "$", "", 2, 1},
    {"\xef\xbb\xbf)]}'\n{a=>", "End of input", "$.a", "", 1, 10},
    {"{a:[1,}", "Expected value", "$.a[1]", "", 1, 7},
    {"{k:1,}", "Expected name", "$.k", "", 1, 7},
    {"{=1}", "Expected name", "$.", "", 1, 2},
    {"{a 1}", "Expected ':'", "$.a", "", 1, 5},
    {"{a:1 b:2}", "Unterminated object", "$.a", "", 1, 7},
    {"[1 2]", "Unterminated array", "$[1]", "", 1, 5},
    {";", "Unexpected value", "$", "", 1, 2},
    {"{'\\u0061':\"\\q\"}", "Invalid escape sequence", "$.a", "", 1, 14},
    {"'abc", "Unterminated string", "$", "", 1, 5},
    {"'x\\", "Unterminated escape sequence", "$", "", 1, 4},
    {"'\\u12", "Unterminated escape sequence", "$", "", 1, 4},
    {"'\\u12g4'", "Malformed Unicode escape \\u", "$", "12g4", 1, 4},
    {"'\\u12\xf0\x9f\x98\x80'", "Malformed Unicode escape \\u", "$", "12\xf0\x9f\x98\x80", 1, 4},
    {"{'\xf0\x9f\x98\x80'=1,", "End of input", "$.\xf0\x9f\x98\x80", "", 1, 9},
    {"[1,\n#x\n", "End of input", "$[1]", "", 3, 1},
    {"{'alpha\"beta\\ngamma'=", "End of input", "$.alpha\"beta\ngamma", "", 1, 22}
  };
  for (size_t i = 0U; i < sizeof(failures) / sizeof(failures[0]); i++) {
    femu_gson_result_t result = femu_gson_read(femu_slice_from_cstr(failures[i].input), &arena);
    CHECK(result.kind == (!strcmp(failures[i].reason, "End of input") ? FEMU_GSON_EOF : FEMU_GSON_MALFORMED));
    CHECK(!strcmp(result.reason, failures[i].reason) && result.line == failures[i].line && result.column == failures[i].column);
    CHECK(femu_slice_eq(result.path, femu_slice_from_cstr(failures[i].path)));
    CHECK(femu_slice_eq(result.quoted, femu_slice_from_cstr(failures[i].quoted)));
    femu_arena_reset_state(&arena);
  }
  static const char *const refused[] = {"'\\ud800'", "'\\udbff'", "'\\udc00'", "'\\ud800x'", "'\\ud800\\ud800'", "'\\u123\xf0\x9f\x98\x80'",
                                        "'\x1f'", "a\x1f", "{'\\ud800':"};
  for (size_t i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    CHECK(femu_gson_read(femu_slice_from_cstr(refused[i]), &arena).kind == FEMU_GSON_REFUSED);
    femu_arena_reset_state(&arena);
  }
  static const struct { const char *text; bool number; } numbers[] = {
    {"0", true}, {"-0", true}, {"0.0", true}, {"1e+4", true}, {"-12.3E-5", true}, {"1e400", true},
    {"-", false}, {"+1", false}, {"00", false}, {"-01", false}, {"01.2", false}, {"1.", false}, {".5", false},
    {"1e", false}, {"1e-", false}, {"2e+x", false}, {"3.4.5", false}, {"NaN", false}, {"Infinity", false}
  };
  for (size_t i = 0U; i < sizeof(numbers) / sizeof(numbers[0]); i++) {
    femu_slice_t word = femu_slice_from_cstr(numbers[i].text);
    uint32_t form = gson_word(word.ptr, word.len, false);
    CHECK(form == (numbers[i].number ? GSON_NUMBER_WORD : GSON_STRING_WORD));
    CHECK(gson_word(word.ptr, word.len, true) == GSON_STRING_WORD);
    femu_gson_result_t result = femu_gson_read(word, &arena);
    CHECK(result.kind == FEMU_GSON_VALUE);
    if (numbers[i].number) CHECK(femu_slice_eq(result.json, word));
    else {
      CHECK(result.json.len == word.len + 2U && result.json.ptr[0] == '"' && result.json.ptr[result.json.len - 1U] == '"');
      CHECK(!memcmp(result.json.ptr + 1U, word.ptr, word.len));
    }
    femu_arena_reset_state(&arena);
  }
  static const char plain[] = "abc'xyz\"def\\ghi\t";
  const uint8_t *bytes = (const uint8_t *)plain;
  CHECK(femu_gson_plain_end(bytes, sizeof(plain) - 1U, 0U, '\'') == 3U);
  CHECK(femu_gson_plain_end(bytes, sizeof(plain) - 1U, 0U, '"') == 7U);
  CHECK(femu_gson_plain_end(bytes, sizeof(plain) - 1U, 7U, '"') == 7U);
  CHECK(femu_gson_plain_end(bytes, sizeof(plain) - 1U, 8U, '"') == 11U);
  CHECK(femu_gson_plain_end(bytes, sizeof(plain) - 1U, 12U, '"') == 15U);
  CHECK(femu_gson_plain_end(bytes, 15U, 12U, '"') == 15U);
  const uint8_t run[] = {' ', 128U};
  CHECK(femu_gson_plain_end(run, sizeof(run), 0U, '"') == 1U);
  const uint8_t boundaries[] = {128U, 192U, 240U};
  CHECK(femu_gson_units(boundaries, 0U, 1U) == 0U && femu_gson_units(boundaries, 1U, 2U) == 1U && femu_gson_units(boundaries, 2U, 3U) == 2U);
  CHECK(femu_slice_eq(femu_gson_read(femu_slice_from_cstr(")]}'\n"), &arena).json, femu_slice_from_cstr("null")));
  CHECK(femu_gson_can_append(SIZE_MAX, SIZE_MAX, 0U));
  CHECK(femu_gson_can_append(SIZE_MAX, SIZE_MAX - 1U, 1U));
  CHECK(!femu_gson_can_append(SIZE_MAX, SIZE_MAX - 1U, 2U));
  CHECK(!femu_gson_can_append(0U, 1U, 0U));
  CHECK(femu_gson_output_capacity(FEMU_GSON_MAX_INPUT) == FEMU_GSON_GROWTH * FEMU_GSON_MAX_INPUT + 8U);
  CHECK(!femu_gson_output_capacity(FEMU_GSON_MAX_INPUT + 1U));
  CHECK(femu_gson_path_capacity(FEMU_GSON_MAX_INPUT + 1U, FEMU_GSON_MAX_INPUT) == 51226U);
  CHECK(!femu_gson_path_capacity(FEMU_GSON_MAX_INPUT + 2U, 0U));
  CHECK(!femu_gson_path_capacity(1U, SIZE_MAX));
  uint8_t text[FEMU_GSON_MAX_INPUT + 1U];
  memset(text, '[', sizeof(text));
  CHECK(femu_gson_read(femu_slice_from_bytes(text, sizeof(text)), &arena).kind == FEMU_GSON_REFUSED);
  femu_gson_result_t deep = femu_gson_read(femu_slice_from_bytes(text, FEMU_GSON_MAX_INPUT), &arena);
  CHECK(deep.kind == FEMU_GSON_EOF && deep.path.len == 1U + 3U * FEMU_GSON_MAX_INPUT && deep.column == FEMU_GSON_MAX_INPUT + 1U);
  femu_arena_destroy(&arena);
  CHECK(femu_arena_init_bounded(&arena, 4096U, 4096U));
  CHECK(femu_gson_read(femu_slice_from_bytes(text, FEMU_GSON_MAX_INPUT), &arena).kind == FEMU_GSON_OOM);
  femu_arena_destroy(&arena);
}
