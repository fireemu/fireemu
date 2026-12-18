#include "femu_serde_json.h"

static FEMU_TEST_NOINLINE void test_serde_diagnostics(void) {
  static const struct {
    const char *input;
    femu_serde_code_t code;
    femu_serde_category_t category;
    size_t at, line, column;
    const char *display;
  } cases[] = {
    {"", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 0, 1, 0, "EOF while parsing a value at line 1 column 0"},
    {"[\n", FEMU_SERDE_EOF_WHILE_PARSING_LIST, FEMU_SERDE_EOF, 2, 2, 0, "EOF while parsing a list at line 2 column 0"},
    {"{\r\n", FEMU_SERDE_EOF_WHILE_PARSING_OBJECT, FEMU_SERDE_EOF, 3, 2, 0, "EOF while parsing an object at line 2 column 0"},
    {"\"a", FEMU_SERDE_EOF_WHILE_PARSING_STRING, FEMU_SERDE_EOF, 2, 1, 2, "EOF while parsing a string at line 1 column 2"},
    {"t\n", FEMU_SERDE_EXPECTED_SOME_IDENT, FEMU_SERDE_SYNTAX, 2, 2, 0, "expected ident at line 2 column 0"},
    {"\r\n\"é\"!", FEMU_SERDE_TRAILING_CHARACTERS, FEMU_SERDE_SYNTAX, 7, 2, 5, "trailing characters at line 2 column 5"},
    {"\"\xe2\x82\"", FEMU_SERDE_INVALID_UNICODE_CODE_POINT, FEMU_SERDE_SYNTAX, 2, 1, 2, "invalid unicode code point at line 1 column 2"},
    {"{ \"a\" 1}", FEMU_SERDE_EXPECTED_COLON, FEMU_SERDE_SYNTAX, 7, 1, 7, "expected `:` at line 1 column 7"},
    {"t", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 1, 1, 1, "EOF while parsing a value at line 1 column 1"},
    {"tru", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 3, 1, 3, "EOF while parsing a value at line 1 column 3"},
    {"-", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 1, 1, 1, "EOF while parsing a value at line 1 column 1"},
    {"-x", FEMU_SERDE_INVALID_NUMBER, FEMU_SERDE_SYNTAX, 2, 1, 2, "invalid number at line 1 column 2"},
    {"00", FEMU_SERDE_INVALID_NUMBER, FEMU_SERDE_SYNTAX, 2, 1, 2, "invalid number at line 1 column 2"},
    {"0.", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 2, 1, 2, "EOF while parsing a value at line 1 column 2"},
    {"1.x", FEMU_SERDE_INVALID_NUMBER, FEMU_SERDE_SYNTAX, 3, 1, 3, "invalid number at line 1 column 3"},
    {"1e", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 2, 1, 2, "EOF while parsing a value at line 1 column 2"},
    {"1e?", FEMU_SERDE_INVALID_NUMBER, FEMU_SERDE_SYNTAX, 3, 1, 3, "invalid number at line 1 column 3"},
    {"1e2147483648", FEMU_SERDE_NUMBER_OUT_OF_RANGE, FEMU_SERDE_SYNTAX, 12, 1, 12, "number out of range at line 1 column 12"},
    {"\"\x1f", FEMU_SERDE_CONTROL_CHARACTER_WHILE_PARSING_STRING, FEMU_SERDE_SYNTAX, 2, 1, 2, "control character (\\u0000-\\u001F) found while parsing a string at line 1 column 2"},
    {"\"\\", FEMU_SERDE_EOF_WHILE_PARSING_STRING, FEMU_SERDE_EOF, 2, 1, 2, "EOF while parsing a string at line 1 column 2"},
    {"\"\\x", FEMU_SERDE_INVALID_ESCAPE, FEMU_SERDE_SYNTAX, 3, 1, 3, "invalid escape at line 1 column 3"},
    {"\"\\u", FEMU_SERDE_EOF_WHILE_PARSING_STRING, FEMU_SERDE_EOF, 3, 1, 3, "EOF while parsing a string at line 1 column 3"},
    {"\"\\u000", FEMU_SERDE_EOF_WHILE_PARSING_STRING, FEMU_SERDE_EOF, 6, 1, 6, "EOF while parsing a string at line 1 column 6"},
    {"\"\\u000x", FEMU_SERDE_INVALID_ESCAPE, FEMU_SERDE_SYNTAX, 7, 1, 7, "invalid escape at line 1 column 7"},
    {"\"\\udc00", FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE, FEMU_SERDE_SYNTAX, 7, 1, 7, "lone leading surrogate in hex escape at line 1 column 7"},
    {"\"\\ud800", FEMU_SERDE_EOF_WHILE_PARSING_STRING, FEMU_SERDE_EOF, 7, 1, 7, "EOF while parsing a string at line 1 column 7"},
    {"\"\\ud800x", FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE, FEMU_SERDE_SYNTAX, 8, 1, 8, "unexpected end of hex escape at line 1 column 8"},
    {"\"\\ud800\\", FEMU_SERDE_EOF_WHILE_PARSING_STRING, FEMU_SERDE_EOF, 8, 1, 8, "EOF while parsing a string at line 1 column 8"},
    {"\"\\ud800\\x", FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE, FEMU_SERDE_SYNTAX, 9, 1, 9, "unexpected end of hex escape at line 1 column 9"},
    {"\"\\ud800\\u0000", FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE, FEMU_SERDE_SYNTAX, 13, 1, 13, "lone leading surrogate in hex escape at line 1 column 13"},
    {"[1,", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 3, 1, 3, "EOF while parsing a value at line 1 column 3"},
    {"[1,]", FEMU_SERDE_TRAILING_COMMA, FEMU_SERDE_SYNTAX, 4, 1, 4, "trailing comma at line 1 column 4"},
    {"[1 2]", FEMU_SERDE_EXPECTED_LIST_COMMA_OR_END, FEMU_SERDE_SYNTAX, 4, 1, 4, "expected `,` or `]` at line 1 column 4"},
    {"{1", FEMU_SERDE_KEY_MUST_BE_A_STRING, FEMU_SERDE_SYNTAX, 2, 1, 2, "key must be a string at line 1 column 2"},
    {"{\"a\"", FEMU_SERDE_EOF_WHILE_PARSING_OBJECT, FEMU_SERDE_EOF, 4, 1, 4, "EOF while parsing an object at line 1 column 4"},
    {"{\"a\":", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 5, 1, 5, "EOF while parsing a value at line 1 column 5"},
    {"{\"a\":1,", FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, 7, 1, 7, "EOF while parsing a value at line 1 column 7"},
    {"{\"a\":1,}", FEMU_SERDE_TRAILING_COMMA, FEMU_SERDE_SYNTAX, 8, 1, 8, "trailing comma at line 1 column 8"},
    {"{\"a\":1,x", FEMU_SERDE_KEY_MUST_BE_A_STRING, FEMU_SERDE_SYNTAX, 8, 1, 8, "key must be a string at line 1 column 8"},
    {"{\"a\":1 x", FEMU_SERDE_EXPECTED_OBJECT_COMMA_OR_END, FEMU_SERDE_SYNTAX, 8, 1, 8, "expected `,` or `}` at line 1 column 8"},
    {"?", FEMU_SERDE_EXPECTED_SOME_VALUE, FEMU_SERDE_SYNTAX, 1, 1, 1, "expected value at line 1 column 1"},
    {"99999999999999999999999999999999999999999999999999999999999e999", FEMU_SERDE_NUMBER_OUT_OF_RANGE, FEMU_SERDE_SYNTAX, 63, 1, 63, "number out of range at line 1 column 63"},
    {"999999999999999999999999999999999999999999999999999999999999e999", FEMU_SERDE_NUMBER_OUT_OF_RANGE, FEMU_SERDE_SYNTAX, 64, 1, 64, "number out of range at line 1 column 64"},
  };
  femu_serde_diag_t d;
  char buf[FEMU_SERDE_MESSAGE_SIZE];
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    femu_slice_t input = femu_slice_from_cstr(cases[i].input);
    CHECK(!femu_serde_json_validate(input, &d));
    CHECK(d.code == cases[i].code && d.category == cases[i].category);
    CHECK(d.byte_position == cases[i].at && d.line == cases[i].line && d.column == cases[i].column);
    femu_json_render_serde(&d, buf, sizeof buf);
    CHECK(strcmp(buf, cases[i].display) == 0);
    CHECK(!femu_serde_json_check(input, buf) && strcmp(buf, cases[i].display) == 0);
  }
  /* A closing bracket outside the slice must not change EOF into a trailing comma. */
  CHECK(!femu_serde_json_validate(femu_slice_from_bytes((const uint8_t *)"[1,]", 3), &d));
  CHECK(d.code == FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
  const char *invalid[] = {"1e/", "1e:", "\"\\udfff\"", "\"\\ud800\\udbff\"", "\"\\ud800\\ue000\""};
  for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
    CHECK(!femu_serde_json_validate(femu_slice_from_cstr(invalid[i]), &d));
    CHECK(d.code == (i < 2 ? FEMU_SERDE_INVALID_NUMBER : FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE));
  }
  const char *valid[] = {"1e0", "\"\\udbff\\udfff\"", "\"\\ue000\"", "1", "-1", "true", "0.1", "1e2", "\" \"", "\"\\ud800\\udc00\"", "{}", "{\"a\":1}", "[1,2]"};
  for (size_t i = 0; i < sizeof valid / sizeof valid[0]; i++) {
    CHECK(femu_serde_json_validate(femu_slice_from_cstr(valid[i]), &d));
  }
  CHECK(!femu_serde_json_validate(femu_slice_from_cstr("{\"a\"!"), &d));
  d.line = 0;
  femu_json_render_serde(&d, buf, sizeof buf);
  CHECK(strcmp(buf, "expected `:`") == 0);
  femu_json_render_serde(&d, buf, 4);
  CHECK(strcmp(buf, "exp") == 0);
  femu_json_render_serde(&d, buf, 0);
  CHECK(strcmp(buf, "exp") == 0);
  char nested[257];
  memset(nested, '[', 128);
  memset(nested + 128, ']', 128);
  nested[256] = 0;
  CHECK(!femu_serde_json_validate(femu_slice_from_cstr(nested), &d));
  CHECK(d.code == FEMU_SERDE_RECURSION_LIMIT_EXCEEDED && d.byte_position == 128 && d.column == 128);
  nested[255] = 0;
  CHECK(femu_serde_json_check(femu_slice_from_cstr(nested + 1), buf));
  CHECK(strcmp(buf, "exp") == 0);
  /* The overflow check reads the number in place: no copy, so no length makes it fail open. */
  char number[401];
  memset(number, '9', 400);
  number[400] = 0;
  CHECK(!femu_serde_json_validate(femu_slice_from_cstr(number), &d));
  CHECK(d.code == FEMU_SERDE_NUMBER_OUT_OF_RANGE && d.column == 400);
  number[59] = 'e';
  number[63] = 0;
  CHECK(!femu_serde_json_validate(femu_slice_from_cstr(number), &d));
  number[59] = '9';
  number[60] = 'e';
  number[63] = '9';
  number[64] = 0;
  CHECK(!femu_serde_json_validate(femu_slice_from_cstr(number), &d));
  CHECK(d.code == FEMU_SERDE_NUMBER_OUT_OF_RANGE);
  number[60] = '9';
  number[61] = 'e';
  number[62] = '-';
  CHECK(femu_serde_json_validate(femu_slice_from_cstr(number), &d));
}
