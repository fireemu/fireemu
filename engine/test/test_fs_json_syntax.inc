/* Firestore REST JSON syntax parser and route diagnostics unit tests. */

#include "femu_firestore_admin.h"
#include "femu_fs_json_syntax.h"
#include "femu_json_esf.h"

static void fs_js_check_refusal(femu_arena_t *arena, const uint8_t *bytes, size_t len, bool official, const char *want) {
  femu_arena_reset_state(arena);
  femu_json_val_t val;
  femu_json_esf_error_t diag;
  femu_slice_t input = femu_slice_from_bytes(bytes, len);
  femu_slice_t message = {0};
  femu_json_esf_status_t st = femu_json_esf_parse(input, official, arena, &val, &diag);
  if (st == FEMU_JSON_ESF_ERR_SYNTAX) CHECK(femu_json_esf_render(&diag, input, arena, &message));
  if (st != FEMU_JSON_ESF_ERR_SYNTAX || !femu_slice_eq(message, femu_slice_from_cstr(want))) {
    fprintf(stderr, "refusal mismatch (official=%d): st=%d got=[%.*s] want=[%s]\n",
            (int)official, (int)st, (int)message.len,
            message.ptr ? (const char *)message.ptr : "", want);
  }
  CHECK(st == FEMU_JSON_ESF_ERR_SYNTAX);
  CHECK(femu_slice_eq(message, femu_slice_from_cstr(want)));
}

static FEMU_TEST_NOINLINE void test_fs_json_syntax_parser(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_json_val_t val;

  femu_json_esf_error_t diag;
  femu_slice_t input = femu_slice_from_cstr("[1");
  FILE *cases = fopen("verification/pict/esf-batch.tsv", "r");
  char text[4140];
  CHECK(cases && fgets(text, sizeof(text), cases));
  unsigned quote, len, suffix, rows = 0;
  while (cases && fscanf(cases, "%u%u%u", &quote, &len, &suffix) == 3) {
    const char *encoded[] = {"", "\\n", "\\u0041\\ud83d\\ude00", "é", "\x01"};
    const char *decoded[] = {"", "\n", "A😀", "é", "\x01"};
    CHECK(len <= 4096U && suffix < 5U);
    if (len > 4096U || suffix >= 5U) break;
    text[0] = (char)quote;
    memset(text + 1, 'x', len);
    snprintf(text + len + 1, sizeof(text) - len - 1, "%s%c", encoded[suffix], quote);
    femu_arena_reset_state(&arena);
    CHECK(femu_json_esf_parse(femu_slice_from_cstr(text), false, &arena, &val, &diag) == FEMU_JSON_ESF_OK);
    CHECK(val.kind == FEMU_JSON_STRING && val.u.str_val.len == len + strlen(decoded[suffix]) &&
          !memcmp(val.u.str_val.ptr, text + 1, len) && !strcmp((const char *)val.u.str_val.ptr + len, decoded[suffix]));
    rows++;
  }
  if (cases) fclose(cases);
  CHECK(rows >= 40U);
  const char *bad[] = {"\"0123456789abcdef", "\"0123456789abcdef\\q\"", "\"0123456789abcdef\xff\""};
  for (size_t k = 0; k < 3; k++) {
    CHECK(femu_json_esf_parse(femu_slice_from_cstr(bad[k]), true, &arena, &val, &diag) == FEMU_JSON_ESF_ERR_SYNTAX);
    CHECK(diag.kind == (k == 0 ? FEMU_JSON_ESF_QUOTE : k == 1 ? FEMU_JSON_ESF_ESCAPE : FEMU_JSON_ESF_UTF8));
    CHECK(k == 2 ? !diag.has_position : diag.has_position && diag.position == 17U);
  }
  CHECK(femu_json_esf_parse(input, false, &arena, &val, &diag) == FEMU_JSON_ESF_ERR_SYNTAX);
  CHECK(diag.kind == FEMU_JSON_ESF_ARRAY_SEPARATOR && diag.has_position);
  CHECK(diag.position == 2U && diag.context_start == 1U && diag.eof_prefix);
  femu_slice_t message;
  CHECK(femu_json_esf_render(&diag, input, &arena, &message));
  CHECK(femu_slice_eq(message, femu_slice_from_cstr("Invalid JSON payload received. Unexpected end of string. Expected , or ] after array value.\n1\n ^")));
  CHECK(femu_json_esf_render_storage_eof(femu_slice_from_cstr("invalid-json"), &arena, &message));
  CHECK(femu_slice_eq(message, femu_slice_from_cstr("Parse Error: Unexpected end of string. Expected : between key:value pair.\ninvalid-json\n            ^")));
  CHECK(femu_json_esf_render_storage_eof((femu_slice_t){0}, &arena, &message));
  CHECK(femu_slice_eq(message, femu_slice_from_cstr("Parse Error: Unexpected end of string. Expected an object key or }.\n\n^")));
  femu_arena_t tiny;
  CHECK(femu_arena_init_bounded(&tiny, 1U, 1U));
  CHECK(!femu_json_esf_render(&diag, input, &tiny, &message));
  CHECK(femu_json_esf_parse(input, false, &tiny, &val, &diag) == FEMU_JSON_ESF_ERR_OOM);
  CHECK(femu_json_esf_parse(femu_slice_from_cstr("}"), false, &tiny, &val, NULL) ==
        FEMU_JSON_ESF_ERR_SYNTAX);
  CHECK(femu_json_esf_parse(femu_slice_from_cstr("}"), false, &tiny, &val, &diag) ==
        FEMU_JSON_ESF_ERR_SYNTAX);
  CHECK(!femu_json_esf_render(&diag, femu_slice_from_cstr("}"), &tiny, &message));
  CHECK(!femu_json_esf_render_storage_eof(femu_slice_from_cstr("x"), &tiny, &message));
  char decimal[255];
  memset(decimal, '0', sizeof(decimal));
  decimal[0] = '1';
  decimal[1] = '.';
  input = femu_slice_from_bytes((const uint8_t *)decimal, sizeof(decimal));
  CHECK(femu_json_esf_parse(input, false, &tiny, &val, NULL) == FEMU_JSON_ESF_OK);
  CHECK(val.kind == FEMU_JSON_DOUBLE && val.u.double_val == 1.0);
  femu_arena_destroy(&tiny);
  diag.kind = (femu_json_esf_kind_t)(FEMU_JSON_ESF_TRAILING + 1);
  CHECK(!femu_json_esf_render(&diag, input, &arena, &message));
  CHECK(femu_json_esf_parse(femu_slice_from_cstr("-0"), false, &arena, &val, NULL) == FEMU_JSON_ESF_OK);
  CHECK(val.kind == FEMU_JSON_INT64 && val.u.int64_val == 0);
  CHECK(femu_json_esf_visit_ex(femu_slice_from_cstr("-0"), false, true, &arena, &val, NULL, NULL, NULL) == FEMU_JSON_ESF_OK);
  CHECK(val.kind == FEMU_JSON_DOUBLE && val.u.double_val == 0.0 && signbit(val.u.double_val));
  CHECK(femu_json_esf_visit_ex(femu_slice_from_cstr("-1"), false, true, &arena, &val, NULL, NULL, NULL) == FEMU_JSON_ESF_OK);
  CHECK(val.kind == FEMU_JSON_INT64 && val.u.int64_val == -1);
  CHECK(femu_json_esf_parse(femu_slice_from_cstr("9223372036854775807"), false, &arena, &val, NULL) == FEMU_JSON_ESF_OK);
  CHECK(val.kind == FEMU_JSON_INT64 && val.u.int64_val == INT64_MAX);
  CHECK(femu_json_esf_parse(femu_slice_from_cstr("9223372036854775808"), false, &arena, &val, NULL) == FEMU_JSON_ESF_OK);
  CHECK(val.kind == FEMU_JSON_UINT64 && val.u.uint64_val == (uint64_t)INT64_MAX + 1U);

  /* Recorded refusals matching json_syntax.rs tests. */
  static const struct {
    const char *body;
    const char *expected;
  } kRefusals[] = {
      {"not json", "Invalid JSON payload received. Unexpected token.\nnot json\n^"},
      {"{not json", "Invalid JSON payload received. Expected : between key:value pair.\n{not json\n     ^"},
      {"{\"structuredQuery\":", "Invalid JSON payload received. Unexpected end of string. Expected a value.\n\n^"},
      {"[,]", "Invalid JSON payload received. Unexpected token.\n,]\n^"},
      {"{\"a\": #1}", "Invalid JSON payload received. Expected a value.\n#1}\n^"},
      {"[1", "Invalid JSON payload received. Unexpected end of string. Expected , or ] after array value.\n1\n ^"},
      {"{\"structuredPipeline\":{\"pipeline\":{\"stag", "Invalid JSON payload received. Closing quote expected in string.\n\n^"},
      {"{,}", "Invalid JSON payload received. Expected an object key or }.\n{,}\n ^"},
      {"{true: 1}", "Invalid JSON payload received. Expected an object key or }.\n{true: 1}\n     ^"},
      {"{false: 1}", "Invalid JSON payload received. Expected an object key or }.\n{false: 1}\n      ^"},
      {"{null: 1}", "Invalid JSON payload received. Expected an object key or }.\n{null: 1}\n     ^"},
      {"{\"a\" 1}", "Invalid JSON payload received. Expected : between key:value pair.\n{\"a\" 1}\n     ^"},
      {"{\"a\": 1 2}", "Invalid JSON payload received. Expected , or } after key:value pair.\n{\"a\": 1 2}\n        ^"},
      {"[1 2]", "Invalid JSON payload received. Expected , or ] after array value.\n[1 2]\n   ^"},
      {"{} x", "Invalid JSON payload received. Parsing terminated before end of input.\n{} x\n   ^"},
      {"[01]", "Invalid JSON payload received. Octal/hex numbers are not valid JSON values.\n[01]\n ^"},
      {"[-01]", "Invalid JSON payload received. Octal/hex numbers are not valid JSON values.\n[-01]\n ^"},
      {"[0x1]", "Invalid JSON payload received. Octal/hex numbers are not valid JSON values.\n[0x1]\n ^"},
      {"[0x1e2]", "Invalid JSON payload received. Unable to parse number.\n[0x1e2]\n ^"},
      {"[1-2]", "Invalid JSON payload received. Unable to parse number.\n[1-2]\n ^"},
      {"[-]", "Invalid JSON payload received. Unable to parse number.\n[-]\n ^"},
      {"[1e999]", "Invalid JSON payload received. Number exceeds the range of double.\n[1e999]\n ^"},
      {"[\"\\u12", "Invalid JSON payload received. Illegal hex string.\n\"\\u12\n ^"},
      {"[\"\\u12\"]", "Invalid JSON payload received. Invalid escape sequence.\n[\"\\u12\"]\n  ^"},
      {"[\"\\uzzzz\"]", "Invalid JSON payload received. Invalid escape sequence.\n[\"\\uzzzz\"]\n  ^"},
      {"[\"\\ud800x\"]", "Invalid JSON payload received. Missing low surrogate.\n\"\\ud800x\"]\n ^"},
      {"[\"\\ud800\"]", "Invalid JSON payload received. Missing low surrogate.\n\"\\ud800\"]\n ^"},
      {"[\"\\ud800\\u0041\"]", "Invalid JSON payload received. Invalid low surrogate.\n[\"\\ud800\\u0041\"]\n  ^"},
      {"[\"\\ud800\\uzzzz\"]", "Invalid JSON payload received. Invalid escape sequence.\n[\"\\ud800\\uzzzz\"]\n  ^"},
      {"[\"\\udc00\"]", "Invalid JSON payload received. Invalid unicode code point.\n[\"\\udc00\"]\n  ^"},
      {"{", "Invalid JSON payload received. Unexpected end of string. Expected an object key or }.\n\n^"},
      {"{\"a\"", "Invalid JSON payload received. Unexpected end of string. Expected : between key:value pair.\n\n^"},
      {"", "Invalid JSON payload received. Unexpected end of string. Expected a value.\n\n^"},
      {" \t\n\x0b\x0c\r", "Invalid JSON payload received. Unexpected end of string. Expected a value.\n\n^"},
  };
  for (size_t i = 0U; i < sizeof(kRefusals) / sizeof(kRefusals[0]); i++) {
    fs_js_check_refusal(&arena, (const uint8_t *)kRefusals[i].body, strlen(kRefusals[i].body), false,
                        kRefusals[i].expected);
  }

  /* 20-byte window on each side. */
  char long_num[128];
  snprintf(long_num, sizeof(long_num), "{\"k\": %.40s, x}", "1111111111111111111111111111111111111111");
  fs_js_check_refusal(&arena, (const uint8_t *)long_num, strlen(long_num), false,
                      "Invalid JSON payload received. Expected : between key:value pair.\n"
                      "11111111111111111, x}\n"
                      "                    ^");

  /* Lenient grammar: bare keys, single quotes, trailing commas, \v, unknown escapes, surrogate pairs, numbers. */
  femu_arena_reset_state(&arena);
  static const char kLenient[] =
      "{structuredQuery: {limit: 3,}, nullValue: 'it\\'s', trueish: 1, $k_1: \"a\tb\\q\\v\\u00e9\\ud83d\\ude00\","
      " nums: [-0, -12, 18446744073709551615, 1e2, 1.5, 1., -.5, 01.5,]}";
  CHECK(femu_json_esf_parse(femu_slice_from_cstr(kLenient), false, &arena, &val, &diag) ==
        FEMU_JSON_ESF_OK);
  CHECK(val.kind == FEMU_JSON_OBJECT);
  const femu_json_val_t *v_null = femu_json_object_get(&val, femu_slice_from_cstr("nullValue"));
  CHECK(v_null != NULL && v_null->kind == FEMU_JSON_STRING &&
        femu_slice_eq(v_null->u.str_val, femu_slice_from_cstr("it's")));
  const femu_json_val_t *v_k1 = femu_json_object_get(&val, femu_slice_from_cstr("$k_1"));
  CHECK(v_k1 != NULL && v_k1->kind == FEMU_JSON_STRING &&
        femu_slice_eq(v_k1->u.str_val, femu_slice_from_cstr("a\tbq\x0b\xc3\xa9\xf0\x9f\x98\x80")));
  const femu_json_val_t *v_nums = femu_json_object_get(&val, femu_slice_from_cstr("nums"));
  CHECK(v_nums != NULL && v_nums->kind == FEMU_JSON_ARRAY && v_nums->u.array_val.count == 8U);
  CHECK(v_nums->u.array_val.items[0].kind == FEMU_JSON_INT64 && v_nums->u.array_val.items[0].u.int64_val == 0LL);
  CHECK(v_nums->u.array_val.items[1].kind == FEMU_JSON_INT64 && v_nums->u.array_val.items[1].u.int64_val == -12LL);
  CHECK(v_nums->u.array_val.items[2].kind == FEMU_JSON_UINT64 &&
        v_nums->u.array_val.items[2].u.uint64_val == 18446744073709551615ULL);
  CHECK(v_nums->u.array_val.items[3].kind == FEMU_JSON_DOUBLE && v_nums->u.array_val.items[3].u.double_val == 100.0);
  CHECK(v_nums->u.array_val.items[4].kind == FEMU_JSON_DOUBLE && v_nums->u.array_val.items[4].u.double_val == 1.5);
  CHECK(v_nums->u.array_val.items[5].kind == FEMU_JSON_DOUBLE && v_nums->u.array_val.items[5].u.double_val == 1.0);
  CHECK(v_nums->u.array_val.items[6].kind == FEMU_JSON_DOUBLE && v_nums->u.array_val.items[6].u.double_val == -0.5);
  CHECK(v_nums->u.array_val.items[7].kind == FEMU_JSON_DOUBLE && v_nums->u.array_val.items[7].u.double_val == 1.5);

  /* Duplicate keys preserve first source order for femu_json_parsed_member_source_cmp and last value. */
  femu_arena_reset_state(&arena);
  static const char kDups[] = "{'\\u007a': 'first', a: 'a', '\\u007a': 'last'}";
  CHECK(femu_json_esf_parse(femu_slice_from_cstr(kDups), false, &arena, &val, &diag) ==
        FEMU_JSON_ESF_OK);
  CHECK(val.kind == FEMU_JSON_OBJECT && val.u.object_val.count == 2U);
  const femu_json_val_t *vz = femu_json_object_get(&val, femu_slice_from_cstr("z"));
  CHECK(vz != NULL && vz->kind == FEMU_JSON_STRING && femu_slice_eq(vz->u.str_val, femu_slice_from_cstr("last")));
  femu_json_member_t ordered[2] = {val.u.object_val.members[0], val.u.object_val.members[1]};
  qsort(ordered, 2U, sizeof(ordered[0]), femu_json_parsed_member_source_cmp);
  CHECK(femu_slice_eq(ordered[0].key, femu_slice_from_cstr("z")));
  CHECK(femu_slice_eq(ordered[1].key, femu_slice_from_cstr("a")));

  /* Official grammar: no trailing comma, no unknown escapes, no \v, trailing input ignored. */
  femu_arena_reset_state(&arena);
  CHECK(femu_json_esf_parse(femu_slice_from_cstr("{a: 'x', b: [1]} trailing"), true, &arena, &val, &diag) ==
        FEMU_JSON_ESF_OK);
  fs_js_check_refusal(&arena, (const uint8_t *)"{\"a\": 1,}", 9U, true,
                      "Invalid JSON payload received. Expected an object key.\n{\"a\": 1,}\n        ^");
  fs_js_check_refusal(&arena, (const uint8_t *)"[1,]", 4U, true,
                      "Invalid JSON payload received. Expected a value.\n[1,]\n   ^");
  fs_js_check_refusal(&arena, (const uint8_t *)"{\"a\": \"\\q\"}", 11U, true,
                      "Invalid JSON payload received. Invalid escape sequence.\n{\"a\": \"\\q\"}\n       ^");
  fs_js_check_refusal(&arena, (const uint8_t *)"{\"a\": \"\\v\"}", 11U, true,
                      "Invalid JSON payload received. Invalid escape sequence.\n{\"a\": \"\\v\"}\n       ^");

  /* Non-UTF-8 string bytes fail without position. */
  static const uint8_t kBadUtf8[] = {'[', '"', 0xffU, '"', ']'};
  fs_js_check_refusal(&arena, kBadUtf8, sizeof(kBadUtf8), false,
                      "Invalid JSON payload received. Encountered non UTF-8 code points.");

  input = femu_slice_from_bytes(kBadUtf8, sizeof(kBadUtf8));
  CHECK(femu_json_esf_parse(input, false, &arena, &val, &diag) == FEMU_JSON_ESF_ERR_SYNTAX);
  CHECK(diag.kind == FEMU_JSON_ESF_UTF8 && !diag.has_position && !diag.eof_prefix);

  /* Depth limit 100 vs 101, and long UTF-8 key echo truncation at char boundary. */
  char deep101[102];
  memset(deep101, '[', 101U);
  deep101[101] = '\0';
  fs_js_check_refusal(&arena, (const uint8_t *)deep101, 101U, false,
                      "Invalid JSON payload received. Message too deep. Max recursion depth reached for key ''");

  /* 600 two-byte UTF-8 chars ("é" = 0xC3 0xA9 -> 1200 bytes > 1024) at depth 99 -> echoes 1024 bytes + "...". */
  char long_key_body[2048];
  size_t pos = 0U;
  for (size_t i = 0U; i < 99U; i++) long_key_body[pos++] = '[';
  long_key_body[pos++] = '{';
  long_key_body[pos++] = '"';
  for (size_t i = 0U; i < 600U; i++) {
    long_key_body[pos++] = (char)0xc3;
    long_key_body[pos++] = (char)0xa9;
  }
  long_key_body[pos++] = '"';
  long_key_body[pos++] = ':';
  long_key_body[pos++] = '[';
  long_key_body[pos++] = '1';
  long_key_body[pos++] = ']';
  long_key_body[pos++] = '}';
  femu_arena_reset_state(&arena);
  input = femu_slice_from_bytes((const uint8_t *)long_key_body, pos);
  CHECK(femu_json_esf_parse(input, false, &arena, &val, &diag) == FEMU_JSON_ESF_ERR_SYNTAX);
  CHECK(diag.kind == FEMU_JSON_ESF_DEPTH && !diag.has_position && !diag.eof_prefix);
  CHECK(diag.depth_key.len == 1200U && memcmp(diag.depth_key.ptr, long_key_body + 101U, 1200U) == 0);
  CHECK(femu_json_esf_render(&diag, input, &arena, &message));
  CHECK(message.len < 1200U);
  CHECK(femu_utf8_validate(message.ptr, message.len));
  CHECK(memcmp(message.ptr + message.len - 4U, "...'", 4U) == 0);

  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_fs_rest_json_syntax_routes(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;

  /* Every Firestore REST route returns the frontend syntax diagnostic with code,message,status order.
   * Only :runQuery, :runAggregationQuery, and :executePipeline wrap syntax errors in a JSON array;
   * :batchGet returns a single error object (matching serve.rs `request_body`). */
  static const struct {
    const char *method;
    const char *path;
    const char *body;
    const char *expected;
  } kCases[] = {
      {"PATCH", FSC_DOCS "/c/d", "{\"fields\":",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected a value.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":commit", "{\"writes\":[}",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected token.\\n}\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":runQuery", "{x",
       "[{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected : between key:value pair.\\nx\\n ^\",\"status\":\"INVALID_ARGUMENT\"}}]"},
      {"POST", FSC_DOCS "/c", "not json",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected token.\\nnot json\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":batchGet", "{\"documents\":[1,}",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected token.\\n}\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":beginTransaction", "{",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected an object key or }.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":rollback", "{",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected an object key or }.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":runAggregationQuery", "[",
       "[{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected a value or ] within an array.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}]"},
      {"POST", FSC_DOCS ":listCollectionIds", "{",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected an object key or }.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":batchWrite", "{\"writes\":",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected a value.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":partitionQuery", "{",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected an object key or }.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":commit", "   \t\r\n",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected a value.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"},
      {"POST", FSC_DOCS ":commit", "{} trailing",
       "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Parsing terminated before end of input.\\n{} trailing\\n   ^\",\"status\":\"INVALID_ARGUMENT\"}}"},
  };

  for (int prof = 0; prof < 2; prof++) {
    femu_profile_set(&svc.profile, prof == 0 ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT);
    for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
      femu_arena_reset_state(&arena);
      uint16_t st = fsc_req(&svc, &arena, now, kCases[i].method, kCases[i].path, "", "owner", kCases[i].body, &rb);
      if (st != 400U || !fsc_is(rb, kCases[i].expected)) {
        fprintf(stderr, "syntax case %zu (prof=%d) %s %s: status=%u got=%.*s want=%s\n",
                i, prof, kCases[i].method, kCases[i].path, (unsigned)st, (int)rb.len, (const char *)rb.ptr,
                kCases[i].expected);
      }
      CHECK(st == 400U);
      CHECK(fsc_is(rb, kCases[i].expected));
    }
  }

  /* Admin REST routes also refuse malformed JSON before auth/route handling. */
  {
    femu_arena_reset_state(&arena);
    uint16_t st = 0U;
    bool mutated = false;
    bool handled = femu_fs_admin_http1(
        &svc, femu_slice_from_cstr("POST"), femu_slice_from_cstr("/v1/projects/p1/databases"),
        femu_slice_from_cstr("databaseId=db1"), femu_slice_from_cstr("{\"type\":"),
        femu_slice_from_cstr("Bearer owner"), now, &arena, &st, &rb, &mutated);
    CHECK(handled && st == 400U && !mutated);
    CHECK(fsc_is(rb, "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected end of string. Expected a value.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}"));
  }

  /* Lenient grammar accepted: bare keys, single quotes, trailing commas. */
  femu_profile_set(&svc.profile, FEMU_PROFILE_STRICT);
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", "owner",
                "{structuredQuery: {from: [{collectionId: 'items',},], limit: 1,},}", &rb) == 200U);

  /* :executePipeline: emulator uses official grammar ("Payload isn't valid for request." except max depth),
   * strict uses production grammar with recorded refusal gate (400 for recorded rawBody, 501 otherwise). */
  femu_profile_set(&svc.profile, FEMU_PROFILE_EMULATOR);
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{", &rb) == 400U);
  CHECK(fsc_is(rb, "[{\"error\":{\"code\":400,\"message\":\"Payload isn't valid for request.\",\"status\":\"INVALID_ARGUMENT\"}}]"));
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"a\":1,}", &rb) == 400U);
  CHECK(fsc_is(rb, "[{\"error\":{\"code\":400,\"message\":\"Payload isn't valid for request.\",\"status\":\"INVALID_ARGUMENT\"}}]"));
  /* Official emulator grammar accepts bare keys and trailing text on :executePipeline, then Standard edition
   * answers plain-text 404 Not Found (matching rest/mod.rs:1572). */
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"a\": 1} trailing", &rb) == 404U);
  CHECK(fsc_is(rb, "Not Found\n"));
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{a: 'x'}", &rb) == 404U);
  CHECK(fsc_is(rb, "Not Found\n"));

  femu_profile_set(&svc.profile, FEMU_PROFILE_STRICT);
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "not json", &rb) == 400U);
  CHECK(fsc_is(rb, "[{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Unexpected token.\\nnot json\\n^\",\"status\":\"INVALID_ARGUMENT\"}}]"));
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{\"structuredPipeline\":{\"pipeline\":{\"stag", &rb) == 400U);
  CHECK(fsc_is(rb, "[{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Closing quote expected in string.\\n\\n^\",\"status\":\"INVALID_ARGUMENT\"}}]"));
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{", &rb) == 501U);
  CHECK(fsc_has(rb, "\"code\":501,\"message\":\"Invalid JSON payload received. Unexpected end of string."));
  CHECK(fsc_has(rb, "\"status\":\"UNIMPLEMENTED\""));
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":executePipeline", "", "owner", "{a: 1}", &rb) == 501U);
  CHECK(fsc_is(rb, "[{\"error\":{\"code\":501,\"message\":\"a body only production's lenient grammar reads is not observed locally for executePipeline\",\"status\":\"UNIMPLEMENTED\"}}]"));

  /* Nesting past 100: refused under strict; under emulator, serde_json fallback accepts container depth <= 127
   * (e.g., 110 or 127 brackets) and rejects container depth >= 128 with json_syntax's Message too deep. */
  char deep[300];
  for (size_t i = 0U; i < 127U; i++) deep[i] = '[';
  for (size_t i = 0U; i < 127U; i++) deep[127U + i] = ']';
  deep[254U] = '\0';
  femu_profile_set(&svc.profile, FEMU_PROFILE_STRICT);
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", deep, &rb) == 400U);
  CHECK(fsc_is(rb, "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Message too deep. Max recursion depth reached for key ''\",\"status\":\"INVALID_ARGUMENT\"}}"));
  femu_profile_set(&svc.profile, FEMU_PROFILE_EMULATOR);
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", deep, &rb) == 400U);
  CHECK(!fsc_has(rb, "Message too deep"));

  for (size_t i = 0U; i < 128U; i++) deep[i] = '[';
  for (size_t i = 0U; i < 128U; i++) deep[128U + i] = ']';
  deep[256U] = '\0';
  femu_arena_reset_state(&arena);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", deep, &rb) == 400U);
  CHECK(fsc_is(rb, "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received. Message too deep. Max recursion depth reached for key ''\",\"status\":\"INVALID_ARGUMENT\"}}"));

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}

#define FEMU_TEST_SUITES_FS_JSON_SYNTAX(X) \
  X(test_fs_json_syntax_parser) \
  X(test_fs_rest_json_syntax_routes)
