/* Conformance driver for the JSON parser and writer (native/json/femu_json.c).
 *
 *   json_driver json   reads one file path per line on stdin; for each, parses the file two ways (see `modes`) and
 *                      prints one JSON line {"file": <path>, "core": R, "serde": R}, where R is {"ok": true, "text":
 *                      <hex of femu_json_write's output>} or {"ok": false, "error": <code>}.
 *   json_driver f64    reads one IEEE 754 bit pattern per line (16 hex digits) and prints femu_json_format_f64's
 *                      text for each (an empty line for NaN and the infinities).
 * test/conformance/compare_json.py compares both with JSONTestSuite and tools/conformance-oracle. */
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_json.h"
#include "femu_serde_json.h"
#include "femu_ps_rest_json.h"

static void put_json_string(const char *s) {
  putchar('"');
  for (; *s != '\0'; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20U || c == 0x7fU) printf("\\u%04x", c);
    else putchar(c);
  }
  putchar('"');
}

static int run_json(void) {
  static char path[4096];
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1U << 16)) return 1;
  while (fgets(path, sizeof(path), stdin) != NULL) {
    path[strcspn(path, "\n")] = '\0';
    if (path[0] == '\0') continue;
    FILE *f = fopen(path, "rb");
    if (f == NULL) return 2;
    static uint8_t buf[1U << 22];
    size_t len = fread(buf, 1U, sizeof(buf), f);
    fclose(f);
    printf("{\"file\":");
    put_json_string(path);
    /* core: the grammar of the reference's core parser (json.rs: depth 64, 1e400 read as an infinity);
     * serde: the serde_json reading the server uses for request bodies (number kinds kept, depth 127). */
    static const struct {
      const char *name;
      bool serde;
      femu_json_parse_opts_t opts;
    } modes[] = {{"core", false, {FEMU_JSON_DEFAULT_MAX_DEPTH, true}}, {"serde", true, {127U, false}}};
    for (size_t m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
      femu_arena_reset_state(&arena);
      femu_json_val_t root;
      femu_slice_t input = femu_slice_from_bytes(buf, len);
      if (modes[m].serde) {
        /* The server decides what serde_json accepts with femu_ps_serde_json_check (its nesting limit and its error
         * text included) and builds the tree with femu_json after that. */
        femu_ps_buf_t why;
        femu_ps_buf_init(&why);
        bool valid = femu_ps_serde_json_check(femu_slice_from_bytes(buf, len), &why);
        if (!valid) {
          printf(",\"%s\":{\"ok\":false,\"message\":", modes[m].name);
          char *msg = malloc(why.len + 1U);
          if (msg == NULL) return 1;
          memcpy(msg, why.ptr != NULL ? why.ptr : "", why.len);
          msg[why.len] = '\0';
          put_json_string(msg);
          free(msg);
          femu_ps_buf_free(&why);
          printf("}");
          continue;
        }
        femu_ps_buf_free(&why);
      }
      size_t err_offset = SIZE_MAX;
      femu_json_err_t e = modes[m].serde ? femu_json_parse_preserve_number_kinds_ex(input, &arena, modes[m].opts, &root)
                                         : femu_json_parse_ex(input, &arena, modes[m].opts, &root, &err_offset);
      femu_slice_t text;
      if (e == FEMU_JSON_OK) {
        e = femu_json_write(&root, &arena, &text);
        /* Read but not writable: an infinity (the core grammar reads 1e400 as one), which JSON cannot spell. */
        if (e != FEMU_JSON_OK) {
          printf(",\"%s\":{\"ok\":true,\"unwritable\":%d}", modes[m].name, (int)e);
          continue;
        }
      }
      if (e != FEMU_JSON_OK) {
        printf(",\"%s\":{\"ok\":false,\"error\":%d,\"offset\":%lld}", modes[m].name, (int)e,
               err_offset == SIZE_MAX ? -1LL : (long long)err_offset);
        continue;
      }
      printf(",\"%s\":{\"ok\":true,\"text\":\"", modes[m].name);
      for (size_t i = 0; i < text.len; i++) printf("%02x", text.ptr[i]);
      printf("\"}");
    }
    printf("}\n");
  }
  femu_arena_destroy(&arena);
  return 0;
}

static int run_f64(void) {
  char line[64];
  while (fgets(line, sizeof(line), stdin) != NULL) {
    uint64_t bits = strtoull(line, NULL, 16);
    double v;
    memcpy(&v, &bits, sizeof(v));
    char out[FEMU_JSON_F64_MAX_BYTES];
    size_t n = femu_json_format_f64(v, out);
    printf("%.*s\n", (int)n, out);
  }
  return 0;
}

/* Frames use decimal byte length and hex payload. Only the payload may contain arbitrary bytes. */
static int run_diagnostics(void) {
  static const char *const kinds[] = {
    [FEMU_SERDE_MESSAGE] = "Message",
    [FEMU_SERDE_IO_ERROR] = "Io",
    [FEMU_SERDE_EOF_WHILE_PARSING_LIST] = "EofWhileParsingList",
    [FEMU_SERDE_EOF_WHILE_PARSING_OBJECT] = "EofWhileParsingObject",
    [FEMU_SERDE_EOF_WHILE_PARSING_STRING] = "EofWhileParsingString",
    [FEMU_SERDE_EOF_WHILE_PARSING_VALUE] = "EofWhileParsingValue",
    [FEMU_SERDE_EXPECTED_COLON] = "ExpectedColon",
    [FEMU_SERDE_EXPECTED_LIST_COMMA_OR_END] = "ExpectedListCommaOrEnd",
    [FEMU_SERDE_EXPECTED_OBJECT_COMMA_OR_END] = "ExpectedObjectCommaOrEnd",
    [FEMU_SERDE_EXPECTED_SOME_IDENT] = "ExpectedSomeIdent",
    [FEMU_SERDE_EXPECTED_SOME_VALUE] = "ExpectedSomeValue",
    [FEMU_SERDE_EXPECTED_DOUBLE_QUOTE] = "ExpectedDoubleQuote",
    [FEMU_SERDE_INVALID_ESCAPE] = "InvalidEscape",
    [FEMU_SERDE_INVALID_NUMBER] = "InvalidNumber",
    [FEMU_SERDE_NUMBER_OUT_OF_RANGE] = "NumberOutOfRange",
    [FEMU_SERDE_INVALID_UNICODE_CODE_POINT] = "InvalidUnicodeCodePoint",
    [FEMU_SERDE_CONTROL_CHARACTER_WHILE_PARSING_STRING] = "ControlCharacterWhileParsingString",
    [FEMU_SERDE_KEY_MUST_BE_A_STRING] = "KeyMustBeAString",
    [FEMU_SERDE_EXPECTED_NUMERIC_KEY] = "ExpectedNumericKey",
    [FEMU_SERDE_FLOAT_KEY_MUST_BE_FINITE] = "FloatKeyMustBeFinite",
    [FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE] = "LoneLeadingSurrogateInHexEscape",
    [FEMU_SERDE_TRAILING_COMMA] = "TrailingComma",
    [FEMU_SERDE_TRAILING_CHARACTERS] = "TrailingCharacters",
    [FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE] = "UnexpectedEndOfHexEscape",
    [FEMU_SERDE_RECURSION_LIMIT_EXCEEDED] = "RecursionLimitExceeded",
    [FEMU_SERDE_NESTED_RAW_VALUE] = "NestedRawValue",
    [FEMU_SERDE_RAW_VALUE_WHITESPACE] = "RawValueWhitespace",
  };
  static const char *const categories[] = {
    [FEMU_SERDE_SYNTAX] = "Syntax", [FEMU_SERDE_EOF] = "Eof",
    [FEMU_SERDE_DATA] = "Data", [FEMU_SERDE_IO] = "Io"
  };
  static uint8_t bytes[1U << 22];
  static char frame[2U * sizeof bytes + 32U];
  while (fgets(frame, sizeof frame, stdin)) {
    char *end;
    unsigned long len = strtoul(frame, &end, 10);
    if (end == frame || *end != ':' || len > sizeof bytes) return 2;
    const char *hex = end + 1;
    if (strlen(hex) != 2U * len + 1U || hex[2U * len] != '\n') return 2;
    const char *digits = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
      const char *hi = strchr(digits, hex[2U * i]);
      const char *lo = strchr(digits, hex[2U * i + 1U]);
      if (!hi || !lo) return 2;
      bytes[i] = (uint8_t)((hi - digits) * 16 + (lo - digits));
    }
    femu_serde_diag_t d;
    if (femu_serde_json_validate(femu_slice_from_bytes(bytes, len), &d)) {
      puts("ok - - 0 0 0:");
      continue;
    }
    char msg[FEMU_SERDE_MESSAGE_SIZE];
    femu_json_render_serde(&d, msg, sizeof msg);
    printf("err %s %s %zu %zu %zu:", kinds[d.code], categories[d.category], d.line, d.column, strlen(msg));
    for (size_t i = 0; msg[i]; i++) printf("%02x", (unsigned char)msg[i]);
    putchar('\n');
  }
  return ferror(stdin) ? 2 : 0;
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "json") == 0) return run_json();
  if (argc == 2 && strcmp(argv[1], "f64") == 0) return run_f64();
  if (argc == 2 && strcmp(argv[1], "diagnostics") == 0) return run_diagnostics();
  fprintf(stderr, "usage: json_driver json|f64|diagnostics\n");
  return 2;
}
