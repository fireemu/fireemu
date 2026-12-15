#ifndef FEMU_SERDE_JSON_H
#define FEMU_SERDE_JSON_H

#include <stdbool.h>
#include "femu_slice.h"

#define FEMU_SERDE_MAX_DEPTH 127U
/* Longest fixed diagnostic plus two decimal size_t values and a terminator. */
#define FEMU_SERDE_MESSAGE_SIZE 160U
typedef enum {
  FEMU_SERDE_MESSAGE,
  FEMU_SERDE_IO_ERROR,
  FEMU_SERDE_EOF_WHILE_PARSING_LIST,
  FEMU_SERDE_EOF_WHILE_PARSING_OBJECT,
  FEMU_SERDE_EOF_WHILE_PARSING_STRING,
  FEMU_SERDE_EOF_WHILE_PARSING_VALUE,
  FEMU_SERDE_EXPECTED_COLON,
  FEMU_SERDE_EXPECTED_LIST_COMMA_OR_END,
  FEMU_SERDE_EXPECTED_OBJECT_COMMA_OR_END,
  FEMU_SERDE_EXPECTED_SOME_IDENT,
  FEMU_SERDE_EXPECTED_SOME_VALUE,
  FEMU_SERDE_EXPECTED_DOUBLE_QUOTE,
  FEMU_SERDE_INVALID_ESCAPE,
  FEMU_SERDE_INVALID_NUMBER,
  FEMU_SERDE_NUMBER_OUT_OF_RANGE,
  FEMU_SERDE_INVALID_UNICODE_CODE_POINT,
  FEMU_SERDE_CONTROL_CHARACTER_WHILE_PARSING_STRING,
  FEMU_SERDE_KEY_MUST_BE_A_STRING,
  FEMU_SERDE_EXPECTED_NUMERIC_KEY,
  FEMU_SERDE_FLOAT_KEY_MUST_BE_FINITE,
  FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE,
  FEMU_SERDE_TRAILING_COMMA,
  FEMU_SERDE_TRAILING_CHARACTERS,
  FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE,
  FEMU_SERDE_RECURSION_LIMIT_EXCEEDED,
  FEMU_SERDE_NESTED_RAW_VALUE,
  FEMU_SERDE_RAW_VALUE_WHITESPACE,
} femu_serde_code_t;

typedef enum {
  FEMU_SERDE_SYNTAX, FEMU_SERDE_EOF, FEMU_SERDE_DATA, FEMU_SERDE_IO
} femu_serde_category_t;

typedef struct {
  femu_serde_code_t code;
  femu_serde_category_t category;
  size_t line; /* One-based, or zero to omit the position. */
  size_t column; /* Bytes since the last LF. */
  size_t byte_position; /* Prefix length including the offending byte, or input length at EOF. */
  const char *detail; /* Borrowed, NUL-terminated text required for Message and Io only. */
} femu_serde_diag_t;

/* On failure, fill out with the first diagnostic. On success, leave out untouched. */
bool femu_serde_json_validate(femu_slice_t input, femu_serde_diag_t *out);
/* Write Display text, terminated when cap is nonzero. */
void femu_json_render_serde(const femu_serde_diag_t *diag, char *buf, size_t cap);

#ifdef FEMU_TEST_ALLOC_COUNTERS
extern _Thread_local bool femu_serde_test_fail_allocation;
#endif

/* Validate one serde_json Value and format the first error with its byte column. */
bool femu_serde_json_check(femu_slice_t text, char message[FEMU_SERDE_MESSAGE_SIZE]);

#endif
