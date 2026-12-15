#ifndef FEMU_TOML_H
#define FEMU_TOML_H
#include "femu_arena.h"
#include "femu_slice.h"

/* The decoder limits each dotted path and each chain of nested containers independently. */
#define FEMU_TOML_LIMIT 80U
/* Includes the decimal expansion of a subnormal binary64 and the Serde type description. */
#define FEMU_TOML_MESSAGE_CAP 448U

typedef enum { FEMU_TOML_OK, FEMU_TOML_ERROR, FEMU_TOML_OOM, FEMU_TOML_INVALID_UTF8 } femu_toml_status_t;
typedef enum { FEMU_TOML_NONE, FEMU_TOML_STRUCTURE, FEMU_TOML_TABLE, FEMU_TOML_VALUE } femu_toml_stage_t;

typedef struct {
  bool present;
  size_t start, end;
} femu_toml_span_t;

typedef struct {
  bool literal;
  const char *text;
} femu_toml_expected_t;

typedef struct {
  femu_toml_stage_t stage;
  char description[FEMU_TOML_MESSAGE_CAP];
  bool has_expected;
  size_t count;
  femu_toml_expected_t expected[10];
  femu_toml_span_t unexpected, context;
  size_t line, column;
} femu_toml_diag_t;

typedef struct {
  femu_toml_diag_t primary, structure;
  femu_slice_t json;
  bool datetime, nonfinite;
} femu_toml_result_t;

/* JSON belongs to the arena. Null marks special values. In dates-only mode nonfinite values become zero.
 * Diagnostics own their descriptions and reference only static expectation strings. Byte ranges are half-open. */
femu_toml_status_t femu_toml_parse(femu_slice_t text, femu_arena_t *arena, bool dates_only, femu_toml_result_t *result);
const femu_toml_diag_t *femu_toml_diagnostic(const femu_toml_result_t *result);
void femu_toml_message(const femu_toml_diag_t *diag, char *out, size_t cap);
#endif
