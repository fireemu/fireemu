#ifndef FEMU_TOML_H
#define FEMU_TOML_H
#include "femu_arena.h"
#include "pal.h"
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

typedef enum { TOML_VALUE, TOML_TABLE, TOML_TABLE_ARRAY } toml_kind_t;

/* The kind of the last value parsed; the names follow the reference's "cannot extend value of type" diagnostics. */
typedef enum {
  TOML_V_STRING,
  TOML_V_INTEGER,
  TOML_V_FLOAT,
  TOML_V_BOOLEAN,
  TOML_V_DATETIME,
  TOML_V_ARRAY,
  TOML_V_TABLE
} toml_value_kind_t;

typedef struct {
  bool has_date, has_time, has_second, has_offset, zulu;
  uint32_t year, month, day, hour, minute, second, nanosecond;
  int32_t offset_minutes;
} femu_toml_datetime_t;

struct toml_conversion_error;

/* Children follow declaration order. The builder distinguishes closed inline
 * values from extensible tables using kind. Readers dispatch on value_kind. */
typedef struct toml_node {
  femu_slice_t key;
  size_t at, end;
  toml_kind_t kind;
  bool header_defined;     /* opened by its own `[header]` */
  bool dotted;             /* created by a dotted key; only such tables take more dotted keys */
  toml_value_kind_t value_kind;
  union {
    femu_slice_t string;
    int64_t integer;
    bool boolean;
    struct {
      double number;
      femu_slice_t spelling; /* Finite decimal without underscores or leading plus. */
    } floating;
    femu_toml_datetime_t datetime;
  } as;
  struct toml_conversion_error *conversion_error;
  struct toml_node *first;
  struct toml_node *last;
  struct toml_node *next;
} toml_node_t;

typedef struct {
  femu_toml_diag_t primary, structure;
  const toml_node_t *root;
} femu_toml_result_t;

/* Bare keys borrow the input. The arena owns nodes and decoded strings. Only success publishes a root.
 * Diagnostics own their descriptions and reference only static expectation strings. Byte ranges are half-open. */
femu_toml_status_t femu_toml_parse(femu_slice_t text, femu_arena_t *arena, femu_toml_result_t *result);
const femu_toml_diag_t *femu_toml_diagnostic(const femu_toml_result_t *result)
  _ensures(return == (result->structure.stage != FEMU_TOML_NONE ? &result->structure
                      : (result->primary.stage == FEMU_TOML_NONE ? NULL : &result->primary)));
void femu_toml_message(const femu_toml_diag_t *diag, char *out, size_t cap);
#endif
