#ifndef FEMU_RTDB_RULES_H
#define FEMU_RTDB_RULES_H

/* Realtime Database Security Rules: reading a rules file, the syntax of its expressions and the static check the
 * official emulator (firebase-database-emulator v4.11.2) runs when rules are loaded.
 *
 * Reference: fireemu-adapter-database/src/rules_file.rs (the file), fireemu-core-database/src/rules/parse.rs (tokens
 * and syntax), rules/check.rs (the static check) and rules/mod.rs:37-129,549-674 (places, compile order, diagnostics).
 *
 * The file is JSON with line and block comments and trailing commas. Its one property is `rules`; each level
 * holds `.read`, `.write`, `.validate` (`true`, `false` or an expression string), `.indexOn` (a string or an array
 * of strings) and child levels, of which at most one is a `$wildcard`. An expression is a small subset of
 * JavaScript; every character of it keeps the line and column it has in the file, so an error names its place there.
 *
 * Rules decide who may read and write, so this loader never accepts a file the reference refuses. Where it cannot
 * reproduce the reference it refuses (see femu_rtdb_rules_regex_admit, the size bound and the allocation failures).
 *
 * Evaluation (RTDB-13) is not here. A loaded file hands over its tree: per level the three rules, the index names
 * and the children; per rule the expression tree with the type the check inferred for every node, and the place of
 * every character. Everything a femu_rtdb_rules_t points to lives until femu_rtdb_rules_free. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_rtdb_error.h"

/* The deepest nesting of rule levels, `rules` included (rules_file.rs:106). */
#define FEMU_RTDB_RULES_MAX_LEVEL_DEPTH 1001U
/* The deepest an expression may nest (parse.rs:1377). */
#define FEMU_RTDB_RULES_MAX_EXPRESSION_DEPTH 600U
/* The largest rules text read. The reference has no bound of its own (its HTTP layer stops at 256 MiB); a longer
 * text is refused here with FEMU_RTDB_RULES_TOO_LARGE_TEXT at 1:1, the strict side. */
#define FEMU_RTDB_RULES_MAX_BYTES (16U * 1024U * 1024U)
#define FEMU_RTDB_RULES_TOO_LARGE_TEXT "Rules are too large."
/* The bounds of the diagnostics of a refused file (rules/mod.rs:626-628). */
#define FEMU_RTDB_RULES_DIAG_MAX_EXPRESSIONS 4096U
#define FEMU_RTDB_RULES_DIAG_MAX_ERRORS 64U
#define FEMU_RTDB_RULES_DIAG_MAX_NODES 4096U

#define FEMU_RTDB_RULES_NONE UINT32_MAX

/* A place in the rules file: line and column, both from 1; a column counts UTF-16 units. */
typedef struct {
  uint32_t line;
  uint32_t column;
} femu_rtdb_rules_place_t;

/* An error in a rules file, where the official emulator reports it. The message is UTF-8 and may hold any character
 * of the file (a NUL included), so it has a length; it is also NUL-terminated. */
typedef struct {
  uint32_t line;
  uint32_t column;
  char *message;
  size_t message_len;
} femu_rtdb_rules_error_t;

/* --- Expressions --- */

typedef enum {
  FEMU_RTDB_RULES_EXPR_BOOL = 0, /* `true` / `false`: `boolean` */
  FEMU_RTDB_RULES_EXPR_NUMBER,   /* a number literal: `number` */
  FEMU_RTDB_RULES_EXPR_STR,      /* a string literal: text (UTF-8) */
  FEMU_RTDB_RULES_EXPR_UNITS,    /* a string literal holding a lone surrogate: text (WTF-8: the surrogate as 3 bytes) */
  FEMU_RTDB_RULES_EXPR_NULL,     /* `null` (also what a refused construct leaves behind) */
  FEMU_RTDB_RULES_EXPR_ORDERING, /* a string literal compared with an ordering: text is the path it names, its keys
                                    joined by `/` */
  FEMU_RTDB_RULES_EXPR_REGEX,    /* `/pattern/flags`: text is the pattern (UTF-8), `boolean` whether `i` is set */
  FEMU_RTDB_RULES_EXPR_ARRAY,    /* `[a, b]`: children are the items */
  FEMU_RTDB_RULES_EXPR_NAME,     /* a variable: text */
  FEMU_RTDB_RULES_EXPR_MEMBER,   /* `object.name` or `object['name']`: one child, text is the name */
  FEMU_RTDB_RULES_EXPR_INDEX,    /* `object[index]`: two children */
  FEMU_RTDB_RULES_EXPR_CALL,     /* `callee(arguments)`: the callee, then the arguments; `method` once checked */
  FEMU_RTDB_RULES_EXPR_NOT,      /* `!operand` */
  FEMU_RTDB_RULES_EXPR_NEG,      /* `-operand` */
  FEMU_RTDB_RULES_EXPR_BINARY,   /* `left op right` */
  FEMU_RTDB_RULES_EXPR_CHAIN,    /* `a && b && ...`, `a || b || ...` or `a + b + ...`, left to right, kept flat */
  FEMU_RTDB_RULES_EXPR_TERNARY,  /* `condition ? then : otherwise` */
} femu_rtdb_rules_expr_kind_t;

typedef enum {
  FEMU_RTDB_RULES_OP_ADD = 0,
  FEMU_RTDB_RULES_OP_SUB,
  FEMU_RTDB_RULES_OP_MUL,
  FEMU_RTDB_RULES_OP_DIV,
  FEMU_RTDB_RULES_OP_REM,
  FEMU_RTDB_RULES_OP_EQ, /* `==` and `===` */
  FEMU_RTDB_RULES_OP_NE, /* `!=` and `!==` */
  FEMU_RTDB_RULES_OP_LT,
  FEMU_RTDB_RULES_OP_LE,
  FEMU_RTDB_RULES_OP_GT,
  FEMU_RTDB_RULES_OP_GE,
  FEMU_RTDB_RULES_OP_AND,
  FEMU_RTDB_RULES_OP_OR,
} femu_rtdb_rules_op_t;

/* What a value may be: the members of a static type (check.rs:27-51). */
#define FEMU_RTDB_RULES_T_STR 0x0001U
#define FEMU_RTDB_RULES_T_NUM 0x0002U
#define FEMU_RTDB_RULES_T_BOOL 0x0004U
#define FEMU_RTDB_RULES_T_NULL 0x0008U
#define FEMU_RTDB_RULES_T_JSON 0x0010U         /* a JSON object or array, only through `auth` */
#define FEMU_RTDB_RULES_T_EMPTY_OBJECT 0x0020U /* the sentinel `auth` may also be */
#define FEMU_RTDB_RULES_T_SENTINEL 0x0040U     /* "a snapshot value that is an object", from `val()` */
#define FEMU_RTDB_RULES_T_DATA 0x0080U         /* a snapshot */
#define FEMU_RTDB_RULES_T_REGEX 0x0100U
#define FEMU_RTDB_RULES_T_QUERY 0x0200U
#define FEMU_RTDB_RULES_T_HTTP 0x0400U
#define FEMU_RTDB_RULES_T_ORDER_BY 0x0800U

/* The methods a value may be before it is called (`data.child`). */
typedef enum {
  FEMU_RTDB_RULES_M_NONE = 0,
  FEMU_RTDB_RULES_M_VAL,
  FEMU_RTDB_RULES_M_CHILD,
  FEMU_RTDB_RULES_M_PARENT,
  FEMU_RTDB_RULES_M_HAS_CHILD,
  FEMU_RTDB_RULES_M_HAS_CHILDREN,
  FEMU_RTDB_RULES_M_EXISTS,
  FEMU_RTDB_RULES_M_GET_PRIORITY,
  FEMU_RTDB_RULES_M_IS_NUMBER,
  FEMU_RTDB_RULES_M_IS_STRING,
  FEMU_RTDB_RULES_M_IS_BOOLEAN,
  FEMU_RTDB_RULES_M_CONTAINS,
  FEMU_RTDB_RULES_M_BEGINS_WITH,
  FEMU_RTDB_RULES_M_ENDS_WITH,
  FEMU_RTDB_RULES_M_REPLACE,
  FEMU_RTDB_RULES_M_TO_LOWER_CASE,
  FEMU_RTDB_RULES_M_TO_UPPER_CASE,
  FEMU_RTDB_RULES_M_MATCHES,
  FEMU_RTDB_RULES_M_IS_ORDER_BY_CHILD,
  FEMU_RTDB_RULES_M_ENCODE_URL,
  FEMU_RTDB_RULES_M_COUNT,
} femu_rtdb_rules_method_t;

/* A static type: a set. The reference keeps the order the set was built in only to pick the first method of it for
 * a call, which `first_method` holds. */
typedef struct {
  uint16_t values;      /* FEMU_RTDB_RULES_T_* */
  uint8_t first_method; /* femu_rtdb_rules_method_t, NONE when `methods` is 0 */
  uint32_t methods;     /* bit `1 << method` for each method in the set */
} femu_rtdb_rules_types_t;

/* One node of an expression. Offsets (`at`, `start`, `end`) count characters of the rule's text. */
typedef struct {
  uint8_t kind;    /* femu_rtdb_rules_expr_kind_t */
  uint8_t op;      /* femu_rtdb_rules_op_t of a BINARY or a CHAIN */
  uint8_t boolean; /* BOOL: the value; REGEX: the `i` flag */
  uint8_t method;  /* CALL: the method called, once checked */
  uint32_t at;     /* where an error of this node is reported */
  uint32_t start;  /* where its text starts (an enclosing parenthesis included) */
  uint32_t end;    /* one past where its text ends */
  /* Diagnostic spans exclude grouping parentheses. The other spans describe a member name and a flattened chain prefix. */
  uint32_t diag_start, diag_end;
  uint32_t name_start, name_end;
  uint32_t prefix_start, prefix_end;
  uint32_t first_child;
  uint32_t last_child;
  uint32_t next_sibling;
  uint32_t child_count;
  uint32_t text_off; /* into the rule's pool */
  uint32_t text_len;
  double number;
  femu_rtdb_rules_types_t types; /* what the check inferred; all zero for a node it did not reach */
} femu_rtdb_rules_expr_t;

typedef enum {
  FEMU_RTDB_RULES_KIND_READ = 0,
  FEMU_RTDB_RULES_KIND_WRITE,
  FEMU_RTDB_RULES_KIND_VALIDATE,
} femu_rtdb_rules_kind_t;

/* The second escape of a character written as a pair of `\u` escapes: its index in the text and where that escape
 * ends. Any other character outside the Basic Multilingual Plane has its second unit one column after its first. */
typedef struct {
  uint32_t index;
  femu_rtdb_rules_place_t place;
} femu_rtdb_rules_second_unit_t;

/* One rule: the expression as the file spells it, the place of each of its characters, and its tree. */
typedef struct {
  uint8_t kind;                        /* femu_rtdb_rules_kind_t */
  uint32_t *text;                      /* the expression, one Unicode scalar value per character */
  uint32_t text_len;
  femu_rtdb_rules_place_t *places;     /* text_len + 1 entries: each character, then the place just after */
  femu_rtdb_rules_second_unit_t *second_units;
  uint32_t second_unit_count;
  femu_rtdb_rules_place_t anchor;      /* where the expression starts, for diagnostics of its evaluation */
  femu_rtdb_rules_expr_t *nodes;
  struct femu_rtdb_observation *observations; /* Owned by the namespace store. */
  uint32_t node_count;
  uint32_t root;
  uint8_t *pool;                       /* the texts of the nodes */
  uint32_t pool_len;
  femu_rtdb_rules_error_t *check_error; /* the static check's refusal, NULL when the rule passed */
} femu_rtdb_rules_rule_t;

typedef struct femu_rtdb_rules_level femu_rtdb_rules_level_t;

typedef struct {
  /* The key as the reference keeps it in its tree: the key of the file; a `$name` for the wildcard; for a named key
   * that holds a lone surrogate, the key with U+FFFD for the surrogate, a NUL and a number, which no path spells. */
  uint8_t *key;
  size_t key_len;
  bool wildcard;    /* the key starts with `$` */
  bool unmatchable; /* a named key holding a lone surrogate: checked, never matched */
  femu_rtdb_rules_level_t *level;
} femu_rtdb_rules_child_t;

typedef struct {
  uint8_t *text;
  size_t len;
} femu_rtdb_rules_name_t;

struct femu_rtdb_rules_level {
  femu_rtdb_rules_rule_t *read;
  femu_rtdb_rules_rule_t *write;
  femu_rtdb_rules_rule_t *validate;
  femu_rtdb_rules_name_t *index_on;
  size_t index_on_count;
  femu_rtdb_rules_child_t *children; /* in the order of their keys' bytes */
  size_t child_count;
  size_t wildcard_index; /* the `$` child among `children`, or SIZE_MAX */
};

/* The outcome of a load. */
typedef struct {
  /* FEMU_RTDB_OK: `ok` and the errors below say whether the file loaded. FEMU_RTDB_ERR_OOM: memory ran out or the
   * thread that reads the file could not start; nothing else is set and the file counts as refused. */
  femu_rtdb_err_t status;
  bool ok;
  femu_rtdb_rules_level_t *root; /* the level of `rules`; NULL when the file itself could not be read */
  /* The error the reference's `compile` answers: the first syntax or structure error of the file, else the first
   * check error in compile order (a level's read, write, validate, then its children by key). NULL when `ok`. */
  femu_rtdb_rules_error_t *error;
  /* The reference's `diagnostics`: the check errors of every expression in the official emulator's order, bounded.
   * Empty when the file itself could not be read (`root == NULL`). */
  femu_rtdb_rules_error_t **diagnostics;
  size_t diagnostic_count;
  bool diagnostics_truncated;
  void *owner; /* private */
} femu_rtdb_rules_t;

/* Reads and checks a rules file. `text` is any bytes: bytes that are not UTF-8 are read as U+FFFD, one per maximal
 * invalid sequence, as the reference reads the body of `PUT /.settings/rules.json` (rest.rs:694). The work runs on a
 * thread of its own with a stack sized for the deepest nesting the bounds allow, so the caller's stack never decides
 * whether a file loads. Always returns an object to free with femu_rtdb_rules_free, or NULL when even that could not
 * be allocated. */
femu_rtdb_rules_t *femu_rtdb_rules_load(const uint8_t *text, size_t len);

void femu_rtdb_rules_free(femu_rtdb_rules_t *rules);

/* The text of the 400 the reference answers for a refused file (rest.rs:697-717): each diagnostic as
 * `line:column: message` and a line feed, or the load error when there is no diagnostic, then the truncation note.
 * `*out` is malloc'ed (free it), `*out_len` its length; false when memory ran out or the file loaded. */
bool femu_rtdb_rules_error_detail(const femu_rtdb_rules_t *rules, char **out, size_t *out_len);

/* The child level for `key` below `level`: the exact key, else the wildcard (`*out_wildcard` then names it), else
 * NULL (rules/mod.rs:536-547). */
const femu_rtdb_rules_level_t *femu_rtdb_rules_descend(const femu_rtdb_rules_level_t *level, const uint8_t *key,
                                                       size_t key_len, const femu_rtdb_rules_child_t **out_wildcard);

/* The name of a method (`child`, `hasChild`, ...), "" for NONE. */
const char *femu_rtdb_rules_method_name(femu_rtdb_rules_method_t method)
  _ensures(method == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (118y :: 97y :: 108y :: 0y :: []))))
  _ensures(method == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 104y :: 105y :: 108y :: 100y :: 0y :: []))))
  _ensures(method == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 97y :: 114y :: 101y :: 110y :: 116y :: 0y :: []))))
  _ensures(method == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (104y :: 97y :: 115y :: 67y :: 104y :: 105y :: 108y :: 100y :: 0y :: []))))
  _ensures(method == 5 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (104y :: 97y :: 115y :: 67y :: 104y :: 105y :: 108y :: 100y :: 114y :: 101y :: 110y :: 0y :: []))))
  _ensures(method == 6 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 120y :: 105y :: 115y :: 116y :: 115y :: 0y :: []))))
  _ensures(method == 7 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (103y :: 101y :: 116y :: 80y :: 114y :: 105y :: 111y :: 114y :: 105y :: 116y :: 121y :: 0y :: []))))
  _ensures(method == 8 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 115y :: 78y :: 117y :: 109y :: 98y :: 101y :: 114y :: 0y :: []))))
  _ensures(method == 9 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 115y :: 83y :: 116y :: 114y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures(method == 10 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 115y :: 66y :: 111y :: 111y :: 108y :: 101y :: 97y :: 110y :: 0y :: []))))
  _ensures(method == 11 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 111y :: 110y :: 116y :: 97y :: 105y :: 110y :: 115y :: 0y :: []))))
  _ensures(method == 12 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (98y :: 101y :: 103y :: 105y :: 110y :: 115y :: 87y :: 105y :: 116y :: 104y :: 0y :: []))))
  _ensures(method == 13 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 110y :: 100y :: 115y :: 87y :: 105y :: 116y :: 104y :: 0y :: []))))
  _ensures(method == 14 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 112y :: 108y :: 97y :: 99y :: 101y :: 0y :: []))))
  _ensures(method == 15 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 76y :: 111y :: 119y :: 101y :: 114y :: 67y :: 97y :: 115y :: 101y :: 0y :: []))))
  _ensures(method == 16 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 85y :: 112y :: 112y :: 101y :: 114y :: 67y :: 97y :: 115y :: 101y :: 0y :: []))))
  _ensures(method == 17 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (109y :: 97y :: 116y :: 99y :: 104y :: 101y :: 115y :: 0y :: []))))
  _ensures(method == 18 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 115y :: 79y :: 114y :: 100y :: 101y :: 114y :: 66y :: 121y :: 67y :: 104y :: 105y :: 108y :: 100y :: 0y :: []))))
  _ensures(method == 19 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 110y :: 99y :: 111y :: 100y :: 101y :: 85y :: 82y :: 76y :: 0y :: []))))
  _ensures((method == 0 || method >= 20) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (0y :: []))));

/* Test hook: the `n`th allocation of the loader from now on fails (1 is the next one); 0 disarms it.
 * femu_rtdb_rules_debug_allocs is the number of allocations since the hook was last set. */
void femu_rtdb_rules_debug_fail_at(size_t n);
size_t femu_rtdb_rules_debug_allocs(void);

/* --- C-with-PAL kernels: pure cores of the reader --- */

/* The UTF-16 units of the scalar value `cp`: 2 above the Basic Multilingual Plane, else 1. */
static inline uint32_t femu_rtdb_rules_utf16_len(uint32_t cp)
  _ensures(cp >= 65536 ==> return == 2)
  _ensures(cp < 65536 ==> return == 1)
{
  return cp >= 0x10000U ? 2U : 1U;
}

/* The column after reading a character of `units` UTF-16 units at `column`, saturating instead of wrapping. */
static inline uint32_t femu_rtdb_rules_column_advance(uint32_t column, uint32_t units)
  _requires(units <= 2)
  _ensures(column <= 4294967295 - units ==> return == column + units)
  _ensures(column > 4294967295 - units ==> return == 4294967295)
{
  return column <= UINT32_MAX - units ? column + units : UINT32_MAX;
}

/* The scalar value of an escaped surrogate pair. */
static inline uint32_t femu_rtdb_rules_surrogate_pair(uint32_t high, uint32_t low)
  _requires(high >= 55296 && high <= 56319 && low >= 56320 && low <= 57343)
  _ensures(return >= 65536 && return <= 1114111)
  _ensures(return == 65536 + (high - 55296) * 1024 + (low - 56320))
{
  return 0x10000U + (high - 0xD800U) * 1024U + (low - 0xDC00U);
}

/* The value of the hex digit `c`, or 16 when it is none. */
static inline uint32_t femu_rtdb_rules_hex_value(uint32_t c)
  _ensures(return <= 16)
  _ensures(c >= 48 && c <= 57 ==> return == c - 48)
  _ensures(c >= 65 && c <= 70 ==> return == c - 55)
  _ensures(c >= 97 && c <= 102 ==> return == c - 87)
  _ensures(!((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)) ==> return == 16)
{
  if (c >= 48U && c <= 57U) return c - 48U;
  if (c >= 65U && c <= 70U) return c - 55U;
  if (c >= 97U && c <= 102U) return c - 87U;
  return 16U;
}

/* --- Internal interface between the three files (and the tests of each) --- */

/* A syntax or type error at a character offset of an expression (parse.rs:14-47). */
typedef struct {
  uint32_t at;
  /* Whether the place is the second UTF-16 unit of the character at `at`. */
  bool second_unit;
  char *message; /* malloc'ed, NUL-terminated */
  size_t message_len;
} femu_rtdb_rules_expr_error_t;

/* The outcome of parsing one expression. Exactly one of the tree (`nodes` != NULL) and `error.message` is set when
 * `status` is FEMU_RTDB_OK; the caller frees `nodes`, `pool` and `error.message`. */
typedef struct {
  femu_rtdb_err_t status;
  femu_rtdb_rules_expr_t *nodes;
  uint32_t node_count;
  uint32_t root;
  uint8_t *pool;
  uint32_t pool_len;
  femu_rtdb_rules_expr_error_t error;
} femu_rtdb_rules_parsed_t;

/* `parse_with_diagnostics` (parse.rs:1190): parses one rule expression of `len` scalar values. */
void femu_rtdb_rules_parse(const uint32_t *text, size_t len, femu_rtdb_rules_parsed_t *out);

/* `check` (check.rs:104): types every node of `rule` and requires a boolean. `wildcards` are the `$names` in scope
 * (each with its `$`). FEMU_RTDB_OK with `out->message == NULL` when the rule passes; FEMU_RTDB_ERR_OOM when memory
 * ran out. A string literal compared with an ordering becomes an ORDERING node. */
femu_rtdb_err_t femu_rtdb_rules_check(femu_rtdb_rules_rule_t *rule, const femu_rtdb_rules_name_t *wildcards,
                                      size_t wildcard_count, femu_rtdb_rules_expr_error_t *out);

/* Whether the official emulator would load the regular expression `pattern` (scalar values, the literal's body
 * without format characters) once its anchors, groups and counts have been found well formed (parse.rs:898-907,
 * rules/regex_admission.rs). NULL when it is admitted, else the refusal's text (static).
 *
 * The reference decides this by building the automaton the official emulator builds, and refuses as it does when a
 * determinization visits more than 5,001 subsets; native/rtdb/femu_rtdb_rules_regex.c follows it. A literal whose
 * construction would pass this file's own bounds on memory and steps is refused with
 * FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT, the strict side. `*oom` is set (and NULL answered) when memory ran out. */
const char *femu_rtdb_rules_regex_admit(const uint32_t *pattern, size_t len, bool ignore_case, bool *oom);
/* Evaluate an admitted literal against UTF-16 units. A false return is an evaluation error.
 * The caller charges the returned work against the expression budget. */
bool femu_rtdb_rules_regex_match(const uint32_t *pattern, size_t len, bool ignore_case, bool strict,
                                 const uint16_t *word, size_t n, bool *result, uint64_t *work);
/* Starts the count of steps that all the literals of one rules file share (femu_rtdb_rules_load calls it, on the
 * thread that then parses the file). */
void femu_rtdb_rules_regex_begin_load(void);
/* Test hook: peak load work and graph sizes on this thread. */
void femu_rtdb_rules_regex_debug_peaks(uint64_t out[3]);
/* Test hook: lowers the bound on the steps of one load to `steps` (0 restores it). Set it before a load starts. */
void femu_rtdb_rules_regex_debug_max_work(uint64_t steps);
/* Test hook: the steps the current load (on this thread) has spent so far. The count is the same on every platform
 * (the check sorts with its own sorts), so the tests pin it for a few patterns. */
uint64_t femu_rtdb_rules_regex_debug_load_work(void);
#define FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT                                                                  \
  "Illegal regular expression, could not decide whether it determinizes efficiently (too complex: more than " \
  "250000 automaton states, 1000000 transitions or 160000000 steps)"

/* Allocation through the test hook (shared by the three files). */
void *femu_rtdb_rules_alloc(size_t size);
void *femu_rtdb_rules_realloc(void *ptr, size_t size);

/* The Java character classes of the official emulator's reader. */
#include "femu_rtdb_rules_java_class.h"

#endif
