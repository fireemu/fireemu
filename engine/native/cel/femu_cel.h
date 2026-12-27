#ifndef FEMU_CEL_H
#define FEMU_CEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_clock.h"
#include "femu_order_key.h"
#include "femu_re2.h"
#include "femu_slice.h"
#include "pal.h"

/* Official Firebase Security Rules catalog bounds (`firebase-rules-2026-08-25`) */
#define FEMU_CEL_MAX_SOURCE_BYTES       262144ULL /* Exclusive (`< 256 KiB`) */
#define FEMU_CEL_MAX_EXPR_DEPTH         99U       /* `MAX_COMPILED_EXPR_DEPTH` */
#define FEMU_CEL_MAX_MATCH_DEPTH        11U       /* `RULES-MATCH-DEPTH` */
#define FEMU_CEL_MAX_MATCH_SEGMENTS     100U      /* `RULES-MATCH-PATH-SEGMENTS` */
#define FEMU_CEL_MAX_PATH_CAPTURES      20U       /* `RULES-PATH-CAPTURES` */
#define FEMU_CEL_MAX_FN_ARGS            7U        /* `RULES-FUNCTION-ARGUMENTS` */
#define FEMU_CEL_MAX_LET_BINDINGS       11U       /* `RULES-LET-BINDINGS` (11 accepted, 12 rejected) */
#define FEMU_CEL_MAX_CALL_DEPTH         20U       /* `RULES-FUNCTION-CALL-DEPTH` */
#define FEMU_CEL_DEFAULT_EXPR_BUDGET    1000U     /* `RULES-EXPRESSIONS-PER-REQUEST` */
#define FEMU_CEL_DOC_READS_SINGLE       10U       /* `RULES-DOC-ACCESS-SINGLE` */
#define FEMU_CEL_DOC_READS_MULTI        20U       /* `RULES-DOC-ACCESS-MULTI-TOTAL` */
#define FEMU_CEL_DOC_READS_STORAGE      2U        /* Cross-service `firestore.get` in Storage rules */
#define FEMU_CEL_MAX_PATH_SEGS          256U      /* Covers 3 prefix + 200 (100 col/doc pairs) + abstract segs */

/* Query-proof path markers (`fireemu_core_rules::eval` `ABSTRACT_SEGMENT`, `ABSTRACT_PREFIX`, `ABSTRACT_LIST_PREFIX`) */
#define FEMU_CEL_ABSTRACT_SEGMENT       "fireemu-placeholder"
#define FEMU_CEL_ABSTRACT_PREFIX        "fireemu-any-prefix"
#define FEMU_CEL_ABSTRACT_LIST_PREFIX   "fireemu-list-prefix"

typedef enum {
  FEMU_CEL_OK = 0,
  FEMU_CEL_ERR_OOM,
  FEMU_CEL_ERR_SOURCE_TOO_LARGE,
  FEMU_CEL_ERR_INVALID_UTF8,
  FEMU_CEL_ERR_SYNTAX,
  FEMU_CEL_ERR_UNSUPPORTED_VERSION,
  FEMU_CEL_ERR_EXPR_TOO_COMPLEX,
  FEMU_CEL_ERR_MATCH_LIMIT,
  FEMU_CEL_ERR_FN_LIMIT,
  FEMU_CEL_ERR_RECURSION,
  FEMU_CEL_ERR_CALL_DEPTH,
  FEMU_CEL_ERR_REGEX_COMPILE,
  FEMU_CEL_ERR_DUPLICATE_FN
} femu_cel_err_t;

typedef enum {
  FEMU_CEL_DIAGNOSTIC_NONE = 0,
  FEMU_CEL_DIAGNOSTIC_SEMICOLON_AS_EXPRESSION
} femu_cel_diagnostic_t;

/* The lexer has consumed the eight ASCII bytes of the function keyword. */
static inline size_t femu_cel_function_start(size_t after)
  _ensures(after >= 8 ==> return == after - 8)
  _ensures(after < 8 ==> return == 0)
{
  return after >= 8U ? after - 8U : 0U;
}

/* A semicolon token in place of a primary expression has a positioned diagnostic. */
static inline bool femu_cel_primary_is_semicolon(_array const uint8_t *punct, size_t len)
  _requires(punct._length == len)
  _ensures(return == (len == 1 && punct[0] == 59))
{
  return len == 1U && punct[0] == ';';
}

typedef enum {
  FEMU_CEL_SERVICE_FIRESTORE = 0,
  FEMU_CEL_SERVICE_STORAGE = 1
} femu_cel_service_t;

/* Method IDs matching `FemuCelSpec.fst` (`0=get, 1=list, 2=create, 3=update, 4=delete`) */
typedef enum {
  FEMU_CEL_METHOD_GET = 0,
  FEMU_CEL_METHOD_LIST = 1,
  FEMU_CEL_METHOD_CREATE = 2,
  FEMU_CEL_METHOD_UPDATE = 3,
  FEMU_CEL_METHOD_DELETE = 4
} femu_cel_method_t;

typedef enum {
  FEMU_CEL_DECISION_DENY = 0,
  FEMU_CEL_DECISION_ALLOW = 1,
  FEMU_CEL_DECISION_SOFT_ERROR = 2, /* Denied due to unabsorbed runtime error */
  FEMU_CEL_DECISION_HARD_ERROR = 3  /* Budget / doc-read cap exceeded */
} femu_cel_decision_t;

typedef enum {
  FEMU_CEL_VAL_NULL = 0,
  FEMU_CEL_VAL_BOOL,
  FEMU_CEL_VAL_INT,
  FEMU_CEL_VAL_FLOAT,
  FEMU_CEL_VAL_STRING,
  FEMU_CEL_VAL_FRAGMENT, /* Single cut half of a UTF-16 surrogate pair in Production (`strict`) mode */
  FEMU_CEL_VAL_BYTES,
  FEMU_CEL_VAL_TIMESTAMP,
  FEMU_CEL_VAL_DURATION,
  FEMU_CEL_VAL_LATLNG,
  FEMU_CEL_VAL_PATH,
  FEMU_CEL_VAL_LIST,
  FEMU_CEL_VAL_SET,
  FEMU_CEL_VAL_MAP,
  FEMU_CEL_VAL_PARTIAL_MAP, /* Query proof: a map known in part; reading a missing key is undetermined (`SoftErr`) */
  FEMU_CEL_VAL_MAP_DIFF,
  FEMU_CEL_VAL_NAMESPACE,
  FEMU_CEL_VAL_SOFT_ERR,
  FEMU_CEL_VAL_HARD_ERR,
  /* The kinds below stand for every value a query proof has to answer for (reference `value.rs`). */
  FEMU_CEL_VAL_PARTIAL_LIST, /* `list_v`: a list holding at least these items */
  /* `map_v`: a value satisfying every entry, whose key is `<`, `<=`, `>`, `>=` or `!=` and whose value is the operand.
   * The operands of the four ranges are of one ordered class. */
  FEMU_CEL_VAL_BOUNDED,
  FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING, /* `diff_v`: the PARTIAL_MAP `lhs_map` that is none of the `!=` operands of `rhs_map` */
  /* `map_v`: the `resource.data` of a `list`. It answers as a partial map, and `keys()`, `size()` and `get(key, default)`
   * from the keys the query constrains only, as production does. */
  FEMU_CEL_VAL_QUERY_DATA
} femu_cel_val_kind_t;

typedef struct femu_cel_val femu_cel_val_t;

typedef struct {
  femu_slice_t key;
  const femu_cel_val_t *val;
} femu_cel_kv_t;

struct femu_cel_val {
  femu_cel_val_kind_t kind;
  union {
    bool bool_v;
    int64_t int_v;
    double float_v;
    femu_slice_t slice_v; /* String or Bytes */
    uint16_t fragment_u16; /* `FEMU_CEL_VAL_FRAGMENT`: cut surrogate code unit (`0xD800..0xDFFF`) */
    femu_i128_t time_ns;  /* Timestamp (epoch ns) or Duration (signed ns) */
    femu_geopoint_t latlng_v;
    uint8_t ns_id;
    struct {
      _array const femu_slice_t *segs;
      size_t count;
    } path_v;
    struct {
      _array const femu_cel_val_t *items;
      size_t count;
    } list_v; /* Used by both `LIST` and deduplicated `SET` */
    struct {
      _array const femu_cel_kv_t *entries;
      size_t count;
    } map_v;
    struct {
      const femu_cel_val_t *lhs_map;
      const femu_cel_val_t *rhs_map;
    } diff_v;
  } u;
};

/* Callback invoked on `get(path)`, `exists(path)`, `getAfter(path)`, `existsAfter(path)`,
 * and Storage `firestore.get(path)` / `firestore.exists(path)`.
 * `canonical_path` has the form `"/databases/(default)/documents/users/alice"`.
 * If the document exists, sets `*out_exists = true` and populates `*out_doc_map` (the document's
 * `{"data": ..., "id": ..., "__name__": ...}` resource map allocated in `arena`). If missing,
 * sets `*out_exists = false` and returns `true` (`false` indicates fatal/OOM error). */
typedef bool (*femu_cel_doc_lookup_fn)(void *user_ctx,
                                       femu_slice_t canonical_path,
                                       bool after_write,
                                       femu_arena_t *arena,
                                       bool *out_exists,
                                       femu_cel_val_t *out_doc_map);

typedef struct {
  bool present;
  femu_slice_t uid;
  const femu_cel_val_t *token_map; /* Optional custom JWT payload map; auto-built if NULL */
} femu_cel_auth_t;

typedef struct {
  femu_cel_service_t service;
  femu_cel_method_t method;
  /* Target resource path segments, e.g. `["databases", "(default)", "documents", "users", "u1"]`
   * for Firestore, or `["b", "my-bucket", "o", "dir", "file.txt"]` for Storage. */
  const femu_slice_t *path_segs;
  size_t path_seg_count;
  femu_i128_t request_time;
  femu_cel_auth_t auth;

  bool has_existing_resource;
  const femu_cel_val_t *existing_resource; /* Map `{"data": ..., "id": ..., "__name__": ...}` or Storage metadata */

  bool include_request_resource;           /* `false` on `get`/`list`/`delete` (`request.resource` absent!) */
  bool has_request_resource;               /* `true` when `request.resource` is non-null Map */
  const femu_cel_val_t *request_resource;

  bool has_query_limit;
  int64_t query_limit;
  bool has_query_offset;
  int64_t query_offset;
  /* Optional whole `request.query` map of a Firestore `list` (the reference's nine keys:
   * `allDescendants`, `distinct`, `groupBy`, `kind`, `parent`, the keys-only flag, `limit`,
   * `offset`, `orderBy`). When set it replaces the `limit` / `offset` map built from the
   * fields above; other methods never have a `request.query`. */
  const femu_cel_val_t *request_query;
  bool abstract_path; /* Query proof mode: `ABSTRACT_SEGMENT` / `ABSTRACT_PREFIX` active & `request.path` undetermined */

  uint32_t expr_budget;   /* `0` uses `FEMU_CEL_DEFAULT_EXPR_BUDGET` (`1000`) */
  uint32_t max_doc_reads; /* `0` uses service default (`10` Firestore, `2` Storage) */
  femu_cel_doc_lookup_fn doc_lookup;
  void *doc_lookup_ctx;
  /* Firestore get()/exists()/getAfter()/existsAfter() of a path that is no document of the request's database (the
   * database of `path_segs`) fail instead of reading a missing document (reference `eval.rs` `read_document`,
   * FS-8; the strict profile). */
  bool non_document_access_fails;
  struct femu_cel_coverage *coverage; /* Optional, owned by the caller or the service's ruleset. */
} femu_cel_eval_req_t;

typedef struct {
  femu_cel_decision_t decision;
  uint32_t expressions_evaluated;
  uint32_t max_call_depth;
  uint32_t doc_reads_charged;
  bool absent_resource_used;
} femu_cel_eval_res_t;

typedef struct femu_cel_program femu_cel_program_t;
typedef struct femu_cel_ruleset femu_cel_ruleset_t;

#define FEMU_CEL_TRACE_CAPACITY 100U
#define FEMU_CEL_VALUE_LIMIT 64U

typedef struct {
  uint32_t line, column, start, end, after_subtree;
} femu_cel_position_t;

typedef struct femu_cel_observation {
  struct femu_cel_observation *next;
  femu_cel_val_t value;
  uint64_t count, last_request, request_count;
  bool truncated;
  const femu_cel_position_t *cause;
  femu_slice_t member;
  bool null_member;
} femu_cel_observation_t;

typedef struct {
  femu_cel_observation_t *values;
  uint64_t omitted, last_request, request_omitted;
} femu_cel_counts_t;

typedef struct {
  char *json;
  uint64_t order;
} femu_cel_trace_t;

typedef struct femu_cel_coverage {
  const femu_cel_position_t *positions;
  uint32_t size;
  femu_cel_counts_t *counts;
  uint64_t observations, distinct, expressions, bytes, serial, sequence;
  bool tracing;
  femu_slice_t storage_source; /* Borrowed from the program for Storage rules only. */
  uint32_t evaluated_line;
  const femu_cel_position_t *cause;
  femu_slice_t member; /* Borrowed from this ruleset's constant pool. */
  bool null_member;
  femu_cel_trace_t traces[FEMU_CEL_TRACE_CAPACITY];
  femu_arena_t arena;
} femu_cel_coverage_t;

femu_cel_coverage_t *femu_cel_coverage(_nullable const femu_cel_ruleset_t *rs, femu_cel_service_t service)
  _ensures(rs == NULL || service >= 2 ==> return == NULL)
  _ensures(rs != NULL && service < 2 ==> (_Bool)_inline_pulse($(return) == Seq.index (reveal val_rs).fld_coverage (UInt32.v $(service))));
bool femu_cel_coverage_init(femu_cel_coverage_t *coverage, const femu_cel_ruleset_t *rules);
/* Clear local observations and traces, retaining program views and trace settings. */
void femu_cel_coverage_reset(femu_cel_coverage_t *coverage);
void femu_cel_coverage_destroy(femu_cel_coverage_t *coverage);

/* --- C-with-PAL verified budget, overflow-guard, & static limit kernels --- */

static inline uint64_t femu_cel_count_hit(uint64_t hits)
  _ensures(return >= hits)
  _ensures(hits < 18446744073709551615ULL ==> return == hits + 1ULL)
  _ensures(hits == 18446744073709551615ULL ==> return == hits)
{
  if (hits == UINT64_MAX) return hits;
  return hits + 1ULL;
}

static inline bool femu_cel_budget_charge(uint32_t used,
                                          uint32_t delta,
                                          uint32_t max_budget,
                                          _out uint32_t *out_used)
  _ensures(return == (used <= max_budget && delta <= max_budget - used))
  _ensures(return ==> (*out_used == used + delta && *out_used <= max_budget))
{
  if (used > max_budget || delta > max_budget - used) {
    *out_used = max_budget;
    return false;
  }
  *out_used = used + delta;
  return true;
}

static inline bool femu_cel_i64_div_safe(int64_t a, int64_t b)
  _ensures(return == (b != 0LL && !(a == (-9223372036854775807LL - 1LL) && b == -1LL)))
{
  if (b == 0LL) {
    return false;
  }
  if (a == (-9223372036854775807LL - 1LL) && b == -1LL) {
    return false;
  }
  return true;
}

static inline bool femu_cel_i64_neg_safe(int64_t a)
  _ensures(return == (a != (-9223372036854775807LL - 1LL)))
{
  return a != (-9223372036854775807LL - 1LL);
}

static inline bool femu_cel_rules_limits_valid(uint64_t src_bytes,
                                               uint32_t expr_depth,
                                               uint32_t match_depth,
                                               uint32_t path_segs,
                                               uint32_t captures,
                                               uint32_t fn_args,
                                               uint32_t let_count,
                                               uint32_t call_depth)
  _ensures(return == (src_bytes < 262144ULL && expr_depth <= 99U && match_depth <= 11U &&
                      path_segs <= 100U && captures <= 20U && fn_args <= 7U &&
                      let_count <= 11U && call_depth <= 20U))
{
  return src_bytes < 262144ULL && expr_depth <= 99U && match_depth <= 11U &&
         path_segs <= 100U && captures <= 20U && fn_args <= 7U &&
         let_count <= 11U && call_depth <= 20U;
}

static inline bool femu_cel_stack_can_push(uint32_t sp, uint32_t need, uint32_t cap)
  _ensures(return == (sp <= cap && need <= cap - sp))
{
  return sp <= cap && need <= cap - sp;
}

/* Single bounded bytecode step for flat 4-valued Kleene VM verification (also verified in CBMC) */
uint8_t femu_cel_step_kleene_binop(bool is_or, uint8_t lhs4, uint8_t rhs4)
  _requires(lhs4 <= 3U && rhs4 <= 3U)
  _ensures(return <= 3U)
  _ensures(return == (lhs4 == 3 || rhs4 == 3 ? 3 :
                      (is_or ? (lhs4 == 1 || rhs4 == 1 ? 1 : (lhs4 == 0 && rhs4 == 0 ? 0 : 2)) :
                               (lhs4 == 0 || rhs4 == 0 ? 0 : (lhs4 == 1 && rhs4 == 1 ? 1 : 2)))));

/* --- Public Rules Compiler, Converter Helpers, & Bounded Bytecode Evaluator --- */

femu_cel_err_t femu_cel_compile(femu_slice_t source,
                                femu_cel_ruleset_t **out_rules,
                                uint32_t *out_err_line,
                                uint32_t *out_err_col);

/* `femu_cel_compile` with the meaning of lone surrogates (reference `ast::LoneSurrogates`): under
 * `lone_surrogates_production` (the strict profile) a half cut from a surrogate pair is a `Fragment`
 * (or an error when combined with other text) and a lone surrogate in a regex pattern, `replace()`, or
 * `split()` fails; `femu_cel_compile` (`false`, emulator profile) keeps cut halves as lone UTF-16 units
 * and matches lone surrogates in regular expressions. */
femu_cel_err_t femu_cel_compile_lone(femu_slice_t source,
                                     bool lone_surrogates_production,
                                     femu_cel_ruleset_t **out_rules,
                                     uint32_t *out_err_line,
                                     uint32_t *out_err_col);

/* Additional parser context for callers that expose the first syntax error. */
femu_cel_err_t femu_cel_compile_lone_with_diagnostic(femu_slice_t source,
                                                     bool lone_surrogates_production,
                                                     femu_cel_ruleset_t **out_rules,
                                                     uint32_t *out_err_line,
                                                     uint32_t *out_err_col,
                                                     femu_cel_diagnostic_t *out_diagnostic);

/* A successful load advances to evaluation. The caller owns all diagnostic text.
 * Unsupported diagnostics and truncated messages are explicitly non-renderable. */
typedef struct {
  const char *stage;
  uint32_t line, column;
  size_t offset;
  char message[512];
  bool complete;
} femu_cel_report_t;

femu_cel_err_t femu_cel_compile_report(femu_slice_t source, bool strict, femu_cel_ruleset_t **rules,
                                       femu_cel_report_t *report);
bool femu_cel_render_report(const femu_cel_report_t *report, bool official, char *out, size_t capacity);

/* Compare the current source and profile against the immutable compiler inputs. */
bool femu_cel_program_matches(const femu_cel_ruleset_t *rules, femu_slice_t source, bool strict);

/* Returns an independently owned ruleset with empty coverage, or NULL on failure.
 * Keep the parent alive during cloning. Each evaluating thread needs its own coverage and arena. */
femu_cel_ruleset_t *femu_cel_ruleset_clone_shared(const femu_cel_ruleset_t *parent);
void femu_cel_destroy(femu_cel_ruleset_t *rules);

uint8_t femu_cel_get_rules_version(_nullable const femu_cel_ruleset_t *rs)
  _ensures(rs == NULL ==> return == 2)
  _ensures(rs != NULL ==> (_Bool)_inline_pulse($(return) == (reveal val_rs).fld_rules_version));

/* Convert a Firestore `femu_value_t` into a `femu_cel_val_t` inside `arena` */
bool femu_cel_val_from_firestore(const femu_value_t *fv,
                                 femu_arena_t *arena,
                                 femu_cel_val_t *out_val);

/* Build a Firestore Rules `resource` / `request.resource` wrapper map
 * (`{"data": data_map, "id": doc_id, "__name__": Path(["databases", db, "documents", ...])}`) */
bool femu_cel_make_firestore_resource(femu_slice_t database_id,
                                      femu_slice_t relative_doc_path,
                                      const femu_value_t *doc_fields_map,
                                      femu_arena_t *arena,
                                      femu_cel_val_t *out_resource);

/* Evaluate a request against compiled rules (`rules == NULL` allows all requests, matching Fireemu default) */
femu_cel_err_t femu_cel_evaluate(const femu_cel_ruleset_t *rules,
                                 const femu_cel_eval_req_t *req,
                                 femu_arena_t *arena,
                                 femu_cel_eval_res_t *out_res);

#endif
